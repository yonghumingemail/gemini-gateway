"""OAuth 客户端管理路由：/admin/api/oauth/clients、/admin/api/oauth/revoke。"""
from __future__ import annotations

import asyncio
import re
import time
from typing import Any
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from admin.context import AdminContext
from admin.policies import apply_route_policy
from admin._route_helpers import decoded_mapping, invalid, json_object, plain_error, strict_bool_field


def _client(row, *, preview=False):
    payload = decoded_mapping(row.get("payload_json"))
    info = {"client_id": str(row.get("client_id") or ""), "client_name": str(payload.get("client_name") or "")}
    if not preview:
        uris = payload.get("redirect_uris")
        info["redirect_uris"] = [str(u) for u in uris] if isinstance(uris, list) else []
        info["created_at"] = row.get("created_at")
    return info


def _grant_id(value):
    # OAuthRepo 在授权码交换时生成的非秘密连接 ID；旧票据不能按客户端猜测归属。
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def _revoke_grant(repo, channel, client_id, grant_id):
    """同一写队列事务覆盖整条刷新链；绝不调用会级联整个客户端的 revoke_token。"""
    def revoke(conn):
        now = time.time()
        return conn.execute(
            "UPDATE oauth_tokens SET revoked_at = ? WHERE channel_id = ? AND client_id = ? "
            "AND grant_id = ? AND revoked_at IS NULL AND expires_at >= ? "
            "AND token_type IN ('access','refresh')",
            (now, channel, client_id, grant_id, now),
        ).rowcount

    # 复用 OAuthRepo 的发布代次：事务前已经发起、尚未入缓存的刷新也不能复活。
    # 不持有缓存锁等待 SQL，不清空同客户端其他连接的令牌和授权码。
    count = repo._db._write(revoke, wait=True)
    if count:
        with repo._lock:
            repo._global_revoke_gen += 1
            repo._revoke_gen[client_id] = repo._revoke_gen.get(client_id, 0) + 1
            stale = [key for key, meta in repo._access_cache.items()
                     if meta.client_id == client_id and meta.grant_id == grant_id]
            for key in stale:
                repo._access_cache.pop(key, None)
        repo._notify_tokens_changed()
    return count


def _public_entry(config):
    # 只展示配置的 HTTPS 入口；不带查询串、片段、口令，不向外发探测请求。
    try:
        url = urlsplit(getattr(config, "public_base_url", "") or "")
        if (url.scheme == "https" and url.hostname and not url.username and not url.password
                and url.path.rstrip("/") in ("", "/gpt")):
            return f"https://{url.netloc}{url.path.rstrip('/')}/mcp"
    except ValueError:
        pass
    return None


def _diagnostic(channel, config, manager, db, repo):
    # 只报告已经观察到的事实。管理台在线、OAuth 有票、历史工具调用都不证明公网当前连通。
    grants = None
    if db is not None and hasattr(db, "list_oauth_grants"):
        grants = [{"client_id": row["client_id"], "issued_at": row.get("issued_at"),
                   "grant_id": row["grant_id"] if _grant_id(row.get("grant_id")) else None}
                  for row in db.list_oauth_grants(channel)]
    last = None
    if db is not None and hasattr(db, "query_recent_telemetry"):
        rows = db.query_recent_telemetry(channel_id=channel, limit=1)
        if rows and rows[0].get("ok") in (0, 1):
            last = {"ts": rows[0].get("ts"), "ok": bool(rows[0]["ok"])}
    mounted = (config is not None and manager is not None and repo is not None
               and getattr(repo, "channel_id", None) == channel)
    return {"channel": channel, "local": "mounted" if mounted else "unknown",
            "public_entry": _public_entry(config), "public_verified": None,
            "grants": grants, "last_call": last}


def build_routes(ctx: AdminContext) -> list[Route]:
    """构建 OAuth 客户端查询与吊销路由。"""

    async def api_oauth_diagnostics(request: Request) -> JSONResponse:
        peer = (ctx.extra_channels or {}).get("chatgpt") or {}
        channels = []
        for channel, cfg, jm in (("gemini", ctx.config, ctx.job_manager),
                                 ("chatgpt", peer.get("config"), peer.get("job_manager"))):
            _, db, repo, err = ctx.resolve_oauth_channel_and_stores(request, channel)
            if err is not None:
                return err
            channels.append(await asyncio.to_thread(_diagnostic, channel, cfg, jm, db, repo))
        return JSONResponse({"ok": True, "channels": channels}, headers={"Cache-Control": "no-store"})

    async def api_oauth_revoke_grant(request: Request) -> JSONResponse:
        body, error = await json_object(request)
        if error is not None:
            return error
        channel, client, grant = (body.get(k) for k in ("channel", "client_id", "grant_id"))
        if (set(body) != {"channel", "client_id", "grant_id"} or not isinstance(channel, str)
                or not channel.strip() or not isinstance(client, str) or not client.strip() or not _grant_id(grant)):
            return invalid("请明确指定通道、客户端和单条授权 ID。")
        channel, db, repo, err = ctx.resolve_oauth_channel_and_stores(request, channel)
        if err is not None:
            return err
        if (repo is None or getattr(repo, "channel_id", None) != channel
                or db is None or getattr(repo, "_db", None) is not db or not hasattr(db, "_write")):
            return plain_error("该通道暂不支持单条授权撤销。", status=503)
        count = await asyncio.to_thread(_revoke_grant, repo, channel, client, grant)
        if not count:
            return plain_error("授权不存在或已失效，请刷新。", status=404)
        return JSONResponse({"ok": True, "channel": channel, "client_id": client,
                             "grant_id": grant, "revoked_tokens": count})

    async def api_oauth_clients(request: Request) -> JSONResponse:
        ch_id, sdb, _repo, ch_err = ctx.resolve_oauth_channel_and_stores(
            request, request.query_params.get("channel") or ""
        )
        if ch_err is not None:
            return ch_err
        rows = []
        if sdb is not None and hasattr(sdb, "list_oauth_clients"):
            rows = await asyncio.to_thread(sdb.list_oauth_clients, ch_id)
        return JSONResponse({"ok": True, "channel": ch_id, "clients": [_client(row) for row in rows]})

    async def api_oauth_revoke(request: Request) -> JSONResponse:
        body, error = await json_object(request, reject=plain_error, malformed="无效 JSON 请求体")
        if error is not None:
            return error

        ch_id, sdb, repo, ch_err = ctx.resolve_oauth_channel_and_stores(
            request, str(body.get("channel") or "")
        )
        if ch_err is not None:
            return ch_err

        if "grant_id" in body or "connection_id" in body:
            return invalid("单条授权请使用 revoke-grant，不能扩大为客户端撤销。")
        revoke_all, all_err = strict_bool_field(body, "all", required=False, default=False)
        if all_err is not None:
            return plain_error(all_err)
        raw_client_id = body.get("client_id")
        if raw_client_id is not None and not isinstance(raw_client_id, str):
            return plain_error("client_id 必须为字符串")
        client_id = (raw_client_id or "").strip()
        if revoke_all and client_id:
            return plain_error("all=true 与 client_id 不能同时指定")
        if not revoke_all and not client_id:
            return plain_error("必须指定 client_id 或 all=true")

        def _revoke_one(cid: str) -> int:
            if repo is not None and hasattr(repo, "revoke_client_tokens"):
                return int(repo.revoke_client_tokens(cid))
            if sdb is not None and hasattr(sdb, "revoke_oauth_client_tokens"):
                revoked_hashes = sdb.revoke_oauth_client_tokens(ch_id, cid, wait=True)
                return len(revoked_hashes)
            return 0

        ids = [client_id]
        if revoke_all:
            rows = []
            if sdb is not None and hasattr(sdb, "list_oauth_clients"):
                rows = await asyncio.to_thread(sdb.list_oauth_clients, ch_id)
            ids = [str(row.get("client_id") or "") for row in rows if row.get("client_id")]
        count = 0
        for cid in ids:
            count += await asyncio.to_thread(_revoke_one, cid)
        scope = {"revoked_clients": len(ids)} if revoke_all else {"client_id": client_id}
        return JSONResponse({"ok": True, "channel": ch_id, **scope, "revoked_tokens": count})

    async def api_oauth_revoke_all_preview(request: Request) -> JSONResponse:
        body, error = await json_object(request, optional=True, malformed="无效 JSON 请求体")
        if error is not None:
            return error

        raw_ch = str(body.get("channel") or request.query_params.get("channel") or "")
        ch_id, sdb, _repo, ch_err = ctx.resolve_oauth_channel_and_stores(request, raw_ch)
        if ch_err is not None or ch_id is None:
            return invalid(f"未知通道：{raw_ch}")

        client_id, grant_id = body.get("client_id"), body.get("grant_id")
        if "client_id" in body and (not isinstance(client_id, str) or not client_id.strip()):
            return invalid("客户端 ID 无效。")
        if "grant_id" in body and (not client_id or not _grant_id(grant_id)):
            return invalid("单条授权需指定客户端和授权 ID。")

        def _collect_preview() -> dict[str, Any]:
            clients_out = []
            token_count = 0
            if sdb is not None and hasattr(sdb, "list_oauth_clients"):
                clients_out = [_client(row, preview=True) for row in sdb.list_oauth_clients(ch_id)
                               if not client_id or row.get("client_id") == client_id]
            if sdb is not None and hasattr(sdb, "list_active_oauth_tokens"):
                token_count = sum(1 for row in sdb.list_active_oauth_tokens(ch_id, token_type=None)
                                  if (not client_id or row.get("client_id") == client_id)
                                  and (not grant_id or row.get("grant_id") == grant_id))
            return {"ok": True, "channel": ch_id, "client_count": len(clients_out),
                    "token_count": token_count, "clients": clients_out}

        return JSONResponse(await asyncio.to_thread(_collect_preview))

    return [
        apply_route_policy("/admin/api/oauth/diagnostics", api_oauth_diagnostics, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/oauth/revoke-grant", api_oauth_revoke_grant, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/oauth/clients", api_oauth_clients, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/oauth/revoke", api_oauth_revoke, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/oauth/revoke-all/preview", api_oauth_revoke_all_preview, methods=["POST"], ctx=ctx),
    ]
