# === FILE: gateway_host.py ===
"""双监听 ASGI 宿主：公网双通道只承载 MCP、OAuth、health；管理页独立回环监听。"""
from __future__ import annotations

from contextlib import AsyncExitStack, ExitStack, asynccontextmanager
from dataclasses import dataclass, field
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit
import weakref

from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Mount

import fs_git
from admin.projects_store import unregister_projects_update_hook
from asgi_compression import AsgiCompressionMiddleware, entity_headers, response_body
from config import GatewayConfig
from server import build_app
from v3_index import IndexDaemon, SymbolIndex
from v3_state import LoopLagProbe, OAuthRepo, StateDB, TelemetryBuffer

PREFIX = "/gpt"
logger = logging.getLogger("gateway.host")
_AS_META_PREFIX = "/.well-known/oauth-authorization-server"
_PR_META_PREFIX = "/.well-known/oauth-protected-resource"

AUTH_MAX_BODY_BYTES = 64 * 1024
MCP_MAX_BODY_BYTES = 10 * 1024 * 1024
_SMALL_BODY_PATHS = frozenset({
    "/bootstrap", "/login", "/register", "/token", "/revoke", "/authorize", "/authorize/approve",
})


class _RequestBodyTooLargeError(Exception):
    """内部哨兵异常：流式累计请求体超过当前路由上限。"""


class RequestBodyLimitMiddleware:
    """纯 ASGI 流式请求体上限中间件（零全量缓冲，兼容 chunked 传输）。

    - /bootstrap、/login 与 OAuth 请求（含 /gpt/*）：上限 64KB；
    - /mcp（含 /gpt/mcp）及其余路径：上限 10MB；
    - 超限立即返回 413 JSONResponse。
    """

    def __init__(
        self,
        app,
        *,
        prefix: str = PREFIX,
        auth_max_bytes: int = AUTH_MAX_BODY_BYTES,
        mcp_max_bytes: int = MCP_MAX_BODY_BYTES,
    ) -> None:
        self.app = app
        self._prefix = prefix.rstrip("/") or "/gpt"
        self._auth_max_bytes = int(auth_max_bytes)
        self._mcp_max_bytes = int(mcp_max_bytes)

    def _limit_for_path(self, path: str) -> int:
        norm = (path or "/").rstrip("/") or "/"
        if norm.startswith(f"{self._prefix}/"):
            norm = norm[len(self._prefix) :] or "/"
        return self._auth_max_bytes if norm in _SMALL_BODY_PATHS else self._mcp_max_bytes

    async def __call__(self, scope: dict[str, Any], receive, send) -> None:
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)

        limit = self._limit_for_path(scope.get("path") or "/")
        received = 0
        started = rejected = False

        async def reject():
            nonlocal rejected
            if not rejected:
                rejected = True
                response = JSONResponse({"ok": False, "error": f"请求体超过上限（{limit} 字节）"}, status_code=413)
                await response(scope, receive, send)

        # Reject an advertised oversized body without consuming it. With no valid
        # length, count streamed chunks (including when the downstream catches the error).
        for key, value in scope.get("headers") or ():
            if key.lower() == b"content-length":
                try:
                    if int(value.decode("latin-1").strip()) > limit:
                        return await reject()
                except ValueError:
                    pass
                break

        async def guarded_receive():
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body") or b"")
                if received > limit:
                    raise _RequestBodyTooLargeError()
            return message

        async def tracking_send(message):
            nonlocal started
            if received > limit and not started:
                return await reject()
            if message.get("type") == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, tracking_send)
        except _RequestBodyTooLargeError:
            if started:
                raise
            return await reject()
        if received > limit and not started:
            await reject()


@dataclass
class ChannelRuntime:
    """单通道运行时描述（供宿主分发与 Phase 1B-C 统一 /admin、OAuthRepo 注入）。"""

    channel_id: str
    prefix: str
    config: GatewayConfig
    app: Starlette
    oauth_repo: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)


def _rewrite_scope_path(scope: dict[str, Any], new_path: str) -> dict[str, Any]:
    """浅拷贝 ASGI scope 并同步改写 path 与 raw_path。

    保留原始 headers、client、query_string、scheme、server 等字段原样不动，
    确保 FastMCP Host 白名单不报 421、真实 X-Forwarded-For / client IP 不丢失、
    SSE 长连接零拷贝透传。
    """
    normalized = new_path if new_path.startswith("/") else f"/{new_path}"
    return dict(scope, path=normalized, raw_path=normalized.encode("utf-8"))


class _AdminProjectState:
    """将当前宿主的状态目录传给管理请求（含浏览器工作线程），不污染其他实例。"""

    def __init__(self, app, *, state_dirs: tuple[Path, ...]):
        self.app = app
        self.state_dirs = state_dirs

    async def __call__(self, scope, receive, send):
        from admin.projects_store import project_state_dirs

        with project_state_dirs(self.state_dirs):
            await self.app(scope, receive, send)


_PUBLIC_PATHS = frozenset({
    "/mcp", "/health", "/authorize", "/authorize/approve", "/register", "/token", "/revoke",
    _AS_META_PREFIX, _PR_META_PREFIX, _PR_META_PREFIX + "/mcp",
    _PR_META_PREFIX + PREFIX, _PR_META_PREFIX + PREFIX + "/mcp",
})


_B_REDIRECT_TARGETS = ("/login", "/authorize", "/mcp", "/token", "/register", "/revoke")


def _extract_scope_host(scope: dict[str, Any]) -> str:
    """从 ASGI scope 提取请求 Host（小写，用于同源绝对 Location 判定）。"""
    for k, v in scope.get("headers") or ():
        if k.lower() == b"host":
            return v.decode("latin-1").strip().lower()
    server = scope.get("server")
    if server and len(server) >= 1 and server[0]:
        host = str(server[0]).strip().lower()
        port = server[1] if len(server) >= 2 else None
        scheme = str(scope.get("scheme") or "http").lower()
        if port and not (
            (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        ):
            return f"{host}:{port}"
        return host
    return ""


def _rewrite_b_path_location(location: str, prefix: str) -> str:
    """对相对路径形式的 Location 执行通道 B 前缀补齐。"""
    def matches(path):
        return location == path or location.startswith((f"{path}/", f"{path}?"))

    if matches(prefix) or matches("/admin"):
        return location
    return f"{prefix}{location}" if any(map(matches, _B_REDIRECT_TARGETS)) else location


def _rewrite_b_location(
    location: str,
    prefix: str = PREFIX,
    *,
    request_host: str = "",
) -> str:
    """为通道 B 的 3xx Location 补齐 /gpt 前缀，避免 OAuth/MCP 重定向击穿至根路径。

    规则：
    - 协议相对 URL（//...）原样放行；
    - 绝对 URL（http://... 或 https://...）：仅当同源（匹配 request_host）且路径命中
      通道 B 白名单时补齐 /gpt 前缀，跨站回调原样放行；
    - 已带 /gpt 前缀或 /admin 主控台路径原样放行；
    - /login、/authorize、/mcp、/token、/register、/revoke（含子路径或 query）补齐 /gpt 前缀。
    """
    if not location or location.startswith("//"):
        return location
    if location.startswith(("http://", "https://")):
        if not request_host:
            return location
        parsed = urlsplit(location)
        if parsed.netloc.lower() != request_host.lower():
            return location
        path_part = parsed.path or "/"
        rewritten_path = _rewrite_b_path_location(path_part, prefix)
        if rewritten_path == path_part:
            return location
        return urlunsplit(
            (parsed.scheme, parsed.netloc, rewritten_path, parsed.query, parsed.fragment)
        )
    return _rewrite_b_path_location(location, prefix)


def _resolve_protected_resource_target(app_b: Any, prefix: str, suffix: str) -> str:
    """解析通道 B 的 RFC 9728 受保护资源元数据目标路径。

    优先完整保留 `/.well-known/oauth-protected-resource/gpt{suffix}`；
    若 `app_b` 为 Starlette/FastMCP 应用且仅注册了基础路径
    `/.well-known/oauth-protected-resource/gpt`（例如 resource_server_url 为
    `https://<host>/gpt` 时），则平滑回落到该注册路由以避免 404。
    """
    full_target = f"{_PR_META_PREFIX}{prefix}{suffix}"
    if not suffix:
        return full_target
    router = getattr(app_b, "router", None)
    routes = getattr(router, "routes", None) if router is not None else None
    if routes:
        route_paths = {getattr(r, "path", None) for r in routes}
        base_target = f"{_PR_META_PREFIX}{prefix}"
        if full_target not in route_paths and base_target in route_paths:
            return base_target
    return full_target


def _wrap_b_send(
    send,
    *,
    prefix: str = PREFIX,
    rewrite_login_form: bool = False,
    request_host: str = "",
):
    """纯 ASGI send 包装器：
    - 对 3xx 响应的 Location 头安全补齐 /gpt 前缀（零响应体缓冲，SSE 零拷贝透传）；
    - 为通道 B 内嵌的 OAuth 身份校验与同意表单补齐 /gpt 前缀。
    """
    def redirect(message, headers):
        rewritten = []
        changed = False
        for key, value in headers:
            if key.lower() == b"location":
                location = value.decode("latin-1")
                target = _rewrite_b_location(location, prefix=prefix, request_host=request_host)
                if target != location:
                    value = target.encode("latin-1")
                    changed = True
            rewritten.append((key, value))
        return dict(message, headers=rewritten) if changed else message

    pending = None
    chunks = []

    async def route(message: dict[str, Any]) -> None:
        nonlocal pending
        kind = message.get("type")
        if kind == "http.response.start":
            headers = message.get("headers") or ()
            if 300 <= int(message.get("status", 0)) < 400:
                return await send(redirect(message, headers))
            if rewrite_login_form:
                media = next((v for k, v in headers if k.lower() == b"content-type"), b"")
                if media.lower().startswith(b"text/html"):
                    pending = dict(message)
                    return
        elif kind == "http.response.body" and pending is not None:
            chunks.append(message.get("body", b""))
            if message.get("more_body"):
                return
            body = b"".join(chunks)
            for path in ("/authorize", "/authorize/approve"):
                for quote in ('"', "'"):
                    original = f"action={quote}{path}{quote}".encode()
                    target = f"action={quote}{prefix}{path}{quote}".encode()
                    body = body.replace(original, target)
            pending["headers"] = entity_headers(pending.get("headers") or (), len(body))
            await send(pending)
            return await send(response_body(body))
        await send(message)

    return route


class _V3ChannelDispatcher:
    """纯 ASGI 进程内路径分发器（不经过 httpx、不缓冲请求体）。"""

    def __init__(self, runtime_a: ChannelRuntime, runtime_b: ChannelRuntime, *, prefix: str = PREFIX) -> None:
        self.runtime_a = runtime_a
        self.runtime_b = runtime_b
        self.prefix = prefix.rstrip("/") or "/gpt"

    def _target(self, path):
        prefix = self.prefix
        # RFC 8414 accepts both forms; only the inserted form accepts path suffixes.
        inserted, prefixed = _AS_META_PREFIX + prefix, prefix + _AS_META_PREFIX
        if path in (inserted, prefixed, prefixed + "/") or path.startswith(inserted + "/"):
            return _AS_META_PREFIX
        # RFC 9728 retains the resource suffix for both forms.
        for base in (_PR_META_PREFIX + prefix, prefix + _PR_META_PREFIX):
            if path == base or path.startswith(base + "/"):
                return _resolve_protected_resource_target(self.runtime_b.app, prefix, path[len(base):])
        if path == prefix or path.startswith(prefix + "/"):
            return path[len(prefix):] or "/"
        return None

    async def __call__(self, scope: dict[str, Any], receive, send) -> None:
        if scope.get("type") not in ("http", "websocket"):
            return await self.runtime_a.app(scope, receive, send)
        path = scope.get("path") or "/"
        target = self._target(path)
        # 限定可达面，回环请求也不能经公网监听访问管理路由。
        if (path if target is None else target).rstrip("/") not in _PUBLIC_PATHS:
            return await JSONResponse({"ok": False, "error": "Not Found"}, status_code=404)(
                scope, receive, send
            )
        if target is None:
            return await self.runtime_a.app(scope, receive, send)
        rewrite_form = (target.rstrip("/") == "/authorize"
                        and str(scope.get("method") or "").upper() != "HEAD")
        send_b = _wrap_b_send(send, prefix=self.prefix, rewrite_login_form=rewrite_form,
                              request_host=_extract_scope_host(scope))
        await self.runtime_b.app(_rewrite_scope_path(scope, target), receive, send_b)


def _safe_shutdown(resource, method, label, *args, **kwargs):
    """Never let one failing shutdown hook suppress later hooks."""
    try:
        hook = getattr(resource, method, None)
        if hook is not None:
            return hook(*args, **kwargs)
    except Exception:
        logger.warning(label, exc_info=True)


def _close_db_safely(db: StateDB | None) -> None:
    _safe_shutdown(db, "close", "关闭 StateDB 失败")


def _shutdown_index_daemon_safely(daemon: IndexDaemon | None) -> None:
    _safe_shutdown(daemon, "shutdown", "关闭 IndexDaemon 失败")


def build_v3_host_app(
    config_a: GatewayConfig,
    config_b: GatewayConfig,
    *,
    app_a: Starlette | None = None,
    app_b: Starlette | None = None,
    projects_file: Path | None = None,
    oauth_repo_a: Any = None,
    oauth_repo_b: Any = None,
    state_db: StateDB | None = None,
    owns_state_db: bool | None = None,
) -> Starlette:
    """构建 v3.1 单进程双通道 ASGI 宿主应用。

    外层统一管理单一共享 StateDB（SQLite WAL）、TelemetryBuffer、LoopLagProbe、
    IndexDaemon 与 SymbolIndex，为 gemini / chatgpt 双通道自动创建共享该 StateDB 的 OAuthRepo
    （零明文哈希存储），并将 B 通道状态通过 extra_channels 接入统一
    /admin/live_state?channel=gemini|chatgpt|all。

    当调用方传入已打开的 `state_db` 时，默认由调用方管理其关闭生命周期；
    若同时显式传入 `owns_state_db=True`，则将关闭所有权移交给宿主应用
    （lifespan / close_v3_resources / weakref.finalize）。
    """
    projects_file = projects_file or config_a.projects_file
    config_b.admin_port = config_a.admin_port
    # 显式放到外部目录的清单或交接文件也不能被项目工具覆盖或读取。
    config_a.state_dirs = config_b.state_dirs = tuple(dict.fromkeys(path for path in (
        config_a.data_dir, config_b.data_dir, *config_a.state_dirs, *config_b.state_dirs,
        projects_file, config_a.bootstrap_ticket_file,
    ) if path is not None))
    # 外部已有数据库仅在明确移交所有权时由此宿主关闭。
    resolved_owns_state_db = (state_db is None) if owns_state_db is None else bool(owns_state_db)
    with ExitStack() as init_cleanup:
        shared_state_db = state_db if state_db is not None else StateDB(data_dir=config_a.data_dir)
        if resolved_owns_state_db:
            init_cleanup.callback(_close_db_safely, shared_state_db)

        shared_index_daemon = IndexDaemon()
        init_cleanup.callback(_shutdown_index_daemon_safely, shared_index_daemon)

        shared_symbol_index = SymbolIndex()
        shared_index_daemon.register_symbol_invalidator(shared_symbol_index.invalidate)

        shared_telemetry_buffer = TelemetryBuffer(shared_state_db)
        init_cleanup.callback(
            _safe_shutdown, shared_telemetry_buffer, "stop", "初始化失败停止 shared_telemetry_buffer 失败"
        )
        shared_loop_lag_probe = LoopLagProbe()

        def repo(current, config, channel):
            if current is not None:
                return current
            return OAuthRepo(shared_state_db, channel_id=channel,
                             access_token_ttl_s=config.access_token_ttl_s, auth_code_ttl_s=config.auth_code_ttl_s)

        resolved_oauth_repo_a = repo(oauth_repo_a, config_a, "gemini")
        resolved_oauth_repo_b = repo(oauth_repo_b, config_b, "chatgpt")

        # 预构造默认通道为 gemini 的宿主单例 AgentDispatcher 与双通道共享 StateEventBus
        from admin import StateEventBus
        from agent_dispatch import AgentDispatcher

        shared_event_bus = StateEventBus()
        init_cleanup.callback(
            _safe_shutdown, shared_event_bus, "close", "初始化失败关闭 shared_event_bus 失败"
        )

        shared_agent_dispatcher = None
        owns_agent_dispatcher = False
        for app in (app_a, app_b):
            if app is not None:
                shared_agent_dispatcher = getattr(app.state, "agent_dispatcher", None)
                if shared_agent_dispatcher is not None:
                    break
        if shared_agent_dispatcher is None:
            shared_agent_dispatcher = AgentDispatcher(config_a, None, state_db=shared_state_db, channel_id="gemini")
            owns_agent_dispatcher = True
            init_cleanup.callback(setattr, shared_agent_dispatcher, "_state_db", None)

        shared = dict(
            projects_file=projects_file, shared_state_db=shared_state_db,
            shared_telemetry_buffer=shared_telemetry_buffer, shared_loop_lag_probe=shared_loop_lag_probe,
            shared_index_daemon=shared_index_daemon, shared_symbol_index=shared_symbol_index,
            shared_agent_dispatcher=shared_agent_dispatcher, shared_event_bus=shared_event_bus,
        )
        init_cleanup.callback(unregister_projects_update_hook, config_a, shared_event_bus)
        # Build B before A so the unified console can see B's job manager.
        resolved_app_b = app_b if app_b is not None else build_app(
            config_b, oauth_store=resolved_oauth_repo_b, channel_id="chatgpt", **shared,
        )
        jm_b = getattr(getattr(resolved_app_b, "state", None), "job_manager", None) if app_b is None else None
        if jm_b is not None:
            init_cleanup.callback(
                _safe_shutdown, jm_b, "close", "初始化失败关闭 channel B job_manager 失败"
            )
        extra_channels: dict[str, dict[str, Any]] = {
            "chatgpt": {
                "config": config_b,
                "projects_path": getattr(resolved_app_b.state, "projects_path", None),
                "job_manager": getattr(resolved_app_b.state, "job_manager", None),
                "oauth_repo": resolved_oauth_repo_b,
                "web_fs_access": getattr(resolved_app_b.state, "web_fs_access", None),
                # Only the real, separately authenticated B app can consume the local grant.
                "review_mcp": (getattr(resolved_app_b.state, "mcp", None)
                               if app_b is None and app_a is None
                               and getattr(resolved_app_b.state, "channel_id", None) == "chatgpt" else None),
            }
        }
        resolved_app_a = app_a if app_a is not None else build_app(
            config_a, oauth_store=resolved_oauth_repo_a, channel_id="gemini",
            extra_channels=extra_channels, **shared,
        )
        jm_a = getattr(getattr(resolved_app_a, "state", None), "job_manager", None) if app_a is None else None
        if jm_a is not None and jm_a is not jm_b:
            init_cleanup.callback(
                _safe_shutdown, jm_a, "close", "初始化失败关闭 channel A job_manager 失败"
            )
        # 管理台只在真实双通道完成构建后接入 A 的 MCP 与 OAuthRepo。
        bind_dot_access = extra_channels["chatgpt"].pop("_bind_dot_access", None)
        if (
            app_a is None
            and app_b is None
            and callable(bind_dot_access)
            and getattr(resolved_app_a.state, "channel_id", None) == "gemini"
            and getattr(resolved_app_b.state, "channel_id", None) == "chatgpt"
        ):
            dot_access = bind_dot_access(getattr(resolved_app_a.state, "mcp", None), resolved_oauth_repo_a)
            if dot_access is not None:
                resolved_app_a.state.dot_access = dot_access
                resolved_app_b.state.dot_access = dot_access
                v3_rt_b = getattr(resolved_app_b.state, "v3_runtime", None)
                if isinstance(v3_rt_b, dict):
                    v3_rt_b["dot_access"] = dot_access

        runtime_a = ChannelRuntime("gemini", "", config_a, resolved_app_a, resolved_oauth_repo_a)
        runtime_b = ChannelRuntime("chatgpt", PREFIX, config_b, resolved_app_b, resolved_oauth_repo_b)

        def unique_services(*names):
            seen = set()
            for runtime in (runtime_a, runtime_b):
                state = getattr(runtime.app, "state", None)
                for name in names:
                    service = getattr(state, name, None)
                    if service is not None and id(service) not in seen:
                        seen.add(id(service))
                        yield name, service

        db_finalizer_holder: list[weakref.finalize | None] = [None]
        index_finalizer_holder: list[weakref.finalize | None] = [None]

        def _close_v3_resources() -> None:
            # 8 步无竞态停机总序：
            # 1) 断开 SSE 事件总线；2) 双通道 JobManager 排空终态钩子并关闭；
            # 3) 停止 TelemetryBuffer；4) 关闭 IndexDaemon；5) 解绑 dispatcher state_db；
            # 6) 关闭 StateDB；7) 回收 fs_git 共享池。
            unregister_projects_update_hook(config_a, shared_event_bus)
            _safe_shutdown(shared_event_bus, "close", "停机关闭 shared_event_bus 失败")
            for _, manager in unique_services("job_manager"):
                drained = _safe_shutdown(manager, "drain_terminal_hooks", "停机排空 job_manager terminal hooks 失败", 2.0)
                if drained is False:
                    logger.warning("通道 %s 终态回调排空超时（2 秒），可能仍有未写入的终态",
                                   getattr(manager, "_channel_id", "unknown"))
                _safe_shutdown(manager, "close", "停机关闭 job_manager 失败")
            _safe_shutdown(shared_telemetry_buffer, "stop", "停机停止 shared_telemetry_buffer 失败")
            idx_fin = index_finalizer_holder[0]
            if idx_fin is not None:
                idx_fin()
            else:
                _shutdown_index_daemon_safely(shared_index_daemon)
            if shared_agent_dispatcher is not None and owns_agent_dispatcher:
                shared_agent_dispatcher._state_db = None
            fin = db_finalizer_holder[0]
            if fin is not None:
                fin()
            elif resolved_owns_state_db:
                _close_db_safely(shared_state_db)
            _safe_shutdown(fs_git, "shutdown_shared_pools", "停机回收 fs_git 共享线程池失败",
                           wait=False, cancel_futures=True)

        @asynccontextmanager
        async def lifespan(host_app: Starlette):
            try:
                shared_telemetry_buffer.start()
                shared_loop_lag_probe.start()
                async with AsyncExitStack() as stack:
                    for sub_app in (runtime_a.app, runtime_b.app):
                        router = getattr(sub_app, "router", None)
                        lc = getattr(router, "lifespan_context", None) if router is not None else None
                        if lc is not None:
                            await stack.enter_async_context(lc(sub_app))
                    yield
            finally:
                try:
                    try:
                        await shared_loop_lag_probe.stop()
                    except Exception:
                        logger.warning("停机停止 shared_loop_lag_probe 失败", exc_info=True)
                finally:
                    _close_v3_resources()

        dispatcher = _V3ChannelDispatcher(runtime_a, runtime_b, prefix=PREFIX)
        # 先处理通道 B 的授权表单和重定向，再压缩。两个端口独立执行流式请求体上限。
        compressed_dispatcher = AsgiCompressionMiddleware(dispatcher)
        guarded_dispatcher = RequestBodyLimitMiddleware(compressed_dispatcher, prefix=PREFIX)

        host_app = Starlette(routes=[Mount("/", app=guarded_dispatcher)], lifespan=lifespan)
        admin_app = getattr(runtime_a.app.state, "admin_app", None)
        if admin_app is not None:
            admin_app.add_middleware(_AdminProjectState, state_dirs=config_a.state_dirs)
            admin_app.add_middleware(AsgiCompressionMiddleware)
            admin_app.add_middleware(RequestBodyLimitMiddleware)
        host_app.state.admin_app = admin_app
        host_app.state.channels = {"gemini": runtime_a, "chatgpt": runtime_b}
        host_app.state.channel_a = runtime_a
        host_app.state.channel_b = runtime_b
        host_app.state.app_a = runtime_a.app
        host_app.state.app_b = runtime_b.app
        host_app.state.state_db = shared_state_db
        host_app.state.telemetry_buffer = shared_telemetry_buffer
        host_app.state.loop_lag_probe = shared_loop_lag_probe
        host_app.state.index_daemon = shared_index_daemon
        host_app.state.symbol_index = shared_symbol_index
        host_app.state.oauth_repo_a = resolved_oauth_repo_a
        host_app.state.oauth_repo_b = resolved_oauth_repo_b
        host_app.state.close_v3_resources = _close_v3_resources
        host_app.state.agent_dispatcher = shared_agent_dispatcher
        host_app.state.event_bus = shared_event_bus
        index_finalizer_holder[0] = weakref.finalize(host_app, _shutdown_index_daemon_safely, shared_index_daemon)
        if resolved_owns_state_db:
            db_finalizer_holder[0] = weakref.finalize(host_app, _close_db_safely, shared_state_db)
        init_cleanup.pop_all()
        return host_app
