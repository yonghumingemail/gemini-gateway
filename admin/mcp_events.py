"""Dot request events on the existing, authenticated ChatGPT transport.

MCP 1.30's ClientRequest union predates events/*. Route those methods on the
B server's validated SessionMessage stream, never on a separate HTTP endpoint.
"""
from __future__ import annotations

import asyncio
import base64
import ctypes
import contextvars
import hashlib
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from mcp import types
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.shared.message import SessionMessage

from path_guard import PathEscapeError, resolve_safe_path
from v3_state.oauth_repo import GRANT_ID_CLAIM, GRANT_REDIRECT_CLAIM, grant_redirect_digest
from .dot_access import _EPOCH as _DOT_EPOCH, _RECORD as _DOT_RECORD
from .web_fs_access import execution_blocked

_STATE = "bridge_review.events.v1"
_TERMINAL_SYNC = "bridge_review.events.terminal_sync.v1"
_LOG = logging.getLogger("gemini_gateway.mcp_events")
_BACKOFF = (0, 1, 2, 4, 8, 16, 32, 64)
_TRANSIENT = ("timeout", "connection_failed")
_LOCAL_ERRORS = _TRANSIENT + ("invalid_url", "invalid_id", "invalid_request", "payload_too_large")
_DOT_NAME = "dot.review.requested"
_DOT_ATTEMPT = r"dot_[0-9a-f]{32}"
_LEASE_MS = 30 * 86400_000
_DOT_EVENT = {
    "name": _DOT_NAME,
    "description": (
        "New review tasks for this authorized Dot connection. Renew before refreshBefore. "
        "Dot main window is relay_only (never read task.json/repo files, edit files, run commands, "
        "write result.json, or reveal review_code; only delegate project, attempt_id, and handoff paths). "
        "Default passive chat updates without interrupting or serializing subagents: "
        "(1) immediately after delegating, briefly confirm project and attempt_id in chat; "
        "(2) when any subagent naturally reports progress, completion, or a blocker, post a 1-2 line summary right away; "
        "(3) when the final subagent confirms result.json is written, post a 1-line closeout with attempt_id and status (done/blocked)."
    ),
    "inputSchema": {"type": "object", "additionalProperties": False, "properties": {}},
    "delivery": ["webhook"],
}
_DOT_EVENT["payloadSchema"] = {
    "type": "object", "additionalProperties": False,
    "properties": {"project": {"type": "string", "minLength": 1},
                   "attempt_id": {"type": "string", "pattern": "^" + _DOT_ATTEMPT + "$"}},
    "required": ["project", "attempt_id"],
}


def _grant(db, channel, fingerprint):
    return next((row for row in db.list_oauth_grants(channel)
                 if row["grant_id"] and row["grant_redirect_sha256"]
                 and _digest(row["grant_id"]) == fingerprint), None)


def _queue_event(rec, sid, attempt, data):
    rec["pending"][attempt] = {
        "eventId": "evt_" + _digest(sid + ":" + attempt), "name": _DOT_NAME,
        "timestamp": _iso(time.time()), "cursor": None, "data": data,
    }


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _is_remote_event(entry, project):
    """A trusted remote Gemini event receipt bound to a sender grant."""
    req = entry.get("event_request")
    return (entry.get("delivery") == "event_registered"
            and entry.get("orchestrator", "gemini") == "gemini"
            and isinstance(project, str) and bool(project)
            and isinstance(req, dict) and "local" not in req
            and isinstance(req.get("sender"), str) and bool(req["sender"])
            and req.get("project") == _digest(project))


async def _commit(coro):
    """Join a local commit even on repeated cancellation; never shield HTTP or sleep."""
    operation = asyncio.create_task(coro)
    interrupted = None
    while not operation.done():
        try:
            await asyncio.shield(operation)
        except asyncio.CancelledError as exc:
            interrupted = exc
    result = operation.result()  # A failed write is never a successful commit.
    if interrupted is not None:
        raise interrupted
    return result


def _delivery_log(state, status=0, reason="internal_error", attempts=0, *, next_retry_s=None):
    # Fixed codes only. Never include exception text, identifiers or payload.
    try:
        suffix = f" next_retry_s={int(next_retry_s)}" if next_retry_s is not None else ""
        _LOG.info("outcome=%s http=%d reason=%s attempts=%d%s", state, status, reason, attempts, suffix,
                  extra={"event": "mcp_event_delivery", "_gw_channel": "chatgpt"})
    except Exception:
        pass


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")


def _dpapi(data, protect):
    """Local Windows user protection. Never put plaintext destinations/keys in state."""
    if os.name != "nt":
        raise RuntimeError("Protected callback storage unavailable")

    class Blob(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]

    source = ctypes.create_string_buffer(data)
    inp = Blob(len(data), ctypes.addressof(source))
    out = Blob()
    crypt = ctypes.windll.crypt32
    operation = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    if not operation(ctypes.byref(inp), None, None, None, None, 1, ctypes.byref(out)):
        raise RuntimeError("Protected callback storage unavailable")
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(out.data))


def _seal(obj):
    return base64.b64encode(_dpapi(json.dumps(obj).encode(), True)).decode()


def _open(blob):
    return json.loads(_dpapi(base64.b64decode(blob, validate=True), False))


class _RpcError(Exception):
    def __init__(self, code, message, data=None):
        self.error = types.ErrorData(code=code, message=message, data=data)


def _require(valid):
    if not valid:
        raise _RpcError(-32602, "Invalid event parameters")


class _EventStream:
    def __init__(self, incoming, outgoing, events):
        self.incoming, self.outgoing, self.events = incoming, outgoing, events

    async def __aenter__(self):
        await self.incoming.__aenter__()
        return self

    async def __aexit__(self, *exc):
        return await self.incoming.__aexit__(*exc)

    async def __aiter__(self):
        async for msg in self.incoming:
            rpc = msg.message.root if isinstance(msg, SessionMessage) else None
            if not isinstance(rpc, (types.JSONRPCRequest, types.JSONRPCNotification)) or not rpc.method.startswith("events/"):
                yield msg
                continue
            if isinstance(rpc, types.JSONRPCNotification):
                continue  # No event subscription side effects from notifications.
            start = time.monotonic()
            diag = {"stage": "access", "http": 0}
            outcome = "internal_error"
            try:
                result = await self.events.request(rpc.method, rpc.params or {}, diag)
                response = types.JSONRPCResponse(jsonrpc="2.0", id=rpc.id, result=result)
                outcome = "ok"
            except asyncio.CancelledError:
                outcome = "cancelled"
                raise
            except _RpcError as exc:
                outcome = {-32001: "denied", -32602: "invalid"}.get(exc.error.code, "rpc_error")
                if exc.error.code == -32015:
                    outcome = exc.error.data["reason"]  # closed reason set in _subscribe
                response = types.JSONRPCError(jsonrpc="2.0", id=rpc.id, error=exc.error)
            except Exception:
                response = types.JSONRPCError(jsonrpc="2.0", id=rpc.id,
                    error=types.ErrorData(code=-32603, message="Event service unavailable"))
            finally:
                if rpc.method == "events/subscribe":
                    # Never log request, callback, IDs, secret, reply or exception text.
                    try:
                        detail = ""
                        if diag.get("tried", 0) > 1 or (outcome == "timeout" and "tried" in diag):
                            detail = " dns_ms=%d candidates=%d tried=%d" % (
                                diag["dns_ms"], diag["candidates"], diag["tried"])
                        _LOG.info("stage=%s outcome=%s http=%d elapsed_ms=%d%s",
                                  diag["stage"], outcome, diag["http"], (time.monotonic() - start) * 1000, detail,
                                  extra={"event": "mcp_event_subscribe", "_gw_channel": "chatgpt"})
                    except Exception:
                        pass  # Logging must not affect the RPC.
            await self.outgoing.send(SessionMessage(types.JSONRPCMessage(response)))


def bind_review_events(ctx, peer):
    """Instance-local, B-only extension of OpenAI's Streamable HTTP initialize flow."""
    server = getattr(peer.get("review_mcp"), "_mcp_server", None)
    if server is None or not callable(getattr(server, "run", None)):
        return
    runtime = ctx.v3_runtime
    if runtime.get("review_events") is not None:
        return
    events = ReviewEvents(ctx)
    run = server.run

    async def run_with_events(read_stream, write_stream, initialization_options, *args, **kwargs):
        initialization_options.capabilities.events = {}
        await run(_EventStream(read_stream, write_stream, events), write_stream,
                  initialization_options, *args, **kwargs)

    server.run = run_with_events
    runtime["review_events"] = events


class ReviewEvents:
    def __init__(self, ctx):
        self.ctx = ctx
        self._lock = asyncio.Lock()
        self._jobs = {}
        self._handoffs = set()
        self._opening = {}
        self._error_retries = {}
        self._retry_timers = {}
        self._closed = False
        self.enabled = False

    @property
    def db(self):
        return self.ctx.v3_runtime["state_db"]

    def _read(self):
        raw = self.db.get_meta(_STATE)
        # The v1 key was shared. Never open or recover a retired subscription.
        records = json.loads(raw) if raw else {}
        return {sid: rec for sid, rec in records.items()
                if rec.get("name") == _DOT_NAME and not rec.get("first")}

    def get_attempt_delivery_state(self, attempt_id: str) -> dict[str, object] | None:
        """只读查询单个 attempt 的 webhook 投递状态，不触发网络或写盘。"""
        if not isinstance(attempt_id, str) or not attempt_id:
            return None
        records = self._read()
        for rec in records.values():
            outcomes = rec.get("outcomes")
            if isinstance(outcomes, dict) and attempt_id in outcomes:
                outcome = outcomes[attempt_id]
                if isinstance(outcome, dict):
                    state = outcome.get("state")
                    raw_status = outcome.get("status")
                    raw_attempts = outcome.get("attempts")
                    http_status = (
                        raw_status
                        if isinstance(raw_status, int) and not isinstance(raw_status, bool) and raw_status > 0
                        else None
                    )
                    attempts = (
                        raw_attempts
                        if isinstance(raw_attempts, int) and not isinstance(raw_attempts, bool) and raw_attempts >= 0
                        else 0
                    )
                    return {
                        "event_delivery": "received" if state == "received" else "failed",
                        "event_http_status": http_status,
                        "event_attempts": attempts,
                    }
            pending = rec.get("pending")
            if isinstance(pending, dict) and attempt_id in pending:
                retry_map = rec.get("retry")
                retry_info = retry_map.get(attempt_id) if isinstance(retry_map, dict) else None
                raw_attempts = retry_info.get("attempts") if isinstance(retry_info, dict) else 0
                raw_status = retry_info.get("status") if isinstance(retry_info, dict) else None
                attempts = (
                    raw_attempts
                    if isinstance(raw_attempts, int) and not isinstance(raw_attempts, bool) and raw_attempts >= 0
                    else 0
                )
                http_status = (
                    raw_status
                    if isinstance(raw_status, int) and not isinstance(raw_status, bool) and raw_status > 0
                    else None
                )
                return {
                    "event_delivery": "retrying" if attempts > 0 else "queued",
                    "event_http_status": http_status,
                    "event_attempts": attempts,
                }
        return None

    async def _store(self, records, *, schedule=()):
        # A thread writing a full snapshot cannot be cancelled. Hold the lock
        # through its commit and hand off new work before propagating cancellation.
        async def persist():
            await asyncio.to_thread(self.db.set_meta_json, _STATE, records)
            self.enabled = bool(records)
            for sid, attempt in schedule:
                self._schedule(sid, attempt)

        await _commit(persist())

    def _dot_recipient(self, owner, fingerprint, redirect, root=None):
        dot = self.ctx.v3_runtime.get("dot_access")
        if not dot or not fingerprint or not redirect or not dot._writes_on():
            return False
        b = _grant(self.db, "chatgpt", fingerprint)
        if not b or b["client_id"] != owner or b["grant_redirect_sha256"] != redirect:
            return False
        client = dot.peer["oauth_repo"].get_client(owner)
        if (not client or client.client_id != owner
                or "chatgpt.com" not in dot.peer["config"].allowed_redirect_hosts
                or not any(str(u).startswith("https://chatgpt.com/") and
                           grant_redirect_digest("chatgpt", owner, u) == redirect
                           for u in client.redirect_uris or ())):
            return False
        policy = dot.peer.get("web_fs_access")
        if root is not None and policy is not None:
            try:
                grant = policy.bound_grant(b["grant_id"], owner, redirect, for_files=True)
            except (ValueError, TypeError, KeyError):
                return False
            if grant is None or execution_blocked(grant) or not grant.allows_root(root):
                return False
        return True

    def _dot_sender(self, fingerprint):
        dot = self.ctx.v3_runtime["dot_access"]
        a = _grant(self.db, "gemini", fingerprint)
        if not a or not dot._authorized(a["client_id"], a["grant_redirect_sha256"]):
            return None
        policy = dot.ctx.v3_runtime.get("web_fs_access")
        if policy is not None:
            try:
                grant = policy.bound_grant(a["grant_id"], a["client_id"], a["grant_redirect_sha256"])
            except (ValueError, TypeError, KeyError):
                return None
            if execution_blocked(grant):
                return None
        return a

    def _dot_delivery_live(self, rec, owner, sid, attempt):
        """A single bad task cannot dismantle a connection-wide subscription."""
        dot = self.ctx.v3_runtime["dot_access"]
        event = rec["pending"][attempt]
        if event.get("name") != _DOT_NAME:
            return False
        data = event["data"]
        project = data["project"]
        target = dot.resolve_project(project)
        source = self.db.get_meta_json(_DOT_RECORD + attempt) or {}
        request = source.get("event_request") or {}
        if (not target or target[0] != project or data["attempt_id"] != attempt
                or source.get("delivery") != "event_registered"
                or source.get("root_hash") != _digest(str(target[1]))
                or source.get("grant_epoch") != rec["epoch"]
                or request.get("subscription") != sid or request.get("recipient") != rec["recipient"]
                or request.get("project") != _digest(project)
                or not dot._event_task_matches(target[1], attempt, request.get("task"))):
            return False
        # The file read can block behind a writer: recheck grants and lease afterwards.
        if "local" in request or source.get("orchestrator", "gemini") != "gemini":
            return False
        allowed = self._dot_sender(request.get("sender")) is not None
        return (allowed
                and self._dot_recipient(owner, rec["recipient"], rec["redirect"], target[1])
                and rec["epoch"] == (self.db.get_meta(_DOT_EPOCH) or "initial")
                and time.time() < rec["expires"]
                and (request.get("until") is None or time.time() < request["until"]))

    def select_dot_request(self, records):
        for sid, rec in records.items():
            owner = _open(rec["protected"])["owner"]
            if self._live(rec, owner):
                return sid, rec, owner
        return None

    def _is_unpublished(self, rec, attempt):
        """Require a pre-publication journal entry and no possible network send."""
        expected_root = rec.get("preparing", {}).get(attempt)
        if (not expected_root or attempt in rec.get("retry", {})
                or attempt in rec["done"] or attempt in rec.get("outcomes", {})
                or not re.fullmatch(_DOT_ATTEMPT, attempt)
                or self.db.get_meta(_DOT_RECORD + attempt) is not None):
            return False
        event = rec["pending"].get(attempt) or {}
        data = event.get("data") or {}
        if event.get("name") != _DOT_NAME or data.get("attempt_id") != attempt:
            return False
        project = data.get("project")
        if not isinstance(project, str) or not project:
            return False
        target = self.ctx.v3_runtime["dot_access"].resolve_project(project)
        if not target or target[0] != project or _digest(str(target[1])) != expected_root:
            return False
        try:
            root = Path(target[1]).resolve(strict=True)
            if root != Path(target[1]):
                return False
            for filename in ("task.json", "result.json"):
                rel = f".agent_workspace/web_handoff/{attempt}/{filename}"
                path = resolve_safe_path(root, rel, root_is_real=True)
                if path != root / rel:
                    return False
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue
                return False
        except (OSError, PathEscapeError, RuntimeError, ValueError):
            return False
        return True

    async def register_dot_request(self, handoff, client_id, grant_hash):
        """Bind the original Gemini grant to the already verified subscription."""
        return await self._register_request(handoff, client_id, grant_hash)

    async def _register_request(self, handoff, client_id, grant_hash):
        entry = handoff.entry
        async with self._lock:
            records = await asyncio.to_thread(self._read)
            selected = await asyncio.to_thread(self.select_dot_request, records)
            if self._closed or not selected:
                return "DOT_EVENT_SUBSCRIPTION_INACTIVE"
            sid, rec, owner = selected
            sender = _digest(handoff.grant_id) if handoff.grant_id else ""
            a = await asyncio.to_thread(self._dot_sender, sender)
            if not a or a["client_id"] != client_id or a["grant_redirect_sha256"] != grant_hash:
                return "DOT_EVENT_NOT_REGISTERED"
            producer = {"sender": sender}
            if (rec["epoch"] != entry["grant_epoch"]
                    or not await asyncio.to_thread(self._dot_recipient, owner, rec["recipient"],
                                                   rec["redirect"], entry["root"])):
                return "DOT_EVENT_NOT_REGISTERED"
            attempt = entry["attempt_id"]
            # The only reusable key is an uncharged pre-publication reservation.
            if (attempt in rec["done"] or
                    (attempt in rec["pending"] and not await asyncio.to_thread(self._is_unpublished, rec, attempt))):
                return None if entry.get("delivery") == "event_registered" else "DOT_EVENT_NOT_REGISTERED"
            entry["event_request"] = {
                **producer, "recipient": rec["recipient"], "subscription": sid,
                "project": _digest(entry["project"]), "task": _digest(entry["payload"]),
                "until": handoff.expires_at,
            }
            # Save proof of the pre-publication stage before touching any task
            # file. The first durable retry charge clears the marker before I/O.
            _queue_event(rec, sid, attempt, {"project": entry["project"], "attempt_id": attempt})
            rec.setdefault("preparing", {})[attempt] = _digest(str(entry["root"]))
            await self._store(records)
            entry["delivery"] = "event_registered"
            if not await handoff.prepare():
                del rec["pending"][attempt]
                rec["preparing"].pop(attempt, None)
                try:
                    await self._store(records)
                except Exception:
                    # 持续数据库写故障时，不可覆盖已落盘的 DOT_PUBLICATION_INTERRUPTED 中断收据。
                    if entry.get("delivery") == "failed":
                        _LOG.warning("发布中断后清理待投递占位失败: attempt_id=%s", attempt)
                        return entry.get("error_code") or "DOT_EVENT_NOT_REGISTERED"
                    raise
                return entry.get("error_code") or "DOT_EVENT_NOT_REGISTERED"
            self._schedule(sid, attempt)
            return None

    def _live(self, rec, owner):
        return (rec["epoch"] == (self.db.get_meta(_DOT_EPOCH) or "initial")
                and (rec["expires"] is None or time.time() < rec["expires"])
                and self._dot_recipient(owner, rec["recipient"], rec["redirect"]))

    async def request(self, method, params, diag=None):
        if diag is None:
            diag = {}
        actor = get_access_token()
        if not actor or not actor.client_id or "gateway" not in (actor.scopes or ()):
            raise _RpcError(-32001, "Event access denied")
        principal = actor.client_id
        claims = getattr(actor, "claims", None) or {}
        grant = claims.get(GRANT_ID_CLAIM)
        recipient = _digest(grant) if isinstance(grant, str) and grant else ""
        redirect = claims.get(GRANT_REDIRECT_CLAIM)
        if method == "events/list":
            allowed = await asyncio.to_thread(self._dot_recipient, principal, recipient, redirect)
            return {"events": [_DOT_EVENT] if allowed else []}
        if method not in ("events/subscribe", "events/unsubscribe"):
            raise _RpcError(-32601, "Method not found")
        diag["stage"] = "arguments"
        args, dest = params.get("arguments", {}), params.get("delivery")
        _require(params.get("name") == _DOT_NAME and isinstance(args, dict) and not args
                 and isinstance(dest, dict) and dest.get("mode") == "webhook")
        url = dest.get("url")
        _require(isinstance(url, str) and url)
        if not recipient or not redirect:
            raise _RpcError(-32001, "Event access denied")
        identity = [principal, url, _DOT_NAME, args, recipient]
        sid = "sub_" + _digest(json.dumps(identity, sort_keys=True))
        if method == "events/unsubscribe":
            # Only the original authenticated principal and grant can derive this id.
            async with self._lock:
                self._opening.pop(sid, None)
                records = await asyncio.to_thread(self._read)
                if sid in records:
                    await _commit(self._remove(records, sid))
            return {}
        # A new request or unsubscribe supersedes an outstanding challenge
        # for this subscription only. Never hold a lock across an HTTP call.
        ticket = object()
        async with self._lock:
            self._opening[sid] = ticket
        try:
            return await self._subscribe(sid, ticket, principal, params, diag, recipient, redirect)
        finally:
            if self._opening.get(sid) is ticket:
                del self._opening[sid]

    async def _subscribe(self, sid, ticket, principal, params, diag, recipient, redirect):
        from . import mcp_event_delivery as transport

        dest = params["delivery"]
        url = dest["url"]
        ttl = params.get("ttlMs")
        if ttl is None:
            ttl = _LEASE_MS
        _require(type(ttl) is int and ttl > 0)
        secret = dest.get("secret")
        _require(isinstance(secret, str))
        diag["stage"] = "delivery"
        try:
            _require(transport.validate_delivery(url, secret))
        except ValueError:
            raise _RpcError(-32602, "Invalid delivery configuration") from None
        # Subscribe once per connection; project and attempt belong to the payload.
        epoch = await asyncio.to_thread(self.db.get_meta, _DOT_EPOCH) or "initial"
        rec = {"name": _DOT_NAME, "recipient": recipient, "redirect": redirect,
               "project": None, "root": None, "first": None,
               "epoch": epoch, "expires": None, "pending": {}, "done": [],
               "retry": {}, "outcomes": {}}
        diag["stage"] = "grant"
        if not await asyncio.to_thread(self._live, rec, principal):
            raise _RpcError(-32001, "Event access denied")
        diag["stage"] = "cache"
        # A bounded, principal-and-endpoint-specific verification cache.
        prior = (await asyncio.to_thread(self._read)).get(sid)
        verified = bool(prior and prior.get("verified", 0) > time.time() - 300
                        and prior["epoch"] == epoch and _open(prior["protected"])["secret"] == secret)
        diag["stage"] = "challenge"
        try:
            if not verified and not await transport.verify_callback(url, secret, sid, diag=diag):
                raise transport.CallbackError("challenge_failed")
        except transport.CallbackError as exc:
            reason = exc.reason if exc.reason in ("timeout", "challenge_failed", "connection_failed", "invalid_url") else "challenge_failed"
            raise _RpcError(-32015, "CallbackEndpointError", {"reason": reason}) from None
        rec["verified"] = prior["verified"] if verified else time.time()
        diag["stage"] = "recheck"
        async with self._lock:
            records = await asyncio.to_thread(self._read)
            if self._opening.get(sid) is not ticket or (prior and sid not in records):
                raise _RpcError(-32001, "Subscription stopped")
            prior = records.get(sid)
            if not await asyncio.to_thread(self._live, rec, principal):
                raise _RpcError(-32001, "Event access denied")
            protected = {"url": url, "secret": secret, "owner": principal}
            now = time.time()
            if prior and prior["epoch"] == epoch:
                rec["pending"], rec["done"] = prior["pending"], prior["done"]
                rec["preparing"] = prior.get("preparing", {})
                rec["retry"] = prior.get("retry", {})
                rec["outcomes"] = prior.get("outcomes", {})
                old = _open(prior["protected"])
                if old["secret"] != secret:
                    protected.update(previous_secret=old["secret"], previous_until=now + 300)
                elif old.get("previous_until", 0) > now:
                    protected = old
            diag["stage"] = "protect"
            rec["protected"] = _seal(protected)
            rec["expires"] = now + min(ttl, _LEASE_MS) / 1000
            superseded_prior = prior if (prior is not None and prior.get("epoch") != epoch) else None
            current = await asyncio.to_thread(self.select_dot_request, records)
            replaced_sid = current[0] if current and current[0] != sid else None
            replaced = records.pop(replaced_sid) if replaced_sid else None
            records[sid] = rec
            diag["stage"] = "persist"
            sync_entries: dict[str, dict] = {}
            if superseded_prior is not None:
                sync_entries.update(
                    await asyncio.to_thread(self._plan_terminal_sync, sid, superseded_prior)
                )
            if replaced is not None:
                sync_entries.update(
                    await asyncio.to_thread(self._plan_terminal_sync, replaced_sid, replaced)
                )

            async def activate():
                if sync_entries:
                    await asyncio.to_thread(self._stage_terminal_sync, sync_entries)
                try:
                    await self._store(records)
                except BaseException:
                    if sync_entries:
                        await self._rollback_terminal_sync_if_still_pending(sync_entries)
                    raise
                if replaced is not None:
                    self._cancel_workers(replaced_sid)
                if superseded_prior is not None:
                    self._cancel_workers(sid)
                self._schedule(sid, None)
                if sync_entries:
                    await self._flush_terminal_sync(sync_entries)

            await _commit(activate())
        diag["stage"] = "registered"
        return {"id": sid, "refreshBefore": _iso(rec["expires"]),
                "cursor": None, "truncated": False}

    def _plan_terminal_sync(
        self,
        sid: str,
        rec: dict,
        *,
        error_code: str = "DOT_EVENT_SUBSCRIPTION_INACTIVE",
        status_code: int = 409,
        direct_failed=(),
    ) -> dict[str, dict]:
        # Invalidation ends delivery, not the task. A later verified result
        # remains authoritative. Do not mark already received attempts failed.
        direct = set(direct_failed)
        retry = rec.get("retry") or {}
        planned: dict[str, dict] = {}
        for attempt, event in (rec.get("pending") or {}).items():
            if not isinstance(attempt, str) or not attempt.startswith("dot_") or not isinstance(event, dict):
                continue
            data = event.get("data")
            if not isinstance(data, dict):
                continue
            project = data.get("project")
            entry = self.db.get_meta_json(_DOT_RECORD + attempt) or {}
            if not isinstance(entry, dict) or entry.get("delivery") != "event_registered":
                continue
            req = entry.get("event_request") or {}
            if not isinstance(req, dict) or req.get("subscription") != sid:
                continue
            if not _is_remote_event(entry, project):
                continue
            charged = bool((retry.get(attempt) or {}).get("attempts", 0) > 0)
            if attempt in direct or not charged:
                planned[attempt] = {
                    "subscription": sid,
                    "delivery": "failed",
                    "error_code": error_code,
                    "status_code": status_code,
                }
            else:
                planned[attempt] = {
                    "subscription": sid,
                    "delivery": "uncertain",
                    "error_code": "DOT_EVENT_DELIVERY_UNCERTAIN",
                    "status_code": status_code,
                }
        return planned

    def _read_terminal_sync(self) -> dict[str, dict]:
        raw = self.db.get_meta_json(_TERMINAL_SYNC)
        if not isinstance(raw, dict):
            return {}
        return {
            attempt: dict(spec)
            for attempt, spec in raw.items()
            if isinstance(attempt, str) and attempt.startswith("dot_") and isinstance(spec, dict)
        }

    def _stage_terminal_sync(self, entries: dict[str, dict]) -> None:
        if not entries:
            return
        ledger = self._read_terminal_sync()
        ledger.update(entries)
        self.db.set_meta_json(_TERMINAL_SYNC, ledger)

    def _clear_terminal_sync(self, attempts) -> None:
        if not attempts:
            return
        ledger = self._read_terminal_sync()
        changed = False
        for attempt_id in attempts:
            if attempt_id in ledger:
                ledger.pop(attempt_id, None)
                changed = True
        if changed:
            self.db.set_meta_json(_TERMINAL_SYNC, ledger)

    @staticmethod
    def _apply_terminal_outcome(dot, attempt_id: str, delivery: str, error_code: str, status_code: int) -> None:
        if delivery == "failed":
            dot.record_event_delivery_failure(attempt_id, error_code, status_code)
        elif hasattr(dot, "record_event_delivery_outcome"):
            dot.record_event_delivery_outcome(
                attempt_id, delivery=delivery, error_code=error_code, status_code=status_code
            )
        else:
            dot.record_event_delivery_failure(attempt_id, error_code, status_code)

    async def _flush_terminal_sync(self, entries: dict[str, dict]) -> None:
        if not entries:
            return
        dot = (self.ctx.v3_runtime or {}).get("dot_access")
        if dot is None:
            return
        synced = []
        for attempt_id, spec in entries.items():
            try:
                await asyncio.to_thread(
                    self._apply_terminal_outcome,
                    dot,
                    attempt_id,
                    spec.get("delivery", "failed"),
                    spec.get("error_code", "DOT_EVENT_DELIVERY_FAILED"),
                    spec.get("status_code", 502),
                )
                synced.append(attempt_id)
            except Exception:
                pass
        if synced:
            try:
                await asyncio.to_thread(self._clear_terminal_sync, synced)
            except Exception:
                pass

    async def reconcile_terminal_sync(self) -> None:
        async with self._lock:
            ledger = await asyncio.to_thread(self._read_terminal_sync)
            if not ledger:
                return
            records = await asyncio.to_thread(self._read)
            stale = []
            ready = {}
            for attempt_id, spec in ledger.items():
                sid = spec.get("subscription")
                if sid and attempt_id in (records.get(sid, {}).get("pending") or {}):
                    stale.append(attempt_id)
                else:
                    ready[attempt_id] = spec
            if stale:
                try:
                    await asyncio.to_thread(self._clear_terminal_sync, stale)
                except Exception:
                    pass
            if ready:
                await self._flush_terminal_sync(ready)

    def reconcile_attempt_sync(self, attempt_id: str) -> dict | None:
        spec = self._read_terminal_sync().get(attempt_id)
        if not spec:
            return None
        sid = spec.get("subscription")
        records = self._read()
        if sid and attempt_id in (records.get(sid, {}).get("pending") or {}):
            return None
        delivery = spec.get("delivery", "failed")
        error_code = spec.get("error_code", "DOT_EVENT_DELIVERY_FAILED")
        status_code = spec.get("status_code", 502)
        dot = (self.ctx.v3_runtime or {}).get("dot_access")
        if dot is not None:
            try:
                self._apply_terminal_outcome(dot, attempt_id, delivery, error_code, status_code)
            except Exception:
                pass
        return {
            "delivery": delivery,
            "error_code": error_code,
            "status_code": status_code,
            "user_action_required": True,
        }

    def _cancel_workers(self, sid, *, skip=None, caller=None):
        for key, timer in tuple(self._retry_timers.items()):
            if key[0] == sid and key != skip:
                self._retry_timers.pop(key, None)
                self._error_retries.pop(key, None)
                timer.cancel()
        for key, job in tuple(self._jobs.items()):
            if key[0] == sid and key != skip and job is not caller:
                self._handoffs.discard(job)
                if not job.cancelling():
                    job.cancel()

    def _filter_still_pending_sync_keys(self, sync_entries: dict[str, dict]) -> list[str]:
        """仅返回磁盘当前仍确认处于 pending 的 attempt_id；结果不明时保守保留对账记录。"""
        if not sync_entries:
            return []
        try:
            persisted = self._read()
        except Exception:
            return []
        still_pending: list[str] = []
        for attempt_id, spec in sync_entries.items():
            sid = spec.get("subscription") if isinstance(spec, dict) else None
            if sid and attempt_id in (persisted.get(sid, {}).get("pending") or {}):
                still_pending.append(attempt_id)
        return still_pending

    async def _rollback_terminal_sync_if_still_pending(self, sync_entries: dict[str, dict]) -> None:
        if not sync_entries:
            return
        try:
            still_pending = await asyncio.to_thread(self._filter_still_pending_sync_keys, sync_entries)
            if still_pending:
                await asyncio.to_thread(self._clear_terminal_sync, still_pending)
        except BaseException:
            pass

    async def _remove(
        self,
        records,
        sid,
        *,
        skip=None,
        error_code: str = "DOT_EVENT_SUBSCRIPTION_INACTIVE",
        status_code: int = 409,
        direct_failed=(),
    ):
        # Only a committed deletion can stop the other workers.
        rec = records.pop(sid)
        caller = asyncio.current_task()
        sync_entries = await asyncio.to_thread(
            self._plan_terminal_sync,
            sid,
            rec,
            error_code=error_code,
            status_code=status_code,
            direct_failed=direct_failed,
        )

        async def deactivate():
            if sync_entries:
                await asyncio.to_thread(self._stage_terminal_sync, sync_entries)
            try:
                await self._store(records)
            except BaseException:
                if sync_entries:
                    await self._rollback_terminal_sync_if_still_pending(sync_entries)
                raise
            self._cancel_workers(sid, skip=skip, caller=caller)
            if sync_entries:
                await self._flush_terminal_sync(sync_entries)

        await _commit(deactivate())

    def _has_pending_for_retry(self, sid, attempt) -> bool:
        try:
            rec = self._read().get(sid)
        except Exception:
            # 持久化短暂不可读时保守视为仍有待投递项，避免停止后台恢复。
            return True
        if not rec:
            return False
        pending = rec.get("pending") or {}
        return bool(pending) if attempt is None else (attempt in pending)

    def _schedule_retry(self, sid, attempt):
        key = sid, attempt
        if self._closed or key in self._jobs or key in self._retry_timers:
            return
        count = self._error_retries.get(key, 0)
        error_backoff = _BACKOFF[1:] if len(_BACKOFF) > 1 else (1,)
        delay = error_backoff[min(count, len(error_backoff) - 1)]
        self._error_retries[key] = count + 1
        loop = asyncio.get_running_loop()

        def retry_later():
            if self._retry_timers.get(key) is handle:
                del self._retry_timers[key]
                if not self._closed:
                    self._schedule(sid, attempt)

        handle = loop.call_later(delay, retry_later, context=contextvars.Context())
        self._retry_timers[key] = handle

    def _schedule(self, sid, attempt):
        key = sid, attempt
        if self._closed:
            return
        pending_timer = self._retry_timers.pop(key, None)
        if pending_timer is not None:
            pending_timer.cancel()
        previous = self._jobs.get(key)
        if previous is not None:
            # Same key after an unsubscribe/resubscribe: a cancelling worker
            # cannot take new work, but its HTTP cleanup must finish first.
            if previous.cancelling() or previous.done():
                self._handoffs.add(previous)
            return

        async def run():
            should_retry = False
            try:
                if attempt is None:
                    await self._recover(sid)
                else:
                    await self._deliver(sid, attempt)
                self._error_retries.pop(key, None)
            except Exception:
                # Leave pending entries durable, never propagate to write_file.
                _delivery_log("recovery_error" if attempt is None else "delivery_error")
                if not self._closed:
                    should_retry = await asyncio.to_thread(self._has_pending_for_retry, sid, attempt)
                    if not should_retry:
                        self._error_retries.pop(key, None)
            finally:
                # Release ordinary completions immediately. A handoff, however,
                # waits for the task itself to finish, including cancellation cleanup.
                job = asyncio.current_task()
                is_handoff = job in self._handoffs
                if self._jobs.get(key) is job and not is_handoff:
                    del self._jobs[key]
                if should_retry and not self._closed and not is_handoff and key not in self._jobs:
                    self._schedule_retry(sid, attempt)

        def retired(job):
            # Also runs on cancellation before run() ever got to start.
            handoff = job in self._handoffs
            self._handoffs.discard(job)
            if self._jobs.get(key) is job:
                del self._jobs[key]
                if handoff:
                    self._schedule(sid, attempt)

        # In particular, never inherit the A writer's identity for background work.
        job = asyncio.create_task(run(), context=contextvars.Context())
        self._jobs[key] = job
        job.add_done_callback(retired, context=contextvars.Context())

    async def start(self):
        await self.reconcile_terminal_sync()
        records = await asyncio.to_thread(self._read)
        self.enabled = bool(records)
        for sid in records:
            self._schedule(sid, None)

    async def close(self):
        self._closed = True
        for timer in tuple(self._retry_timers.values()):
            timer.cancel()
        self._retry_timers.clear()
        self._error_retries.clear()
        jobs = tuple(self._jobs.values())
        for task in jobs:
            task.cancel()
        if jobs:
            await asyncio.gather(*jobs, return_exceptions=True)
        self._jobs.clear()
        self._handoffs.clear()

    async def _current(self, sid, records):
        rec = records.get(sid)
        if not rec:
            return None, None
        credentials = _open(rec["protected"])
        if not await asyncio.to_thread(self._live, rec, credentials["owner"]):
            await self._remove(records, sid)
            return None, None
        return rec, credentials

    async def _recover(self, sid):
        async with self._lock:
            rec, _ = await self._current(sid, await asyncio.to_thread(self._read))
            if rec is None:
                return
            for attempt in rec["pending"]:
                self._schedule(sid, attempt)

    async def _finish(self, records, sid, attempt, state, status, reason):
        rec = records[sid]
        attempts = rec["retry"].pop(attempt)["attempts"]
        rec.get("preparing", {}).pop(attempt, None)
        del rec["pending"][attempt]
        # "done" remains a suppression list for v1 readers, not proof of receipt.
        # Never infer a legacy outcome from the subscription-wide last_status.
        rec["done"].append(attempt)
        rec.pop("last_status", None)
        rec.setdefault("outcomes", {})[attempt] = {
            "state": state, "status": status, "reason": reason, "attempts": attempts,
        }
        sync_entries = {}
        if state in ("permanent_failure", "exhausted"):
            if state == "exhausted":
                code = "DOT_EVENT_DELIVERY_EXHAUSTED"
            elif reason == "request_inactive":
                code = "DOT_EVENT_SUBSCRIPTION_INACTIVE"
            else:
                code = "DOT_EVENT_DELIVERY_FAILED"
            http_status = status if 400 <= status < 600 else 502
            sync_entries[attempt] = {
                "subscription": sid,
                "delivery": "failed",
                "error_code": code,
                "status_code": http_status,
            }
        async def finalize():
            if sync_entries:
                await asyncio.to_thread(self._stage_terminal_sync, sync_entries)
            try:
                await self._store(records)
            except BaseException:
                if sync_entries:
                    await self._rollback_terminal_sync_if_still_pending(sync_entries)
                raise
            if sync_entries:
                await self._flush_terminal_sync(sync_entries)

        await _commit(finalize())
        _delivery_log(state, status, reason, attempts)

    async def _reserve(self, sid, attempt):
        """Charge a durable slot before any network I/O, even if we die mid-send."""
        waited = None
        while True:
            async with self._lock:
                records = await asyncio.to_thread(self._read)
                rec, _ = await self._current(sid, records)
                if rec is None or attempt not in rec["pending"]:
                    return
                if await asyncio.to_thread(self._is_unpublished, rec, attempt):
                    # No receipt, task/result file, or charged send. Dropping
                    # the reservation (not marking done) permits a valid retry.
                    del rec["pending"][attempt]
                    rec["preparing"].pop(attempt)
                    await self._store(records)
                    return
                previous = rec.setdefault("retry", {}).get(attempt, {"attempts": 0, "next_at": 0})
                used = previous["attempts"]
                if used >= len(_BACKOFF):
                    # Last slot consumed, receipt unknown: never invent a 2xx or send again.
                    await self._finish(records, sid, attempt, "exhausted", 0, "interrupted")
                    return
                delay = min(_BACKOFF[used], previous["next_at"] - time.time())
                if delay <= 0 or previous == waited:
                    count = used + 1
                    # Fallback if interrupted. A known transient failure below
                    # starts the same backoff from the end of the request.
                    next_at = time.time() + _BACKOFF[count] if count < len(_BACKOFF) else 0
                    slot = {"attempts": count, "next_at": next_at}
                    if "status" in previous:
                        slot["status"] = previous["status"]
                    rec["retry"][attempt] = slot
                    rec.get("preparing", {}).pop(attempt, None)
                    await self._store(records)
                    # The grant may have expired or been revoked during the write.
                    rec, dest = await self._current(sid, records)
                    if rec is not None:
                        if not await asyncio.to_thread(
                            self._dot_delivery_live, rec, dest["owner"], sid, attempt
                        ):
                            await self._finish(records, sid, attempt, "permanent_failure", 0, "request_inactive")
                            return
                        return dest, rec["pending"][attempt], slot
                    return
            await asyncio.sleep(delay)
            waited = previous  # A wall-clock rollback must not extend this backoff.

    async def _deliver(self, sid, attempt):
        from . import mcp_event_delivery as transport

        while not self._closed and (reservation := await self._reserve(sid, attempt)):
            dest, event, slot = reservation
            try:
                status = await transport.send_event(
                    dest["url"], dest["secret"], sid, event,
                    previous_secret=dest["previous_secret"] if dest.get("previous_until", 0) > time.time() else None,
                )
                reason = "http"
            except transport.DeliveryError as exc:
                status = 0  # No HTTP response; never report a fabricated 400/503.
                reason = exc.reason if exc.reason in _LOCAL_ERRORS else "delivery_error"
            # From response to durable outcome, including any wait for the
            # outbox lock, close() must not turn a known result into a retry.
            if not await _commit(self._settle(sid, attempt, event, slot, status, reason)):
                return

    async def _settle(self, sid, attempt, event, slot, status, reason):
        count = slot["attempts"]
        transient = reason in _TRANSIENT or status in (408, 429) or 500 <= status < 600
        async with self._lock:
            records = await asyncio.to_thread(self._read)
            rec = records.get(sid)
            if (not rec or rec["pending"].get(attempt) != event
                    or rec.get("retry", {}).get(attempt) != slot):
                return False
            if status == 410:
                await self._remove(
                    records,
                    sid,
                    skip=(sid, attempt),
                    error_code="DOT_EVENT_SUBSCRIPTION_GONE",
                    status_code=410,
                    direct_failed=(attempt,),
                )
                _delivery_log("stopped", status, reason, count)
                return False
            if transient and count < len(_BACKOFF):
                delay = _BACKOFF[count]
                rec["retry"][attempt]["next_at"] = time.time() + delay
                # 记录最近一次瞬态响应状态，供只读状态查询透出重试诊断信息。
                rec["retry"][attempt]["status"] = status
                await self._store(records)
                _delivery_log("retry", status, reason, count, next_retry_s=delay)
                return True
            # A 2xx acknowledges webhook receipt only, not execution by the Dot.
            if 200 <= status < 300:
                state = "received"
            else:
                state = "exhausted" if transient else "permanent_failure"
            await self._finish(records, sid, attempt, state, status, reason)
            return False
