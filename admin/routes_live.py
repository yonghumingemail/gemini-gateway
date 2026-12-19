"""实时状态与 SSE 增量事件总线路由：/admin/live_state、/admin/events。"""
from __future__ import annotations

import asyncio
import json
import time

from starlette.requests import Request
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

from admin.context import AdminContext, _SSE_HEARTBEAT_SECONDS, resolve_admin_symbol
from admin.event_bus import _EVENT_BUS_CLOSE_SENTINEL
from admin.policies import apply_route_policy
from admin._route_helpers import plain_error


def _sse(name, payload, *, event_id=None):
    prefix = f"id: {event_id}\n" if event_id else ""
    data = json.dumps(payload, ensure_ascii=False)
    return f"{prefix}event: {name}\ndata: {data}\n\n"


def _resolve_live_channel(ctx: AdminContext, raw_channel: str) -> tuple[str, JSONResponse | None]:
    """统一快照、replay 与实时 SSE 的通道解析规则（gemini / chatgpt / 扩展通道 / all）。"""
    ch = (raw_channel or "").strip().lower()
    if ch == "all":
        return "all", None
    if not ch or ch in ("gemini", "a"):
        return "gemini", None
    canonical, ch_info = ctx.resolve_extra_channel(ch)
    if ch_info is None:
        return "", plain_error(f"未知通道：{ch}")
    return str(canonical).strip().lower(), None


def build_routes(ctx: AdminContext) -> list[Route]:
    """构建实时状态与 SSE 事件流路由。"""

    async def live_state(request: Request) -> JSONResponse:
        topics, include_backups = ctx.parse_topics_and_backups(request)
        channel_param = (request.query_params.get("channel") or "").strip().lower()
        if channel_param:
            resolved_channel, ch_err = _resolve_live_channel(ctx, channel_param)
            if ch_err is not None:
                return ch_err
            effective_channel = resolved_channel
        else:
            effective_channel = ""
        payload, err = await ctx.get_live_state_coalesced(
            effective_channel,
            include_backups=include_backups,
            topics=topics,
        )
        if err is not None:
            err_body, err_status = err
            return JSONResponse(err_body, status_code=err_status)
        assert payload is not None
        return JSONResponse(payload)

    async def admin_events(request: Request) -> StreamingResponse | JSONResponse:
        """GET /admin/events：驾驶舱与扩展统一 SSE 事件总线（支持 Last-Event-ID 断线精准补推）。"""
        topics, include_backups = ctx.parse_topics_and_backups(request)
        channel_param = (request.query_params.get("channel") or "").strip().lower()
        resolved_channel, ch_err = _resolve_live_channel(ctx, channel_param)
        if ch_err is not None:
            return ch_err

        last_event_id = (request.headers.get("last-event-id") or request.query_params.get("last_event_id") or "").strip()
        loop = asyncio.get_running_loop()

        async def _event_stream():
            sub = ctx.event_bus.subscribe(topics=topics, channel=resolved_channel, loop=loop)
            try:
                snapshot = not last_event_id
                if last_event_id:
                    snapshot, missed = ctx.event_bus.replay_since(
                        last_event_id, topics=topics, channel=resolved_channel,
                    )
                    if snapshot:
                        yield _sse("resync", {
                            "v": 1, "channel": resolved_channel,
                            "epoch": ctx.event_bus.epoch, "seq": ctx.event_bus.current_seq,
                            "ts": time.time(), "topic": "live_state", "op": "resync", "needs_resync": True,
                        })
                    else:
                        for event in missed:
                            yield _sse("update", event, event_id=event.get("id"))
                if snapshot:
                    initial, err = await ctx.build_live_state_payload(
                        resolved_channel, include_backups=include_backups, topics=topics,
                    )
                    if err is not None or initial is None:
                        return
                    snap_id = f"{ctx.event_bus.epoch}:{ctx.event_bus.current_seq}"
                    yield _sse("snapshot", initial, event_id=snap_id)

                heartbeat_s = max(
                    0.1,
                    float(resolve_admin_symbol("_SSE_HEARTBEAT_SECONDS", _SSE_HEARTBEAT_SECONDS)),
                )
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ev = await asyncio.wait_for(sub.queue.get(), timeout=heartbeat_s)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    if ev is _EVENT_BUS_CLOSE_SENTINEL or (isinstance(ev, dict) and ev.get("__closed__")):
                        break
                    event_name = "resync" if ev.get("needs_resync") else "update"
                    yield _sse(event_name, ev, event_id=ev.get("id") if isinstance(ev, dict) else None)
            finally:
                ctx.event_bus.unsubscribe(sub)

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream; charset=utf-8",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    return [
        apply_route_policy("/admin/live_state", live_state, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/events", admin_events, methods=["GET"], ctx=ctx),
    ]
