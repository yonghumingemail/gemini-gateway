"""Local owner preview of channel project permissions and legacy write migration."""
from __future__ import annotations

import json
import logging
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from admin.context import AdminContext
from admin.policies import apply_route_policy
from admin.security import json_error

_LOG = logging.getLogger("gateway.admin")
_PATH = "/admin/api/web_fs_access"
_CHANNELS = {"gemini": "gemini", "a": "gemini", "chatgpt": "chatgpt", "b": "chatgpt"}
_ERRORS = {
    "WEB_FS_INVALID": 400,
    "WEB_FS_STALE": 409,
    "WEB_FS_INACTIVE": 403,
    "WEB_FS_UNAVAILABLE": 503,
}


def _unavailable() -> JSONResponse:
    return json_error("WEB_FS_UNAVAILABLE", "此通道的项目权限暂不可用", status=503)


def _response(result: dict[str, Any]) -> JSONResponse:
    if result.get("ok") is True:
        return JSONResponse(result, headers={"Cache-Control": "no-store"})
    code = result.get("error_code")
    if code not in _ERRORS or code == "WEB_FS_UNAVAILABLE":
        return _unavailable()
    return json_error(code, result.get("error") or "无法更新项目权限", status=_ERRORS[code])


def build_routes(ctx: AdminContext) -> list[Route]:
    def resolve_policy(request: Request) -> tuple[Any, JSONResponse | None]:
        channels = request.query_params.getlist("channel")
        channel = _CHANNELS.get(channels[0].strip().lower()) if len(channels) == 1 else None
        if channel is None:
            return None, json_error("WEB_FS_INVALID", "请明确指定 Gemini 或 ChatGPT 通道", status=400)
        if channel == "gemini":
            policy = (ctx.v3_runtime or {}).get("web_fs_access")
        else:
            policy = ((ctx.extra_channels or {}).get("chatgpt") or {}).get("web_fs_access")
        return (policy, None) if policy is not None else (None, _unavailable())

    async def preview(request: Request) -> JSONResponse:
        policy, error = resolve_policy(request)
        if error is not None:
            return error
        try:
            return _response(await policy.preview())
        except Exception:
            _LOG.error("Project permission preview failed")
            return _unavailable()

    async def migrate(request: Request) -> JSONResponse:
        policy, error = resolve_policy(request)
        if error is not None:
            return error
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return json_error("WEB_FS_INVALID", "无效 JSON 请求体", status=400)
        if not isinstance(body, dict) or set(body) != {"revision"} or not isinstance(body["revision"], str):
            return json_error("WEB_FS_INVALID", "请刷新预览后确认本次操作", status=400)
        try:
            return _response(await policy.migrate(body["revision"]))
        except Exception:
            _LOG.error("Project permission migration failed")
            return _unavailable()

    return [
        apply_route_policy(_PATH, preview, methods=["GET"], ctx=ctx),
        apply_route_policy(_PATH + "/migrate", migrate, methods=["POST"], ctx=ctx),
    ]
