"""Small transport helpers shared by admin routes; policy remains on each endpoint."""
from __future__ import annotations

import json

from starlette.responses import JSONResponse

from admin.security import json_error
from exec_guard import exec_not_armed_error


def invalid(message):
    return json_error("INVALID_ARGUMENT", message, status=400)


def plain_error(message, status=400, **extra):
    """Legacy CLI and task endpoints omit code/error_code unless explicitly supplied."""
    return JSONResponse({"ok": False, "error": message, **extra}, status_code=status)


def exec_locked():
    error = exec_not_armed_error()
    return JSONResponse({
        **error,
        "code": error.get("error_code", "EXEC_NOT_ARMED"),
        "error": error.get("message", "本机通用命令执行当前处于锁定状态（off）。"),
    }, status_code=403)


async def json_object(request, *, optional=False, reject=invalid, malformed="请求体必须为合法 JSON"):
    """Accept an empty body only on endpoints with an optional payload."""
    if optional:
        raw = await request.body()
        if not raw.strip():
            return {}, None
    try:
        body = json.loads(raw) if optional else await request.json()
    except Exception:
        return None, reject(malformed)
    if not isinstance(body, dict):
        return None, reject("请求体必须为 JSON 对象")
    return body, None


def strict_bool_field(body, field, *, required=False, default=False):
    """Require a strict JSON boolean; reject strings (e.g. 'false'), ints, null, or missing required fields."""
    if field not in body:
        if required:
            return None, f"缺少必填布尔字段：{field}"
        return default, None
    value = body[field]
    if type(value) is not bool:
        return None, f"字段 {field} 必须为布尔值（true/false）"
    return value, None


def path_name(request, field):
    name = str(request.path_params.get(field) or "").strip()
    if not name or any(marker in name for marker in ("/", "\\", "..", "\x00")):
        return None
    return name


async def form_channel(ctx, request):
    form = await request.form()
    return form, *ctx.resolve_html_channel(request, str(form.get("channel") or ""))


def number_arg(query, key, *, default=None, positive=False):
    raw = (query.get(key) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
        if value >= (1 if positive else 0):
            return value
    except ValueError:
        pass
    raise ValueError(f"{key} 必须为{'正整数' if positive else '非负整数'}")


def query_limit(query, default, ceiling):
    try:
        return max(1, min(int(query.get("limit") or default), ceiling))
    except ValueError:
        return default


def decoded_mapping(raw):
    """Read an optional JSON object stored as a text column."""
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}
