"""管理台安全原语：回环校验、Host/Origin/CSRF 校验、Session Cookie 校验与统一错误信封。"""
from __future__ import annotations

import hashlib
import sys
from typing import Any, Callable
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse

from admin.bootstrap import BootstrapState, loopback_http_origins
from config import GatewayConfig, session_token
from win_platform import const_time_equals

# 严格 fail-closed：绝不包含空串，request.client 缺失时必须拒绝而非放行
_LOOPBACK = {"127.0.0.1", "::1", "localhost"}

# 管理页防点击劫持与 MIME 嗅探响应头
ADMIN_HTML_HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    ),
}


# The installed launcher uses one fixed inline script before it has a session.
# Pin both the complete static document and that script, never a hash computed
# from a caller-supplied script. Any edit requires the bootstrap CSP test to pass.
_BOOTSTRAP_DOC_SHA256 = "f16078c197052dea004d3e2fc66812af55985cbbc888140c887ce25c7fb9fc0b"
_BOOTSTRAP_SCRIPT_CSP = "'sha256-KBHM79sVCRM1kwqRueopGwZknPwngUfuYd0ajOx3hCw='"


def admin_html(content: str, status_code: int = 200) -> HTMLResponse:
    """构造带安全响应头的管理台 HTML 响应。"""
    response = HTMLResponse(content, status_code=status_code, headers=ADMIN_HTML_HEADERS)
    if status_code == 200 and hashlib.sha256(response.body).hexdigest() == _BOOTSTRAP_DOC_SHA256:
        response.headers["Content-Security-Policy"] = ADMIN_HTML_HEADERS["Content-Security-Policy"].replace(
            "script-src 'self';", f"script-src 'self' {_BOOTSTRAP_SCRIPT_CSP};"
        )
    return response


_admin_html = admin_html


def json_error(
    code: str,
    message: str,
    status: int = 400,
    **extra: Any,
) -> JSONResponse:
    """构造符合 admin_api_contracts.json v1.1 error_envelope 的统一 JSON 错误响应。"""
    body: dict[str, Any] = {
        "ok": False,
        "code": str(code),
        "error": str(message),
    }
    if extra:
        body.update(extra)
    return JSONResponse(body, status_code=status)


def is_loopback(request: Request) -> bool:
    """判断请求是否来自本机回环地址。"""
    host = (request.client.host if request.client else "") or ""
    return host in _LOOPBACK


def _admin_state(request: Request) -> BootstrapState | None:
    """仅管理子应用切换到管理端口与独立会话。公共 /health 和独立旧路由不改端口。"""
    app = getattr(request, "scope", {}).get("app")
    state = getattr(app, "state", None)
    if getattr(state, "admin_app", app) is not app:
        return None
    return getattr(state, "bootstrap", None)


def is_loopback_host(request: Request, port: int) -> bool:
    """校验 Host 头属于当前网关端口的回环白名单，防止 DNS Rebinding 绕过回环检查。"""
    state = _admin_state(request)
    if state is not None:
        port = state.admin_port
    host_hdr = (request.headers.get("host") or "").strip().lower()
    allowed_hosts = {
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
    }
    if port == 80:
        allowed_hosts.update({"127.0.0.1", "localhost", "[::1]"})
    return host_hdr in allowed_hosts


def is_authorized(request: Request, config: GatewayConfig) -> bool:
    """双端口管理台只认本次启动签发的管理会话，不回退到 OAuth 登录。"""
    state = _admin_state(request)
    if state is not None:
        return state.is_valid_session(request.cookies.get(state.COOKIE))
    cookie_val = request.cookies.get(config.session_cookie) or ""
    expected = session_token(config.login_password)
    return const_time_equals(cookie_val, expected)


def is_same_origin(request: Request, port: int) -> bool:
    """防本机跨端口 CSRF：校验 POST 请求来自当前网关端口的同源页面。"""
    state = _admin_state(request)
    if state is not None:
        port = state.admin_port
    allowed = loopback_http_origins(port)
    origin = (request.headers.get("origin") or "").strip().rstrip("/").lower()
    if origin:
        return origin in allowed
    referer = (request.headers.get("referer") or "").strip()
    if referer:
        parts = urlsplit(referer)
        ref_origin = f"{parts.scheme}://{parts.netloc}".lower()
        return ref_origin in allowed
    return (request.headers.get("sec-fetch-site") or "").strip().lower() == "same-origin"


def _resolve_security_fn(name: str, local_fn: Callable[..., Any]) -> Callable[..., Any]:
    """优先使用顶层 admin 包门面上的同名函数，保持外部替换/Mock 兼容。"""
    mod = sys.modules.get("admin")
    if mod is not None:
        fn = getattr(mod, name, None)
        if callable(fn):
            return fn
    return local_fn


def guard_admin(
    request: Request,
    config: GatewayConfig,
    *,
    require_same_origin: bool = False,
) -> HTMLResponse | RedirectResponse | None:
    """管理台 HTML 统一门禁：回环来源 + Host 白名单 + 登录 Cookie + 可选 POST 同源校验。"""
    loopback_fn = _resolve_security_fn("is_loopback", is_loopback)
    host_fn = _resolve_security_fn("is_loopback_host", is_loopback_host)
    auth_fn = _resolve_security_fn("is_authorized", is_authorized)
    origin_fn = _resolve_security_fn("is_same_origin", is_same_origin)

    if not loopback_fn(request) or not host_fn(request, config.port):
        return admin_html("<h3>403</h3><p>管理页仅限本机访问。</p>", status_code=403)
    if not auth_fn(request, config):
        return RedirectResponse("/login?next=/admin", status_code=303)
    if require_same_origin and not origin_fn(request, config.port):
        return admin_html("<h3>403</h3><p>跨源请求被拒绝。</p>", status_code=403)
    return None


def verify_cockpit_api(
    request: Request,
    config: GatewayConfig,
    allowed_cockpit_origins: frozenset[str],
    allowed_ext_origins: frozenset[str],
    *,
    require_origin: bool = False,
) -> JSONResponse | None:
    """驾驶舱回环 API 安全红线：回环 + Cookie + Host 白名单 + Origin 白名单 + X-Gateway-CSRF。"""
    loopback_fn = _resolve_security_fn("is_loopback", is_loopback)
    host_fn = _resolve_security_fn("is_loopback_host", is_loopback_host)
    auth_fn = _resolve_security_fn("is_authorized", is_authorized)

    if not loopback_fn(request):
        return json_error("LOOPBACK_REQUIRED", "仅限回环访问", status=403)
    if not auth_fn(request, config):
        return json_error("SESSION_EXPIRED", "未登录或会话已失效", status=401)
    if not host_fn(request, config.port):
        return json_error("HOST_NOT_ALLOWED", "Host 不在回环白名单", status=403)
    if request.headers.get("x-gateway-csrf") != "1":
        return json_error("CSRF_HEADER_MISSING", "缺少有效的 X-Gateway-CSRF 头", status=403)
    origin_hdr = (request.headers.get("origin") or "").strip().lower()
    if require_origin and not origin_hdr:
        return json_error("ORIGIN_HEADER_MISSING", "缺少 Origin 头", status=403)
    if origin_hdr:
        # Fail-Closed：白名单为空时拒绝所有 chrome-extension:// 来源
        ext_ok = bool(allowed_ext_origins) and origin_hdr in allowed_ext_origins
        if not (origin_hdr in allowed_cockpit_origins or ext_ok):
            return json_error("ORIGIN_NOT_ALLOWED", "Origin 不在白名单", status=403)
    return None
