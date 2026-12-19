"""独立的本机启动页；不跳转到 OAuth 登录，也不从 query 或 cookie 兑换票据。"""
from __future__ import annotations

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from admin.context import AdminContext
from admin.policies import apply_route_policy
from admin.security import admin_html, json_error


_BOOTSTRAP_HTML = """<!doctype html>
<html lang="zh-CN"><meta charset="utf-8"><title>Gemini Gateway</title>
<body><p id="status">正在打开本机管理台…</p>
<script>
(async () => {
  const ticket = location.hash.slice(1);
  history.replaceState(null, "", "/bootstrap");
  const status = document.getElementById("status");
  if (!ticket) {
    status.textContent = "缺少启动票，请从启动器打开此页面。";
    return;
  }
  try {
    // 显式保留本机 POST 的 Origin；不发送 Referer 或 URL 片段。
    const response = await fetch("/bootstrap", {
      method: "POST", mode: "same-origin", redirect: "error",
      referrer: "", referrerPolicy: "same-origin",
      headers: {"Content-Type": "application/json", "X-Gateway-CSRF": "1"},
      body: JSON.stringify({ticket}),
    });
    if (response.ok && (await response.json()).ok) {
      location.replace("/admin");
      return;
    }
    status.textContent = "启动票无效或已过期，请重新打开启动器。";
  } catch {
    status.textContent = "无法连接本机网关，请检查网关状态。";
  }
})();
</script></body></html>"""


def build_routes(ctx: AdminContext) -> list[Route]:
    async def page(_request: Request) -> HTMLResponse:
        return admin_html(_BOOTSTRAP_HTML)

    async def exchange(request: Request) -> JSONResponse:
        types = request.headers.getlist("content-type")
        if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
            return json_error("JSON_REQUIRED", "请使用 JSON。", status=415)
        try:
            payload = await request.json()
        except (ValueError, RecursionError):
            return json_error("INVALID_JSON", "无效的 JSON。")
        if not isinstance(payload, dict) or not isinstance(payload.get("ticket"), str):
            return json_error("INVALID_ARGUMENT", "缺少启动票。")
        state = request.app.state.bootstrap
        session = state.redeem(payload["ticket"])
        if session is None:
            return json_error("INVALID_TICKET", "启动票无效或已过期。", status=403)
        response = JSONResponse({"ok": True})
        state.set_session_cookie(response, session)
        return response

    return [
        apply_route_policy("/bootstrap", page, methods=["GET"], ctx=ctx),
        apply_route_policy("/bootstrap", exchange, methods=["POST"], ctx=ctx),
    ]
