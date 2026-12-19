"""页面与静态资源路由：/favicon.ico、/admin、/admin/v2、/admin/static/{filepath:path}。"""
from __future__ import annotations

import asyncio

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from admin.context import AdminContext
from admin.policies import apply_route_policy
from admin.security import ADMIN_HTML_HEADERS, admin_html
from admin.static_assets import ADMIN_STATIC_DIR, etag_matches, load_admin_static_asset


def build_routes(ctx: AdminContext) -> list[Route]:
    """构建页面与静态资源领域路由。"""

    async def favicon(_request: Request) -> Response:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<rect width="32" height="32" rx="8" fill="#1d4ed8"/>'
            '<text x="16" y="22" text-anchor="middle" font-family="sans-serif" '
            'font-size="16" font-weight="700" fill="#fff">G</text></svg>'
        )
        return Response(
            content=svg,
            media_type="image/svg+xml",
            headers={
                "Cache-Control": "public, max-age=86400",
                **ADMIN_HTML_HEADERS,
            },
        )

    async def admin_static_file(request: Request) -> Response:
        """提供零构建 ESM 静态资源（支持任意子目录），带 5 层穿越防护与 SHA-256 ETag/304。"""
        filepath = str(request.path_params.get("filepath") or "")
        loaded = await asyncio.to_thread(load_admin_static_asset, filepath)
        if loaded[0] is None:
            err_status = int(loaded[1])
            msg = "Forbidden" if err_status == 403 else ("Bad Request" if err_status == 400 else "Not Found")
            return Response(msg, status_code=err_status, headers=ADMIN_HTML_HEADERS)

        content, etag, media_type = loaded
        headers = {
            **ADMIN_HTML_HEADERS,
            "ETag": etag,
            "Cache-Control": "no-cache",
        }
        if etag_matches(request.headers.get("if-none-match"), etag):
            return Response(status_code=304, headers=headers)
        return Response(content=content, media_type=media_type, headers=headers)

    async def page(request: Request) -> HTMLResponse | RedirectResponse:
        """GET /admin：正式切流至 v2 零构建 ESM 控制台，并校验 ?channel= 参数合法性。"""
        _ch_label, _target_config, _target_jm, _redirect_suffix, ch_err = ctx.resolve_html_channel(
            request
        )
        if ch_err is not None:
            return ch_err  # type: ignore[return-value]
        return await v2_page(request)

    async def v2_page(_request: Request) -> HTMLResponse:
        """GET /admin/v2：返回零构建 ESM 灰度骨架入口页面。"""
        index_path = ADMIN_STATIC_DIR / "v2" / "index.html"
        if not index_path.is_file():
            return admin_html("<h3>404</h3><p>v2 入口尚未部署。</p>", status_code=404)
        content = await asyncio.to_thread(index_path.read_text, encoding="utf-8")
        return admin_html(content)

    return [
        apply_route_policy("/favicon.ico", favicon, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin", page, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/v2", v2_page, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/static/{filepath:path}", admin_static_file, methods=["GET"], ctx=ctx),
    ]
