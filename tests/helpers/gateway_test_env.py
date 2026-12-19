"""Shared offline gateway config and authenticated in-process ASGI client."""
from __future__ import annotations

from pathlib import Path

import httpx
from starlette.applications import Starlette

from config import GatewayConfig, SESSION_COOKIE_NAME, session_token

EXT_ID = "abcdefghijklmnop"
EXT_ORIGIN = f"chrome-extension://{EXT_ID}"
PASSWORD = "secret-pw"


def _make_config(td: Path, *, allowed_ids: list[str] | None = None) -> GatewayConfig:
    data_dir = td / "data"
    proj_dir = td / "proj"
    data_dir.mkdir(parents=True, exist_ok=True)
    proj_dir.mkdir(parents=True, exist_ok=True)
    return GatewayConfig(
        project_root=proj_dir,
        data_dir=data_dir,
        port=8787,
        public_base_url="https://example.ts.net",
        login_password=PASSWORD,
        allow_write=True,
        exec_armed=False,
        allowed_extension_ids=list(allowed_ids or []),
    )


def _client(app: Starlette) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1:8787",
        cookies={SESSION_COOKIE_NAME: session_token(PASSWORD)},
    )


def _base_headers(origin: str | None = None, *, csrf: bool = True) -> dict[str, str]:
    headers: dict[str, str] = {}
    if csrf:
        headers["X-Gateway-CSRF"] = "1"
    if origin:
        headers["Origin"] = origin
    return headers


def admin_client(app, *, remote=False):
    """管理端只接受独立会话。需要真实运行时的测试另行进入主应用生命周期。"""
    from starlette.testclient import TestClient

    state = app.state.bootstrap
    return TestClient(
        app.state.admin_app,
        base_url=f"http://127.0.0.1:{state.admin_port}",
        client=("203.0.113.10" if remote else "127.0.0.1", 50000),
        cookies={state.COOKIE: state.new_session()},
    )
