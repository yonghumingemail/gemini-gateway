"""Isolated A/B FastMCP instances, synthetic OAuth clients and a temporary project."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette

import admin
from admin.event_bus import StateEventBus
from tests.helpers.gateway_test_env import EXT_ID, _base_headers, _client, _make_config
from v3_state.db import StateDB
from v3_state.oauth_repo import GRANT_REDIRECT_CLAIM, grant_redirect_digest

PROJECT = "dot-reverse-smoke-proj"
LOCAL = "http://127.0.0.1:8787"
CLIENT_A = "gemini-official-client-a"
CLIENT_A2 = "gemini-official-client-a2"
CLIENT_B = "chatgpt-official-client-b"


def _key(n: int) -> str:
    return f"{n:032x}"


class DotTestEnv:
    def grant_actor(self, client_id, *, scopes=("gateway",), which=0):
        client = self.clients_a.get(client_id)
        uris = client.redirect_uris if client else []
        claims = {GRANT_REDIRECT_CLAIM: grant_redirect_digest("gemini", client_id, uris[which])} if uris else {}
        return SimpleNamespace(client_id=client_id, scopes=list(scopes), claims=claims)

    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name).resolve()
        self.home = home
        self.root = home / PROJECT
        self.root.mkdir()
        self.a = _make_config(home, allowed_ids=[EXT_ID])
        self.b = _make_config(home / "channel-b")
        self.a.writable_projects = self.b.writable_projects = frozenset([PROJECT])
        self.projects = home / "projects.json"
        self.projects.write_text(json.dumps({"projects": {PROJECT: str(self.root)}}), encoding="utf-8")

        self.bus = StateEventBus()
        self.addCleanup(self.bus.close)
        self.mcp_a = FastMCP("isolated-a")
        self.mcp_a.streamable_http_app()
        self.mcp_b = FastMCP("isolated-b")
        self.mcp_b.streamable_http_app()

        self.clients_a = {
            CLIENT_A: SimpleNamespace(
                client_id=CLIENT_A,
                redirect_uris=["https://oauth-redirect.googleusercontent.com/r/demo-app"],
            ),
            CLIENT_A2: SimpleNamespace(
                client_id=CLIENT_A2,
                redirect_uris=["https://oauth-redirect.googleusercontent.com/r/other-app"],
            ),
            "sandbox-a": SimpleNamespace(
                client_id="sandbox-a",
                redirect_uris=["https://oauth-redirect-sandbox.googleusercontent.com/r/demo"],
            ),
            "test-a": SimpleNamespace(
                client_id="test-a",
                redirect_uris=["https://oauth-redirect-test.googleusercontent.com/r/demo"],
            ),
            "localhost-a": SimpleNamespace(
                client_id="localhost-a",
                redirect_uris=["http://localhost:8787/callback"],
            ),
            "mixed-a": SimpleNamespace(
                client_id="mixed-a",
                redirect_uris=[
                    "https://oauth-redirect.googleusercontent.com/r/demo",
                    "https://oauth-redirect-sandbox.googleusercontent.com/r/demo",
                ],
            ),
            "empty-a": SimpleNamespace(client_id="empty-a", redirect_uris=[]),
            "chatgpt-a": SimpleNamespace(
                client_id="chatgpt-a",
                redirect_uris=["https://chatgpt.com/connector_platform_oauth_redirect"],
            ),
        }
        self.clients_b = {
            CLIENT_B: SimpleNamespace(
                client_id=CLIENT_B,
                redirect_uris=["https://chatgpt.com/callback"],
            ),
        }

        self.db = StateDB(data_dir=self.a.data_dir)
        self.addCleanup(self.db.close)
        self.runtime = {"channel_id": "gemini", "state_db": self.db}
        other = {
            "config": self.b,
            "review_mcp": self.mcp_b,
            "projects_path": self.projects,
            "oauth_repo": SimpleNamespace(get_client=self.clients_b.get),
            "dot_mcp": self.mcp_a,
            "dot_oauth_repo": SimpleNamespace(get_client=self.clients_a.get),
        }
        with patch.object(Path, "home", return_value=home):
            routes = admin.build_admin_routes(
                self.a,
                self.projects,
                event_bus=self.bus,
                extra_channels={"chatgpt": other},
                v3_runtime=self.runtime,
            )
        self.app = Starlette(routes=routes)
        self.dot_access = self.runtime["dot_access"]
        self.client = _client(self.app)
        self.addAsyncCleanup(self.client.aclose)

        self.actor_a = self.grant_actor(CLIENT_A)
        self.actor_b = SimpleNamespace(client_id=CLIENT_B, scopes=["gateway"])
        self.enterContext(patch("admin.dot_access.get_access_token", side_effect=lambda: self.actor_a))

    async def cockpit_action(self, body: dict, origin: str = LOCAL):
        return await self.client.post("/admin/api/action", json=body, headers=_base_headers(origin))

    async def enable_dot(self, **overrides):
        body = {
            "op": "set_dot_wakeup",
            "channel": "chatgpt",
            "enabled": True,
        }
        body.update(overrides)
        res = await self.cockpit_action(body)
        self.assertEqual(res.status_code, 200, res.text)
        return res.json()

    async def wake_dot(self, **kwargs):
        args = {
            "project": PROJECT,
            "idempotency_key": _key(1),
            "review_kind": "plan",
            "task_text": "请评审该方案的边界条件。",
        }
        args.update(kwargs)
        out = await self.mcp_a.call_tool("wake_dot_review", args)
        return out[1] if isinstance(out, tuple) else json.loads(out[0].text)

    async def dot_status(self, **kwargs):
        args = {"project": PROJECT, "idempotency_key": _key(1), "wait_s": 0}
        args.update(kwargs)
        out = await self.mcp_a.call_tool("get_dot_review_status", args)
        return out[1] if isinstance(out, tuple) else json.loads(out[0].text)
