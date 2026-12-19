"""Wave 优化回归单测：W1-1（/admin 派发门禁对齐）、W4-5（verify profile 写权限绑定）、W1-3（/gpt/mcp/ 跨通道重定向修复）。"""
from __future__ import annotations

from tests.helpers.gateway_test_env import admin_client
import json
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from admin import save_projects
from config import GatewayConfig, SESSION_COOKIE_NAME
from gateway_host import _rewrite_b_location, build_v3_host_app
from server import build_app
from verify_runner import get_project_profiles


class WaveOptAdminHostTests(unittest.TestCase):
    PUBLIC_HOST = "desktop-test.test.ts.net"
    PUBLIC_BASE_A = f"https://{PUBLIC_HOST}"
    PUBLIC_BASE_B = f"https://{PUBLIC_HOST}/gpt"

    def _build_admin_env(
        self,
        base: Path,
        *,
        allow_write: bool = True,
        exec_armed: bool = True,
        enable_dispatch: bool = True,
    ) -> tuple[Path, Path, GatewayConfig, Path]:
        proj = base / "proj"
        data_dir = base / "data"
        projects_file = base / "projects.json"
        proj.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        projects_file.write_text(
            json.dumps(
                {
                    "projects": {"main": str(proj.resolve())},
                    "active": "main",
                    "recent": [],
                    "default": str(proj.resolve()),
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=proj.resolve(),
            data_dir=data_dir,
            login_password="pw",
            allow_write=allow_write,
            exec_armed=exec_armed,
            enable_dispatch=enable_dispatch,
            agent_presets={
                "fake_ok": {
                    "exe": sys.executable,
                    "args": ["-c", "print('ok')"],
                    "prompt_mode": "stdin",
                    "env_allowlist": [],
                    "timeout_s": 30,
                }
            },
        )
        return proj.resolve(), data_dir, cfg, projects_file

    # ---- W1-1：/admin/api/tasks 补齐 enable_dispatch 与 exec_armed 两道门禁 ----

    def test_w1_1_dispatch_disabled_returns_403(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, cfg, projects_file = self._build_admin_env(
                Path(td),
                allow_write=True,
                exec_armed=True,
                enable_dispatch=False,
            )
            app = build_app(cfg, projects_file=projects_file)
            with TestClient(app), admin_client(app) as client:
                resp = client.post(
                    "/admin/api/tasks",
                    headers={
                        "X-Gateway-CSRF": "1",
                        "Origin": "http://127.0.0.1:8788",
                    },
                    json={"project": "main", "preset": "fake_ok", "prompt": "hi"},
                )
                self.assertEqual(resp.status_code, 403, resp.text)
                body = resp.json()
                self.assertFalse(body.get("ok"))
                self.assertEqual(body.get("code"), "DISPATCH_DISABLED")
                self.assertEqual(body.get("error_code"), "DISPATCH_DISABLED")

    def test_w1_1_exec_not_armed_returns_403(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, cfg, projects_file = self._build_admin_env(
                Path(td),
                allow_write=True,
                exec_armed=False,
                enable_dispatch=True,
            )
            app = build_app(cfg, projects_file=projects_file)
            with TestClient(app), admin_client(app) as client:
                resp = client.post(
                    "/admin/api/tasks",
                    headers={
                        "X-Gateway-CSRF": "1",
                        "Origin": "http://127.0.0.1:8788",
                    },
                    json={"project": "main", "preset": "fake_ok", "prompt": "hi"},
                )
                self.assertEqual(resp.status_code, 403, resp.text)
                body = resp.json()
                self.assertFalse(body.get("ok"))
                self.assertEqual(body.get("code"), "EXEC_NOT_ARMED")
                self.assertEqual(body.get("error_code"), "EXEC_NOT_ARMED")
                self.assertFalse(body.get("retryable"))
                self.assertEqual(body.get("next_step"), "STOP_AND_ASK_USER")

    # ---- W4-5：/admin/add_verify 绑定目标项目写权限 ----

    def test_w4_5_add_verify_requires_write_permission(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj, data_dir, cfg, projects_file = self._build_admin_env(
                Path(td),
                allow_write=False,
                exec_armed=False,
                enable_dispatch=False,
            )
            app = build_app(cfg, projects_file=projects_file)
            with TestClient(app), admin_client(app) as client:
                # 1) 无写权限：普通表单提交返 403，且不落盘
                r_html = client.post(
                    "/admin/add_verify",
                    headers={"Origin": "http://127.0.0.1:8788"},
                    data={"name": "unit", "command": "python -m unittest"},
                    follow_redirects=False,
                )
                self.assertEqual(r_html.status_code, 403, r_html.text)
                self.assertEqual(get_project_profiles(data_dir, proj), {})

                # 2) 无写权限：fetch 提交返 403 JSON
                r_json = client.post(
                    "/admin/add_verify",
                    headers={
                        "Origin": "http://127.0.0.1:8788",
                        "X-Requested-With": "fetch",
                    },
                    data={"name": "unit", "command": "python -m unittest"},
                    follow_redirects=False,
                )
                self.assertEqual(r_json.status_code, 403, r_json.text)
                self.assertEqual(r_json.json().get("code"), "WRITE_DISABLED")
                self.assertEqual(get_project_profiles(data_dir, proj), {})

                # 3) 开启写权限后正常写入并 303 返回控制台
                cfg.allow_write = True
                r_ok = client.post(
                    "/admin/add_verify",
                    headers={"Origin": "http://127.0.0.1:8788"},
                    data={"name": "unit", "command": "python -m unittest"},
                    follow_redirects=False,
                )
                self.assertEqual(r_ok.status_code, 303, r_ok.text)
                self.assertEqual(
                    get_project_profiles(data_dir, proj).get("unit"),
                    "python -m unittest",
                )

    # ---- W1-3：/gpt/mcp/ 尾斜杠不发生丢 /gpt 的跨通道重定向 ----

    def test_w1_3_gpt_mcp_trailing_slash_preserves_gpt_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_a = base / "data"
            data_b = base / "data-gpt"
            projects_file = base / "projects.json"
            proj.mkdir(parents=True, exist_ok=True)
            data_a.mkdir(parents=True, exist_ok=True)
            data_b.mkdir(parents=True, exist_ok=True)
            save_projects(
                projects_file,
                {
                    "projects": {"proj": str(proj.resolve())},
                    "active": "proj",
                    "recent": [],
                    "default": str(proj.resolve()),
                },
            )
            cfg_a = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_A,
                project_root=proj.resolve(),
                data_dir=data_a,
                login_password="pw",
                session_cookie=SESSION_COOKIE_NAME,
            )
            cfg_b = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_B,
                project_root=proj.resolve(),
                data_dir=data_b,
                login_password="pw",
                session_cookie=SESSION_COOKIE_NAME,
            )
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            with TestClient(
                host_app,
                base_url=self.PUBLIC_BASE_A,
                client=("203.0.113.10", 50000),
            ) as client:
                resp = client.get("/gpt/mcp/", follow_redirects=False)
                loc = resp.headers.get("location") or ""
                self.assertNotEqual(loc, "/mcp")
                if 300 <= resp.status_code < 400:
                    parsed = urlsplit(loc)
                    self.assertTrue(
                        parsed.path.startswith("/gpt/mcp"),
                        f"expected /gpt/mcp prefix in Location, got: {loc!r}",
                    )

    def test_w1_3_rewrite_b_location_whitelist_and_same_origin(self) -> None:
        for path in ("/mcp", "/token", "/register", "/revoke", "/login", "/authorize"):
            self.assertEqual(_rewrite_b_location(path), f"/gpt{path}")
            self.assertEqual(_rewrite_b_location(f"{path}?k=1"), f"/gpt{path}?k=1")
            self.assertEqual(
                _rewrite_b_location(
                    f"https://{self.PUBLIC_HOST}{path}",
                    request_host=self.PUBLIC_HOST,
                ),
                f"https://{self.PUBLIC_HOST}/gpt{path}",
            )
        # 已带 /gpt、/admin、跨站绝对 URL、协议相对 URL 原样放行
        self.assertEqual(_rewrite_b_location("/gpt/mcp"), "/gpt/mcp")
        self.assertEqual(_rewrite_b_location("/admin?channel=chatgpt"), "/admin?channel=chatgpt")
        self.assertEqual(
            _rewrite_b_location(
                "https://chatgpt.com/mcp",
                request_host=self.PUBLIC_HOST,
            ),
            "https://chatgpt.com/mcp",
        )
        self.assertEqual(
            _rewrite_b_location("//evil.example/mcp", request_host=self.PUBLIC_HOST),
            "//evil.example/mcp",
        )


if __name__ == "__main__":
    unittest.main()
