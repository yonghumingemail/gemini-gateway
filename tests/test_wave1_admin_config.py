# === FILE: tests/test_wave1_admin_config.py ===
"""Wave 1-B 定向单测：配置加锁防撕裂、扩展白名单 Fail-Closed、管理台安全头与 Host 校验、OAuth redirect_uri 校验。"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mcp.server.auth.provider import RegistrationError
from mcp.shared.auth import OAuthClientInformationFull
from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from tests.helpers.gateway_test_env import admin_client

import config as config_mod
from config import GatewayConfig, save_local_config_fields
from oauth_provider import GatewayOAuthProvider
from server import build_app
from v3_state import OAuthRepo, StateDB


class Wave1AdminConfigTests(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 1. P1-5: 损坏的 config.local.json 不被覆写且抛异常，落盘失败不污染内存
    # ------------------------------------------------------------------
    def test_corrupted_local_config_not_overwritten_and_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_file = root / "config.local.json"

            # 1) 非法 JSON
            broken_text = "{not-valid-json"
            cfg_file.write_text(broken_text, encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                save_local_config_fields({"host": "127.0.0.1"}, gateway_root=root)
            self.assertEqual(cfg_file.read_text(encoding="utf-8"), broken_text)

            # 2) 根节点非 dict（如 JSON 数组）
            list_text = '["not", "a", "dict"]'
            cfg_file.write_text(list_text, encoding="utf-8")
            with self.assertRaises(ValueError):
                save_local_config_fields({"host": "127.0.0.1"}, gateway_root=root)
            self.assertEqual(cfg_file.read_text(encoding="utf-8"), list_text)

    # ------------------------------------------------------------------
    # 2. P1-2: load_config() 只读兜底读取 native-host manifest
    # ------------------------------------------------------------------
    def test_load_config_fallback_to_native_host_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            nh_dir = root / "native-host"
            nh_dir.mkdir(parents=True, exist_ok=True)
            manifest = nh_dir / "com.gemini_gateway.host.json"
            manifest.write_text(
                json.dumps(
                    {
                        "name": "com.gemini_gateway.host",
                        "allowed_origins": [
                            "chrome-extension://REPLACE_WITH_EXTENSION_ID/",
                            "chrome-extension://GcOcFmBbOgLoGeDaIlHkHhEnKgIoDeGm/",
                            "https://ignored.example/",
                            "chrome-extension://gcocfmbboglogedailhkhhenkgiodegm/",
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # 1) 环境变量与 config.local.json 均为空时，兜底提取并跳过占位符
            env_clean = {
                k: v for k, v in os.environ.items() if k != "GATEWAY_ALLOWED_EXTENSION_IDS"
            }
            with (
                mock.patch.dict(os.environ, env_clean, clear=True),
                mock.patch.object(config_mod, "load_local_config", return_value={}),
                mock.patch.object(
                    config_mod,
                    "_load_native_host_extension_ids",
                    side_effect=lambda: config_mod._load_native_host_extension_ids.__wrapped__(root)
                    if hasattr(config_mod._load_native_host_extension_ids, "__wrapped__")
                    else [],
                )
                if False
                else mock.patch.object(
                    config_mod,
                    "_load_native_host_extension_ids",
                    return_value=config_mod._load_native_host_extension_ids(root),
                ),
            ):
                cfg = config_mod.load_config(
                    [
                        "--project-dir",
                        str(root),
                        "--data-dir",
                        str(root / "data"),
                        "--public-base-url",
                        "https://example.ts.net",
                    ]
                )
            self.assertEqual(cfg.allowed_extension_ids, ["gcocfmbboglogedailhkhhenkgiodegm"])

            # 2) manifest 损坏或缺失时容错返回空列表
            manifest.write_text("{broken", encoding="utf-8")
            self.assertEqual(config_mod._load_native_host_extension_ids(root), [])
            manifest.unlink()
            self.assertEqual(config_mod._load_native_host_extension_ids(root), [])

    def test_admin_preset_save_preserves_omitted_optional_fields(self) -> None:
        optional = {
            "model_flag": "-m",
            "default_model": "custom",
            "models_cmd": ["models"],
            "fallback_models": [{"id": "custom", "label": "Custom"}],
            "zero_exit_timeout_guard": False,
            "env_allowlist": ["TEST_VAR"],
            "startup_idle_s": 731,
            "active_idle_s": 83,
            "between_steps_idle_s": 19,
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "config.local.json"
            path.write_text(json.dumps({
                "agent_presets": {"custom": {"exe": sys.executable, **optional}},
            }), encoding="utf-8")
            cfg = GatewayConfig(project_root=root, data_dir=root / "data", port=8787,
                                login_password="pw", public_base_url="https://example.ts.net")
            cfg.local_config_path = path
            origin = "http://127.0.0.1:8788"
            with admin_client(build_app(cfg)) as client:
                body = {"name": "custom", "exe": sys.executable, "args": ["-V"],
                        "prompt_mode": "stdin", "timeout_s": 60}
                for changes in ({}, {"active_idle_s": 42}):
                    response = client.post("/admin/api/cli_presets/save", json={**body, **changes},
                                           headers={"Origin": origin, "X-Gateway-CSRF": "1"})
                    self.assertEqual(response.status_code, 200, response.text)
                    saved = json.loads(path.read_text(encoding="utf-8"))["agent_presets"]["custom"]
                    self.assertEqual(saved, {
                        "exe": sys.executable, "args": ["-V"], "prompt_mode": "stdin",
                        "timeout_s": 60, **optional, **changes,
                    })
                    self.assertEqual(cfg.agent_presets["custom"], saved)

    def test_health_cors_fail_closed_when_extension_ids_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            cfg = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj,
                data_dir=proj / "data",
                login_password="pw",
                allowed_extension_ids=[],
            )
            app = build_app(cfg)
            with TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000)) as client:
                r = client.get(
                    "/health",
                    headers={"Origin": "chrome-extension://gcocfmbboglogedailhkhhenkgiodegm"},
                )
                self.assertEqual(r.status_code, 200)
                self.assertNotIn("access-control-allow-origin", r.headers)

    # ------------------------------------------------------------------
    # 3. P2-4: admin.py 安全响应头、Host 白名单、通道映射与 fallback
    # ------------------------------------------------------------------
    def test_bootstrap_csp_pins_only_the_bundled_inline_script(self) -> None:
        import base64
        import hashlib
        import re

        from admin.routes_auth import _BOOTSTRAP_HTML
        from admin.security import ADMIN_HTML_HEADERS, admin_html

        page = admin_html(_BOOTSTRAP_HTML)
        scripts = re.findall(r"<script>(.*?)</script>", page.body.decode("utf-8"), re.S)
        self.assertEqual(len(scripts), 1)
        digest = base64.b64encode(hashlib.sha256(scripts[0].encode()).digest()).decode("ascii")
        default = ADMIN_HTML_HEADERS["Content-Security-Policy"]
        self.assertEqual(page.headers["Content-Security-Policy"],
                         default.replace("script-src 'self';", f"script-src 'self' 'sha256-{digest}';"))
        self.assertEqual(admin_html(_BOOTSTRAP_HTML + "\n").headers["Content-Security-Policy"], default)
        self.assertEqual(admin_html("<p>Example</p>").headers["Content-Security-Policy"], default)

    def test_admin_security_headers_and_host_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            cfg_a = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj,
                data_dir=proj / "data_a",
                login_password="pw",
                allowed_extension_ids=["ext123"],
            )
            cfg_b = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net/gpt",
                project_root=proj,
                data_dir=proj / "data_b",
                login_password="pw",
                allowed_extension_ids=["ext123"],
            )
            app = build_app(
                cfg_a,
                extra_channels={"chatgpt": {"config": cfg_b, "job_manager": None}},
            )
            with admin_client(app) as client:
                # 管理页面只从本源加载脚本和样式。
                resp = client.get("/admin", headers={"Host": "127.0.0.1:8788"})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
                csp = resp.headers.get("content-security-policy") or ""
                self.assertIn("frame-ancestors 'none'", csp)
                directives = {d.strip() for d in csp.split(";")}
                self.assertTrue({
                    "default-src 'self'", "script-src 'self'", "style-src 'self'",
                    "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'",
                }.issubset(directives))

                # 非回环 Host（DNS Rebinding）：/admin 返回 403
                r_bad_host = client.get("/admin", headers={"Host": "evil.example:8787"})
                self.assertEqual(r_bad_host.status_code, 403)
                self.assertEqual(r_bad_host.headers.get("x-frame-options"), "DENY")

                # live_state 支持 b -> chatgpt 别名映射
                r_live_b = client.get(
                    "/admin/live_state?channel=b",
                    headers={"Host": "127.0.0.1:8788", "X-Gateway-CSRF": "1"},
                )
                self.assertEqual(r_live_b.status_code, 200, r_live_b.text)
                self.assertEqual(r_live_b.json().get("channel"), "chatgpt")

    # ------------------------------------------------------------------
    # 4. P2-4: oauth_provider.register_client 校验 redirect_uris
    # ------------------------------------------------------------------
    async def test_oauth_register_client_redirect_uri_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=root,
                data_dir=root / "data",
                login_password="pw",
            )
            db = StateDB(data_dir=cfg.data_dir)
            try:
                store = OAuthRepo(
                    db,
                    access_token_ttl_s=cfg.access_token_ttl_s,
                    auth_code_ttl_s=cfg.auth_code_ttl_s,
                )
                provider = GatewayOAuthProvider(cfg, store)

                # 放行：官方白名单 https:// 与 RFC 8252 回环 http://（localhost / 127.0.0.1 / [::1]）
                allowed_uris = [
                    "https://oauth-redirect.googleusercontent.com/r/gemini",
                    "https://gemini.google.com/oauth/cb",
                    "https://chatgpt.com/connector_platform_oauth_redirect",
                    "https://CHATGPT.COM/case-insensitive",
                    "http://localhost:9000/cb",
                    "http://127.0.0.1:9001/cb",
                    "http://[::1]:9002/cb",
                ]
                for idx, uri in enumerate(allowed_uris):
                    info = OAuthClientInformationFull(
                        client_id=f"ok-client-{idx}",
                        redirect_uris=[uri],
                        token_endpoint_auth_method="none",
                    )
                    await provider.register_client(info)
                    saved = await provider.get_client(f"ok-client-{idx}")
                    self.assertIsNotNone(saved, uri)

                # 拒绝：未在白名单的 https://、非回环 http:// 与非 http/https 协议
                rejected_uris = [
                    "https://oauth-redirect-sandbox.googleusercontent.com/r/sandbox",
                    "https://oauth-redirect-test.googleusercontent.com/r/test",
                    "https://evil.example/cb",
                    "https://attacker.googleusercontent.com/cb",
                    "http://evil.example/cb",
                    "http://192.168.1.10:8080/cb",
                    "http://10.0.0.1/cb",
                    "ftp://example.com/cb",
                ]
                for idx, uri in enumerate(rejected_uris):
                    info = OAuthClientInformationFull(
                        client_id=f"bad-client-{idx}",
                        redirect_uris=[uri],
                        token_endpoint_auth_method="none",
                    )
                    with self.assertRaises(RegistrationError, msg=uri) as ctx:
                        await provider.register_client(info)
                    self.assertEqual(ctx.exception.error, "invalid_redirect_uri")
                    self.assertIsNone(await provider.get_client(f"bad-client-{idx}"))

                # 支持通过 GatewayOAuthProvider.__init__ 显式注入 allowed_redirect_hosts
                custom_provider = GatewayOAuthProvider(
                    cfg, store, allowed_redirect_hosts=["custom.partner.test"]
                )
                custom_ok = OAuthClientInformationFull(
                    client_id="custom-ok",
                    redirect_uris=["https://custom.partner.test/cb"],
                    token_endpoint_auth_method="none",
                )
                await custom_provider.register_client(custom_ok)
                self.assertIsNotNone(await custom_provider.get_client("custom-ok"))

                custom_bad = OAuthClientInformationFull(
                    client_id="custom-bad",
                    redirect_uris=["https://chatgpt.com/cb"],
                    token_endpoint_auth_method="none",
                )
                with self.assertRaises(RegistrationError) as ctx_custom:
                    await custom_provider.register_client(custom_bad)
                self.assertEqual(ctx_custom.exception.error, "invalid_redirect_uri")
            finally:
                db.close()

    # ------------------------------------------------------------------
    # 5. /health 防 DNS Rebinding：非回环 Host 仅返回 {"ok": True}
    # ------------------------------------------------------------------
    def test_health_dns_rebinding_host_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            cfg = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj,
                data_dir=proj / "data",
                login_password="pw",
            )
            app = build_app(cfg)
            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
            ) as client:
                r_ok = client.get("/health", headers={"Host": "127.0.0.1:8787"})
                self.assertEqual(r_ok.status_code, 200)
                self.assertIn("project_root", r_ok.json())

                r_rebind = client.get("/health", headers={"Host": "evil.example:8787"})
                self.assertEqual(r_rebind.status_code, 200)
                self.assertEqual(r_rebind.json(), {"ok": True})


if __name__ == "__main__":
    unittest.main()
