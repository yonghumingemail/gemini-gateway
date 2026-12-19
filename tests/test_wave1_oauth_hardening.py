# === FILE: tests/test_wave1_oauth_hardening.py ===
"""Wave 1-A 专项单测：OAuth 0-Click Consent 确认、DCR 白名单与客户端上限、流式请求体 413、IP 限流、/health Host 校验与异常脱敏。"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from mcp.server.auth.provider import RegistrationError
from mcp.shared.auth import OAuthClientInformationFull
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import config as config_mod
from admin import save_projects
from config import DEFAULT_ALLOWED_REDIRECT_HOSTS, GatewayConfig, SESSION_COOKIE_NAME, session_token
from gateway_host import RequestBodyLimitMiddleware, build_v3_host_app
from oauth_provider import GatewayOAuthProvider
from server import build_app
from v3_state import OAuthRepo, StateDB


def _pkce_pair() -> tuple[str, str]:
    verifier = "wave1-oauth-hardening-pkce-verifier-0123456789abcdef"
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    if not m:
        raise AssertionError(f"未在 Consent HTML 中找到 csrf_token: {html_text[:300]}")
    return m.group(1)


class Wave1OAuthHardeningTests(unittest.IsolatedAsyncioTestCase):
    PUBLIC_HOST = "gw-hardening.test.ts.net"
    PUBLIC_BASE_A = f"https://{PUBLIC_HOST}"
    PUBLIC_BASE_B = f"https://{PUBLIC_HOST}/gpt"
    ALLOWED_URI = "https://oauth-redirect.googleusercontent.com/r/wave1"

    # ------------------------------------------------------------------
    # 1. config.py allowed_redirect_hosts 默认值、config.local.json 覆盖与 ENV 覆盖
    # ------------------------------------------------------------------
    def test_config_allowed_redirect_hosts_sources(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1) 默认白名单
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(config_mod, "load_local_config", return_value={}),
            ):
                os.environ.pop("GATEWAY_ALLOWED_REDIRECT_HOSTS", None)
                cfg = config_mod.load_config(
                    [
                        "--project-dir",
                        str(root),
                        "--data-dir",
                        str(root / "data"),
                        "--public-base-url",
                        self.PUBLIC_BASE_A,
                    ]
                )
            self.assertEqual(cfg.allowed_redirect_hosts, DEFAULT_ALLOWED_REDIRECT_HOSTS)

            # 2) config.local.json 覆盖
            with (
                mock.patch.object(
                    config_mod,
                    "load_local_config",
                    return_value={"allowed_redirect_hosts": ["ChatGPT.com", "[::1]"]},
                ),
            ):
                os.environ.pop("GATEWAY_ALLOWED_REDIRECT_HOSTS", None)
                cfg_local = config_mod.load_config(
                    [
                        "--project-dir",
                        str(root),
                        "--data-dir",
                        str(root / "data"),
                        "--public-base-url",
                        self.PUBLIC_BASE_A,
                    ]
                )
            self.assertEqual(cfg_local.allowed_redirect_hosts, ("chatgpt.com", "::1"))

            # 3) 环境变量 GATEWAY_ALLOWED_REDIRECT_HOSTS 优先于 config.local.json
            with (
                mock.patch.dict(
                    os.environ,
                    {"GATEWAY_ALLOWED_REDIRECT_HOSTS": "Gemini.Google.com, 127.0.0.1"},
                    clear=False,
                ),
                mock.patch.object(
                    config_mod,
                    "load_local_config",
                    return_value={"allowed_redirect_hosts": ["chatgpt.com"]},
                ),
            ):
                cfg_env = config_mod.load_config(
                    [
                        "--project-dir",
                        str(root),
                        "--data-dir",
                        str(root / "data"),
                        "--public-base-url",
                        self.PUBLIC_BASE_A,
                    ]
                )
            self.assertEqual(cfg_env.allowed_redirect_hosts, ("gemini.google.com", "127.0.0.1"))

    # ------------------------------------------------------------------
    # 2. v3_state/oauth_repo.py 活跃客户端上限 + 无活跃 token 自动清理 + 保护活跃客户端
    # ------------------------------------------------------------------
    async def test_oauth_repo_max_clients_eviction_and_active_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = StateDB(data_dir=root / "data")
            try:
                repo = OAuthRepo(db, channel_id="gemini", max_clients=3)
                cfg = GatewayConfig(
                    public_base_url=self.PUBLIC_BASE_A,
                    project_root=root,
                    data_dir=root / "data",
                    login_password="pw",
                )
                provider = GatewayOAuthProvider(cfg, repo)

                def _make_client(cid: str) -> OAuthClientInformationFull:
                    return OAuthClientInformationFull(
                        client_id=cid,
                        client_name=cid,
                        redirect_uris=[self.ALLOWED_URI],
                        token_endpoint_auth_method="none",
                    )

                # 注册 3 个客户端，其中 c1 与 c3 签发活跃 token，c2 无 token
                for cid in ("c1", "c2", "c3"):
                    await provider.register_client(_make_client(cid))
                repo.issue_token("c1", ["gateway"], None)
                repo.issue_token("c3", ["gateway"], None)

                # 注册第 4 个客户端 c4：应仅淘汰无活跃 token 的 c2，保留活跃的 c1 和 c3
                await provider.register_client(_make_client("c4"))
                self.assertIsNotNone(repo.get_client("c1"))
                self.assertIsNone(repo.get_client("c2"))
                self.assertIsNotNone(repo.get_client("c3"))
                self.assertIsNotNone(repo.get_client("c4"))

                # 给 c4 也签发活跃 token 后，3 个槽位全部活跃 -> 注册 c5 必须拒绝
                repo.issue_token("c4", ["gateway"], None)
                with self.assertRaises(RegistrationError) as ctx:
                    await provider.register_client(_make_client("c5"))
                self.assertEqual(ctx.exception.error, "invalid_client_metadata")
                self.assertIsNone(repo.get_client("c5"))
                # 已存在的 c1 更新应仍被允许
                await provider.register_client(_make_client("c1"))
            finally:
                db.close()

    # ------------------------------------------------------------------
    # 3. /authorize 显式 Consent 确认页：防 0-Click、CSRF 重放、跨站 Origin 与非法 redirect_uri
    # ------------------------------------------------------------------
    def test_authorize_explicit_consent_security_matrix(self) -> None:
        _, challenge = _pkce_pair()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = (base / "proj").resolve()
            data_a = base / "data"
            data_b = base / "data-gpt"
            projects_file = base / "projects.json"
            proj.mkdir()
            data_a.mkdir()
            data_b.mkdir()
            save_projects(
                projects_file,
                {"projects": {"proj": str(proj)}, "active": "proj", "recent": [], "default": str(proj)},
            )
            cfg_a = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_A,
                project_root=proj,
                data_dir=data_a,
                login_password="pw-consent",
                session_cookie=SESSION_COOKIE_NAME,
            )
            cfg_b = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_B,
                project_root=proj,
                data_dir=data_b,
                login_password="pw-consent",
                session_cookie=SESSION_COOKIE_NAME,
            )
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            cookie_val = session_token(cfg_a.login_password)

            with TestClient(
                host_app,
                base_url=self.PUBLIC_BASE_A,
                client=("203.0.113.20", 51000),
            ) as client:
                # 1) 非白名单 redirect_uri 注册直接被拒（400）
                r_bad_reg = client.post(
                    "/register",
                    json={
                        "client_name": "Evil Client",
                        "redirect_uris": ["https://evil.example/steal"],
                        "grant_types": ["authorization_code"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                self.assertEqual(r_bad_reg.status_code, 400, r_bad_reg.text)

                # 2) 合法白名单客户端注册成功
                r_reg = client.post(
                    "/register",
                    json={
                        "client_name": "Gemini Official",
                        "redirect_uris": [self.ALLOWED_URI],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                self.assertIn(r_reg.status_code, (200, 201), r_reg.text)
                cid = r_reg.json()["client_id"]

                auth_params = {
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": self.ALLOWED_URI,
                    "scope": "gateway",
                    "state": "st-consent",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }
                client.cookies.set(cfg_a.session_cookie, cookie_val)

                # 3) 非法 redirect_uri 请求 /authorize 返回 400（不渲染确认按钮）
                r_bad_auth = client.get(
                    "/authorize",
                    params={**auth_params, "redirect_uri": "https://evil.example/steal"},
                    follow_redirects=False,
                )
                self.assertEqual(r_bad_auth.status_code, 400)
                self.assertNotIn("csrf_token", r_bad_auth.text)

                # 4) 合法 GET /authorize 返回 200 Consent 页 + 防点击劫持头
                r_consent = client.get("/authorize", params=auth_params, follow_redirects=False)
                self.assertEqual(r_consent.status_code, 200)
                self.assertEqual(r_consent.headers.get("x-frame-options"), "DENY")
                self.assertIn("frame-ancestors 'none'", r_consent.headers.get("content-security-policy", ""))
                self.assertIn("Gemini Official", r_consent.text)
                self.assertIn(self.ALLOWED_URI, r_consent.text)
                csrf_tok = _extract_csrf(r_consent.text)

                # 5) 缺失 Origin/Referer 或跨站 Origin 提交 /authorize/approve 必须 403
                r_no_origin = client.post(
                    "/authorize/approve",
                    data={**auth_params, "csrf_token": csrf_tok},
                    follow_redirects=False,
                )
                self.assertEqual(r_no_origin.status_code, 403)

                r_evil_origin = client.post(
                    "/authorize/approve",
                    data={**auth_params, "csrf_token": csrf_tok},
                    headers={"Origin": "https://evil.example"},
                    follow_redirects=False,
                )
                self.assertEqual(r_evil_origin.status_code, 403)

                # 5b) Origin: null 即使携带同源 Referer 也必须直接 403，绝不回落信任 Referer
                r_null_origin = client.post(
                    "/authorize/approve",
                    data={**auth_params, "csrf_token": csrf_tok},
                    headers={
                        "Origin": "null",
                        "Referer": f"{self.PUBLIC_BASE_A}/authorize",
                    },
                    follow_redirects=False,
                )
                self.assertEqual(r_null_origin.status_code, 403)

                # 6) 合法同源提交成功签发 code 并 302 跳转
                r_ok = client.post(
                    "/authorize/approve",
                    data={**auth_params, "csrf_token": csrf_tok},
                    headers={"Origin": self.PUBLIC_BASE_A},
                    follow_redirects=False,
                )
                self.assertEqual(r_ok.status_code, 302, r_ok.text)
                loc = r_ok.headers.get("location", "")
                self.assertTrue(loc.startswith(f"{self.ALLOWED_URI}?"))
                q = parse_qs(urlsplit(loc).query)
                self.assertIn("code", q)
                self.assertEqual(q.get("state"), ["st-consent"])

                # 7) 同一 csrf_token 重放必须 403
                r_replay = client.post(
                    "/authorize/approve",
                    data={**auth_params, "csrf_token": csrf_tok},
                    headers={"Origin": self.PUBLIC_BASE_A},
                    follow_redirects=False,
                )
                self.assertEqual(r_replay.status_code, 403)

                # 8) GET /authorize 含重复 query 参数时必须去重规范化，确保展示值与最终签发值 100% 一致
                r_dup_consent = client.get(
                    "/authorize",
                    params=[
                        ("response_type", "code"),
                        ("client_id", cid),
                        ("redirect_uri", self.ALLOWED_URI),
                        ("scope", "gateway"),
                        ("state", "first-stale-state"),
                        ("state", "final-winner-state"),
                        ("code_challenge", challenge),
                        ("code_challenge_method", "S256"),
                    ],
                    follow_redirects=False,
                )
                self.assertEqual(r_dup_consent.status_code, 200)
                self.assertNotIn("first-stale-state", r_dup_consent.text)
                self.assertIn("final-winner-state", r_dup_consent.text)
                dup_csrf = _extract_csrf(r_dup_consent.text)
                r_dup_ok = client.post(
                    "/authorize/approve",
                    data={
                        **auth_params,
                        "state": "final-winner-state",
                        "csrf_token": dup_csrf,
                    },
                    headers={"Origin": self.PUBLIC_BASE_A},
                    follow_redirects=False,
                )
                self.assertEqual(r_dup_ok.status_code, 302, r_dup_ok.text)
                dup_q = parse_qs(urlsplit(r_dup_ok.headers.get("location", "")).query)
                self.assertEqual(dup_q.get("state"), ["final-winner-state"])

    # ------------------------------------------------------------------
    # 4. 流式请求体上限中间件（64KB / 10MB）与 chunked 413（无 Content-Length）
    # ------------------------------------------------------------------
    async def test_request_body_limit_middleware_streaming_and_content_length(self) -> None:
        async def _echo_app(scope, receive, send):
            total = 0
            while True:
                msg = await receive()
                if msg.get("type") == "http.request":
                    total += len(msg.get("body", b""))
                    if not msg.get("more_body", False):
                        break
            resp = JSONResponse({"ok": True, "bytes": total})
            await resp(scope, receive, send)

        mw = RequestBodyLimitMiddleware(
            _echo_app,
            prefix="/gpt",
            auth_max_bytes=128,
            mcp_max_bytes=512,
        )

        async def _call_chunked(path: str, chunks: list[bytes]) -> int:
            idx = 0
            status_holder = {"status": 0}

            async def _receive():
                nonlocal idx
                if idx < len(chunks):
                    body = chunks[idx]
                    idx += 1
                    return {
                        "type": "http.request",
                        "body": body,
                        "more_body": idx < len(chunks),
                    }
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(msg):
                if msg.get("type") == "http.response.start":
                    status_holder["status"] = int(msg["status"])

            scope = {
                "type": "http",
                "method": "POST",
                "path": path,
                "headers": [],  # 无 Content-Length，模拟 chunked 流式传输
            }
            await mw(scope, _receive, _send)
            return status_holder["status"]

        # /register 与 /gpt/token 超 128B 立即 413，未超放行 200
        self.assertEqual(await _call_chunked("/register", [b"a" * 64, b"b" * 64]), 200)
        self.assertEqual(await _call_chunked("/register", [b"a" * 64, b"b" * 65]), 413)
        self.assertEqual(await _call_chunked("/gpt/token", [b"x" * 100, b"y" * 30]), 413)

        # /mcp 与 /gpt/mcp 适用更高上限（512B）：200B 放行，600B 立即 413
        self.assertEqual(await _call_chunked("/mcp", [b"m" * 200]), 200)
        self.assertEqual(await _call_chunked("/gpt/mcp", [b"m" * 300, b"n" * 300]), 413)

    # ------------------------------------------------------------------
    # 5. POST /register 与 POST /token 滑动窗口 IP 限流
    # ------------------------------------------------------------------
    def test_register_and_token_rate_limiting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_A,
                project_root=root,
                data_dir=root / "data",
                login_password="pw-rl",
            )
            app = build_app(cfg)
            with TestClient(
                app,
                base_url=self.PUBLIC_BASE_A,
                client=("198.51.100.7", 52000),
            ) as client:
                # POST /register：默认 10 次失败/小时/IP，第 11 次必须返回 429 + Retry-After（合法 2xx 不计入失败）
                for i in range(10):
                    r = client.post(
                        "/register",
                        json={
                            "client_name": f"rl-{i}",
                            "redirect_uris": ["https://evil.example.com/cb"],
                            "grant_types": ["authorization_code"],
                            "response_types": ["code"],
                            "token_endpoint_auth_method": "none",
                        },
                    )
                    self.assertNotEqual(r.status_code, 429, f"第 {i + 1} 次不应被限流")
                    self.assertGreaterEqual(r.status_code, 400)
                r_11 = client.post(
                    "/register",
                    json={
                        "client_name": "rl-overflow",
                        "redirect_uris": ["https://evil.example.com/cb"],
                        "grant_types": ["authorization_code"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                self.assertEqual(r_11.status_code, 429)
                self.assertTrue(int(r_11.headers.get("retry-after", "0")) > 0)

                # POST /token：默认 60 次/分钟/IP，第 61 次必须返回 429 + Retry-After
                for i in range(60):
                    r_tok = client.post("/token", data={"grant_type": "authorization_code"})
                    self.assertNotEqual(r_tok.status_code, 429, f"第 {i + 1} 次 /token 不应被限流")
                r_tok_61 = client.post("/token", data={"grant_type": "authorization_code"})
                self.assertEqual(r_tok_61.status_code, 429)
                self.assertTrue(int(r_tok_61.headers.get("retry-after", "0")) > 0)


if __name__ == "__main__":
    unittest.main()
