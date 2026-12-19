"""Subagent E 回归单测：OAuth 2.1 契约、认证边界、原子限流与 lifespan / 413 加固。"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from mcp.server.auth.provider import (
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import admin
from config import GatewayConfig, SESSION_COOKIE_NAME, session_token
from gateway_host import (
    RequestBodyLimitMiddleware,
    _RequestBodyTooLargeError,
    build_v3_host_app,
)
from login_throttle import LoginThrottle
from oauth_provider import GatewayOAuthProvider
import server


class _FakeOAuthStore:
    """最小内存 OAuth store，便于隔离测试 GatewayOAuthProvider 契约。"""

    def __init__(self, *, exchange_error: Exception | None = None) -> None:
        self.saved_codes: dict[str, AuthorizationCode] = {}
        self.exchange_error = exchange_error

    def save_auth_code(self, auth_code: AuthorizationCode) -> None:
        self.saved_codes[auth_code.code] = auth_code

    def exchange_authorization_code(self, code, client_id, scopes, resource):
        if self.exchange_error is not None:
            raise self.exchange_error
        return SimpleNamespace(token="acc-1"), SimpleNamespace(token="ref-1")

    def issue_token(self, client_id, scopes, resource):
        return SimpleNamespace(token="acc-refreshed")


class TestAuthCompareDigestUtf8(unittest.TestCase):
    """M2-P1-01: 非 ASCII 输入与空 expected 不得触发 500 或绕过登录限流。"""

    def test_login_gate_and_admin_is_authorized_handle_non_ascii_and_empty_expected(self) -> None:
        async def _dummy_app(scope, receive, send):
            return None

        gate = server.LoginGate(_dummy_app, expected_token="valid-secret-token", cookie_name="gw_auth")
        scope_non_ascii = {
            "type": "http",
            "headers": [(b"cookie", "gw_auth=中文令牌🔥".encode("utf-8").decode("latin-1").encode("latin-1"))],
        }
        self.assertFalse(gate._has_valid_cookie(scope_non_ascii))

        gate_empty = server.LoginGate(_dummy_app, expected_token="", cookie_name="gw_auth")
        self.assertFalse(gate_empty._has_valid_cookie({"type": "http", "headers": []}))
        self.assertFalse(
            gate_empty._has_valid_cookie({"type": "http", "headers": [(b"cookie", b"gw_auth=")]})
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=root,
                data_dir=root / "data",
                login_password="secret-password",
            )
            fake_req = SimpleNamespace(cookies={cfg.session_cookie: "非ASCII口令🚀"})
            self.assertFalse(admin.is_authorized(fake_req, cfg))  # type: ignore[arg-type]

            with mock.patch.object(admin, "session_token", return_value=""):
                fake_req_empty = SimpleNamespace(cookies={cfg.session_cookie: ""})
                self.assertFalse(admin.is_authorized(fake_req_empty, cfg))  # type: ignore[arg-type]

    def test_login_post_non_ascii_password_returns_401_and_triggers_throttle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=root,
                data_dir=root / "data",
                login_password="correct-ascii-password",
            )
            app = server.build_app(cfg)
            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("203.0.113.77", 54000),
                    headers={"Origin": "http://127.0.0.1:8787", "Sec-Fetch-Site": "same-origin"},
            ) as client:
                for i in range(5):
                    resp = client.post(
                        "/authorize",
                        data={"password": f"错误口令🔥-{i}", "next": "/admin"},
                        follow_redirects=False,
                    )
                    self.assertEqual(resp.status_code, 401, f"第 {i + 1} 次应返回 401 而非 500")
                resp_6 = client.post(
                    "/authorize",
                    data={"password": "错误口令🔥-6", "next": "/admin"},
                    follow_redirects=False,
                )
                self.assertEqual(resp_6.status_code, 429)
                self.assertTrue(int(resp_6.headers.get("retry-after", "0")) > 0)


class TestOAuthProviderHardening(unittest.IsolatedAsyncioTestCase):
    """M2-P1-02 / M2-P1-03 / M2-P1-05 / M2-P2-01 回归测试。"""

    def _make_provider(self, *, exchange_error: Exception | None = None) -> tuple[GatewayOAuthProvider, _FakeOAuthStore]:
        cfg = GatewayConfig(
            public_base_url="https://demo.ts.net",
            project_root=Path("."),
            data_dir=Path("."),
            login_password="pw",
        )
        store = _FakeOAuthStore(exchange_error=exchange_error)
        provider = GatewayOAuthProvider(
            cfg,
            store,
            allowed_redirect_hosts=("gemini.google.com", "127.0.0.1"),
        )
        return provider, store

    def test_is_allowed_redirect_uri_rejects_malformed_and_dangerous_uris(self) -> None:
        provider, _ = self._make_provider()
        bad_cases = [
            "https://gemini.google.com\\evil.com/cb",
            "https://gemini.google.com/cb\r\nX-Injected: 1",
            "https://gemini.google.com/cb\x00",
            "https://gemini.google.com/cb\x7f",
            "https://gemini.google.com:99999/cb",
            "https://gemini.google.com:notaport/cb",
            "https://[::1/cb",
            "https://user:pass@" "gemini.google.com/cb",
            "https://user@" "gemini.google.com/cb",
            "https://@gemini.google.com/cb",
            "https://gemini.google.com/cb#fragment",
            "https://gemini.google.com/cb#",
        ]
        for uri in bad_cases:
            ok, reason = provider.is_allowed_redirect_uri(uri)
            self.assertFalse(ok, f"应拒绝非法 redirect_uri: {uri!r}")
            self.assertTrue(reason)

        ok_https, _ = provider.is_allowed_redirect_uri("https://gemini.google.com/cb?foo=1")
        self.assertTrue(ok_https)
        ok_loop, _ = provider.is_allowed_redirect_uri("http://127.0.0.1:8787/cb")
        self.assertTrue(ok_loop)

    async def test_authorize_mismatch_raises_authorize_error(self) -> None:
        provider, _ = self._make_provider()
        client = OAuthClientInformationFull(
            client_id="cid-1",
            redirect_uris=[AnyUrl("https://gemini.google.com/cb")],
            token_endpoint_auth_method="none",
        )
        params = AuthorizationParams(
            state="st1",
            scopes=["gateway"],
            code_challenge="chal",
            redirect_uri=AnyUrl("https://gemini.google.com/other"),
            redirect_uri_provided_explicitly=True,
        )
        with self.assertRaises(AuthorizeError) as ctx:
            await provider.authorize(client, params)
        self.assertEqual(ctx.exception.error, "invalid_request")

    async def test_authorize_empty_scopes_fallback_and_existing_query_preservation(self) -> None:
        provider, store = self._make_provider()
        cb_with_query = "https://gemini.google.com/cb?tenant=alpha&mode=fast"
        client_default = OAuthClientInformationFull(
            client_id="cid-default",
            redirect_uris=[AnyUrl(cb_with_query)],
            token_endpoint_auth_method="none",
            scope=None,
        )
        params = AuthorizationParams(
            state="st&1=2",
            scopes=[],
            code_challenge="chal",
            redirect_uri=AnyUrl(cb_with_query),
            redirect_uri_provided_explicitly=True,
        )
        redirect_url = await provider.authorize(client_default, params)
        parsed = urlsplit(redirect_url)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "gemini.google.com")
        self.assertEqual(parsed.path, "/cb")
        qs = parse_qs(parsed.query)
        self.assertEqual(qs.get("tenant"), ["alpha"])
        self.assertEqual(qs.get("mode"), ["fast"])
        self.assertEqual(qs.get("state"), ["st&1=2"])
        code = qs["code"][0]
        self.assertEqual(store.saved_codes[code].scopes, ["gateway"])

        # 客户端显式声明 scope 时，空 params.scopes 回退到 client.scope
        client_custom = OAuthClientInformationFull(
            client_id="cid-custom",
            redirect_uris=[AnyUrl("https://gemini.google.com/cb")],
            token_endpoint_auth_method="none",
            scope="gateway read",
        )
        params2 = AuthorizationParams(
            state=None,
            scopes=None,
            code_challenge="chal",
            redirect_uri=AnyUrl("https://gemini.google.com/cb"),
            redirect_uri_provided_explicitly=True,
        )
        redirect_url2 = await provider.authorize(client_custom, params2)
        qs2 = parse_qs(urlsplit(redirect_url2).query)
        self.assertNotIn("state", qs2)
        code2 = qs2["code"][0]
        self.assertEqual(store.saved_codes[code2].scopes, ["gateway", "read"])

    async def test_exchange_errors_raise_oauth_token_error(self) -> None:
        provider, _ = self._make_provider(exchange_error=ValueError("authorization_code 已被消费"))
        client = OAuthClientInformationFull(
            client_id="cid-1",
            redirect_uris=[AnyUrl("https://gemini.google.com/cb")],
            token_endpoint_auth_method="none",
        )
        expired_code = AuthorizationCode(
            code="c-exp",
            scopes=["gateway"],
            expires_at=int(time.time()) - 10,
            client_id="cid-1",
            code_challenge="chal",
            redirect_uri=AnyUrl("https://gemini.google.com/cb"),
            redirect_uri_provided_explicitly=True,
        )
        with self.assertRaises(TokenError) as ctx_exp:
            await provider.exchange_authorization_code(client, expired_code)
        self.assertEqual(ctx_exp.exception.error, "invalid_grant")

        valid_code = AuthorizationCode(
            code="c-replayed",
            scopes=["gateway"],
            expires_at=int(time.time()) + 60,
            client_id="cid-1",
            code_challenge="chal",
            redirect_uri=AnyUrl("https://gemini.google.com/cb"),
            redirect_uri_provided_explicitly=True,
        )
        with self.assertRaises(TokenError) as ctx_store:
            await provider.exchange_authorization_code(client, valid_code)
        self.assertEqual(ctx_store.exception.error, "invalid_grant")

        expired_refresh = RefreshToken(
            token="r-exp",
            client_id="cid-1",
            scopes=["gateway"],
            expires_at=int(time.time()) - 10,
        )
        with self.assertRaises(TokenError) as ctx_ref_exp:
            await provider.exchange_refresh_token(client, expired_refresh, ["gateway"])
        self.assertEqual(ctx_ref_exp.exception.error, "invalid_grant")

        valid_refresh = RefreshToken(
            token="r-ok",
            client_id="cid-1",
            scopes=["gateway"],
            expires_at=int(time.time()) + 3600,
        )
        with self.assertRaises(TokenError) as ctx_scope:
            await provider.exchange_refresh_token(client, valid_refresh, ["gateway", "admin"])
        self.assertEqual(ctx_scope.exception.error, "invalid_scope")


class TestAtomicThrottleAndRegisterRateLimit(unittest.TestCase):
    """M2-P1-04 / M2-P2-06: 单锁原子 check_and_record 与 /register 201 限流。"""

    def test_check_and_record_is_strictly_atomic_under_concurrency(self) -> None:
        throttle = LoginThrottle(max_failures=10, window_s=3600.0)
        barrier = threading.Barrier(24)
        results: list[float] = []
        res_lock = threading.Lock()

        def _worker() -> None:
            barrier.wait(timeout=5.0)
            wait = throttle.check_and_record("198.51.100.99")
            with res_lock:
                results.append(wait)

        threads = [threading.Thread(target=_worker) for _ in range(24)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
            self.assertFalse(t.is_alive())

        allowed = [w for w in results if w == 0.0]
        blocked = [w for w in results if w > 0.0]
        self.assertEqual(len(allowed), 10)
        self.assertEqual(len(blocked), 14)

    def test_loopback_register_and_failed_token_posts_are_throttled(self) -> None:
        # 回环也可能是代理转发的公网请求；注册按请求计，换票只计失败。
        async def endpoint(request: Request) -> JSONResponse:
            return JSONResponse({}, status_code=400 if request.query_params.get("invalid") else 200)

        for address in ("127.0.0.1", "::1"):
            with self.subTest(client=address):
                routes = [Route(path, endpoint, methods=["POST"]) for path in ("/register", "/token")]
                app = server.OAuthRateLimitMiddleware(Starlette(routes=routes), register_max=1, token_max=1)
                with TestClient(app, client=(address, 50000)) as client:
                    self.assertEqual(client.post("/register").status_code, 200)
                    self.assertEqual(client.post("/register").status_code, 429)
                    self.assertEqual(client.post("/token").status_code, 200)
                    self.assertEqual(client.post("/token?invalid=1").status_code, 400)
                    blocked = client.post("/token")
                    self.assertEqual(blocked.status_code, 429)
                    self.assertGreater(int(blocked.headers["retry-after"]), 0)

    def test_register_successful_201_requests_cannot_bypass_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = GatewayConfig(
                public_base_url="https://demo.ts.net",
                project_root=root,
                data_dir=root / "data",
                login_password="pw-rl",
            )
            app = server.build_app(cfg)
            with TestClient(
                app,
                base_url="https://demo.ts.net",
                client=("198.51.100.88", 52100),
            ) as client:
                for i in range(10):
                    r = client.post(
                        "/register",
                        json={
                            "client_name": f"valid-client-{i}",
                            "redirect_uris": ["https://gemini.google.com/cb"],
                            "grant_types": ["authorization_code", "refresh_token"],
                            "response_types": ["code"],
                            "token_endpoint_auth_method": "none",
                        },
                    )
                    self.assertIn(r.status_code, (200, 201), f"第 {i + 1} 次合法注册失败: {r.text}")
                r_11 = client.post(
                    "/register",
                    json={
                        "client_name": "valid-client-11",
                        "redirect_uris": ["https://gemini.google.com/cb"],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                self.assertEqual(r_11.status_code, 429, r_11.text)
                self.assertTrue(int(r_11.headers.get("retry-after", "0")) > 0)


class TestLifespanAndRequestBodyLimitHardening(unittest.IsolatedAsyncioTestCase):
    """M1 P2-2 / M2-P2-08 / M1 P1-1: lifespan 停机必达资源清理 + Starlette 500 拦截为 413。"""

    async def test_request_body_limit_intercepts_starlette_500_into_413_json(self) -> None:
        async def _upload(request: Request) -> JSONResponse:
            body = await request.body()
            return JSONResponse({"ok": True, "len": len(body)})

        inner_app = Starlette(routes=[Route("/register", _upload, methods=["POST"])])
        mw = RequestBodyLimitMiddleware(inner_app, prefix="/gpt", auth_max_bytes=64, mcp_max_bytes=256)

        sent_messages: list[dict] = []
        chunks = [b"a" * 40, b"b" * 40]
        idx = 0

        async def _receive():
            nonlocal idx
            if idx < len(chunks):
                chunk = chunks[idx]
                idx += 1
                return {"type": "http.request", "body": chunk, "more_body": idx < len(chunks)}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg):
            sent_messages.append(msg)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/register",
            "raw_path": b"/register",
            "query_string": b"",
            "headers": [],
            "client": ("203.0.113.10", 50000),
            "server": ("127.0.0.1", 8787),
        }
        await mw(scope, _receive, _send)

        starts = [m for m in sent_messages if m.get("type") == "http.response.start"]
        self.assertEqual(len(starts), 1)
        self.assertEqual(starts[0]["status"], 413)
        body = b"".join(m.get("body", b"") for m in sent_messages if m.get("type") == "http.response.body")
        payload = json.loads(body.decode("utf-8"))
        self.assertFalse(payload["ok"])

    async def test_request_body_limit_reraises_if_headers_already_sent(self) -> None:
        async def _streaming_app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            while True:
                msg = await receive()
                if not msg.get("more_body", False):
                    break

        mw = RequestBodyLimitMiddleware(_streaming_app, auth_max_bytes=16, mcp_max_bytes=16)
        chunks = [b"x" * 10, b"y" * 10]
        idx = 0

        async def _receive():
            nonlocal idx
            if idx < len(chunks):
                chunk = chunks[idx]
                idx += 1
                return {"type": "http.request", "body": chunk, "more_body": idx < len(chunks)}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg):
            return None

        scope = {"type": "http", "method": "POST", "path": "/register", "headers": []}
        with self.assertRaises(_RequestBodyTooLargeError):
            await mw(scope, _receive, _send)

    async def test_gateway_host_lifespan_closes_resources_when_probe_start_or_stop_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_a = base / "data"
            data_b = base / "data-gpt"
            proj.mkdir()
            data_a.mkdir()
            data_b.mkdir()
            cfg_a = GatewayConfig(
                public_base_url="https://demo.ts.net",
                project_root=proj,
                data_dir=data_a,
                login_password="pw",
            )
            cfg_b = GatewayConfig(
                public_base_url="https://demo.ts.net/gpt",
                project_root=proj,
                data_dir=data_b,
                login_password="pw",
            )

            # 1) start() 异常时，finally 仍必须执行 _close_v3_resources（关闭 state_db）
            host_app1 = build_v3_host_app(cfg_a, cfg_b)
            with mock.patch.object(
                host_app1.state.loop_lag_probe, "start", side_effect=RuntimeError("boom-start")
            ):
                with self.assertRaises(RuntimeError):
                    async with host_app1.router.lifespan_context(host_app1):
                        pass
            self.assertTrue(getattr(host_app1.state.state_db, "_closed", False))

            # 2) stop() 异常时，finally 仍必须隔离异常并执行 _close_v3_resources（关闭 state_db）
            host_app2 = build_v3_host_app(cfg_a, cfg_b)
            with mock.patch.object(
                host_app2.state.loop_lag_probe,
                "stop",
                new=mock.AsyncMock(side_effect=RuntimeError("boom-stop")),
            ):
                async with host_app2.router.lifespan_context(host_app2):
                    pass
            self.assertTrue(getattr(host_app2.state.state_db, "_closed", False))

    async def test_server_lifespan_closes_resources_when_probe_stop_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=root,
                data_dir=root / "data",
                login_password="pw",
            )
            app = server.build_app(cfg)
            with mock.patch.object(
                app.state.loop_lag_probe,
                "stop",
                new=mock.AsyncMock(side_effect=RuntimeError("probe-stop-boom")),
            ):
                async with app.router.lifespan_context(app):
                    db = app.state.state_db
                    self.assertIsNotNone(db)
            self.assertTrue(getattr(db, "_closed", False))

    async def test_gateway_host_lifespan_closes_resources_once_on_cancelled_error(self) -> None:
        from gateway_host import build_v3_host_app

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj_a = root / "proj_a"
            proj_b = root / "proj_b"
            proj_a.mkdir()
            proj_b.mkdir()
            cfg_a = GatewayConfig(
                public_base_url="https://desktop-test.test.ts.net",
                project_root=proj_a,
                data_dir=root / "data_a",
                login_password="pw",
            )
            cfg_b = GatewayConfig(
                public_base_url="https://desktop-test.test.ts.net/gpt",
                project_root=proj_b,
                data_dir=root / "data_b",
                login_password="pw",
            )
            host_app = build_v3_host_app(cfg_a, cfg_b)
            orig_close = host_app.state.state_db.close
            close_calls = 0

            def _counting_close() -> None:
                nonlocal close_calls
                close_calls += 1
                orig_close()

            with mock.patch.object(host_app.state.state_db, "close", side_effect=_counting_close), mock.patch.object(
                host_app.state.loop_lag_probe,
                "stop",
                new=mock.AsyncMock(side_effect=asyncio.CancelledError()),
            ):
                with self.assertRaises(asyncio.CancelledError):
                    async with host_app.router.lifespan_context(host_app):
                        pass
            self.assertEqual(close_calls, 1)
            self.assertTrue(getattr(host_app.state.state_db, "_closed", False))

    async def test_m6_p1_5_provider_exchange_refresh_token_concurrent_revoke_returns_invalid_grant(
        self,
    ) -> None:
        """M6-P1-5 端到端集成：GatewayOAuthProvider 接入 OAuthRepo.exchange_refresh_token，并发吊销返回 invalid_grant 且不签发新 access_token。"""
        from v3_state import OAuthRepo, StateDB

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = StateDB(data_dir=root / "data")
            try:
                repo = OAuthRepo(db, channel_id="gemini")
                cfg = GatewayConfig(
                    public_base_url="https://demo.ts.net",
                    project_root=root,
                    data_dir=root / "data",
                    login_password="pw",
                )
                provider = GatewayOAuthProvider(cfg, repo)
                client = OAuthClientInformationFull(
                    client_id="cid-concurrent",
                    redirect_uris=[AnyUrl("https://gemini.google.com/cb")],
                    token_endpoint_auth_method="none",
                )
                await provider.register_client(client)
                auth_code = AuthorizationCode(
                    code="code-m6-p1-5",
                    scopes=["gateway"],
                    expires_at=int(time.time()) + 60,
                    client_id=client.client_id,
                    code_challenge="chal",
                    redirect_uri=AnyUrl("https://gemini.google.com/cb"),
                    redirect_uri_provided_explicitly=True,
                )
                repo.save_auth_code(auth_code)
                initial_tok = await provider.exchange_authorization_code(client, auth_code)
                self.assertIsNotNone(initial_tok.refresh_token)
                refresh_obj = await provider.load_refresh_token(client, initial_tok.refresh_token)  # type: ignore[arg-type]
                self.assertIsNotNone(refresh_obj)
                assert refresh_obj is not None

                # 1) 正常刷新应成功且保留原 refresh_token（不轮换）
                refreshed = await provider.exchange_refresh_token(client, refresh_obj, ["gateway"])
                self.assertEqual(refreshed.refresh_token, refresh_obj.token)
                self.assertIsNotNone(repo.load_access_token(refreshed.access_token))

                # 2) 模拟刷新事务完成瞬间并发吊销：必须抛出 TokenError(invalid_grant) 且补偿作废新签发 access_token
                orig_exchange = db.exchange_oauth_refresh_token
                issued_hashes: list[str] = []

                def _race_exchange(*args, **kwargs):
                    issued_hashes.append(kwargs["new_access_hash"])
                    res = orig_exchange(*args, **kwargs)
                    # 在 OAuthRepo 更新 _access_cache 前触发并发吊销
                    repo.revoke_token(refresh_obj.token)
                    return res

                with mock.patch.object(db, "exchange_oauth_refresh_token", side_effect=_race_exchange):
                    with self.assertRaises(TokenError) as ctx_race:
                        await provider.exchange_refresh_token(client, refresh_obj, ["gateway"])
                self.assertEqual(ctx_race.exception.error, "invalid_grant")
                self.assertEqual(len(issued_hashes), 1)
                # 补偿吊销生效：新签发的 access_token 在 DB 中已标记 revoked_at，内存缓存中也不存在
                row = db.get_oauth_token("gemini", issued_hashes[0], token_type="access")
                self.assertIsNotNone(row)
                self.assertIsNotNone(row.get("revoked_at"))  # type: ignore[union-attr]
                self.assertEqual(len(repo._access_cache), 0)

                # 3) 已吊销后再次刷新也必须返回 TokenError(invalid_grant)
                with self.assertRaises(TokenError) as ctx_revoked:
                    await provider.exchange_refresh_token(client, refresh_obj, ["gateway"])
                self.assertEqual(ctx_revoked.exception.error, "invalid_grant")
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
