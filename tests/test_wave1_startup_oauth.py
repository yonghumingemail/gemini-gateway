"""Wave 1-2 单元测试：启动期 StateDB 单例复用、默认关闭 legacy 双写、/token 换票单事务化。"""
from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from mcp.server.auth.provider import AuthorizationCode
from mcp.shared.auth import OAuthClientInformationFull

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import gateway_host
import main_v3
from config import GatewayConfig
from oauth_provider import GatewayOAuthProvider
from v3_state import OAuthRepo, StateDB, hash_token


def _make_dual_configs(root: Path) -> tuple[GatewayConfig, GatewayConfig, Path]:
    proj_dir = root / "proj"
    data_a = root / "data"
    data_b = root / "data-gpt"
    proj_dir.mkdir(exist_ok=True)
    data_a.mkdir(exist_ok=True)
    data_b.mkdir(exist_ok=True)
    projects_file = root / "projects.json"
    cfg_a = GatewayConfig(
        public_base_url="http://127.0.0.1:8787",
        project_root=proj_dir,
        data_dir=data_a,
        login_password="test-password",
    )
    cfg_b = GatewayConfig(
        public_base_url="http://127.0.0.1:8787/gpt",
        project_root=proj_dir,
        data_dir=data_b,
        login_password="test-password",
    )
    return cfg_a, cfg_b, projects_file


class TestStartupStateDBSingletonReuse(unittest.TestCase):
    """验证启动期 StateDB 单例复用与关闭所有权无泄漏。"""

    def test_main_v3_opens_state_db_only_once_and_hands_off_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_a, cfg_b, _ = _make_dual_configs(Path(td))
            created_dbs: list[StateDB] = []
            orig_init = StateDB.__init__

            def _counting_init(self_db: StateDB, *args, **kwargs):
                orig_init(self_db, *args, **kwargs)
                created_dbs.append(self_db)

            captured_apps = []

            class _FakeServer:
                def __init__(self, uv_config):
                    self.config = uv_config
                    self.should_exit = False

                def run(self):
                    captured_apps.append(self.config.app)

            with (
                mock.patch.object(StateDB, "__init__", _counting_init),
                mock.patch.object(main_v3, "_acquire_single_instance_mutex", return_value=None),
                mock.patch.object(main_v3, "startup_native_status", return_value="rust_native") as native,
                mock.patch.object(
                    main_v3, "load_v3_configs", return_value=(cfg_a, cfg_b)
                ),
                mock.patch.object(main_v3.uvicorn, "Server", _FakeServer),
            ):
                main_v3.main([])

            native.assert_called_once_with()
            self.assertEqual(len(created_dbs), 1, "启动期应仅创建一次 StateDB，避免重复开库")
            self.assertEqual(len(captured_apps), 1)
            app = captured_apps[0]
            try:
                self.assertEqual(app.state.native_status, "rust_native")
                self.assertEqual(app.state.app_a.state.native_status, "rust_native")
                self.assertEqual(app.state.app_b.state.native_status, "rust_native")
                self.assertIs(app.state.state_db, created_dbs[0])
                self.assertFalse(created_dbs[0]._closed)
            finally:
                app.state.close_v3_resources()
            # 宿主退出后，close_v3_resources 应将其关闭
            self.assertTrue(created_dbs[0]._closed)

    def test_build_v3_host_app_injected_state_db_ownership_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_a, cfg_b, projects_file = _make_dual_configs(Path(td))
            ext_db = StateDB(data_dir=cfg_a.data_dir)
            try:
                # 默认不接管外部注入的 StateDB
                app_borrowed = gateway_host.build_v3_host_app(
                    cfg_a, cfg_b, projects_file=projects_file, state_db=ext_db
                )
                self.assertIs(app_borrowed.state.state_db, ext_db)
                app_borrowed.state.close_v3_resources()
                self.assertFalse(ext_db._closed, "外部自管 StateDB 不应被宿主越权关闭")

                # 显式移交所有权时，宿主退出应关闭 StateDB
                app_owned = gateway_host.build_v3_host_app(
                    cfg_a,
                    cfg_b,
                    projects_file=projects_file,
                    state_db=ext_db,
                    owns_state_db=True,
                )
                app_owned.state.close_v3_resources()
                self.assertTrue(ext_db._closed)
            finally:
                ext_db.close()


class TestOAuthZeroPlaintextLegacyRetired(unittest.TestCase):
    """验证 Wave 4 已彻底退役旧 JSON 明文写透。"""

    def test_never_writes_legacy_plaintext_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_a, cfg_b, projects_file = _make_dual_configs(Path(td))
            self.assertFalse(hasattr(gateway_host, "_resolve_oauth_write_through_legacy"))
            with mock.patch.dict(os.environ, {"GATEWAY_OAUTH_WRITE_THROUGH_LEGACY": "1"}):
                host = gateway_host.build_v3_host_app(
                    cfg_a, cfg_b, projects_file=projects_file
                )
                try:
                    host.state.oauth_repo_a.issue_token("cli_def", ["gateway"], None)
                    self.assertFalse((cfg_a.data_dir / "tokens.json").exists())
                finally:
                    host.state.close_v3_resources()


class TestSingleTransactionTokenExchange(unittest.TestCase):
    """验证 /token 换票单事务化、并发一次性消费、错误回滚与撤销代次保护。"""

    def _make_auth_code(
        self,
        *,
        code: str = "auth-code-1",
        client_id: str = "client-a",
        expires_at: int | None = None,
        scopes: list[str] | None = None,
        resource: str | None = "http://127.0.0.1:8787",
    ) -> AuthorizationCode:
        return AuthorizationCode(
            code=code,
            scopes=scopes if scopes is not None else ["mcp:read"],
            expires_at=expires_at if expires_at is not None else int(time.time()) + 60,
            client_id=client_id,
            code_challenge="challenge-123",
            redirect_uri="http://127.0.0.1:8787/cb",
            redirect_uri_provided_explicitly=True,
            resource=resource,
            subject=client_id,
        )

    def _make_client(self, client_id: str = "client-a") -> OAuthClientInformationFull:
        return OAuthClientInformationFull(
            client_id=client_id,
            redirect_uris=["http://127.0.0.1:8787/cb"],
            token_endpoint_auth_method="none",
        )

    def test_provider_exchange_uses_single_to_thread_and_single_db_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_a, _, _ = _make_dual_configs(Path(td))
            db = StateDB(data_dir=cfg_a.data_dir)
            try:
                repo = OAuthRepo(db, channel_id="gemini")
                provider = GatewayOAuthProvider(cfg_a, repo)  # type: ignore[arg-type]
                client = self._make_client("client-a")
                auth_code = self._make_auth_code(code="code-single-tx", client_id="client-a")
                repo.save_auth_code(auth_code)

                to_thread_calls = 0
                orig_to_thread = asyncio.to_thread

                async def _counting_to_thread(fn, *args, **kwargs):
                    nonlocal to_thread_calls
                    to_thread_calls += 1
                    return await orig_to_thread(fn, *args, **kwargs)

                submit_calls = 0
                orig_submit = db._submit_write

                def _counting_submit(fn, *args, **kwargs):
                    nonlocal submit_calls
                    submit_calls += 1
                    return orig_submit(fn, *args, **kwargs)

                with (
                    mock.patch("oauth_provider.asyncio.to_thread", side_effect=_counting_to_thread),
                    mock.patch.object(db, "_submit_write", side_effect=_counting_submit),
                ):
                    oauth_token = asyncio.run(
                        provider.exchange_authorization_code(client, auth_code)
                    )

                self.assertEqual(to_thread_calls, 1, "换票应仅执行 1 次 asyncio.to_thread")
                self.assertEqual(submit_calls, 1, "access + refresh 应合并为 1 次 StateDB 写事务")
                self.assertTrue(oauth_token.access_token)
                self.assertTrue(oauth_token.refresh_token)

                # access token 在内存缓存与 SQLite 均可见且零明文
                loaded_access = repo.load_access_token(oauth_token.access_token)
                self.assertIsNotNone(loaded_access)
                self.assertEqual(loaded_access.client_id, "client-a")
                loaded_refresh = repo.load_refresh(oauth_token.refresh_token)
                self.assertIsNotNone(loaded_refresh)
                self.assertEqual(loaded_refresh.client_id, "client-a")
                self.assertIsNone(
                    db.get_oauth_token("gemini", oauth_token.access_token, token_type="access")
                )
                self.assertIsNotNone(
                    db.get_oauth_token(
                        "gemini", hash_token(oauth_token.access_token), token_type="access"
                    )
                )
                self.assertIsNotNone(
                    db.get_oauth_token(
                        "gemini", hash_token(oauth_token.refresh_token), token_type="refresh"
                    )
                )
            finally:
                db.close()

    def test_single_use_and_client_mismatch_and_expired_and_concurrent_race(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_a, _, _ = _make_dual_configs(Path(td))
            db = StateDB(data_dir=cfg_a.data_dir)
            try:
                repo = OAuthRepo(db, channel_id="gemini")

                # 1) 错误 client_id 拒绝且不消耗原授权码
                code1 = self._make_auth_code(code="code-client-check", client_id="client-a")
                repo.save_auth_code(code1)
                with self.assertRaises(ValueError):
                    repo.exchange_authorization_code("code-client-check", "client-evil")
                # 合法客户端仍可成功换票
                acc, ref = repo.exchange_authorization_code("code-client-check", "client-a")
                self.assertTrue(acc.token and ref.token)
                # 第二次重复消费必须失败
                with self.assertRaises(ValueError):
                    repo.exchange_authorization_code("code-client-check", "client-a")

                # 2) 过期授权码拒绝
                expired = self._make_auth_code(
                    code="code-expired", client_id="client-a", expires_at=int(time.time()) - 5
                )
                repo.save_auth_code(expired)
                with self.assertRaises(ValueError):
                    repo.exchange_authorization_code("code-expired", "client-a")

                # 3) 多线程并发抢换同一授权码：仅允许 1 次成功
                race_code = self._make_auth_code(code="code-race", client_id="client-a")
                repo.save_auth_code(race_code)

                def _try_exchange(_idx: int) -> bool:
                    try:
                        repo.exchange_authorization_code("code-race", "client-a")
                        return True
                    except ValueError:
                        return False

                with ThreadPoolExecutor(max_workers=6) as pool:
                    results = list(pool.map(_try_exchange, range(6)))
                self.assertEqual(sum(results), 1, "并发抢换同一授权码只允许恰好 1 个成功")
            finally:
                db.close()

    def test_transaction_rollback_on_second_insert_failure(self) -> None:
        """若事务内写入 refresh token 失败，access token 必须同步回滚且不污染内存缓存。"""
        with tempfile.TemporaryDirectory() as td:
            cfg_a, _, _ = _make_dual_configs(Path(td))
            db = StateDB(data_dir=cfg_a.data_dir)
            try:
                repo = OAuthRepo(db, channel_id="gemini")
                code = self._make_auth_code(code="code-rollback", client_id="client-a")
                repo.save_auth_code(code)

                # 在写入线程里对底层连接包一层代理：第 2 条 INSERT INTO oauth_tokens 触发故障
                class _FailingSecondInsertConn:
                    def __init__(self, real_conn: sqlite3.Connection) -> None:
                        self._real = real_conn
                        self._insert_count = 0

                    @property
                    def in_transaction(self) -> bool:
                        return self._real.in_transaction

                    def execute(self, sql: str, params=()):
                        if "INSERT INTO oauth_tokens" in sql:
                            self._insert_count += 1
                            if self._insert_count == 2:
                                raise sqlite3.OperationalError("simulated refresh insert failure")
                        return self._real.execute(sql, params) if params else self._real.execute(sql)

                orig_get_writer = db._get_writer_conn
                with mock.patch.object(
                    db,
                    "_get_writer_conn",
                    side_effect=lambda: _FailingSecondInsertConn(orig_get_writer()),
                ):
                    with self.assertRaises(sqlite3.OperationalError):
                        repo.exchange_authorization_code("code-rollback", "client-a")

                # 数据库应 0 条记录（access token 已被 ROLLBACK）
                active = db.list_active_oauth_tokens("gemini")
                self.assertEqual(active, [], "事务回滚后不应残留 access token")
                # 内存缓存也不应被污染
                self.assertEqual(len(repo._access_cache), 0)
                # 授权码已消费，不可重放
                with self.assertRaises(ValueError):
                    repo.exchange_authorization_code("code-rollback", "client-a")
            finally:
                db.close()

    def test_concurrent_revoke_generation_prevents_stale_cache_write(self) -> None:
        """换票写库期间若发生客户端级撤销，_revoke_gen 应阻止旧票写入内存缓存。"""
        with tempfile.TemporaryDirectory() as td:
            cfg_a, _, _ = _make_dual_configs(Path(td))
            db = StateDB(data_dir=cfg_a.data_dir)
            try:
                repo = OAuthRepo(db, channel_id="gemini")
                code = self._make_auth_code(code="code-rev-gen", client_id="client-a")
                repo.save_auth_code(code)

                orig_submit = db._submit_write

                def _submit_and_bump_revoke(fn, *args, **kwargs):
                    res = orig_submit(fn, *args, **kwargs)
                    # 模拟换票事务提交后、回填 _access_cache 前发生了并发撤销
                    with repo._lock:
                        repo._revoke_gen["client-a"] = repo._revoke_gen.get("client-a", 0) + 1
                    return res

                with mock.patch.object(db, "_submit_write", side_effect=_submit_and_bump_revoke):
                    with self.assertRaises(ValueError):
                        repo.exchange_authorization_code("code-rev-gen", "client-a")

                self.assertEqual(
                    len(repo._access_cache),
                    0,
                    "并发撤销代次递增后，不应将新签发令牌写入 _access_cache",
                )
                self.assertEqual(db.list_active_oauth_tokens("gemini"), [])
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
