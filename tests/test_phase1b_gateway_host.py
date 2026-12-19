"""Phase 1B-B 单元测试：v3.1 单进程双通道 ASGI 宿主与 5 项公网/安全烟雾门禁。"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import jobs
from admin import save_projects
from config import GatewayConfig, SESSION_COOKIE_NAME, session_token
from gateway_host import ChannelRuntime, _rewrite_scope_path, build_v3_host_app
from main_v3 import load_v3_configs
from v3_state import OAuthRepo, StateDB, hash_token


class Phase1BGatewayHostTests(unittest.TestCase):
    PUBLIC_HOST = "desktop-test.test.ts.net"
    PUBLIC_BASE_A = f"https://{PUBLIC_HOST}"
    PUBLIC_BASE_B = f"https://{PUBLIC_HOST}/gpt"

    def _make_dual_configs(
        self, base: Path
    ) -> tuple[Path, Path, Path, Path, GatewayConfig, GatewayConfig]:
        proj = base / "proj"
        data_a = base / "data"
        data_b = base / "data-gpt"
        projects_file = base / "projects.json"
        proj.mkdir(parents=True, exist_ok=True)
        data_a.mkdir(parents=True, exist_ok=True)
        data_b.mkdir(parents=True, exist_ok=True)
        (proj / "sample.txt").write_text("hello v3 host\n", encoding="utf-8")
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
            login_password="v3-shared-password",
            session_cookie=SESSION_COOKIE_NAME,
            allow_write=True,
            exec_armed=True,
        )
        cfg_b = GatewayConfig(
            public_base_url=self.PUBLIC_BASE_B,
            project_root=proj.resolve(),
            data_dir=data_b,
            login_password="v3-shared-password",
            session_cookie=SESSION_COOKIE_NAME,
            allow_write=True,
            exec_armed=True,
        )
        return proj.resolve(), data_a, data_b, projects_file, cfg_a, cfg_b

    # 门禁 1：RFC 8414 / RFC 9728 双形态元数据全部返回 200 且 issuer / resource 含 /gpt
    def test_gate1_rfc8414_dual_metadata_routes_return_200_with_gpt_issuer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, _, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)

            self.assertIsInstance(host_app.state.channel_a, ChannelRuntime)
            self.assertIsInstance(host_app.state.channel_b, ChannelRuntime)

            with TestClient(
                host_app,
                base_url=self.PUBLIC_BASE_A,
                client=("203.0.113.10", 50000),
            ) as client:
                # 1a) 路径插入式 AS 元数据
                r_as_insert = client.get("/.well-known/oauth-authorization-server/gpt")
                self.assertEqual(r_as_insert.status_code, 200, r_as_insert.text)
                body_as_insert = r_as_insert.json()
                self.assertIn("/gpt", body_as_insert.get("issuer", ""))
                self.assertEqual(body_as_insert["issuer"].rstrip("/"), self.PUBLIC_BASE_B)

                # 1b) 路径前缀式 AS 元数据
                r_as_prefix = client.get("/gpt/.well-known/oauth-authorization-server")
                self.assertEqual(r_as_prefix.status_code, 200, r_as_prefix.text)
                body_as_prefix = r_as_prefix.json()
                self.assertIn("/gpt", body_as_prefix.get("issuer", ""))
                self.assertEqual(body_as_prefix["issuer"].rstrip("/"), self.PUBLIC_BASE_B)

                # 1c) 受保护资源元数据（带 /mcp 子路径后缀）
                r_pr_mcp = client.get("/.well-known/oauth-protected-resource/gpt/mcp")
                self.assertEqual(r_pr_mcp.status_code, 200, r_pr_mcp.text)
                body_pr_mcp = r_pr_mcp.json()
                auth_servers = body_pr_mcp.get("authorization_servers") or []
                self.assertTrue(
                    any("/gpt" in str(s) for s in auth_servers),
                    f"unexpected authorization_servers: {auth_servers}",
                )
                self.assertIn("/gpt", str(body_pr_mcp.get("resource", "")))

                # 1d) 通道 A 元数据不受影响，issuer 不含 /gpt
                r_as_a = client.get("/.well-known/oauth-authorization-server")
                self.assertEqual(r_as_a.status_code, 200, r_as_a.text)
                self.assertEqual(r_as_a.json()["issuer"].rstrip("/"), self.PUBLIC_BASE_A)

    # 门禁 2：/gpt/mcp 带合法 Bearer Token 与公网 Host 头正常通过（不报 421），且同步改写 path 与 raw_path
    def test_gate2_gpt_mcp_bearer_public_host_no_421_and_rewrites_path_and_raw_path(self) -> None:
        # 2a) 直接验证 _rewrite_scope_path 同步改写 path 与 raw_path 且保留原始字段
        orig_scope = {
            "type": "http",
            "method": "POST",
            "path": "/gpt/mcp",
            "raw_path": b"/gpt/mcp",
            "query_string": b"foo=1",
            "scheme": "https",
            "server": (self.PUBLIC_HOST, 443),
            "client": ("198.51.100.22", 44321),
            "headers": [(b"host", self.PUBLIC_HOST.encode("ascii"))],
        }
        rewritten = _rewrite_scope_path(orig_scope, "/mcp")
        self.assertIsNot(rewritten, orig_scope)
        self.assertEqual(rewritten["path"], "/mcp")
        self.assertEqual(rewritten["raw_path"], b"/mcp")
        self.assertEqual(orig_scope["path"], "/gpt/mcp")
        self.assertEqual(orig_scope["raw_path"], b"/gpt/mcp")
        self.assertEqual(rewritten["headers"], orig_scope["headers"])
        self.assertEqual(rewritten["client"], orig_scope["client"])
        self.assertEqual(rewritten["query_string"], orig_scope["query_string"])

        # 2b) 端到端通过真实 app_b + ASGI spy 校验：不报 421，且下游看到的 path/raw_path 同步为 /mcp
        with tempfile.TemporaryDirectory() as td:
            _, _, _, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            token_b = host_app.state.oauth_repo_b.issue_token(
                "chatgpt-client", ["gateway"], self.PUBLIC_BASE_B
            ).token
            observed: list[tuple[str, bytes | None, tuple[str, int] | None]] = []
            real_app_b = host_app.state.channel_b.app

            class _SpyApp:
                def __init__(self, inner):
                    self._inner = inner
                    self.router = inner.router
                    self.state = inner.state

                async def __call__(self, scope, receive, send):
                    if scope.get("type") == "http":
                        observed.append(
                            (scope.get("path", ""), scope.get("raw_path"), scope.get("client"))
                        )
                    await self._inner(scope, receive, send)

            host_app.state.channel_b.app = _SpyApp(real_app_b)

            with TestClient(
                host_app,
                base_url=self.PUBLIC_BASE_A,
                client=("198.51.100.22", 44321),
            ) as client:
                resp = client.post(
                    "/gpt/mcp",
                    headers={
                        "Host": self.PUBLIC_HOST,
                        "Authorization": f"Bearer {token_b}",
                        "Accept": "application/json, text/event-stream",
                        "Content-Type": "application/json",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/list",
                        "params": {},
                    },
                )
                self.assertNotEqual(resp.status_code, 421, resp.text)
                self.assertEqual(resp.status_code, 200, resp.text)
                self.assertIn("list_projects", resp.text)

            self.assertTrue(observed, "app_b was not invoked")
            path_seen, raw_path_seen, client_seen = observed[-1]
            self.assertEqual(path_seen, "/mcp")
            self.assertEqual(raw_path_seen, b"/mcp")
            self.assertEqual(client_seen, ("198.51.100.22", 44321))

    # 门禁 3：公网入口不挂管理路由；即使有合法 OAuth Cookie 也只能拿到 404
    def test_gate3_non_loopback_blocked_on_admin_gpt_admin_and_live_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, _, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            cookie_val = session_token(cfg_a.login_password)

            with TestClient(
                host_app,
                base_url=self.PUBLIC_BASE_A,
                client=("203.0.113.88", 54321),
            ) as client:
                client.cookies.set(SESSION_COOKIE_NAME, cookie_val)

                for path in (
                    "/admin",
                    "/gpt/admin",
                    "/gpt/admin/",
                    "/gpt/admin/live_state",
                    "/gpt/admin/nonexistent",
                    "/admin/live_state",
                ):
                    resp = client.get(
                        path,
                        headers={"X-Gateway-CSRF": "1"},
                        follow_redirects=False,
                    )
                    self.assertEqual(
                        resp.status_code,
                        404,
                        f"expected 404 for public IP on {path}, got {resp.status_code}: {resp.text}",
                    )
                    self.assertNotIn(
                        "location",
                        {k.lower() for k in resp.headers.keys()},
                        f"must not leak redirect on {path}",
                    )

    # 门禁 4：回环也不能在公网端口访问管理面；B 的 OAuth 表单、回跳都保留 /gpt。
    def test_gate4_loopback_public_port_and_gpt_authorize_prefix_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, _, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            with TestClient(
                host_app,
                base_url=self.PUBLIC_BASE_A,
                client=("127.0.0.1", 50000),
                follow_redirects=False,
                headers={"Accept-Encoding": "identity"},
            ) as client:
                for path in ("/gpt/admin", "/gpt/admin/", "/gpt/admin/switch", "/gpt/login"):
                    response = client.get(path)
                    self.assertEqual(response.status_code, 404, path)
                    self.assertNotIn("location", response.headers)

                qs = "response_type=code&client_id=demo&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fcb"
                page = client.get(f"/gpt/authorize?{qs}")
                self.assertEqual(page.status_code, 200)
                self.assertIn('action="/gpt/authorize"', page.text)
                self.assertNotIn('action="/authorize"', page.text)
                self.assertNotIn("/login", page.text)
                self.assertIn("client_id=demo", page.text)
                self.assertEqual(int(page.headers["content-length"]), len(page.content))
                self.assertNotIn("transfer-encoding", page.headers)

                login = client.post(
                    "/gpt/authorize",
                    data={"password": cfg_b.login_password, "next": qs},
                    headers={"Origin": self.PUBLIC_BASE_A, "Sec-Fetch-Site": "same-origin"},
                )
                self.assertEqual(login.status_code, 303)
                self.assertEqual(login.headers["location"], f"/gpt/authorize?{qs}")
                self.assertEqual(login.cookies[SESSION_COOKIE_NAME], session_token(cfg_b.login_password))
                self.assertNotIn("gw_admin_session", login.cookies)

    # 门禁 5：双通道同进程 stateless_http=True 并发调用正常，且共享全局作业并发上限 4
    def test_gate5_dual_channel_stateless_concurrency_and_shared_global_job_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj, _, _, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            token_a = host_app.state.oauth_repo_a.issue_token(
                "gemini-client", ["gateway"], self.PUBLIC_BASE_A
            ).token
            token_b = host_app.state.oauth_repo_b.issue_token(
                "chatgpt-client", ["gateway"], self.PUBLIC_BASE_B
            ).token
            app_a = host_app.state.app_a
            app_b = host_app.state.app_b

            # 5a) 校验双通道均为 stateless_http=True
            self.assertTrue(bool(getattr(app_a.state.mcp.session_manager, "stateless", False)))
            self.assertTrue(bool(getattr(app_b.state.mcp.session_manager, "stateless", False)))

            # 5b) 同进程双通道并发 MCP tools/list 调用
            with TestClient(
                host_app,
                base_url=self.PUBLIC_BASE_A,
                client=("127.0.0.1", 50000),
            ) as client:

                def _call_mcp(path: str, token: str, req_id: int) -> tuple[int, str]:
                    r = client.post(
                        path,
                        headers={
                            "Host": self.PUBLIC_HOST,
                            "Authorization": f"Bearer {token}",
                            "Accept": "application/json, text/event-stream",
                            "Content-Type": "application/json",
                        },
                        json={
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "method": "tools/list",
                            "params": {},
                        },
                    )
                    return r.status_code, r.text

                with ThreadPoolExecutor(max_workers=4) as pool:
                    futures = [
                        pool.submit(_call_mcp, "/mcp", token_a, 101),
                        pool.submit(_call_mcp, "/gpt/mcp", token_b, 102),
                        pool.submit(_call_mcp, "/mcp", token_a, 103),
                        pool.submit(_call_mcp, "/gpt/mcp", token_b, 104),
                    ]
                    results = [f.result(timeout=15.0) for f in futures]

                for status_code, body_text in results:
                    self.assertEqual(status_code, 200, body_text)
                    self.assertIn("list_projects", body_text)

                # 5c) 双通道共享 jobs._GLOBAL_RUNNING 全局并发上限 10
                jm_a = app_a.state.job_manager
                jm_b = app_b.state.job_manager
                jm_c = jobs.JobManager(Path(td) / "data-c", channel_id="extra")
                self.assertEqual(jobs._MAX_GLOBAL_CONCURRENT, 10)

                sleep_argv = [sys.executable, "-c", "import time; time.sleep(15)"]
                started: list[tuple[jobs.JobManager, object]] = []
                try:
                    # 通道 A 启动 5 个作业
                    for _ in range(5):
                        live, err = jm_a.start_job(
                            kind="exec",
                            command="sleep 15",
                            project_root=proj,
                            cwd=proj,
                            job_max_s=30,
                            explicit_argv=sleep_argv,
                        )
                        self.assertIsNone(err, f"unexpected error on channel A: {err}")
                        self.assertIsNotNone(live)
                        started.append((jm_a, live))

                    # 通道 B 启动 5 个作业
                    for _ in range(5):
                        live, err = jm_b.start_job(
                            kind="exec",
                            command="sleep 15",
                            project_root=proj,
                            cwd=proj,
                            job_max_s=30,
                            explicit_argv=sleep_argv,
                        )
                        self.assertIsNone(err, f"unexpected error on channel B: {err}")
                        self.assertIsNotNone(live)
                        started.append((jm_b, live))

                    with jobs._GLOBAL_LOCK:
                        self.assertEqual(jobs._GLOBAL_RUNNING, 10)

                    # 第 11 个作业（即使来自第三个通道，未触及单通道上限 8）也必须被全局上限 10 拦截
                    live_5, err_5 = jm_c.start_job(
                        kind="exec",
                        command="sleep 15",
                        project_root=proj,
                        cwd=proj,
                        job_max_s=30,
                        explicit_argv=sleep_argv,
                    )
                    self.assertIsNone(live_5)
                    self.assertIsNotNone(err_5)
                    assert err_5 is not None
                    self.assertEqual(err_5.get("error_code"), "CONCURRENCY_LIMIT")
                finally:
                    for jm, live in started:
                        try:
                            jm.kill_job(live.job_id)  # type: ignore[attr-defined]
                        except Exception:
                            pass
                    for _, live in started:
                        live.done_event.wait(timeout=10.0)  # type: ignore[attr-defined]

                with jobs._GLOBAL_LOCK:
                    self.assertEqual(jobs._GLOBAL_RUNNING, 0)

    # Phase 1B-C 门禁 6：build_v3_host_app 共享 StateDB + 双通道 OAuthRepo（零明文 + 吊销即时生效）
    def test_phase1bc_shared_state_db_and_dual_oauth_repo_zero_plaintext_and_revoke(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, data_a, data_b, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)

            shared_db = host_app.state.state_db
            self.assertIsInstance(shared_db, StateDB)
            self.assertIs(host_app.state.app_a.state.state_db, shared_db)
            self.assertIs(host_app.state.app_b.state_db if hasattr(host_app.state.app_b, "state_db") else host_app.state.app_b.state.state_db, shared_db)
            self.assertIs(host_app.state.app_a.state.telemetry_buffer, host_app.state.telemetry_buffer)
            self.assertIs(host_app.state.app_b.state.telemetry_buffer, host_app.state.telemetry_buffer)
            self.assertIs(host_app.state.app_a.state.loop_lag_probe, host_app.state.loop_lag_probe)
            self.assertIs(host_app.state.app_b.state.loop_lag_probe, host_app.state.loop_lag_probe)

            repo_a = host_app.state.oauth_repo_a
            repo_b = host_app.state.oauth_repo_b
            self.assertIsInstance(repo_a, OAuthRepo)
            self.assertIsInstance(repo_b, OAuthRepo)
            self.assertIs(host_app.state.app_a.state.oauth_store, repo_a)
            self.assertIs(host_app.state.app_b.state.oauth_store, repo_b)
            self.assertTrue((data_a / "v3_state.db").is_file())
            self.assertFalse((data_b / "v3_state.db").exists())

            tok_a = repo_a.issue_token("gemini-client", ["gateway"], self.PUBLIC_BASE_A).token
            tok_b = repo_b.issue_token("chatgpt-client", ["gateway"], self.PUBLIC_BASE_B).token

            with TestClient(
                host_app,
                base_url=self.PUBLIC_BASE_A,
                client=("127.0.0.1", 50000),
            ) as client:
                # 1) SQLite oauth_tokens 零明文，仅存 SHA-256 哈希，且不落盘明文 tokens.json
                row_a = shared_db.get_oauth_token("gemini", hash_token(tok_a), token_type="access")
                row_b = shared_db.get_oauth_token("chatgpt", hash_token(tok_b), token_type="access")
                self.assertIsNotNone(row_a)
                self.assertIsNotNone(row_b)
                self.assertNotIn(tok_a, json.dumps(row_a))
                self.assertNotIn(tok_b, json.dumps(row_b))
                self.assertIsNone(shared_db.get_oauth_token("gemini", tok_a, token_type="access"))
                self.assertIsNone(shared_db.get_oauth_token("chatgpt", tok_b, token_type="access"))
                self.assertFalse((data_a / "tokens.json").exists())
                self.assertFalse((data_b / "tokens.json").exists())

                # 2) 双通道 Bearer 校验均可正常调用 /mcp 与 /gpt/mcp
                def _call(path: str, token: str):
                    return client.post(
                        path,
                        headers={
                            "Host": self.PUBLIC_HOST,
                            "Authorization": f"Bearer {token}",
                            "Accept": "application/json, text/event-stream",
                            "Content-Type": "application/json",
                        },
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                    )

                self.assertEqual(_call("/mcp", tok_a).status_code, 200)
                self.assertEqual(_call("/gpt/mcp", tok_b).status_code, 200)

                # 3) 吊销通道 B token 即时生效（SQLite + 内存缓存同步驱逐），且不影响通道 A
                self.assertTrue(repo_b.revoke_token(tok_b))
                self.assertEqual(_call("/gpt/mcp", tok_b).status_code, 401)
                self.assertEqual(_call("/mcp", tok_a).status_code, 200)

    # Phase 1B-C 门禁 7：独立会话回环访问管理面双通道状态，并拦截 OAuth Cookie / 非回环
    def test_phase1bc_unified_admin_live_state_single_cookie_dual_channel_and_auth_gates(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj, _, _, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))
            cfg_a.allow_write = True
            cfg_a.writable_projects = set()
            cfg_a.arm_exec(60)
            cfg_b.allow_write = False
            cfg_b.writable_projects = {"proj"}
            cfg_b.disarm_exec()

            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            cookie_val = session_token(cfg_a.login_password)

            # 7a) 管理端口的独立会话可读取默认 / chatgpt / all 状态。
            admin_origin = f"http://127.0.0.1:{cfg_a.admin_port}"
            with TestClient(host_app), TestClient(
                host_app.state.admin_app,
                base_url=admin_origin,
                client=("127.0.0.1", 50000),
                follow_redirects=False,
            ) as client:
                # 无 Cookie 时必须返回 401
                for q in ("?channel=all", "?channel=chatgpt"):
                    r_no_cookie = client.get(
                        f"/admin/live_state{q}",
                        headers={"X-Gateway-CSRF": "1"},
                    )
                    self.assertEqual(r_no_cookie.status_code, 401, r_no_cookie.text)

                client.cookies.set(SESSION_COOKIE_NAME, cookie_val)
                self.assertEqual(
                    client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"}).status_code, 401
                )
                client.cookies.clear()
                login = client.post(
                    "/login",
                    data={"password": cfg_a.login_password, "next": "/admin"},
                    headers={"Origin": admin_origin, "Sec-Fetch-Site": "same-origin"},
                )
                self.assertEqual(login.status_code, 303)
                self.assertIn("gw_admin_session", login.cookies)
                self.assertNotIn(SESSION_COOKIE_NAME, login.cookies)

                # 默认 / ?channel=gemini 保持原有结构 100% 不变
                r_default = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
                self.assertEqual(r_default.status_code, 200, r_default.text)
                body_def = r_default.json()
                self.assertTrue(body_def["ok"])
                self.assertNotIn("channels", body_def)
                self.assertTrue(body_def["allow_write"])
                self.assertTrue(body_def["exec_armed"])
                self.assertEqual(body_def["current_project"], "proj")

                # ?channel=chatgpt 返回通道 B 状态
                r_gpt = client.get(
                    "/admin/live_state?channel=chatgpt",
                    headers={"X-Gateway-CSRF": "1"},
                )
                self.assertEqual(r_gpt.status_code, 200, r_gpt.text)
                body_gpt = r_gpt.json()
                self.assertTrue(body_gpt["ok"])
                self.assertEqual(body_gpt["channel"], "chatgpt")
                self.assertFalse(body_gpt["allow_write"])
                self.assertFalse(body_gpt["exec_armed"])
                self.assertEqual(body_gpt["exec_remaining_s"], 0)
                self.assertEqual(body_gpt["writable_projects"], ["proj"])
                self.assertEqual(body_gpt["project_root"], str(proj))
                self.assertIsInstance(body_gpt["running_jobs"], list)
                self.assertIsInstance(body_gpt["recent_backups"], list)

                # ?channel=all 返回主通道字段 + 双通道聚合快照
                r_all = client.get(
                    "/admin/live_state?channel=all",
                    headers={"X-Gateway-CSRF": "1"},
                )
                self.assertEqual(r_all.status_code, 200, r_all.text)
                body_all = r_all.json()
                self.assertTrue(body_all["ok"])
                self.assertTrue(body_all["allow_write"])
                self.assertIn("channels", body_all)
                self.assertIn("gemini", body_all["channels"])
                self.assertIn("chatgpt", body_all["channels"])
                self.assertTrue(body_all["channels"]["gemini"]["allow_write"])
                self.assertTrue(body_all["channels"]["gemini"]["exec_armed"])
                self.assertFalse(body_all["channels"]["chatgpt"]["allow_write"])
                self.assertFalse(body_all["channels"]["chatgpt"]["exec_armed"])
                self.assertEqual(body_all["channels"]["chatgpt"]["writable_projects"], ["proj"])

                # 未知通道返回 400
                r_bad = client.get(
                    "/admin/live_state?channel=unknown",
                    headers={"X-Gateway-CSRF": "1"},
                )
                self.assertEqual(r_bad.status_code, 400, r_bad.text)

                # 7b) 保持同一个会话和管理端口，只换来源 IP；仍须 403。
                with TestClient(
                    host_app.state.admin_app, base_url=admin_origin, client=("203.0.113.77", 54321),
                ) as remote:
                    remote.cookies.update(login.cookies)
                    for q in ("?channel=all", "?channel=chatgpt"):
                        response = remote.get(f"/admin/live_state{q}", headers={"X-Gateway-CSRF": "1"})
                        self.assertEqual(response.status_code, 403)

    # P0-1 回归单测：load_v3_configs 独立加载通道 B 的 allow_write 与 writable_projects，严禁从通道 A 复制提权
    def test_main_v3_load_v3_configs_isolates_channel_b_write_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_a = base / "data"
            data_b = base / "data-gpt"
            proj.mkdir(parents=True, exist_ok=True)
            data_a.mkdir(parents=True, exist_ok=True)
            data_b.mkdir(parents=True, exist_ok=True)

            (data_a / "settings.json").write_text(
                json.dumps({"allow_write": True, "writable_projects": ["projA"]}),
                encoding="utf-8",
            )
            (data_b / "settings.json").write_text(
                json.dumps({"allow_write": False, "writable_projects": []}),
                encoding="utf-8",
            )

            config_a, config_b = load_v3_configs(
                [
                    "--project-dir",
                    str(proj),
                    "--data-dir",
                    str(data_a),
                    "--data-dir-b",
                    str(data_b),
                    "--public-base-url",
                    self.PUBLIC_BASE_A,
                ]
            )
            self.assertTrue(config_a.allow_write)
            self.assertEqual(config_a.writable_projects, {"projA"})
            self.assertIs(config_b.allow_write, False)
            self.assertEqual(config_b.writable_projects, set())

    def test_host_unregisters_project_hook_on_close_and_build_failure(self):
        import weakref
        from admin.projects_store import _PROJECTS_UPDATE_HOOKS, get_projects_update_hook

        with tempfile.TemporaryDirectory() as td, mock.patch.dict(_PROJECTS_UPDATE_HOOKS, clear=True):
            _, _, _, projects, a, b = self._make_dual_configs(Path(td))
            for _ in range(2):
                host = build_v3_host_app(a, b, projects_file=projects)
                with TestClient(host):
                    self.assertTrue(callable(get_projects_update_hook(a)))
                    self.assertIsInstance(_PROJECTS_UPDATE_HOOKS[id(a)], weakref.WeakMethod)
                self.assertEqual(_PROJECTS_UPDATE_HOOKS, {})
            with mock.patch("gateway_host._V3ChannelDispatcher", side_effect=RuntimeError("late failure")):
                with self.assertRaisesRegex(RuntimeError, "late failure"):
                    build_v3_host_app(a, b, projects_file=projects)
            self.assertEqual(_PROJECTS_UPDATE_HOOKS, {})

    def test_close_unregisters_and_warns_on_drain_timeout(self):
        from admin.projects_store import get_projects_update_hook
        with tempfile.TemporaryDirectory() as td:
            _, _, _, projects, a, b = self._make_dual_configs(Path(td))
            host = build_v3_host_app(a, b, projects_file=projects)
            with mock.patch.object(host.state.app_b.state.job_manager, "drain_terminal_hooks", return_value=False):
                with self.assertLogs("gateway.host", level="WARNING") as logs:
                    host.state.close_v3_resources()
            self.assertIn("超时", str(logs.output))
            self.assertIsNone(get_projects_update_hook(a))

    # P1-3 回归单测：仅构造未进 lifespan 时可通过幂等钩子安全释放 StateDB 资源
    def test_build_v3_host_app_idempotent_close_v3_resources_without_lifespan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, _, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            self.assertTrue(callable(getattr(host_app.state, "close_v3_resources", None)))
            host_app.state.close_v3_resources()
            host_app.state.close_v3_resources()

    # Minor 1 回归单测：初始化早期/中途失败按所有权逆序清理自建资源，绝不泄漏
    def test_build_v3_host_app_init_failure_cleans_up_owned_resources_in_reverse_order(self) -> None:
        from types import SimpleNamespace
        from unittest import mock
        import gateway_host as gh

        with tempfile.TemporaryDirectory() as td:
            _, _, _, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))

            # 1) IndexDaemon() 构造即失败时，先创建的自建 StateDB 必须被关闭
            events_early: list[str] = []

            class _FakeDB:
                def __init__(self, *args, **kwargs):
                    events_early.append("db_open")

                def close(self):
                    events_early.append("db_close")

            with (
                mock.patch.object(gh, "StateDB", _FakeDB),
                mock.patch.object(gh, "IndexDaemon", side_effect=RuntimeError("index boom")),
            ):
                with self.assertRaisesRegex(RuntimeError, "index boom"):
                    build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            self.assertEqual(events_early, ["db_open", "db_close"])

            # 2) 构建 B 成功、构建 A 失败时，按所有权逆序释放：jm_b -> event_bus -> telemetry -> index_daemon -> db
            events_mid: list[str] = []

            class _TrackedDB:
                def __init__(self, *args, **kwargs):
                    pass

                def close(self):
                    events_mid.append("db")

            class _TrackedIndex:
                def register_symbol_invalidator(self, cb):
                    pass

                def shutdown(self):
                    events_mid.append("index_daemon")

            class _TrackedTelemetry:
                def __init__(self, db):
                    pass

                def stop(self):
                    events_mid.append("telemetry")

            class _TrackedBus:
                def close(self):
                    events_mid.append("event_bus")

            class _TrackedJM:
                def close(self):
                    events_mid.append("jm_b")

            fake_app_b = SimpleNamespace(
                state=SimpleNamespace(
                    projects_path=projects_file,
                    job_manager=_TrackedJM(),
                    web_fs_access=None,
                    mcp=None,
                    channel_id="chatgpt",
                )
            )
            call_count = 0

            def _fake_build_app(*args, **kwargs):
                nonlocal call_count
                call_count += 1
                if call_count == 1:
                    return fake_app_b
                raise RuntimeError("app_a boom")

            with (
                mock.patch.object(gh, "StateDB", _TrackedDB),
                mock.patch.object(gh, "IndexDaemon", _TrackedIndex),
                mock.patch.object(gh, "TelemetryBuffer", _TrackedTelemetry),
                mock.patch.object(gh, "OAuthRepo", lambda *a, **kw: mock.MagicMock()),
                mock.patch("admin.StateEventBus", _TrackedBus),
                mock.patch("agent_dispatch.AgentDispatcher", lambda *a, **kw: SimpleNamespace(_state_db=kw.get("state_db"))),
                mock.patch.object(gh, "build_app", side_effect=_fake_build_app),
            ):
                with self.assertRaisesRegex(RuntimeError, "app_a boom"):
                    build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)

            self.assertEqual(events_mid, ["jm_b", "event_bus", "telemetry", "index_daemon", "db"])

    # Minor 1 回归单测：初始化中途失败时绝不误关外部传入（外借）的 state_db 与 app_b 资源
    def test_build_v3_host_app_init_failure_does_not_close_borrowed_resources(self) -> None:
        from types import SimpleNamespace
        from unittest import mock
        import gateway_host as gh

        with tempfile.TemporaryDirectory() as td:
            _, _, _, projects_file, cfg_a, cfg_b = self._make_dual_configs(Path(td))
            borrowed_db = mock.MagicMock()
            borrowed_jm_b = mock.MagicMock()
            borrowed_dispatcher = SimpleNamespace(_state_db=borrowed_db)
            borrowed_app_b = SimpleNamespace(
                state=SimpleNamespace(
                    projects_path=projects_file,
                    job_manager=borrowed_jm_b,
                    agent_dispatcher=borrowed_dispatcher,
                    web_fs_access=None,
                    mcp=None,
                    channel_id="chatgpt",
                )
            )
            owned_index = mock.MagicMock()

            with (
                mock.patch.object(gh, "IndexDaemon", return_value=owned_index),
                mock.patch.object(gh, "TelemetryBuffer", return_value=mock.MagicMock()),
                mock.patch.object(gh, "OAuthRepo", lambda *a, **kw: mock.MagicMock()),
                mock.patch.object(gh, "build_app", side_effect=RuntimeError("app_a init fail")),
            ):
                with self.assertRaisesRegex(RuntimeError, "app_a init fail"):
                    build_v3_host_app(
                        cfg_a,
                        cfg_b,
                        app_b=borrowed_app_b,
                        state_db=borrowed_db,
                        projects_file=projects_file,
                    )

            owned_index.shutdown.assert_called_once()
            borrowed_db.close.assert_not_called()
            borrowed_jm_b.close.assert_not_called()
            self.assertIs(borrowed_dispatcher._state_db, borrowed_db)

    # Minor 2 回归单测：McpSessionLogger 仅输出会话标识短哈希摘要，绝不打印完整原始 Mcp-Session-Id
    def test_mcp_session_logger_summarizes_session_id_without_raw_leak(self) -> None:
        import asyncio
        import hashlib
        from types import SimpleNamespace
        from unittest import mock
        from server import McpSessionLogger

        raw_req_sid = "raw-req-session-secret-9876543210abcdef"
        raw_resp_sid = "raw-resp-session-secret-0123456789fedcba"
        expected_req = f"sha256:{hashlib.sha256(raw_req_sid.encode('utf-8')).hexdigest()[:8]}"
        expected_resp = f"sha256:{hashlib.sha256(raw_resp_sid.encode('utf-8')).hexdigest()[:8]}"

        async def _downstream(scope, receive, send):
            await receive()
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"mcp-session-id", raw_resp_sid.encode("latin-1"))],
            })
            await send({"type": "http.response.body", "body": b"{}", "more_body": False})

        captured_lines: list[str] = []
        session_mgr = SimpleNamespace(_server_instances={raw_req_sid: object()})
        mw = McpSessionLogger(_downstream, session_mgr, Path("unused.log"))

        async def _receive():
            return {"type": "http.request", "body": b'{"method":"tools/list"}', "more_body": False}

        async def _send(msg):
            return None

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/mcp",
            "client": ("127.0.0.1", 12345),
            "headers": [(b"mcp-session-id", raw_req_sid.encode("latin-1"))],
        }
        with mock.patch.object(mw, "_diag", side_effect=lambda line, **kw: captured_lines.append(line)):
            asyncio.run(mw(scope, _receive, _send))

        self.assertEqual(len(captured_lines), 1)
        line = captured_lines[0]
        self.assertIn(f"req_sid={expected_req}", line)
        self.assertIn(f"resp_sid={expected_resp}", line)
        self.assertNotIn(raw_req_sid, line)
        self.assertNotIn(raw_resp_sid, line)
        self.assertEqual(McpSessionLogger._summarize_session_id(""), "-")

    # Minor 2 回归单测：gw_logging 结构化 extra 按键值对整体脱敏，保留键名敏感语义
    def test_jsonl_formatter_redacts_structured_extra_by_sensitive_key_semantics(self) -> None:
        import logging
        import gw_logging
        import redact

        fmt = gw_logging._JsonlRedactingFormatter()
        record = logging.LogRecord(
            name="gateway.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="structured extra test",
            args=(),
            exc_info=None,
        )
        record.bridge_trace = {
            "session_token": "plain_session_tok_val",
            "webhook_secret": "plain_webhook_sec_val",
            "x_auth_header": "plain_auth_val",
            "db_password": "plain_db_pwd_val",
            "signing_key": "plain_signing_key_val",
            "auth_pin": 987654,
            "nested": {
                "custom_api_key": "nested_key_val",
                "safe_stage": "ok_stage",
            },
            "safe_count": 3,
        }
        out = json.loads(fmt.format(record))
        trace = out["bridge_trace"]
        for k in ("session_token", "webhook_secret", "x_auth_header", "db_password", "signing_key", "auth_pin"):
            self.assertEqual(trace[k], "[REDACTED]", f"敏感键 {k} 未被遮蔽")
        self.assertEqual(trace["nested"]["custom_api_key"], "[REDACTED]")
        self.assertEqual(trace["nested"]["safe_stage"], "ok_stage")
        self.assertEqual(trace["safe_count"], 3)
        # 默认 redact_object 仍保持精确键语义，不误伤普通字段
        self.assertEqual(redact.redact_object({"primary_key": "id_col"}), {"primary_key": "id_col"})


if __name__ == "__main__":
    unittest.main()
