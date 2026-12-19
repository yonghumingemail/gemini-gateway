"""Phase 1A-C 单元测试：jobs.py、server.py、admin.py 无缝接线与分轨遥测回归。"""
from __future__ import annotations

from tests.helpers.gateway_test_env import admin_client
import asyncio
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from admin import save_projects
from config import GatewayConfig
from jobs import JobManager
from server import McpSessionLogger, build_app
from v3_state import CURRENT_RPC_CONTEXT, LoopLagProbe, OAuthRepo, StateDB, TelemetryBuffer


def _wait_until(predicate, timeout_s: float = 5.0, interval_s: float = 0.03) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval_s)
    return bool(predicate())


class Phase1AWiringTests(unittest.TestCase):
    def _make_config(self, base: Path) -> tuple[Path, Path, Path, GatewayConfig]:
        proj = base / "proj"
        data_dir = base / "data-test"
        projects_file = base / "projects.json"
        proj.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        (proj / "hello.txt").write_text("hello phase1a\n", encoding="utf-8")
        save_projects(
            projects_file,
            {
                "projects": {"proj": str(proj.resolve())},
                "active": "proj",
                "recent": [],
                "default": str(proj.resolve()),
            },
        )
        cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=proj.resolve(),
            data_dir=data_dir,
            login_password="phase1a-password",
            allow_write=True,
            exec_armed=True,
        )
        return proj.resolve(), data_dir, projects_file, cfg

    # 1. JobManager: explicit_argv + exec_mode + 终态双写 StateDB.jobs + 异常静默兜底
    def test_job_manager_explicit_argv_exec_mode_and_state_db_dual_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            proj.mkdir(parents=True, exist_ok=True)
            data_dir.mkdir(parents=True, exist_ok=True)

            db = StateDB(data_dir=data_dir)
            try:
                jm = JobManager(data_dir, state_db=db, channel_id="ch-phase1a")

                # 1a. explicit_argv 走 direct_exe 快路径并双写 StateDB.jobs
                live, err = jm.start_job(
                    kind="verify",
                    command="python -c print(1)",
                    project_root=proj,
                    cwd=proj,
                    job_max_s=30,
                    profile="unit",
                    explicit_argv=[sys.executable, "-c", "print('direct-argv-ok')"],
                )
                self.assertIsNone(err)
                self.assertIsNotNone(live)
                assert live is not None
                self.assertTrue(live.done_event.wait(timeout=10.0))

                # Wave 2A：注入 StateDB 后由 StateDB 承接作业唯一事实源，不再落盘 jobs/*/meta.json
                self.assertFalse(live.meta_path.exists())
                self.assertEqual(live.meta["exec_mode"], "direct_exe")
                self.assertEqual(live.meta["state"], "completed")
                self.assertEqual(live.meta["exit_code"], 0)
                self.assertIn("direct-argv-ok", live.log_path.read_text(encoding="utf-8"))

                # 等待异步 record_job(..., wait=False) 落库
                rows_holder: list[dict] = []

                def _has_direct_row() -> bool:
                    rows = db.query_recent_jobs(limit=10, channel_id="ch-phase1a")
                    matched = [r for r in rows if r["job_id"] == live.job_id]
                    if matched:
                        rows_holder.clear()
                        rows_holder.extend(matched)
                        return True
                    return False

                self.assertTrue(_wait_until(_has_direct_row, timeout_s=5.0))
                rec = rows_holder[0]
                self.assertEqual(rec["channel_id"], "ch-phase1a")
                self.assertEqual(rec["project_name"], proj.name)
                self.assertEqual(rec["kind"], "verify")
                self.assertEqual(rec["profile"], "unit")
                self.assertEqual(rec["exec_mode"], "direct_exe")
                self.assertEqual(rec["state"], "completed")
                self.assertEqual(rec["exit_code"], 0)
                self.assertGreater(rec["log_bytes"], 0)
                self.assertIsNotNone(rec["finished_at"])

                # 1b. 含 shell 元字符的命令回退 shell 并记录 exec_mode="shell"
                live_sh, err_sh = jm.start_job(
                    kind="exec",
                    command="echo shell-ok | more" if sys.platform == "win32" else "echo shell-ok | cat",
                    project_root=proj,
                    cwd=proj,
                    job_max_s=30,
                )
                self.assertIsNone(err_sh)
                self.assertIsNotNone(live_sh)
                assert live_sh is not None
                self.assertTrue(live_sh.done_event.wait(timeout=10.0))

                self.assertFalse(live_sh.meta_path.exists())
                self.assertEqual(live_sh.meta["exec_mode"], "shell")
                self.assertTrue(
                    _wait_until(
                        lambda: any(
                            r["job_id"] == live_sh.job_id and r["exec_mode"] == "shell"
                            for r in db.query_recent_jobs(limit=10, channel_id="ch-phase1a")
                        ),
                        timeout_s=5.0,
                    )
                )
            finally:
                db.close()

            # 1c. StateDB 抛异常时静默兜底，不影响作业主流程与 meta.json 落盘
            class _BrokenDB:
                def record_job(self, *args, **kwargs):
                    raise RuntimeError("simulated db failure")

            jm_broken = JobManager(data_dir, state_db=_BrokenDB(), channel_id="ch-broken")
            live_b, err_b = jm_broken.start_job(
                kind="exec",
                command="python -c print(1)",
                project_root=proj,
                cwd=proj,
                job_max_s=30,
                explicit_argv=[sys.executable, "-c", "print('still-ok')"],
            )
            self.assertIsNone(err_b)
            self.assertIsNotNone(live_b)
            assert live_b is not None
            self.assertTrue(live_b.done_event.wait(timeout=10.0))
            self.assertEqual(live_b.meta["state"], "completed")
            self.assertEqual(live_b.meta["exit_code"], 0)

    # 2. build_app lifespan 启停 StateDB / TelemetryBuffer / LoopLagProbe 并在 live_state 暴露 loop_lag
    def test_build_app_lifespan_and_admin_live_state_loop_lag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, data_dir, projects_file, cfg = self._make_config(Path(td))
            app = build_app(cfg, projects_file=projects_file)

            self.assertIsNotNone(app.state.loop_lag_probe)
            self.assertFalse(app.state.loop_lag_probe.running)

            with TestClient(app), admin_client(app) as client:
                self.assertIsNotNone(app.state.state_db)
                self.assertIsNotNone(app.state.telemetry_buffer)
                self.assertTrue(app.state.loop_lag_probe.running)
                self.assertIs(app.state.job_manager._state_db, app.state.state_db)

                # 等待至少采集 1 个 loop lag 样本
                self.assertTrue(
                    _wait_until(
                        lambda: app.state.loop_lag_probe.snapshot()["samples"] >= 1,
                        timeout_s=2.0,
                    )
                )

                resp = client.get(
                    "/admin/live_state",
                    headers={"X-Gateway-CSRF": "1"},
                )
                self.assertEqual(resp.status_code, 200, resp.text)
                body = resp.json()
                self.assertTrue(body["ok"])
                self.assertIn("loop_lag", body)
                lag = body["loop_lag"]
                for key in ("latest_ms", "p95_ms", "p99_ms", "max_ms", "samples"):
                    self.assertIn(key, lag)
                self.assertGreaterEqual(lag["samples"], 1)

            # 退出 lifespan 后，probe 已停、db 已关且落盘了 v3_state.db
            self.assertFalse(app.state.loop_lag_probe.running)
            self.assertTrue(app.state.state_db._closed)
            self.assertTrue((data_dir / "v3_state.db").is_file())

    # 3. 中间件级分轨遥测：POST /mcp -> tool_telemetry，GET /mcp -> sse_connections（绝不污染 tool_telemetry）
    def test_mcp_middleware_splits_post_tool_telemetry_and_get_sse_connections(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            db = StateDB(data_dir=data_dir)
            tbuf = TelemetryBuffer(db, flush_interval_s=0.05, prune_on_start=False)
            probe = LoopLagProbe(interval_s=0.02)

            async def _run_scenario() -> None:
                tbuf.start()
                probe.start()
                try:
                    await asyncio.sleep(0.06)
                    runtime = {
                        "state_db": db,
                        "telemetry_buffer": tbuf,
                        "loop_lag_probe": probe,
                        "channel_id": "ch-split",
                    }

                    async def _fake_inner(scope, receive, send):
                        method = scope.get("method", "")
                        if method == "POST":
                            ctx = CURRENT_RPC_CONTEXT.get()
                            assert isinstance(ctx, dict)
                            await asyncio.sleep(0.015)
                            ctx["tool_records"].append(
                                {
                                    "ts": time.time(),
                                    "tool_name": "read_file",
                                    "project_name": "demo",
                                    "ok": True,
                                    "tool_ms": 5.0,
                                    "req_chars": 42,
                                    "resp_chars": 128,
                                    "engine": "python",
                                    "truncated": False,
                                }
                            )
                            await send(
                                {
                                    "type": "http.response.start",
                                    "status": 200,
                                    "headers": [(b"content-type", b"application/json")],
                                }
                            )
                            await send(
                                {
                                    "type": "http.response.body",
                                    "body": b'{"jsonrpc":"2.0","id":1,"result":{}}',
                                    "more_body": False,
                                }
                            )
                        elif method == "GET":
                            # GET /mcp 不应挂载 CURRENT_RPC_CONTEXT
                            assert CURRENT_RPC_CONTEXT.get() is None
                            await send(
                                {
                                    "type": "http.response.start",
                                    "status": 200,
                                    "headers": [(b"content-type", b"text/event-stream")],
                                }
                            )
                            await asyncio.sleep(0.02)
                            await send(
                                {
                                    "type": "http.response.body",
                                    "body": b": ping\n\n",
                                    "more_body": False,
                                }
                            )

                    mw = McpSessionLogger(
                        _fake_inner,
                        SimpleNamespace(stateless=True, _server_instances={}),
                        data_dir / "mcp_sessions.log",
                        v3_runtime=runtime,
                    )

                    async def _noop_receive():
                        return {"type": "http.request", "body": b'{"method":"tools/call"}', "more_body": False}

                    async def _noop_send(_msg):
                        return None

                    # 发一次 POST /mcp
                    await mw(
                        {
                            "type": "http",
                            "method": "POST",
                            "path": "/mcp",
                            "headers": [],
                            "client": ("127.0.0.1", 55555),
                        },
                        _noop_receive,
                        _noop_send,
                    )
                    # 发一次 GET /mcp
                    await mw(
                        {
                            "type": "http",
                            "method": "GET",
                            "path": "/mcp",
                            "headers": [],
                            "client": ("127.0.0.1", 55556),
                        },
                        _noop_receive,
                        _noop_send,
                    )
                finally:
                    await probe.stop()
                    tbuf.stop(flush=True)

            try:
                asyncio.run(_run_scenario())

                tel_rows = db.query_recent_telemetry(limit=20, channel_id="ch-split")
                self.assertEqual(len(tel_rows), 1)
                t0 = tel_rows[0]
                self.assertEqual(t0["tool_name"], "read_file")
                self.assertEqual(t0["project_name"], "demo")
                self.assertEqual(t0["ok"], 1)
                self.assertIsNotNone(t0["e2e_ms"])
                self.assertIsNotNone(t0["ttfb_ms"])
                self.assertIsNotNone(t0["overhead_ms"])
                self.assertIsNotNone(t0["loop_lag_ms"])
                self.assertGreaterEqual(t0["e2e_ms"], 0.0)
                self.assertGreaterEqual(t0["ttfb_ms"], 0.0)
                self.assertGreaterEqual(t0["overhead_ms"], 0.0)

                self.assertTrue(
                    _wait_until(
                        lambda: len(db.query_recent_sse_connections(limit=20, channel_id="ch-split")) == 1,
                        timeout_s=3.0,
                    )
                )
                sse_rows = db.query_recent_sse_connections(limit=20, channel_id="ch-split")
                self.assertEqual(len(sse_rows), 1)
                s0 = sse_rows[0]
                self.assertEqual(s0["channel_id"], "ch-split")
                self.assertEqual(s0["client_ip"], "127.0.0.1")
                self.assertIsNotNone(s0["connect_ms"])
                self.assertGreaterEqual(s0["hold_duration_s"], 0.0)
                self.assertEqual(s0["close_reason"], "completed")
            finally:
                db.close()

    # 4. 端到端 build_app + 真实 POST /mcp tools/call & GET /mcp 分轨验证
    def test_e2e_post_mcp_tool_call_and_get_mcp_sse_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, data_dir, projects_file, cfg = self._make_config(Path(td))
            seed_db = StateDB(data_dir=data_dir)
            try:
                seed_repo = OAuthRepo(
                    seed_db,
                    channel_id=data_dir.name,
                    access_token_ttl_s=cfg.access_token_ttl_s,
                    auth_code_ttl_s=cfg.auth_code_ttl_s,
                )
                issued_token = seed_repo.issue_token(
                    "phase1a-client",
                    ["gateway"],
                    cfg.public_base_url,
                ).token
            finally:
                seed_db.close()

            app = build_app(cfg, projects_file=projects_file)
            headers = {
                "Authorization": f"Bearer {issued_token}",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            }
            rpc_payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "list_projects", "arguments": {}},
            }

            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
            ) as client:
                post_resp = client.post("/mcp", headers=headers, json=rpc_payload)
                self.assertEqual(post_resp.status_code, 200, post_resp.text)

                # GET /mcp 建立 SSE 长连接后主动关闭流，验证走 GET 分轨写 sse_connections 且绝不写 tool_telemetry
                with client.stream(
                    "GET",
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {issued_token}",
                        "Accept": "text/event-stream",
                    },
                ) as get_resp:
                    get_status = get_resp.status_code
                    self.assertIn(get_status, (200, 405))

            # 退出 lifespan 后 TelemetryBuffer 已 flush，StateDB 已关闭；用只读/新实例校验落库结果
            verify_db = StateDB(data_dir=data_dir)
            try:
                tel_rows = verify_db.query_recent_telemetry(limit=20)
                self.assertEqual(len(tel_rows), 1)
                row = tel_rows[0]
                self.assertEqual(row["tool_name"], "list_projects")
                self.assertEqual(row["ok"], 1)
                self.assertIsNotNone(row["e2e_ms"])
                self.assertIsNotNone(row["ttfb_ms"])
                self.assertIsNotNone(row["overhead_ms"])
                self.assertIsNotNone(row["loop_lag_ms"])
                self.assertGreaterEqual(row["e2e_ms"], 0.0)
                self.assertGreaterEqual(row["ttfb_ms"], 0.0)
                self.assertGreaterEqual(row["overhead_ms"], 0.0)

                sse_rows = verify_db.query_recent_sse_connections(limit=20)
                self.assertEqual(len(sse_rows), 1)
                if get_status == 200:
                    self.assertIn(sse_rows[0]["close_reason"], ("completed", "cancelled"))
                else:
                    self.assertEqual(sse_rows[0]["close_reason"], f"http_{get_status}")
                self.assertIsNotNone(sse_rows[0]["connect_ms"])
            finally:
                verify_db.close()

            # Wave 2A：v3 模式下遥测已合并至 StateDB.tool_telemetry，不再重复写 tool_calls.jsonl
            jsonl_path = data_dir / "tool_calls.jsonl"
            self.assertFalse(jsonl_path.exists())

    # 5. build_app lifespan 正常启停 v3 状态组件
    def test_build_app_lifespan_starts_and_stops_v3_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, data_dir, _, cfg = self._make_config(Path(td))
            app_a = build_app(cfg)
            self.assertFalse(app_a.state.loop_lag_probe.running)

            with TestClient(app_a), admin_client(app_a) as client:
                db_ref = app_a.state.state_db
                self.assertIsNotNone(db_ref)
                self.assertIsNotNone(app_a.state.telemetry_buffer)
                self.assertTrue(app_a.state.loop_lag_probe.running)

                self.assertTrue(
                    _wait_until(
                        lambda: app_a.state.loop_lag_probe.snapshot()["samples"] >= 1,
                        timeout_s=2.0,
                    )
                )
                resp = client.get(
                    "/admin/live_state",
                    headers={"X-Gateway-CSRF": "1"},
                )
                self.assertEqual(resp.status_code, 200, resp.text)
                body = resp.json()
                self.assertTrue(body["ok"])
                self.assertIn("loop_lag", body)

            self.assertFalse(app_a.state.loop_lag_probe.running)
            self.assertTrue(db_ref._closed)
            self.assertTrue((data_dir / "v3_state.db").is_file())

    # 6. GET /mcp 返回 405 / 401 时 close_reason 应标记为 http_405 / http_401
    def test_get_mcp_non_200_records_http_status_close_reason(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            db = StateDB(data_dir=data_dir)
            try:
                async def _run() -> None:
                    runtime = {
                        "state_db": db,
                        "telemetry_buffer": None,
                        "loop_lag_probe": None,
                        "channel_id": "ch-err",
                    }
                    statuses = iter([405, 401])

                    async def _fake_inner(_scope, _receive, send):
                        code = next(statuses)
                        await send(
                            {
                                "type": "http.response.start",
                                "status": code,
                                "headers": [(b"content-type", b"application/json")],
                            }
                        )
                        await send(
                            {
                                "type": "http.response.body",
                                "body": b"{}",
                                "more_body": False,
                            }
                        )

                    mw = McpSessionLogger(
                        _fake_inner,
                        SimpleNamespace(stateless=True, _server_instances={}),
                        data_dir / "mcp_sessions.log",
                        v3_runtime=runtime,
                    )

                    async def _noop_receive():
                        return {"type": "http.request", "body": b"", "more_body": False}

                    async def _noop_send(_msg):
                        return None

                    for port in (56001, 56002):
                        await mw(
                            {
                                "type": "http",
                                "method": "GET",
                                "path": "/mcp",
                                "headers": [],
                                "client": ("127.0.0.1", port),
                            },
                            _noop_receive,
                            _noop_send,
                        )

                asyncio.run(_run())
                self.assertTrue(
                    _wait_until(
                        lambda: len(db.query_recent_sse_connections(limit=10, channel_id="ch-err")) == 2,
                        timeout_s=3.0,
                    )
                )
                rows = db.query_recent_sse_connections(limit=10, channel_id="ch-err")
                reasons = {r["close_reason"] for r in rows}
                self.assertEqual(reasons, {"http_405", "http_401"})
                self.assertEqual(db.query_recent_telemetry(limit=10, channel_id="ch-err"), [])
            finally:
                db.close()

        # 端到端：未鉴权 GET /mcp 返回 401 -> sse_connections.close_reason == "http_401"
        with tempfile.TemporaryDirectory() as td:
            _, data_dir, projects_file, cfg = self._make_config(Path(td))
            app = build_app(cfg, projects_file=projects_file)
            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
            ) as client:
                resp = client.get("/mcp", headers={"Accept": "text/event-stream"})
                self.assertEqual(resp.status_code, 401)

            verify_db = StateDB(data_dir=data_dir)
            try:
                sse_rows = verify_db.query_recent_sse_connections(limit=10)
                self.assertEqual(len(sse_rows), 1)
                self.assertEqual(sse_rows[0]["close_reason"], "http_401")
            finally:
                verify_db.close()


if __name__ == "__main__":
    unittest.main()
