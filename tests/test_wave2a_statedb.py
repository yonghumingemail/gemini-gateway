"""Wave 2A-3 StateDB 引擎升级与作业唯一事实源单元测试。"""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from v3_state.db import PRIORITY_HIGH, PRIORITY_LOW, StateDB


class TestWave2AStateDB(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = Path(tempfile.mkdtemp(prefix="gw_wave2a_db_"))

    def tearDown(self) -> None:
        if self._tmp_dir.exists():
            shutil.rmtree(self._tmp_dir)

    def test_01_read_pool_reuse_pragmas_and_windows_clean_close(self) -> None:
        """验证常驻只读连接每线程复用、PRAGMA 参数生效，且多线程并发读后 close() 可在 Windows 干净删库。"""
        db = StateDB(data_dir=self._tmp_dir)
        db.record_audit("system", "init", channel_id="ch_a", detail={"ok": True})

        # 同线程连续两次获取应复用同一只读连接实例
        with db._read_conn() as conn1:
            self.assertEqual(int(conn1.execute("PRAGMA query_only").fetchone()[0]), 1)
            self.assertEqual(int(conn1.execute("PRAGMA cache_size").fetchone()[0]), -16000)
            self.assertEqual(int(conn1.execute("PRAGMA mmap_size").fetchone()[0]), 67108864)
            self.assertEqual(int(conn1.execute("PRAGMA busy_timeout").fetchone()[0]), 5000)
            self.assertEqual(int(conn1.execute("PRAGMA temp_store").fetchone()[0]), 2)
        with db._read_conn() as conn2:
            self.assertIs(conn1, conn2)

        # 多线程并发读取，每线程应各自登记常驻只读连接
        seen_conn_ids: list[int] = []
        id_lock = threading.Lock()
        barrier = threading.Barrier(6)

        def _reader(_idx: int) -> None:
            barrier.wait(timeout=5.0)
            for _ in range(5):
                with db._read_conn() as rconn:
                    rows = rconn.execute("SELECT COUNT(*) FROM audit_events").fetchone()
                    self.assertGreaterEqual(int(rows[0]), 1)
                    cid = id(rconn)
            with id_lock:
                seen_conn_ids.append(cid)

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(_reader, range(6)))

        self.assertGreaterEqual(len(set(seen_conn_ids)), 2)
        self.assertGreaterEqual(len(db._all_read_conns), 2)

        # 关闭后全部只读连接清零，且 Windows 下删除整个临时目录无 WinError 32 / PermissionError
        db.close()
        self.assertEqual(len(db._all_read_conns), 0)
        self.assertIsNotNone(db.last_checkpoint)
        self.assertEqual(db.last_checkpoint[0], 0)  # type: ignore[index]

        with self.assertRaises(RuntimeError):
            with db._read_conn():
                pass

        # 直接在测试内验证目录删除零文件占用
        shutil.rmtree(self._tmp_dir)
        self.assertFalse(self._tmp_dir.exists())

    def test_02_legacy_schema_migration_and_composite_indexes(self) -> None:
        """验证存量旧版 jobs 表启动时幂等 ALTER TABLE 补列，且 5 个复合覆盖索引全部创建。"""
        legacy_db_path = self._tmp_dir / "legacy_v3.db"
        raw = sqlite3.connect(str(legacy_db_path))
        try:
            raw.executescript(
                """
                CREATE TABLE jobs (
                    job_id TEXT PRIMARY KEY,
                    channel_id TEXT NOT NULL DEFAULT '',
                    project_name TEXT NOT NULL DEFAULT '',
                    kind TEXT NOT NULL DEFAULT '',
                    profile TEXT NOT NULL DEFAULT '',
                    command TEXT NOT NULL DEFAULT '',
                    exec_mode TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL DEFAULT '',
                    exit_code INTEGER,
                    duration_ms REAL,
                    log_path TEXT NOT NULL DEFAULT '',
                    log_bytes INTEGER NOT NULL DEFAULT 0,
                    tree_kill_confirmed INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    finished_at REAL
                );
                INSERT INTO jobs (
                    job_id, channel_id, project_name, kind, profile, command,
                    exec_mode, state, exit_code, duration_ms, log_path,
                    log_bytes, tree_kill_confirmed, created_at, finished_at
                ) VALUES (
                    'legacy-1', 'ch_old', 'proj', 'verify', 'unit', 'pytest',
                    'async', 'completed', 0, 12.0, 'a.log', 64, 0, 1000.0, 1001.0
                );
                """
            )
            raw.commit()
        finally:
            raw.close()

        # 第一次打开触发幂等补列与建索引
        db = StateDB(db_path=legacy_db_path)
        try:
            with db._read_conn() as conn:
                cols = {
                    str(r[1]) for r in conn.execute("PRAGMA table_info(jobs)").fetchall()
                }
                for expected_col in (
                    "cwd",
                    "project_root",
                    "pid",
                    "source_ip",
                    "auth_state",
                    "log_truncated",
                    "kill_reason",
                ):
                    self.assertIn(expected_col, cols)

                indexes = {
                    str(r[0])
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='index'"
                    ).fetchall()
                }
                for expected_idx in (
                    "idx_telemetry_ch_ts",
                    "idx_telemetry_ch_tool_ts",
                    "idx_audit_ch_ts",
                    "idx_sse_ch_ts",
                    "idx_jobs_ch_status",
                ):
                    self.assertIn(expected_idx, indexes)

            legacy_job = db.get_job("legacy-1", "ch_old")
            self.assertIsNotNone(legacy_job)
            self.assertEqual(legacy_job["cwd"], "")  # type: ignore[index]
            self.assertIsNone(legacy_job["pid"])  # type: ignore[index]
            self.assertEqual(legacy_job["log_truncated"], 0)  # type: ignore[index]
        finally:
            db.close()

        # 第二次打开验证幂等不报错
        db2 = StateDB(db_path=legacy_db_path)
        try:
            self.assertIsNotNone(db2.get_job("legacy-1", "ch_old"))
        finally:
            db2.close()

    def test_03_dual_priority_queue_high_preempts_low(self) -> None:
        """验证大量低优任务排队时，高优 OAuth/Job 写入能插队优先执行。"""
        db = StateDB(data_dir=self._tmp_dir)
        try:
            gate_entered = threading.Event()
            gate_release = threading.Event()
            order: list[str] = []

            def _gate() -> None:
                gate_entered.set()
                gate_release.wait(timeout=5.0)

            gate_fut = db._submit_write(_gate, wait=False, priority=PRIORITY_HIGH)
            self.assertTrue(gate_entered.wait(timeout=3.0))

            # 先排入 10 个低优任务
            low_futs = []
            for i in range(10):
                def _low(idx: int = i) -> None:
                    order.append(f"low_{idx}")
                low_futs.append(db._submit_write(_low, wait=False, priority=PRIORITY_LOW))

            # 后排入 2 个高优任务（模拟 OAuth/Job 写）
            high_futs = []
            for i in range(2):
                def _high(idx: int = i) -> None:
                    order.append(f"high_{idx}")
                high_futs.append(db._submit_write(_high, wait=False, priority=PRIORITY_HIGH))

            # 同时混入真实高优 record_job 与低优 record_audit
            job_fut = db.record_job(
                job_id="job_prio_1",
                channel_id="ch_a",
                state="running",
                wait=False,
            )

            gate_release.set()
            gate_fut.result(timeout=5.0)
            for f in high_futs:
                f.result(timeout=5.0)
            job_fut.result(timeout=5.0)  # type: ignore[union-attr]
            for f in low_futs:
                f.result(timeout=5.0)

            # 所有高优任务必须严格排在所有低优任务之前，且同优先级保持 FIFO
            self.assertEqual(order[:2], ["high_0", "high_1"])
            self.assertEqual(order[2:], [f"low_{i}" for i in range(10)])
        finally:
            db.close()

    def test_04_cooperative_prune_telemetry_yields_and_caps_batch_at_1000(self) -> None:
        """验证 prune_telemetry 单批删除上限 <=1000 且批次间主动让出写线程给高优任务。"""
        db = StateDB(data_dir=self._tmp_dir)
        try:
            now = time.time()
            old_ts = now - 40 * 86400.0
            records = [
                {
                    "ts": old_ts + i * 0.001,
                    "request_id": f"exp_{i}",
                    "channel_id": "ch_a",
                    "tool_name": "read_file",
                    "ok": True,
                    "e2e_ms": 5.0,
                }
                for i in range(2300)
            ]
            db.flush_telemetry_batch(records, wait=True)

            # 监听实际传入 DELETE ... LIMIT ? 的每批上限，验证绝不超过 1000
            observed_limits: list[int] = []
            first_batch_done = threading.Event()
            allow_rest = threading.Event()
            events_order: list[str] = []

            orig_get_writer = db._get_writer_conn

            class _TrackingConn:
                def __init__(self, real: sqlite3.Connection) -> None:
                    self._real = real

                @property
                def in_transaction(self) -> bool:
                    return self._real.in_transaction

                def execute(self, sql: str, params=()):
                    if "DELETE FROM tool_telemetry" in sql and isinstance(params, tuple) and params:
                        observed_limits.append(int(params[-1]))
                        cur = self._real.execute(sql, params)
                        events_order.append(f"prune_batch_{len(observed_limits)}")
                        if len(observed_limits) == 1:
                            first_batch_done.set()
                            allow_rest.wait(timeout=5.0)
                        return cur
                    return self._real.execute(sql, params) if params else self._real.execute(sql)

            with mock.patch.object(
                db,
                "_get_writer_conn",
                side_effect=lambda: _TrackingConn(orig_get_writer()),
            ):
                # 即使调用方传入 chunk_size=2000，也必须被钳制为 <= 1000
                prune_fut = db.prune_telemetry(
                    max_age_days=30,
                    max_rows=50000,
                    chunk_size=2000,
                    wait=False,
                )
                self.assertTrue(first_batch_done.wait(timeout=5.0))

                # 在第 1 批删除完成后、第 2 批执行前插入高优任务，验证插队成功
                high_fut = db._submit_write(
                    lambda: events_order.append("high_preempt"),
                    wait=False,
                    priority=PRIORITY_HIGH,
                )
                allow_rest.set()

                high_fut.result(timeout=5.0)
                total_deleted = prune_fut.result(timeout=10.0)  # type: ignore[union-attr]

            self.assertEqual(total_deleted, 2300)
            self.assertEqual(observed_limits, [1000, 1000, 1000])
            self.assertTrue(all(lim <= 1000 for lim in observed_limits))
            # 高优任务应在第 1 批之后、第 2 批之前执行
            self.assertEqual(events_order[0], "prune_batch_1")
            self.assertEqual(events_order[1], "high_preempt")
            self.assertEqual(events_order[2], "prune_batch_2")
            self.assertEqual(db.query_recent_telemetry(limit=10), [])
        finally:
            db.close()

    def test_05_idle_passive_wal_checkpoint_triggers_automatically(self) -> None:
        """验证写队列空闲超过 idle_checkpoint_s 且存在脏写时自动触发 wal_checkpoint(PASSIVE)。"""
        db = StateDB(data_dir=self._tmp_dir, idle_checkpoint_s=0.12)
        try:
            self.assertEqual(db.idle_checkpoint_count, 0)
            db.record_job(job_id="job_ckpt_1", channel_id="ch_a", state="running")

            deadline = time.time() + 3.0
            while db.idle_checkpoint_count < 1 and time.time() < deadline:
                time.sleep(0.03)

            self.assertGreaterEqual(db.idle_checkpoint_count, 1)
            self.assertIsNotNone(db.last_checkpoint)
            self.assertEqual(db.last_checkpoint[0], 0)  # type: ignore[index]
        finally:
            db.close()

    def test_06_oauth_tokens_batch_atomicity_and_repo_encapsulation(self) -> None:
        """验证 upsert_oauth_tokens_batch 单事务原子性，且 oauth_repo.py 不再访问私有写接口。"""
        repo_src = (
            Path(__file__).resolve().parent.parent / "v3_state" / "oauth_repo.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("_submit_write", repo_src)
        self.assertNotIn("_get_writer_conn", repo_src)

        db = StateDB(data_dir=self._tmp_dir)
        try:
            now = int(time.time())
            written = db.upsert_oauth_tokens_batch(
                [
                    {
                        "channel_id": "gemini",
                        "token_hash": "hash_acc_1",
                        "token_type": "access",
                        "client_id": "cli_1",
                        "scopes_json": '["read"]',
                        "resource": "https://example.local",
                        "expires_at": now + 3600,
                    },
                    {
                        "channel_id": "gemini",
                        "token_hash": "hash_ref_1",
                        "token_type": "refresh",
                        "client_id": "cli_1",
                        "scopes_json": '["read"]',
                        "resource": "https://example.local",
                        "expires_at": now + 7200,
                    },
                ],
                wait=True,
            )
            self.assertEqual(written, 2)
            self.assertIsNotNone(db.get_oauth_token("gemini", "hash_acc_1", token_type="access"))
            self.assertIsNotNone(db.get_oauth_token("gemini", "hash_ref_1", token_type="refresh"))

            # 第 2 条插入失败时整批回滚，第 1 条不应残留
            orig_get_writer = db._get_writer_conn

            class _FailOnSecond:
                def __init__(self, real: sqlite3.Connection) -> None:
                    self._real = real
                    self._n = 0

                @property
                def in_transaction(self) -> bool:
                    return self._real.in_transaction

                def execute(self, sql: str, params=()):
                    if "INSERT INTO oauth_tokens" in sql:
                        self._n += 1
                        if self._n == 2:
                            raise sqlite3.OperationalError("boom on second row")
                    return self._real.execute(sql, params) if params else self._real.execute(sql)

            with mock.patch.object(
                db,
                "_get_writer_conn",
                side_effect=lambda: _FailOnSecond(orig_get_writer()),
            ):
                with self.assertRaises(sqlite3.OperationalError):
                    db.upsert_oauth_tokens_batch(
                        [
                            {
                                "channel_id": "gemini",
                                "token_hash": "hash_rb_1",
                                "token_type": "access",
                                "client_id": "cli_rb",
                                "scopes_json": "[]",
                                "resource": None,
                                "expires_at": now + 3600,
                            },
                            {
                                "channel_id": "gemini",
                                "token_hash": "hash_rb_2",
                                "token_type": "refresh",
                                "client_id": "cli_rb",
                                "scopes_json": "[]",
                                "resource": None,
                                "expires_at": now + 7200,
                            },
                        ],
                        wait=True,
                    )

            self.assertIsNone(db.get_oauth_token("gemini", "hash_rb_1"))
            self.assertIsNone(db.get_oauth_token("gemini", "hash_rb_2"))
        finally:
            db.close()

    def test_07_jobs_source_of_truth_upsert_orphan_isolation_and_delete(self) -> None:
        """验证 record_job 冲突更新不冲空已有字段、get_job、mark_orphaned_jobs 通道隔离与 delete_jobs。"""
        db = StateDB(data_dir=self._tmp_dir)
        try:
            # 1) 创建运行中作业（含全部扩展列）
            db.record_job(
                job_id="job_1",
                channel_id="ch_a",
                project_name="demo",
                kind="command",
                profile="build",
                command="pytest -q",
                exec_mode="async",
                state="running",
                log_path="/logs/job_1.log",
                log_bytes=256,
                created_at=1000.0,
                cwd="/repo/sub",
                project_root="/repo",
                pid=4321,
                source_ip="127.0.0.1",
                auth_state="oauth:cli_1",
                log_truncated=False,
                kill_reason="",
            )

            # 2) 局部状态跃迁更新：不传元数据字段且传更小 log_bytes，验证原有非空字段不被冲空
            db.record_job(
                job_id="job_1",
                state="completed",
                exit_code=0,
                duration_ms=420.5,
                finished_at=1000.42,
                log_bytes=100,
                log_truncated=True,
                kill_reason="timeout",
            )

            row = db.get_job("job_1", "ch_a")
            self.assertIsNotNone(row)
            assert row is not None
            self.assertEqual(row["channel_id"], "ch_a")
            self.assertEqual(row["project_name"], "demo")
            self.assertEqual(row["command"], "pytest -q")
            self.assertEqual(row["state"], "completed")
            self.assertEqual(row["exit_code"], 0)
            self.assertAlmostEqual(row["duration_ms"], 420.5)
            self.assertAlmostEqual(row["finished_at"], 1000.42)
            self.assertEqual(row["log_path"], "/logs/job_1.log")
            self.assertEqual(row["log_bytes"], 256)  # MAX(256, 100)
            self.assertEqual(row["cwd"], "/repo/sub")
            self.assertEqual(row["project_root"], "/repo")
            self.assertEqual(row["pid"], 4321)
            self.assertEqual(row["source_ip"], "127.0.0.1")
            self.assertEqual(row["auth_state"], "oauth:cli_1")
            self.assertEqual(row["log_truncated"], 1)
            self.assertEqual(row["kill_reason"], "timeout")

            # 3) mark_orphaned_jobs 严格按 channel_id 隔离
            db.record_job(job_id="job_a_run", channel_id="ch_a", state="running", exit_code=99, created_at=1010.0)
            db.record_job(job_id="job_b_run", channel_id="ch_b", state="running", created_at=1020.0)

            affected = db.mark_orphaned_jobs("ch_a", finished_at=2000.0)
            self.assertEqual(affected, 1)

            job_a = db.get_job("job_a_run", "ch_a")
            job_b = db.get_job("job_b_run", "ch_b")
            job_1 = db.get_job("job_1", "ch_a")
            assert job_a is not None and job_b is not None and job_1 is not None
            self.assertEqual(job_a["state"], "orphaned")
            self.assertIsNone(job_a["exit_code"])
            self.assertAlmostEqual(job_a["finished_at"], 2000.0)
            self.assertEqual(job_b["state"], "running")  # ch_b 不受影响
            self.assertEqual(job_1["state"], "completed")  # 终态不受影响

            # 4) query_recent_jobs 支持新旧两种签名及 status 过滤
            orphaned_a = db.query_recent_jobs("ch_a", limit=10, status="orphaned")
            self.assertEqual([r["job_id"] for r in orphaned_a], ["job_a_run"])
            all_ch_a = db.query_recent_jobs(limit=10, channel_id="ch_a")
            self.assertEqual([r["job_id"] for r in all_ch_a], ["job_a_run", "job_1"])

            # 5) delete_jobs 批量删除
            deleted = db.delete_jobs(["job_1", "job_a_run", "non_existent"], "ch_a", wait=True)
            self.assertEqual(deleted, 2)
            self.assertIsNone(db.get_job("job_1", "ch_a"))
            self.assertIsNone(db.get_job("job_a_run", "ch_a"))
            self.assertIsNotNone(db.get_job("job_b_run", "ch_b"))
        finally:
            db.close()

    def test_08_get_telemetry_summary_sql_pushdown_accuracy(self) -> None:
        """验证 get_telemetry_summary SQL GROUP BY 下推结果与精确数值一致。"""
        db = StateDB(data_dir=self._tmp_dir)
        try:
            now = time.time()
            db.flush_telemetry_batch(
                [
                    {
                        "ts": now - 10,
                        "channel_id": "ch_a",
                        "tool_name": "read_file",
                        "ok": True,
                        "e2e_ms": 10.0,
                        "tool_ms": 6.0,
                        "overhead_ms": 4.0,
                        "loop_lag_ms": 1.0,
                    },
                    {
                        "ts": now - 5,
                        "channel_id": "ch_a",
                        "tool_name": "read_file",
                        "ok": False,
                        "e2e_ms": 30.0,
                        "tool_ms": 20.0,
                        "overhead_ms": 10.0,
                        "loop_lag_ms": 3.0,
                    },
                    {
                        "ts": now - 2,
                        "channel_id": "ch_a",
                        "tool_name": "search_files",
                        "ok": True,
                        "e2e_ms": 50.0,
                        "tool_ms": 40.0,
                        "overhead_ms": 10.0,
                        "loop_lag_ms": 2.0,
                    },
                    {
                        "ts": now - 1,
                        "channel_id": "ch_b",
                        "tool_name": "read_file",
                        "ok": True,
                        "e2e_ms": 200.0,
                        "tool_ms": 150.0,
                        "overhead_ms": 50.0,
                        "loop_lag_ms": 5.0,
                    },
                ],
                wait=True,
            )

            summary = db.get_telemetry_summary(channel_id="ch_a")
            self.assertEqual(summary["total_calls"], 3)
            self.assertEqual(summary["ok_calls"], 2)
            self.assertEqual(summary["error_calls"], 1)
            self.assertAlmostEqual(summary["error_rate"], round(1 / 3, 4))
            self.assertAlmostEqual(summary["avg_e2e_ms"], 30.0)
            self.assertAlmostEqual(summary["avg_tool_ms"], 22.0)
            self.assertAlmostEqual(summary["avg_overhead_ms"], 8.0)
            self.assertAlmostEqual(summary["avg_loop_lag_ms"], 2.0)
            # sorted e2e = [10.0, 30.0, 50.0] -> p95 = 10 + 0.95*2*20? rank=1.9 -> 30 + 0.9*20 = 48.0
            self.assertAlmostEqual(summary["p95_e2e_ms"], 48.0)
            self.assertAlmostEqual(summary["p99_e2e_ms"], 49.6)

            by_tool = summary["by_tool"]
            self.assertEqual(set(by_tool.keys()), {"read_file", "search_files"})
            self.assertEqual(by_tool["read_file"]["calls"], 2)
            self.assertEqual(by_tool["read_file"]["errors"], 1)
            self.assertAlmostEqual(by_tool["read_file"]["avg_e2e_ms"], 20.0)
            self.assertAlmostEqual(by_tool["read_file"]["max_e2e_ms"], 30.0)
            self.assertAlmostEqual(by_tool["read_file"]["p95_e2e_ms"], 29.0)
            self.assertEqual(by_tool["search_files"]["calls"], 1)
            self.assertEqual(by_tool["search_files"]["errors"], 0)
            self.assertAlmostEqual(by_tool["search_files"]["max_e2e_ms"], 50.0)
        finally:
            db.close()

    def test_09_w2_gw_logging_error_code_prune_and_telemetry_helpers(self) -> None:
        """验证 W2-1 gw_logging、W2-2/W4-3 error_code/prune/include_bundle/stats_snapshot/reset。"""
        import json
        import logging
        import queue as _q
        import sqlite3
        from pathlib import Path
        import gw_logging
        from v3_state.telemetry import CURRENT_RPC_CONTEXT, LoopLagProbe, TelemetryBuffer

        # 1) gw_logging：异步 JSONL、RPC ContextVar 注入、脱敏、队满丢 INFO 保 WARNING+、quiet_mcp_loggers
        log_path = gw_logging.init_gateway_logging(self._tmp_dir, console=False)
        try:
            self.assertEqual(
                logging.getLogger("mcp.server.lowlevel.server").level, logging.WARNING
            )
            self.assertEqual(
                logging.getLogger("mcp.server.streamable_http_manager").level, logging.WARNING
            )
            tok = CURRENT_RPC_CONTEXT.set({"request_id": "req_w2_1", "channel_id": "ch_w2"})
            try:
                lg = logging.getLogger("gemini_gateway.test_w2")
                lg.info("secret token " + "ghp_" + "1234567890abcdef1234567890abcdef1234", extra={"event": "unit_evt"})
            finally:
                CURRENT_RPC_CONTEXT.reset(tok)
            gw_logging.flush_logging(timeout_s=2.0)
            stats = gw_logging.get_logging_stats()
            self.assertTrue(stats["initialized"])
            self.assertEqual(stats["dropped_logs"], 0)
            lines = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            matched = [r for r in lines if r.get("logger") == "gemini_gateway.test_w2"]
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0]["rid"], "req_w2_1")
            self.assertEqual(matched[0]["channel"], "ch_w2")
            self.assertEqual(matched[0]["event"], "unit_evt")
            self.assertNotIn("ghp_" + "1234567890abcdef1234567890abcdef1234", matched[0]["msg"])

            # 队满丢 DEBUG/INFO，保 WARNING+
            tiny_q: _q.Queue[logging.LogRecord] = _q.Queue(maxsize=2)
            bh = gw_logging._BoundedQueueHandler(tiny_q)
            r1 = logging.LogRecord("t", logging.INFO, "", 1, "i1", (), None)
            r2 = logging.LogRecord("t", logging.INFO, "", 2, "i2", (), None)
            r3 = logging.LogRecord("t", logging.INFO, "", 3, "i3_drop", (), None)
            r4 = logging.LogRecord("t", logging.WARNING, "", 4, "w4_keep", (), None)
            bh.enqueue(r1)
            bh.enqueue(r2)
            bh.enqueue(r3)
            self.assertEqual(bh.dropped_logs, 1)
            bh.enqueue(r4)
            self.assertEqual(bh.dropped_logs, 2)
            drained = [tiny_q.get_nowait().msg, tiny_q.get_nowait().msg]
            self.assertIn("w4_keep", drained)
        finally:
            gw_logging.shutdown_logging()

        # 2) StateDB：error_code 写入/读取、analyze_tool_calls 兼容、prune_*、include_bundle=False、TelemetryBuffer/LoopLagProbe
        db = StateDB(data_dir=self._tmp_dir)
        try:
            now = time.time()
            db.flush_telemetry_batch(
                [
                    {
                        "ts": now,
                        "channel_id": "ch_err",
                        "tool_name": "edit_file",
                        "ok": False,
                        "tool_ms": 12.0,
                        "error_code": "HASH_MISMATCH",
                    }
                ],
                wait=True,
            )
            with db._read_conn() as rconn:
                err_row = rconn.execute(
                    "SELECT error_code FROM tool_telemetry WHERE channel_id = ?",
                    ("ch_err",),
                ).fetchone()
            self.assertIsNotNone(err_row)
            self.assertEqual(err_row["error_code"], "HASH_MISMATCH")

            # 保守低频 prune（audit_events / sse_connections / jobs）
            old_ts = now - 120 * 86400.0
            db.record_audit("exec", "started", channel_id="ch_p", ts=old_ts, wait=True)
            db.record_audit("exec", "started", channel_id="ch_p", ts=now, wait=True)
            self.assertEqual(db.prune_audit_events(max_age_days=90, max_rows=100000, wait=True), 1)

            db.record_sse_connection(channel_id="ch_p", ts=old_ts, wait=True)
            db.record_sse_connection(channel_id="ch_p", ts=now, wait=True)
            self.assertEqual(db.prune_sse_connections(max_age_days=90, max_rows=100000, wait=True), 1)

            db.record_job({"job_id": "j_old_done", "channel_id": "ch_p", "state": "completed", "created_at": old_ts}, wait=True)
            db.record_job({"job_id": "j_old_run", "channel_id": "ch_p", "state": "running", "created_at": old_ts}, wait=True)
            self.assertEqual(db.prune_jobs(max_age_days=90, max_rows=100000, wait=True), 1)
            self.assertIsNone(db.get_job("j_old_done", "ch_p"))
            self.assertIsNotNone(db.get_job("j_old_run", "ch_p"))

            # list_agent_tasks(include_bundle=False)
            db.create_agent_task_if_absent(
                client_request_id="req_b1",
                task_id="task_b1",
                channel="ch_p",
                project_name="proj",
                project_root="/tmp/p",
                preset="codex",
                review_bundle_json='{"big":"payload"}',
                wait=True,
            )
            lite = db.list_agent_tasks(channel="ch_p", include_bundle=False)
            self.assertEqual(len(lite), 1)
            self.assertNotIn("review_bundle_json", lite[0])
            full = db.list_agent_tasks(channel="ch_p", include_bundle=True)
            self.assertIn("review_bundle_json", full[0])

            # TelemetryBuffer.stats_snapshot & LoopLagProbe.reset
            tb = TelemetryBuffer(db, maxsize=2, prune_on_start=False)
            tb.enqueue({"tool_name": "a"})
            tb.enqueue({"tool_name": "b"})
            tb.enqueue({"tool_name": "c"})
            snap = tb.stats_snapshot()
            self.assertEqual(snap, {"pending": 2, "flushed": 0, "dropped": 1})
            tb.flush_now()
            self.assertEqual(tb.stats_snapshot(), {"pending": 0, "flushed": 2, "dropped": 1})

            probe = LoopLagProbe()
            probe._samples.append(12.5)
            self.assertGreater(probe.latest_ms, 0.0)
            probe.reset()
            self.assertEqual(probe.latest_ms, 0.0)
            self.assertEqual(probe.snapshot()["samples"], 0)
        finally:
            db.close()

        # 旧库无 error_code 列幂等迁移验证
        legacy_db = Path(self._tmp_dir) / "legacy_tel.db"
        c = sqlite3.connect(str(legacy_db))
        c.execute(
            "CREATE TABLE tool_telemetry (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, "
            "request_id TEXT NOT NULL DEFAULT '', channel_id TEXT NOT NULL DEFAULT '', "
            "tool_name TEXT NOT NULL DEFAULT '', project_name TEXT NOT NULL DEFAULT '', "
            "ok INTEGER NOT NULL DEFAULT 1, e2e_ms REAL, ttfb_ms REAL, tool_ms REAL, "
            "overhead_ms REAL, loop_lag_ms REAL, req_chars INTEGER NOT NULL DEFAULT 0, "
            "resp_chars INTEGER NOT NULL DEFAULT 0, engine TEXT NOT NULL DEFAULT '', "
            "truncated INTEGER NOT NULL DEFAULT 0)"
        )
        c.commit()
        c.close()
        db2 = StateDB(db_path=legacy_db)
        try:
            with db2._read_conn() as rconn:
                cols = {str(r[1]) for r in rconn.execute("PRAGMA table_info(tool_telemetry)").fetchall()}
            self.assertIn("error_code", cols)
        finally:
            db2.close()

    def test_09b_analyze_tool_calls_load_records_from_state_db(self) -> None:
        """验证私有脚本 analyze_tool_calls._load_records_from_state_db 读取 error_code 字段。"""
        from scripts.analyze_tool_calls import _load_records_from_state_db

        db = StateDB(data_dir=self._tmp_dir)
        try:
            now = time.time()
            db.flush_telemetry_batch(
                [
                    {
                        "ts": now,
                        "channel_id": "ch_err",
                        "tool_name": "edit_file",
                        "ok": False,
                        "tool_ms": 12.0,
                        "error_code": "HASH_MISMATCH",
                    }
                ],
                wait=True,
            )
            recs = _load_records_from_state_db(db.db_path, channel_id="ch_err")
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0].get("error_code"), "HASH_MISMATCH")
        finally:
            db.close()

    def test_10_w2_1_agent_tasks_index_and_telemetry_merged_aggregation(self) -> None:
        """验证 W2-1 idx_agent_tasks_ch_created 复合索引存在及 get_telemetry_summary 合并查询等价性。"""
        db = StateDB(data_dir=self._tmp_dir)
        try:
            # 1) 校验 idx_agent_tasks_ch_created 索引存在且被 list_agent_tasks(channel=...) 命中
            with db._read_conn() as conn:
                idx_names = {
                    str(r["name"])
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='agent_tasks'"
                    ).fetchall()
                }
                self.assertIn("idx_agent_tasks_ch_created", idx_names)
                plan_rows = conn.execute(
                    "EXPLAIN QUERY PLAN SELECT * FROM agent_tasks WHERE channel = ? ORDER BY created_at DESC LIMIT 10",
                    ("gemini",),
                ).fetchall()
                plan_text = " ".join(str(r[-1]) for r in plan_rows)
                self.assertIn("idx_agent_tasks_ch_created", plan_text)

            # 2) 空表边界
            empty = db.get_telemetry_summary(channel_id="ch_empty")
            self.assertEqual(empty["total_calls"], 0)
            self.assertEqual(empty["ok_calls"], 0)
            self.assertEqual(empty["error_calls"], 0)
            self.assertEqual(empty["error_rate"], 0.0)
            self.assertEqual(empty["avg_e2e_ms"], 0.0)
            self.assertEqual(empty["avg_tool_ms"], 0.0)
            self.assertEqual(empty["avg_overhead_ms"], 0.0)
            self.assertEqual(empty["avg_loop_lag_ms"], 0.0)
            self.assertEqual(empty["by_tool"], {})

            # 3) 含 NULL 指标列、多工具、混合成功/失败的全局与分组聚合等价性
            now = time.time()
            db.flush_telemetry_batch(
                [
                    {
                        "ts": now - 30,
                        "channel_id": "ch_merge",
                        "tool_name": "read_file",
                        "ok": True,
                        "e2e_ms": 12.5,
                        "tool_ms": 8.0,
                        "overhead_ms": None,
                        "loop_lag_ms": 1.5,
                    },
                    {
                        "ts": now - 20,
                        "channel_id": "ch_merge",
                        "tool_name": "read_file",
                        "ok": False,
                        "e2e_ms": None,
                        "tool_ms": 16.0,
                        "overhead_ms": 4.0,
                        "loop_lag_ms": None,
                    },
                    {
                        "ts": now - 10,
                        "channel_id": "ch_merge",
                        "tool_name": "edit_file",
                        "ok": True,
                        "e2e_ms": 47.5,
                        "tool_ms": None,
                        "overhead_ms": 6.0,
                        "loop_lag_ms": 3.5,
                    },
                    {
                        "ts": now - 5,
                        "channel_id": "ch_merge",
                        "tool_name": "search_files",
                        "ok": False,
                        "e2e_ms": 30.0,
                        "tool_ms": 21.0,
                        "overhead_ms": 8.0,
                        "loop_lag_ms": 4.0,
                    },
                ],
                wait=True,
            )

            summary = db.get_telemetry_summary(channel_id="ch_merge")
            self.assertEqual(summary["total_calls"], 4)
            self.assertEqual(summary["ok_calls"], 2)
            self.assertEqual(summary["error_calls"], 2)
            self.assertAlmostEqual(summary["error_rate"], 0.5)
            # 非 NULL e2e: [12.5, 47.5, 30.0] -> avg = 30.0
            self.assertAlmostEqual(summary["avg_e2e_ms"], 30.0)
            # 非 NULL tool_ms: [8.0, 16.0, 21.0] -> avg = 15.0
            self.assertAlmostEqual(summary["avg_tool_ms"], 15.0)
            # 非 NULL overhead_ms: [4.0, 6.0, 8.0] -> avg = 6.0
            self.assertAlmostEqual(summary["avg_overhead_ms"], 6.0)
            # 非 NULL loop_lag_ms: [1.5, 3.5, 4.0] -> avg = 3.0
            self.assertAlmostEqual(summary["avg_loop_lag_ms"], 3.0)

            by_tool = summary["by_tool"]
            self.assertEqual(set(by_tool.keys()), {"read_file", "edit_file", "search_files"})
            self.assertEqual(by_tool["read_file"]["calls"], 2)
            self.assertEqual(by_tool["read_file"]["errors"], 1)
            self.assertAlmostEqual(by_tool["read_file"]["avg_e2e_ms"], 12.5)
            self.assertAlmostEqual(by_tool["read_file"]["max_e2e_ms"], 12.5)
            self.assertEqual(by_tool["edit_file"]["calls"], 1)
            self.assertEqual(by_tool["edit_file"]["errors"], 0)
            self.assertEqual(by_tool["search_files"]["calls"], 1)
            self.assertEqual(by_tool["search_files"]["errors"], 1)
        finally:
            db.close()

    def test_11_h1_get_agent_tasks_by_ids_chunked_exact_lookup(self) -> None:
        """H1-4：验证 StateDB.get_agent_tasks_by_ids 支持 >500 条分块精确点查、去重与空输入。"""
        db = StateDB(data_dir=self._tmp_dir)
        try:
            self.assertEqual(db.get_agent_tasks_by_ids([]), {})
            self.assertEqual(db.get_agent_tasks_by_ids(["", "   "]), {})

            total = 520
            all_ids: list[str] = []
            base_ts = time.time() - 1000.0
            for idx in range(total):
                tid = f"task_h1_batch_{idx:04d}"
                all_ids.append(tid)
                db.create_agent_task_if_absent(
                    client_request_id=f"req_h1_batch_{idx:04d}",
                    task_id=tid,
                    channel="gemini",
                    project_name=f"proj_{idx % 5}",
                    preset="codex",
                    wave_id=f"wave_{idx % 3}",
                    source="admin",
                    created_at=base_ts + idx,
                    wait=True,
                )

            # 对同一 task_id 写入一条更新记录，验证优先返回最新 created_at
            db.create_agent_task_if_absent(
                client_request_id="req_h1_batch_dup_latest",
                task_id="task_h1_batch_0005",
                channel="gemini",
                project_name="proj_latest_override",
                preset="agy",
                wave_id="wave_latest",
                source="admin",
                created_at=base_ts + total + 10.0,
                wait=True,
            )

            query_ids = all_ids + ["task_h1_batch_0005", "task_nonexistent", ""]
            res = db.get_agent_tasks_by_ids(query_ids)
            self.assertEqual(len(res), total)
            self.assertNotIn("task_nonexistent", res)
            self.assertEqual(res["task_h1_batch_0000"]["project_name"], "proj_0")
            self.assertEqual(res["task_h1_batch_0519"]["project_name"], "proj_4")
            self.assertEqual(res["task_h1_batch_0005"]["project_name"], "proj_latest_override")
            self.assertEqual(res["task_h1_batch_0005"]["preset"], "agy")
            self.assertNotIn("review_bundle_json", res["task_h1_batch_0000"])

            full = db.get_agent_tasks_by_ids(["task_h1_batch_0000"], include_bundle=True)
            self.assertIn("review_bundle_json", full["task_h1_batch_0000"])
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
