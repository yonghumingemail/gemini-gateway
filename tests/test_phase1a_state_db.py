"""Unit tests for v3.1 Phase 1A SQLite WAL state kernel and telemetry primitives."""

from __future__ import annotations

import asyncio
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from v3_state import (
    CURRENT_RPC_CONTEXT,
    LoopLagProbe,
    StateDB,
    TelemetryBuffer,
)


class TestStateDBCore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.db = StateDB(data_dir=self.data_dir)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_01_wal_mode_and_schema(self) -> None:
        """Verify WAL mode, PRAGMAs, isolated filename, tables, and indexes."""
        self.assertEqual(self.db.db_path, self.data_dir / "v3_state.db")
        self.assertTrue(self.db.db_path.exists())

        conn = sqlite3.connect(str(self.db.db_path))
        try:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(str(mode).lower(), "wal")

            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            for expected in ("jobs", "tool_telemetry", "sse_connections", "audit_events"):
                self.assertIn(expected, tables)

            indexes = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
            for expected_idx in (
                "idx_jobs_ch_time",
                "idx_telemetry_ts",
                "idx_sse_ts",
                "idx_audit_ts",
            ):
                self.assertIn(expected_idx, indexes)
        finally:
            conn.close()

        # Verify writer connection PRAGMAs on the dedicated writer thread
        def _inspect_writer_pragmas() -> dict[str, object]:
            wconn = self.db._get_writer_conn()
            return {
                "journal_mode": str(wconn.execute("PRAGMA journal_mode").fetchone()[0]).lower(),
                "synchronous": int(wconn.execute("PRAGMA synchronous").fetchone()[0]),
                "busy_timeout": int(wconn.execute("PRAGMA busy_timeout").fetchone()[0]),
                "foreign_keys": int(wconn.execute("PRAGMA foreign_keys").fetchone()[0]),
                "temp_store": int(wconn.execute("PRAGMA temp_store").fetchone()[0]),
                "query_only": int(wconn.execute("PRAGMA query_only").fetchone()[0]),
            }

        w_pragmas = self.db._submit_write(_inspect_writer_pragmas, wait=True)
        self.assertEqual(w_pragmas["journal_mode"], "wal")
        self.assertEqual(w_pragmas["synchronous"], 1)  # NORMAL
        self.assertEqual(w_pragmas["busy_timeout"], 5000)
        self.assertEqual(w_pragmas["foreign_keys"], 1)  # ON
        self.assertEqual(w_pragmas["temp_store"], 2)  # MEMORY
        self.assertEqual(w_pragmas["query_only"], 0)

        # Verify read-only connection PRAGMAs and query_only enforcement
        with self.db._read_conn() as rconn:
            self.assertEqual(int(rconn.execute("PRAGMA busy_timeout").fetchone()[0]), 5000)
            self.assertEqual(int(rconn.execute("PRAGMA foreign_keys").fetchone()[0]), 1)
            self.assertEqual(int(rconn.execute("PRAGMA temp_store").fetchone()[0]), 2)
            self.assertEqual(int(rconn.execute("PRAGMA query_only").fetchone()[0]), 1)
            with self.assertRaises(sqlite3.OperationalError):
                rconn.execute(
                    "INSERT INTO audit_events (ts, channel_id, category, event, source_ip, detail_json) "
                    "VALUES (0, '', 'test', 'ro_write', '', '{}')"
                )

    def test_02_multithreaded_concurrent_writes_zero_busy(self) -> None:
        """Verify multi-threaded concurrent writes to jobs/audit/telemetry yield zero SQLITE_BUSY."""
        num_threads = 8
        iters_per_thread = 25
        errors: list[BaseException] = []
        err_lock = threading.Lock()

        def worker(tid: int) -> None:
            try:
                for i in range(iters_per_thread):
                    self.db.record_job(
                        job_id=f"job_{tid}_{i}",
                        channel_id=f"ch_{tid % 2}",
                        project_name="demo",
                        kind="verify",
                        profile="lint",
                        command="echo ok",
                        exec_mode="sync",
                        state="completed",
                        exit_code=0,
                        duration_ms=12.5,
                        log_path=f"logs/job_{tid}_{i}.log",
                        log_bytes=128,
                        tree_kill_confirmed=False,
                    )
                    self.db.record_audit(
                        "exec",
                        "job_finished",
                        channel_id=f"ch_{tid % 2}",
                        source_ip="127.0.0.1",
                        detail={"tid": tid, "i": i},
                    )
                    self.db.flush_telemetry_batch(
                        [
                            {
                                "request_id": f"req_{tid}_{i}",
                                "channel_id": f"ch_{tid % 2}",
                                "tool_name": "read_file",
                                "project_name": "demo",
                                "ok": True,
                                "e2e_ms": 10.0 + i,
                                "ttfb_ms": 2.0,
                                "tool_ms": 7.5,
                                "overhead_ms": 2.5,
                                "loop_lag_ms": 0.4,
                                "req_chars": 100,
                                "resp_chars": 500,
                                "engine": "native",
                                "truncated": False,
                            }
                        ]
                    )
            except BaseException as exc:  # pragma: no cover - assertion target
                with err_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30.0)
            self.assertFalse(t.is_alive())

        self.assertEqual(errors, [], f"Concurrent writes raised errors: {errors}")

        expected_total = num_threads * iters_per_thread
        jobs = self.db.query_recent_jobs(limit=expected_total + 10)
        audits = self.db.query_recent_audit_events(limit=expected_total + 10)
        tele = self.db.query_recent_telemetry(limit=expected_total + 10)
        summary = self.db.get_telemetry_summary()

        self.assertEqual(len(jobs), expected_total)
        self.assertEqual(len(audits), expected_total)
        self.assertEqual(len(tele), expected_total)
        self.assertEqual(summary["total_calls"], expected_total)
        self.assertEqual(summary["ok_calls"], expected_total)
        self.assertEqual(summary["error_calls"], 0)

    def test_03_telemetry_buffer_nonblocking_drop_and_batch_flush(self) -> None:
        """Verify TelemetryBuffer drops without blocking when full and flushes in batches."""
        buf = TelemetryBuffer(
            self.db,
            maxsize=10,
            flush_interval_s=0.05,
            batch_size=4,
            prune_on_start=False,
        )

        # Fill queue beyond maxsize before starting background thread -> must not block
        t0 = time.perf_counter()
        accepted = 0
        dropped = 0
        for i in range(15):
            ok = buf.enqueue(
                {
                    "request_id": f"r_{i}",
                    "channel_id": "ch_main",
                    "tool_name": "list_files",
                    "ok": True,
                    "e2e_ms": 5.0 + i,
                }
            )
            if ok:
                accepted += 1
            else:
                dropped += 1
        elapsed = time.perf_counter() - t0

        self.assertLess(elapsed, 0.5)
        self.assertEqual(accepted, 10)
        self.assertEqual(dropped, 5)
        self.assertEqual(buf.dropped_count, 5)
        self.assertEqual(buf.pending_count, 10)

        # Start background thread and verify automatic batched flush
        buf.start()
        deadline = time.time() + 3.0
        while buf.flushed_count < 10 and time.time() < deadline:
            time.sleep(0.02)

        self.assertEqual(buf.flushed_count, 10)
        self.assertEqual(buf.pending_count, 0)

        # Enqueue a few more and test graceful stop flush
        for i in range(3):
            self.assertTrue(
                buf.enqueue(
                    {
                        "request_id": f"r_tail_{i}",
                        "channel_id": "ch_main",
                        "tool_name": "read_file",
                        "ok": True,
                        "e2e_ms": 3.0,
                    }
                )
            )
        buf.stop()
        self.assertEqual(buf.flushed_count, 13)
        rows = self.db.query_recent_telemetry(limit=50)
        self.assertEqual(len(rows), 13)

    def test_04_prune_telemetry_age_and_max_rows_chunked(self) -> None:
        """Verify prune_telemetry enforces both 30-day age cutoff and max_rows in chunks."""
        now = time.time()
        old_records = [
            {
                "ts": now - (35 + i) * 86400.0,
                "request_id": f"old_{i}",
                "tool_name": "old_tool",
                "ok": True,
                "e2e_ms": 1.0,
            }
            for i in range(12)
        ]
        fresh_records = [
            {
                "ts": now - (1000 - i),  # strictly increasing timestamps within last hour
                "request_id": f"fresh_{i}",
                "tool_name": "fresh_tool",
                "ok": True,
                "e2e_ms": float(i),
            }
            for i in range(35)
        ]
        self.db.flush_telemetry_batch(old_records + fresh_records)
        self.assertEqual(len(self.db.query_recent_telemetry(limit=100)), 47)

        # Prune with 30-day cutoff + max_rows=20 in small chunks of 5
        deleted = self.db.prune_telemetry(max_age_days=30, max_rows=20, chunk_size=5)
        # 12 expired + (35 - 20 = 15) excess = 27 deleted
        self.assertEqual(deleted, 27)

        remaining = self.db.query_recent_telemetry(limit=100)
        self.assertEqual(len(remaining), 20)
        # All remaining rows must be the 20 newest fresh records (fresh_15 .. fresh_34)
        remaining_ids = {r["request_id"] for r in remaining}
        expected_ids = {f"fresh_{i}" for i in range(15, 35)}
        self.assertEqual(remaining_ids, expected_ids)

    def test_05_sse_connections_isolated_from_tool_telemetry(self) -> None:
        """Verify sse_connections and tool_telemetry are physically isolated tables."""
        sse_id = self.db.record_sse_connection(
            channel_id="ch_sse",
            client_ip="127.0.0.1",
            connect_ms=4.2,
            hold_duration_s=180.5,
            close_reason="client_disconnect",
        )
        self.assertGreater(sse_id, 0)

        # Must NOT leak into tool_telemetry
        self.assertEqual(self.db.query_recent_telemetry(limit=20), [])
        self.assertEqual(self.db.get_telemetry_summary()["total_calls"], 0)

        sse_rows = self.db.query_recent_sse_connections(limit=20)
        self.assertEqual(len(sse_rows), 1)
        self.assertEqual(sse_rows[0]["channel_id"], "ch_sse")
        self.assertEqual(sse_rows[0]["close_reason"], "client_disconnect")
        self.assertAlmostEqual(sse_rows[0]["hold_duration_s"], 180.5, places=2)

        # Writing tool_telemetry must NOT leak into sse_connections
        self.db.flush_telemetry_batch(
            [{"request_id": "req_1", "channel_id": "ch_sse", "tool_name": "git_status", "ok": True, "e2e_ms": 8.0}]
        )
        self.assertEqual(len(self.db.query_recent_sse_connections(limit=20)), 1)
        self.assertEqual(len(self.db.query_recent_telemetry(limit=20)), 1)

    def test_07_close_executes_wal_checkpoint_and_is_idempotent(self) -> None:
        """Verify close() drains writes, runs WAL checkpoint(TRUNCATE), and is idempotent."""
        self.db.record_audit("system", "startup", channel_id="ch_0", detail={"v": "3.1"})
        self.db.flush_telemetry_batch(
            [{"request_id": "req_ckpt", "tool_name": "ping", "ok": True, "e2e_ms": 1.2}]
        )

        self.db.close()
        self.assertIsNotNone(self.db.last_checkpoint)
        busy, _log_frames, _checkpointed = self.db.last_checkpoint  # type: ignore[misc]
        self.assertEqual(busy, 0)

        wal_file = Path(f"{self.db.db_path}-wal")
        if wal_file.exists():
            self.assertEqual(wal_file.stat().st_size, 0)

        # Idempotent second close must not raise
        self.db.close()

        # Writes after close must fail cleanly
        with self.assertRaises(RuntimeError):
            self.db.record_audit("system", "after_close")

    def test_08_telemetry_buffer_stop_after_db_close_does_not_raise(self) -> None:
        """Verify TelemetryBuffer.stop(flush=True) after db.close() returns 0 without raising."""
        buf = TelemetryBuffer(
            self.db,
            maxsize=16,
            flush_interval_s=10.0,
            batch_size=8,
            prune_on_start=False,
        )
        buf.start()
        self.assertTrue(
            buf.enqueue(
                {
                    "request_id": "req_after_close",
                    "channel_id": "ch_0",
                    "tool_name": "read_file",
                    "ok": True,
                    "e2e_ms": 2.0,
                }
            )
        )
        # Close DB first to simulate out-of-order shutdown
        self.db.close()
        flushed = buf.stop(flush=True)
        self.assertEqual(flushed, 0)


class TestLoopLagProbeAndContextVar(unittest.IsolatedAsyncioTestCase):
    async def test_06_loop_lag_probe_lifecycle_and_artificial_block(self) -> None:
        """Verify LoopLagProbe async start/stop and lag_ms detection under artificial block."""
        probe = LoopLagProbe(interval_s=0.05, window_size=100)
        empty = probe.snapshot()
        self.assertEqual(empty["samples"], 0)
        self.assertEqual(empty["latest_ms"], 0.0)

        probe.start()
        self.assertTrue(probe.running)

        # Let a couple normal ticks run
        await asyncio.sleep(0.13)
        # Artificially block the event loop to induce measurable lag
        time.sleep(0.08)
        await asyncio.sleep(0.08)

        snap = probe.snapshot()
        self.assertGreaterEqual(snap["samples"], 2)
        for key in ("latest_ms", "p95_ms", "p99_ms", "max_ms", "samples"):
            self.assertIn(key, snap)
        # Artificial 80ms block should produce clear lag > 30ms
        self.assertGreater(snap["max_ms"], 30.0)

        await probe.stop()
        self.assertFalse(probe.running)

    async def test_current_rpc_context_isolation(self) -> None:
        """Verify CURRENT_RPC_CONTEXT isolates concurrent asyncio tasks."""
        self.assertIsNone(CURRENT_RPC_CONTEXT.get())

        async def run_req(req_id: str, ch: str) -> dict:
            token = CURRENT_RPC_CONTEXT.set(
                {"request_id": req_id, "t_start": time.perf_counter(), "ttfb_ms": None, "channel_id": ch}
            )
            try:
                await asyncio.sleep(0.01)
                ctx = CURRENT_RPC_CONTEXT.get()
                assert ctx is not None
                return dict(ctx)
            finally:
                CURRENT_RPC_CONTEXT.reset(token)

        r1, r2 = await asyncio.gather(run_req("req_a", "ch_1"), run_req("req_b", "ch_2"))
        self.assertEqual(r1["request_id"], "req_a")
        self.assertEqual(r1["channel_id"], "ch_1")
        self.assertEqual(r2["request_id"], "req_b")
        self.assertEqual(r2["channel_id"], "ch_2")
        self.assertIsNone(CURRENT_RPC_CONTEXT.get())


if __name__ == "__main__":
    unittest.main()
