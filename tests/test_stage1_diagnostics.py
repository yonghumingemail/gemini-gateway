"""Stage 1 contracts: real recorder/SDK hooks, synthetic ASGI and a controlled clock."""
from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp.types import CallToolRequest
import server
from config import GatewayConfig
from oauth_provider import GatewayOAuthProvider
from v3_state import CURRENT_RPC_CONTEXT, StateDB, stage1

LIMIT = 5_260_000


class Clock:
    now = 9_000_000_000

    def __call__(self):
        return self.now


def details(recorder):
    """Assert against actual persisted snapshots, not mutable live spans."""
    with tempfile.TemporaryDirectory() as tmp, closing(StateDB(data_dir=tmp)) as db:
        recorder.flush(db)
        with closing(sqlite3.connect(db.db_path)) as conn:
            rows = conn.execute("SELECT request_id, details_json FROM stage1_detail")
            return {rid: json.loads(raw) for rid, raw in rows}


class GateTests(unittest.TestCase):
    def test_exact_cutoff_missing_interval_and_empty_window(self):
        cases = [
            (0, 0, 0, "insufficient"),
            (10_000, 500, 0, "not_triggered"),
            (10_000, 499, 1, "not_triggered"),
            (10_000, 500, 1, "insufficient"),
            (10_000, 501, 0, "stop"),
            (10_000, 501, 2, "stop"),
        ]
        for n, k, u, decision in cases:
            with self.subTest(n=n, k=k, u=u):
                gate = stage1.gate_summary(n, k, u)
                self.assertEqual(gate["decision"], decision)
                if n:
                    self.assertEqual((gate["lower"], gate["upper"]), (k / n, (k + u) / n))

    def test_off_and_non_post_ignore_request_without_reading_clock(self):
        clock = mock.Mock(side_effect=AssertionError("unexpected clock read"))
        for mode, method in [("off", "POST"), ("full", "GET")]:
            rec = stage1.Recorder(mode=mode, clock_ns=clock)
            self.assertIsNone(rec.begin("r", "chatgpt", method))
        clock.assert_not_called()

    def test_gate_precedes_sampling_and_drops_and_counts_request_only_once(self):
        for mode, rate, sampled in [("gate", 1, 0), ("full", 0, 0), ("full", 1, 3)]:
            with self.subTest(mode=mode, rate=rate):
                rec = stage1.Recorder(mode=mode, sample_rate=rate, max_pending=1)
                cases = [("read_file", LIMIT), ("search_files", LIMIT + 1), ("read_files", None)]
                for tool, wait in cases:
                    trace = rec.begin(tool, "chatgpt", "POST")
                    trace.recv_wait_ns = wait
                    trace.new_span(tool).outcome = "success"
                    trace.new_span("read_file").outcome = "success"
                    trace.finish()
                    trace.finish()
                before = rec.snapshot()
                gate = before["gate"]
                self.assertEqual((gate["n"], gate["k"], gate["u"]), (3, 1, 1))
                self.assertEqual(before["sampled"], sampled)
                self.assertEqual(before["dropped"], max(0, sampled - 1))
                self.assertEqual(len(details(rec)), min(sampled, 1))
                after = rec.snapshot()
                self.assertEqual(after["pending"], 0)
                self.assertEqual(after["dropped"] + after["flushed"], sampled)
                self.assertEqual(after["gate"], gate)

    def test_flush_failure_retries_only_counts_and_preserves_lag_loss(self):
        minute = 1_800_000_000
        self.enterContext(mock.patch.object(stage1.time, "time", return_value=minute))
        rec = stage1.Recorder(mode="full")
        persist = stage1._persist

        def fail_after_insert(*args):
            persist(*args)
            raise sqlite3.OperationalError("injected failure before commit")

        with tempfile.TemporaryDirectory() as tmp, closing(StateDB(data_dir=tmp)) as db:
            for rid, wait in (("r1", LIMIT + 1), ("r2", None)):
                trace = rec.begin(rid, "gemini", "POST")
                trace.new_span("read_files").outcome = "success"
                trace.recv_wait_ns = wait
                trace.finish()
                rec.record_lag(1.25)
                if rid == "r1":
                    with mock.patch.object(stage1, "_persist", fail_after_insert):
                        with self.assertRaises(sqlite3.OperationalError):
                            rec.flush(db)
            rec.record_lag(2.5)
            rec.flush(db)
            rec.flush(db)
            with closing(sqlite3.connect(db.db_path)) as conn:
                counts = conn.execute(
                    "SELECT sum(requests),sum(n),sum(k),sum(u),sum(sampled),sum(dropped) "
                    "FROM stage1_gate"
                ).fetchone()
                self.assertEqual(counts, (2, 2, 1, 1, 2, 1))
                self.assertEqual(conn.execute("SELECT request_id FROM stage1_detail").fetchall(), [("r2",)])
                self.assertEqual(conn.execute("SELECT lag_lost FROM stage1_run").fetchone(), (1,))
                lag_rows = conn.execute("SELECT minute_utc,samples_json,lost FROM stage1_lag").fetchall()
                self.assertEqual([(ts, json.loads(raw), lost) for ts, raw, lost in lag_rows],
                                 [(minute, [1_250_000, 2_500_000], 1)])
        stats = rec.snapshot()
        self.assertEqual((stats["pending"], stats["flushed"], stats["dropped"]), (0, 1, 1))

    def test_only_successful_target_requests_are_eligible(self):
        rec = stage1.Recorder(mode="gate")
        for rid, tool, outcome in [
            ("a", "list_files", "success"),
            ("b", "search_files", "failed"),
            ("c", "read_file", "cancelled"),
            ("d", None, "denied"),
            ("e", None, None),
        ]:
            trace = rec.begin(rid, "gemini", "POST")
            trace.recv_wait_ns = LIMIT + 1
            if tool:
                trace.new_span(tool).outcome = outcome
            trace.finish(outcome)
        self.assertEqual(rec.snapshot()["gate"]["n"], 0)


class WindowTests(unittest.TestCase):
    def test_full_day_separates_gate_proof_lag_and_ingress_evidence(self):
        from scripts.stage1_report import build_report

        start = 1_800_000_000
        end = start + 86_400
        with (
            tempfile.TemporaryDirectory() as tmp,
            closing(StateDB(data_dir=tmp)) as db,
            closing(sqlite3.connect(db.db_path)) as conn,
        ):
            conn.row_factory = sqlite3.Row
            run = "INSERT INTO stage1_run VALUES (?, 'gate', 1, 1, ?, ?, 1, 0)"
            lag = "INSERT INTO stage1_lag(minute_utc,boot_id,samples_json) VALUES (?, 'a', '[100]')"
            conn.execute(run, ("a", start - 60, end + 60))
            conn.executemany(
                "INSERT INTO stage1_gate VALUES (?, 'a', 1, ?, 'read_file', 'success', ?, ?, ?, 0, 0, 0)",
                [(start - 60, "chatgpt", 1, 1, 1), (start, "chatgpt", 9_999, 9_999, 500),
                 (start, "gemini", 20, 20, 1), (end - 60, "chatgpt", 1, 1, 1),
                 (end, "chatgpt", 1, 1, 1)],
            )
            missing = start + 720 * 60
            conn.executemany(lag, [(ts,) for ts in range(start, end, 60) if ts != missing])
            conn.execute(lag, (start,))  # 1,440 rows, only 1,439 different minutes
            report = build_report(conn, start)
            self.assertTrue(report["gate_complete"])
            self.assertFalse(report["lag_complete"])
            self.assertEqual(report["channels"]["chatgpt"]["gate"]["observed_decision"], "stop")
            self.assertEqual(report["channels"]["chatgpt"]["gate"]["decision"], "unverified")
            conn.execute(lag, (missing,))
            snapshot = "a" * 64
            meta = {"host_tag": "local", "backend_fp": "b" * 16,
                    "ingress": {"chatgpt": "A", "gemini": "B"}}
            evidence = {"snapshot_sha256": snapshot, "boot_id": "a", "start_utc": start,
                        "end_utc": end, "natural": True, "start": meta, "end": meta}
            report = build_report(conn, start, evidence=evidence, snapshot_sha256=snapshot)
            self.assertTrue(report["lag_complete"])
            channels = report["channels"]
            gate = channels["chatgpt"]["gate"]
            self.assertEqual((gate["n"], gate["k"], gate["u"]), (10_000, 501, 0))
            self.assertEqual(gate["decision"], "stop")
            self.assertEqual(channels["gemini"]["gate"]["decision"], "not_triggered")
            for altered, digest in (
                (evidence, "c" * 64),
                ({**evidence, "end": {**meta, "ingress": {"chatgpt": "C", "gemini": "B"}}}, snapshot),
            ):
                unverified = build_report(conn, start, evidence=altered, snapshot_sha256=digest)
                self.assertEqual(unverified["channels"]["chatgpt"]["gate"]["decision"], "unverified")
            conn.execute("INSERT INTO stage1_lag(minute_utc,boot_id,samples_json,lost) VALUES (?, 'a', '[]', 1)",
                         (missing,))
            report = build_report(conn, start)
            self.assertFalse(report["lag_complete"])
            self.assertTrue(report["gate_complete"])
            conn.execute(run, ("b", start + 60, end))
            self.assertEqual(build_report(conn, start)["decision"], "insufficient")


class IngressTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.clock = Clock()
        self.rec = stage1.Recorder(mode="full", clock_ns=self.clock)
        self.trace = self.rec.begin("r", "chatgpt", "POST")
        token = stage1.current.set(self.trace)
        self.addCleanup(stage1.current.reset, token)

    def wire(self, frames):
        frames = iter(frames)

        async def receive():
            elapsed, message = next(frames)
            self.clock.now += elapsed
            return message

        async def send(message):
            self.clock.now += 11

        return server._Stage1Ingress(self.trace, receive, send, clock=self.clock)

    async def test_single_block_uses_raw_ns_and_ignores_replay(self):
        body = {"type": "http.request", "body": b"abc"}
        wire = self.wire([(LIMIT, body), (1, body)])
        self.assertIs(await wire.receive(), body)
        self.assertIs(await wire.receive(), body)
        self.assertEqual(self.trace.recv_wait_ns, LIMIT)
        self.assertEqual((self.trace.req_bytes, self.trace.body_chunks), (3, 1))
        self.trace.finish()
        row = details(self.rec)["r"]
        self.assertEqual((row["recv_begin"], row["body_first"], row["body_end"]), (0, LIMIT, LIMIT))
        self.assertIsNone(row["response_start"])

    async def test_auth_gaps_empty_tail_and_sse_observation_do_not_inflate_wait(self):
        def lookup(token):
            self.clock.now += 3_000_000
            return mock.sentinel.access

        self.clock.now += 1_000_000
        provider = GatewayOAuthProvider(SimpleNamespace(), SimpleNamespace(load_access_token=lookup))
        self.assertIs(await provider.load_access_token("TEST_PRIVATE_TOKEN"), mock.sentinel.access)
        self.clock.now += 2_000_000
        wire = self.wire([
            (2_000_000, {"type": "http.request", "body": b"abc", "more_body": True}),
            (3_260_001, {"type": "http.request", "body": b""}),
            (9_000_000, {"type": "http.disconnect"}),
        ])
        await wire.receive()
        self.clock.now += 7_000_000
        await wire.receive()
        self.trace.new_span("read_file").outcome = "success"
        await wire.send({"type": "http.response.start", "status": 200, "headers": []})
        await wire.send({"type": "http.response.body", "body": b"", "more_body": True})
        await wire.send({"type": "http.response.body", "body": b"TEST_PRIVATE", "more_body": True})
        await wire.send({"type": "http.response.body", "body": b""})
        await wire.receive()
        self.trace.finish(wire.outcome())
        row = details(self.rec)["r"]
        self.assertEqual((row["auth_lookup_begin"], row["auth_lookup_end"]), (1_000_000, 4_000_000))
        self.assertIsNone(row["auth_pass"])
        self.assertEqual((row["recv_begin"], row["body_first"], row["body_end"]),
                         (6_000_000, 8_000_000, 18_260_001))
        self.assertEqual((row["body_chunks"], row["req_bytes"], row["resp_bytes"]), (2, 3, 12))
        self.assertEqual(row["recv_wait_ns"], LIMIT + 1)
        self.assertEqual((row["response_start"], row["first_nonempty"], row["last_send_done"]),
                         (18_260_001, 18_260_023, 18_260_045))
        self.assertEqual(row["outcome"], "success")
        self.assertEqual(self.rec.snapshot()["gate"]["k"], 1)
        self.assertNotIn("TEST_PRIVATE", json.dumps(row))

    async def test_success_with_only_empty_sse_tail_never_enters_gate(self):
        for mode in ("gate", "full"):
            rec = stage1.Recorder(mode=mode, clock_ns=self.clock)
            for payload, tool, status, expected in [
                (b"", "read_file", 200, "failed"),
                (b"result", "read_file", 200, "success"),
                (b"", None, 202, "no_tool"),
            ]:
                with self.subTest(mode=mode, payload=payload, status=status):
                    trace = rec.begin(str(len(payload)) + str(status), "chatgpt", "POST")
                    trace.recv_wait_ns = LIMIT + 1
                    if tool:
                        trace.new_span(tool).outcome = "success"
                    wire = server._Stage1Ingress(trace, None, mock.AsyncMock())
                    await wire.send({"type": "http.response.start", "status": status})
                    await wire.send({"type": "http.response.body", "body": payload})
                    self.assertEqual(wire.outcome(), expected)
                    trace.finish(wire.outcome())
            self.assertEqual(rec.snapshot()["gate"]["n"], 1)
            self.assertEqual(rec.snapshot()["gate"]["k"], 1)

    async def test_auth_rejection_is_distinct_from_protocol_failure_and_no_tool(self):
        for status, headers, expected in [
            (401, [(b"www-authenticate", b"Bearer")], "denied"),
            (403, [], "failed"),
            (200, [], "no_tool"),
        ]:
            with self.subTest(status=status):
                wire = self.wire([])
                await wire.send({"type": "http.response.start", "status": status, "headers": headers})
                await wire.send({"type": "http.response.body", "body": b""})
                self.assertEqual(wire.outcome(), expected)

    async def test_disconnect_before_last_chunk_is_missing_not_zero_or_partial(self):
        wire = self.wire([
            (LIMIT + 1, {"type": "http.request", "body": b"x", "more_body": True}),
            (10, {"type": "http.disconnect"}),
        ])
        await wire.receive()
        await wire.receive()
        self.trace.finish(wire.outcome())
        row = details(self.rec)["r"]
        self.assertIsNone(row["recv_wait_ns"])
        self.assertIsNone(row["body_end"])
        self.assertEqual(row["outcome"], "disconnected")
        self.assertEqual(self.rec.snapshot()["gate"]["n"], 0)

    async def test_failed_send_distinguishes_disconnect_and_cancellation(self):
        head = {"type": "http.response.start", "status": 200}
        body = {"type": "http.response.body", "body": b"not sent"}
        for error, outcome in [
            (BrokenPipeError, "disconnected"),
            (ConnectionResetError, "disconnected"),
            (OSError, "failed"),
            (asyncio.CancelledError, "cancelled"),
        ]:
            for message in (head, body):
                with self.subTest(error=error, message=message["type"]):
                    trace = self.rec.begin(error.__name__ + message["type"], "gemini", "POST")
                    send = mock.AsyncMock()
                    wire = server._Stage1Ingress(trace, None, send)
                    if message is body:
                        await wire.send(head)
                    send.side_effect = error()
                    with self.assertRaises(error) as raised:
                        await wire.send(message)
                    self.assertIs(raised.exception, send.side_effect)
                    reason = "cancelled" if error is asyncio.CancelledError else "completed"
                    self.assertEqual(wire.outcome(close_reason=reason, abort=error.__name__), outcome)
                    self.assertEqual(trace.resp_bytes, 0)
                    self.assertIsNone(trace.marks["first_nonempty"])
                    self.assertIsNone(trace.marks["last_send_done"])

    async def test_overlapping_reads_do_not_double_count_wait(self):
        ready = asyncio.Event()
        release = asyncio.Event()

        async def receive():
            if not ready.is_set():
                ready.set()
                await release.wait()
            self.clock.now += LIMIT
            return {"type": "http.request", "body": b"x"}

        wire = server._Stage1Ingress(self.trace, receive, None, clock=self.clock)
        first = asyncio.create_task(wire.receive())
        await asyncio.wait_for(ready.wait(), 3)
        try:
            await wire.receive()
        finally:
            release.set()
            await first
        self.assertIsNone(self.trace.recv_wait_ns)


class PipelineTests(unittest.IsolatedAsyncioTestCase):
    """Use the registered SDK handler and real lane, executor and cancellation wrappers."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.addCleanup(server.flush_diag_logs)
        self.clock = Clock()
        self.rec = stage1.Recorder(mode="full", clock_ns=self.clock)
        self.legacy = []
        self.buffer = SimpleNamespace(stage1=self.rec, enqueue=self.legacy.append)
        self.proj = self.root / "proj"
        self.proj.mkdir()
        cfg = GatewayConfig(public_base_url="http://127.0.0.1:8787", login_password="test",
                            project_root=self.proj, data_dir=self.root / "data")
        db = self.enterContext(closing(StateDB(data_dir=cfg.data_dir)))
        self.app = server.build_app(cfg, projects_file=self.root / "projects.json",
                                    shared_state_db=db, shared_telemetry_buffer=self.buffer)
        self.handler = self.app.state.mcp._mcp_server.request_handlers[CallToolRequest]

    async def invoke(self, tool="search_files", **arguments):
        async def app(scope, receive, send):
            await receive()
            rpc = CallToolRequest(method="tools/call", params={"name": tool, "arguments": arguments})
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await self.handler(rpc)
            self.assertIsNone(stage1.active_span.get())
            await send({"type": "http.response.body", "body": b"TEST_PRIVATE_RESPONSE"})

        runtime = {"channel_id": "gemini", "telemetry_buffer": self.buffer}
        logger = server.McpSessionLogger(app, SimpleNamespace(stateless=True),
                                         self.root / "mcp.log", v3_runtime=runtime)
        scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": []}
        receive = mock.AsyncMock(return_value={"type": "http.request", "body": b"TEST_PRIVATE_BODY"})
        try:
            await logger(scope, receive, mock.AsyncMock())
        finally:
            self.assertIsNone(stage1.current.get())
            self.assertIsNone(stage1.active_span.get())
            self.assertIsNone(CURRENT_RPC_CONTEXT.get())

    async def test_real_auth_guard_and_raw_asgi_share_one_request_clock(self):
        from mcp.server.auth.provider import AccessToken

        def lookup(token):
            self.clock.now += 3
            return AccessToken(token=token, client_id="local", scopes=["gateway"])

        async def transport(scope, receive, send):
            self.clock.now += 5
            await receive()
            await send({"type": "http.response.start", "status": 200})
            await send({"type": "http.response.body", "body": b"ok"})

        async def receive():
            self.clock.now += 7
            return {"type": "http.request", "body": b"{}"}

        scope = {"type": "http", "method": "POST", "path": "/mcp", "scheme": "http",
                 "query_string": b"", "server": ("127.0.0.1", 8787), "client": ("127.0.0.1", 1234),
                 "headers": [(b"host", b"127.0.0.1:8787"), (b"authorization", b"Bearer TEST_PRIVATE")]}
        with (
            mock.patch.object(self.app.state.oauth_store, "load_access_token", lookup),
            mock.patch.object(self.app.state.mcp.session_manager, "handle_request", transport),
        ):
            await self.app(scope, receive, mock.AsyncMock())
        row, = details(self.rec).values()
        keys = ("auth_lookup_begin", "auth_lookup_end", "auth_pass", "recv_begin", "body_end",
                "response_start", "first_nonempty", "last_send_done")
        self.assertEqual([row[key] for key in keys], [0, 3, 3, 8, 15, 15, 15, 15])
        self.assertEqual(row["recv_wait_ns"], 7)
        self.assertNotIn("TEST_PRIVATE", json.dumps(row))

    async def test_lane_pool_worker_and_resume_are_disjoint(self):
        waiting, queued, release = asyncio.Event(), asyncio.Event(), threading.Event()

        class Lane(asyncio.Semaphore):
            async def acquire(self):
                waiting.set()
                return await super().acquire()

        def search(*args, **kwargs):
            self.clock.now += 11
            return {"ok": True, "matches": []}

        lane = Lane(0)
        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            mock.patch.object(server, "_get_heavy_lane_semaphore", return_value=lane),
            mock.patch.object(server, "_get_heavy_lane_executor", return_value=pool),
            mock.patch.object(server.fs_tools, "search_files", search),
        ):
            pool.submit(release.wait, 10)  # Occupy the sole worker, independently of the lane.
            submit = pool.submit

            def enqueue(fn, *args, **kwargs):
                def job():
                    result = fn(*args, **kwargs)
                    self.clock.now += 3  # after worker_end, before the coroutine resumes
                    return result
                future = submit(job)
                queued.set()
                return future

            with mock.patch.object(pool, "submit", enqueue):
                task = asyncio.create_task(self.invoke(pattern="TEST_PRIVATE_QUERY"))
                try:
                    await asyncio.wait_for(waiting.wait(), 5)
                    self.clock.now += 5
                    lane.release()
                    await asyncio.wait_for(queued.wait(), 5)
                    self.clock.now += 7
                finally:
                    release.set()
                    lane.release()
                    await asyncio.wait_for(task, 5)
        rows = details(self.rec)
        self.assertEqual(len(self.legacy), 1)
        row = rows[self.legacy[0]["request_id"]]
        self.assertTrue(self.legacy[0]["ok"])
        self.assertEqual(row["outcome"], "success")
        self.assertNotIn("TEST_PRIVATE", json.dumps(row))
        span, = row["spans"]
        keys = ("handler_enter", "tool_enter", "lane_wait_begin", "lane_acquired",
                "pool_submit", "worker_start", "worker_end", "await_resume", "tool_exit", "handler_exit")
        self.assertEqual([span[key] for key in keys], [0, 0, 0, 5, 5, 12, 23, 26, 26, 26])
        self.assertEqual(self.rec.snapshot()["gate"]["n"], 1)

    async def test_cancelled_worker_cannot_backfill_finalized_snapshot(self):
        loop = asyncio.get_running_loop()
        started, release = asyncio.Event(), threading.Event()

        def search(*args, **kwargs):
            loop.call_soon_threadsafe(started.set)
            release.wait(10)
            return {"ok": True, "matches": []}

        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            mock.patch.object(server, "_get_heavy_lane_executor", return_value=pool),
            mock.patch.object(server.fs_tools, "search_files", search),
        ):
            task = asyncio.create_task(self.invoke(pattern="test"))
            try:
                await asyncio.wait_for(started.wait(), 5)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
        row, = details(self.rec).values()
        span, = row["spans"]
        self.assertEqual((row["outcome"], span["outcome"]), ("cancelled", "cancelled"))
        self.assertIsNotNone(span["worker_start"])
        self.assertIsNone(span["worker_end"])
        self.assertIsNone(row["last_send_done"])
        self.assertEqual(self.rec.snapshot()["gate"]["n"], 0)

    async def test_sdk_validation_and_business_errors_do_not_enter_gate(self):
        await self.invoke("read_file")  # missing required rel_path
        await self.invoke("read_file", rel_path="TEST_PRIVATE_NOT_FOUND.txt")
        rows = details(self.rec)
        self.assertEqual(len(rows), 2)
        self.assertNotIn("TEST_PRIVATE", json.dumps(rows))
        self.assertTrue(all(row["outcome"] == "failed" for row in rows.values()))
        self.assertEqual(self.rec.snapshot()["gate"]["n"], 0)


class AppDiagnosticsTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_lifespan_oauth_sdk_and_telemetry(self):
        import os

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        project = root / "project"
        project.mkdir()
        (project / "TEST_PRIVATE_FILE.txt").write_text("TEST_PRIVATE_TEXT", encoding="utf-8")
        cfg = GatewayConfig(public_base_url="http://127.0.0.1:8787", login_password="fixture",
                            project_root=project, data_dir=root / "state", enable_dispatch=False)
        self.enterContext(mock.patch.dict(os.environ, {
            "GATEWAY_STAGE1_MODE": "full", "GATEWAY_STAGE1_SAMPLE_RATE": "1",
        }))
        self.enterContext(mock.patch.object(server, "_restart_pending_path", return_value=root / "restart.json"))
        app = server.build_app(cfg, channel_id="gemini", projects_file=root / "projects.json")
        clock = Clock()

        async def post(rid, arguments, *, token, wait=0, disconnect=False):
            payload = json.dumps({
                "jsonrpc": "2.0", "id": rid, "method": "tools/call",
                "params": {"name": "read_file", "arguments": arguments},
            }).encode()
            # Split the JSON inside its RPC method; the body is not an independent JSON per chunk.
            pivot = payload.index(b"tools/call") + 3
            queue = iter([
                (1, {"type": "http.request", "body": payload[:pivot], "more_body": True}),
                (wait, {"type": "http.disconnect"} if disconnect else
                 {"type": "http.request", "body": payload[pivot:], "more_body": False}),
            ])
            frames = []

            async def receive():
                item = next(queue, None)
                if item is None:
                    await asyncio.Future()  # Post-body SSE listener; never fake a client disconnect.
                elapsed, message = item
                clock.now += elapsed
                return message

            before = diagnostics.snapshot()["gate"]["n"]

            async def send(message):
                self.assertEqual(diagnostics.snapshot()["gate"]["n"], before,
                                 "gate must wait for the last successful send")
                frames.append(message)

            scope = {"type": "http", "method": "POST", "path": "/mcp", "scheme": "http",
                     "query_string": b"", "server": ("127.0.0.1", 8787), "client": ("127.0.0.1", 1234),
                     "headers": [
                         (b"host", b"127.0.0.1:8787"), (b"authorization", f"Bearer {token}".encode()),
                         (b"accept", b"application/json, text/event-stream"),
                         (b"content-type", b"application/json"), (b"mcp-protocol-version", b"2025-03-26"),
                     ]}
            await asyncio.wait_for(app(scope, receive, send), 6)
            self.assertIsNone(stage1.current.get())
            self.assertIsNone(CURRENT_RPC_CONTEXT.get())
            status = next((m["status"] for m in frames if m["type"] == "http.response.start"), None)
            body = b"".join(m.get("body") or b"" for m in frames if m["type"] == "http.response.body")
            return status, body, len(payload)

        def rpc_result(body, rid):
            for line in body.splitlines():
                if line.startswith(b"data: "):
                    message = json.loads(line[6:])
                    if message.get("id") == rid:
                        return message["result"]
            self.fail(f"no matching RPC response for {rid}")

        async with app.router.lifespan_context(app):
            buffer = app.state.telemetry_buffer
            self.assertIsInstance(buffer, server.TelemetryBuffer)
            diagnostics = buffer.stage1
            self.assertEqual(diagnostics.mode, "full")
            diagnostics.clock_ns = clock
            db_path = app.state.state_db.db_path
            token = app.state.oauth_store.issue_token("diagnostics-fixture", ["gateway"], None).token
            args = {"rel_path": "TEST_PRIVATE_FILE.txt"}
            status, body, size = await post(1, args, token=token, wait=LIMIT - 1)
            self.assertEqual(status, 200)
            self.assertFalse(rpc_result(body, 1).get("isError"))
            self.assertIn(b"TEST_PRIVATE_TEXT", body)
            for rid, fault in ((2, {"return_value": False}), (3, {"side_effect": RuntimeError("legacy enqueue")})):
                with mock.patch.object(buffer, "enqueue", **fault) as old_queue:
                    status, body, _ = await post(rid, args, token=token, wait=LIMIT)
                    self.assertEqual(status, 200)
                    self.assertFalse(rpc_result(body, rid).get("isError"))
                    old_queue.assert_called_once()
            unavailable, _, _ = await post(4, args, token="TEST_PRIVATE_BAD_BEARER")
            self.assertEqual(unavailable, 401)
            await post(5, args, token=token, disconnect=True)
            status, body, _ = await post(6, {}, token=token)
            self.assertEqual(status, 200)
            self.assertTrue(rpc_result(body, 6)["isError"])
            status, body, _ = await post(7, {"rel_path": "TEST_PRIVATE_MISSING.txt"}, token=token)
            self.assertEqual(status, 200)
            result = rpc_result(body, 7)
            self.assertFalse(result.get("isError"))
            self.assertFalse(json.loads(result["content"][0]["text"])["ok"])
            gate = diagnostics.snapshot()["gate"]
            self.assertEqual((gate["n"], gate["k"], gate["u"]), (3, 2, 0))

        # The actual app owns the pump/DB; shutdown must have flushed it without a manual call.
        with closing(sqlite3.connect(db_path)) as conn:
            self.assertEqual(conn.execute("SELECT closed FROM stage1_run").fetchone(), (1,))
            counts = conn.execute("SELECT sum(requests),sum(n),sum(k),sum(u) FROM stage1_gate").fetchone()
            self.assertEqual(counts, (7, 3, 2, 0))
            rows = {rid: json.loads(raw) for rid, raw in conn.execute(
                "SELECT request_id,details_json FROM stage1_detail"
            )}
            self.assertEqual(len(rows), 7)
            self.assertTrue(all(row["request_id"] == rid for rid, row in rows.items()))
            legacy_ok = [rid for rid, in conn.execute("SELECT request_id FROM tool_telemetry WHERE ok=1")]
        rid, = legacy_ok
        row = rows[rid]
        self.assertEqual((row["channel"], row["outcome"], row["recv_wait_ns"]), ("gemini", "success", LIMIT))
        self.assertEqual((row["req_bytes"], row["body_chunks"]), (size, 2))
        self.assertLessEqual(row["auth_lookup_begin"], row["auth_lookup_end"])
        self.assertLessEqual(row["auth_lookup_end"], row["auth_pass"])
        self.assertLessEqual(row["auth_pass"], row["recv_begin"])
        self.assertLessEqual(row["body_end"], row["spans"][0]["handler_enter"])
        self.assertGreater(row["resp_bytes"], 0)
        self.assertNotIn("TEST_PRIVATE", json.dumps(rows))
        denied, = (r for r in rows.values() if r["outcome"] == "denied")
        self.assertIsNotNone(denied["auth_lookup_end"])
        self.assertIsNone(denied["auth_pass"])
        self.assertEqual(denied["spans"], [])
        disconnected, = (r for r in rows.values() if r["outcome"] == "disconnected")
        self.assertIsNotNone(disconnected["auth_pass"])
        self.assertEqual(disconnected["body_chunks"], 1)
        self.assertIsNone(disconnected["recv_wait_ns"])
        sdk, = (r["spans"][0] for r in rows.values()
                if r["outcome"] == "failed" and r["spans"][0]["tool_enter"] is None)
        business, = (r["spans"][0] for r in rows.values()
                     if r["outcome"] == "failed" and r["spans"][0]["tool_enter"] is not None)
        self.assertIsNotNone(sdk["handler_exit"])
        self.assertIsNone(sdk["worker_start"])
        self.assertIsNotNone(business["worker_start"])
        self.assertIsNotNone(business["await_resume"])


if __name__ == "__main__":
    unittest.main()
