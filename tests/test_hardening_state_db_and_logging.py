"""Phase 3 hardening regression tests for StateDB, OAuthRepo, TelemetryBuffer, and gw_logging."""

from __future__ import annotations

import json
import logging
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import Future
from pathlib import Path
from unittest import mock

from mcp.server.auth.provider import AuthorizationCode

import gw_logging
from v3_state.db import StateDB
from v3_state.oauth_repo import OAuthRepo, hash_token
from v3_state.telemetry import TelemetryBuffer


class TestStateDBHardening(unittest.TestCase):
    def test_bounded_read_semaphore_caps_concurrency_and_releases_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db", max_read_conns=2)
            try:
                active = 0
                max_active = 0
                lock = threading.Lock()
                errors: list[BaseException] = []

                def _worker(idx: int) -> None:
                    nonlocal active, max_active
                    try:
                        with db._read_conn() as conn:
                            with lock:
                                active += 1
                                if active > max_active:
                                    max_active = active
                            conn.execute("SELECT 1").fetchone()
                            time.sleep(0.05)
                            if idx % 2 == 0:
                                raise RuntimeError("simulated reader error")
                    except RuntimeError:
                        pass
                    except BaseException as exc:
                        errors.append(exc)
                    finally:
                        with lock:
                            active -= 1

                threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=5.0)

                self.assertEqual(errors, [])
                self.assertLessEqual(max_active, 2)
                self.assertLessEqual(len(db._all_read_conns), 2)
                self.assertEqual(db._in_flight_reads, 0)
                # Semaphore must be fully released (2 permits available)
                self.assertTrue(db._read_sem.acquire(blocking=False))
                self.assertTrue(db._read_sem.acquire(blocking=False))
                self.assertFalse(db._read_sem.acquire(blocking=False))
                db._read_sem.release()
                db._read_sem.release()
            finally:
                db.close()

    def test_close_drains_in_flight_reads_and_closes_orphan_conns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db", max_read_conns=4, read_drain_timeout_s=2.0)

            # Inject an orphan connection into _read_pool (not in _all_read_conns)
            orphan = sqlite3.connect(str(db.db_path), check_same_thread=False)
            db._read_pool.put(orphan)

            reader_entered = threading.Event()
            allow_exit = threading.Event()
            reader_done = threading.Event()

            def _slow_reader() -> None:
                with db._read_conn() as conn:
                    conn.execute("SELECT 1").fetchone()
                    reader_entered.set()
                    allow_exit.wait(timeout=2.0)
                reader_done.set()

            rt = threading.Thread(target=_slow_reader)
            rt.start()
            self.assertTrue(reader_entered.wait(timeout=2.0))

            # Orphan connection should have been closed when popped by _borrow_read_conn
            with self.assertRaises(sqlite3.ProgrammingError):
                orphan.execute("SELECT 1")

            close_done = threading.Event()

            def _closer() -> None:
                db.close()
                close_done.set()

            ct = threading.Thread(target=_closer)
            ct.start()

            # close() must wait for the in-flight reader before finishing
            time.sleep(0.08)
            self.assertFalse(close_done.is_set())

            allow_exit.set()
            self.assertTrue(reader_done.wait(timeout=2.0))
            self.assertTrue(close_done.wait(timeout=3.0))
            ct.join(timeout=2.0)
            rt.join(timeout=2.0)

            self.assertEqual(db._in_flight_reads, 0)
            self.assertEqual(len(db._all_read_conns), 0)

    def test_close_interrupts_stuck_reader_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db", max_read_conns=2, read_drain_timeout_s=0.1)
            entered = threading.Event()
            release = threading.Event()
            interrupt_called = threading.Event()

            orig_borrow = db._borrow_read_conn

            def _spy_borrow() -> sqlite3.Connection:
                conn = orig_borrow()
                return conn

            def _stuck_reader() -> None:
                with db._read_conn() as conn:
                    orig_interrupt = conn.interrupt

                    def _spy_interrupt() -> None:
                        interrupt_called.set()
                        orig_interrupt()

                    # Wrap via proxy in _in_flight_conns isn't possible on C builtin;
                    # run an interruptible heavy SQLite CTE query instead!
                    entered.set()
                    try:
                        conn.execute(
                            """
                            WITH RECURSIVE cnt(x) AS (
                                SELECT 1
                                UNION ALL
                                SELECT x + 1 FROM cnt WHERE x < 100000000
                            )
                            SELECT COUNT(*) FROM cnt
                            """
                        ).fetchall()
                    except sqlite3.OperationalError:
                        interrupt_called.set()
                    finally:
                        release.set()

            rt = threading.Thread(target=_stuck_reader)
            rt.start()
            self.assertTrue(entered.wait(timeout=2.0))
            time.sleep(0.03)

            db.close()
            self.assertTrue(release.wait(timeout=3.0))
            rt.join(timeout=3.0)
            self.assertTrue(interrupt_called.is_set())
            self.assertEqual(len(db._all_read_conns), 0)

    def test_close_writer_runs_optimize_before_wal_checkpoint_truncate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            executed_sql: list[str] = []

            class _SpyConn:
                def __init__(self, real: sqlite3.Connection) -> None:
                    self._real = real

                def execute(self, sql: str, *args: object, **kwargs: object) -> sqlite3.Cursor:
                    executed_sql.append(sql.strip().upper())
                    return self._real.execute(sql, *args, **kwargs)

                def close(self) -> None:
                    self._real.close()

            def _install_spy() -> None:
                assert db._writer_conn is not None
                db._writer_conn = _SpyConn(db._writer_conn)  # type: ignore[assignment]

            db._submit_write(_install_spy, wait=True)
            db.close()

            self.assertIn("PRAGMA OPTIMIZE", executed_sql)
            self.assertIn("PRAGMA WAL_CHECKPOINT(TRUNCATE)", executed_sql)
            self.assertLess(
                executed_sql.index("PRAGMA OPTIMIZE"),
                executed_sql.index("PRAGMA WAL_CHECKPOINT(TRUNCATE)"),
            )

    def test_close_from_writer_thread_raises_and_writer_exit_fails_pending_futures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                with self.assertRaises(RuntimeError):
                    db._submit_write(db.close, wait=True)

                # Enqueue a pending future with lower priority than shutdown sentinel so it remains
                # queued when _writer_loop exits; top-level try/finally must drain & fail it.
                pending_fut: Future[object] = Future()
                with db._state_lock:
                    seq = next(db._write_seq)
                    db._write_queue.put((99, seq, lambda: 1, (), pending_fut))

                db.close()
                with self.assertRaises(RuntimeError):
                    pending_fut.result(timeout=5.0)
            finally:
                db.close()

    def test_get_job_and_delete_jobs_require_non_empty_channel_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                db.record_job(
                    {
                        "job_id": "job_ch_1",
                        "channel_id": "gemini",
                        "project_name": "proj",
                        "state": "succeeded",
                    }
                )
                # Missing required channel_id must raise TypeError
                with self.assertRaises(TypeError):
                    db.get_job("job_ch_1")  # type: ignore[call-arg]
                with self.assertRaises(TypeError):
                    db.delete_jobs(["job_ch_1"])  # type: ignore[call-arg]

                # Empty or whitespace channel_id must raise ValueError
                for bad_ch in ("", "   "):
                    with self.assertRaises(ValueError):
                        db.get_job("job_ch_1", bad_ch)
                    with self.assertRaises(ValueError):
                        db.delete_jobs(["job_ch_1"], bad_ch, wait=True)

                # Matching channel_id
                rec_match = db.get_job("job_ch_1", "gemini")
                self.assertIsNotNone(rec_match)
                assert rec_match is not None
                self.assertEqual(rec_match["channel_id"], "gemini")

                # Non-matching channel_id must return None
                rec_other = db.get_job("job_ch_1", "chatgpt")
                self.assertIsNone(rec_other)
            finally:
                db.close()

    def test_cross_channel_job_manager_and_delete_jobs_isolation(self) -> None:
        from jobs import JobManager

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            db = StateDB(base / "state.db")
            jm_a = JobManager(base / "data_a", channel_id="gemini", state_db=db)
            jm_b = JobManager(base / "data_b", channel_id="chatgpt", state_db=db)
            try:
                log_a = jm_a.jobs_dir / "job_a_only" / "output.log"
                log_a.parent.mkdir(parents=True, exist_ok=True)
                log_a.write_text("ok", encoding="utf-8")
                db.record_job(
                    {
                        "job_id": "job_a_only",
                        "channel_id": "gemini",
                        "project_name": "proj",
                        "state": "completed",
                        "log_path": str(log_a),
                    },
                    wait=True,
                )

                # 1) JobManager._load_meta must pass self._channel_id to db.get_job
                called_args: list[dict[str, object]] = []
                orig_get_job = db.get_job

                def _spy_get_job(job_id: str, channel_id: str) -> dict[str, object] | None:
                    called_args.append({"job_id": job_id, "channel_id": channel_id})
                    return orig_get_job(job_id, channel_id)

                with mock.patch.object(db, "get_job", side_effect=_spy_get_job):
                    meta_a, _, _ = jm_a._load_meta("job_a_only")
                    meta_b, _, _ = jm_b._load_meta("job_a_only")

                self.assertIsNotNone(meta_a)
                self.assertIsNone(meta_b)
                self.assertEqual(
                    called_args,
                    [
                        {"job_id": "job_a_only", "channel_id": "gemini"},
                        {"job_id": "job_a_only", "channel_id": "chatgpt"},
                    ],
                )

                # 2) delete_jobs with wrong channel_id must NOT delete another channel's job
                deleted_wrong = db.delete_jobs(["job_a_only"], "chatgpt", wait=True)
                self.assertEqual(deleted_wrong, 0)
                self.assertIsNotNone(db.get_job("job_a_only", "gemini"))

                # 3) delete_jobs with matching channel_id deletes cleanly
                deleted_right = db.delete_jobs(["job_a_only"], "gemini", wait=True)
                self.assertEqual(deleted_right, 1)
                self.assertIsNone(db.get_job("job_a_only", "gemini"))
            finally:
                jm_a.close()
                jm_b.close()
                db.close()

    def test_concurrent_close_drain_leaves_zero_leaked_read_conns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db", max_read_conns=4, read_drain_timeout_s=2.0)
            stop_readers = threading.Event()
            started = threading.Event()
            errors: list[BaseException] = []

            def _reader() -> None:
                started.set()
                while not stop_readers.is_set():
                    try:
                        with db._read_conn() as conn:
                            conn.execute("SELECT 1").fetchone()
                            time.sleep(0.005)
                    except RuntimeError:
                        # Expected once db.close() sets _closed = True
                        break
                    except BaseException as exc:
                        errors.append(exc)
                        break

            readers = [threading.Thread(target=_reader) for _ in range(6)]
            for r in readers:
                r.start()
            self.assertTrue(started.wait(timeout=2.0))
            time.sleep(0.03)

            closers = [threading.Thread(target=db.close) for _ in range(3)]
            for c in closers:
                c.start()
            stop_readers.set()

            for c in closers:
                c.join(timeout=5.0)
                self.assertFalse(c.is_alive())
            for r in readers:
                r.join(timeout=5.0)
                self.assertFalse(r.is_alive())

            self.assertEqual(errors, [])
            self.assertEqual(db._in_flight_reads, 0)
            self.assertEqual(len(db._in_flight_conns), 0)
            self.assertEqual(len(db._all_read_conns), 0)
            self.assertTrue(db._read_pool.empty())

    def test_late_migration_exception_releases_sqlite_connection_handle(self) -> None:
        import v3_state.db as db_mod

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "late_fail.sqlite3"
            with mock.patch.object(db_mod, "_COMPOSITE_INDEXES_SQL", "CREATE INDEX broken ON nonexistent_tbl(x);"):
                with self.assertRaises(sqlite3.OperationalError):
                    StateDB(db_path)
            # 若迁移晚期异常未关闭 conn，Windows 上立刻删除库文件会触发 PermissionError (WinError 32)。
            db_path.unlink()
            self.assertFalse(db_path.exists())


class TestOAuthRepoHardening(unittest.TestCase):
    def test_issue_token_and_exchange_code_compensate_on_concurrent_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                repo = OAuthRepo(db, channel_id="gemini", access_token_ttl_s=3600)

                # 1) issue_token concurrent revoke compensation
                orig_upsert = db.upsert_oauth_token
                written_hashes: list[str] = []

                def _upsert_with_concurrent_revoke(*args: object, **kwargs: object) -> object:
                    res = orig_upsert(*args, **kwargs)  # type: ignore[arg-type]
                    written_hashes.append(str(args[1]))
                    # Simulate concurrent revoke bumping _revoke_gen after DB write
                    with repo._lock:
                        repo._revoke_gen["cli_1"] = repo._revoke_gen.get("cli_1", 0) + 1
                    return res

                with mock.patch.object(db, "upsert_oauth_token", side_effect=_upsert_with_concurrent_revoke):
                    with self.assertRaises(ValueError):
                        repo.issue_token("cli_1", ["mcp"], None)

                self.assertEqual(len(written_hashes), 1)
                row = db.get_oauth_token("gemini", written_hashes[0], token_type="access")
                self.assertIsNotNone(row)
                assert row is not None
                self.assertIsNotNone(row["revoked_at"])
                self.assertNotIn(written_hashes[0], repo._access_cache)

                # 2) issue_token expected_revoke_gen pre-check
                with self.assertRaises(ValueError):
                    repo.issue_token("cli_1", ["mcp"], None, expected_revoke_gen=0)

                # 3) exchange_authorization_code concurrent revoke compensation
                auth_code = AuthorizationCode(
                    code="code_race_1",
                    scopes=["mcp"],
                    expires_at=int(time.time()) + 60,
                    client_id="cli_2",
                    code_challenge="chal",
                    redirect_uri="http://localhost:9999/cb",  # type: ignore[arg-type]
                    redirect_uri_provided_explicitly=True,
                )
                repo.save_auth_code(auth_code)
                orig_batch = db.upsert_oauth_tokens_batch
                batch_hashes: list[str] = []

                def _batch_with_concurrent_revoke(records: object, **kwargs: object) -> object:
                    res = orig_batch(records, **kwargs)  # type: ignore[arg-type]
                    for r in records:  # type: ignore[union-attr]
                        batch_hashes.append(str(r["token_hash"]))
                    with repo._lock:
                        repo._revoke_gen["cli_2"] = repo._revoke_gen.get("cli_2", 0) + 1
                    return res

                with mock.patch.object(
                    db, "upsert_oauth_tokens_batch", side_effect=_batch_with_concurrent_revoke
                ):
                    with self.assertRaises(ValueError):
                        repo.exchange_authorization_code("code_race_1", "cli_2")

                self.assertEqual(len(batch_hashes), 2)
                for th in batch_hashes:
                    trow = db.get_oauth_token("gemini", th)
                    self.assertIsNotNone(trow)
                    assert trow is not None
                    self.assertIsNotNone(trow["revoked_at"])
                    self.assertNotIn(th, repo._access_cache)
            finally:
                db.close()

    def test_revoke_fail_closed_evicts_cache_and_auth_codes_even_when_db_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                repo = OAuthRepo(db, channel_id="gemini", access_token_ttl_s=3600)
                tok1 = repo.issue_token("cli_fc", ["mcp"], None)
                tok2 = repo.issue_token("cli_fc", ["mcp"], None)
                repo.save_auth_code(
                    AuthorizationCode(
                        code="fc_code_1",
                        scopes=["mcp"],
                        expires_at=int(time.time()) + 60,
                        client_id="cli_fc",
                        code_challenge="c",
                        redirect_uri="http://localhost:9999/cb",  # type: ignore[arg-type]
                        redirect_uri_provided_explicitly=True,
                    )
                )

                gen_before = repo._revoke_gen.get("cli_fc", 0)
                with mock.patch.object(db, "revoke_oauth_token", side_effect=RuntimeError("db down")):
                    with self.assertRaises(RuntimeError):
                        repo.revoke_token(tok1.token)

                self.assertGreater(repo._revoke_gen.get("cli_fc", 0), gen_before)
                self.assertIsNone(repo.load_access_token(tok1.token))
                self.assertIsNone(repo.load_access_token(tok2.token))
                self.assertIsNone(repo.peek_auth_code("fc_code_1"))

                # Same for revoke_client_tokens
                tok3 = repo.issue_token("cli_fc2", ["mcp"], None)
                repo.save_auth_code(
                    AuthorizationCode(
                        code="fc_code_2",
                        scopes=["mcp"],
                        expires_at=int(time.time()) + 60,
                        client_id="cli_fc2",
                        code_challenge="c",
                        redirect_uri="http://localhost:9999/cb",  # type: ignore[arg-type]
                        redirect_uri_provided_explicitly=True,
                    )
                )
                gen2_before = repo._revoke_gen.get("cli_fc2", 0)
                with mock.patch.object(
                    db, "revoke_oauth_client_tokens", side_effect=RuntimeError("db down")
                ):
                    with self.assertRaises(RuntimeError):
                        repo.revoke_client_tokens("cli_fc2")

                self.assertGreater(repo._revoke_gen.get("cli_fc2", 0), gen2_before)
                self.assertIsNone(repo.load_access_token(tok3.token))
                self.assertIsNone(repo.peek_auth_code("fc_code_2"))
            finally:
                db.close()

    def test_warm_access_cache_respects_concurrent_revoke_gen(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                repo = OAuthRepo(db, channel_id="gemini", access_token_ttl_s=3600)
                tok_a = repo.issue_token("cli_a", ["mcp"], None)
                tok_b = repo.issue_token("cli_b", ["mcp"], None)

                orig_list = db.list_active_oauth_tokens

                def _list_with_concurrent_revoke(*args: object, **kwargs: object) -> list[dict[str, object]]:
                    rows = orig_list(*args, **kwargs)  # type: ignore[arg-type]
                    # cli_a is revoked while _warm_access_cache is mid-flight
                    repo.revoke_client_tokens("cli_a")
                    return rows

                with mock.patch.object(
                    db, "list_active_oauth_tokens", side_effect=_list_with_concurrent_revoke
                ):
                    repo._warm_access_cache()

                self.assertIsNone(repo.load_access_token(tok_a.token))
                self.assertIsNotNone(repo.load_access_token(tok_b.token))
            finally:
                db.close()

    def test_exchange_refresh_token_atomic_validation_and_scope_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                repo = OAuthRepo(db, channel_id="gemini", access_token_ttl_s=3600)
                refresh = repo.issue_refresh("cli_ref", ["read", "write"], "https://example.local")

                # 1) Normal refresh succeeds and populates cache + DB
                new_acc = repo.exchange_refresh_token(refresh.token, "cli_ref")
                self.assertEqual(new_acc.client_id, "cli_ref")
                self.assertEqual(new_acc.scopes, ["read", "write"])
                self.assertEqual(new_acc.resource, "https://example.local")
                self.assertIsNotNone(repo.load_access_token(new_acc.token))

                # 2) Narrowing scopes succeeds
                narrow_acc = repo.exchange_refresh_token(refresh.token, "cli_ref", scopes=["read"])
                self.assertEqual(narrow_acc.scopes, ["read"])

                # 3) Widening scopes fails
                with self.assertRaises(ValueError):
                    repo.exchange_refresh_token(refresh.token, "cli_ref", scopes=["read", "admin"])

                # 4) Wrong client_id fails
                with self.assertRaises(ValueError):
                    repo.exchange_refresh_token(refresh.token, "other_cli")

                # 5) Revoked refresh token fails atomically
                repo.revoke_client_tokens("cli_ref")
                with self.assertRaises(ValueError):
                    repo.exchange_refresh_token(refresh.token, "cli_ref")

                # 6) Expired refresh token fails atomically
                expired_repo = OAuthRepo(db, channel_id="gemini", refresh_token_ttl_s=-10)
                exp_ref = expired_repo.issue_refresh("cli_exp", ["read"], None)
                with self.assertRaises(ValueError):
                    repo.exchange_refresh_token(exp_ref.token, "cli_exp")
            finally:
                db.close()


class TestTelemetryBufferHardening(unittest.TestCase):
    def test_flush_now_bounds_batches_and_counts_dropped_on_db_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                buf = TelemetryBuffer(db, maxsize=100, batch_size=2, prune_on_start=False)
                for i in range(10):
                    buf.enqueue({"ts": time.time(), "tool_name": f"t{i}"})

                flushed = buf.flush_now(max_batches=2, deadline_s=5.0)
                self.assertEqual(flushed, 4)
                self.assertEqual(buf.pending_count, 6)

                # DB error during flush increments dropped_count by failed batch size
                with mock.patch.object(db, "flush_telemetry_batch", side_effect=RuntimeError("db err")):
                    with self.assertRaises(RuntimeError):
                        buf.flush_now(max_batches=1, deadline_s=5.0)
                self.assertEqual(buf.dropped_count, 2)
                self.assertEqual(buf.pending_count, 4)
            finally:
                db.close()

    def test_run_prune_uses_wait_false_and_start_recovers_after_timed_out_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                buf = TelemetryBuffer(db, flush_interval_s=0.05, prune_on_start=False)
                with mock.patch.object(db, "prune_telemetry", return_value=Future()) as spy_prune:
                    buf._run_prune()
                    spy_prune.assert_called_once()
                    self.assertIs(spy_prune.call_args.kwargs.get("wait"), False)

                # Simulate stop() timing out while old thread is still alive with stop_ev set
                old_stop = threading.Event()
                old_stop.set()
                release_old = threading.Event()

                def _dying_thread() -> None:
                    release_old.wait(timeout=2.0)

                old_t = threading.Thread(target=_dying_thread, daemon=True)
                old_t.start()
                try:
                    with buf._lifecycle_lock:
                        buf._thread = old_t
                        buf._active_stop_event = old_stop

                    buf.start()
                    with buf._lifecycle_lock:
                        new_t = buf._thread
                        new_stop = buf._active_stop_event

                    self.assertIsNot(new_t, old_t)
                    self.assertIsNotNone(new_t)
                    assert new_t is not None
                    self.assertTrue(new_t.is_alive())
                    self.assertIsNotNone(new_stop)
                    assert new_stop is not None
                    self.assertFalse(new_stop.is_set())
                finally:
                    release_old.set()
                    old_t.join(timeout=2.0)
                    buf.stop(timeout=2.0, flush=False)
            finally:
                db.close()


class TestGwLoggingHardening(unittest.TestCase):
    def test_windows_safe_rotating_handler_retries_and_cooldown_reopens(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "gateway.jsonl"
            handler = gw_logging._WindowsSafeRotatingFileHandler(
                str(log_path),
                maxBytes=50,
                backupCount=2,
                encoding="utf-8",
                retry_delays=(0.001, 0.001, 0.001),
                cooldown_s=30.0,
            )
            try:
                # 1) Transient PermissionError succeeds on retry #3
                attempts = {"n": 0}
                orig_rotate = handler.rotate

                def _flaky_rotate(src: str, dst: str) -> None:
                    attempts["n"] += 1
                    if attempts["n"] < 3:
                        raise PermissionError(13, "WinError 32 locked")
                    orig_rotate(src, dst)

                handler.stream.write("x" * 60 + "\n")
                handler.stream.flush()
                with mock.patch.object(handler, "rotate", side_effect=_flaky_rotate):
                    handler.doRollover()
                self.assertEqual(attempts["n"], 3)
                self.assertTrue((Path(td) / "gateway.jsonl.1").is_file())
                self.assertEqual(handler._rollover_cooldown_until, 0.0)

                # 2) Persistent PermissionError enters cooldown and reopens current file for append
                handler.stream.write("y" * 60 + "\n")
                handler.stream.flush()
                with mock.patch.object(
                    handler, "rotate", side_effect=PermissionError(13, "WinError 32 permanent")
                ):
                    handler.doRollover()

                self.assertGreater(handler._rollover_cooldown_until, time.monotonic())
                self.assertIsNotNone(handler.stream)
                self.assertFalse(handler.stream.closed)

                rec = logging.LogRecord(
                    name="test",
                    level=logging.INFO,
                    pathname=__file__,
                    lineno=1,
                    msg="after_failed_rollover",
                    args=(),
                    exc_info=None,
                )
                # During cooldown, shouldRollover returns 0
                self.assertEqual(handler.shouldRollover(rec), 0)
                handler.emit(rec)
                handler.flush()
                content = log_path.read_text(encoding="utf-8")
                self.assertIn("after_failed_rollover", content)
            finally:
                handler.close()

    def test_jsonl_formatter_redacts_event_and_extra_and_handles_non_serializable(self) -> None:
        fmt = gw_logging._JsonlRedactingFormatter()

        class _CustomObj:
            def __str__(self) -> str:
                return "Bearer secret_custom_token_1234567890abcdef"

        rec = logging.LogRecord(
            name="gateway.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="hello Bearer secret_msg_token_1234567890abcdef",
            args=(),
            exc_info=None,
        )
        rec.event = "evt Bearer secret_event_token_1234567890abcdef"
        rec.job_id = "job_1"
        rec.project = _CustomObj()
        rec.anomaly_type = {"nested": ["Bearer secret_nested_token_1234567890abcdef"]}

        line = fmt.format(rec)
        parsed = json.loads(line)
        self.assertNotIn("secret_msg_token_1234567890abcdef", parsed["msg"])
        self.assertNotIn("secret_event_token_1234567890abcdef", parsed["event"])
        self.assertNotIn("secret_custom_token_1234567890abcdef", parsed["project"])
        self.assertNotIn(
            "secret_nested_token_1234567890abcdef",
            json.dumps(parsed["anomaly_type"]),
        )


if __name__ == "__main__":
    unittest.main()
