"""Wave 3A regression tests for P2 hardening fixes and exec_guard cleanup."""
from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
import unittest
from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import exec_guard
import fs_git
import verify_runner
from admin.mcp_events import ReviewEvents
from admin.routes_tasks import build_routes
from v3_index import git_engine
from v3_index.daemon import IndexDaemon, IndexState
from v3_state.db import StateDB


class _FakeRequest:
    def __init__(self, *, path_params=None, query_params=None):
        self.path_params = path_params or {}
        self.query_params = query_params or {}


class TestWave3Hardening(unittest.TestCase):
    # 1. fs_git._dirty_pathspecs preserves leading dot on root dotfiles
    def test_fs_git_dirty_pathspecs_preserves_dotfiles(self) -> None:
        entries = [
            {"path": ".editorconfig", "staged": "", "unstaged": "M"},
            {"path": "./.github/workflows/ci.yml", "staged": "M", "unstaged": ""},
            {"path": ".env", "staged": "", "unstaged": "M"},
            {"path": "src/main.py", "staged": "", "unstaged": "M"},
            {"path": "untracked.txt", "staged": "?", "unstaged": "?"},
        ]
        specs = fs_git._dirty_pathspecs(entries, include_staged=True, sensitive_rels={".env"})
        self.assertEqual(
            specs,
            [
                ":(literal).editorconfig",
                ":(literal).github/workflows/ci.yml",
                ":(literal)src/main.py",
            ],
        )

    # 2. verify_runner.run_verify_sync does not hard-wait 5s after stdout EOF
    def test_verify_runner_sync_waits_without_5s_cap_after_stdout_eof(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "data"
            proj = root / "proj"
            proj.mkdir()
            verify_runner.add_project_profile(data_dir, proj, "eof_ok", "python -c \"print(1)\"")

            wait_args: list[tuple[tuple, dict]] = []

            class _FakeStdout:
                def read(self, _n: int) -> bytes:
                    return b""

                def close(self) -> None:
                    pass

            class _FakeProc:
                def __init__(self) -> None:
                    self.stdout = _FakeStdout()
                    self.returncode = 0

                def wait(self, *args, **kwargs):
                    wait_args.append((args, kwargs))
                    return 0

                def poll(self):
                    return 0

                def close(self) -> None:
                    pass

            with (
                mock.patch.object(verify_runner, "spawn_in_job_object", return_value=(_FakeProc(), None)),
                mock.patch.object(verify_runner, "close_job_handle"),
                mock.patch.object(verify_runner, "terminate_process_tree") as mock_term,
            ):
                res = verify_runner.run_verify_sync(data_dir, proj, profile="eof_ok", timeout_s=30)

            self.assertTrue(res["ok"], res)
            self.assertEqual(res["exit_code"], 0)
            self.assertEqual(wait_args, [((), {})])
            mock_term.assert_not_called()

    # 3. exec_guard removed dead regex/set constants and no-op stub
    def test_exec_guard_dead_constants_and_stub_removed(self) -> None:
        removed_names = (
            "_GIT_OPT_ARG",
            "_GIT_GLOBAL_OPTS",
            "_PS_FORCE_FLAG_RE",
            "_PS_DANGEROUS_TARGET_RE",
            "_GIT_GLOBAL_VALUE_OPTS",
            "_GIT_GLOBAL_BOOL_OPTS",
            "_GIT_CONFIG_READONLY_FLAGS",
            "_GIT_CONFIG_WRITE_FLAGS",
            "_check_git_dangerous_subcommand",
        )
        for name in removed_names:
            self.assertFalse(hasattr(exec_guard, name), f"{name} should be removed from exec_guard")

        # Existing guards still behave properly
        self.assertIsNotNone(exec_guard.check_accident_guard("git -c core.sshCommand=evil status"))
        self.assertIsNone(exec_guard.check_accident_guard("git status"))

    # 4. admin/mcp_events.ReviewEvents._schedule retries with backoff after transient error
    def test_mcp_events_schedule_retries_with_backoff_on_transient_error(self) -> None:
        class _FakeTimer:
            def __init__(self, delay, callback):
                self.delay = delay
                self.callback = callback
                self.cancelled = False

            def cancel(self):
                self.cancelled = True

        async def _scenario() -> None:
            events = ReviewEvents(ctx=SimpleNamespace(v3_runtime={}))
            state = {"pending": {"dot_a": {"id": "e1"}}, "calls": 0, "fail": True}

            def _read():
                return {"sub_1": {"pending": dict(state["pending"])}} if state["pending"] else {}

            async def _recover(_sid):
                state["calls"] += 1
                if state["fail"]:
                    raise RuntimeError("transient sqlite lock")

            timers: list[_FakeTimer] = []
            loop = asyncio.get_running_loop()
            orig_call_later = loop.call_later

            def _capture_call_later(delay, cb, *args, **kwargs):
                if getattr(cb, "__name__", "") != "retry_later":
                    return orig_call_later(delay, cb, *args, **kwargs)
                timer = _FakeTimer(delay, lambda: cb(*args))
                timers.append(timer)
                return timer

            events._read = _read  # type: ignore[method-assign]
            events._recover = _recover  # type: ignore[method-assign]

            with mock.patch.object(loop, "call_later", side_effect=_capture_call_later):
                events._schedule("sub_1", None)
                await asyncio.sleep(0)
                for _ in range(10):
                    if timers:
                        break
                    await asyncio.sleep(0.01)

                self.assertEqual(state["calls"], 1)
                self.assertEqual(len(timers), 1)
                self.assertEqual(timers[0].delay, 1)
                self.assertNotIn(("sub_1", None), events._jobs)

                # Trigger 1st retry while still failing -> backoff escalates to 2s
                timers[0].callback()
                for _ in range(10):
                    if len(timers) >= 2:
                        break
                    await asyncio.sleep(0.01)
                self.assertEqual(state["calls"], 2)
                self.assertEqual(timers[1].delay, 2)

                # Trigger 2nd retry and succeed -> error retry counter cleared
                state["fail"] = False
                timers[1].callback()
                for _ in range(10):
                    if state["calls"] >= 3 and ("sub_1", None) not in events._jobs:
                        break
                    await asyncio.sleep(0.01)
                self.assertEqual(state["calls"], 3)
                self.assertNotIn(("sub_1", None), events._error_retries)

                # When no pending items remain, transient error does NOT reschedule
                state["pending"] = {}
                state["fail"] = True
                events._schedule("sub_1", None)
                for _ in range(10):
                    if state["calls"] >= 4 and ("sub_1", None) not in events._jobs:
                        break
                    await asyncio.sleep(0.01)
                self.assertEqual(len(timers), 2)

                # close() cancels active retry timers
                state["pending"] = {"dot_a": {"id": "e1"}}
                events._schedule("sub_1", None)
                for _ in range(10):
                    if len(timers) >= 3:
                        break
                    await asyncio.sleep(0.01)
                self.assertEqual(len(timers), 3)
                await events.close()
                self.assertTrue(timers[2].cancelled)
                self.assertEqual(events._retry_timers, {})

            # sanity: didn't mutate loop permanently
            self.assertEqual(loop.call_later, orig_call_later)

        asyncio.run(_scenario())

    # 5. admin/routes_tasks.api_tasks_workflow uses inspect.signature instead of swallowing TypeError
    def test_routes_tasks_workflow_does_not_swallow_internal_type_error(self) -> None:
        def _build_workflow_handler(workflow_fn):
            dispatcher = SimpleNamespace(get_task_workflow=workflow_fn)
            ctx = SimpleNamespace(agent_dispatcher=dispatcher)
            with mock.patch(
                "admin.routes_tasks.apply_route_policy",
                side_effect=lambda path, ep, **_kw: SimpleNamespace(path=path, endpoint=ep),
            ):
                routes = build_routes(ctx)
            for route in routes:
                if getattr(route, "path", "") == "/admin/api/tasks/{task_id:str}/workflow":
                    return route.endpoint
            self.fail("workflow route not registered")

        # 5a: Function accepting channel raises internal TypeError -> must propagate, called once
        calls_err: list[tuple] = []

        def _buggy_workflow(task_id: str, channel: str = ""):
            calls_err.append((task_id, channel))
            raise TypeError("internal bug inside workflow_fn")

        handler_err = _build_workflow_handler(_buggy_workflow)
        with self.assertRaisesRegex(TypeError, "internal bug inside workflow_fn"):
            asyncio.run(
                handler_err(_FakeRequest(path_params={"task_id": "t1"}, query_params={"channel": "gemini"}))
            )
        self.assertEqual(calls_err, [("t1", "gemini")])

        # 5b: Legacy function not accepting channel -> called once without channel
        calls_legacy: list[str] = []

        def _legacy_workflow(task_id: str):
            calls_legacy.append(task_id)
            return {"ok": True, "task_id": task_id}

        handler_legacy = _build_workflow_handler(_legacy_workflow)
        resp = asyncio.run(
            handler_legacy(_FakeRequest(path_params={"task_id": "t2"}, query_params={"channel": "chatgpt"}))
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.body), {"ok": True, "task_id": "t2"})
        self.assertEqual(calls_legacy, ["t2"])

        # 5c: Function accepting **kwargs receives channel
        calls_kw: list[tuple] = []

        def _kw_workflow(task_id: str, **kwargs):
            calls_kw.append((task_id, kwargs))
            return {"ok": True, "channel": kwargs.get("channel")}

        handler_kw = _build_workflow_handler(_kw_workflow)
        resp_kw = asyncio.run(
            handler_kw(_FakeRequest(path_params={"task_id": "t3"}, query_params={"channel": "gemini"}))
        )
        self.assertEqual(resp_kw.status_code, 200)
        self.assertEqual(calls_kw, [("t3", {"channel": "gemini"})])

    # 6. v3_index/daemon.run_symbol_backfill_once records fingerprints only after Future succeeds
    def test_daemon_backfill_fingerprint_written_only_after_persistence_success(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            proj.mkdir()
            entry = SimpleNamespace(kind="file", rel_path="app.py", mtime_ns=12345, size=42)
            idx = SimpleNamespace(
                state=IndexState.READY,
                root=proj,
                snapshot_entries_values=lambda: [entry],
            )
            futures: list[Future[int]] = []

            class _FakeDB:
                def get_write_queue_depth(self) -> int:
                    return 0

                def upsert_file_symbols_batch(self, _key, _records, max_files_per_project=20000, wait=False):
                    fut: Future[int] = Future()
                    futures.append(fut)
                    return fut

            class _FakeSymIdx:
                def build_file_symbol_record(self, _root, rel_path, populate_cache=False):
                    return {"rel_path": rel_path, "symbols": []}

            daemon = IndexDaemon(state_db=_FakeDB(), symbol_index=_FakeSymIdx(), enable_symbol_backfill=False)
            key, _ = next(iter([(str(proj.resolve()).lower(), proj.resolve())]))
            # Use daemon's own normalization helper for exact key match
            from v3_index.daemon import _normalize_project_key

            key, _ = _normalize_project_key(proj)
            daemon._indexes[key] = idx  # type: ignore[assignment]

            # 1) Future fails -> fingerprint must NOT be recorded
            res1 = daemon.run_symbol_backfill_once(proj)
            self.assertEqual(res1["files"], 1)
            futures[0].set_exception(RuntimeError("disk full"))
            self.assertNotIn("app.py", daemon._backfill_fingerprints.get(key, {}))

            # 2) Future cancelled -> file is retried, fingerprint still NOT recorded
            res2 = daemon.run_symbol_backfill_once(proj)
            self.assertEqual(res2["files"], 1)
            futures[1].cancel()
            self.assertNotIn("app.py", daemon._backfill_fingerprints.get(key, {}))

            # 3) Future succeeds -> fingerprint IS recorded, next run skips file
            res3 = daemon.run_symbol_backfill_once(proj)
            self.assertEqual(res3["files"], 1)
            futures[2].set_result(1)
            self.assertEqual(daemon._backfill_fingerprints[key]["app.py"], (12345, 42))

            res4 = daemon.run_symbol_backfill_once(proj)
            self.assertEqual(res4["files"], 0)

    # 7. v3_index/git_engine._get_status_via_cli rejects mismatched status/log HEAD and avoids stale caching
    def test_git_engine_head_mismatch_does_not_cache_stale_log(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            sha_status = "a" * 40
            sha_log = "b" * 40
            (repo / ".git").mkdir()
            (repo / ".git" / "objects").mkdir()
            (repo / ".git" / "refs").mkdir()
            (repo / ".git" / "HEAD").write_text(f"{sha_status}\n", encoding="utf-8")

            def _make_fake_run(log_sha: str):
                def _fake_run(_root, args, timeout=15):
                    if "status" in args:
                        return subprocess.CompletedProcess(
                            args, 0,
                            stdout=f"# branch.oid {sha_status}\n# branch.head main\n",
                            stderr="",
                        )
                    return subprocess.CompletedProcess(
                        args, 0,
                        stdout=f"{log_sha}\x1f1700000000\x1falice\x1fcommit msg\n",
                        stderr="",
                    )
                return _fake_run

            git_engine.invalidate_git_cache(repo)
            try:
                with mock.patch.object(git_engine, "_run_git_cli", side_effect=_make_fake_run(sha_log)):
                    out_mismatch = git_engine._get_status_via_cli(
                        repo.resolve(), include_log=True, log_limit=5
                    )
                    self.assertTrue(out_mismatch["ok"])
                    self.assertEqual(out_mismatch["head"], sha_status)
                    self.assertEqual(out_mismatch["commits"], [])

                    # Ensure get_git_status_fast path does not populate _GIT_LOG_CACHE with mismatched data
                    git_engine.get_git_status_fast(repo.resolve(), include_log=True, log_limit=5)
                shallow_sig = git_engine._compute_shallow_sig(repo.resolve())
                norm_root = git_engine._norm_path(str(repo.resolve()))
                self.assertIsNone(git_engine._get_cached_log(norm_root, sha_status, shallow_sig, 5))
                self.assertIsNone(git_engine._get_cached_log(norm_root, sha_log, shallow_sig, 5))

                # Matching HEAD succeeds and populates cache
                with mock.patch.object(git_engine, "_run_git_cli", side_effect=_make_fake_run(sha_status)):
                    git_engine.get_git_status_fast(repo.resolve(), include_log=True, log_limit=5)
                cached = git_engine._get_cached_log(norm_root, sha_status, shallow_sig, 5)
                self.assertIsNotNone(cached)
                self.assertEqual(cached[0]["hash"], sha_status)
            finally:
                git_engine.invalidate_git_cache(repo)

    # 8. v3_state/db.get_telemetry_summary executes aggregate and percentile queries in one read transaction
    def test_state_db_telemetry_summary_single_read_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                db.flush_telemetry_batch(
                    [
                        {
                            "tool_name": "read_file",
                            "ok": True,
                            "e2e_ms": 10.0,
                            "tool_ms": 8.0,
                            "overhead_ms": 2.0,
                            "loop_lag_ms": 0.5,
                        },
                        {
                            "tool_name": "read_file",
                            "ok": True,
                            "e2e_ms": 30.0,
                            "tool_ms": 25.0,
                            "overhead_ms": 5.0,
                            "loop_lag_ms": 1.5,
                        },
                    ],
                    wait=True,
                )

                executed_sql: list[str] = []
                orig_read_conn = db._read_conn

                from contextlib import contextmanager

                class _TracingConn:
                    def __init__(self, inner):
                        self._inner = inner

                    def execute(self, sql, *args, **kwargs):
                        executed_sql.append(" ".join(str(sql).split()))
                        return self._inner.execute(sql, *args, **kwargs)

                    @property
                    def in_transaction(self):
                        return self._inner.in_transaction

                @contextmanager
                def _traced_read_conn():
                    with orig_read_conn() as conn:
                        yield _TracingConn(conn)

                with mock.patch.object(db, "_read_conn", side_effect=_traced_read_conn):
                    summary = db.get_telemetry_summary(since_ts=0.0)

                self.assertEqual(summary["total_calls"], 2)
                self.assertEqual(summary["ok_calls"], 2)
                self.assertEqual(len(executed_sql), 4)
                self.assertEqual(executed_sql[0], "BEGIN")
                self.assertIn("GROUP BY tool_name", executed_sql[1])
                self.assertIn("ORDER BY e2e_ms ASC", executed_sql[2])
                self.assertEqual(executed_sql[3], "COMMIT")
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
