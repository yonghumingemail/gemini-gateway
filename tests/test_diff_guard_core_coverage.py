"""Focused unit tests covering 22 core guard/rejection branches across gateway modules."""
from __future__ import annotations

import asyncio
import errno
import json
import logging.handlers
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from admin import save_projects
import agent_dispatch
import autostart_launcher
import config
import exec_guard
import fs_backup
import fs_git
import fs_read
import fs_write
import gw_logging
import jobs
import path_guard
import process_monitor
import server


def _extract_tool_result(raw_res) -> dict:
    if isinstance(raw_res, tuple) and len(raw_res) == 2 and isinstance(raw_res[1], dict):
        return raw_res[1]
    if isinstance(raw_res, dict):
        return raw_res
    if isinstance(raw_res, list) and raw_res:
        txt = getattr(raw_res[0], "text", None)
        if txt:
            return json.loads(txt)
    raise AssertionError(f"Unexpected call_tool result: {raw_res!r}")


class TestDiffGuardCoreCoverage(unittest.TestCase):
    # 1. agent_dispatch.py:3008 — MULTIPLE_ACTIVE_TASKS when >1 running tasks exist
    def test_agent_dispatch_interrupt_multiple_active_tasks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            proj.mkdir()

            dispatcher = object.__new__(agent_dispatch.AgentDispatcher)
            dispatcher._state_db = None
            dispatcher._mem_lock = threading.Lock()
            dispatcher._mem_by_task_id = {
                "task-1": {"task_id": "task-1", "state": "running", "project_root": str(proj)},
                "task-2": {"task_id": "task-2", "state": "running", "project_root": str(proj)},
            }

            with mock.patch.object(agent_dispatch, "get_project_write_running", return_value=None):
                res = dispatcher.interrupt_task(task_id="", project_root=proj)

            self.assertFalse(res["ok"])
            self.assertEqual(res["code"], "MULTIPLE_ACTIVE_TASKS")
            self.assertEqual(res["error_code"], "MULTIPLE_ACTIVE_TASKS")
            self.assertTrue(res["stop_polling"])
            self.assertEqual(set(res["active_task_ids"]), {"task-1", "task-2"})

    def test_autostart_rejects_non_200_health(self) -> None:
        with mock.patch("http.client.HTTPConnection") as connection:
            connection.return_value.getresponse.return_value.status = 503
            with self.assertRaisesRegex(RuntimeError, "503"):
                autostart_launcher.lifecycle.local_json("/health")

    # 3. config.py:373 — _atomic_write_text exhausts retry_delays on persistent PermissionError
    def test_config_atomic_write_exhausts_permission_retries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "settings.json"
            with (
                mock.patch.object(config.os, "replace", side_effect=PermissionError("locked")) as mock_replace,
                mock.patch.object(config.time, "sleep") as mock_sleep,
            ):
                with self.assertRaises(PermissionError):
                    config._atomic_write_text(target, '{"ok": true}')

            import win_platform

            expected_retries = len(win_platform._ATOMIC_REPLACE_RETRY_DELAYS_S) if os.name == "nt" else 0
            self.assertEqual(mock_replace.call_count, expected_retries + 1)
            self.assertEqual(mock_sleep.call_count, expected_retries)
            self.assertEqual(list(Path(td).glob("*.tmp")), [])

    # 4. exec_guard.py:427 — _check_git_dangerous_subcommand returns None when idx >= len(tokens)
    def test_exec_guard_git_no_subcommand_returns_none(self) -> None:
        self.assertIsNone(exec_guard._check_git_dangerous_subcommand("git", "git --no-pager -C repo"))
        self.assertIsNone(exec_guard._check_git_dangerous_subcommand("git", "git --"))

    # 5a. fs_backup.py:846 — undo move catches PathEscapeError inside lock re-validation
    def test_fs_backup_undo_move_path_escape_inside_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            (root / "dst.txt").write_text("hello", encoding="utf-8")

            bid = fs_backup._record_move_backup("src.txt", "dst.txt", root, data_dir, meta_moved=False)
            self.assertTrue(bid)

            real_resolve = fs_backup.resolve_writable_path
            calls = {"n": 0}

            def _flaky_resolve(r: Path, rel: str) -> Path:
                calls["n"] += 1
                # Calls 1 & 2 are pre-lock checks (lines 773, 824); fail on call 4 (line 844 inside lock)
                if calls["n"] == 4:
                    raise path_guard.PathEscapeError("simulated toctou escape")
                return real_resolve(r, rel)

            with mock.patch.object(fs_backup, "resolve_writable_path", side_effect=_flaky_resolve):
                res = fs_backup.restore_backup(data_dir, bid, expected_root=root)

            self.assertFalse(res["ok"])
            self.assertIn("simulated toctou escape", res["error"])

    # 5b. fs_backup.py:864 — undo move rejects when dst_meta exists but is a directory
    def test_fs_backup_undo_move_dst_meta_not_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            (root / "dst.txt").write_text("hello", encoding="utf-8")
            (root / "dst.txt.meta").mkdir()

            bid = fs_backup._record_move_backup("src.txt", "dst.txt", root, data_dir, meta_moved=True)
            self.assertTrue(bid)

            res = fs_backup.restore_backup(data_dir, bid, expected_root=root)
            self.assertFalse(res["ok"])
            self.assertIn(".meta", res["error"])

    def test_git_history_reports_failed_command(self) -> None:
        def resolved(digit):
            return subprocess.CompletedProcess(["git"], 0, stdout=digit * 40 + "\n", stderr="")

        cases = (
            ("rev_parse_oserror", [OSError("git missing")], "rev-parse"),
            ("show_timeout", [resolved("a"), subprocess.TimeoutExpired(cmd="git", timeout=20)], "git show"),
            ("show_nonzero", [resolved("b"), subprocess.CompletedProcess(
                ["git"], 128, stdout="", stderr="fatal: bad object")], "fatal: bad object"),
        )
        for case, replies, message in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                with mock.patch.object(fs_git.subprocess, "run", side_effect=replies):
                    result = fs_git.git_history(Path(td), commit="abc1234", _verified_toplevel=True)
                self.assertFalse(result["ok"])
                self.assertIn(message, result["error"])
    # 7. fs_read.py:3559, 3563, 3576, 3647 — _build_repo_map_preview guard returns
    def test_fs_read_repo_map_preview_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            sample = root / "app.py"
            sample.write_text("def foo():\n    pass\n", encoding="utf-8")

            # 3559: symbol_index is None
            self.assertIsNone(fs_read._build_repo_map_preview(root, ["app.py"], None))

            # 3563: _cache is None
            no_cache_idx = SimpleNamespace(_cache=None, _lock=None)
            self.assertIsNone(fs_read._build_repo_map_preview(root, ["app.py"], no_cache_idx))

            # 3576: cache.items() raises Exception
            class _BrokenCache:
                def items(self):
                    raise RuntimeError("cache corrupted")

            broken_idx = SimpleNamespace(_cache=_BrokenCache(), _lock=None)
            self.assertIsNone(fs_read._build_repo_map_preview(root, ["app.py"], broken_idx))

            # 3647: cached_by_rel non-empty, but no output lines produced (empty symbol names)
            cache_key = os.path.normcase(str(sample))
            empty_rec = SimpleNamespace(qualified_name="", name="")
            empty_lines_idx = SimpleNamespace(
                _cache={cache_key: (1, 10, "py", (empty_rec,), 2, False)},
                _lock=None,
            )
            self.assertIsNone(fs_read._build_repo_map_preview(root, ["app.py"], empty_lines_idx))

    # 8a. fs_write.py:1642 — move_file catches PathEscapeError on dst_path inside lock
    def test_fs_write_move_file_dst_escape_inside_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            (root / "a.txt").write_text("content", encoding="utf-8")

            real_resolve = fs_write.resolve_writable_path
            calls = {"n": 0}

            def _flaky_resolve(r: Path, rel: str) -> Path:
                calls["n"] += 1
                # Calls 1 & 2 are pre-lock (lines 1613-1614); call 4 is dst_path inside lock (line 1640)
                if calls["n"] == 4:
                    raise path_guard.PathEscapeError("dst escape inside lock")
                return real_resolve(r, rel)

            with mock.patch.object(fs_write, "resolve_writable_path", side_effect=_flaky_resolve):
                res = fs_write.move_file(root, "a.txt", "b.txt", sync_unity_meta=False, data_dir=data_dir)

            self.assertFalse(res["ok"])
            self.assertIn("dst escape inside lock", res["error"])

    # 8b. fs_write.py:1660 — move_file rejects when src_meta is file and dst_meta already exists
    def test_fs_write_move_file_dst_meta_already_exists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            (root / "a.txt").write_text("a", encoding="utf-8")
            (root / "a.txt.meta").write_text("meta-a", encoding="utf-8")
            (root / "b.txt.meta").write_text("meta-b", encoding="utf-8")

            res = fs_write.move_file(root, "a.txt", "b.txt", sync_unity_meta=True, data_dir=data_dir)
            self.assertFalse(res["ok"])
            self.assertIn("b.txt.meta", res["error"])

    # 9. gw_logging.py:108 — doRollover re-raises OSError when winerror != 32
    def test_gw_logging_rollover_reraises_non_winerror_32(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "gw.log"
            handler = gw_logging._WindowsSafeRotatingFileHandler(
                log_path,
                maxBytes=100,
                backupCount=1,
                retry_delays=(0.0,),
            )
            try:
                err = OSError(errno.ENOSPC, "No space left on device")
                if hasattr(err, "winerror"):
                    err.winerror = 112
                with mock.patch.object(logging.handlers.RotatingFileHandler, "doRollover", side_effect=err):
                    with self.assertRaises(OSError) as ctx:
                        handler.doRollover()
                self.assertNotEqual(getattr(ctx.exception, "winerror", None), 32)
            finally:
                handler.close()

    # 10. jobs.py:759 — _is_path_within_jobs_dir returns False when commonpath raises ValueError
    def test_jobs_is_path_within_jobs_dir_commonpath_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jm = jobs.JobManager(data_dir=Path(td), channel_id="unit-test")
            try:
                with mock.patch.object(jobs.os.path, "commonpath", side_effect=ValueError("different drives")):
                    self.assertFalse(jm._is_path_within_jobs_dir(Path(td) / "jobs" / "j1" / "output.log"))
            finally:
                jm.close()

    # 11. path_guard.py:283 — resolve_writable_path rejects when resolved == real_root
    def test_path_guard_resolve_writable_path_resolved_equals_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_root_str = os.path.realpath(root)

            # Direct "." is rejected at line 278
            with self.assertRaises(path_guard.PathEscapeError):
                path_guard.resolve_writable_path(root, ".")

            # Simulate resolved == real_root after cur != real_root to cover line 283
            with mock.patch.object(path_guard.os.path, "realpath", return_value=real_root_str):
                with self.assertRaises(path_guard.PathEscapeError):
                    path_guard.resolve_writable_path(root, "sub")

    # 12. process_monitor.py:59, 61, 66 — _is_structured_json_heartbeat rejection paths
    def test_process_monitor_structured_json_heartbeat_rejections(self) -> None:
        # 59: invalid JSON inside braces -> ValueError
        self.assertFalse(process_monitor._is_structured_json_heartbeat("{invalid json}"))
        # 61: empty dict
        self.assertFalse(process_monitor._is_structured_json_heartbeat("{}"))
        # 66: status == "failed"
        self.assertFalse(process_monitor._is_structured_json_heartbeat('{"status": "failed"}'))

    # 13. server.py:2117 — _job_matches_root returns False when os.path.realpath raises OSError
    def test_server_workspace_snapshot_job_matcher_realpath_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            projects_file = base / "projects.json"
            proj.mkdir()
            (proj / "main.py").write_text("x = 1\n", encoding="utf-8")

            save_projects(
                projects_file,
                {
                    "projects": {"main": str(proj.resolve())},
                    "active": "main",
                    "recent": [],
                    "default": str(proj.resolve()),
                },
            )
            cfg = config.GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                exec_armed=False,
                enable_dispatch=False,
            )
            app = server.build_app(cfg, projects_file=projects_file)
            sentinel = "BAD_JOB_ROOT_SENTINEL"
            real_realpath = os.path.realpath

            def _guarded_realpath(p, *args, **kwargs):
                if str(p) == sentinel:
                    raise OSError("unresolvable root")
                return real_realpath(p, *args, **kwargs)

            try:
                fake_jobs = {
                    "ok": True,
                    "jobs": [{"job_id": "j-err", "project_root": sentinel, "project": "main"}],
                }
                with (
                    mock.patch.object(app.state.job_manager, "list_jobs", return_value=fake_jobs),
                    mock.patch.object(server.os.path, "realpath", side_effect=_guarded_realpath),
                ):
                    raw = asyncio.run(app.state.mcp.call_tool("workspace_snapshot", {"project": ""}))
                res = _extract_tool_result(raw)
                self.assertTrue(res.get("ok"))
                self.assertEqual(res.get("recent_jobs"), [])
            finally:
                app.state.job_manager.close()
                state_db = getattr(app.state, "state_db", None)
                if state_db is not None and hasattr(state_db, "close"):
                    state_db.close()


if __name__ == "__main__":
    unittest.main()
