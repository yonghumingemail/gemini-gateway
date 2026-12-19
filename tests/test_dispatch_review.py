"""Task dispatch, one-shot recovery and manual-review contracts (local fixtures only)."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import agent_dispatch as ad
from config import GatewayConfig
from v3_state.db import StateDB


class _Jobs:
    is_closing = False

    def __init__(self, path):
        self.jobs_dir = path
        self.callbacks = {}

    def start_job(self, **kwargs):
        self.callbacks[kwargs["job_id_override"]] = kwargs["on_finish_callback"]
        return object(), None

    def read_log_text(self, task_id, max_bytes):
        return "z" * 5000, 5000, False

    def kill_job(self, task_id):
        callback = self.callbacks.pop(task_id, None)
        if callback is None:
            return {"ok": False, "error_code": "NOT_FOUND"}
        terminal = {"state": "killed", "duration_ms": 37, "tree_kill_confirmed": True}
        callback(terminal)
        return {"ok": True, **terminal}


class TestDispatchReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.proj = base / "project"
        self.proj.mkdir()
        self.cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787", project_root=self.proj,
            data_dir=base / "data", login_password="pw", port=8787, enable_dispatch=True,
            agent_presets={"demo": {"exe": sys.executable, "args": ["-V"], "prompt_mode": "stdin"}},
        )
        self.jobs = _Jobs(base / "jobs")
        self.mem = ad.AgentDispatcher(self.cfg, self.jobs)
        self.db = StateDB(base / "tasks.db")
        self.addCleanup(self.db.close)
        self.sql = ad.AgentDispatcher(self.cfg, self.jobs, state_db=self.db)
        toast = patch.object(ad, "_notify_task_terminal_toast")
        toast.start()
        self.addCleanup(toast.stop)

    def dispatch(self, d, **kwargs):
        res = d.dispatch_task(project_root=self.proj, project_name="demo", preset="demo",
                              prompt="Review", **kwargs)
        self.assertTrue(res["ok"], res)
        return res

    def finish(self, tid):
        self.jobs.callbacks[tid]({"state": "completed", "exit_code": 0, "duration_ms": 41})

    def init_dirty_repo(self):
        subprocess.run(["git", "init", "-q"], env=os.environ.copy(), cwd=self.proj, check=True)
        (self.proj / "prior.txt").write_text("untouched", encoding="utf8")

    def test_duplicate_skips_git_baseline_and_retains_db_guard(self):
        for d in (self.mem, self.sql):
            with patch.object(ad, "_capture_dispatch_git_baseline", return_value=("", {}, True)) as capture:
                first = self.dispatch(d, idempotency_key="same")
                again = self.dispatch(d, idempotency_key="same")
                self.assertEqual(first["task_id"], again["task_id"])
                self.assertTrue(again["deduplicated"])
                capture.assert_called_once()
            if d is self.sql:
                with patch.object(self.db, "get_agent_task_by_request_id", return_value=None):
                    self.assertTrue(self.dispatch(d, idempotency_key="same")["deduplicated"])

    def test_terminal_core_event_and_manual_review_do_not_dispatch_or_consume_wakeup(self):
        for d in (self.mem, self.sql):
            with self.subTest(sql_backed=d is self.sql):
                events = []

                class RecordingBus:
                    def publish(self, topic, event, payload):
                        events.append((topic, event, payload))
                        return 1

                d.set_event_bus(RecordingBus())
                tid = self.dispatch(d)["task_id"]
                self.assertFalse(d.transition_task_review(tid))
                self.finish(tid)
                self.assertIn(("core", "agent_task_terminal"), [(topic, event) for topic, event, _ in events])
                self.assertNotIn("session_probe", [event for _, event, _ in events])
                row = d._load_task(tid)
                status = d.get_task_status(task_id=tid)
                self.assertEqual((status["review_status"], status["revision"]), ("pending_review", row["revision"]))
                self.assertTrue({"wakeup_status", "wakeup_reason", "review_url"}.isdisjoint(status))
                self.assertTrue(d.transition_task_review(tid))
                self.assertFalse(d.transition_task_review(tid))
                self.assertFalse(d._finalize_selected(d._load_task(tid), state="failed", review_bundle_json='{"fake": 1}'))
                self.assertEqual(d.list_tasks(include_bundle=False)[0]["review_status"], "reviewed")
                admin_tid = self.dispatch(d, source="admin")["task_id"]
                self.finish(admin_tid)
                self.assertFalse(d.transition_task_review(admin_tid))

    def test_non_git_explicit_scope_fails_including_strict_readonly(self):
        (self.proj.parent / ".git").mkdir()
        self.assertFalse(ad._is_git_repo_dir(self.proj))
        for scope in ([], ["code.py"], None):
            tid = self.dispatch(self.mem, allowed_write_files=scope)["task_id"]
            self.finish(tid)
            status = self.mem.get_task_status(task_id=tid)
            self.assertFalse(status["review_bundle"]["is_git_repo"])
            if scope is None:
                self.assertEqual(status["state"], "succeeded")
            else:
                self.assertEqual(status["state"], "failed")
                self.assertEqual(status["error_code"], "REVIEW_UNAVAILABLE")
        (self.proj / ".git").write_text("gitdir: elsewhere")
        self.assertTrue(ad._is_git_repo_dir(self.proj))

    def test_errors_first_and_timeout_and_early_error(self):
        cases = [
            {"ok": False, "exit_code": 4, "duration_ms": 15, "output": "FIRST\n" + "x" * 3100},
            {"ok": False, "error": "Timeout", "output": "FIRST", "truncated": True},
            {"ok": False, "error": "Early startup failure"},
        ]
        for case in cases:
            with patch.object(ad, "get_project_profiles", return_value={"unit": {}}), \
                    patch.object(ad, "run_verify_sync", return_value=case) as run:
                tid = self.dispatch(self.mem, verify_profile="unit")["task_id"]
                self.finish(tid)
            self.assertEqual(run.call_args.kwargs["max_output_chars"], 2000)
            status = self.mem.get_task_status(task_id=tid, detail="compact")
            self.assertEqual(status["state"], "verify_failed")
            b = status["review_bundle"]
            self.assertEqual(b["verify_exit_code"], case.get("exit_code"))
            self.assertEqual(b["verify_duration_ms"], case.get("duration_ms"))
            self.assertEqual(b["verify_summary_truncated"], "output" in case)
            if "output" in case:
                self.assertIn("FIRST", b["verify_summary"])
            if "error" in case:
                self.assertIn(case["error"], b["verify_summary"])
            self.assertLessEqual(len(b["verify_summary"]), 2000)
            self.assertTrue(b["log_tail_truncated"])
            self.assertEqual(set(b["timings"]), {"prep_git_ms", "cli_exec_ms",
                                                "finalize_git_ms", "verify_ms"})
            self.assertEqual(b["timings"]["cli_exec_ms"], 41)

    def test_monitor_marks_tail_after_flush_and_diff_marks_clipping(self):
        mon = ad.AgentStreamMonitor(review_tail_bytes=256)
        mon.feed_bytes(b"x" * 256)
        self.assertFalse(mon.snapshot_review_summary()["log_tail_truncated"])
        mon.feed_bytes(b"y" * 800)
        mon.flush()
        self.assertTrue(mon.snapshot_review_summary()["log_tail_truncated"])
        meta = {}
        with patch.object(ad, "_run_git_capture", return_value=(True, "x" * 100000)):
            ad._collect_git_head_and_diff_summary(self.proj, "", collect_meta=meta)
        self.assertTrue(meta["diff_stat_truncated"])

    def test_compact_preserves_head_and_mcp_hides_internal_path(self):
        row = {"state": "succeeded", "review_bundle_json": json.dumps({
            "verify_summary": "FIRST" + "a" * 1800, "final_text_path": "jobs/t/final_text.md"})}
        self.assertIn("final_text_path", self.mem._format_task_row(row, strip_paths=False)["review_bundle"])
        status = self.mem._apply_detail_mode(self.mem._format_task_row(row), "compact")
        b = status["review_bundle"]
        self.assertNotIn("final_text_path", b)
        self.assertTrue(b["verify_summary"].startswith("FIRST"))
        self.assertTrue(b["verify_summary_truncated"])

    def test_restart_recovers_only_fresh_changes_once_even_with_concurrent_reads(self):
        self.init_dirty_repo()
        tid = self.dispatch(self.sql)["task_id"]
        (self.proj / "after.txt").write_text("unattributed")
        with patch.object(ad, "_collect_git_head_and_diff_summary", wraps=ad._collect_git_head_and_diff_summary) as git:
            restarted = self.restart()
            self.assertEqual(restarted.list_tasks()[0]["state"], "orphaned")
            self.assertFalse(restarted.get_task_status(task_id=tid, project_name="other")["ok"])
            git.assert_not_called()
            with ThreadPoolExecutor(4) as pool:
                results = list(pool.map(lambda _: restarted.get_task_status(task_id=tid), range(4)))
            results.append(restarted.get_task_status(task_id=tid))
            git.assert_called_once()
        for result in results:
            b = result["review_bundle"]
            self.assertTrue(b["orphan_dirty_checked"])
            self.assertEqual(b["changed_files"], ["after.txt"])
            self.assertTrue(b["orphan_dirty_notice"])
            self.assertNotIn("baseline_meta_json", result)
            self.assertNotIn("pre_dirty_fingerprints", str(result))

    def test_deleted_project_skips_git_and_cancel_uses_saved_fingerprints(self):
        tid = self.dispatch(self.sql)["task_id"]
        restarted = self.restart()
        self.proj.rmdir()
        with patch.object(ad, "_collect_git_head_and_diff_summary") as git:
            self.assertEqual(restarted.get_task_status(task_id=tid)["state"], "orphaned")
            git.assert_not_called()
        self.proj.mkdir()
        self.init_dirty_repo()
        tid = self.dispatch(restarted)["task_id"]
        (self.proj / "changed.txt").write_text("cancelled")
        self.assertTrue(restarted.interrupt_task(task_id=tid)["ok"])
        status = restarted.get_task_status(task_id=tid)
        self.assertEqual(status["state"], "cancelled")
        self.assertEqual(status["review_status"], "none")
        self.assertEqual(status["review_bundle"]["changed_files"], ["changed.txt"])

    def test_unborn_empty_is_a_successful_baseline(self):
        subprocess.run(["git", "init", "-q"], env=os.environ.copy(), cwd=self.proj, check=True)
        self.assertEqual(ad._capture_dispatch_git_baseline(self.proj), ("", {}, True))
        tid = self.dispatch(self.sql, allowed_write_files=[])["task_id"]
        info = json.loads(self.db.get_agent_task(tid)["baseline_meta_json"])
        self.assertIs(info["baseline_ok"], True)
        self.assertEqual(info["pre_dirty_fingerprints"], {})
        self.finish(tid)
        status = self.sql.get_task_status(task_id=tid)
        self.assertEqual(status["state"], "succeeded")
        self.assertTrue(status["review_bundle"]["baseline_ok"])

    def test_failed_dispatch_status_not_reinterpreted_as_clean_after_recovery(self):
        self.init_dirty_repo()
        with patch.object(ad, "_run_git_capture", return_value=(False, "")):
            tid = self.dispatch(self.sql, allowed_write_files=[])["task_id"]
            orphan = self.dispatch(self.sql, allowed_write_files=["code.py"])["task_id"]
        info = json.loads(self.db.get_agent_task(tid)["baseline_meta_json"])
        self.assertIs(info["baseline_ok"], False)
        self.assertIsNone(info["pre_dirty_fingerprints"])
        self.assertTrue(ad._capture_dispatch_git_baseline(self.proj)[2])
        self.finish(tid)
        restarted = self.restart()
        for selected, expected_state in ((tid, "failed"), (orphan, "orphaned")):
            status = restarted.get_task_status(task_id=selected)
            self.assertEqual(status["state"], expected_state)
            self.assertEqual(status["error_code"], "REVIEW_UNAVAILABLE")
            b = status["review_bundle"]
            self.assertTrue(b["review_unavailable"])
            self.assertIs(b["baseline_ok"], False)
            self.assertEqual(b["changed_files"], [])
            self.assertFalse(b.get("scope_violations"))
            self.assertNotIn("prior.txt", str(b))

    def test_legacy_fingerprints_without_flag_are_not_a_verified_baseline(self):
        self.init_dirty_repo()
        for d in (self.mem, self.sql):
            d._save_task_if_absent({
                "client_request_id": "legacy", "task_id": "legacy-job", "state": "orphaned",
                "project_root": str(self.proj), "baseline_meta_json": '{"pre_dirty_fingerprints":{}}',
            })
            with patch.object(ad, "_collect_git_head_and_diff_summary") as git:
                status = d.get_task_status(task_id="legacy-job")
                self.assertEqual(status["error_code"], "REVIEW_UNAVAILABLE")
                self.assertTrue(status["review_bundle"]["orphan_baseline_missing"])
                self.assertEqual(status["review_bundle"]["changed_files"], [])
                self.assertEqual(d.get_task_status(task_id="legacy-job")["review_bundle"], status["review_bundle"])
                git.assert_not_called()

    def test_same_task_id_updates_exactly_one_orphan_across_concurrent_requests(self):
        self.init_dirty_repo()
        tid = "shared"
        old = self.db.create_agent_task_if_absent(
            task_id=tid, client_request_id="old", state="orphaned", created_at=1,
            project_root=str(self.proj), review_bundle_json='{"keep":"old"}')[1]
        untouched = self.db.create_agent_task_if_absent(
            task_id=tid, client_request_id="older-empty", state="orphaned", created_at=2,
            project_root=str(self.proj))[1]
        self.db.create_agent_task_if_absent(
            task_id=tid, client_request_id="current", state="orphaned", created_at=3,
            project_root=str(self.proj), baseline_meta_json='{"baseline_ok":true,"pre_dirty_fingerprints":{}}')
        with patch.object(self.db, "backfill_orphan_bundle", wraps=self.db.backfill_orphan_bundle) as cas:
            with ThreadPoolExecutor(4) as pool:
                results = list(pool.map(lambda _: self.sql.get_task_status(task_id=tid), range(4)))
            cas.assert_called_once()
            self.assertEqual(cas.call_args.kwargs["client_request_id"], "current")
        self.assertEqual(old, self.db.get_agent_task_by_request_id("old"))
        self.assertEqual(untouched, self.db.get_agent_task_by_request_id("older-empty"))
        for status in results:
            self.assertEqual(status["client_request_id"], "current")
            self.assertTrue(status["review_bundle"]["orphan_dirty_checked"])

    def test_lost_cas_reads_winner_not_a_new_task_with_same_id(self):
        self.init_dirty_repo()
        task = self.dispatch(self.sql)
        tid, req = task["task_id"], task["client_request_id"]
        restarted = self.restart()
        original = self.db.backfill_orphan_bundle

        def race(**kwargs):
            self.assertEqual(kwargs["client_request_id"], req)
            self.assertTrue(original(**{**kwargs, "bundle_json": '{"winner":true}'}))
            self.db.create_agent_task_if_absent(
                task_id=tid, client_request_id="newer", state="orphaned", created_at=4_000_000_000,
                project_root=str(self.proj))
            return original(**kwargs)

        with patch.object(self.db, "backfill_orphan_bundle", side_effect=race):
            status = restarted.get_task_status(task_id=tid)
        self.assertEqual(status["client_request_id"], req)
        self.assertEqual(status["review_bundle"], {"winner": True})
        self.assertEqual(self.db.get_agent_task_by_request_id("newer")["review_bundle_json"], "{}")

    def test_review_filter_applies_before_limit_in_memory_and_sqlite(self):
        for d in (self.mem, self.sql):
            for i in range(3):
                tid = f"task-{i}"
                d._save_task_if_absent({"client_request_id": f"req-{i}", "task_id": tid, "state": "running",
                                       "created_at": i + 1, "source": "mcp" if not i else "admin"})
                d._finalize_selected(d._load_task(tid), state="succeeded")
            self.assertEqual(d.list_tasks(limit=1, include_bundle=False)[0]["task_id"], "task-2")
            result = d.list_tasks(limit=1, review_status="pending_review", include_bundle=False)
            self.assertEqual([r["task_id"] for r in result], ["task-0"])
            self.assertEqual(d.list_tasks(review_status="reviewed"), [])

    def restart(self):
        # Both channels share a process epoch. A fresh epoch simulates an actual restart.
        with patch.object(ad, "_CURRENT_BOOT_EPOCH", "next-boot"):
            return ad.AgentDispatcher(self.cfg, self.jobs, state_db=self.db)

    def test_request_digest_conflict_before_baseline_or_launch(self):
        for d in (self.sql, self.mem):
            original = self.dispatch(d, idempotency_key="reserved", allowed_write_files=[])
            key = original["client_request_id"]
            row = d.get_task_by_request_id(key)
            self.assertEqual((row["state"], row["revision"]), ("running", 2))
            self.assertEqual(len(row["request_digest"]), 64)
            self.assertNotIn("request_digest", d.get_task_status(task_id=original["task_id"]))
            with patch.object(ad, "_capture_dispatch_git_baseline") as capture, \
                    patch.object(self.jobs, "start_job") as start:
                for args in (dict(prompt="Different", allowed_write_files=[]), dict(prompt="Review")):
                    reply = d.dispatch_task(project_root=self.proj, project_name="demo", preset="demo",
                                            idempotency_key="reserved", **args)
                    self.assertEqual((reply["http_status"], reply["code"]), (409, "IDEMPOTENCY_CONFLICT"))
                capture.assert_not_called()
                start.assert_not_called()
            self.assertEqual(d.get_task_by_request_id(key), row)

    def test_concurrent_replay_returns_queued_without_a_second_capture_or_launch(self):
        from threading import Event

        for d in (self.sql, self.mem):
            entered, release = Event(), Event()

            def capture(_root):
                entered.set()
                self.assertTrue(release.wait(5))
                return "", None, False

            with patch.object(ad, "_capture_dispatch_git_baseline", side_effect=capture) as git, \
                    patch.object(self.jobs, "start_job", wraps=self.jobs.start_job) as start, \
                    ThreadPoolExecutor(max_workers=1) as workers:
                future = workers.submit(self.dispatch, d, idempotency_key="concurrent")
                try:
                    self.assertTrue(entered.wait(5))
                    replay = self.dispatch(d, idempotency_key="concurrent")
                    self.assertTrue(replay["deduplicated"])
                    self.assertEqual((replay["state"], replay["revision"]), ("queued", 1))
                    start.assert_not_called()
                finally:
                    release.set()
                original = future.result(timeout=5)
                self.assertEqual(original["task_id"], replay["task_id"])
                self.assertEqual(original["revision"], 2)
                git.assert_called_once()
                start.assert_called_once()

    def test_other_dispatcher_same_boot_safe_and_stale_callback_cannot_finalize(self):
        self.init_dirty_repo()
        original = self.dispatch(self.sql)
        req, tid = original["client_request_id"], original["task_id"]
        peer = ad.AgentDispatcher(self.cfg, self.jobs, state_db=self.db, channel_id="chatgpt")
        self.assertEqual(peer.get_task_by_request_id(req)["state"], "running")
        restarted = self.restart()
        orphan = restarted.get_task_by_request_id(req)
        self.assertEqual((orphan["state"], orphan["revision"]), ("orphaned", 3))
        with patch.object(ad, "_collect_git_head_and_diff_summary") as git:
            self.finish(tid)
            git.assert_not_called()
        self.assertEqual(restarted.get_task_by_request_id(req), orphan)

    def test_review_drift_changes_baseline_without_status_read_mutation(self):
        self.init_dirty_repo()
        dirty = self.proj / "prior.txt"
        for i, d in enumerate((self.sql, self.mem)):
            for changed in (False, True):
                tid = self.dispatch(d)["task_id"]
                self.finish(tid)
                row = d._load_task(tid)
                req = row["client_request_id"]
                self.assertEqual((row["baseline_status"], row["revision"]), ("ok", 3))
                self.assertIn("post_diff_digest", json.loads(row["review_bundle_json"]))
                if changed:
                    dirty.write_text("changed-" + str(i), encoding="utf8")
                self.assertFalse(d.transition_task_review(tid, client_request_id=req, expected_rev=2))
                self.assertFalse(d.transition_task_review(tid, client_request_id="missing", expected_rev=3))
                self.assertTrue(d.transition_task_review(tid, client_request_id=req, expected_rev=3))
                reviewed = d.get_task_by_request_id(req)
                self.assertEqual((reviewed["revision"], reviewed["baseline_status"]),
                                 (4, "stale" if changed else "ok"))
                self.assertEqual(reviewed["review_status"], "reviewed")
                status = d.get_task_status(task_id=tid)
                self.assertEqual((status["revision"], status["review_status"]), (4, "reviewed"))

    def test_unborn_non_git_and_unavailable_status_remain_distinct(self):
        non_git = self.dispatch(self.sql, allowed_write_files=["non_git.txt"])
        self.assertEqual((non_git["baseline_status"], non_git["is_git_repo"]), ("unknown", False))
        subprocess.run(["git", "init", "-q"], env=os.environ.copy(), cwd=self.proj, check=True)
        empty = self.dispatch(self.sql, allowed_write_files=["empty.txt"])
        self.assertEqual((empty["baseline_status"], empty["is_git_repo"]), ("empty", True))
        with patch.object(ad, "_run_git_capture", return_value=(False, "")):
            failed = self.dispatch(self.sql, allowed_write_files=[])
        self.assertEqual((failed["baseline_status"], failed["is_git_repo"]), ("unknown", True))
        self.finish(failed["task_id"])
        status = self.sql.get_task_status(task_id=failed["task_id"])
        self.assertEqual((status["baseline_status"], status["error_code"]), ("unknown", "REVIEW_UNAVAILABLE"))
