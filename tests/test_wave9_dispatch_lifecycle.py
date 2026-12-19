"""Wave 9: a process exit is not a completed dispatch review."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_dispatch import AgentDispatcher
from config import GatewayConfig
from jobs import JobManager


class TestDispatchLifecycle(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.project = base / "proj"
        self.project.mkdir()
        cfg = GatewayConfig(
            project_root=self.project, data_dir=base / "data",
            agent_presets={"fake": {"exe": sys.executable, "args": [], "prompt_mode": "stdin"}},
        )
        self.jobs = JobManager(cfg.data_dir)
        self.dispatcher = d = AgentDispatcher(cfg, self.jobs, state_db=None)
        self.enterContext(patch("agent_dispatch._capture_dispatch_git_baseline", return_value=("", {}, True)))
        self.enterContext(patch("agent_dispatch._is_git_repo_dir", return_value=False))
        self.enterContext(patch.object(self.jobs, "kill_job", return_value={"ok": True, "tree_kill_confirmed": True}))
        self.enterContext(patch.object(d, "_wait_lifecycle_terminal", return_value=False))
        self.enterContext(patch.object(d, "_review_diff", return_value=({"changed_files": ["extra.py"], "redline_hits": []}, ["extra.py"])))
        self.enterContext(patch.object(d, "_save_final_text", return_value={}))
        self.emit = self.enterContext(patch.object(d, "_emit_terminal_event_and_toast"))

    def start(self, cancel_on_start=False):
        def fake_start(**kwargs):
            self.tid = kwargs["job_id_override"]
            self.finish = kwargs["on_finish_callback"]
            if cancel_on_start:
                self.assertFalse(self.interrupt()["stop_polling"])
            return object(), None

        with patch.object(self.jobs, "start_job", side_effect=fake_start):
            return self.dispatcher.dispatch_task(
                project_root=self.project, project_name="proj", preset="fake",
                prompt="fixture", allowed_write_files=[],
            )

    def interrupt(self):
        return self.dispatcher.interrupt_task(task_id=self.tid, project_root=self.project)

    def check_delayed_review(self, result, confirmed):
        self.assertEqual(result["state"], "running")
        self.assertTrue(result["cancel_requested"])
        self.assertFalse(result["stop_polling"])
        self.emit.assert_not_called()
        self.finish({"state": "killed", "tree_kill_confirmed": confirmed})
        row = self.dispatcher._load_task(self.tid)
        self.assertEqual(row["state"], "cancelled" if confirmed else "failed")
        self.assertEqual(row["error_code"], "CANCELLED_BY_USER" if confirmed else "CANCEL_UNCONFIRMED")
        self.assertEqual(json.loads(row["review_bundle_json"])["scope_violations"], ["extra.py"])
        self.emit.assert_called_once()

    def test_kill_returns_before_finish_hook(self):
        self.start()
        self.check_delayed_review(self.interrupt(), confirmed=True)

    def test_cancel_during_registration_does_not_preempt_delayed_hook(self):
        self.check_delayed_review(self.start(cancel_on_start=True), confirmed=False)

    def check_duplicate(self, phase):
        self.start()
        d = self.dispatcher
        entry = d._task_lifecycle[self.tid]
        entry["phase"] = phase
        with patch.object(d, "_notify_task_waiters") as notify, patch.object(d, "_review_log") as review:
            self.finish({"state": "completed", "exit_code": 0})
            review.assert_not_called()
            notify.assert_not_called()
        self.assertEqual(entry["phase"], phase)
        self.assertFalse(entry["finalize_done"].is_set())
        self.assertEqual(d._load_task(self.tid)["state"], "running")
        self.emit.assert_not_called()

    def test_duplicate_does_not_repeat_active_review(self):
        self.check_duplicate("finalizing")

    def test_duplicate_does_not_signal_terminal_before_commit(self):
        self.check_duplicate("committing")

    def test_interrupt_as_task_row_becomes_visible(self):
        d = self.dispatcher
        save = d._save_task_if_absent

        def publish_then_interrupt(record):
            created, row = save(record)
            self.assertTrue(created)
            result = d.interrupt_task(task_id=row["task_id"], project_root=self.project)
            self.assertEqual(result["state"], "cancelled")
            self.assertTrue(result["cancel_requested"])
            return created, row

        with patch.object(d, "_save_task_if_absent", side_effect=publish_then_interrupt):
            response = self.start()

        self.assertEqual(response["state"], "cancelled")
        self.jobs.kill_job.assert_not_called()
        self.assertFalse(hasattr(self, "finish"), "cancellation should prevent start_job")
