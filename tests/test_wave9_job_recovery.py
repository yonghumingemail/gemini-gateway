"""Wave 9: a delayed pending replay must not replace the StateDB winner."""
import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from jobs import JobManager
from v3_state.db import StateDB


class JobRecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = StateDB(data_dir=self.root / "db")
        self.addCleanup(self.db.close)
        self.jm = JobManager(self.root, state_db=self.db, channel_id="test", mark_orphaned=False)
        self.addCleanup(self.jm._close_audit_fp)
        self.original = dict(job_id="job_1", channel_id="test", state="completed",
                             exit_code=0, created_at=1, finished_at=2, duration_ms=1000)
        self.db.record_job(self.original)

    def pending(self):
        failed = dict(self.original, state="failed", exit_code=9, finished_at=3)
        self.jm._record_pending_terminal(failed, self.jm.jobs_dir / "job_1" / "output.log")
        return self.jm._pending_terminal_path("job_1")

    def test_db_terminal_does_not_mix_late_snapshot_or_pending(self):
        before = self.db.get_job("job_1", "test")
        for state in ("running", "failed", "orphaned"):
            with self.subTest(state=state):
                self.db.record_job(dict(self.original, state=state, exit_code=9, finished_at=3))
                self.assertEqual(self.db.get_job("job_1", "test"), before)

    def test_db_terminal_rejects_update_with_omitted_state(self):
        before = self.db.get_job("job_1", "test")
        self.db.record_job(job_id="job_1", exit_code=9, duration_ms=9000, finished_at=10,
                           kill_reason="late report", log_bytes=123)
        self.assertEqual(self.db.get_job("job_1", "test"), before)

    def test_db_running_accepts_partial_metadata_without_state(self):
        self.db.record_job(job_id="job_2", channel_id="test", state="running")
        self.db.record_job(job_id="job_2", pid=101, log_bytes=123)
        row = self.db.get_job("job_2", "test")
        self.assertEqual((row["state"], row["pid"], row["log_bytes"]), ("running", 101, 123))

    def test_query_failure_does_not_consume_pending(self):
        pending = self.pending()
        with mock.patch.object(self.db, "get_job", side_effect=OSError("busy")):
            asyncio.run(self.jm.get_job_output("job_1", wait_s=0))
        self.assertTrue(pending.is_file())
        self.assertEqual(self.db.get_job("job_1", "test")["state"], "completed")
        result = asyncio.run(self.jm.get_job_output("job_1", wait_s=0))
        self.assertEqual(result["state"], "completed")
        self.assertFalse(pending.exists())

    def test_recent_page_miss_does_not_replace_terminal(self):
        pending = self.pending()
        with mock.patch.object(self.db, "query_recent_jobs", return_value=[]):
            result = self.jm.list_jobs()
        self.assert_recovered_terminal(result["jobs"][0]["state"], pending)

    def test_racing_terminal_is_used_after_repair(self):
        pending = self.pending()
        # A delayed writer saw "running" but a competing publisher has already finished.
        stale = dict(self.original, state="running", exit_code=None)
        result, _, _ = self.jm._reconcile_pending_terminal("job_1", stale)
        self.assert_recovered_terminal(result["state"], pending)

    def assert_recovered_terminal(self, state, pending):
        self.assertEqual(state, "completed")
        self.assertEqual(self.db.get_job("job_1", "test")["exit_code"], 0)
        self.assertFalse(pending.exists())

    def test_startup_unreadable_jobs_dir_defers_orphan_scan(self):
        self.db.record_job(job_id="job_2", channel_id="test", state="running")
        with mock.patch.object(Path, "is_dir", side_effect=PermissionError("locked")), \
                mock.patch.object(Path, "iterdir", side_effect=PermissionError("locked")):
            self.assertEqual(self.jm.mark_orphaned_on_startup(), 0)
        self.assertEqual(self.db.get_job("job_2", "test")["state"], "running")

    def test_startup_transient_db_error_keeps_stale_meta_untouched(self):
        path = self.jm.jobs_dir / "job_1" / "meta.json"
        path.parent.mkdir()
        original = json.dumps(dict(self.original, state="running"))
        path.write_text(original, encoding="utf-8")
        with mock.patch.object(self.db, "get_job", side_effect=OSError("busy")):
            self.assertEqual(self.jm.mark_orphaned_on_startup(), 0)
        self.assertEqual(path.read_text(encoding="utf-8"), original)
