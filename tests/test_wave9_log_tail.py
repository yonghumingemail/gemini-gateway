"""Wave 9: the first task-log page must be a contiguous raw byte tail."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from admin.routes_tasks import _reverse_log
from agent_dispatch import AgentDispatcher
from jobs import JobManager
from redact import redact_secrets


class TaskLogTailTests(unittest.TestCase):
    tid = "task_wave9_tail"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        jm = JobManager(Path(tmp.name), mark_orphaned=False)
        self.addCleanup(jm.close)
        job = jm.jobs_dir / self.tid
        job.mkdir(parents=True)
        (job / "meta.json").write_text(
            json.dumps({"job_id": self.tid, "state": "completed"}), encoding="utf-8"
        )
        self.log_path = job / "output.log"
        self.dispatcher = AgentDispatcher.__new__(AgentDispatcher)
        self.row = {"state": "succeeded", "channel": "gemini", "task_id": self.tid}
        self.dispatcher._load_task = Mock(return_value=self.row)
        self.dispatcher._get_job_manager = Mock(return_value=jm)

    def test_raw_byte_budget_and_reverse_join(self):
        # One file below the summary's 64 KiB floor and one above it.
        for cap, count in [(1024, 600), (65536, 30000)]:
            with self.subTest(cap=cap):
                text = "first line\n" + "字" * count + "END"
                raw = text.encode()
                self.log_path.write_bytes(raw)
                page = self.dispatcher.read_task_log(self.tid, max_bytes=cap)
                expected_tail = raw[-cap:].decode("utf-8", errors="ignore")
                self.assertEqual(page["log"], expected_tail)
                self.assertTrue(page["truncated"])
                self.assertEqual(page["start_offset"], len(raw) - len(expected_tail.encode()))
                self.assertEqual(page["next_offset"], len(raw))
                self.assertTrue(page["eof"])
                status, prev = _reverse_log(
                    self.dispatcher, self.tid, "gemini", cap, None, page["start_offset"]
                )
                self.assertEqual(status, 200)
                self.assertEqual(prev["start_offset"], 0)
                self.assertEqual(prev["end_offset"], page["start_offset"])
                self.assertEqual(prev["log"] + page["log"], text)

    def test_redacted_tail_uses_context_from_previous_page(self):
        marker = "synthetic-test-value-" * 4
        text = "API_KEY=" + marker + "\n" + "Z" * 1000
        self.log_path.write_bytes(text.encode())
        tail = self.dispatcher.read_task_log(self.tid, max_bytes=1024)
        self.assertEqual(tail["start_offset"], len(text.encode()) - 1024)
        self.assertEqual(tail["log"], "\n" + "Z" * 1000)
        _, prev = _reverse_log(self.dispatcher, self.tid, "gemini", 1024, None, tail["start_offset"])
        self.assertNotIn(marker, prev["log"])
        self.assertEqual(prev["log"] + tail["log"], redact_secrets(text))

    def test_live_tail_does_not_skip_partial_utf8_on_next_poll(self):
        self.row["state"] = "running"
        raw = ("a" * 2000 + "界").encode()
        self.log_path.write_bytes(raw[:-1])
        tail = self.dispatcher.read_task_log(self.tid, max_bytes=1024)
        self.assertEqual(tail["next_offset"], 2000)
        self.assertEqual(tail["total_bytes"], len(raw) - 1)
        self.assertFalse(tail["eof"])
        self.log_path.write_bytes(raw)
        self.row["state"] = "succeeded"
        poll = self.dispatcher.read_task_log(self.tid, offset=tail["next_offset"])
        self.assertEqual(poll["log"], "界")
        self.assertEqual(poll["next_offset"], len(raw))
        self.assertTrue(poll["eof"])

    def test_expanding_redaction_preserves_reverse_join_and_character_budget(self):
        text = "API_KEY=mock\n" * 64
        expected = redact_secrets(text)
        self.assertLess(len(text.encode()), 1024)
        self.assertGreater(len(expected), 1024)
        self.log_path.write_bytes(text.encode())
        tail = self.dispatcher.read_task_log(self.tid, max_bytes=1024)
        self.assertTrue(tail["truncated"])
        self.assertLessEqual(len(tail["log"]), 1024)
        self.assertGreater(tail["start_offset"], 0)
        self.assertEqual(tail["next_offset"], len(text.encode()))
        _, prev = _reverse_log(self.dispatcher, self.tid, "gemini", 1024, None, tail["start_offset"])
        self.assertEqual(prev["log"] + tail["log"], expected)

    def test_terminal_tail_consumes_incomplete_utf8_at_eof(self):
        raw = b"a" * 2000 + "界".encode()[:-1]
        self.log_path.write_bytes(raw)
        tail = self.dispatcher.read_task_log(self.tid, max_bytes=1024)
        self.assertEqual(tail["log"], "a" * 1022)
        self.assertEqual(tail["start_offset"], len(raw) - 1024)
        self.assertEqual(tail["next_offset"], len(raw))
        self.assertTrue(tail["eof"])

    def test_terminal_incremental_trims_page_boundary_but_consumes_eof(self):
        # The first page splits a complete character; only the physical EOF has a permanent fragment.
        word = "界".encode()
        raw = b"a" * 1023 + word + b"END" + word[:-1]
        self.log_path.write_bytes(raw)
        first = self.dispatcher.read_task_log(self.tid, offset=0, max_bytes=1024)
        self.assertEqual(first["next_offset"], 1023)
        self.assertFalse(first["eof"])
        second = self.dispatcher.read_task_log(self.tid, offset=first["next_offset"], max_bytes=1024)
        self.assertEqual(second["log"], "界END")
        self.assertEqual(second["next_offset"], len(raw))
        self.assertTrue(second["eof"])

        # A reader that reached the partial character while the task was still running also terminates.
        fragment = self.dispatcher.read_task_log(self.tid, offset=len(raw) - 2, max_bytes=1024)
        self.assertEqual(fragment["log"], "")
        self.assertEqual(fragment["next_offset"], len(raw))
        self.assertTrue(fragment["eof"])
