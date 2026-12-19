"""W1-5/7: review and baseline invariants against isolated SQLite files."""
from __future__ import annotations

import sqlite3
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from v3_state.db import AGENT_TASK_REVIEW_ELIGIBLE_STATES, StateDB


class TestAgentReviewDB(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "legacy.db"

    def open_db(self) -> StateDB:
        db = StateDB(db_path=self.path)
        self.addCleanup(db.close)
        return db

    def test_legacy_file_migrates_twice_without_reopening_past_reviews(self) -> None:
        # Pass the *same file* to StateDB, not a data_dir with a different default filename.
        conn = sqlite3.connect(self.path)
        try:
            conn.executescript("""
                CREATE TABLE agent_tasks (
                    client_request_id TEXT PRIMARY KEY, task_id TEXT, parent_task_id TEXT,
                    wave_id TEXT, channel TEXT, source TEXT, project_name TEXT,
                    project_root TEXT, preset TEXT, state TEXT, exit_code INTEGER,
                    base_head TEXT, review_bundle_json TEXT, error_code TEXT,
                    created_at REAL, updated_at REAL, finished_at REAL
                );
                INSERT INTO agent_tasks (client_request_id, task_id, state, source, created_at, updated_at)
                VALUES ('old', 'historic', 'succeeded', 'mcp', 10, 11);
            """)
        finally:
            conn.close()
        for _ in range(2):
            db = StateDB(db_path=self.path)
            try:
                old = db.get_agent_task("historic")
                self.assertEqual((old["review_status"], old["baseline_meta_json"]), ("none", "{}"))
                with db._read_conn() as reader:
                    indexes = {r[1]: r[4] for r in reader.execute("PRAGMA index_list(agent_tasks)")}
                self.assertEqual(indexes["idx_agent_tasks_review_pending"], 1)
                self.assertFalse(db.transition_agent_task_review("historic", "reviewed"))
                self.assertEqual((old["revision"], old["baseline_status"], old["is_git_repo"]), (1, "unknown", 0))
                self.assertEqual((old["boot_epoch"], old["request_digest"]), ("", ""))
            finally:
                db.close()

        backups = list(self.path.parent.glob("*.bak"))
        self.assertEqual(backups, [self.path.with_name("legacy.db.bak")])
        snapshot = sqlite3.connect(backups[0])
        try:
            self.assertNotIn("revision", {r[1] for r in snapshot.execute("PRAGMA table_info(agent_tasks)")})
            self.assertEqual(snapshot.execute("SELECT task_id FROM agent_tasks").fetchone(), ("historic",))
        finally:
            snapshot.close()

    def test_eligibility_uses_persisted_source_and_terminal_state(self) -> None:
        from agent_dispatch import _REVIEW_ELIGIBLE_STATES

        self.assertEqual(AGENT_TASK_REVIEW_ELIGIBLE_STATES, _REVIEW_ELIGIBLE_STATES)
        db = self.open_db()
        for source in ("mcp", "admin"):
            for state in (*_REVIEW_ELIGIBLE_STATES, "running", "cancelled", "orphaned"):
                with self.subTest(source=source, state=state):
                    tid = f"{source}-{state}"
                    db.create_agent_task_if_absent(client_request_id=tid, task_id=tid, source=source)
                    self.assertFalse(db.transition_agent_task_review(tid, "reviewed"))
                    self.assertTrue(db.update_agent_task(tid, state=state))
                    eligible = source == "mcp" and state in _REVIEW_ELIGIBLE_STATES
                    expected = "pending_review" if eligible else "none"
                    self.assertEqual(db.get_agent_task(tid)["review_status"], expected)

    def test_late_bundle_cannot_reset_review_cas(self) -> None:
        db = self.open_db()
        db.create_agent_task_if_absent(client_request_id="a", task_id="a", source="mcp")
        db.update_agent_task("a", state="failed")
        self.assertEqual(db.get_agent_task("a")["review_status"], "pending_review")
        self.assertFalse(db.transition_agent_task_review("a", "reviewed", expected_status="none"))
        self.assertFalse(db.transition_agent_task_review("a", "none"))
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: db.transition_agent_task_review("a", "reviewed"), range(8)))
        self.assertEqual(sum(results), 1)
        mode = db.update_agent_task(
            "a", state="succeeded", review_bundle_json='{"late":true}', return_mode=True,
        )
        self.assertEqual(mode, "backfilled")
        row = db.get_agent_task("a")
        self.assertEqual((row["state"], row["review_status"]), ("failed", "reviewed"))

    def test_baseline_survives_retry_and_restart_but_not_light_queries(self) -> None:
        baseline = '{"pre_dirty_fingerprints":{"file.txt":"original"}}'
        db = StateDB(db_path=self.path)
        try:
            params = dict(client_request_id="b", task_id="b", source="mcp")
            db.create_agent_task_if_absent(**params, baseline_meta_json=baseline)
            created, row = db.create_agent_task_if_absent(**params, baseline_meta_json="{}")
            self.assertFalse(created)
            self.assertEqual(row["baseline_meta_json"], baseline)
        finally:
            db.close()
        db = self.open_db()
        self.assertEqual(db.mark_orphaned_agent_tasks(), 1)
        self.assertEqual(db.mark_orphaned_agent_tasks(), 0)
        self.assertEqual(db.get_agent_task("b")["baseline_meta_json"], baseline)
        self.assertEqual(db.get_agent_task("b")["review_bundle_json"], "{}")
        for row in (db.list_agent_tasks(include_bundle=False)[0], db.get_agent_tasks_by_ids(["b"])["b"]):
            self.assertEqual((row["state"], row["review_status"]), ("orphaned", "none"))
            self.assertNotIn("baseline_meta_json", row)
            self.assertNotIn("review_bundle_json", row)

    def test_retired_wakeup_fields_are_absent_in_new_db_and_ignored_in_old_db(self) -> None:
        legacy_fields = {"wakeup_status", "wakeup_reason", "review_url"}
        old_index = "idx_agent_tasks_wakeup_pending"
        db = StateDB(db_path=self.path)
        now = time.time()
        rows = (("old", 31, "mcp"), ("recent", 29, "mcp"), ("admin", 2, "admin"))
        try:
            with db._read_conn() as reader:
                self.assertTrue(legacy_fields.isdisjoint(r[1] for r in reader.execute("PRAGMA table_info(agent_tasks)")))
                self.assertNotIn(old_index, {r[1] for r in reader.execute("PRAGMA index_list(agent_tasks)")})
            for tid, age, source in rows:
                ts = now - age * 86400
                db.create_agent_task_if_absent(client_request_id=tid, task_id=tid, source=source, created_at=ts)
                db.update_agent_task(tid, state="succeeded", finished_at=ts)
        finally:
            db.close()

        conn = sqlite3.connect(self.path)
        try:
            conn.executescript("""
                ALTER TABLE agent_tasks ADD COLUMN wakeup_status TEXT NOT NULL DEFAULT 'none';
                ALTER TABLE agent_tasks ADD COLUMN wakeup_reason TEXT DEFAULT '';
                ALTER TABLE agent_tasks ADD COLUMN review_url TEXT NOT NULL DEFAULT '';
                CREATE INDEX idx_agent_tasks_wakeup_pending
                    ON agent_tasks (wakeup_status, finished_at DESC) WHERE wakeup_status = 'pending';
                UPDATE agent_tasks SET wakeup_status = 'pending', wakeup_reason = 'old',
                                       review_url = 'https://gemini.google.com/app/example';
            """)
            rootpage = conn.execute("SELECT rootpage FROM sqlite_master WHERE name = 'agent_tasks'").fetchone()[0]
        finally:
            conn.close()
        for boot in range(2):
            db = StateDB(db_path=self.path)
            try:
                with db._read_conn() as reader:
                    self.assertTrue(legacy_fields.issubset(r[1] for r in reader.execute("PRAGMA table_info(agent_tasks)")))
                    self.assertNotIn(old_index, {r[1] for r in reader.execute("PRAGMA index_list(agent_tasks)")})
                    self.assertEqual(reader.execute("SELECT rootpage FROM sqlite_master WHERE name = 'agent_tasks'").fetchone()[0],
                                     rootpage)
                    self.assertEqual(reader.execute(
                        "SELECT wakeup_status, wakeup_reason FROM agent_tasks WHERE task_id = 'recent'"
                    ).fetchone()[:], ("pending", "old"))
                _, dedup = db.create_agent_task_if_absent(client_request_id="recent", task_id="recent", source="mcp")
                views = [db.get_agent_task("recent"), db.get_agent_task_by_request_id("recent"), dedup,
                         db.get_agent_tasks_by_ids(["recent"], include_bundle=True)["recent"],
                         db.get_agent_tasks_by_ids(["recent"], include_bundle=False)["recent"],
                         *db.list_agent_tasks(), *db.list_agent_tasks(include_bundle=False)]
                for row in views:
                    self.assertTrue(legacy_fields.isdisjoint(row), row)
                self.assertEqual(db.prune_agent_tasks(max_age_days=0, max_rows=1, wait=True),
                                 2 if boot == 0 else 0)
                self.assertIsNone(db.get_agent_task("old"))
                self.assertIsNone(db.get_agent_task("admin"))
                self.assertEqual(db.get_agent_task("recent")["review_status"], "pending_review")
            finally:
                db.close()


    def test_prune_protects_reviews_for_thirty_days(self) -> None:
        db = self.open_db()
        now = time.time()
        for tid, days in (("stale", 31), ("recent", 29)):
            ts = now - days * 86400
            db.create_agent_task_if_absent(client_request_id=tid, task_id=tid, source="mcp", created_at=ts)
            db.update_agent_task(tid, state="succeeded", finished_at=ts)
        db.create_agent_task_if_absent(client_request_id="new", task_id="new", source="mcp")
        self.assertEqual(db.prune_agent_tasks(max_age_days=0, max_rows=1, wait=True), 1)
        self.assertIsNone(db.get_agent_task("stale"))
        self.assertIsNotNone(db.get_agent_task("recent"))
        self.assertTrue(db.transition_agent_task_review("recent", "reviewed"))
        self.assertEqual(db.prune_agent_tasks(max_age_days=0, max_rows=1, wait=True), 1)
        self.assertIsNone(db.get_agent_task("recent"))
        self.assertIsNotNone(db.get_agent_task("new"))

    def test_duplicate_task_id_reviews_only_the_displayed_record(self) -> None:
        db = self.open_db()
        for i, request in enumerate(("older", "newer")):
            db.create_agent_task_if_absent(
                client_request_id=request, task_id="same", source="mcp", state="succeeded", created_at=i,
            )
        self.assertEqual(db.get_agent_task("same")["client_request_id"], "newer")
        self.assertTrue(db.transition_agent_task_review("same", "reviewed"))
        self.assertFalse(db.transition_agent_task_review("same", "reviewed"))
        self.assertEqual(db.get_agent_task_by_request_id("older")["review_status"], "pending_review")
        self.assertEqual(db.get_agent_task_by_request_id("newer")["review_status"], "reviewed")

    def test_orphan_backfill_is_one_request_scoped_compare_and_set(self) -> None:
        db = self.open_db()
        _, old = db.create_agent_task_if_absent(
            client_request_id="old", task_id="same", state="orphaned", created_at=1,
            review_bundle_json='{"original":true}',
        )
        _, selected = db.create_agent_task_if_absent(
            client_request_id="selected", task_id="same", state="orphaned", created_at=2,
            review_bundle_json="  {}  ",
        )
        self.assertEqual(db.get_agent_task("same"), selected)
        # Simulate another dispatch reusing the task ID while the selected row is checked.
        _, newer = db.create_agent_task_if_absent(
            client_request_id="newer", task_id="same", state="orphaned", created_at=3,
        )
        bundles = [f'{{"attempt":{i}}}' for i in range(8)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda b: db.backfill_orphan_agent_task("selected", b), bundles))
        self.assertEqual(sum(results), 1)
        winner = db.get_agent_task_by_request_id("selected")
        self.assertEqual(winner["review_bundle_json"], bundles[results.index(True)])
        self.assertFalse(db.backfill_orphan_agent_task("selected", '{"late":true}'))
        self.assertEqual(db.get_agent_task_by_request_id("selected"), winner)
        self.assertEqual(db.get_agent_task_by_request_id("old"), old)
        self.assertEqual(db.get_agent_task_by_request_id("newer"), newer)

    def test_orphan_backfill_rejects_other_states_missing_ids_and_empty_input(self) -> None:
        db = self.open_db()
        for state in ("running", "failed", "cancelled", "succeeded"):
            _, row = db.create_agent_task_if_absent(client_request_id=state, task_id=state, state=state)
            self.assertFalse(db.backfill_orphan_agent_task(state, '{"unexpected":true}'))
            self.assertEqual(db.get_agent_task_by_request_id(state), row)
        self.assertFalse(db.backfill_orphan_agent_task("missing", '{"orphan_dirty_checked":true}'))
        self.assertFalse(db.backfill_orphan_agent_task("", '{"orphan_dirty_checked":true}'))
        _, orphan = db.create_agent_task_if_absent(client_request_id="o", task_id="o", state="orphaned")
        self.assertFalse(db.backfill_orphan_agent_task("o", "  {}  "))
        self.assertEqual(db.get_agent_task_by_request_id("o"), orphan)

    def test_review_filter_precedes_limit(self) -> None:
        db = self.open_db()
        db.create_agent_task_if_absent(
            client_request_id="target", task_id="target", source="mcp", channel="gemini",
            project_name="demo", created_at=0,
        )
        db.update_agent_task("target", state="succeeded")
        for i in range(501):
            tid = f"new-{i}"
            db.create_agent_task_if_absent(client_request_id=tid, task_id=tid, created_at=i + 1)
        latest = db.list_agent_tasks(limit=501, include_bundle=False)
        self.assertEqual(len(latest), 500)
        self.assertNotIn("target", {r["task_id"] for r in latest})
        criteria = dict(review_status="pending_review", limit=1, include_bundle=False)
        rows = db.list_agent_tasks(**criteria)
        self.assertEqual([r["task_id"] for r in rows], ["target"])
        self.assertNotIn("baseline_meta_json", rows[0])
        self.assertNotIn("review_bundle_json", rows[0])
        self.assertEqual(db.list_agent_tasks(**criteria, channel="other"), [])
        self.assertEqual(db.list_agent_tasks(**criteria, project_name="other"), [])
        self.assertTrue(db.transition_agent_task_review("target", "reviewed"))
        self.assertEqual(db.list_agent_tasks(**criteria), [])
        self.assertEqual(db.list_agent_tasks(review_status="reviewed")[0]["task_id"], "target")

    def test_command_reservation_is_atomic_and_collision_retains_original_digest(self) -> None:
        db = self.open_db()

        def reserve(i):
            return db.create_or_dedup_task("req", "original", boot_epoch="A", task_id=f"job-{i}")

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(reserve, range(10)))
        self.assertEqual(sum(ok for ok, _ in results), 1)
        original = db.get_agent_task_by_request_id("req")
        self.assertEqual((original["state"], original["revision"], original["boot_epoch"]), ("queued", 1, "A"))
        self.assertTrue(all(row == original for _, row in results))
        created, collision = db.create_or_dedup_task("req", "changed", boot_epoch="B", task_id="other")
        self.assertFalse(created)
        self.assertEqual(collision["request_digest"], "original")
        self.assertEqual(collision, original)
        self.assertFalse(db.update_agent_task(original["task_id"], state="succeeded"))
        self.assertEqual(db.get_agent_task_by_request_id("req"), original)

    def test_command_lifecycle_rejects_stale_epochs_and_revisions(self) -> None:
        db = self.open_db()
        db.create_or_dedup_task("run", "digest", boot_epoch="A", task_id="same", source="mcp")
        _, sibling = db.create_or_dedup_task("other", "digest", boot_epoch="A", task_id="same", source="mcp")
        self.assertFalse(db.start_task("run", 1, boot_epoch="wrong"))
        self.assertFalse(db.start_task("run", 2, boot_epoch="A"))
        self.assertTrue(db.start_task("run", 1, boot_epoch="A", baseline_status="empty", is_git_repo=True))
        self.assertFalse(db.start_task("run", 2, boot_epoch="A"))
        lite = db.get_agent_tasks_by_ids(["same"])["same"]
        for key in ("revision", "client_request_id", "baseline_status", "is_git_repo"):
            self.assertIn(key, lite)
        bundle = '{"result":"ok"}'
        self.assertFalse(db.finalize_task("run", 1, "failed", bundle, "empty", boot_epoch="A"))
        self.assertFalse(db.finalize_task("run", 2, "failed", bundle, "empty", boot_epoch="B"))
        self.assertFalse(db.finalize_task("run", 2, "running", bundle, "empty", boot_epoch="A"))
        self.assertTrue(db.finalize_task("run", 2, "succeeded", bundle, "empty", boot_epoch="A", exit_code=0))
        self.assertFalse(db.finalize_task("run", 3, "failed", bundle, "empty", boot_epoch="A"))
        terminal = db.get_agent_task_by_request_id("run")
        self.assertEqual((terminal["revision"], terminal["state"], terminal["is_git_repo"]), (3, "succeeded", 1))
        self.assertEqual(terminal["review_status"], "pending_review")
        self.assertEqual(terminal["review_bundle_json"], bundle)
        self.assertFalse(db.transition_review("run", 2, "reviewed"))
        self.assertEqual(db.get_agent_task_by_request_id("run")["review_status"], "pending_review")
        self.assertTrue(db.transition_review("run", 3, "reviewed", baseline_status="stale"))
        reviewed = db.get_agent_task_by_request_id("run")
        self.assertEqual((reviewed["revision"], reviewed["baseline_status"]), (4, "stale"))
        self.assertEqual(reviewed["review_status"], "reviewed")
        self.assertEqual(reviewed["review_bundle_json"], bundle)
        self.assertEqual(db.get_agent_task_by_request_id("other"), sibling)

    def test_restart_marks_only_old_runs_and_orphan_cas_is_one_shot(self) -> None:
        db = self.open_db()
        for key in ("queue", "active", "done"):
            db.create_or_dedup_task(key, "digest", boot_epoch="first", task_id="duplicate", source="mcp")
        self.assertTrue(db.start_task("active", 1, boot_epoch="first", baseline_status="ok", is_git_repo=True))
        self.assertTrue(db.finalize_task("done", 1, "cancelled", "{}", "unknown", boot_epoch="first"))
        done = db.get_agent_task_by_request_id("done")
        self.assertEqual(done["review_status"], "none")
        _, live = db.create_or_dedup_task("live", "digest", boot_epoch="next", task_id="duplicate")
        self.assertEqual(db.mark_orphans_on_boot("next"), 2)
        self.assertEqual(db.mark_orphans_on_boot("next"), 0)
        self.assertFalse(db.finalize_task("active", 2, "succeeded", "{}", "ok", boot_epoch="first"))
        self.assertFalse(db.start_task("queue", 1, boot_epoch="first"))
        self.assertFalse(db.backfill_orphan_bundle("active", 2, '{"old":true}', "ok"))
        self.assertFalse(db.backfill_orphan_bundle("done", 2, '{"old":true}', "ok"))

        def backfill(i):
            return db.backfill_orphan_bundle("active", 3, f'{{"i":{i}}}', "ok")

        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(backfill, range(8)))
        self.assertEqual(sum(outcomes), 1)
        row = db.get_agent_task_by_request_id("active")
        self.assertEqual((row["state"], row["revision"], row["boot_epoch"]), ("orphaned", 4, "next"))
        self.assertEqual(row["review_bundle_json"], f'{{"i":{outcomes.index(True)}}}')
        self.assertEqual(row["review_status"], "none")
        self.assertFalse(db.backfill_orphan_bundle("active", 4, '{"late":true}', "ok"))
        self.assertEqual(db.get_agent_task_by_request_id("live"), live)
        self.assertEqual(db.get_agent_task_by_request_id("done"), done)
        self.assertEqual(db.get_agent_task_by_request_id("queue")["review_bundle_json"], "{}")

    def test_transient_rejection_deletes_only_the_same_reservation(self) -> None:
        db = self.open_db()
        for key in ("older", "newer"):
            db.create_or_dedup_task(key, "digest", boot_epoch="a", task_id="reused")
        for revision, epoch, state in ((2, "a", "queued"), (1, "b", "queued"), (1, "a", "running")):
            self.assertFalse(db.delete_agent_task(
                "reused", only_if_state=state, client_request_id="older", expected_rev=revision, boot_epoch=epoch,
            ))
        self.assertTrue(db.delete_agent_task(
            "reused", only_if_state="queued", client_request_id="older", expected_rev=1, boot_epoch="a",
        ))
        self.assertIsNone(db.get_agent_task_by_request_id("older"))
        self.assertIsNotNone(db.get_agent_task_by_request_id("newer"))
