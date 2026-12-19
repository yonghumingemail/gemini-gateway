"""Stage 1A: enforce request-scoped task writes in production SQL."""
import ast
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]


def _task_updates(source):
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                sql = re.sub(r'["\x60\[\]]', '', child.value.lower())
                if re.search(r"\bupdate\s+agent_tasks\b", sql):
                    yield node.name, " ".join(sql.split())


class TestAgentTaskWriteGuards(unittest.TestCase):
    def test_all_single_row_updates_are_request_scoped_and_versioned(self):
        seen = set()
        for filename in ("v3_state/db.py", "agent_dispatch.py", "admin/routes_tasks.py", "jobs.py"):
            for name, sql in _task_updates((ROOT / filename).read_text(encoding="utf-8-sig")):
                with self.subTest(filename=filename, method=name):
                    self.assertEqual(filename, "v3_state/db.py")
                    self.assertNotRegex(sql, r"\bwhere\b.*\btask_id\s*=")
                    self.assertIn("revision = revision + 1", sql)
                    if name in {"mark_orphans_on_boot", "mark_orphaned_agent_tasks"}:
                        self.assertIn("where boot_epoch", sql)
                        continue
                    self.assertIn("where client_request_id = ? and revision = ?", sql)
                    seen.add(name)
        self.assertTrue({"start_task", "finalize_task", "transition_review",
                         "backfill_orphan_bundle"}.issubset(seen))
