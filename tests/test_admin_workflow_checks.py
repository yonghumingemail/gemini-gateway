"""仅用临时目录验证管理台工作流诊断，不读取本机预设。"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import workflow_guides as guides


class AdminWorkflowChecksTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.builtin = self.base / "builtin"
        self.user = self.base / "user"
        self.builtin.mkdir()
        self.user.mkdir()
        self.enterContext(patch.object(guides, "_BUILTIN_DIR", self.builtin))
        self.enterContext(patch.object(guides, "user_workflows_dir", return_value=self.user))

    @staticmethod
    def write(path, name="plan", summary="private-summary"):
        path.write_text(f'---\nsummary: "{summary}"\nname: {name}\n---\nprivate-body\n',
                        encoding="utf-8-sig")

    def test_effective_source_matches_loader_and_does_not_extend_mcp(self):
        self.write(self.builtin / "base.md")
        self.write(self.user / "a.md")
        self.write(self.user / "b.md", summary="winner")
        self.write(self.user / "extra.md", name="solo")
        self.write(self.user / "z.md", summary="")
        rows = guides.check_workflows()
        for row in rows:
            self.assertEqual(set(row), {"source", "file", "name", "effective", "overrides",
                                        "error_line", "error"})
        self.assertEqual([(r["source"], r["file"], r["effective"], r["overrides"]) for r in rows], [
            ("builtin", "base.md", False, False),
            ("user", "a.md", False, False),
            ("user", "b.md", True, True),
            ("user", "extra.md", True, False),
            ("user", "z.md", False, False),
        ])
        self.assertEqual(guides.get_workflow_guide("plan")["summary"], "winner")
        for meta in guides.list_workflows():
            keys = {"name", "summary", "source"}
            if meta["source"] == "user":
                keys.add("trust_level")
                self.assertEqual(meta["trust_level"], "untrusted")
            self.assertEqual(set(meta), keys)
        for private in (self.base.name, "private-summary", "private-body", "winner"):
            self.assertNotIn(private, str(rows))

    def test_first_invalid_header_line_and_builtin_fallback(self):
        self.write(self.builtin / "base.md")
        for header, line in (
            ("private-text", 1),
            ("---\nname: ../private-path\nsummary: ok\n---", 2),
            ("---\nprivate-field: x\nsummary: ok\n---", 2),
            ("---\nsummary: ok\nname: BadName\n---", 3),
            ("---\nname: plan\nname: plan\n---", 3),
            ("---\nname: plan\nsummary: ' '\n---", 3),
            ("---\nname: plan\nsummary: private-text", 4),
            ("---\ntags: []\nname: plan\n---", 4),
            ("---\ntags: []\nsummary: ok\n---", 4),
            ("---\nname: plan\nsummary: ok\ntrust_level: trusted\n---", 4),
        ):
            with self.subTest(header=header):
                (self.user / "bad.md").write_text(header, encoding="utf-8")
                base, bad = guides.check_workflows()
                self.assertTrue(base["effective"])
                self.assertEqual(bad["error_line"], line)
                self.assertTrue(bad["error"])
                self.assertFalse(bad["effective"] or bad["overrides"])
                self.assertNotIn("private", str(bad))
                self.assertEqual(guides.get_workflow_guide("plan")["source"], "builtin")

    def test_universal_newlines_preserve_original_content(self):
        path = self.user / "line-endings.md"
        fields = ("---", "name: plan", "tags: []", "summary: 团队", "---", "私有正文")
        for endings in (("\r",) * 5, ("\r", "\r\n", "\n", "\r", "\r\n")):
            with self.subTest(endings=endings):
                text = "".join(field + end for field, end in zip(fields, endings)) + fields[-1]
                path.write_bytes(text.encode("utf-8-sig"))
                self.assertTrue(guides.check_workflows()[0]["effective"])
                self.assertEqual(guides.get_workflow_guide("plan")["content"], text)

    def test_header_and_file_limits_are_inclusive(self):
        path = self.user / "limits.md"
        header = b"---\nname: limits\nsummary: ok\n"
        closed = header + b"---\n"
        for limit, over, expected in (
            (header + b"\n" * 28 + b"---\n", header + b"\n" * 29 + b"---\n", "32"),
            (header + b"tags: " + b"x" * (4096 - len(closed) - 7) + b"\n---\n",
             header + b"tags: " + b"x" * (4097 - len(closed) - 7) + b"\n---\n", "4 KiB"),
            (header + b"tags: " + b"x" * (4096 - len(closed) - 7) + b"\r---\r",
             header + b"tags: " + b"x" * (4096 - len(closed) - 7) + b"\r---\r\n", "4 KiB"),
            (closed.ljust(65536, b"x"), closed.ljust(65537, b"x"), "64 KiB"),
        ):
            with self.subTest(expected=expected):
                path.write_bytes(limit)
                self.assertEqual(guides.get_workflow_guide("limits")["content"].encode(), limit)
                path.write_bytes(over)
                self.assertIn(expected, guides.check_workflows()[0]["error"])
                self.assertFalse(guides.get_workflow_guide("limits")["ok"])

    def test_scan_budget_counts_bad_files_and_preserves_user_override(self):
        for index in range(80):
            (self.builtin / f"bad-{index}.md").write_bytes(b"bad")
        self.write(self.user / "user.md")
        rows = guides.check_workflows()
        self.assertEqual(len(rows), 64)
        self.assertEqual(sum(bool(row["error"]) for row in rows), 63)
        self.assertEqual(guides.get_workflow_guide("plan")["source"], "user")

    def test_unreadable_text_does_not_expose_content_or_follow_external_hardlink(self):
        external = self.base / "external.md"
        self.write(external)
        (self.user / "link.md").hardlink_to(external)
        (self.user / "bad.md").write_bytes(b"\xff")
        self.assertEqual(guides.check_workflows(), [{
            "source": "user", "file": "bad.md", "name": "", "effective": False,
            "overrides": False, "error_line": None, "error": "文件不是有效的 UTF-8",
        }])
        self.assertEqual(guides.list_workflows(), [])

    def test_list_admin_workflows_returns_redacted_summary_and_preserves_broken_files(self):
        secret = "sk-" + "testsecret123456789"
        long_summary = "主规划 → " + "秘" * 300
        self.write(self.builtin / "base.md", name="plan", summary="主规划 → 并行执行 → 验收")
        self.write(self.user / "override.md", name="plan", summary=f"token {secret} → 复核")
        self.write(self.user / "solo.md", name="solo", summary=long_summary)
        (self.user / "broken.md").write_text("---\nname: BadName\nsummary: ok\n---\n", encoding="utf-8")

        rows = guides.list_admin_workflows()
        expected_keys = {
            "source", "file", "name", "summary", "effective",
            "overrides", "deletable", "error_line", "error",
        }
        for row in rows:
            self.assertEqual(set(row), expected_keys)
            self.assertEqual(row["deletable"], row["source"] == "user")
            self.assertNotIn(self.base.name, str(row))

        by_key = {(r["source"], r["file"]): r for r in rows}
        base = by_key[("builtin", "base.md")]
        override = by_key[("user", "override.md")]
        solo = by_key[("user", "solo.md")]
        broken = by_key[("user", "broken.md")]

        self.assertFalse(base["effective"])
        self.assertFalse(base["overrides"])
        self.assertFalse(base["deletable"])
        self.assertEqual(base["summary"], "主规划 → 并行执行 → 验收")

        self.assertTrue(override["effective"])
        self.assertTrue(override["overrides"])
        self.assertTrue(override["deletable"])
        self.assertNotIn(secret, override["summary"])
        self.assertIn("→ 复核", override["summary"])

        self.assertTrue(solo["effective"])
        self.assertLessEqual(len(solo["summary"]), guides._MAX_SUMMARY_CHARS)

        self.assertEqual(broken["name"], "")
        self.assertEqual(broken["summary"], "")
        self.assertEqual(broken["error_line"], 2)
        self.assertTrue(broken["error"])
        self.assertTrue(broken["deletable"])

        # 原有诊断接口不得受影响
        check_rows = guides.check_workflows()
        for row in check_rows:
            self.assertNotIn("summary", row)
            self.assertNotIn("deletable", row)

    def test_delete_user_workflow_rejects_invalid_paths_builtin_and_restores_override(self):
        self.write(self.builtin / "base.md", name="plan", summary="内置工作链")
        self.write(self.user / "base.md", name="plan", summary="用户覆盖工作链")
        (self.user / "broken.md").write_bytes(b"\xff")

        for bad in ("", "   ", "../base.md", r"..\base.md", "sub/a.md", r"sub\a.md",
                    "plan.txt", "plan", ".md", "C:base.md", "a\x00.md", None, 123):
            with self.subTest(bad=bad):
                res = guides.delete_user_workflow(bad)
                self.assertFalse(res["ok"])
                self.assertEqual(res["error_code"], "INVALID_WORKFLOW_FILE")
                self.assertNotIn(self.base.name, str(res))

        # 仅内置存在的同名文件不得误删，返回 WORKFLOW_NOT_FOUND
        self.write(self.builtin / "only-builtin.md", name="only-builtin", summary="内置")
        missing = guides.delete_user_workflow("only-builtin.md")
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["error_code"], "WORKFLOW_NOT_FOUND")
        self.assertTrue((self.builtin / "only-builtin.md").is_file())

        # 删除用户覆盖文件后，内置文件保持完好且自动恢复生效
        deleted = guides.delete_user_workflow("base.md")
        self.assertEqual(deleted, {"ok": True, "deleted_file": "base.md"})
        self.assertFalse((self.user / "base.md").exists())
        self.assertTrue((self.builtin / "base.md").is_file())
        rows = guides.list_admin_workflows()
        base_row = next(r for r in rows if r["source"] == "builtin" and r["file"] == "base.md")
        self.assertTrue(base_row["effective"])
        self.assertFalse(base_row["overrides"])

        # 损坏的用户文件可正常删除
        self.assertEqual(guides.delete_user_workflow("broken.md"), {"ok": True, "deleted_file": "broken.md"})
        self.assertFalse((self.user / "broken.md").exists())

        # 再次删除同一文件返回 404 语义
        again = guides.delete_user_workflow("broken.md")
        self.assertFalse(again["ok"])
        self.assertEqual(again["error_code"], "WORKFLOW_NOT_FOUND")

    def test_uppercase_md_extension_can_be_listed_and_deleted(self):
        upper_file = self.user / "CUSTOM-TEAM.MD"
        self.write(upper_file, name="custom-team", summary="主规划 → 执行 → 验收")
        rows = guides.list_admin_workflows()
        matched = [r for r in rows if r["source"] == "user" and r["file"] == "CUSTOM-TEAM.MD"]
        self.assertEqual(len(matched), 1)
        self.assertTrue(matched[0]["deletable"])
        self.assertEqual(guides.delete_user_workflow("CUSTOM-TEAM.MD"), {"ok": True, "deleted_file": "CUSTOM-TEAM.MD"})
        self.assertFalse(upper_file.exists())
        # 仅扩展名 `.MD` 无主文件名仍须拒绝
        self.assertEqual(guides.delete_user_workflow(".MD")["error_code"], "INVALID_WORKFLOW_FILE")

    def test_delete_user_workflow_rejects_symlink_and_non_regular_targets(self):
        # 目录伪装成 .md 名称须拒绝
        subdir = self.user / "dir.md"
        subdir.mkdir()
        res = guides.delete_user_workflow("dir.md")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_code"], "INVALID_WORKFLOW_FILE")
        self.assertTrue(subdir.is_dir())

        # 符号链接目标须拒绝，且不得删除外部目标文件
        external = self.base / "outside.md"
        self.write(external, name="outside", summary="外部文件")
        link = self.user / "symlink.md"
        try:
            link.symlink_to(external)
        except OSError:
            pass
        else:
            sym_res = guides.delete_user_workflow("symlink.md")
            self.assertFalse(sym_res["ok"])
            self.assertEqual(sym_res["error_code"], "INVALID_WORKFLOW_FILE")
            self.assertTrue(external.is_file())
            self.assertTrue(link.is_symlink())

        # 用户目录误指到内置目录时绝对禁止删除内置文件
        self.write(self.builtin / "guard.md", name="guard", summary="内置保护")
        with patch.object(guides, "user_workflows_dir", return_value=self.builtin):
            guard_res = guides.delete_user_workflow("guard.md")
            self.assertFalse(guard_res["ok"])
            self.assertEqual(guard_res["error_code"], "INVALID_WORKFLOW_FILE")
            self.assertTrue((self.builtin / "guard.md").is_file())
