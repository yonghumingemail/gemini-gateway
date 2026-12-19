"""Phase 3 native Git primitives. The sole public gateway entry is Python ASGI."""
from __future__ import annotations

from pathlib import Path
import os
import subprocess
import tempfile
import unittest

import gw_core
import fs_git


def _init_git_repo(repo_dir: Path) -> None:
    def env_cmd(*args):
        return subprocess.run(
            ["git", *args],
            env=os.environ.copy(),
            cwd=str(repo_dir),
            check=True,
            capture_output=True,
            text=True,
        )
    env_cmd("init", "-q")
    env_cmd("config", "user.email", "test@example.com")
    env_cmd("config", "user.name", "Test User")
    env_cmd("config", "core.autocrlf", "false")


class TestGitDiffAndLog(unittest.TestCase):
    def test_loose_and_packfile_diff_and_stat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            f = repo / "app.py"
            f.write_text("line1\nline2\nline3\n", encoding="utf-8")
            subprocess.run(["git", "add", "app.py"], env=os.environ.copy(), cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], env=os.environ.copy(), cwd=str(repo), check=True)

            # Loose object diff
            f.write_text("line1\nline2_changed\nline3\nline4\n", encoding="utf-8")
            diff_text = fs_git.git_diff(repo, rel_path="app.py", stat_only=False)["diff"]
            self.assertIsInstance(diff_text, str)
            self.assertIn("diff --git a/app.py b/app.py", diff_text)
            self.assertIn("-line2", diff_text)
            self.assertIn("+line2_changed", diff_text)
            self.assertIn("+line4", diff_text)

            stat_text = fs_git.git_diff(repo, rel_path="app.py", stat_only=True)["diff"]
            self.assertIsInstance(stat_text, str)
            self.assertIn("app.py", stat_text)
            self.assertIn("1 file changed", stat_text)

            # Packfile (git gc) diff
            subprocess.run(["git", "gc", "-q"], env=os.environ.copy(), cwd=str(repo), check=True)
            diff_packed = fs_git.git_diff(repo, rel_path="app.py", stat_only=False)["diff"]
            self.assertEqual(diff_packed, diff_text)

    def test_sensitive_filtering_redaction_and_binary_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            env_f = repo / ".env"
            env_f.write_text("SECRET=old\n", encoding="utf-8")
            code_f = repo / "cfg.py"
            code_f.write_text("TOKEN = 'placeholder'\n", encoding="utf-8")
            bin_f = repo / "blob.bin"
            bin_f.write_bytes(b"\x00\x01\x02\x03")
            subprocess.run(["git", "add", "."], env=os.environ.copy(), cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], env=os.environ.copy(), cwd=str(repo), check=True)

            env_f.write_text("SECRET=new_secret\n", encoding="utf-8")
            # Sensitive .env must be filtered out
            env_diff = fs_git.git_diff(repo)["diff"]
            self.assertEqual(env_diff, "")

            # Source secret must be redacted
            code_f.write_text(
                "TOKEN = 'ghp_" + "1234567890abcdefghijklmnopqrstuvwxyzABCD'\n",
                encoding="utf-8",
            )
            code_diff = fs_git.git_diff(repo, rel_path="cfg.py", stat_only=False)["diff"]
            self.assertIsInstance(code_diff, str)
            self.assertNotIn("ghp_" + "1234567890abcdefghijklmnopqrstuvwxyzABCD", code_diff)
            self.assertIn("[REDACTED", code_diff)

            bin_f.write_bytes(b"\x00\x01\x02\x04")
            self.assertIn("Binary files", fs_git.git_diff(repo, rel_path="blob.bin")["diff"])
            self.assertFalse(fs_git.git_diff(repo, rel_path="../outside.txt")["ok"])

    def test_native_git_recent_log_loose_and_packed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("# Demo Agent Rules\nBe fast.\n", encoding="utf-8")
            (root / "main.py").write_text("print('init')\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], env=os.environ.copy(), cwd=str(root), check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], env=os.environ.copy(), cwd=str(root), check=True)
            subprocess.run(["git", "config", "user.name", "BenchAuthor"], env=os.environ.copy(), cwd=str(root), check=True)
            subprocess.run(["git", "config", "core.autocrlf", "false"], env=os.environ.copy(), cwd=str(root), check=True)
            subprocess.run(["git", "add", "."], env=os.environ.copy(), cwd=str(root), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "first commit"], env=os.environ.copy(), cwd=str(root), check=True)
            (root / "main.py").write_text("print('second')\n", encoding="utf-8")
            subprocess.run(["git", "add", "main.py"], env=os.environ.copy(), cwd=str(root), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "second commit"], env=os.environ.copy(), cwd=str(root), check=True)

            # 1. Direct PyO3 git_recent_log_fast (loose objects)
            logs = gw_core.git_recent_log_fast(str(root), 5)
            self.assertIsInstance(logs, list)
            self.assertEqual(len(logs), 2)
            self.assertEqual(logs[0]["summary"], "second commit")
            self.assertEqual(logs[1]["summary"], "first commit")
            self.assertEqual(logs[0]["author"], "BenchAuthor")
            self.assertIn("T", logs[0]["time"])

            # 2. Packfile commit reading (git gc packs commits into .pack)
            subprocess.run(["git", "gc", "-q"], env=os.environ.copy(), cwd=str(root), check=True)
            logs_packed = gw_core.git_recent_log_fast(str(root), 5)
            self.assertIsInstance(logs_packed, list)
            self.assertEqual(len(logs_packed), 2)
            self.assertEqual(logs_packed[0]["summary"], "second commit")
