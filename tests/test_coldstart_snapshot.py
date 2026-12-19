"""Phase 1 模块 A 单元测试：冷启动快照、忽略引擎、60s 缓存、指令独立配额与零现场解析 repo_map_preview。"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import fs_common
import fs_read
from v3_index.file_index import ProjectFileIndex
from v3_index.symbol_index import SymbolIndex, SymbolRecord


def _init_git_repo(root: Path) -> bool:
    git_bin = shutil.which("git")
    if not git_bin:
        return False
    subprocess.run([git_bin, "init"], env=os.environ.copy(), cwd=str(root), check=True, capture_output=True)
    subprocess.run([git_bin, "config", "user.email", "test@example.com"], env=os.environ.copy(), cwd=str(root), check=True, capture_output=True)
    subprocess.run([git_bin, "config", "user.name", "Tester"], env=os.environ.copy(), cwd=str(root), check=True, capture_output=True)
    return True


class TestColdstartSnapshot(unittest.TestCase):
    def setUp(self) -> None:
        fs_read.invalidate_snapshot_cache(None)

    def tearDown(self) -> None:
        fs_read.invalidate_snapshot_cache(None)

    # ------------------------------------------------------------------
    # 1. _SKIP_DIRS 扩充、保留隐藏目录与 file_index.query_recent_files 过滤
    # ------------------------------------------------------------------
    def test_skip_dirs_expansion_and_file_index_recent_filter(self) -> None:
        expected_skips = {
            "target", ".ruff_cache", ".pytest_cache", ".mypy_cache",
            ".bridge_logs", ".next", ".gradle", ".tox", "vendor",
        }
        self.assertTrue(expected_skips.issubset(fs_common._SKIP_DIRS))
        for kept in (".github", ".vscode", ".devcontainer"):
            self.assertNotIn(kept, fs_common._SKIP_DIRS)
            self.assertIn(kept, fs_common._PRESERVED_HIDDEN_DIRS)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "src" / "main.py").write_text("print('ok')\n", encoding="utf-8")
            for noise_dir in (".bridge_logs", ".ruff_cache", "target", "vendor"):
                d = root / noise_dir
                d.mkdir(parents=True)
                f = d / "noisy.py"
                f.write_text("# noise\n", encoding="utf-8")
                # 赋予比业务文件更新的 mtime
                future = time.time() + 100
                os.utime(f, (future, future))

            idx = ProjectFileIndex(root, enable_watcher=False)
            try:
                self.assertTrue(idx.warm_sync())
                recent = idx.query_recent_files(limit=10)
                self.assertIsNotNone(recent)
                self.assertIn("src/main.py", recent)
                for p in recent:
                    for bad in (".bridge_logs", ".ruff_cache", "target", "vendor"):
                        self.assertFalse(p.startswith(f"{bad}/"), f"噪声目录泄露到 recent_files: {p}")
            finally:
                idx.stop()

    # ------------------------------------------------------------------
    # 2. Git 权威 git ls-files + 嵌套 .gitignore + 中文路径 + 隐藏目录折叠 + 防逃逸/敏感
    # ------------------------------------------------------------------
    def test_git_ls_files_authoritative_tree_folding_and_security(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            if not _init_git_repo(root):
                self.skipTest("git 不可用")

            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            (root / "源码").mkdir()
            (root / "源码" / "模块.py").write_text("x = 1\n", encoding="utf-8")
            (root / "nested").mkdir()
            (root / "nested" / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
            (root / "nested" / "ignored.txt").write_text("should be ignored\n", encoding="utf-8")
            (root / "nested" / "kept.py").write_text("y = 2\n", encoding="utf-8")
            # 保留隐藏目录
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
            (root / ".vscode").mkdir()
            (root / ".vscode" / "settings.json").write_text("{}\n", encoding="utf-8")
            # 未保留隐藏目录（应折叠并后置）
            (root / ".custom_hidden").mkdir()
            (root / ".custom_hidden" / "a.txt").write_text("a\n", encoding="utf-8")
            (root / ".custom_hidden" / "b.txt").write_text("b\n", encoding="utf-8")
            # 噪声目录与敏感文件
            (root / ".bridge_logs").mkdir()
            (root / ".bridge_logs" / "trace.log").write_text("log\n", encoding="utf-8")
            (root / ".ruff_cache").mkdir()
            (root / ".ruff_cache" / "c.json").write_text("{}\n", encoding="utf-8")
            (root / ".env").write_text("API_KEY=sk-secret123456789\n", encoding="utf-8")

            snap = fs_read.workspace_snapshot(root)
            self.assertTrue(snap["ok"], snap)
            self.assertEqual(snap["tree_engine"], "git_ls_files")
            top_tree = snap["top_tree"]
            paths = [item["path"] for item in top_tree]

            # 业务目录与中文路径完整露出，忽略/噪声/敏感文件不出现
            self.assertIn("src", paths)
            self.assertIn("src/app.py", paths)
            self.assertIn("源码", paths)
            self.assertIn("源码/模块.py", paths)
            self.assertIn("nested/kept.py", paths)
            self.assertNotIn("nested/ignored.txt", paths)
            self.assertNotIn(".bridge_logs", paths)
            self.assertNotIn(".ruff_cache", paths)
            self.assertNotIn(".env", paths)

            # 保留隐藏目录未被折叠
            self.assertIn(".github", paths)
            self.assertIn(".github/workflows", paths)
            self.assertIn(".vscode", paths)

            # 未保留隐藏目录折叠为单条摘要并后置在业务目录与保留目录之后
            collapsed = [item for item in top_tree if item["path"] == ".custom_hidden"]
            self.assertEqual(len(collapsed), 1)
            self.assertTrue(collapsed[0].get("collapsed"))
            self.assertEqual(collapsed[0].get("item_count"), 2)
            self.assertNotIn(".custom_hidden/a.txt", paths)
            self.assertLess(paths.index("src"), paths.index(".github"))
            self.assertLess(paths.index(".github"), paths.index(".custom_hidden"))

    def test_git_ls_files_blocks_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            if not _init_git_repo(root):
                self.skipTest("git 不可用")
            (root / "safe.py").write_text("x = 1\n", encoding="utf-8")

            # 模拟 git ls-files 返回包含越界路径 ../outside.txt 的 NUL 流
            fake_proc = mock.Mock()
            fake_proc.stdout = mock.Mock()
            fake_proc.stdout.read = mock.Mock(side_effect=[b"safe.py\x00../outside.txt\x00", b""])
            fake_proc.returncode = 0
            fake_proc.wait = mock.Mock(return_value=0)

            with mock.patch.object(fs_read.subprocess, "Popen", return_value=fake_proc):
                paths, truncated, timed_out = fs_read._list_git_authoritative_files(root)

            self.assertIsNotNone(paths)
            self.assertFalse(truncated)
            self.assertFalse(timed_out)
            self.assertEqual(paths, ["safe.py"])

    # ------------------------------------------------------------------
    # 3. 非 Git 回退 walk 引擎与深层源码文件（depth > 2）不遗漏
    # ------------------------------------------------------------------
    def test_non_git_walk_fallback_finds_deep_source_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "shallow.py").write_text("a = 1\n", encoding="utf-8")
            deep_dir = root / "a" / "b" / "c" / "d"
            deep_dir.mkdir(parents=True)
            deep_file = deep_dir / "deep_latest.py"
            deep_file.write_text("b = 2\n", encoding="utf-8")
            # 让深层文件拥有最新 mtime
            future = time.time() + 50
            os.utime(deep_file, (future, future))

            # 噪声目录与未保留隐藏目录
            (root / ".bridge_logs").mkdir()
            noisy = root / ".bridge_logs" / "latest.log"
            noisy.write_text("noise\n", encoding="utf-8")
            os.utime(noisy, (future + 50, future + 50))
            (root / ".mystery").mkdir()
            (root / ".mystery" / "one.txt").write_text("1\n", encoding="utf-8")

            snap = fs_read.workspace_snapshot(root)
            self.assertTrue(snap["ok"], snap)
            self.assertEqual(snap["tree_engine"], "walk")
            self.assertEqual(snap["recent_files"][0], "a/b/c/d/deep_latest.py")
            self.assertIn("a/b/c/d/deep_latest.py", snap["hot_files"])
            self.assertFalse(any(".bridge_logs" in p for p in snap["recent_files"]))

            collapsed = [item for item in snap["top_tree"] if item["path"] == ".mystery"]
            self.assertEqual(len(collapsed), 1)
            self.assertTrue(collapsed[0].get("collapsed"))
            self.assertEqual(collapsed[0].get("item_count"), 1)

    # ------------------------------------------------------------------
    # 4. 诚实预算：单次 daemon 等待、scandir 超时、timed_out 与 truncated 分离
    # ------------------------------------------------------------------
    def test_single_daemon_wait_and_degraded_sources(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text("x = 1\n", encoding="utf-8")

            mock_daemon = mock.Mock(spec=["query_recent_files", "query_list_files"])
            mock_daemon.query_recent_files.return_value = None

            snap = fs_read.workspace_snapshot(root, index_daemon=mock_daemon)
            self.assertTrue(snap["ok"], snap)
            mock_daemon.query_recent_files.assert_called_once()
            # recent 未命中时不得再次调用 query_list_files 叠加二次等待
            mock_daemon.query_list_files.assert_not_called()
            self.assertIn("index_daemon", snap["degraded_sources"])
            self.assertTrue(snap["partial"])
            self.assertFalse(snap["timed_out"])

    def test_truncated_without_timeout_is_separated_from_timed_out(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for i in range(70):
                (root / f"mod_{i:03d}.py").write_text(f"v = {i}\n", encoding="utf-8")

            snap = fs_read.workspace_snapshot(root)
            self.assertTrue(snap["ok"], snap)
            self.assertEqual(len(snap["top_tree"]), 60)
            self.assertTrue(snap["truncated"])
            self.assertFalse(snap["timed_out"])
            self.assertFalse(snap["partial"])
            self.assertEqual(snap["degraded_sources"], [])

    def test_scandir_loop_checks_deadline_before_finishing_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for i in range(10):
                (root / f"f_{i}.py").write_text("x = 1\n", encoding="utf-8")

            ticks = iter([10.0, 10.0, 20.0, 20.0])
            timeout_flag = [False]
            with mock.patch.object(fs_read.time, "monotonic", side_effect=lambda: next(ticks, 20.0)):
                yielded = list(
                    fs_read._walk_entries(
                        root,
                        max_depth=2,
                        sort=False,
                        deadline=10.5,
                        timeout_flag=timeout_flag,
                    )
                )
            self.assertTrue(timeout_flag[0])
            self.assertLess(len(yielded), 10)

    # ------------------------------------------------------------------
    # 5. 60s TTL 进程内快照缓存与 invalidate_snapshot_cache
    # ------------------------------------------------------------------
    def test_snapshot_cache_hit_ttl_expiry_and_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "main.py").write_text("print(1)\n", encoding="utf-8")

            now = [1000.0]
            with mock.patch.object(fs_read.time, "monotonic", side_effect=lambda: now[0]):
                snap1 = fs_read.workspace_snapshot(root, current_project="projA", permissions={"allow_write": False})
                self.assertTrue(snap1["ok"])
                self.assertFalse(snap1["cached"])

                # 10s 后再次调用命中缓存，且实时覆盖调用方权限与当前项目名
                now[0] = 1010.0
                t0 = time.perf_counter()
                snap2 = fs_read.workspace_snapshot(root, current_project="projA", permissions={"allow_write": True})
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.assertTrue(snap2["cached"])
                self.assertTrue(snap2["permissions"]["allow_write"])
                self.assertLess(elapsed_ms, 50.0)

                # 主动失效后重新扫描
                cleared = fs_read.invalidate_snapshot_cache(root)
                self.assertGreaterEqual(cleared, 1)
                snap3 = fs_read.workspace_snapshot(root, current_project="projA")
                self.assertFalse(snap3["cached"])

                # 超过 60s TTL 后自动过期
                now[0] = 1075.0
                snap4 = fs_read.workspace_snapshot(root, current_project="projA")
                self.assertFalse(snap4["cached"])

    # ------------------------------------------------------------------
    # 6. 指令文件独立配额（6KB + 3KB = 9KB）、行边界截断与 [truncated]
    # ------------------------------------------------------------------
    def test_instruction_files_independent_quotas_and_line_boundary_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # AGENTS.md > 7KB（含控制字符与疑似凭据）
            agents_lines = [f"Line {i:03d}: rule description for module {i} \x07" for i in range(200)]
            agents_lines[0] = "Line 000: OPENAI_API_KEY=sk-secret9876543210"
            (root / "AGENTS.md").write_text("\n".join(agents_lines) + "\n", encoding="utf-8")

            # GEMINI_TASK.md 独立 3KB 配额，不被 AGENTS.md 挤占
            task_lines = [f"Task step {i:03d}: do important work" for i in range(150)]
            (root / "GEMINI_TASK.md").write_text("\n".join(task_lines) + "\n", encoding="utf-8")

            snap = fs_read.workspace_snapshot(root)
            self.assertTrue(snap["ok"])
            instr_map = {item["path"]: item for item in snap["instruction_files"]}
            self.assertIn("AGENTS.md", instr_map)
            self.assertIn("GEMINI_TASK.md", instr_map)

            agents_item = instr_map["AGENTS.md"]
            task_item = instr_map["GEMINI_TASK.md"]
            self.assertTrue(agents_item["truncated"])
            self.assertTrue(task_item["truncated"])
            self.assertTrue(agents_item["content"].endswith("[truncated]"))
            self.assertTrue(task_item["content"].endswith("[truncated]"))
            self.assertLessEqual(len(agents_item["content"].encode("utf-8")), 6 * 1024)
            self.assertLessEqual(len(task_item["content"].encode("utf-8")), 3 * 1024)
            self.assertNotIn("\x07", agents_item["content"])
            self.assertNotIn("sk-secret9876543210", agents_item["content"])
            self.assertIn("[REDACTED]", agents_item["content"])

            budget = snap["instruction_budget_bytes"]
            self.assertEqual(budget["primary_shared"], 6 * 1024)
            self.assertEqual(budget["task_reserved"], 3 * 1024)
            self.assertEqual(budget["total"], 9 * 1024)
            self.assertLessEqual(budget["used"], 9 * 1024)

    # ------------------------------------------------------------------
    # 7. 脏优先热区 hot_files 与零现场解析 repo_map_preview
    # ------------------------------------------------------------------
    def test_dirty_first_hot_files_priority(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            if not _init_git_repo(root):
                self.skipTest("git 不可用")
            git_bin = shutil.which("git")
            assert git_bin is not None

            # 提交 file_b 1 次，提交 file_a 3 次（高频）
            (root / "file_b.py").write_text("b = 1\n", encoding="utf-8")
            (root / "file_a.py").write_text("a = 1\n", encoding="utf-8")
            subprocess.run([git_bin, "add", "."], env=os.environ.copy(), cwd=str(root), check=True, capture_output=True)
            subprocess.run([git_bin, "commit", "-m", "c1"], env=os.environ.copy(), cwd=str(root), check=True, capture_output=True)

            for i in range(2, 4):
                (root / "file_a.py").write_text(f"a = {i}\n", encoding="utf-8")
                subprocess.run([git_bin, "add", "file_a.py"], env=os.environ.copy(), cwd=str(root), check=True, capture_output=True)
                subprocess.run([git_bin, "commit", "-m", f"c{i}"], env=os.environ.copy(), cwd=str(root), check=True, capture_output=True)

            # 创建脏/未跟踪文件 file_c.py
            (root / "file_c.py").write_text("c = 1\n", encoding="utf-8")

            snap = fs_read.workspace_snapshot(root)
            self.assertTrue(snap["ok"])
            hot = snap["hot_files"]
            self.assertIn("file_c.py", hot)
            self.assertIn("file_a.py", hot)
            self.assertIn("file_b.py", hot)
            self.assertLess(hot.index("file_c.py"), hot.index("file_a.py"))
            self.assertLess(hot.index("file_a.py"), hot.index("file_b.py"))

    def test_repo_map_preview_zero_live_parse_and_gating(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = root / "service.py"
            mod.write_text("class AuthService:\n    def login(self):\n        pass\n", encoding="utf-8")

            sym_idx = SymbolIndex()

            # 1) 无指令文件但 SymbolIndex 为空：不得现场解析，且省略 repo_map_preview
            with mock.patch.object(sym_idx, "_parse_file", wraps=sym_idx._parse_file) as spy_parse:
                snap_empty = fs_read.workspace_snapshot(root, symbol_index=sym_idx, use_cache=False)
            self.assertEqual(spy_parse.call_count, 0)
            self.assertNotIn("repo_map_preview", snap_empty)

            # 2) 预热 SymbolIndex 内存缓存（含控制字符与疑似凭据），再次调用仍严禁现场解析
            real_mod = Path(os.path.realpath(mod))
            cache_key = os.path.normcase(str(real_mod))
            st = real_mod.stat()
            sym_idx._cache[cache_key] = (
                int(st.st_mtime_ns),
                int(st.st_size),
                "python_ast",
                (
                    SymbolRecord(
                        rel_path="service.py",
                        name="AuthService",
                        qualified_name="AuthService\x07",
                        kind="class",
                        start_line=1,
                        end_line=3,
                        signature="class AuthService:",
                    ),
                    SymbolRecord(
                        rel_path="service.py",
                        name="sk-secret123456789",
                        qualified_name="AuthService.sk-secret123456789",
                        kind="method",
                        start_line=2,
                        end_line=3,
                        signature="def login(self):",
                    ),
                ),
                3,
                False,
            )

            with mock.patch.object(sym_idx, "_parse_file", wraps=sym_idx._parse_file) as spy_parse2:
                snap_map = fs_read.workspace_snapshot(root, symbol_index=sym_idx, use_cache=False)
            self.assertEqual(spy_parse2.call_count, 0)
            self.assertIn("repo_map_preview", snap_map)
            preview = snap_map["repo_map_preview"]
            self.assertEqual(preview["trust_level"], "untrusted_project_data")
            self.assertIn("coverage", preview)
            self.assertIn("truncated", preview)
            self.assertLessEqual(len(preview["content"].encode("utf-8")), 2560)
            self.assertIn("service.py", preview["content"])
            self.assertIn("AuthService", preview["content"])
            self.assertNotIn("\x07", preview["content"])
            self.assertNotIn("sk-secret123456789", preview["content"])

            # 3) 当存在未截断的 AGENTS.md 时，不输出 repo_map_preview
            (root / "AGENTS.md").write_text("# Small guide\n", encoding="utf-8")
            snap_with_guide = fs_read.workspace_snapshot(root, symbol_index=sym_idx, use_cache=False)
            self.assertNotIn("repo_map_preview", snap_with_guide)


if __name__ == "__main__":
    unittest.main()
