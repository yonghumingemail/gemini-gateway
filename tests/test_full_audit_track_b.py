"""全项目复审 Track B 回归单测（T3 / T4 / T5 / T6 / T7 / T8 / T9）。"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import exec_runner
import fs_backup
import fs_read
import fs_write
import jobs
import path_guard
from v3_index import file_index as file_index_mod
from v3_index.file_index import IndexState, ProjectFileIndex


class FullAuditTrackBTests(unittest.TestCase):
    # T3：封堵 Windows NTFS 尾随点/空格绕过
    def test_path_guard_blocks_windows_trailing_dot_and_space(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (root / "a.b.py").write_text("print('multi-dot')\n", encoding="utf-8")

            # 正常相对路径放行（含多点正常文件名，无误杀）
            ok_path = path_guard.resolve_writable_path(root, "src/app.py")
            self.assertEqual(ok_path, (root / "src" / "app.py").resolve())
            multi_dot_path = path_guard.resolve_writable_path(root, "a.b.py")
            self.assertEqual(multi_dot_path, (root / "a.b.py").resolve())
            self.assertFalse(path_guard.is_sensitive_path(root, multi_dot_path))

            # 敏感文件检查对尾随点/空格同样生效
            self.assertTrue(path_guard.is_sensitive_path(root, root / ".env."))
            self.assertTrue(path_guard.is_sensitive_path(root, root / "credentials.json."))

            if os.name == "nt":
                for bad in (
                    ".env.",
                    "credentials.json.",
                    ".git./hooks/pre-commit",
                    "foo.txt ",
                    "sub /bar.py",
                ):
                    with self.subTest(bad=bad):
                        with self.assertRaises(path_guard.PathEscapeError):
                            path_guard.resolve_writable_path(root, bad)
            else:
                # 非 Windows 至少也要跨平台拦截 .git. 变体
                with self.assertRaises(path_guard.PathEscapeError):
                    path_guard.resolve_writable_path(root, ".git./hooks/pre-commit")

    # T4：list_backups() 与无参 undo_edit() 均正确包含并优先撤回 move 记录
    def test_undo_edit_and_list_backups_include_move_action(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            root = base / "proj"
            data_dir = base / "data"
            root.mkdir()
            data_dir.mkdir()

            file_a = root / "a.txt"
            file_b = root / "b.txt"
            file_c = root / "c.txt"
            file_a.write_text("old-a\n", encoding="utf-8")
            file_b.write_text("content-b\n", encoding="utf-8")

            res_edit = fs_write.edit_file(
                root, "a.txt", old_text="old-a", new_text="new-a", data_dir=data_dir
            )
            self.assertTrue(res_edit.get("ok"), res_edit)

            res_move = fs_write.move_file(
                root, "b.txt", "c.txt", sync_unity_meta=False, data_dir=data_dir
            )
            self.assertTrue(res_move.get("ok"), res_move)
            self.assertFalse(file_b.exists())
            self.assertTrue(file_c.is_file())

            # list_backups 必须包含最新 move 记录且位于队首
            backups = fs_backup.list_backups(data_dir, limit=10)
            self.assertGreaterEqual(len(backups), 2)
            self.assertEqual(backups[0].get("action"), "move")

            # 无参 undo_edit 必须撤回 move（恢复 b.txt、移除 c.txt），绝不误撤 a.txt 的编辑
            undo_res = fs_backup.undo_edit(data_dir, root)
            self.assertTrue(undo_res.get("ok"), undo_res)
            self.assertTrue(file_b.is_file())
            self.assertFalse(file_c.exists())
            self.assertEqual(file_a.read_text(encoding="utf-8"), "new-a\n")

    # T5：Windows explicit_argv 回退 pwsh 使用 & + 单引号字面转义且不展开元字符（含 Unicode 弯单引号与换行符）
    def test_exec_runner_windows_fallback_uses_powershell_single_quote_ampersand(self) -> None:
        sample_argv = [r"C:\example\Program Files\py.exe", "$env:PATH; echo hi", "it's"]
        curly_and_nl_argv = [
            r"C:\example\Program Files\py.exe",
            "left\u2018right\u2019low\u201ahigh\u201b",
            "line1\nline2",
        ]
        # 跨平台覆盖 Windows 格式化分支，确保在非 Windows 环境下同样断言
        with mock.patch.object(os, "name", "nt"):
            formatted = exec_runner._format_fallback_argv(sample_argv)
            self.assertEqual(
                formatted,
                "& 'C:\\example\\Program Files\\py.exe' '$env:PATH; echo hi' 'it''s'",
            )
            formatted_curly = exec_runner._format_fallback_argv(curly_and_nl_argv)
            self.assertEqual(
                formatted_curly,
                "& 'C:\\example\\Program Files\\py.exe' 'left\u2018\u2018right\u2019\u2019low\u201a\u201ahigh\u201b\u201b' 'line1\nline2'",
            )

        if os.name == "nt":
            # 在真实 pwsh/powershell 下执行验证：$env:PATH; echo pwned 与弯单引号均按原样字面输出
            for payload in ("$env:PATH; echo pwned", "safe\u2018; echo pwned\u2019"):
                with self.subTest(payload=payload):
                    cmd_str = exec_runner._format_fallback_argv(
                        [sys.executable, "-c", "import sys; print(sys.argv[1])", payload]
                    )
                    shell_argv = exec_runner.build_shell_argv(cmd_str)
                    proc = subprocess.run(
                        shell_argv,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        env={**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"},
                        timeout=15,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                    self.assertEqual(proc.stdout.strip(), payload)

    # T7：warm_sync 在旧 watcher 线程尚未退出时仍能为新代次拉起新 watcher 且接收变更
    def test_file_index_warm_sync_restarts_watcher_on_new_generation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "a.py").write_text("a = 1\n", encoding="utf-8")

            release_old = threading.Event()
            new_started = threading.Event()
            new_change_ready = threading.Event()
            call_count = {"n": 0}

            def fake_watch(_root_str, *, watch_filter=None, stop_event=None, debounce=None, **_kwargs):
                call_count["n"] += 1
                idx_call = call_count["n"]
                if idx_call == 1:
                    # 模拟旧 watcher 尚未立即退出（即使收到 stop_event 也短暂滞留）
                    release_old.wait(timeout=3.0)
                    return
                new_started.set()
                new_change_ready.wait(timeout=3.0)
                if stop_event is not None and stop_event.is_set():
                    return
                new_file = root / "b_after_warm.py"
                new_file.write_text("b = 2\n", encoding="utf-8")
                yield {(1, str(new_file))}
                while stop_event is not None and not stop_event.is_set():
                    time.sleep(0.02)

            fake_mod = types.SimpleNamespace(watch=fake_watch)
            with mock.patch.object(file_index_mod, "_watchfiles", fake_mod):
                idx = ProjectFileIndex(root, enable_watcher=True)
                try:
                    self.assertTrue(idx.warm_sync())
                    self.assertEqual(idx.state, IndexState.READY)
                    old_thread = idx._watcher_thread
                    old_gen = idx._watcher_gen
                    self.assertIsNotNone(old_thread)
                    self.assertTrue(old_thread.is_alive())

                    # 在旧线程仍存活时再次触发 warm_sync()
                    self.assertTrue(idx.warm_sync())
                    self.assertEqual(idx.state, IndexState.READY)
                    self.assertGreater(idx._watcher_gen, old_gen)
                    self.assertIsNot(idx._watcher_thread, old_thread)
                    self.assertTrue(new_started.wait(timeout=2.0), "新代次 watcher 未启动")

                    # 释放旧 watcher 并向新 watcher 投递变更，确认索引收到新文件
                    release_old.set()
                    new_change_ready.set()
                    deadline = time.monotonic() + 2.0
                    found = False
                    while time.monotonic() < deadline:
                        res = idx.query_list_files(max_depth=3, max_entries=50)
                        paths = [e["path"] for e in res.get("entries") or []]
                        if "b_after_warm.py" in paths:
                            found = True
                            break
                        time.sleep(0.02)
                    self.assertTrue(found, "新代次 watcher 未捕获后续文件变更")
                finally:
                    release_old.set()
                    new_change_ready.set()
                    idx.stop()

    # T8：_prune_old_jobs 优先删最旧且保留最新 5 条；start_job 落盘异常不泄漏并发槽
    def test_jobs_prune_evicts_oldest_first_and_start_job_releases_slot_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            data_dir = base / "data"
            proj = base / "proj"
            data_dir.mkdir()
            proj.mkdir()

            jm = jobs.JobManager(data_dir)
            now = time.time()
            # 构造 7 条终态作业（编号 0 最旧，6 最新），每条输出 300B，总计 > 1000B
            for i in range(7):
                jdir = jm.jobs_dir / f"job_item_{i}"
                jdir.mkdir(parents=True, exist_ok=True)
                (jdir / "output.log").write_bytes(b"x" * 300)
                (jdir / "meta.json").write_text(
                    json.dumps(
                        {
                            "job_id": f"job_item_{i}",
                            "state": "completed",
                            "created_at": now - 100 + i,
                            "finished_at": now - 100 + i,
                        }
                    ),
                    encoding="utf-8",
                )

            jm._last_prune_mono = None
            with mock.patch.object(jobs, "_MAX_CHANNEL_JOBS_BYTES", 1000):
                jm._prune_old_jobs()

            remaining = sorted(p.name for p in jm.jobs_dir.iterdir() if p.is_dir())
            # 必须保留最新 5 条（2..6），淘汰最旧 2 条（0, 1）
            self.assertEqual(
                remaining,
                ["job_item_2", "job_item_3", "job_item_4", "job_item_5", "job_item_6"],
            )

            # 模拟 start_job 抢槽后 _atomic_write_json 异常：并发槽必须归零无泄漏
            before_global = jobs._GLOBAL_RUNNING
            with mock.patch.object(jobs, "_atomic_write_json", side_effect=RuntimeError("disk full")):
                with self.assertRaises(RuntimeError):
                    jm.start_job(
                        kind="exec",
                        command="echo hi",
                        project_root=proj,
                        cwd=proj,
                        job_max_s=10,
                    )
            self.assertEqual(jm._channel_running, 0)
            self.assertEqual(jobs._GLOBAL_RUNNING, before_global)
            self.assertEqual(len(jm._live), 0)

            # 模拟 start_job 在子进程已派生后第二次 _atomic_write_json 落盘失败：
            # 必须调用 terminate_process_tree 回收子进程且并发槽彻底归零无泄漏
            before_global_post_spawn = jobs._GLOBAL_RUNNING
            with (
                mock.patch.object(
                    jobs,
                    "_atomic_write_json",
                    side_effect=[None, RuntimeError("disk full")],
                ),
                mock.patch.object(
                    jobs,
                    "terminate_process_tree",
                    wraps=jobs.terminate_process_tree,
                ) as mock_terminate,
            ):
                with self.assertRaises(RuntimeError):
                    jm.start_job(
                        kind="exec",
                        command="sleep",
                        project_root=proj,
                        cwd=proj,
                        job_max_s=10,
                        explicit_argv=[sys.executable, "-c", "import time; time.sleep(5)"],
                    )
            mock_terminate.assert_called_once()
            self.assertEqual(jm._channel_running, 0)
            self.assertEqual(jobs._GLOBAL_RUNNING, before_global_post_spawn)
            self.assertEqual(len(jm._live), 0)

    # T9：降级遍历跳过受保护目录；workspace_snapshot 过滤 git status 中的敏感路径行
    def test_fs_read_fallback_skips_sensitive_dir_and_snapshot_filters_git_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            protected_sub = root / "gateway_secret_data"
            protected_sub.mkdir()
            (protected_sub / "tokens.db").write_text("secret", encoding="utf-8")
            (root / "normal.py").write_text("print(1)\n", encoding="utf-8")
            (root / ".env").write_text("API_KEY=supersecret\n", encoding="utf-8")

            # 1) 降级遍历（不走 IndexDaemon）必须直接跳过受保护目录
            with mock.patch.object(
                path_guard,
                "_PROTECTED_GATEWAY_DIRS",
                (*path_guard._PROTECTED_GATEWAY_DIRS, protected_sub.resolve()),
            ):
                listed = fs_read.list_files(root, max_depth=4, max_entries=100)
                self.assertTrue(listed.get("ok"), listed)
                rel_paths = [e["path"] for e in listed.get("entries") or []]
                self.assertIn("normal.py", rel_paths)
                self.assertFalse(
                    any(p == "gateway_secret_data" or p.startswith("gateway_secret_data/") for p in rel_paths),
                    f"受保护目录泄露：{rel_paths}",
                )
                self.assertNotIn(".env", rel_paths)

            # 2) workspace_snapshot 的 git.status 必须保留分支头、含 normal.py 且过滤 .env 行
            git_bin = shutil.which("git")
            if git_bin:
                subprocess.run([git_bin, "init"], env=os.environ.copy(), cwd=str(root), check=True, capture_output=True)
                snap = fs_read.workspace_snapshot(root)
                self.assertTrue(snap.get("ok"), snap)
                git_info = snap.get("git") or {}
                self.assertTrue(git_info.get("is_git_repo"))
                st = git_info.get("status") or ""
                self.assertTrue(st.startswith("## "), st)
                self.assertIn("normal.py", st)
                self.assertNotIn(".env", st)


if __name__ == "__main__":
    unittest.main()
