"""专项回归单测：索引治理（降级TTL / max_entries熔断 / 零拷贝bisect / 增量计数 / 冷启动短等待）与 2 级复用线程池防死锁。"""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import fs_git
import fs_read
import jobs
import path_guard
import verify_runner
from v3_index import IndexDaemon, IndexState, ProjectFileIndex, git_inspect
from v3_state import StateDB, TelemetryBuffer


class TestHardeningIndexAndPools(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gw_hardening_")
        self.root = Path(self._tmp.name) / "proj"
        self.root.mkdir(parents=True, exist_ok=True)
        self._daemons: list[IndexDaemon] = []
        self._indexes: list[ProjectFileIndex] = []

    def tearDown(self) -> None:
        for d in self._daemons:
            d.shutdown()
        for idx in self._indexes:
            idx.stop()
        self._tmp.cleanup()

    def _make_index(self, root: Path | None = None, **kwargs) -> ProjectFileIndex:
        idx = ProjectFileIndex(root or self.root, **kwargs)
        self._indexes.append(idx)
        return idx

    def _make_daemon(self, **kwargs) -> IndexDaemon:
        d = IndexDaemon(**kwargs)
        self._daemons.append(d)
        return d

    # ------------------------------------------------------------------
    # 1. P1-01: 无 watchfiles 降级硬 TTL，超过后自动 STALE 回落 os.scandir
    # ------------------------------------------------------------------

    def test_degraded_ttl_expires_without_watchfiles_and_falls_back(self) -> None:
        (self.root / "initial.py").write_text("x = 1\n", encoding="utf-8")

        with mock.patch("v3_index.file_index._watchfiles", None):
            idx = self._make_index(enable_watcher=True, degraded_ttl_s=0.08)
            self.assertTrue(idx.warm_sync())
            self.assertEqual(idx.state, IndexState.READY)
            st = idx.stats()
            self.assertTrue(st["degraded"])
            self.assertEqual(st["watcher_backend"], "fallback")

            # TTL 内命中内存索引
            res_hit = idx.query_list_files()
            self.assertIsNotNone(res_hit)
            assert res_hit is not None
            self.assertEqual([e["path"] for e in res_hit["entries"]], ["initial.py"])

            # 模拟外部 IDE 新增文件（无 watcher 感知）
            (self.root / "external_ide.py").write_text("y = 2\n", encoding="utf-8")

            # 等待超过 degraded_ttl_s 后，query_list_files 必须自动标记 STALE 并返回 None
            time.sleep(0.11)
            res_expired = idx.query_list_files()
            self.assertIsNone(res_expired)
            self.assertEqual(idx.state, IndexState.STALE)
            self.assertEqual(idx.stats()["last_error"], "degraded_ttl_expired")

            # 通过 fs_read.list_files 回落 os.scandir 应能立即看到外部新增文件
            daemon = self._make_daemon(enable_watcher=True, degraded_ttl_s=0.05)
            d_idx = daemon.get_index(self.root, create=True)
            assert d_idx is not None
            self.assertTrue(d_idx.warm_sync())
            (self.root / "external_ide_2.py").write_text("z = 3\n", encoding="utf-8")
            time.sleep(0.08)
            fb_res = fs_read.list_files(self.root, index_daemon=daemon)
            self.assertTrue(fb_res["ok"])
            self.assertIsNone(fb_res.get("engine"))
            fb_paths = {e["path"] for e in fb_res["entries"]}
            self.assertIn("external_ide_2.py", fb_paths)

    # ------------------------------------------------------------------
    # 2. P1-02: max_entries 熔断生效（构造参数 + GW_INDEX_MAX_ENTRIES）
    # ------------------------------------------------------------------

    def test_max_entries_circuit_breaker_constructor_and_env(self) -> None:
        for i in range(6):
            (self.root / f"f_{i}.py").write_text(f"v = {i}\n", encoding="utf-8")

        # 构造参数覆盖触发熔断
        idx = self._make_index(enable_watcher=False, max_entries=3)
        self.assertFalse(idx.warm_sync())
        self.assertEqual(idx.state, IndexState.STALE)
        st = idx.stats()
        self.assertTrue(st["truncated"])
        self.assertEqual(st["max_entries"], 3)
        self.assertEqual(st["entry_count"], 0)
        self.assertEqual(st["file_count"], 0)
        self.assertEqual(st["dir_count"], 0)
        self.assertIn("max_entries_exceeded:3", st["last_error"])
        self.assertIsNone(idx.query_list_files())

        # 环境变量 GW_INDEX_MAX_ENTRIES 覆盖触发熔断，且 list_files 正常回落 os.scandir
        with mock.patch.dict(os.environ, {"GW_INDEX_MAX_ENTRIES": "4"}, clear=False):
            daemon = self._make_daemon(enable_watcher=False, cold_start_wait_s=0.25)
            res = fs_read.list_files(self.root, index_daemon=daemon)
            self.assertTrue(res["ok"])
            self.assertIsNone(res.get("engine"))
            self.assertEqual(len(res["entries"]), 6)
            d_idx = daemon.get_index(self.root, create=False)
            assert d_idx is not None
            self.assertEqual(d_idx.max_entries, 4)
            self.assertTrue(d_idx.stats()["truncated"])

    # ------------------------------------------------------------------
    # 3. P1-02: 零拷贝 + bisect subpath 精准返回
    # ------------------------------------------------------------------

    def test_zero_copy_snapshot_and_bisect_subpath_precision(self) -> None:
        files = [
            "aaa/first.py",
            "pkg/a.py",
            "pkg/sub/b.py",
            "pkg_other/trap.py",
            "zzz/last.py",
        ]
        for i, rel in enumerate(files):
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"# {rel}\n", encoding="utf-8")
            ts = 1_700_000_000_000_000_000 + (i + 1) * 1_000_000_000
            os.utime(p, ns=(ts, ts))

        idx = self._make_index(enable_watcher=False)
        self.assertTrue(idx.warm_sync())

        # 验证零拷贝快照引用在 stop() 时不会被原地 clear() 破坏
        snap_before = idx._sorted_entries
        self.assertGreater(len(snap_before), 0)

        # subpath="pkg" 必须精确命中 pkg/ 下内容，绝不误匹配 pkg_other/trap.py
        res_name = idx.query_list_files(subpath="pkg", max_depth=4, sort_by="name")
        self.assertIsNotNone(res_name)
        assert res_name is not None
        self.assertEqual(
            [e["path"] for e in res_name["entries"]],
            ["pkg/a.py", "pkg/sub", "pkg/sub/b.py"],
        )

        res_mtime = idx.query_list_files(subpath="pkg", max_depth=4, glob="*.py", sort_by="mtime")
        self.assertIsNotNone(res_mtime)
        assert res_mtime is not None
        self.assertEqual(
            [e["path"] for e in res_mtime["entries"]],
            ["pkg/sub/b.py", "pkg/a.py"],
        )

        # stop() 用新空列表替换 _sorted_entries，旧只读快照引用保持完整
        idx.stop()
        self.assertEqual(len(idx._sorted_entries), 0)
        self.assertIsNot(idx._sorted_entries, snap_before)
        self.assertGreater(len(snap_before), 0)

    # ------------------------------------------------------------------
    # 4. P1-02: stats() O(1) 增量计数与 _entries 始终一致
    # ------------------------------------------------------------------

    def test_stats_incremental_counts_consistency(self) -> None:
        (self.root / "src").mkdir()
        (self.root / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
        (self.root / "README.md").write_text("# hi\n", encoding="utf-8")

        idx = self._make_index(enable_watcher=False)
        self.assertTrue(idx.warm_sync())

        def _assert_counts_match() -> None:
            st = idx.stats()
            actual_files = sum(1 for e in idx._entries.values() if e.kind == "file")
            actual_dirs = sum(1 for e in idx._entries.values() if e.kind == "dir")
            self.assertEqual(st["file_count"], actual_files)
            self.assertEqual(st["dir_count"], actual_dirs)
            self.assertEqual(st["entry_count"], actual_files + actual_dirs)

        _assert_counts_match()
        self.assertEqual(idx.stats()["file_count"], 2)
        self.assertEqual(idx.stats()["dir_count"], 1)

        # RYOW 新增深层文件（自动补齐嵌套祖先目录）
        deep = self.root / "src" / "nested" / "deep" / "c.py"
        deep.parent.mkdir(parents=True, exist_ok=True)
        deep.write_text("c = 3\n", encoding="utf-8")
        idx.notify_local_write(["src/nested/deep/c.py"])
        _assert_counts_match()
        self.assertEqual(idx.stats()["file_count"], 3)
        self.assertEqual(idx.stats()["dir_count"], 3)

        # RYOW 覆盖更新已有文件，计数不应重复增加
        deep.write_text("c = 333\n", encoding="utf-8")
        idx.notify_local_write(["src/nested/deep/c.py"])
        _assert_counts_match()
        self.assertEqual(idx.stats()["file_count"], 3)
        self.assertEqual(idx.stats()["dir_count"], 3)

        # RYOW 删除整棵子树 src/nested（同时移除 nested、nested/deep 与 c.py）
        deep.unlink()
        (self.root / "src" / "nested" / "deep").rmdir()
        (self.root / "src" / "nested").rmdir()
        idx.notify_local_write([], deleted=["src/nested"])
        _assert_counts_match()
        self.assertEqual(idx.stats()["file_count"], 2)
        self.assertEqual(idx.stats()["dir_count"], 1)

    # ------------------------------------------------------------------
    # 5. P1-03: ready_event 冷启动短等待一次直出 READY + 超时优雅回落
    # ------------------------------------------------------------------

    def test_cold_start_short_wait_hits_ready_and_timeout_falls_back(self) -> None:
        (self.root / "app.py").write_text("print(1)\n", encoding="utf-8")

        # 默认 cold_start_wait_s=0.25：小目录冷启动一次直出 READY
        daemon = self._make_daemon(enable_watcher=False)
        res = daemon.query_list_files(self.root)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertTrue(res["ok"])
        self.assertEqual(res["engine"], "index_daemon")
        self.assertEqual([e["path"] for e in res["entries"]], ["app.py"])
        idx = daemon.get_index(self.root, create=False)
        assert idx is not None
        self.assertEqual(idx.state, IndexState.READY)

        # 慢扫描超过短等待窗口：不挂死，按原逻辑返回 None 回落
        slow_root = Path(self._tmp.name) / "slow_proj"
        slow_root.mkdir()
        (slow_root / "slow.py").write_text("pass\n", encoding="utf-8")
        release = threading.Event()
        orig_scan = ProjectFileIndex._scan_tree_on_disk

        def _slow_scan(idx_self: ProjectFileIndex, stop_ev: threading.Event | None = None):
            release.wait(timeout=2.0)
            return orig_scan(idx_self, stop_ev)

        daemon_slow = self._make_daemon(enable_watcher=False, cold_start_wait_s=0.04)
        with mock.patch.object(ProjectFileIndex, "_scan_tree_on_disk", _slow_scan):
            t0 = time.monotonic()
            res_timeout = daemon_slow.query_list_files(slow_root)
            elapsed = time.monotonic() - t0
            self.assertIsNone(res_timeout)
            self.assertLess(elapsed, 0.5)
            release.set()

    # ------------------------------------------------------------------
    # 6. P2-01: 并发嵌套调用 workspace_snapshot 与 git_inspect 零死锁
    # ------------------------------------------------------------------

    def test_concurrent_nested_workspace_snapshot_and_git_inspect_zero_deadlock(self) -> None:
        repo = Path(self._tmp.name) / "git_repo"
        repo.mkdir()
        subprocess.run(["git", "init"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)
        (repo / "main.py").write_text("print('v1')\n", encoding="utf-8")
        subprocess.run(["git", "add", "main.py"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "initial commit"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)
        (repo / "main.py").write_text("print('v2')\n", encoding="utf-8")

        # 校验外层池与内层池物理隔离
        outer_pool = fs_git.get_outer_orchestration_pool()
        inner_pool = fs_git.get_inner_git_pool()
        self.assertIsNot(outer_pool, inner_pool)
        self.assertIs(outer_pool, fs_git.get_outer_orchestration_pool())
        self.assertIs(inner_pool, fs_git.get_inner_git_pool())

        # 8 并发（> 外层池 4 线程上限）同时压测嵌套外层->内层路径，强制走 git CLI 触发最深嵌套
        def _worker(i: int) -> dict:
            if i % 2 == 0:
                return fs_read.workspace_snapshot(repo, current_project="demo")
            return git_inspect(repo, sections=["status", "diff_stat", "diff", "log"])

        with ThreadPoolExecutor(max_workers=8) as caller_pool:
            futs = [caller_pool.submit(_worker, i) for i in range(16)]
            results = [f.result(timeout=20.0) for f in futs]

        self.assertEqual(len(results), 16)
        for res in results:
            self.assertTrue(res.get("ok"), f"并发调用失败: {res}")

    # ------------------------------------------------------------------
    # 7. P3-02: jobs.wait_for_output_or_done 优先使用 live.last_size 避免同步 stat
    # ------------------------------------------------------------------

    def test_jobs_wait_for_output_uses_last_size_without_sync_stat(self) -> None:
        data_dir = Path(self._tmp.name) / "jobs_data"
        mgr = jobs.JobManager(data_dir)
        log_path = data_dir / "fake.log"
        meta_path = data_dir / "meta.json"
        live = jobs._LiveJob(
            job_id="job_test_last_size",
            meta={"job_id": "job_test_last_size", "state": "running"},
            meta_path=meta_path,
            log_path=log_path,
            last_size=2048,
        )
        mgr._live["job_test_last_size"] = live

        # 若代码仍调用 log_path.stat()，会触发 mock 断言失败；直接读 live.last_size 应立刻返回
        with mock.patch.object(Path, "stat", side_effect=AssertionError("不应在事件循环热路径同步 stat")):
            asyncio.run(mgr.wait_for_output_or_done("job_test_last_size", offset=0, target_bytes=1024, wait_s=1.0))

    # ------------------------------------------------------------------
    # 8. P1-1: 降级 TTL 过期触发防抖后台重扫并自愈回 READY（含 query_recent_files）
    # ------------------------------------------------------------------

    def test_p1_1_degraded_ttl_expired_triggers_rescan_and_heals_to_ready(self) -> None:
        (self.root / "init.py").write_text("x = 1\n", encoding="utf-8")

        with mock.patch("v3_index.file_index._watchfiles", None):
            idx = self._make_index(enable_watcher=True, degraded_ttl_s=0.05, debounce_s=0.03)
            self.assertTrue(idx.warm_sync())
            self.assertEqual(idx.state, IndexState.READY)

            (self.root / "after_ttl.py").write_text("y = 2\n", encoding="utf-8")
            time.sleep(0.07)

            # query_list_files 触发 STALE + 防抖重扫
            self.assertIsNone(idx.query_list_files())
            self.assertEqual(idx.state, IndexState.STALE)

            # 等待防抖重扫完成，自动自愈回 READY 并感知外部新增文件
            self.assertTrue(idx.wait_ready(timeout_s=2.0))
            self.assertEqual(idx.state, IndexState.READY)
            self.assertGreaterEqual(idx.stats()["rescan_count"], 1)
            healed = idx.query_list_files()
            self.assertIsNotNone(healed)
            assert healed is not None
            self.assertIn("after_ttl.py", {e["path"] for e in healed["entries"]})

            # query_recent_files 同样在 TTL 过期时触发防抖重扫自愈
            (self.root / "after_recent_ttl.py").write_text("z = 3\n", encoding="utf-8")
            time.sleep(0.07)
            self.assertIsNone(idx.query_recent_files(limit=10))
            self.assertTrue(idx.wait_ready(timeout_s=2.0))
            self.assertEqual(idx.state, IndexState.READY)
            recent = idx.query_recent_files(limit=10)
            self.assertIsNotNone(recent)
            assert recent is not None
            self.assertIn("after_recent_ttl.py", recent)

    # ------------------------------------------------------------------
    # 9. P1-2: 目录变同名文件时清理旧子树孤儿并保持计数精确
    # ------------------------------------------------------------------

    def test_p1_2_dir_replaced_by_same_name_file_cleans_orphan_subtree(self) -> None:
        sub_dir = self.root / "pkg_target" / "nested"
        sub_dir.mkdir(parents=True, exist_ok=True)
        (self.root / "pkg_target" / "a.py").write_text("a = 1\n", encoding="utf-8")
        (sub_dir / "b.py").write_text("b = 2\n", encoding="utf-8")
        (self.root / "pkg_target_sibling.py").write_text("s = 3\n", encoding="utf-8")

        idx = self._make_index(enable_watcher=False)
        self.assertTrue(idx.warm_sync())
        self.assertEqual(idx.stats()["dir_count"], 2)
        self.assertEqual(idx.stats()["file_count"], 3)

        # 删除目录树并在原地创建同名普通文件
        (sub_dir / "b.py").unlink()
        sub_dir.rmdir()
        (self.root / "pkg_target" / "a.py").unlink()
        (self.root / "pkg_target").rmdir()
        (self.root / "pkg_target").write_text("now_a_file = True\n", encoding="utf-8")

        idx.notify_local_write(["pkg_target"])

        st = idx.stats()
        actual_files = sum(1 for e in idx._entries.values() if e.kind == "file")
        actual_dirs = sum(1 for e in idx._entries.values() if e.kind == "dir")
        self.assertEqual(st["file_count"], actual_files)
        self.assertEqual(st["dir_count"], actual_dirs)
        self.assertEqual(st["dir_count"], 0)
        self.assertEqual(st["file_count"], 2)
        self.assertNotIn("pkg_target/a.py", idx._entries)
        self.assertNotIn("pkg_target/nested", idx._entries)
        self.assertNotIn("pkg_target/nested/b.py", idx._entries)
        self.assertIn("pkg_target", idx._entries)
        self.assertEqual(idx._entries["pkg_target"].kind, "file")
        self.assertIn("pkg_target_sibling.py", idx._entries)

        listed = idx.query_list_files()
        self.assertIsNotNone(listed)
        assert listed is not None
        self.assertEqual([e["path"] for e in listed["entries"]], ["pkg_target", "pkg_target_sibling.py"])

    # ------------------------------------------------------------------
    # 10. P1-5: Windows NTFS ADS (.env::$DATA / credentials.json::$DATA) 读写拦截与兜底归一化
    # ------------------------------------------------------------------

    def test_p1_5_ntfs_ads_blocked_on_read_write_and_sensitive_fallback(self) -> None:
        (self.root / ".env").write_text("SECRET=123\n", encoding="utf-8")
        (self.root / "credentials.json").write_text('{"secret":"abc"}\n', encoding="utf-8")

        with mock.patch.object(path_guard.os, "name", "nt"):
            for payload in (
                ".env::$DATA",
                "credentials.json::$DATA",
                "sub/.env::$DATA",
                "sub\\credentials.json::$DATA",
                "notes.txt:hidden_stream",
            ):
                with self.assertRaises(path_guard.PathEscapeError):
                    path_guard.resolve_safe_path(self.root, payload)
                with self.assertRaises(path_guard.PathEscapeError):
                    path_guard.resolve_writable_path(self.root, payload)

        # _is_sensitive_real_path 对含冒号路径段兜底按 part.split(":", 1)[0] 归一化
        self.assertTrue(path_guard.is_sensitive_walk_path(self.root / ".env::$DATA"))
        self.assertTrue(path_guard.is_sensitive_walk_path(self.root / "credentials.json::$DATA"))
        self.assertTrue(path_guard.is_sensitive_walk_path(self.root / ".git" / "config::$DATA"))

    # ------------------------------------------------------------------
    # 11. P1-6: 中文目录 配置/.env 在 git_diff / git_history 中被彻底过滤
    # ------------------------------------------------------------------

    def test_p1_6_non_ascii_path_sensitive_file_filtered_in_git_diff_and_history(self) -> None:
        repo = Path(self._tmp.name) / "cn_git_repo"
        repo.mkdir()
        subprocess.run(["git", "init"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)
        # 显式开启 core.quotepath=true 复现默认转义环境，验证命令前置 -c core.quotepath=false 生效
        subprocess.run(["git", "config", "core.quotepath", "true"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)

        cn_dir = repo / "配置"
        cn_dir.mkdir()
        (cn_dir / ".env").write_text("TOP_SECRET_CN=alpha_secret_111\n", encoding="utf-8")
        (cn_dir / "readme.txt").write_text("normal v1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "add cn files"], env=os.environ.copy(), cwd=repo, capture_output=True, check=True)

        # 工作区修改中文目录下的 .env 与普通文件
        (cn_dir / ".env").write_text("TOP_SECRET_CN=beta_secret_222\n", encoding="utf-8")
        (cn_dir / "readme.txt").write_text("normal v2\n", encoding="utf-8")

        diff_res = fs_git.git_diff(repo)
        self.assertTrue(diff_res["ok"], diff_res)
        self.assertNotIn("alpha_secret_111", diff_res["diff"])
        self.assertNotIn("beta_secret_222", diff_res["diff"])
        self.assertNotIn(".env", diff_res["status"])
        self.assertIn("normal v2", diff_res["diff"])

        hist_res = fs_git.git_history(repo, commit="HEAD")
        self.assertTrue(hist_res["ok"], hist_res)
        self.assertNotIn("alpha_secret_111", hist_res["output"])
        self.assertIn("已过滤 1 个敏感文件", hist_res["output"])
        self.assertIn("normal v1", hist_res["output"])

    # ------------------------------------------------------------------
    # 12. P2: 超长 50 行 PEM 私钥中部窗口脱敏 & 同行 END...BEGIN 不回填原文 & 熔断后 RYOW 跳过写入
    # ------------------------------------------------------------------

    def test_p2_long_pem_middle_window_and_same_line_end_begin_redaction(self) -> None:
        pem_body = [f"MIIJKAIBAAKCAgEA_SECRET_LINE_{i:02d}_XYZ" for i in range(1, 51)]
        file_lines = [
            "top_safe = 1",
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            *pem_body,
            "-----END RSA PRIVATE KEY-----",
            "bottom_safe = 2",
        ]
        # 仅截取第 20~35 行（完全位于 50 行 PEM 私钥中部，窗口内无 BEGIN/END）
        snippet = verify_runner._format_and_redact_window(file_lines, start_line=20, end_line=35)
        self.assertEqual(snippet, "[REDACTED_PRIVATE_KEY]")
        for i in range(1, 51):
            self.assertNotIn(f"SECRET_LINE_{i:02d}", snippet)

        # 同行 END...BEGIN 不得回填 END 前的私钥尾部原文
        same_line_case = [
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            "FIRST_KEY_BODY_LEAK_CHECK",
            "FIRST_KEY_TAIL_LEAK -----END RSA PRIVATE KEY----- -----BEGIN " + "RSA PRIVATE KEY----- SECOND_KEY_HEAD_LEAK",
            "SECOND_KEY_BODY_LEAK_CHECK",
            "-----END RSA PRIVATE KEY-----",
            "after_all = 99",
        ]
        snip_same = verify_runner._format_and_redact_window(same_line_case, start_line=2, end_line=6)
        self.assertNotIn("FIRST_KEY_BODY_LEAK_CHECK", snip_same)
        self.assertNotIn("FIRST_KEY_TAIL_LEAK", snip_same)
        self.assertNotIn("SECOND_KEY_HEAD_LEAK", snip_same)
        self.assertNotIn("SECOND_KEY_BODY_LEAK_CHECK", snip_same)
        self.assertIn("6| after_all = 99", snip_same)

    def test_p2_truncated_index_skips_ryow_mutation_but_dispatches_invalidators(self) -> None:
        for i in range(5):
            (self.root / f"item_{i}.py").write_text(f"v = {i}\n", encoding="utf-8")

        notified: list[list[str]] = []
        idx = self._make_index(enable_watcher=False, max_entries=2, on_invalidate=notified.append)
        self.assertFalse(idx.warm_sync())
        self.assertTrue(idx.stats()["truncated"])
        self.assertEqual(idx.stats()["entry_count"], 0)

        (self.root / "new_file.py").write_text("n = 1\n", encoding="utf-8")
        idx.notify_local_write(["new_file.py"])
        self.assertEqual(idx.stats()["entry_count"], 0)
        self.assertEqual(len(idx._entries), 0)
        self.assertEqual(notified, [["new_file.py"]])

    # ------------------------------------------------------------------
    # 13. P1-01 / P1-05 / P1-06: 流式 scandir 提前中止、共享池幂等关闭重建、Flusher 超时防双起
    # ------------------------------------------------------------------

    def test_streaming_scandir_stops_early_on_max_entries(self) -> None:
        class _FakeStat:
            st_size = 12
            st_mtime_ns = 1_700_000_000_000_000_000

        class _FakeEntry:
            def __init__(self, root: Path, idx_num: int) -> None:
                self.name = f"file_{idx_num:03d}.py"
                self.path = str(root / self.name)

            def is_symlink(self) -> bool:
                return False

            def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                return False

            def is_file(self, *, follow_symlinks: bool = True) -> bool:
                return True

            def stat(self, *, follow_symlinks: bool = True) -> _FakeStat:
                return _FakeStat()

        class _CountingScandir:
            def __init__(self, root: Path, total: int) -> None:
                self._root = root
                self._total = total
                self.yielded = 0
                self.closed = False

            def __enter__(self) -> "_CountingScandir":
                return self

            def __exit__(self, exc_type, exc, tb) -> bool:
                self.closed = True
                return False

            def __iter__(self) -> "_CountingScandir":
                return self

            def __next__(self) -> _FakeEntry:
                if self.yielded >= self._total:
                    raise StopIteration
                entry = _FakeEntry(self._root, self.yielded)
                self.yielded += 1
                return entry

        fake_it = _CountingScandir(self.root, total=50)
        idx = self._make_index(enable_watcher=False, max_entries=3)
        with (
            mock.patch("v3_index.file_index._gw_core", None),
            mock.patch("v3_index.file_index.os.scandir", return_value=fake_it),
        ):
            entries, truncated = idx._scan_tree_on_disk()

        self.assertIsNone(entries)
        self.assertTrue(truncated)
        self.assertTrue(fake_it.closed)
        self.assertEqual(fake_it.yielded, 4)

    def test_shutdown_shared_pools_idempotent_and_recreates(self) -> None:
        outer1 = fs_git.get_outer_orchestration_pool()
        inner1 = fs_git.get_inner_git_pool()
        self.assertEqual(outer1.submit(lambda: "o1").result(timeout=5.0), "o1")
        self.assertEqual(inner1.submit(lambda: "i1").result(timeout=5.0), "i1")

        # 多次关闭必须幂等安全
        fs_git.shutdown_shared_pools(wait=True, cancel_futures=True)
        fs_git.shutdown_shared_pools(wait=True, cancel_futures=True)

        # 关闭后再次获取必须按需重建并可正常执行任务
        outer2 = fs_git.get_outer_orchestration_pool()
        inner2 = fs_git.get_inner_git_pool()
        self.assertIsNot(outer2, outer1)
        self.assertIsNot(inner2, inner1)
        self.assertEqual(outer2.submit(lambda: 101).result(timeout=5.0), 101)
        self.assertEqual(inner2.submit(lambda: 202).result(timeout=5.0), 202)

    def test_telemetry_stop_timeout_prevents_duplicate_flusher(self) -> None:
        db = StateDB(Path(self._tmp.name) / "telemetry_flusher_guard.db")
        buf = TelemetryBuffer(
            db,
            flush_interval_s=0.01,
            batch_size=1,
            prune_on_start=False,
        )
        entered = threading.Event()
        release = threading.Event()

        def _blocking_flush() -> int:
            entered.set()
            release.wait(timeout=3.0)
            return 0

        try:
            with mock.patch.object(buf, "flush_now", side_effect=_blocking_flush):
                buf.start()
                t1 = buf._thread
                self.assertIsNotNone(t1)
                assert t1 is not None
                buf.enqueue({"tool": "ping", "ok": 1})
                self.assertTrue(entered.wait(timeout=2.0))

                # stop 超时时旧线程仍存活，必须保留 _thread 引用且其 stop_ev 已置位
                buf.stop(timeout=0.05, flush=False)
                self.assertTrue(t1.is_alive())
                self.assertIs(buf._thread, t1)

                # 立即 start() 应凭全新 stop_ev 拉起新一代 Flusher 恢复写盘（而非永久停摆）
                buf.start()
                t2 = buf._thread
                self.assertIsNotNone(t2)
                assert t2 is not None
                self.assertIsNot(t2, t1)
                self.assertTrue(t2.is_alive())

                # 再次幂等 start()（当前线程活跃且未触发 stop）不得重复拉起
                buf.start()
                self.assertIs(buf._thread, t2)

                # 释放阻塞后旧线程应凭独立 stop_ev 干净退出，不影响新一代 t2
                release.set()
                t1.join(timeout=2.0)
                self.assertFalse(t1.is_alive())
                self.assertTrue(t2.is_alive())

            buf.stop(timeout=2.0, flush=False)
            self.assertFalse(t2.is_alive())
        finally:
            release.set()
            buf.stop(timeout=2.0, flush=False)
            db.close()

    # ------------------------------------------------------------------
    # 13. W1-4: _apply_inspected_entry_locked 原地更新与 query_recent_files 跳过排序
    # ------------------------------------------------------------------

    def test_in_place_update_preserves_sorted_clean_and_syncs_mtime_size(self) -> None:
        f_a = self.root / "a.py"
        f_b = self.root / "b.py"
        f_a.write_text("x = 1\n", encoding="utf-8")
        f_b.write_text("y = 2\n", encoding="utf-8")
        ts_old = 1_700_000_000_000_000_000
        ts_mid = 1_700_000_010_000_000_000
        ts_new = 1_700_000_020_000_000_000
        os.utime(f_a, ns=(ts_old, ts_old))
        os.utime(f_b, ns=(ts_mid, ts_mid))

        idx = self._make_index(enable_watcher=False)
        self.assertTrue(idx.warm_sync())
        self.assertFalse(idx._sorted_dirty)
        sorted_list_id = id(idx._sorted_entries)

        # 原地修改已有文件内容与 mtime，通过 RYOW 刷新
        new_content = "x = 'updated_longer_payload'\n"
        f_a.write_text(new_content, encoding="utf-8")
        os.utime(f_a, ns=(ts_new, ts_new))
        idx.notify_local_write(["a.py"])

        # 原地替换不置 _sorted_dirty，且 _sorted_entries 列表对象不变、mtime/size 已同步
        self.assertFalse(idx._sorted_dirty)
        self.assertEqual(id(idx._sorted_entries), sorted_list_id)

        res_mtime = idx.query_list_files(sort_by="mtime")
        self.assertIsNotNone(res_mtime)
        assert res_mtime is not None
        self.assertEqual(res_mtime["entries"][0]["path"], "a.py")
        self.assertEqual(res_mtime["entries"][0]["size"], f_a.stat().st_size)

    def test_query_recent_files_skips_ensure_sorted(self) -> None:
        f1 = self.root / "old.py"
        f2 = self.root / "mid.py"
        f3 = self.root / "new.py"
        for p, sec in ((f1, 10), (f2, 20), (f3, 30)):
            p.write_text(f"# {sec}\n", encoding="utf-8")
            ts = 1_700_000_000_000_000_000 + sec * 1_000_000_000
            os.utime(p, ns=(ts, ts))

        idx = self._make_index(enable_watcher=False)
        self.assertTrue(idx.warm_sync())
        idx._sorted_dirty = True

        with mock.patch.object(
            idx,
            "_ensure_sorted_locked",
            side_effect=AssertionError("query_recent_files 不应触发路径排序"),
        ):
            recent = idx.query_recent_files(limit=2)
        self.assertEqual(recent, ["new.py", "mid.py"])

    def test_warming_state_waits_and_new_dir_incremental_scan_stays_ready(self) -> None:
        (self.root / "base.py").write_text("ok = True\n", encoding="utf-8")

        # 1) IndexDaemon 在 WARMING 态也执行短等待，避免并发第二请求空手降级
        entered = threading.Event()
        release = threading.Event()
        orig_scan = ProjectFileIndex._scan_tree_on_disk

        def _gated_scan(idx_self: ProjectFileIndex, stop_ev: threading.Event | None = None):
            entered.set()
            release.wait(timeout=2.0)
            return orig_scan(idx_self, stop_ev)

        daemon = self._make_daemon(enable_watcher=False, cold_start_wait_s=1.0)
        with mock.patch.object(ProjectFileIndex, "_scan_tree_on_disk", _gated_scan):
            idx = daemon.get_index(self.root, create=True)
            assert idx is not None
            self.assertTrue(idx.start_warming())
            self.assertTrue(entered.wait(timeout=2.0))
            self.assertEqual(idx.state, IndexState.WARMING)

            timer = threading.Timer(0.05, release.set)
            timer.daemon = True
            timer.start()
            try:
                res = daemon.query_list_files(self.root)
            finally:
                timer.cancel()
                release.set()

        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.get("engine"), "index_daemon")
        self.assertEqual([e["path"] for e in res["entries"]], ["base.py"])

        # 2) watcher 收到小规模新目录事件时增量扫描子树并保持 READY，不退化为 STALE
        idx2 = self._make_index(enable_watcher=False)
        self.assertTrue(idx2.warm_sync())
        new_sub = self.root / "fresh_pkg"
        new_sub.mkdir()
        (new_sub / "mod.py").write_text("v = 1\n", encoding="utf-8")
        idx2._handle_watch_batch([(1, str(new_sub))])
        self.assertEqual(idx2.state, IndexState.READY)
        listed = idx2.query_list_files()
        self.assertIsNotNone(listed)
        assert listed is not None
        paths = {e["path"] for e in listed["entries"]}
        self.assertIn("fresh_pkg", paths)
        self.assertIn("fresh_pkg/mod.py", paths)

        # 3) 锁外扫描新目录期间若发生并发 RYOW 写/删（_write_seq 变化或目录根消失），
        # 必须放弃直接合并并回退 _mark_stale_and_schedule_rescan，防止已删文件幽灵复活
        race_dir = self.root / "race_pkg"
        race_dir.mkdir()
        ghost = race_dir / "ghost.py"
        ghost.write_text("x = 1\n", encoding="utf-8")

        orig_bounded = idx2._scan_new_dirs_bounded
        fallback_reasons: list[str] = []
        orig_mark = idx2._mark_stale_and_schedule_rescan

        def _racy_bounded(new_dirs, *, limit, stop_ev):
            res_entries, overflow = orig_bounded(new_dirs, limit=limit, stop_ev=stop_ev)
            # 模拟扫描期间并发 RYOW 删除整个新目录
            ghost.unlink()
            race_dir.rmdir()
            idx2.notify_local_write([], deleted=["race_pkg/ghost.py", "race_pkg"])
            return res_entries, overflow

        def _spy_mark(*, reason, stop_ev=None, gen=None):
            fallback_reasons.append(reason)
            return orig_mark(reason=reason, stop_ev=stop_ev, gen=gen)

        with mock.patch.object(idx2, "_scan_new_dirs_bounded", _racy_bounded), mock.patch.object(
            idx2, "_mark_stale_and_schedule_rescan", _spy_mark
        ):
            idx2._handle_watch_batch([(1, str(race_dir))])

        self.assertIn("new_dir_race", fallback_reasons)
        with idx2._lock:
            self.assertNotIn("race_pkg/ghost.py", idx2._entries)
            self.assertNotIn("race_pkg", idx2._entries)


if __name__ == "__main__":
    unittest.main()
