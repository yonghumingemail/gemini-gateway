"""v3.1 Phase 2-A 单元测试：5 态文件树内存索引与常驻 IndexDaemon。"""
from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from v3_index import (
    FileEntry,
    IndexDaemon,
    IndexState,
    ProjectFileIndex,
    is_index_daemon_enabled,
)


def _wait_until(predicate, *, timeout_s: float = 5.0, interval_s: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval_s)
    return bool(predicate())


def _create_windows_junction(link_path: Path, target_path: Path) -> bool:
    """在 Windows 上创建真实 NTFS Junction（普通用户无需管理员权限）。"""
    if os.name != "nt":
        return False
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
        capture_output=True,
        text=True,
    )
    return proc.returncode == 0 and link_path.exists()


class TestPhase2FileIndex(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gw_phase2_idx_")
        self.root = Path(self._tmp.name) / "proj"
        self.root.mkdir(parents=True, exist_ok=True)
        self.outside = Path(self._tmp.name) / "outside_secret"
        self.outside.mkdir(parents=True, exist_ok=True)
        (self.outside / "leak.txt").write_text("top-secret", encoding="utf-8")
        self._daemons: list[IndexDaemon] = []
        self._indexes: list[ProjectFileIndex] = []

    def tearDown(self) -> None:
        for d in self._daemons:
            d.shutdown()
        for idx in self._indexes:
            idx.stop()
        # 若存在 Windows Junction，先用 rmdir 移除联接点避免 TemporaryDirectory 误删外部目录
        junc = self.root / "ext_junction"
        if os.name == "nt" and junc.exists():
            subprocess.run(["cmd", "/c", "rmdir", str(junc)], capture_output=True)
        self._tmp.cleanup()

    def _make_daemon(self, **kwargs) -> IndexDaemon:
        d = IndexDaemon(**kwargs)
        self._daemons.append(d)
        return d

    def _make_index(self, root: Path | None = None, **kwargs) -> ProjectFileIndex:
        idx = ProjectFileIndex(root or self.root, **kwargs)
        self._indexes.append(idx)
        return idx

    # ------------------------------------------------------------------
    # 1. 5 态状态机流转
    # ------------------------------------------------------------------

    def test_five_state_lifecycle_and_overflow_recovery(self) -> None:
        (self.root / "alpha.py").write_text("print('a')\n", encoding="utf-8")
        (self.root / "pkg").mkdir()
        (self.root / "pkg" / "beta.py").write_text("print('b')\n", encoding="utf-8")

        daemon = self._make_daemon(
            idle_ttl_s=10.0,
            overflow_threshold=500,
            debounce_s=0.05,
            enable_watcher=False,
            cold_start_wait_s=0.0,
        )

        # 初始尚未创建索引
        self.assertIsNone(daemon.get_index(self.root, create=False))

        # 首次请求：COLD -> 后台启动 WARMING，当次零阻塞返回 None
        first = daemon.query_list_files(self.root)
        self.assertIsNone(first)

        idx = daemon.get_index(self.root, create=False)
        self.assertIsNotNone(idx)
        assert idx is not None

        # 等待后台预热完成进入 READY
        self.assertTrue(_wait_until(lambda: idx.state == IndexState.READY))

        # READY 态直接内存命中
        res = daemon.query_list_files(self.root)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertTrue(res["ok"])
        self.assertEqual(res["engine"], "index_daemon")
        paths = [e["path"] for e in res["entries"]]
        self.assertIn("alpha.py", paths)
        self.assertIn("pkg/beta.py", paths)

        # 突发 >500 事件触发 STALE，期间查询返回 None，防抖后后台重扫自愈回 READY
        (self.root / "gamma.py").write_text("print('g')\n", encoding="utf-8")
        burst_events = [(2, str(self.root / f"f_{i}.py")) for i in range(501)]
        idx._handle_watch_batch(burst_events)
        self.assertEqual(idx.state, IndexState.STALE)
        self.assertIsNone(daemon.query_list_files(self.root))

        self.assertTrue(_wait_until(lambda: idx.state == IndexState.READY, timeout_s=3.0))
        res_after = daemon.query_list_files(self.root)
        self.assertIsNotNone(res_after)
        assert res_after is not None
        paths_after = [e["path"] for e in res_after["entries"]]
        self.assertIn("gamma.py", paths_after)
        self.assertGreaterEqual(idx.stats()["overflow_count"], 1)
        self.assertGreaterEqual(idx.stats()["rescan_count"], 1)

        # evict_idle 驱动超时进入 EVICTED
        future_mono = idx.last_access_mono + 20.0
        evicted = daemon.evict_idle(now_mono=future_mono)
        self.assertEqual(len(evicted), 1)
        self.assertEqual(idx.state, IndexState.EVICTED)
        self.assertEqual(idx.stats()["entry_count"], 0)

        # EVICTED 后再次请求：零阻塞返回 None 并后台重新预热回 READY
        self.assertIsNone(daemon.query_list_files(self.root))
        self.assertTrue(_wait_until(lambda: idx.state == IndexState.READY))

        # unwatch 主动驱逐进入 EVICTED
        self.assertTrue(daemon.unwatch(self.root))
        self.assertEqual(idx.state, IndexState.EVICTED)

    # ------------------------------------------------------------------
    # 2. sort_by="mtime" 100% 全局准确 + glob / subpath / max_depth 过滤
    # ------------------------------------------------------------------

    def test_mtime_global_accuracy_and_filters(self) -> None:
        files = {
            "top.txt": 1_700_000_001_000_000_000,
            "a/one.py": 1_700_000_002_000_000_000,
            "a/b/two.py": 1_700_000_003_000_000_000,
            "a/b/c/deep_newest.py": 1_700_000_010_000_000_000,
            "a/b/c/d/too_deep.py": 1_700_000_020_000_000_000,
            "other/mid.md": 1_700_000_005_000_000_000,
        }
        for rel, mtime_ns in files.items():
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"# {rel}\n", encoding="utf-8")
            os.utime(p, ns=(mtime_ns, mtime_ns))

        idx = self._make_index(enable_watcher=False)
        self.assertTrue(idx.warm_sync())

        # 全局 mtime 排序（max_depth=5 涵盖全部深度）
        res_mtime = idx.query_list_files(max_depth=5, glob="*.py", sort_by="mtime", max_entries=3)
        self.assertIsNotNone(res_mtime)
        assert res_mtime is not None
        self.assertEqual(res_mtime["engine"], "index_daemon")
        self.assertEqual(res_mtime["mtime_scope"], "index_complete")
        self.assertTrue(res_mtime["truncated"])
        self.assertEqual(
            [e["path"] for e in res_mtime["entries"]],
            ["a/b/c/d/too_deep.py", "a/b/c/deep_newest.py", "a/b/two.py"],
        )

        # max_depth=3 限制：a/b/c/d/too_deep.py 深度为 4 被排除，deep_newest.py（深度 3）居首
        res_depth = idx.query_list_files(max_depth=3, glob="*.py", sort_by="mtime", max_entries=5)
        self.assertIsNotNone(res_depth)
        assert res_depth is not None
        self.assertEqual(res_depth["entries"][0]["path"], "a/b/c/deep_newest.py")
        self.assertNotIn("a/b/c/d/too_deep.py", [e["path"] for e in res_depth["entries"]])

        # subpath + 相对深度 + glob
        res_sub = idx.query_list_files(subpath="a/b", max_depth=1, glob="*.py", sort_by="name")
        self.assertIsNotNone(res_sub)
        assert res_sub is not None
        self.assertEqual(
            [e["path"] for e in res_sub["entries"]],
            ["a/b/c/deep_newest.py", "a/b/two.py"],
        )

        # 带斜杠的 glob 匹配相对 subpath 路径（与 fs_read.list_files 的 fnmatch 语义一致）
        res_slash_glob = idx.query_list_files(subpath="a", max_depth=4, glob="b/c/*.py", sort_by="name")
        self.assertIsNotNone(res_slash_glob)
        assert res_slash_glob is not None
        self.assertEqual(
            [e["path"] for e in res_slash_glob["entries"]],
            ["a/b/c/d/too_deep.py", "a/b/c/deep_newest.py"],
        )

        # query_recent_files 全局最新 & max_depth 约束
        recent_all = idx.query_recent_files(limit=3)
        self.assertEqual(
            recent_all,
            ["a/b/c/d/too_deep.py", "a/b/c/deep_newest.py", "other/mid.md"],
        )
        recent_d2 = idx.query_recent_files(limit=3, max_depth=2)
        self.assertEqual(recent_d2, ["other/mid.md", "a/b/two.py", "a/one.py"])

        # 越界 subpath 被拒绝
        res_escape = idx.query_list_files(subpath="../outside_secret")
        self.assertIsNotNone(res_escape)
        assert res_escape is not None
        self.assertFalse(res_escape["ok"])

    # ------------------------------------------------------------------
    # 3. RYOW 写后即读一致性 + symbol_invalidator 联动
    # ------------------------------------------------------------------

    def test_ryow_notify_local_write_immediate_visibility_and_delete(self) -> None:
        (self.root / "src").mkdir()
        old_file = self.root / "src" / "old.py"
        old_file.write_text("x = 1\n", encoding="utf-8")
        os.utime(old_file, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))

        daemon = self._make_daemon(enable_watcher=False)
        invalidated_events: list[tuple[Path, list[str]]] = []
        daemon.register_symbol_invalidator(lambda r, paths: invalidated_events.append((r, paths)))

        idx = daemon.get_index(self.root, create=True)
        assert idx is not None
        self.assertTrue(idx.warm_sync())

        # 新建深层文件并同步 notify_local_write（无任何 watcher，必须立刻可见）
        new_file = self.root / "src" / "nested" / "fresh.py"
        new_file.parent.mkdir(parents=True, exist_ok=True)
        new_file.write_text("def hello():\n    return 42\n", encoding="utf-8")
        os.utime(new_file, ns=(1_800_000_000_000_000_000, 1_800_000_000_000_000_000))

        daemon.notify_local_write(self.root, ["src\\nested\\fresh.py"])

        res = daemon.query_list_files(self.root, max_depth=4, sort_by="name")
        self.assertIsNotNone(res)
        assert res is not None
        entries_by_path = {e["path"]: e for e in res["entries"]}
        self.assertIn("src/nested", entries_by_path)
        self.assertIn("src/nested/fresh.py", entries_by_path)
        self.assertEqual(entries_by_path["src/nested/fresh.py"]["size"], new_file.stat().st_size)

        recent = daemon.query_recent_files(self.root, limit=2)
        self.assertEqual(recent, ["src/nested/fresh.py", "src/old.py"])
        self.assertEqual(len(invalidated_events), 1)
        self.assertEqual(invalidated_events[0][1], ["src/nested/fresh.py"])

        # 删除文件并同步 notify_local_write(..., deleted=...)
        new_file.unlink()
        daemon.notify_local_write(self.root, [], deleted=["src/nested/fresh.py"])

        res_del = daemon.query_list_files(self.root, max_depth=4, glob="*.py")
        self.assertIsNotNone(res_del)
        assert res_del is not None
        self.assertEqual([e["path"] for e in res_del["entries"]], ["src/old.py"])
        self.assertEqual(len(invalidated_events), 2)
        self.assertEqual(invalidated_events[1][1], ["src/nested/fresh.py"])

    # ------------------------------------------------------------------
    # 4. 安全过滤：敏感路径、跳过目录与 Windows NTFS Junction
    # ------------------------------------------------------------------

    def test_security_filtering_sensitive_skip_dirs_and_ntfs_junction(self) -> None:
        # 正常文件与允许的模板文件
        (self.root / "main.py").write_text("ok = True\n", encoding="utf-8")
        (self.root / ".env.example").write_text("API_KEY=\n", encoding="utf-8")

        # 敏感文件（应 100% 过滤）
        (self.root / ".env").write_text("SECRET=123\n", encoding="utf-8")
        (self.root / ".env.local").write_text("SECRET=456\n", encoding="utf-8")
        (self.root / "credentials.json").write_text("{}", encoding="utf-8")
        (self.root / "private.pem").write_text("KEY", encoding="utf-8")
        (self.root / "id_rsa").write_text("SSH", encoding="utf-8")

        # 应跳过目录（Unity Library/Temp/Obj、.venv、.git、node_modules）
        for skip_rel in (
            "Library/ArtifactDB",
            "Temp/build.tmp",
            "Obj/Debug/a.obj",
            ".venv/Scripts/python.exe",
            ".git/config",
            "node_modules/pkg/index.js",
        ):
            p = self.root / skip_rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("ignored", encoding="utf-8")

        # Windows NTFS Junction 指向项目外目录
        junc_path = self.root / "ext_junction"
        junction_created = _create_windows_junction(junc_path, self.outside)
        if os.name == "nt":
            self.assertTrue(junction_created, "Windows 环境应能成功创建 NTFS Junction 用于安全测试")

        idx = self._make_index(enable_watcher=False)
        self.assertTrue(idx.warm_sync())

        res = idx.query_list_files(max_depth=10, max_entries=500)
        self.assertIsNotNone(res)
        assert res is not None
        paths = {e["path"] for e in res["entries"]}

        self.assertIn("main.py", paths)
        self.assertIn(".env.example", paths)

        for forbidden in (
            ".env",
            ".env.local",
            "credentials.json",
            "private.pem",
            "id_rsa",
            "Library",
            "Library/ArtifactDB",
            "Temp",
            "Temp/build.tmp",
            "Obj",
            "Obj/Debug/a.obj",
            ".venv",
            ".venv/Scripts/python.exe",
            ".git",
            ".git/config",
            "node_modules",
            "node_modules/pkg/index.js",
            "ext_junction",
            "ext_junction/leak.txt",
        ):
            self.assertNotIn(forbidden, paths, f"禁止出现在内存索引中: {forbidden}")

        # 即使通过 RYOW notify_local_write 强行注入，也必须被过滤
        idx.notify_local_write([".env", "Library/ArtifactDB", "ext_junction/leak.txt"])
        res_ryow = idx.query_list_files(max_depth=10, max_entries=500)
        self.assertIsNotNone(res_ryow)
        assert res_ryow is not None
        paths_ryow = {e["path"] for e in res_ryow["entries"]}
        self.assertNotIn(".env", paths_ryow)
        self.assertNotIn("Library/ArtifactDB", paths_ryow)
        self.assertNotIn("ext_junction/leak.txt", paths_ryow)

    # ------------------------------------------------------------------
    # 5. GW_ENABLE_INDEX_DAEMON=0 彻底关闭 + 无 watchfiles 优雅降级
    # ------------------------------------------------------------------

    def test_env_disable_and_watchfiles_missing_graceful_fallback(self) -> None:
        (self.root / "app.py").write_text("pass\n", encoding="utf-8")

        for falsy in ("0", "false", "FALSE", "no", "off"):
            with mock.patch.dict(os.environ, {"GW_ENABLE_INDEX_DAEMON": falsy}, clear=False):
                self.assertFalse(is_index_daemon_enabled())
                daemon = self._make_daemon(enable_watcher=False)
                self.assertIsNone(daemon.query_list_files(self.root))
                self.assertIsNone(daemon.query_recent_files(self.root))
                self.assertIsNone(daemon.get_index(self.root, create=False))
                self.assertFalse(daemon.stats()["enabled"])

        with mock.patch.dict(os.environ, {"GW_ENABLE_INDEX_DAEMON": "1"}, clear=False):
            self.assertTrue(is_index_daemon_enabled())

        # 模拟环境未安装 watchfiles，验证优雅退化不报错且正常工作
        with mock.patch("v3_index.file_index._watchfiles", None):
            idx = self._make_index(enable_watcher=True)
            self.assertTrue(idx.warm_sync())
            self.assertEqual(idx.state, IndexState.READY)
            self.assertEqual(idx.stats()["watcher_backend"], "fallback")
            res = idx.query_list_files()
            self.assertIsNotNone(res)
            assert res is not None
            self.assertEqual([e["path"] for e in res["entries"]], ["app.py"])

    def test_file_entry_dataclass_contract(self) -> None:
        entry = FileEntry(rel_path="a/b.py", kind="file", size=12, mtime_ns=123456, depth=1)
        self.assertEqual(entry.rel_path, "a/b.py")
        self.assertEqual(entry.kind, "file")
        self.assertEqual(entry.size, 12)
        self.assertEqual(entry.mtime_ns, 123456)
        self.assertEqual(entry.depth, 1)
        with self.assertRaises(AttributeError):
            entry.size = 99  # type: ignore[misc]

    # ------------------------------------------------------------------
    # 6. P1-1 / P1-2 / P1-4 回归测试
    # ------------------------------------------------------------------

    def test_per_generation_stop_event_isolation_and_warm_thread_join(self) -> None:
        """P1-1: EVICTED -> 再次预热每代独立 stop_event 不互扰，且 stop() 回收 _warm_thread。"""
        (self.root / "init.py").write_text("x = 1\n", encoding="utf-8")

        scan_entered = threading.Event()
        release_scan = threading.Event()
        seen_events: list[threading.Event] = []
        orig_scan = ProjectFileIndex._scan_tree_on_disk

        def _slow_first_scan(idx_self: ProjectFileIndex, stop_ev: threading.Event | None = None):
            assert stop_ev is not None
            seen_events.append(stop_ev)
            if len(seen_events) == 1:
                scan_entered.set()
                # 等待 stop() 置位第一代 stop_ev
                stop_ev.wait(timeout=2.0)
                release_scan.set()
                return None
            return orig_scan(idx_self, stop_ev)

        idx = self._make_index(enable_watcher=False)
        with mock.patch.object(ProjectFileIndex, "_scan_tree_on_disk", _slow_first_scan):
            self.assertTrue(idx.start_warming())
            self.assertTrue(scan_entered.wait(timeout=2.0))
            warm_t1 = idx._warm_thread
            self.assertIsNotNone(warm_t1)
            ev1 = idx._stop_event

            # stop() 应立刻置位 ev1 并 join 回收 _warm_thread
            idx.stop()
            self.assertEqual(idx.state, IndexState.EVICTED)
            self.assertTrue(ev1.is_set())
            self.assertTrue(release_scan.is_set())
            assert warm_t1 is not None
            self.assertFalse(warm_t1.is_alive())
            self.assertIsNone(idx._warm_thread)

            # EVICTED -> 再次预热：必须新建独立 stop_ev，绝不 clear 旧代 ev1
            self.assertTrue(idx.start_warming())
            self.assertTrue(_wait_until(lambda: idx.state == IndexState.READY, timeout_s=3.0))
            ev2 = idx._stop_event
            self.assertIsNot(ev2, ev1)
            self.assertTrue(ev1.is_set())
            self.assertFalse(ev2.is_set())
            self.assertEqual(len(seen_events), 2)
            self.assertIs(seen_events[0], ev1)
            self.assertIs(seen_events[1], ev2)

    def test_watch_batch_buffered_during_full_scan_not_overwritten(self) -> None:
        """P1-4: _handle_watch_batch 在 _scanning=True 期间的新增/删除不被全量扫描覆盖。"""
        keep_file = self.root / "keep.py"
        keep_file.write_text("k = 1\n", encoding="utf-8")
        gone_file = self.root / "gone.py"
        gone_file.write_text("g = 1\n", encoding="utf-8")

        idx = self._make_index(enable_watcher=False)
        orig_scan = ProjectFileIndex._scan_tree_on_disk

        def _scan_with_concurrent_watch(
            idx_self: ProjectFileIndex,
            stop_ev: threading.Event | None = None,
        ):
            # 1) 先拿到旧快照（包含 gone.py，不含 later.py）
            snapshot = orig_scan(idx_self, stop_ev)
            assert snapshot is not None
            self.assertIn("gone.py", snapshot)
            self.assertNotIn("later.py", snapshot)

            # 2) 在扫描尚未提交（_scanning=True）期间发生外部新建与删除，并经 watcher 投递
            later_file = self.root / "later.py"
            later_file.write_text("l = 2\n", encoding="utf-8")
            gone_file.unlink()
            idx_self._handle_watch_batch(
                [
                    (1, str(later_file)),  # Change.added
                    (3, str(gone_file)),   # Change.deleted
                ]
            )
            return snapshot

        with mock.patch.object(ProjectFileIndex, "_scan_tree_on_disk", _scan_with_concurrent_watch):
            self.assertTrue(idx.warm_sync())

        res = idx.query_list_files(max_depth=4)
        self.assertIsNotNone(res)
        assert res is not None
        paths = {e["path"] for e in res["entries"]}
        self.assertIn("keep.py", paths)
        self.assertIn("later.py", paths)
        self.assertNotIn("gone.py", paths)

    def test_daemon_lazy_evict_idle_on_queries(self) -> None:
        """P1-2: IndexDaemon 查询按节流间隔惰性触发 evict_idle() 自动释放闲置项目。"""
        proj_a = Path(self._tmp.name) / "proj_a"
        proj_b = Path(self._tmp.name) / "proj_b"
        proj_a.mkdir(parents=True, exist_ok=True)
        proj_b.mkdir(parents=True, exist_ok=True)
        (proj_a / "a.py").write_text("a = 1\n", encoding="utf-8")
        (proj_b / "b.py").write_text("b = 2\n", encoding="utf-8")

        daemon = self._make_daemon(
            idle_ttl_s=30.0,
            evict_interval_s=60.0,
            enable_watcher=False,
        )
        idx_a = daemon.get_index(proj_a, create=True)
        idx_b = daemon.get_index(proj_b, create=True)
        assert idx_a is not None and idx_b is not None
        self.assertTrue(idx_a.warm_sync())
        self.assertTrue(idx_b.warm_sync())

        # 将 proj_a 标记为早已闲置超时，但节流窗口尚未到期 -> 查询 proj_b 不应立刻驱逐 proj_a
        now = time.monotonic()
        idx_a.touch(now - 100.0)
        daemon._last_evict_mono = now
        res_b = daemon.query_list_files(proj_b)
        self.assertIsNotNone(res_b)
        self.assertEqual(idx_a.state, IndexState.READY)

        # 节流间隔到期后，query_list_files 惰性触发 evict_idle() 驱逐 proj_a
        daemon._last_evict_mono = now - 61.0
        res_b2 = daemon.query_list_files(proj_b)
        self.assertIsNotNone(res_b2)
        self.assertEqual(idx_a.state, IndexState.EVICTED)
        self.assertEqual(idx_b.state, IndexState.READY)

        # 再次预热 proj_a 后验证 query_recent_files 同样能按节流间隔惰性触发驱逐
        self.assertTrue(idx_a.warm_sync())
        now2 = time.monotonic()
        idx_a.touch(now2 - 100.0)
        daemon._last_evict_mono = now2 - 61.0
        recent_b = daemon.query_recent_files(proj_b, limit=5)
        self.assertEqual(recent_b, ["b.py"])
        self.assertEqual(idx_a.state, IndexState.EVICTED)

    def test_list_files_public_daemon_paginates_without_rescanning(self) -> None:
        import fs_read

        for name in ("a.py", "b.py", "c.py", "d.py"):
            (self.root / name).touch()
        daemon = self._make_daemon(enable_watcher=False, cold_start_wait_s=0.0)
        idx = daemon.get_index(self.root, create=True)
        self.assertTrue(idx.warm_sync())
        page = daemon.query_list_files(self.root, offset=2, max_entries=1)
        self.assertEqual([item["path"] for item in page["entries"]], ["c.py"])
        self.assertEqual(page["next_offset"], 3)
        with mock.patch.object(daemon, "query_list_files", wraps=daemon.query_list_files) as public:
            result = fs_read.list_files(self.root, max_entries=1, offset=2, index_daemon=daemon)
        self.assertEqual(result, page)
        public.assert_called_once()
        self.assertEqual(public.call_args.kwargs["offset"], 2)

    def test_list_files_falls_back_beyond_indexed_subtree_depth(self) -> None:
        import fs_read

        folder = self.root / "pkg" / "sub"
        folder.mkdir(parents=True)
        (folder / "deep.py").touch()
        daemon = self._make_daemon(enable_watcher=False, cold_start_wait_s=0.0)
        idx = daemon.get_index(self.root, create=True)
        idx.max_index_depth = 1
        self.assertTrue(idx.warm_sync())
        self.assertIsNotNone(daemon.query_list_files(self.root, subpath="pkg", max_depth=0))
        for subpath, depth in (("", 2), ("pkg", 1), ("pkg/sub", 0)):
            with self.subTest(subpath=subpath):
                result = fs_read.list_files(
                    self.root, subpath=subpath, glob="*.py", max_depth=depth, index_daemon=daemon,
                )
                self.assertEqual([item["path"] for item in result["entries"]], ["pkg/sub/deep.py"])

    def test_mtime_deep_page_reports_unavailable_after_index_invalidation(self) -> None:
        import fs_read

        # Shrink only the fallback heap limit. Exercise real files and an actual STALE transition.
        for i in range(11):
            (self.root / f"{i:02d}.py").touch()
        daemon = self._make_daemon(enable_watcher=False, cold_start_wait_s=0.0, debounce_s=60.0)
        idx = daemon.get_index(self.root, create=True)
        self.assertTrue(idx.warm_sync())

        with mock.patch.object(fs_read, "_MAX_LIST_ENTRIES", 2):
            opts = dict(sort_by="mtime", max_entries=2, index_daemon=daemon)
            first = fs_read.list_files(self.root, offset=8, **opts)
            self.assertTrue(first["ok"])
            self.assertEqual(first["next_offset"], 10)
            deep = fs_read.list_files(self.root, offset=first["next_offset"], **opts)
            self.assertTrue(deep["ok"])
            self.assertEqual(deep["engine"], "index_daemon")
            self.assertEqual(deep["count"], 1)

            idx._mark_stale_and_schedule_rescan(reason="test_deep_page")
            self.assertEqual(idx.state, IndexState.STALE)
            stale = fs_read.list_files(self.root, offset=first["next_offset"], **opts)
            self.assertFalse(stale["ok"])
            self.assertEqual(stale["error_code"], "MTIME_OFFSET_UNAVAILABLE")
            self.assertTrue(stale["truncated"])
            self.assertIn("offset_capped=10", stale["mtime_scope"])
            self.assertIsNone(stale["next_offset"])

            self.assertTrue(idx.warm_sync())
            self.assertEqual(fs_read.list_files(self.root, offset=first["next_offset"], **opts), deep)

    def test_list_files_pagination_parity_and_invalidation_fallback(self) -> None:
        """M15: 公开 list_files 连续翻页在 name/mtime、等时间戳、嵌套目录与失效回源下与全量真值完全一致。"""
        import fs_read

        proj = Path(self._tmp.name) / "page_parity"
        (proj / "a" / "sub").mkdir(parents=True, exist_ok=True)
        (proj / "c").mkdir(parents=True, exist_ok=True)

        files = [
            proj / "a" / "x.py",
            proj / "a" / "sub" / "y.py",
            proj / "a-1.py",
            proj / "b.py",
            proj / "c" / "z.py",
        ]
        for idx_f, fp in enumerate(files):
            fp.write_text(f"v = {idx_f}\n", encoding="utf-8")

        # 构造严格相等时间戳（含目录与嵌套文件）以及一个更早和一个更新的时间戳
        base_ns = 1_700_000_000_000_000_000
        os.utime(proj / "a" / "x.py", ns=(base_ns, base_ns))
        os.utime(proj / "a" / "sub" / "y.py", ns=(base_ns, base_ns))
        os.utime(proj / "a-1.py", ns=(base_ns, base_ns))
        os.utime(proj / "b.py", ns=(base_ns - 5_000_000_000, base_ns - 5_000_000_000))
        os.utime(proj / "c" / "z.py", ns=(base_ns + 5_000_000_000, base_ns + 5_000_000_000))
        for d in (proj / "a" / "sub", proj / "a", proj / "c"):
            os.utime(d, ns=(base_ns, base_ns))

        daemon = self._make_daemon(enable_watcher=False, cold_start_wait_s=0.0)
        idx = daemon.get_index(proj, create=True)
        assert idx is not None
        self.assertTrue(idx.warm_sync())

        def collect_pages(sort_by: str, *, use_daemon: bool, evict_after_first: bool = False) -> list[dict]:
            if evict_after_first:
                self.assertTrue(idx.warm_sync())
            out: list[dict] = []
            offset = 0
            page_no = 0
            while True:
                res = fs_read.list_files(
                    proj,
                    max_depth=4,
                    sort_by=sort_by,
                    max_entries=2,
                    offset=offset,
                    index_daemon=daemon if use_daemon else None,
                )
                self.assertTrue(res["ok"], res)
                if use_daemon and not evict_after_first:
                    self.assertEqual(res.get("engine"), "index_daemon")
                if evict_after_first and page_no == 0:
                    self.assertEqual(res.get("engine"), "index_daemon")
                    # 模拟翻页中途索引失效（进入 STALE），后续页回源到 os.scandir
                    idx._mark_stale_and_schedule_rescan(reason="test_invalidation")
                elif evict_after_first and page_no == 1:
                    self.assertIsNone(res.get("engine"))
                out.extend(res["entries"])
                page_no += 1
                if not res.get("truncated"):
                    self.assertIsNone(res.get("next_offset"))
                    break
                next_off = res.get("next_offset")
                self.assertEqual(next_off, len(out))
                offset = next_off
                self.assertLess(page_no, 20)
            return out

        for sort_by in ("name", "mtime"):
            with self.subTest(sort_by=sort_by):
                self.assertTrue(idx.warm_sync())
                full_indexed = fs_read.list_files(
                    proj, max_depth=4, sort_by=sort_by, max_entries=100, index_daemon=daemon,
                )
                full_direct = fs_read.list_files(
                    proj, max_depth=4, sort_by=sort_by, max_entries=100, index_daemon=None,
                )
                self.assertTrue(full_indexed["ok"] and full_direct["ok"])
                self.assertEqual(full_indexed["entries"], full_direct["entries"])
                expected = full_indexed["entries"]
                expected_paths = [e["path"] for e in expected]
                self.assertEqual(len(expected_paths), len(set(expected_paths)))
                if sort_by == "name":
                    self.assertEqual(expected_paths, sorted(expected_paths))

                paged_indexed = collect_pages(sort_by, use_daemon=True)
                paged_direct = collect_pages(sort_by, use_daemon=False)
                paged_fallback = collect_pages(sort_by, use_daemon=True, evict_after_first=True)

                self.assertEqual(paged_indexed, expected)
                self.assertEqual(paged_direct, expected)
                self.assertEqual(paged_fallback, expected)

    def test_native_cold_search_incomplete_or_error_falls_back_to_python(self) -> None:
        """M16: 原生冷搜返回不完整/错误/异常信号时必须同范围回源，不得静默报无匹配。"""
        from types import SimpleNamespace
        import fs_read

        proj = Path(self._tmp.name) / "cold_search_m16"
        (proj / "sub").mkdir(parents=True, exist_ok=True)
        (proj / "sub" / "hit.py").write_text("M16_NEEDLE_TOKEN = 42\n", encoding="utf-8")

        fake_native = SimpleNamespace(search_files_native=None)

        # 冷搜（index_daemon=None）：模拟 _find_rg 返回占位路径以触发原生冷搜，随后 subprocess.Popen 失败回落 Python
        incomplete_payloads = [
            {"matches": [], "truncated": False, "incomplete": True},
            {"matches": [], "truncated": False, "partial": True},
            {"matches": [], "truncated": False, "degraded": True},
            {"matches": [], "truncated": False, "walk_errors": 2},
            {"matches": [], "truncated": False, "errors": ["permission denied"]},
            {"ok": False, "matches": [], "truncated": False},
            {"error": "walk_failed"},
            {"matches": [{"bad": "row"}], "truncated": False},
        ]
        for payload in incomplete_payloads:
            with self.subTest(payload=payload):
                fake_native.search_files_native = mock.Mock(return_value=payload)
                with (
                    mock.patch.object(fs_read, "_gw_core", fake_native),
                    mock.patch.object(fs_read, "_find_rg", return_value="fake-rg"),
                    mock.patch.object(fs_read.subprocess, "Popen", side_effect=OSError("no rg")),
                ):
                    res = fs_read.search_files(proj, "M16_NEEDLE_TOKEN", subpath="sub")
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["engine"], "python")
                self.assertEqual(res["count"], 1)
                self.assertEqual(res["matches"][0]["path"], "sub/hit.py")

        # 冷搜原生异常也必须回源而非误报或吞掉匹配
        fake_native.search_files_native = mock.Mock(side_effect=RuntimeError("native boom"))
        with (
            mock.patch.object(fs_read, "_gw_core", fake_native),
            mock.patch.object(fs_read, "_find_rg", return_value="fake-rg"),
            mock.patch.object(fs_read.subprocess, "Popen", side_effect=OSError("no rg")),
        ):
            res_exc = fs_read.search_files(proj, "M16_NEEDLE_TOKEN", subpath="sub")
        self.assertTrue(res_exc["ok"], res_exc)
        self.assertEqual(res_exc["engine"], "python")
        self.assertEqual(res_exc["count"], 1)
        self.assertEqual(res_exc["matches"][0]["path"], "sub/hit.py")

        # 索引态（anchor != None）收到不完整信号时显式报 OperatorError，不静默返回空匹配
        indexed_daemon = SimpleNamespace(
            get_ready_entries_ref=lambda _: {"sub/hit.py": SimpleNamespace(kind="file")},
            get_anchor_token=lambda _: 99,
        )
        fake_native_indexed = SimpleNamespace(
            trigram_search_v2=mock.Mock(return_value={"kind": "unsupported", "reason": "test"}),
            search_files_native=mock.Mock(return_value={"matches": [], "truncated": False, "incomplete": True}),
        )
        with (
            mock.patch.object(fs_read, "_gw_core", fake_native_indexed),
            mock.patch.object(fs_read, "_find_rg", return_value=None),
        ):
            res_idx = fs_read.search_files(proj, "M16_NEEDLE_TOKEN", index_daemon=indexed_daemon)
        self.assertFalse(res_idx["ok"])
        self.assertEqual(res_idx["error_code"], "NATIVE_SEARCH_INCOMPLETE")

    def test_list_files_zero_progress_timeout_never_returns_stalled_cursor(self) -> None:
        import fs_read

        proj = self.root / "proj_timeout_cursor"
        proj.mkdir(parents=True, exist_ok=True)
        for i in range(5):
            (proj / f"f{i}.txt").write_text("x", encoding="utf-8")

        def _timeout_walk(*args, **kwargs):
            tf = kwargs.get("timeout_flag")
            if isinstance(tf, list) and tf:
                tf[0] = True
            return iter(())

        with mock.patch.object(fs_read, "_walk_entries", side_effect=_timeout_walk):
            res = fs_read.list_files(proj, offset=3, max_entries=10, sort_by="name")
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["truncated"])
        self.assertTrue(res.get("timed_out"))
        self.assertEqual(res["entries"], [])
        self.assertIsNone(res["next_offset"])


if __name__ == "__main__":
    unittest.main()
