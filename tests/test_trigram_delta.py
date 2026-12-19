"""Trigram 增量通知：同批只写一次，删除不回流到更新列表。"""
from __future__ import annotations

import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import gw_core
from v3_index import IndexDaemon
from v3_index.file_index import _IndexDeltas


class TestTrigramDelta(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="gw_trigram_delta_")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.addCleanup(gw_core.trigram_evict, str(self.root))
        self.daemon = IndexDaemon(enable_watcher=False)
        self.addCleanup(self.daemon.shutdown)
        self.symbols = Mock()
        self.daemon.register_symbol_invalidator(self.symbols)
        (self.root / "src").mkdir()
        self.a, self.b = "src/a.py", "src/b.py"
        for rel in (self.a, self.b):
            (self.root / rel).write_text("old_trigram_text\n", encoding="utf-8")
        self.assertEqual(self.search("old_trigram_text", [self.a, self.b]), [self.a, self.b])

    def search(self, query, paths=None):
        result = gw_core.trigram_search_v2(
            str(self.root), query, None, False, False, False, None, 50,
            2 * 1024 * 1024, "files_only", paths, True, None,
        )
        self.assertEqual(result["kind"], "result", result)
        return [m["path"] for m in result["data"]["matches"]]

    def warm_index(self):
        idx = self.daemon.get_index(self.root, create=True)
        self.assertTrue(idx.warm_sync())
        return idx

    def check_mixed_batch(self, *, watcher=False):
        (self.root / self.a).write_text("new_trigram_text\n", encoding="utf-8")
        (self.root / self.b).unlink()
        with patch.object(gw_core, "trigram_update", wraps=gw_core.trigram_update) as update:
            if watcher:
                idx = self.daemon.get_index(self.root)
                # 同批事件的标签可能过时，按探测到的最终状态分类。
                idx._handle_watch_batch([(2, self.a), (3, self.a), (3, self.b)])
            else:
                self.daemon.notify_local_write(
                    self.root, [r"src\a.py", self.a], deleted=["./src/b.py", self.b]
                )
            update.assert_called_once_with(str(self.root), [self.a], [self.b])
        expected = [self.a, self.b] if watcher else [self.b, self.a]
        self.symbols.assert_called_once_with(self.root, expected)
        self.assertEqual(self.search("old_trigram_text"), [])
        self.assertEqual(self.search("new_trigram_text"), [self.a])

    def test_local_without_file_index(self):
        self.check_mixed_batch()
        self.assertIsNone(self.daemon.get_index(self.root))

    def test_local_with_file_index(self):
        idx = self.warm_index()
        self.check_mixed_batch()
        self.assertIn(self.a, idx.get_ready_entries_ref())
        self.assertNotIn(self.b, idx.get_ready_entries_ref())

    def test_external_watcher(self):
        self.warm_index()
        self.check_mixed_batch(watcher=True)

    def test_explicit_delete_does_not_reread_recreated_path(self):
        self.warm_index()
        # 路径已被重新创建，但下一条写通知尚未到达，本批必须只执行删除。
        (self.root / self.b).write_text("recreated_trigram_text\n", encoding="utf-8")
        self.daemon.notify_local_write(self.root, [], deleted=[self.b])
        self.assertEqual(self.search("recreated_trigram_text"), [])
        self.daemon.notify_local_write(self.root, [self.b], deleted=[self.b])
        self.assertEqual(self.search("recreated_trigram_text"), [self.b])

    def check_delayed_flush(self, origin, *, delete_first=True):
        """第一批已提交但还没调用原生层，第二批必须能自行按序应用并返回。"""
        idx = self.warm_index() if origin in ("watcher", "local") else None
        arrived, release = threading.Event(), threading.Event()
        flush = _IndexDeltas.flush
        a = self.root / self.a

        def delayed(stream):
            if not arrived.is_set():
                arrived.set()
                self.assertTrue(release.wait(5))
            flush(stream)

        if delete_first:
            a.unlink()
        else:
            a.write_text("changed_by_watcher\n", encoding="utf-8")

        with patch.object(_IndexDeltas, "flush", delayed), \
                patch.object(gw_core, "trigram_update", wraps=gw_core.trigram_update) as native, \
                ThreadPoolExecutor(max_workers=1) as pool:
            if origin == "watcher":
                first = pool.submit(idx._handle_watch_batch, [(3 if delete_first else 2, self.a)])
            else:
                first = pool.submit(self.daemon.notify_local_write, self.root, [], deleted=[self.a])

            try:
                self.assertTrue(arrived.wait(5))
                if origin == "handoff":
                    idx = self.warm_index()
                a.write_text("recreated_trigram_text\n", encoding="utf-8")
                if delete_first:
                    self.daemon.notify_local_write(self.root, [self.a])
                else:
                    # 即使同名路径已经重建，这批显式删除也不能被旧 watcher 更新复活。
                    self.daemon.notify_local_write(self.root, [], deleted=[self.a])
                expected = [self.a] if delete_first else []
                self.assertEqual(self.search("recreated_trigram_text"), expected)
            finally:
                release.set()
            first.result(timeout=5)
            self.assertEqual(self.search("recreated_trigram_text"), expected)
            if idx is not None:
                self.assertEqual(self.a in idx.get_ready_entries_ref(), delete_first)
            batches = [([], [self.a]), ([self.a], [])]
            self.assertEqual([c.args[1:] for c in native.call_args_list],
                             batches if delete_first else batches[::-1])

    def test_watcher_delete_before_local_recreate(self):
        self.check_delayed_flush("watcher")

    def test_watcher_update_before_local_delete(self):
        self.check_delayed_flush("watcher", delete_first=False)

    def test_local_delete_before_local_recreate(self):
        self.check_delayed_flush("local")

    def test_cold_delete_before_cold_recreate(self):
        self.check_delayed_flush("cold")
        self.assertIsNone(self.daemon.get_index(self.root))

    def test_cold_delete_across_first_file_index_creation(self):
        self.check_delayed_flush("handoff")

    def test_stale_watcher_probe_drops_only_superseded_path(self):
        idx = self.warm_index()
        a, b = self.root / self.a, self.root / self.b
        a.write_text("unannounced_recreation\n", encoding="utf-8")
        b.unlink()
        inspected, resume = threading.Event(), threading.Event()
        inspect = idx._inspect_path

        def pause_after_inspect(path):
            entry = inspect(path)
            if path == self.a:
                inspected.set()
                self.assertTrue(resume.wait(5))
            return entry

        with patch.object(idx, "_inspect_path", pause_after_inspect), \
                patch.object(gw_core, "trigram_update", wraps=gw_core.trigram_update) as native, \
                ThreadPoolExecutor(max_workers=1) as pool:
            watcher = pool.submit(idx._handle_watch_batch, [(2, self.a), (3, self.b)])
            try:
                self.assertTrue(inspected.wait(5))
                self.daemon.notify_local_write(self.root, [], deleted=[self.a])
            finally:
                resume.set()
            watcher.result(timeout=5)
            self.assertEqual([c.args[1:] for c in native.call_args_list],
                             [([], [self.a]), ([], [self.b])])

        self.assertNotIn(self.a, idx.get_ready_entries_ref())
        self.assertNotIn(self.b, idx.get_ready_entries_ref())
        self.assertEqual(self.search("unannounced_recreation"), [])
        self.assertEqual(self.search("old_trigram_text"), [])

    def test_snapshot_unchanged_after_notify(self):
        idx = self.warm_index()
        before = idx.get_ready_entries_ref()
        self.daemon.notify_local_write(self.root, [], deleted=[self.a])
        self.assertIn(self.a, before)
        self.assertNotIn(self.a, idx.get_ready_entries_ref())

    def test_overflow_rescan_discards_cached_content(self):
        idx = self.warm_index()
        (self.root / self.a).write_text("after_overflow", encoding="utf-8")
        idx._handle_watch_batch([(2, self.a)] * (idx.overflow_threshold + 1))
        self.assertTrue(idx.wait_ready(5))
        self.assertEqual(self.search("after_overflow", [self.a, self.b]), [self.a])

    def test_search_snapshot_waits_for_staged_delta(self):
        idx = self.warm_index()
        (self.root / self.a).write_text("after_stage", encoding="utf-8")
        staged = threading.Event()
        resume = threading.Event()
        flush = _IndexDeltas.flush

        def delay_writer(stream):
            if not staged.is_set():
                staged.set()
                self.assertTrue(resume.wait(5))
            flush(stream)

        with patch.object(_IndexDeltas, "flush", delay_writer), ThreadPoolExecutor(max_workers=1) as pool:
            writer = pool.submit(self.daemon.notify_local_write, self.root, [self.a])
            try:
                self.assertTrue(staged.wait(5))
                _, paths = idx.search_snapshot()
                self.assertEqual(self.search("after_stage", paths), [self.a])
            finally:
                resume.set()
            writer.result(timeout=5)

    def test_candidate_scope_is_not_inherited_from_previous_query(self):
        self.assertEqual(self.search("old_trigram_text", [self.a]), [self.a])
        self.assertEqual(self.search("old_trigram_text", [self.b]), [self.b])

    def test_trigram_evict_error_does_not_block_ready_and_truncation_evicts(self):
        from v3_index.file_index import IndexState, ProjectFileIndex

        # 1) 重扫时 trigram_evict 异常不得阻断 READY 置位；daemon 回调异常路径亦不外抛。
        idx = self.warm_index()
        with patch.object(gw_core, "trigram_evict", side_effect=RuntimeError("evict boom")):
            idx._handle_watch_batch([(2, self.a)] * (idx.overflow_threshold + 1))
            self.assertTrue(idx.wait_ready(5))
            self.assertEqual(idx.state, IndexState.READY)
        with patch.object(gw_core, "trigram_update", side_effect=RuntimeError("upd boom")), \
                patch.object(gw_core, "trigram_evict", side_effect=RuntimeError("evict boom")):
            self.daemon._update_trigram(self.root, [self.a], set())

        # 2) max_entries_exceeded 截断清空文件表时必须驱逐 trigram 缓存。
        small = ProjectFileIndex(self.root, enable_watcher=False, max_entries=1)
        self.addCleanup(small.stop)
        with patch.object(gw_core, "trigram_evict", wraps=gw_core.trigram_evict) as evict:
            self.assertFalse(small.warm_sync())
            self.assertEqual(small.state, IndexState.STALE)
            evict.assert_called_with(str(self.root))
