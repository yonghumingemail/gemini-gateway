"""Wave 2 W2-B 定向单测：v3_index/file_index.py (P1-8) 与 v3_index/symbol_index.py (P2-7)。"""
from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from v3_index.file_index import IndexState, ProjectFileIndex
from v3_index.symbol_index import SymbolIndex


class TestWave2FileIndexP18(unittest.TestCase):
    """验证 P1-8：新目录漏索引自愈、锁外探测、以及截断态不屏蔽 invalidators。"""

    def test_new_nonempty_dir_watch_triggers_rescan_and_exposes_children(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "existing.py").write_text("x = 1\n", encoding="utf-8")
            (root / "old_dir").mkdir()
            (root / "old_dir" / "a.py").write_text("a = 1\n", encoding="utf-8")

            idx = ProjectFileIndex(root, enable_watcher=False, debounce_s=0.05)
            try:
                self.assertTrue(idx.warm_sync())
                self.assertEqual(idx.stats()["state"], IndexState.READY.value)

                # 老目录更新不应触发全量重扫
                rescan_before = idx.stats()["rescan_count"]
                idx._handle_watch_batch([(2, str(root / "old_dir"))])
                time.sleep(0.12)
                self.assertEqual(idx.stats()["rescan_count"], rescan_before)
                self.assertEqual(idx.stats()["state"], IndexState.READY.value)

                # 外部新建非空子目录，但 watcher 仅上报目录本身
                new_dir = root / "pkg_new"
                new_dir.mkdir()
                (new_dir / "child.py").write_text("def hi(): pass\n", encoding="utf-8")
                (new_dir / "nested").mkdir()
                (new_dir / "nested" / "deep.py").write_text("y = 2\n", encoding="utf-8")

                idx._handle_watch_batch([(1, str(new_dir))])

                deadline = time.monotonic() + 2.0
                listed_paths: set[str] = set()
                while time.monotonic() < deadline:
                    res = idx.query_list_files(max_depth=5)
                    if res is not None:
                        listed_paths = {item["path"] for item in res["entries"]}
                        if "pkg_new/child.py" in listed_paths and "pkg_new/nested/deep.py" in listed_paths:
                            break
                    time.sleep(0.03)

                self.assertIn("pkg_new/child.py", listed_paths)
                self.assertIn("pkg_new/nested/deep.py", listed_paths)
                self.assertGreaterEqual(idx.stats()["rescan_count"], rescan_before + 1)
            finally:
                idx.stop()

    def test_watch_batch_inspects_outside_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.py").write_text("a = 1\n", encoding="utf-8")

            idx = ProjectFileIndex(root, enable_watcher=False, debounce_s=0.05)
            try:
                self.assertTrue(idx.warm_sync())
                (root / "b.py").write_text("b = 2\n", encoding="utf-8")

                orig_inspect = idx._inspect_path
                lock_was_free_from_other_thread: list[bool] = []

                def wrapped_inspect(rel_path: str):
                    # 若当前线程持有 idx._lock，其他线程尝试非阻塞 acquire 会失败
                    acquired_in_peer: list[bool] = []

                    def probe() -> None:
                        got = idx._lock.acquire(blocking=False)
                        if got:
                            idx._lock.release()
                        acquired_in_peer.append(got)

                    t = threading.Thread(target=probe)
                    t.start()
                    t.join(timeout=1.0)
                    lock_was_free_from_other_thread.append(bool(acquired_in_peer and acquired_in_peer[0]))
                    return orig_inspect(rel_path)

                with mock.patch.object(idx, "_inspect_path", side_effect=wrapped_inspect):
                    idx._handle_watch_batch([(1, str(root / "b.py"))])

                self.assertTrue(lock_was_free_from_other_thread)
                self.assertTrue(all(lock_was_free_from_other_thread))
                res = idx.query_list_files(max_depth=3)
                self.assertIsNotNone(res)
                assert res is not None
                self.assertIn("b.py", {e["path"] for e in res["entries"]})
            finally:
                idx.stop()

    def test_scan_truncated_skips_entries_mutation_but_still_dispatches_invalidators(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for i in range(5):
                (root / f"f{i}.py").write_text(f"v = {i}\n", encoding="utf-8")

            # 刻意将 max_entries 设小，触发 _scan_truncated=True 熔断
            idx = ProjectFileIndex(root, enable_watcher=False, max_entries=2, debounce_s=0.05)
            try:
                idx.warm_sync()
                snap = idx.stats()
                self.assertTrue(snap["truncated"])
                self.assertEqual(snap["file_count"], 0)
                self.assertEqual(snap["dir_count"], 0)

                received: list[list[str]] = []
                idx.add_invalidator(lambda paths: received.append(list(paths)))

                (root / "new_file.py").write_text("z = 9\n", encoding="utf-8")
                with mock.patch.object(idx, "_inspect_path", side_effect=AssertionError("不应在截断态调用 _inspect_path")):
                    idx._handle_watch_batch([(1, str(root / "new_file.py"))])

                self.assertEqual(received, [["new_file.py"]])
                self.assertEqual(len(idx._entries), 0)
            finally:
                idx.stop()


class TestWave2SymbolIndexP27(unittest.TestCase):
    """验证 P2-7：SymbolIndex 目录前缀精确驱逐 + Tree-sitter Go type_spec 提取。"""

    def test_invalidate_dir_prefix_evicts_subtree_without_hitting_sibling_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "sub").mkdir(parents=True)
            (root / "src2").mkdir(parents=True)
            (root / "src" / "a.py").write_text("def alpha():\n    return 1\n", encoding="utf-8")
            (root / "src" / "sub" / "b.py").write_text("def beta():\n    return 2\n", encoding="utf-8")
            (root / "src2" / "c.py").write_text("def gamma():\n    return 3\n", encoding="utf-8")

            sym = SymbolIndex()
            sym.get_file_symbols(root, "src/a.py")
            sym.get_file_symbols(root, "src/sub/b.py")
            sym.get_file_symbols(root, "src2/c.py")
            self.assertEqual(sym.stats()["cached_files"], 3)

            evicted = sym.invalidate(root, ["src"])
            self.assertEqual(evicted, 2)
            self.assertEqual(sym.stats()["cached_files"], 1)

            # src2/c.py 应仍命中缓存（hits 增加）
            hits_before = sym.stats()["hits"]
            recs, _ = sym.get_file_symbols(root, "src2/c.py")
            self.assertEqual(sym.stats()["hits"], hits_before + 1)
            self.assertTrue(any(r.name == "gamma" for r in recs))

            # src/a.py 已被驱逐（misses 增加）
            misses_before = sym.stats()["misses"]
            sym.get_file_symbols(root, "src/a.py")
            self.assertEqual(sym.stats()["misses"], misses_before + 1)

    def test_symbol_index_extracts_go_type_spec_struct_and_interface(self) -> None:
        src = (
            "package demo\n"
            "\n"
            "type Foo struct {\n"
            "    Name string\n"
            "}\n"
            "\n"
            "type Bar interface {\n"
            "    Run() error\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "demo.go").write_text(src, encoding="utf-8")
            sym = SymbolIndex()
            records, _engine = sym.get_file_symbols(root, "demo.go")

        by_name = {r.name: r for r in records}
        self.assertIn("Foo", by_name)
        self.assertIn("Bar", by_name)
        self.assertEqual(by_name["Foo"].kind, "struct")
        self.assertEqual(by_name["Bar"].kind, "interface")
        self.assertEqual(by_name["Foo"].start_line, 3)
        self.assertEqual(by_name["Bar"].start_line, 7)


if __name__ == "__main__":
    unittest.main()
