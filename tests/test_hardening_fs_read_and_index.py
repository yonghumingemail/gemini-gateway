"""定向回归测试：fs_read 检索/冷启动与 v3_index 守护层并发硬化。"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import fs_read
from v3_index.daemon import IndexDaemon, _normalize_project_key
from v3_index.file_index import FileEntry, IndexState, ProjectFileIndex
from v3_index.symbol_index import (
    PARSER_VER,
    SymbolIndex,
    _sanitize_persisted_signature,
)
from v3_state.db import StateDB


class TestFsReadHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ggw_h_fs_")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # M3-P1-03: _trim_batch_search_item 计入 content/context_before/context_after 并安全裁剪
    def test_trim_batch_search_item_accounts_for_content_and_context(self) -> None:
        res = {
            "ok": True,
            "kind": "content",
            "matches": [
                {
                    "path": "a.py",
                    "line": 10,
                    "text": "def foo():",
                    "content": "X" * 300,
                    "context_before": ["B" * 80],
                    "context_after": ["A" * 80],
                },
                {
                    "path": "b.py",
                    "line": 20,
                    "text": "def bar():",
                    "content": "Y" * 300,
                },
            ],
            "count": 2,
            "truncated": False,
        }
        trimmed, used = fs_read._trim_batch_search_item(res, quota=120)
        self.assertTrue(trimmed["truncated"])
        self.assertEqual(trimmed["count"], 1)
        self.assertLessEqual(used, 120)
        first = trimmed["matches"][0]
        self.assertNotIn("context_before", first)
        self.assertNotIn("context_after", first)
        self.assertLessEqual(
            len(first["path"]) + len(first["text"]) + len(first["content"]) + 32,
            120,
        )

    # M3-P1-04: _search_files_batch 超时不阻塞 + list_files 透传 deadline/cancel_event
    def test_batch_search_timeout_does_not_block_on_hung_worker(self) -> None:
        blocker = threading.Event()

        def _slow_single(*_args, **_kwargs):
            blocker.wait(timeout=5.0)
            return {"ok": True, "matches": [], "count": 0, "truncated": False}

        t0 = time.monotonic()
        try:
            with (
                mock.patch.object(fs_read, "_BATCH_SEARCH_TIMEOUT_S", 0.15),
                mock.patch.object(fs_read, "_search_files_single", side_effect=_slow_single),
            ):
                out = fs_read._search_files_batch(
                    self.root,
                    [{"pattern": "a"}, {"pattern": "b"}],
                )
        finally:
            blocker.set()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.5, f"超时路径不应被卡死线程阻塞，耗时={elapsed:.2f}s")
        self.assertFalse(out["ok"])
        self.assertEqual(out.get("error_code"), "BATCH_TIMEOUT")
        self.assertTrue(all(r.get("error_code") == "BATCH_TIMEOUT" for r in out["results"]))

    def test_list_files_propagates_cancel_event_and_deadline(self) -> None:
        for i in range(10):
            (self.root / f"f_{i}.py").write_text("x = 1\n", encoding="utf-8")
        cancel_ev = threading.Event()
        cancel_ev.set()
        res_name = fs_read.list_files(
            self.root,
            sort_by="name",
            cancel_event=cancel_ev,
            deadline=time.monotonic() + 10.0,
        )
        self.assertTrue(res_name["ok"])
        self.assertEqual(res_name["count"], 0)
        self.assertTrue(res_name["truncated"])
        self.assertTrue(res_name.get("timed_out"))

        res_mtime = fs_read.list_files(
            self.root,
            sort_by="mtime",
            cancel_event=cancel_ev,
            deadline=time.monotonic() + 10.0,
        )
        self.assertTrue(res_mtime["ok"])
        self.assertEqual(res_mtime["count"], 0)
        self.assertTrue(res_mtime["truncated"])
        self.assertTrue(res_mtime.get("timed_out"))

    # M3-P1-05: _read_file_streaming 严格按 \n 拆行并仅剥离行尾 \r，与 b"\n" 偏移 1:1 对齐
    def test_read_file_streaming_line_alignment_with_cr_and_unicode_line_sep(self) -> None:
        target = self.root / "weird_lines.txt"
        raw = (
            "line1_cr\rmid\r\n"
            "line2_u2028\u2028mid\n"
            "line3_ff\x0cmid\r\n"
            "line4_last_no_nl"
        ).encode("utf-8")
        target.write_bytes(raw)
        fs_read.reset_large_file_index_cache()
        st = target.stat()
        res = fs_read._read_file_streaming(
            target,
            "weird_lines.txt",
            file_size=st.st_size,
            mtime_ns=st.st_mtime_ns,
            start_line=1,
            end_line=10,
            with_line_numbers=False,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_lines"], 4)
        self.assertEqual(res["start_line"], 1)
        self.assertEqual(res["end_line"], 4)
        lines = res["content"].split("\n")
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0], "line1_cr\rmid")
        self.assertEqual(lines[1], "line2_u2028\u2028mid")
        self.assertEqual(lines[2], "line3_ff\x0cmid")
        self.assertEqual(lines[3], "line4_last_no_nl")

        # 验证分页读第 3–4 行仍精确对齐
        res_p2 = fs_read._read_file_streaming(
            target,
            "weird_lines.txt",
            file_size=st.st_size,
            mtime_ns=st.st_mtime_ns,
            start_line=3,
            end_line=4,
            with_line_numbers=False,
        )
        self.assertTrue(res_p2["ok"])
        self.assertEqual(res_p2["start_line"], 3)
        self.assertEqual(res_p2["end_line"], 4)
        self.assertEqual(res_p2["content"].split("\n"), ["line3_ff\x0cmid", "line4_last_no_nl"])

    # M3-P1-07: _list_git_authoritative_files 超时由 Timer 强杀子进程并放行回退
    def test_list_git_authoritative_files_kills_hung_proc_and_returns_none_fallback(self) -> None:
        real_popen = subprocess.Popen

        def _fake_popen(*_args, **kwargs):
            return real_popen(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=kwargs.get("cwd"),
            )

        t0 = time.monotonic()
        with (
            mock.patch("v3_index.git_engine._check_local_git_root", return_value=None),
            mock.patch.object(fs_read.subprocess, "Popen", side_effect=_fake_popen),
        ):
            paths, truncated, timed_out = fs_read._list_git_authoritative_files(
                self.root,
                deadline=time.monotonic() + 0.15,
            )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.0)
        self.assertIsNone(paths)
        self.assertFalse(truncated)
        self.assertTrue(timed_out)

    # M3-P1-09: workspace_snapshot 在 is_git_repo 且 tree_ready=True 时跳过 depth<=6 全仓 _walk_entries
    def test_workspace_snapshot_skips_full_walk_when_git_tree_ready(self) -> None:
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")

        fake_git_status = {"ok": True, "branch": "main", "status": "", "recent_log": ""}
        with (
            mock.patch("v3_index.git_engine._check_local_git_root", return_value=None),
            mock.patch("v3_index.git_engine.get_git_status_fast", return_value=fake_git_status),
            mock.patch.object(
                fs_read,
                "_list_git_authoritative_files",
                return_value=(["src/app.py"], False, False),
            ),
            mock.patch.object(
                fs_read,
                "_collect_git_hot_files",
                return_value=(["src/app.py"], False),
            ) as mock_hot,
            mock.patch.object(
                fs_read,
                "_walk_entries",
                side_effect=AssertionError("不应在 is_git_repo 且 tree_ready=True 时执行全仓 _walk_entries"),
            ),
        ):
            snap = fs_read.workspace_snapshot(self.root, use_cache=False)

        self.assertTrue(snap["ok"])
        self.assertEqual(snap["tree_engine"], "git_ls_files")
        mock_hot.assert_called_once()
        self.assertIn("src/app.py", snap["hot_files"])


class TestV3IndexHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ggw_h_idx_")
        self.root = Path(self._tmp.name)
        self.proj = self.root / "proj"
        self.proj.mkdir()
        self.db_path = self.root / "state.db"
        self.db = StateDB(db_path=self.db_path, idle_checkpoint_s=0.0)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    # M5-P1-05: snapshot_entries_values + run_symbol_backfill_once 安全遍历
    def test_snapshot_entries_values_and_backfill_safe_iteration(self) -> None:
        (self.proj / "a.py").write_text("def alpha():\n    return 1\n", encoding="utf-8")
        (self.proj / "b.py").write_text("def beta():\n    return 2\n", encoding="utf-8")

        daemon = IndexDaemon(enable_watcher=False)
        sym_idx = SymbolIndex(state_db=self.db)
        try:
            idx = daemon.get_index(self.proj, create=True)
            assert idx is not None
            idx.warm_sync()
            snap = idx.snapshot_entries_values()
            self.assertIsNotNone(snap)
            assert snap is not None
            self.assertIsInstance(snap, list)
            # 修改 _entries 不影响已取出的快照列表
            (self.proj / "c.py").write_text("def gamma():\n    return 3\n", encoding="utf-8")
            idx.notify_local_write(["c.py"])
            self.assertEqual(len([e for e in snap if e.rel_path == "c.py"]), 0)

            daemon.configure_symbol_backfill(
                state_db=self.db,
                symbol_index=sym_idx,
                batch_size=10,
                yield_s=0.0,
            )
            with mock.patch.object(
                idx, "snapshot_entries_values", wraps=idx.snapshot_entries_values
            ) as spy_snap:
                res = daemon.run_symbol_backfill_once(self.proj)
            self.assertTrue(res["ok"])
            self.assertGreaterEqual(res["files"], 3)
            spy_snap.assert_called_once()
        finally:
            daemon.shutdown()

    # M5-P1-06: _handle_watch_batch 并发 write_seq 校验 & _scanning=True 按实测态分类
    def test_handle_watch_batch_write_seq_prevents_stale_overwrite(self) -> None:
        target = self.proj / "race.py"
        target.write_text("v1\n", encoding="utf-8")
        idx = ProjectFileIndex(self.proj, enable_watcher=False)
        idx.warm_sync()

        orig_inspect = idx._inspect_path
        injected = {"done": False}

        def _racy_inspect(rel: str):
            stale_entry = orig_inspect(rel)
            if not injected["done"] and rel == "race.py":
                injected["done"] = True
                target.write_text("v2_longer_content_from_local_write\n", encoding="utf-8")
                idx.notify_local_write(["race.py"])
                # 模拟锁外拿到旧态 None（仿佛曾短暂删除）
                return None
            return stale_entry

        with mock.patch.object(idx, "_inspect_path", side_effect=_racy_inspect):
            idx._handle_watch_batch([("deleted", str(target))])

        entries = idx.get_ready_entries_ref()
        self.assertIsNotNone(entries)
        assert entries is not None
        self.assertIn("race.py", entries)
        self.assertEqual(entries["race.py"].size, target.stat().st_size)

    def test_handle_watch_batch_scanning_classifies_by_inspected_state(self) -> None:
        live = self.proj / "live.py"
        live.write_text("alive = True\n", encoding="utf-8")
        gone = self.proj / "gone.py"
        idx = ProjectFileIndex(self.proj, enable_watcher=False)
        idx.warm_sync()

        with idx._lock:
            idx._scanning = True
            idx._pending_deletes.clear()
            idx._pending_updates.clear()

        # 同批先 added 后 deleted，但磁盘上 live.py 实际存活；gone.py 实际不存在
        idx._handle_watch_batch(
            [
                ("added", str(live)),
                ("deleted", str(live)),
                ("added", str(gone)),
            ]
        )

        with idx._lock:
            self.assertIn("live.py", idx._pending_updates)
            self.assertNotIn("live.py", idx._pending_deletes)
            self.assertIn("gone.py", idx._pending_deletes)
            self.assertNotIn("gone.py", idx._pending_updates)
            idx._scanning = False

    # M5-P1-07: invalidate & persist_file_symbols 清理 SQLite 幽灵符号 + 大小写不敏感 FS 去重
    def test_invalidate_and_persist_clean_sqlite_ghost_symbols(self) -> None:
        f1 = self.proj / "ghost1.py"
        f2 = self.proj / "ghost2.py"
        f3 = self.proj / "keep.py"
        f1.write_text("def ghost_one():\n    return 1\n", encoding="utf-8")
        f2.write_text("def ghost_two():\n    return 2\n", encoding="utf-8")
        f3.write_text("def keep_me():\n    return 3\n", encoding="utf-8")

        sym_idx = SymbolIndex(state_db=self.db)
        sym_idx.persist_file_symbols(
            self.proj, ["ghost1.py", "ghost2.py", "keep.py"], wait=True
        )
        # 清空内存缓存，验证 invalidate 在 _cache 为空时仍清理 SQLite 幽灵符号
        sym_idx.clear()

        f1.unlink()
        sym_idx.invalidate(self.proj, ["ghost1.py", "keep.py"])
        self.db.delete_project_symbols("__barrier__", rel_paths=["__noop__"], wait=True)

        self.assertEqual(sym_idx.find_symbols(self.proj, "ghost_one"), [])
        self.assertEqual(len(sym_idx.find_symbols(self.proj, "keep_me")), 1)

        f2.unlink()
        sym_idx.persist_file_symbols(self.proj, ["ghost2.py"], wait=True)
        self.db.delete_project_symbols("__barrier__", rel_paths=["__noop__"], wait=True)
        self.assertEqual(sym_idx.find_symbols(self.proj, "ghost_two"), [])

    def test_find_symbols_case_insensitive_fs_dedup(self) -> None:
        real_file = self.proj / "case_target.py"
        real_file.write_text("def unique_case_sym():\n    return 42\n", encoding="utf-8")
        st = real_file.stat()
        project_key, _ = _normalize_project_key(self.proj)

        # 同时写入正确大小写与错误大小写两条记录（模拟大小写重命名残留）
        self.db.upsert_file_symbols_batch(
            project_key,
            [
                {
                    "rel_path": "Case_Target.py",
                    "mtime_ns": st.st_mtime_ns,
                    "size": st.st_size,
                    "parser_ver": PARSER_VER,
                    "truncated": 0,
                    "updated_at": time.time(),
                    "symbols": [
                        {
                            "name": "unique_case_sym",
                            "name_norm": "unique_case_sym",
                            "qualified_name": "unique_case_sym",
                            "kind": "func",
                            "start_line": 1,
                            "end_line": 2,
                            "signature_redacted": "",
                        }
                    ],
                },
                {
                    "rel_path": "case_target.py",
                    "mtime_ns": st.st_mtime_ns,
                    "size": st.st_size,
                    "parser_ver": PARSER_VER,
                    "truncated": 0,
                    "updated_at": time.time(),
                    "symbols": [
                        {
                            "name": "unique_case_sym",
                            "name_norm": "unique_case_sym",
                            "qualified_name": "unique_case_sym",
                            "kind": "func",
                            "start_line": 1,
                            "end_line": 2,
                            "signature_redacted": "",
                        }
                    ],
                },
            ],
            wait=True,
        )
        sym_idx = SymbolIndex(state_db=self.db)
        if os.path.normcase("A") == "a":
            hits = sym_idx.find_symbols(self.proj, "unique_case_sym")
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["rel_path"], "case_target.py")
        else:
            # 大小写敏感 FS 上 Case_Target.py 应被标为 missing，而 case_target.py 为 fresh
            hits = sym_idx.find_symbols(self.proj, "unique_case_sym")
            by_rel = {h["rel_path"]: h for h in hits}
            self.assertEqual(by_rel["case_target.py"]["_freshness"], "fresh")

    # M5-P2-08: _sanitize_persisted_signature 先剥控制字符再脱敏
    def test_sanitize_persisted_signature_strips_control_chars_before_redacting(self) -> None:
        # 控制字符插在密钥前缀中，旧实现会绕过 redact_secrets 并在剥离后拼出明文密钥
        obfuscated = "def auth(k='sk-\x00live_1234567890abcdefghijklmnop'):"
        sanitized = _sanitize_persisted_signature(obfuscated, include_signature=True)
        self.assertNotIn("sk-live_1234567890", sanitized)
        self.assertNotIn("\x00", sanitized)


if __name__ == "__main__":
    unittest.main()
