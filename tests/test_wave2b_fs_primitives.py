"""Wave 2B-2 & 2B-3 单元测试：FS 单句柄读写管线、mmap 稀疏缓存、SQLite WAL 备份与 2 个复合原语。"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import fs_backup
import fs_read
import fs_write
from v3_index.symbol_index import SymbolIndex


class TestWave2bFsPrimitives(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. <= 1MB 单句柄单次读取：二进制探测 + SHA-256 + UTF-8 解码一次完成
    # ------------------------------------------------------------------
    def test_small_file_single_handle_read_and_binary_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            target = proj / "small.py"
            body = "alpha = 1\nbeta = 2\ngamma = 3\n"
            target.write_bytes(b"\xef\xbb\xbf" + body.encode("utf-8"))

            real_open = Path.open
            py_open_count = 0

            def _counting_open(self_path: Path, *args, **kwargs):
                nonlocal py_open_count
                if os.path.normcase(os.path.realpath(str(self_path))) == os.path.normcase(
                    os.path.realpath(str(target))
                ):
                    py_open_count += 1
                return real_open(self_path, *args, **kwargs)

            with (
                mock.patch.object(fs_read, "_gw_core", None),
                mock.patch.object(fs_read, "_hot_file_cache_get", return_value=None),
                mock.patch.object(Path, "open", _counting_open),
                mock.patch.object(fs_read, "_is_binary", side_effect=AssertionError("<=1MB 不应重复调用 _is_binary")),
                mock.patch.object(
                    fs_read,
                    "_compute_content_hash",
                    side_effect=AssertionError("<=1MB 不应重复调用 _compute_content_hash"),
                ),
            ):
                res = fs_read.read_file(proj, "small.py", start_line=1, end_line=3)

            self.assertTrue(res["ok"], res)
            self.assertEqual(py_open_count, 1)
            self.assertEqual(res["total_lines"], 3)
            self.assertIn("1| alpha = 1", res["content"])
            expected_hash = hashlib.sha256(b"\xef\xbb\xbf" + body.encode("utf-8")).hexdigest()[:12]
            self.assertEqual(res["content_hash"], expected_hash)

            # 二进制文件单次读即拦截
            bin_file = proj / "data.bin"
            bin_file.write_bytes(b"PNG\x00\x01\x02binary")
            res_bin = fs_read.read_file(proj, "data.bin")
            self.assertFalse(res_bin["ok"])
            self.assertIn("二进制", res_bin["error"])

    # ------------------------------------------------------------------
    # 2. > 1MB 大文件 mmap + 稀疏 256 行偏移与内容哈希 LRU 缓存 + Windows 句柄释放
    # ------------------------------------------------------------------
    def test_large_file_mmap_sparse_cache_paging_and_windows_handle_release(self) -> None:
        fs_read.reset_large_file_index_cache()
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            big = proj / "huge.log"
            # 超过 1MB（约 1.15MB）且超过 600 行，覆盖 256 / 512 稀疏锚点
            lines = [f"line_{i:04d} " + ("x" * 1800) for i in range(1, 651)]
            raw_bytes = ("\n".join(lines) + "\n").encode("utf-8")
            self.assertGreater(len(raw_bytes), fs_read._STREAM_READ_THRESHOLD_BYTES)
            big.write_bytes(raw_bytes)
            expected_hash = hashlib.sha256(raw_bytes).hexdigest()[:12]

            # 首次分页建立稀疏 256 行索引与内容哈希缓存
            with mock.patch.object(
                fs_read, "_scan_mmap_line_offsets", wraps=fs_read._scan_mmap_line_offsets
            ) as spy_scan:
                p1 = fs_read.read_file(proj, "huge.log", start_line=1, end_line=10)
                self.assertTrue(p1["ok"], p1)
                self.assertEqual(p1["total_lines"], 650)
                self.assertEqual(p1["content_hash"], expected_hash)
                self.assertIn("1| line_0001 ", p1["content"])
                self.assertEqual(spy_scan.call_count, 1)

                # 跨 256 与 512 稀疏锚点连续分页：直接命中缓存，不再重扫全文
                p2 = fs_read.read_file(proj, "huge.log", start_line=257, end_line=260)
                self.assertTrue(p2["ok"], p2)
                self.assertEqual(p2["content_hash"], expected_hash)
                self.assertIn("257| line_0257 ", p2["content"])
                self.assertIn("260| line_0260 ", p2["content"])

                p3 = fs_read.read_file(proj, "huge.log", start_line=648, end_line=650)
                self.assertTrue(p3["ok"], p3)
                self.assertFalse(p3["lines_truncated"])
                self.assertIn("650| line_0650 ", p3["content"])
                self.assertEqual(spy_scan.call_count, 1)

            # 验证 Windows 句柄与 mmap 已可靠关闭：可立即覆写与删除而不报 WinError 32
            big.write_bytes(raw_bytes + b"line_0651 tail\n")
            p4 = fs_read.read_file(proj, "huge.log", start_line=651, end_line=651)
            self.assertTrue(p4["ok"], p4)
            self.assertEqual(p4["total_lines"], 651)
            self.assertIn("651| line_0651 tail", p4["content"])
            big.unlink()
            self.assertFalse(big.exists())

    # ------------------------------------------------------------------
    # 3. read_files 并行化 + outline_only=True（顶层 / 单项 / 混合）
    # ------------------------------------------------------------------
    def test_read_files_parallel_order_and_outline_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            for i in range(4):
                (proj / f"mod_{i}.py").write_text(
                    f"class Worker{i}:\n"
                    f"    def run_{i}(self):\n"
                    f"        return {i}\n\n"
                    f"def helper_{i}(x):\n"
                    f"    return x + {i}\n",
                    encoding="utf-8",
                )

            # 验证并行读取保持原顺序且确实使用多线程并发
            active = 0
            peak = 0
            lock = threading.Lock()
            real_read_file = fs_read.read_file

            def _slow_read(*args, **kwargs):
                nonlocal active, peak
                with lock:
                    active += 1
                    peak = max(peak, active)
                try:
                    time.sleep(0.03)
                    return real_read_file(*args, **kwargs)
                finally:
                    with lock:
                        active -= 1

            with mock.patch.object(fs_read, "read_file", side_effect=_slow_read):
                res = fs_read.read_files(
                    proj,
                    [{"path": f"mod_{i}.py"} for i in range(4)],
                )
            self.assertTrue(res["ok"], res)
            self.assertEqual([f["path"] for f in res["files"]], [f"mod_{i}.py" for i in range(4)])
            self.assertGreaterEqual(peak, 2, "read_files 应并发读取多文件")

            # 顶层 outline_only=True（复用 SymbolIndex）
            sym_idx = SymbolIndex()
            out_all = fs_read.read_files(
                proj,
                [{"path": f"mod_{i}.py"} for i in range(4)],
                outline_only=True,
                symbol_index=sym_idx,
            )
            self.assertTrue(out_all["ok"], out_all)
            self.assertEqual(out_all["ok_count"], 4)
            for i, entry in enumerate(out_all["files"]):
                self.assertTrue(entry["ok"], entry)
                self.assertTrue(entry.get("outline_only"))
                self.assertNotIn("content", entry)
                names = [s["name"] for s in entry["symbols"]]
                self.assertTrue(any(f"Worker{i}" in n for n in names), names)
                self.assertTrue(any(f"helper_{i}" in n for n in names), names)

            # 混合模式：单项 outline_only=True 与正文读取共存（无 SymbolIndex 回退 outline_file）
            mixed = fs_read.read_files(
                proj,
                [
                    {"path": "mod_0.py", "outline_only": True},
                    {"path": "mod_1.py", "start_line": 1, "end_line": 3},
                ],
            )
            self.assertTrue(mixed["ok"], mixed)
            self.assertTrue(mixed["files"][0].get("outline_only"))
            self.assertIn("symbols", mixed["files"][0])
            self.assertNotIn("outline_only", mixed["files"][1])
            self.assertIn("1| class Worker1:", mixed["files"][1]["content"])

    # ------------------------------------------------------------------
    # 4. search_files(expand_symbol=True) 外层符号对齐、去重与预算保护
    # ------------------------------------------------------------------
    def test_search_files_expand_symbol_alignment_dedup_and_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            src = proj / "service.py"
            src.write_text(
                "class OrderService:\n"
                "    def calculate_total(self, items):\n"
                "        MAGIC_TOKEN = 42\n"
                "        bonus = MAGIC_TOKEN * 2\n"
                "        return sum(items) + bonus\n\n"
                "def standalone_helper():\n"
                "    return 'MAGIC_TOKEN'\n",
                encoding="utf-8",
            )

            sym_idx = SymbolIndex()
            res = fs_read.search_files(
                proj,
                "MAGIC_TOKEN",
                expand_symbol=True,
                symbol_index=sym_idx,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["count"], 3)

            m0, m1, m2 = res["matches"]
            # 第 1 条命中在 OrderService.calculate_total 内 -> 展开完整方法边界
            self.assertIn("enclosing_symbol", m0)
            self.assertIn("calculate_total", m0["enclosing_symbol"]["name"])
            self.assertEqual(m0["enclosing_symbol"]["start_line"], 2)
            self.assertEqual(m0["enclosing_symbol"]["end_line"], 5)
            self.assertIn("2|     def calculate_total(self, items):", m0["symbol_code"])
            self.assertIn("5|         return sum(items) + bonus", m0["symbol_code"])

            # 第 2 条命中在同一方法内 -> 去重不重复附带 symbol_code
            self.assertIn("enclosing_symbol", m1)
            self.assertTrue(m1.get("symbol_deduplicated"))
            self.assertNotIn("symbol_code", m1)

            # 第 3 条命中在 standalone_helper 内 -> 独立展开
            self.assertEqual(m2["enclosing_symbol"]["name"], "standalone_helper")
            self.assertIn("7| def standalone_helper():", m2["symbol_code"])

            # 无 SymbolIndex 回退 outline_file 且受 max_total_chars 预算保护
            res_capped = fs_read.search_files(
                proj,
                "MAGIC_TOKEN",
                expand_symbol=True,
                max_total_chars=150,
            )
            self.assertTrue(res_capped["ok"], res_capped)
            self.assertTrue(res_capped["truncated"])
            self.assertLessEqual(res_capped["count"], 2)

    # ------------------------------------------------------------------
    # 5. FileSnapshot 消除 edit_file 重复读盘 + batch_edit 批量审计 + Diff 首尾裁剪
    # ------------------------------------------------------------------
    def test_file_snapshot_single_read_and_trimmed_unified_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            f = proj / "app.py"
            f.write_text("x = 1\ny = 2\nz = 3\n", encoding="utf-8")

            real_read_bytes = Path.read_bytes
            read_count = 0

            def _counting_read_bytes(self_path: Path) -> bytes:
                nonlocal read_count
                if os.path.normcase(os.path.realpath(str(self_path))) == os.path.normcase(
                    os.path.realpath(str(f))
                ):
                    read_count += 1
                return real_read_bytes(self_path)

            with mock.patch.object(Path, "read_bytes", _counting_read_bytes):
                res = fs_write.edit_file(
                    proj,
                    "app.py",
                    old_text="y = 2",
                    new_text="y = 200",
                    data_dir=data_dir,
                )
            self.assertTrue(res["ok"], res)
            self.assertEqual(read_count, 1, "edit_file 持锁期应通过 FileSnapshot 仅读盘 1 次")

            # batch_edit 合并审计日志为单次写入
            for i in range(3):
                (proj / f"b_{i}.py").write_text(f"V = {i}\n", encoding="utf-8")
            with mock.patch.object(
                fs_write, "_record_write_audit_batch", wraps=fs_write._record_write_audit_batch
            ) as spy_audit:
                br = fs_write.batch_edit(
                    proj,
                    [{"path": f"b_{i}.py", "old_text": f"V = {i}", "new_text": f"V = {i + 1}"} for i in range(3)],
                    data_dir=data_dir,
                )
            self.assertTrue(br["ok"], br)
            self.assertEqual(spy_audit.call_count, 1)
            audit_lines = (data_dir / "write_audit.log").read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(audit_lines), 4)

        # _make_unified_diff 首尾公共行裁剪与原生 difflib.unified_diff 逐字符一致
        base_lines = [f"line {i}" for i in range(1, 2001)]
        cases = [
            # 中间单行修改
            (base_lines, base_lines[:999] + ["LINE_1000_MODIFIED"] + base_lines[1000:]),
            # 中间插入两行
            (base_lines, base_lines[:500] + ["NEW_A", "NEW_B"] + base_lines[500:]),
            # 中间删除一行
            (base_lines, base_lines[:1500] + base_lines[1501:]),
            # 首行修改
            (base_lines, ["HEAD_MOD"] + base_lines[1:]),
            # 尾行修改
            (base_lines, base_lines[:-1] + ["TAIL_MOD"]),
            # 无改动
            (base_lines, list(base_lines)),
        ]
        for old_l, new_l in cases:
            old_s = "\n".join(old_l)
            new_s = "\n".join(new_l)
            got = fs_write._make_unified_diff("big.txt", old_s, new_s, max_chars=20000)
            expected = "\n".join(
                difflib.unified_diff(
                    old_l,
                    new_l,
                    fromfile="a/big.txt",
                    tofile="b/big.txt",
                    n=3,
                    lineterm="",
                )
            )
            self.assertEqual(got, expected)

    # ------------------------------------------------------------------
    # 6. backups.sqlite3 位置红线、WAL 模式、SHA-256 去重、历史 index.json 惰性导入与恢复
    # ------------------------------------------------------------------
    def test_sqlite_wal_backup_location_dedup_and_legacy_import(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            # 1) 构造历史 backups/index.json 与快照文件，验证首次访问惰性导入
            legacy_dir = data_dir / "backups"
            legacy_dir.mkdir()
            legacy_bid = "20260101_120000_000001_ab12__legacy.txt"
            legacy_content = b"legacy original content\n"
            (legacy_dir / legacy_bid).write_bytes(legacy_content)
            (legacy_dir / "index.json").write_text(
                json.dumps(
                    [
                        {
                            "id": legacy_bid,
                            "at": "2026-01-01 12:00:00",
                            "action": "edit_file",
                            "project_root": str(proj),
                            "rel_path": "legacy.txt",
                            "bytes": len(legacy_content),
                        }
                    ],
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            legacy_target = proj / "legacy.txt"
            legacy_target.write_text("modified after legacy\n", encoding="utf-8")

            listed = fs_backup.list_backups(data_dir, limit=10)
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["id"], legacy_bid)

            # 硬红线：backups.sqlite3 必须在 data_dir/backups.sqlite3，绝不在 data_dir/backups/
            db_file = data_dir / "backups.sqlite3"
            self.assertTrue(db_file.is_file())
            self.assertFalse((legacy_dir / "backups.sqlite3").exists())

            # 恢复历史导入的备份
            restored = fs_backup.restore_backup(data_dir, legacy_bid, expected_root=proj)
            self.assertTrue(restored["ok"], restored)
            self.assertEqual(legacy_target.read_bytes(), legacy_content)

            # 2) 验证 SHA-256 去重：同一内容多次备份，backup_blobs 表仅存 1 份
            dup_a = proj / "dup_a.txt"
            dup_b = proj / "dup_b.txt"
            same_payload = b"identical content for sha256 dedup\n"
            dup_a.write_bytes(same_payload)
            dup_b.write_bytes(same_payload)

            bid_a = fs_backup._backup_existing(dup_a, proj, data_dir, action="edit_file")
            bid_b = fs_backup._backup_existing(dup_b, proj, data_dir, action="edit_file")
            self.assertTrue(bid_a and bid_b)
            self.assertNotEqual(bid_a, bid_b)

            same_sha = hashlib.sha256(same_payload).hexdigest()
            conn = sqlite3.connect(str(db_file))
            try:
                mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
                self.assertEqual(mode, "wal")
                blob_cnt = int(
                    conn.execute("SELECT COUNT(*) FROM backup_blobs WHERE sha256 = ?", (same_sha,)).fetchone()[0]
                )
                rec_cnt = int(
                    conn.execute("SELECT COUNT(*) FROM backups WHERE blob_sha256 = ?", (same_sha,)).fetchone()[0]
                )
                self.assertEqual(blob_cnt, 1, "相同内容应按 SHA-256 去重仅存 1 份 blob")
                self.assertEqual(rec_cnt, 2, "两条独立备份记录应共享同一 blob_sha256")
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # 7. W3-1: outline_file 复用 SymbolIndex（热命中零 open、二进制拒绝、.py method->func、end_line 省略、>1MB 流式保留）
    # ------------------------------------------------------------------
    def test_outline_file_symbol_index_cache_hit_mapping_and_binary_reject(self) -> None:
        from v3_index.symbol_index import SymbolIndex, SymbolRecord

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            proj.mkdir()

            py_file = proj / "mod.py"
            py_file.write_text(
                "class Greeter:\n"
                "    def hello(self, name: str) -> str:\n"
                "        return f'hi {name}'\n"
                "\n"
                "def top_fn() -> int:\n"
                "    return 42\n",
                encoding="utf-8",
            )
            bin_file = proj / "data.bin"
            bin_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")

            sym_idx = SymbolIndex()

            # 1) 首次冷命中 + .py method->func 映射与 end_line 校验
            out1 = fs_read.outline_file(proj, "mod.py", symbol_index=sym_idx)
            self.assertTrue(out1["ok"], out1)
            by_name = {s["name"]: s for s in out1["symbols"]}
            self.assertIn("Greeter.hello", by_name)
            self.assertEqual(by_name["Greeter.hello"]["kind"], "func")
            self.assertGreaterEqual(by_name["Greeter.hello"]["end_line"], by_name["Greeter.hello"]["line"])

            # 2) 热命中：严禁再次 open() / read_bytes()
            with (
                mock.patch.object(Path, "open", side_effect=AssertionError("热命中不应触发 open()")),
                mock.patch.object(Path, "read_bytes", side_effect=AssertionError("热命中不应触发 read_bytes()")),
            ):
                out2 = fs_read.outline_file(proj, "mod.py", symbol_index=sym_idx)
            self.assertTrue(out2["ok"], out2)
            self.assertEqual(out2["symbols"], out1["symbols"])

            # 3) 二进制文件拒绝契约 + 热命中零额外 open()
            bin1 = fs_read.outline_file(proj, "data.bin", symbol_index=sym_idx)
            self.assertFalse(bin1["ok"])
            self.assertIn("二进制", bin1["error"])
            with (
                mock.patch.object(Path, "open", side_effect=AssertionError("二进制热命中不应触发 open()")),
                mock.patch.object(Path, "read_bytes", side_effect=AssertionError("二进制热命中不应触发 read_bytes()")),
            ):
                bin2 = fs_read.outline_file(proj, "data.bin", symbol_index=sym_idx)
            self.assertFalse(bin2["ok"])
            self.assertIn("二进制", bin2["error"])

            # 4) end_line == 0 时省略 end_line 键
            fake_rec = SymbolRecord(
                rel_path="mod.py",
                name="fn",
                qualified_name="fn",
                kind="func",
                start_line=5,
                end_line=0,
                signature="def fn():",
            )
            with mock.patch.object(
                sym_idx, "get_file_symbols_with_meta", return_value=([fake_rec], "regex_fallback", 10)
            ):
                out_no_end = fs_read.outline_file(proj, "mod.py", symbol_index=sym_idx)
            self.assertTrue(out_no_end["ok"])
            self.assertNotIn("end_line", out_no_end["symbols"][0])

            # 5) 超过 _MAX_OUTLINE_BYTES 严格保留原流式正则与“跳过完整 AST”notice
            with (
                mock.patch.object(fs_read, "_MAX_OUTLINE_BYTES", 32),
                mock.patch.object(
                    sym_idx,
                    "get_file_symbols_with_meta",
                    side_effect=AssertionError("超阈值大文件不应走 SymbolIndex"),
                ),
            ):
                out_big = fs_read.outline_file(proj, "mod.py", symbol_index=sym_idx)
            self.assertTrue(out_big["ok"], out_big)
            self.assertIn("跳过完整 AST", out_big.get("notice", ""))

    # ------------------------------------------------------------------
    # 8. H1-5: list_files(sort_by="mtime") 与 workspace_snapshot 堆筛选 Top-K + 3s 超时标记
    # ------------------------------------------------------------------
    def test_h1_5_mtime_topk_streaming_no_truncation_drop_and_timeout(self) -> None:
        import types

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            base_ts = 1_700_000_000.0

            # 1) list_files(sort_by="mtime"): 模拟超过旧 2000 scan_cap 的 2500 个文件，最新文件在末尾不丢失
            class _FakeEntry:
                def __init__(self, mtime: float, size: int = 10) -> None:
                    self._st = types.SimpleNamespace(st_mtime=mtime, st_size=size)

                def stat(self, *, follow_symlinks: bool = False):
                    return self._st

            synthetic_entries = [
                (proj / f"old_{i:04d}.txt", "file", _FakeEntry(base_ts + i))
                for i in range(2500)
            ]
            synthetic_entries.append((proj / "z_latest_1.txt", "file", _FakeEntry(base_ts + 90001)))
            synthetic_entries.append((proj / "z_latest_2.txt", "file", _FakeEntry(base_ts + 90002)))

            with mock.patch.object(fs_read, "_walk_entries", return_value=iter(synthetic_entries)):
                res = fs_read.list_files(proj, sort_by="mtime", max_entries=3)
            self.assertTrue(res["ok"], res)
            self.assertFalse(res["timed_out"])
            self.assertTrue(res["truncated"])
            self.assertEqual(
                [e["path"] for e in res["entries"]],
                ["z_latest_2.txt", "z_latest_1.txt", "old_2499.txt"],
            )

            # 2) list_files(sort_by="mtime"): 超出时间预算提前停止并返回已扫描 Top-K + timed_out=True
            ticks = iter([100.0, 100.5, 101.0, 104.0, 105.0])
            with (
                mock.patch.object(fs_read, "_walk_entries", return_value=iter(synthetic_entries)),
                mock.patch.object(fs_read.time, "monotonic", side_effect=lambda: next(ticks, 105.0)),
            ):
                res_to = fs_read.list_files(proj, sort_by="mtime", max_entries=2)
            self.assertTrue(res_to["ok"], res_to)
            self.assertTrue(res_to["timed_out"])
            self.assertTrue(res_to["truncated"])
            self.assertEqual(len(res_to["entries"]), 2)
            self.assertIn("timed_out=True", res_to["mtime_scope"])

            # 3) workspace_snapshot: 超过旧 500 上限的 520 个文件仍能命中末尾最新文件
            snap_entries = [
                (proj / f"f_{i:04d}.py", "file", _FakeEntry(base_ts + i))
                for i in range(520)
            ]
            snap_entries.append((proj / "zz_newest.py", "file", _FakeEntry(base_ts + 99999)))
            with (
                mock.patch.object(fs_read, "_walk_entries", return_value=iter(snap_entries)),
                mock.patch.object(
                    fs_read.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=1, stdout="", stderr=""),
                ),
            ):
                snap = fs_read.workspace_snapshot(proj)
            self.assertTrue(snap["ok"], snap)
            self.assertFalse(snap["timed_out"])
            self.assertFalse(snap["recent_files_truncated"])
            self.assertEqual(snap["recent_files"][0], "zz_newest.py")

            # 4) workspace_snapshot: 时间预算超时标记 timed_out=True
            snap_ticks = iter([200.0, 200.5, 204.5, 205.0])
            with (
                mock.patch.object(fs_read, "_walk_entries", return_value=iter(snap_entries)),
                mock.patch.object(fs_read.time, "monotonic", side_effect=lambda: next(snap_ticks, 205.0)),
                mock.patch.object(
                    fs_read.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=1, stdout="", stderr=""),
                ),
            ):
                snap_to = fs_read.workspace_snapshot(proj)
            self.assertTrue(snap_to["ok"], snap_to)
            self.assertTrue(snap_to["timed_out"])
            self.assertTrue(snap_to["recent_files_truncated"])

            # 5) 过滤无命中且时间预算到期时，list_files 与 workspace_snapshot 仍能正确触发 timed_out=True
            unmatched_entries = [
                (proj / f"asset_{i:04d}.unity", "file", _FakeEntry(base_ts + i))
                for i in range(20)
            ]
            nomatch_ticks = iter([300.0, 304.0, 305.0])
            with (
                mock.patch.object(fs_read, "_walk_entries", return_value=iter(unmatched_entries)),
                mock.patch.object(fs_read.time, "monotonic", side_effect=lambda: next(nomatch_ticks, 305.0)),
            ):
                res_nomatch = fs_read.list_files(proj, glob="*.nomatch", sort_by="mtime", max_entries=5)
            self.assertTrue(res_nomatch["ok"], res_nomatch)
            self.assertTrue(res_nomatch["timed_out"])
            self.assertTrue(res_nomatch["truncated"])
            self.assertEqual(res_nomatch["entries"], [])
            self.assertIn("timed_out=True", res_nomatch["mtime_scope"])

            snap_nomatch_ticks = iter([400.0, 404.0, 405.0])
            with (
                mock.patch.object(fs_read, "_walk_entries", return_value=iter(unmatched_entries)),
                mock.patch.object(fs_read.time, "monotonic", side_effect=lambda: next(snap_nomatch_ticks, 405.0)),
                mock.patch.object(
                    fs_read.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=1, stdout="", stderr=""),
                ),
            ):
                snap_nomatch = fs_read.workspace_snapshot(proj)
            self.assertTrue(snap_nomatch["ok"], snap_nomatch)
            self.assertTrue(snap_nomatch["timed_out"])
            self.assertTrue(snap_nomatch["recent_files_truncated"])

    def test_h2_write_file_three_guards(self) -> None:
        """H2-2: write_file 解除 500 行硬拒并落地 expected_hash / 防腰斩 / 512KB 三道守卫。"""
        import fs_common

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            data_dir = proj / "_gw_data"
            data_dir.mkdir(parents=True, exist_ok=True)

            # 1) >500 行文件：不传 expected_hash 拒写；错 hash 返回 HASH_MISMATCH；正确 hash 放行
            big_path = proj / "big.py"
            big_lines = "\n".join(f"x_{i} = {i}" for i in range(520)) + "\n"
            big_path.write_text(big_lines, encoding="utf-8")
            read_meta = fs_read.read_file(proj, "big.py", start_line=1, end_line=10)
            valid_hash = read_meta["content_hash"]

            new_big = "\n".join(f"y_{i} = {i}" for i in range(520)) + "\n"
            no_hash = fs_write.write_file(proj, "big.py", new_big, overwrite=True, data_dir=data_dir)
            self.assertFalse(no_hash["ok"])
            self.assertEqual(no_hash.get("error_code"), "EXPECTED_HASH_REQUIRED")
            self.assertIn("500", no_hash["error"])

            bad_hash = fs_write.write_file(
                proj, "big.py", new_big, overwrite=True, data_dir=data_dir, expected_hash="000000000000"
            )
            self.assertFalse(bad_hash["ok"])
            self.assertEqual(bad_hash.get("error_code"), "HASH_MISMATCH")

            ok_big = fs_write.write_file(
                proj, "big.py", new_big, overwrite=True, data_dir=data_dir, expected_hash=valid_hash
            )
            self.assertTrue(ok_big["ok"], ok_big)
            self.assertEqual(ok_big["lines"], 520)

            # 2) >200 行文件防腰斩守卫：新内容 <50% 默认拦截，传 allow_shrink=True 放行
            mid_path = proj / "mid.py"
            mid_path.write_text("\n".join(f"m_{i} = {i}" for i in range(250)) + "\n", encoding="utf-8")
            shrunk = "\n".join(f"s_{i} = {i}" for i in range(50)) + "\n"
            shrink_rej = fs_write.write_file(proj, "mid.py", shrunk, overwrite=True, data_dir=data_dir)
            self.assertFalse(shrink_rej["ok"])
            self.assertEqual(shrink_rej.get("error_code"), "SHRINK_GUARD_REJECTED")
            self.assertIn("allow_shrink", shrink_rej["error"])

            shrink_ok = fs_write.write_file(
                proj, "mid.py", shrunk, overwrite=True, data_dir=data_dir, allow_shrink=True
            )
            self.assertTrue(shrink_ok["ok"], shrink_ok)
            self.assertEqual(shrink_ok["lines"], 50)

            # 3) >512KB OOM 护栏保留
            too_big = "a" * (fs_common._MAX_WRITE_BYTES + 1)
            oom_rej = fs_write.write_file(proj, "huge.txt", too_big, overwrite=True, data_dir=data_dir)
            self.assertFalse(oom_rej["ok"])
            self.assertIn("上限", oom_rej["error"])

    def test_h2_batch_edit_diff_truncation_meta_and_limits(self) -> None:
        """H2-2: batch_edit 显式 diff_truncated/diff_omitted_files 元信息与温和上调批量上限。"""
        import fs_common

        self.assertEqual(fs_common._MAX_BATCH_FILES, 100)
        self.assertEqual(fs_common._MAX_BATCH_READ_FILES, 32)
        self.assertEqual(fs_common._MAX_BATCH_OUTLINE_FILES, 64)
        self.assertEqual(fs_read._MAX_BATCH_SEARCH_QUERIES, 16)

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            data_dir = proj / "_gw_data"
            data_dir.mkdir(parents=True, exist_ok=True)
            # 6 个各含大量改动的文件，总 diff 远超 6000 字符预算，触发 diff_truncated + diff_omitted_files
            specs: list[dict] = []
            for i in range(6):
                rel = f"f{i}.txt"
                old_body = "\n".join(f"OLD_{i}_{j:03d}_" + "x" * 60 for j in range(40)) + "\n"
                new_body = "\n".join(f"NEW_{i}_{j:03d}_" + "y" * 60 for j in range(40)) + "\n"
                (proj / rel).write_text(old_body, encoding="utf-8")
                specs.append({"path": rel, "old_text": old_body, "new_text": new_body})

            dry = fs_write.batch_edit(proj, specs, data_dir=data_dir, dry_run=True)
            self.assertTrue(dry["ok"], dry)
            self.assertTrue(dry["diff_truncated"])
            self.assertIsInstance(dry["diff_omitted_files"], list)
            self.assertGreater(len(dry["diff_omitted_files"]), 0)

            res = fs_write.batch_edit(proj, specs, data_dir=data_dir, dry_run=False)
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["diff_truncated"])
            self.assertGreater(len(res["diff_omitted_files"]), 0)

    def test_h2_pagination_and_exact_count(self) -> None:
        """H2-3: list_files/outline_file/git_diff/git_history 无损分页与 search_files(count) 精确计数。"""
        import subprocess
        import fs_git

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            # 1) list_files offset/next_offset
            for i in range(5):
                (proj / f"item_{i:02d}.py").write_text(f"v = {i}\n", encoding="utf-8")
            p1 = fs_read.list_files(proj, max_entries=2, offset=0)
            self.assertTrue(p1["ok"])
            self.assertTrue(p1["truncated"])
            self.assertEqual(p1["next_offset"], 2)
            p2 = fs_read.list_files(proj, max_entries=2, offset=p1["next_offset"])
            self.assertTrue(p2["ok"])
            self.assertTrue(p2["truncated"])
            self.assertEqual(p2["next_offset"], 4)
            p3 = fs_read.list_files(proj, max_entries=2, offset=p2["next_offset"])
            self.assertTrue(p3["ok"])
            self.assertFalse(p3["truncated"])
            self.assertIsNone(p3["next_offset"])
            all_paths = [e["path"] for p in (p1, p2, p3) for e in p["entries"]]
            self.assertEqual(len(all_paths), 5)
            self.assertEqual(len(set(all_paths)), 5)

            # 2) outline_file offset/next_offset/total_symbols
            many_syms = "\n".join(f"def fn_{i}():\n    return {i}" for i in range(320)) + "\n"
            (proj / "many_syms.py").write_text(many_syms, encoding="utf-8")
            o1 = fs_read.outline_file(proj, "many_syms.py", offset=0)
            self.assertTrue(o1["ok"], o1)
            self.assertEqual(o1["total_symbols"], 320)
            self.assertEqual(o1["count"], 300)
            self.assertTrue(o1["truncated"])
            self.assertEqual(o1["next_offset"], 300)
            o2 = fs_read.outline_file(proj, "many_syms.py", offset=o1["next_offset"])
            self.assertTrue(o2["ok"], o2)
            self.assertEqual(o2["total_symbols"], 320)
            self.assertEqual(o2["count"], 20)
            self.assertFalse(o2["truncated"])
            self.assertIsNone(o2["next_offset"])

            # 3) search_files(output_mode="count") 同行多次出现精确计数（Python 与 rg 一致）
            (proj / "multi_hit.txt").write_text("ALPHA foo ALPHA bar ALPHA\nALPHA\n", encoding="utf-8")
            with mock.patch.object(fs_read, "_find_rg", return_value=None):
                py_cnt = fs_read.search_files(proj, "ALPHA", output_mode="count")
            self.assertTrue(py_cnt["ok"])
            self.assertEqual(py_cnt["total_matches"], 4)
            if fs_read._find_rg():
                rg_cnt = fs_read.search_files(proj, "ALPHA", output_mode="count")
                self.assertTrue(rg_cnt["ok"])
                self.assertEqual(rg_cnt["total_matches"], 4)

            # 4) git_diff char_offset/next_char_offset/total_chars 与 git_history skip
            git_env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
            subprocess.run(["git", "init"], cwd=str(proj), env=git_env, check=True, capture_output=True)
            for c_idx in range(3):
                (proj / "hist.txt").write_text(f"commit_{c_idx}\n" + "z" * 120 + "\n", encoding="utf-8")
                subprocess.run(["git", "add", "hist.txt"], cwd=str(proj), env=git_env, check=True, capture_output=True)
                subprocess.run(["git", "commit", "-m", f"msg_{c_idx}"], cwd=str(proj), env=git_env, check=True, capture_output=True)

            h_page1 = fs_git.git_history(proj, limit=1, skip=0)
            h_page2 = fs_git.git_history(proj, limit=1, skip=1)
            self.assertTrue(h_page1["ok"] and h_page2["ok"])
            self.assertIn("msg_2", h_page1["output"])
            self.assertIn("msg_1", h_page2["output"])
            self.assertNotIn("msg_2", h_page2["output"])

            (proj / "hist.txt").write_text("modified\n" + "w" * 200 + "\n", encoding="utf-8")
            with mock.patch.object(fs_git, "_MAX_DIFF_CHARS", 80):
                d1 = fs_git.git_diff(proj, char_offset=0)
                self.assertTrue(d1["ok"])
                self.assertTrue(d1["truncated"])
                self.assertIsNotNone(d1["next_char_offset"])
                self.assertGreater(d1["total_chars"], 80)
                chunks = [d1["diff"]]
                nxt = d1["next_char_offset"]
                while nxt is not None:
                    dn = fs_git.git_diff(proj, char_offset=nxt)
                    self.assertTrue(dn["ok"])
                    chunks.append(dn["diff"])
                    nxt = dn["next_char_offset"]
                self.assertEqual(len("".join(chunks)), d1["total_chars"])

    def test_h2_review_write_file_snapshot_fail_closed_and_mtime_guards(self) -> None:
        """Wave H2 审查修复：write_file 快照读失败 fail-closed、mtime 堆上限/超时空页不原地死循环与日志 inode 游标重定位。"""
        import json
        import types
        import gw_logging

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            data_dir = proj / "_gw_data"
            data_dir.mkdir(parents=True, exist_ok=True)

            # 1) write_file 快照读取失败（非二进制 OSError/权限错误）必须 fail-closed，不得绕过护栏覆写原文件
            big_path = proj / "big_guard.py"
            orig_body = "\n".join(f"line_{i} = {i}" for i in range(520)) + "\n"
            big_path.write_text(orig_body, encoding="utf-8")
            with mock.patch.object(
                fs_write,
                "_read_file_snapshot",
                return_value=(None, "读取目标文件失败：PermissionError"),
            ):
                res_err = fs_write.write_file(
                    proj, "big_guard.py", "tiny = 1\n", overwrite=True, data_dir=data_dir
                )
            self.assertFalse(res_err["ok"])
            self.assertIn("PermissionError", res_err["error"])
            self.assertEqual(big_path.read_text(encoding="utf-8"), orig_body)

            # 2) list_files(sort_by="mtime") 超时且返回空页时 next_offset 必须为 None，避免调用方原地死循环
            class _FakeEntry:
                def __init__(self, mtime: float, size: int = 10) -> None:
                    self._st = types.SimpleNamespace(st_mtime=mtime, st_size=size)

                def stat(self, *, follow_symlinks: bool = False):
                    return self._st

            unmatched = [
                (proj / f"a_{i:02d}.unity", "file", _FakeEntry(1_700_000_000.0 + i))
                for i in range(10)
            ]
            ticks = iter([500.0, 504.0, 505.0])
            with (
                mock.patch.object(fs_read, "_walk_entries", return_value=iter(unmatched)),
                mock.patch.object(fs_read.time, "monotonic", side_effect=lambda: next(ticks, 505.0)),
            ):
                res_empty_to = fs_read.list_files(
                    proj, glob="*.nomatch", sort_by="mtime", max_entries=5, offset=3
                )
            self.assertTrue(res_empty_to["ok"], res_empty_to)
            self.assertTrue(res_empty_to["timed_out"])
            self.assertTrue(res_empty_to["truncated"])
            self.assertEqual(res_empty_to["entries"], [])
            self.assertIsNone(res_empty_to["next_offset"])

            # 3) list_files(sort_by="mtime") 超大 offset 命中安全上界，不触发无界堆膨胀
            max_k = fs_read._MAX_LIST_ENTRIES * 5
            res_capped = fs_read.list_files(
                proj, sort_by="mtime", max_entries=5, offset=max_k + 50
            )
            self.assertFalse(res_capped["ok"], res_capped)
            self.assertEqual(res_capped["error_code"], "MTIME_OFFSET_UNAVAILABLE")
            self.assertEqual(res_capped["entries"], [])
            self.assertTrue(res_capped["truncated"])
            self.assertIsNone(res_capped["next_offset"])
            self.assertIn(f"offset_capped={max_k}", res_capped["mtime_scope"])

            # 4) gw_logging.query_global_logs 轮转竞态 inode 游标重定位 + 旧两段游标向下兼容
            logs_dir = data_dir / "logs"
            logs_dir.mkdir(parents=True, exist_ok=True)
            primary = logs_dir / "gateway.jsonl"
            lines_old = [
                json.dumps({"ts": f"2026-12-07T10:00:0{i}Z", "level": "ERROR", "msg": f"old_{i}"})
                for i in range(4)
            ]
            primary.write_text("\n".join(lines_old) + "\n", encoding="utf-8")

            p1 = gw_logging.query_global_logs(data_dir, level="ERROR", limit=2)
            self.assertTrue(p1["ok"])
            self.assertTrue(p1["has_more"])
            self.assertEqual([e["msg"] for e in p1["entries"]], ["old_3", "old_2"])
            self.assertIsNotNone(p1["next_cursor"])
            cursor_parts = str(p1["next_cursor"]).split(":")
            self.assertGreaterEqual(len(cursor_parts), 2)

            # 模拟轮转：原 gateway.jsonl 迁移为 gateway.jsonl.1，新建 gateway.jsonl 写入新日志
            rotated = logs_dir / "gateway.jsonl.1"
            primary.rename(rotated)
            lines_new = [
                json.dumps({"ts": f"2026-12-07T11:00:0{i}Z", "level": "ERROR", "msg": f"new_{i}"})
                for i in range(2)
            ]
            primary.write_text("\n".join(lines_new) + "\n", encoding="utf-8")

            p2 = gw_logging.query_global_logs(
                data_dir, level="ERROR", limit=2, cursor=p1["next_cursor"]
            )
            self.assertTrue(p2["ok"])
            self.assertEqual([e["msg"] for e in p2["entries"]], ["old_1", "old_0"])
            self.assertFalse(p2["has_more"])

            # 兼容旧两段游标格式 f"{f_idx}:{line_off}"
            legacy_cursor = ":".join(cursor_parts[:2])
            f_idx_l, off_l, ino_l = gw_logging._parse_log_cursor(legacy_cursor)
            self.assertEqual(f_idx_l, int(cursor_parts[0]))
            self.assertEqual(off_l, int(cursor_parts[1]))
            self.assertIsNone(ino_l)

    def test_strict_source_redaction_diff_and_symbol_code(self) -> None:
        import subprocess
        import fs_git
        import redact

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            src_file = repo / "app.py"
            src_file.write_text("def init():\n    return 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "app.py"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)

            gh_tok = "ghp_" + "1234567890abcdef1234567890"
            aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
            pem_block = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEOWIBAAKCAQEASecretBodyLine\n-----END RSA PRIVATE KEY-----"
            src_file.write_text(
                "def configure(x):\n"
                "    cache_key = build_key(x)\n"
                "    max_token = 4096\n"
                "    password_min_len = 8\n"
                f'    gh = "{gh_tok}"\n'
                f'    aws = "{aws_key}"\n'
                f'    pem = """{pem_block}"""\n'
                "    return cache_key, max_token, password_min_len\n",
                encoding="utf-8",
            )

            diff_res = fs_git.git_diff(repo)
            self.assertTrue(diff_res["ok"], diff_res)
            diff_text = diff_res["diff"]
            # 合法源码变量赋值不得被误脱敏
            self.assertIn("max_token = 4096", diff_text)
            self.assertIn("cache_key = build_key(x)", diff_text)
            self.assertIn("password_min_len = 8", diff_text)
            # 强特征真实凭据仍必须被脱敏
            self.assertNotIn(gh_tok, diff_text)
            self.assertNotIn(aws_key, diff_text)
            self.assertNotIn("MIIEOWIBAAKCAQEASecretBodyLine", diff_text)
            self.assertIn("[REDACTED]", diff_text)
            self.assertIn("[REDACTED_PRIVATE_KEY]", diff_text)

            # 符号展开同样采用强特征脱敏
            search_res = fs_read.search_files(repo, "max_token", expand_symbol=True)
            self.assertTrue(search_res["ok"], search_res)
            sym_code = search_res["matches"][0].get("symbol_code", "")
            self.assertIn("max_token = 4096", sym_code)
            self.assertIn("cache_key = build_key(x)", sym_code)
            self.assertNotIn(gh_tok, sym_code)
            self.assertNotIn(aws_key, sym_code)

            # 日志/环境变量全量模式不受影响
            self.assertIn("[REDACTED]", redact.redact_secrets("max_token = 4096"))
            self.assertEqual(redact.redact_secrets("max_token = 4096", strict_source_mode=True), "max_token = 4096")


if __name__ == "__main__":
    unittest.main()
