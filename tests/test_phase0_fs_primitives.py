"""Phase 0-C 文件原语增强单元测试：search_files / read_file(symbol+content_hash) / edit_file(expected_hash) / list_files(mtime)。"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

GATEWAY_DIR = Path(__file__).resolve().parent.parent
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import fs_read  # noqa: E402
import fs_tools  # noqa: E402
import fs_write  # noqa: E402


class Phase0FsPrimitivesTests(unittest.TestCase):
    def test_search_files_merge_windows_and_context_limit_20(self) -> None:
        """context_lines 上限放宽至 20，且相邻/重叠命中合并为连续带行号代码块（rg 与 Python 引擎一致）。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            lines = [f"line_{i:02d} = {i}" for i in range(1, 61)]
            lines[9] = "HIT_TOKEN = 'first'  # L10"
            lines[12] = "HIT_TOKEN = 'second'  # L13"
            lines[49] = "HIT_TOKEN = 'far'  # L50"
            (proj / "sample.py").write_text("\n".join(lines) + "\n", encoding="utf-8")

            # 1) context_lines=8, merge_windows=True -> L10 与 L13 合并为 [2, 21]，L50 独立为 [42, 58]
            for force_py in (False, True):
                ctx_mgr = (
                    mock.patch.object(fs_read, "_find_rg", return_value=None)
                    if force_py
                    else mock.MagicMock()
                )
                with ctx_mgr:
                    res = fs_tools.search_files(
                        proj,
                        "HIT_TOKEN",
                        context_lines=8,
                        merge_windows=True,
                    )
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["count"], 2, res)
                self.assertFalse(res["truncated"], res)
                m0, m1 = res["matches"]
                self.assertEqual(m0["path"], "sample.py")
                self.assertEqual(m0["start_line"], 2)
                self.assertEqual(m0["end_line"], 21)
                self.assertEqual(m0["match_lines"], [10, 13])
                self.assertIn("2| line_02 = 2", m0["content"])
                self.assertIn("10| HIT_TOKEN = 'first'", m0["content"])
                self.assertIn("13| HIT_TOKEN = 'second'", m0["content"])
                self.assertIn("21| line_21 = 21", m0["content"])

                self.assertEqual(m1["start_line"], 42)
                self.assertEqual(m1["end_line"], 58)
                self.assertEqual(m1["match_lines"], [50])

            # 2) context_lines=25 应被夹紧到 20（L50 窗口为 [30, 60]）
            res_cap = fs_tools.search_files(
                proj,
                "HIT_TOKEN = 'far'",
                context_lines=25,
                merge_windows=True,
            )
            self.assertTrue(res_cap["ok"], res_cap)
            self.assertEqual(res_cap["count"], 1)
            self.assertEqual(res_cap["matches"][0]["start_line"], 30)
            self.assertEqual(res_cap["matches"][0]["end_line"], 60)

            # 3) merge_windows=False 保持原有 context_before/context_after 契约
            res_unmerged = fs_tools.search_files(
                proj,
                "HIT_TOKEN",
                context_lines=2,
                merge_windows=False,
            )
            self.assertTrue(res_unmerged["ok"], res_unmerged)
            self.assertEqual(res_unmerged["count"], 3)
            self.assertIn("context_before", res_unmerged["matches"][0])
            self.assertIn("context_after", res_unmerged["matches"][0])

    def test_search_files_max_total_chars_budget(self) -> None:
        """search_files 严格遵守 max_total_chars 字符预算并在超限时标记 truncated=True。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            for idx in range(5):
                body = "\n".join(
                    f"row_{ln:02d} = 'PAYLOAD_{idx}_{ln}' + 'x' * 40" for ln in range(1, 31)
                )
                (proj / f"f_{idx}.py").write_text(body + "\n", encoding="utf-8")

            budget = 400
            res = fs_tools.search_files(
                proj,
                "PAYLOAD_",
                context_lines=4,
                merge_windows=True,
                max_total_chars=budget,
            )
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["truncated"], res)
            total_content_chars = sum(len(m.get("content", "")) for m in res["matches"])
            total_payload_chars = sum(
                len(m.get("content", ""))
                + sum(len(s) for s in (m.get("context_before") or ()))
                + sum(len(s) for s in (m.get("context_after") or ()))
                for m in res["matches"]
            )
            self.assertLessEqual(total_content_chars, budget)
            self.assertLessEqual(total_payload_chars, budget)
            self.assertGreaterEqual(res["count"], 1)

            # 即使存在多条候选窗口且每条带 context_before/context_after，累计总载荷也不得超过 budget
            budget_multi = 1800
            res_multi = fs_tools.search_files(
                proj,
                "PAYLOAD_",
                context_lines=4,
                merge_windows=True,
                max_total_chars=budget_multi,
            )
            self.assertTrue(res_multi["ok"], res_multi)
            self.assertTrue(res_multi["truncated"], res_multi)
            total_multi_payload = sum(
                len(m.get("content", ""))
                + sum(len(s) for s in (m.get("context_before") or ()))
                + sum(len(s) for s in (m.get("context_after") or ()))
                for m in res_multi["matches"]
            )
            self.assertLessEqual(total_multi_payload, budget_multi)

    def test_read_file_symbol_exact_suffix_missing_ambiguous_and_mutex(self) -> None:
        """read_file(symbol=...) 支持精确/后缀命中、未命中与歧义返候选、非 Python 边界估算以及与行号互斥。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            py_src = (
                "class Alpha:\n"
                "    def unique_method(self):\n"
                "        return 1\n"
                "\n"
                "    def run(self):\n"
                "        return 'a'\n"
                "\n"
                "class Beta:\n"
                "    def run(self):\n"
                "        return 'b'\n"
                "\n"
                "def top_func():\n"
                "    x = 42\n"
                "    return x\n"
            )
            (proj / "mod.py").write_text(py_src, encoding="utf-8")

            # 1) 互斥校验
            mutex_res = fs_tools.read_file(proj, "mod.py", start_line=1, symbol="top_func")
            self.assertFalse(mutex_res["ok"])
            self.assertIn("互斥", mutex_res["error"])

            mutex_res2 = fs_tools.read_file(proj, "mod.py", end_line=5, symbol="top_func")
            self.assertFalse(mutex_res2["ok"])

            # 2–3) Python AST 精确名与唯一后缀都必须返回同一套定位信息。
            for query, name, start, end, snippets in (
                ("Alpha.run", "Alpha.run", 5, 6, ("5|     def run(self):", "6|         return 'a'")),
                ("unique_method", "Alpha.unique_method", 2, 3, ()),
            ):
                with self.subTest(symbol=query):
                    hit = fs_tools.read_file(proj, "mod.py", symbol=query)
                    self.assertTrue(hit["ok"], hit)
                    self.assertTrue(hit["symbol_found"])
                    self.assertEqual(hit["matched_symbol"]["name"], name)
                    self.assertEqual(hit["start_line"], start)
                    self.assertEqual(hit["end_line"], end)
                    for snippet in snippets:
                        self.assertIn(snippet, hit["content"])

            # 4) 同名歧义（Alpha.run / Beta.run）
            ambig_res = fs_tools.read_file(proj, "mod.py", symbol="run")
            self.assertTrue(ambig_res["ok"], ambig_res)
            self.assertFalse(ambig_res["symbol_found"])
            self.assertEqual(ambig_res["matched_count"], 2)
            cand_names = [c["name"] for c in ambig_res["candidates"]]
            self.assertEqual(cand_names, ["Alpha.run", "Beta.run"])

            # 5) 未命中返回候选大纲（最多 30 条）
            miss_res = fs_tools.read_file(proj, "mod.py", symbol="nonexistent_sym")
            self.assertTrue(miss_res["ok"], miss_res)
            self.assertFalse(miss_res["symbol_found"])
            self.assertEqual(miss_res["matched_count"], 0)
            self.assertGreaterEqual(len(miss_res["candidates"]), 5)
            self.assertLessEqual(len(miss_res["candidates"]), 30)

            # 6) 非 Python 文件（JS）按下一个同级符号估算边界
            js_src = (
                "function firstTask() {\n"
                "  const a = 1;\n"
                "  return a;\n"
                "}\n"
                "function secondTask() {\n"
                "  return 2;\n"
                "}\n"
            )
            (proj / "app.js").write_text(js_src, encoding="utf-8")
            js_res = fs_tools.read_file(proj, "app.js", symbol="firstTask")
            self.assertTrue(js_res["ok"], js_res)
            self.assertTrue(js_res["symbol_found"])
            self.assertEqual(js_res["start_line"], 1)
            self.assertEqual(js_res["end_line"], 4)
            self.assertIn("1| function firstTask() {", js_res["content"])
            self.assertNotIn("secondTask", js_res["content"])

    def test_content_hash_and_edit_file_optimistic_lock(self) -> None:
        """read_file/read_files 返回 12 位 content_hash；edit_file(expected_hash) 命中成功、失配返回 HASH_MISMATCH。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            target = proj / "cfg.py"
            raw_v1 = "VERSION = 1\nNAME = 'demo'\n"
            target.write_text(raw_v1, encoding="utf-8")
            full_sha1 = hashlib.sha256(target.read_bytes()).hexdigest()

            # 1) read_file 与 read_files 均返回 12 位短哈希
            r1 = fs_tools.read_file(proj, "cfg.py")
            self.assertTrue(r1["ok"], r1)
            self.assertEqual(r1["content_hash"], full_sha1[:12])

            batch_r = fs_tools.read_files(proj, [{"path": "cfg.py"}])
            self.assertTrue(batch_r["ok"], batch_r)
            self.assertEqual(batch_r["files"][0]["content_hash"], full_sha1[:12])

            # 超大文件（>20MB 阈值）content_hash 置为 None
            with mock.patch.object(fs_read, "_STREAM_SKIP_LINE_COUNT_BYTES", 4):
                r_huge = fs_tools.read_file(proj, "cfg.py")
            self.assertTrue(r_huge["ok"], r_huge)
            self.assertIsNone(r_huge["content_hash"])

            # 2) 使用 12 位 expected_hash 命中编辑成功
            e1 = fs_write.edit_file(
                proj,
                "cfg.py",
                old_text="VERSION = 1",
                new_text="VERSION = 2",
                data_dir=data_dir,
                expected_hash=r1["content_hash"],
            )
            self.assertTrue(e1["ok"], e1)
            full_sha2 = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(e1["content_hash"], full_sha2[:12])

            # 3) 使用完整 64 位 expected_hash 命中编辑成功
            e2 = fs_write.edit_file(
                proj,
                "cfg.py",
                old_text="VERSION = 2",
                new_text="VERSION = 3",
                data_dir=data_dir,
                expected_hash=full_sha2,
            )
            self.assertTrue(e2["ok"], e2)
            full_sha3 = hashlib.sha256(target.read_bytes()).hexdigest()

            # 4) 外部修改后使用旧 hash 编辑 -> 拒绝写入并返回 HASH_MISMATCH
            e_stale = fs_write.edit_file(
                proj,
                "cfg.py",
                old_text="VERSION = 3",
                new_text="VERSION = 4",
                data_dir=data_dir,
                expected_hash=r1["content_hash"],
            )
            self.assertFalse(e_stale["ok"])
            self.assertEqual(e_stale["error_code"], "HASH_MISMATCH")
            self.assertEqual(e_stale["expected_hash"], r1["content_hash"])
            self.assertEqual(e_stale["actual_hash"], full_sha3[:12])
            self.assertEqual(e_stale["error"], "文件已被外部修改，请重新读取后再编辑")
            self.assertIn("VERSION = 3", target.read_text(encoding="utf-8"))

            # 4.5) 1 字符短哈希（含真实首字符与字面量 "a"）必须被拒绝
            for short_hash in ("a", full_sha3[0]):
                e_short = fs_write.edit_file(
                    proj,
                    "cfg.py",
                    old_text="VERSION = 3",
                    new_text="VERSION = 999",
                    data_dir=data_dir,
                    expected_hash=short_hash,
                )
                self.assertFalse(e_short["ok"], e_short)
                self.assertEqual(e_short["error_code"], "HASH_MISMATCH")
                self.assertIn("VERSION = 3", target.read_text(encoding="utf-8"))

            # 5) 不传 expected_hash 保持向后兼容
            e_compat = fs_write.edit_file(
                proj,
                "cfg.py",
                old_text="VERSION = 3",
                new_text="VERSION = 4",
                data_dir=data_dir,
            )
            self.assertTrue(e_compat["ok"], e_compat)

    def test_list_files_sort_by_mtime_global_accuracy(self) -> None:
        """list_files(sort_by='mtime') 传 sort=False、放宽 scan_cap、用 heapq.nlargest 全局取 Top-cap 并标注 mtime_scope。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            base_ts = 1_700_000_000.0
            # 创建 60 个按字母序靠前的旧文件
            for i in range(60):
                p = proj / f"a_{i:03d}.txt"
                p.write_text("old", encoding="utf-8")
                os.utime(p, (base_ts + i, base_ts + i))

            # 创建 3 个按字母序靠后的最新文件
            newest_names = ["z_newest_1.txt", "z_newest_2.txt", "z_newest_3.txt"]
            for idx, name in enumerate(newest_names, start=1):
                p = proj / name
                p.write_text("new", encoding="utf-8")
                ts = base_ts + 1000 + idx * 10
                os.utime(p, (ts, ts))

            walk_sort_flags: list[bool] = []
            orig_walk = fs_read._walk_entries

            def _spy_walk(root, max_depth, *, sort=True, **kwargs):
                walk_sort_flags.append(sort)
                return orig_walk(root, max_depth, sort=sort, **kwargs)

            with mock.patch.object(fs_read, "_walk_entries", side_effect=_spy_walk):
                res = fs_tools.list_files(proj, sort_by="mtime", max_entries=5)

            self.assertTrue(res["ok"], res)
            self.assertEqual(walk_sort_flags, [False])
            self.assertEqual(res["count"], 5)
            self.assertTrue(res["truncated"])
            self.assertIn("mtime_scope", res)
            self.assertIn("top_k=5", res["mtime_scope"])
            self.assertIn("scanned=", res["mtime_scope"])
            self.assertIn("timed_out=False", res["mtime_scope"])
            top_paths = [e["path"] for e in res["entries"][:3]]
            self.assertEqual(
                top_paths,
                ["z_newest_3.txt", "z_newest_2.txt", "z_newest_1.txt"],
            )


if __name__ == "__main__":
    unittest.main()
