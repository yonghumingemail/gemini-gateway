"""Wave 1 (W1.2 + W1.3) 单元测试：read_files 40 大纲扩容、同轮路径解码缓存与 search_files count 模式。"""
from __future__ import annotations

import json
import shutil
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import fs_common
import fs_read
import server


class _FakeSymbolIndex:
    def __init__(self, count: int) -> None:
        self._records = [
            SimpleNamespace(
                start_line=i + 1,
                end_line=i + 1,
                kind="func",
                name=f"fn_{i}",
                qualified_name=f"fn_{i}",
                signature=f"def fn_{i}():",
            )
            for i in range(count)
        ]

    def get_file_symbols(self, root: Path, rel_path: str, target: Path | None = None, **_kwargs):
        return self._records, "fake_index"


class TestAgyFastWave1ReadFiles(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ggw_wave1_read_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _create_py_files(self, count: int) -> list[str]:
        rels: list[str] = []
        for idx in range(count):
            rel = f"mod_{idx:02d}.py"
            (self.tmp / rel).write_text(
                f"class Cls{idx}:\n    pass\n\ndef func_{idx}():\n    return {idx}\n",
                encoding="utf-8",
            )
            rels.append(rel)
        return rels

    def test_constants_defined(self) -> None:
        self.assertEqual(fs_common._MAX_BATCH_READ_FILES, 32)
        self.assertEqual(fs_common._MAX_BATCH_OUTLINE_FILES, 64)
        self.assertEqual(fs_common._MAX_BATCH_READ_WORKERS, 8)

    def test_read_files_outline_only_40_files_succeeds(self) -> None:
        rels = self._create_py_files(40)
        res = fs_read.read_files(
            self.tmp,
            [{"path": r} for r in rels],
            outline_only=True,
            max_total_chars=60000,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 40)
        self.assertEqual(res["ok_count"], 40)
        self.assertTrue(all(item.get("ok") and item.get("outline_only") for item in res["files"]))

    def test_read_files_over_batch_limit(self) -> None:
        for mode, count, item_options, options, error_hint in (
            ("content", 33, {"start_line": 1, "end_line": 2}, {}, "32"),
            ("outline", 65, {}, {"outline_only": True}, "64"),
        ):
            with self.subTest(mode=mode, count=count):
                files = [{"path": rel, **item_options} for rel in self._create_py_files(count)]
                result = fs_read.read_files(self.tmp, files, **options)
                self.assertFalse(result["ok"])
                self.assertIn(error_hint, result["error"])

    def test_read_files_mixed_mode_limits(self) -> None:
        rels = self._create_py_files(40)
        mixed_ok = [
            {"path": rels[i], "start_line": 1, "end_line": 2, "outline_only": False}
            if i < 16
            else {"path": rels[i], "outline_only": True}
            for i in range(40)
        ]
        res_ok = fs_read.read_files(self.tmp, mixed_ok, max_total_chars=60000)
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["count"], 40)
        self.assertEqual(res_ok["ok_count"], 40)

        mixed_bad = [
            {"path": rels[i], "start_line": 1, "end_line": 2, "outline_only": False}
            if i < 33
            else {"path": rels[i], "outline_only": True}
            for i in range(34)
        ]
        res_bad = fs_read.read_files(self.tmp, mixed_bad)
        self.assertFalse(res_bad["ok"])
        self.assertIn("32", res_bad["error"])

    def test_read_files_same_small_file_three_ranges_single_disk_read(self) -> None:
        target = self.tmp / "multi_range.py"
        lines = [f"line_{i} = {i}" for i in range(1, 31)]
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")

        real_read_bytes = Path.read_bytes
        read_calls = 0

        def counting_read_bytes(p: Path) -> bytes:
            nonlocal read_calls
            if p.name == "multi_range.py":
                read_calls += 1
            return real_read_bytes(p)

        with patch.object(Path, "read_bytes", autospec=True, side_effect=counting_read_bytes):
            res = fs_read.read_files(
                self.tmp,
                [
                    {"path": "multi_range.py", "start_line": 1, "end_line": 5},
                    {"path": "multi_range.py", "start_line": 11, "end_line": 15},
                    {"path": "multi_range.py", "start_line": 21, "end_line": 25},
                ],
            )

        self.assertTrue(res["ok"])
        self.assertEqual(res["ok_count"], 3)
        self.assertEqual(read_calls, 1)
        self.assertIn("1| line_1 = 1", res["files"][0]["content"])
        self.assertIn("11| line_11 = 11", res["files"][1]["content"])
        self.assertIn("21| line_21 = 21", res["files"][2]["content"])
        hashes = {item["content_hash"] for item in res["files"]}
        self.assertEqual(len(hashes), 1)

    def test_read_files_workers_clamped_to_max_workers(self) -> None:
        rels = self._create_py_files(16)
        observed_workers: list[int | None] = []
        orig_executor = fs_read.ThreadPoolExecutor

        def wrapped_executor(*args, **kwargs):
            observed_workers.append(kwargs.get("max_workers"))
            return orig_executor(*args, **kwargs)

        with patch.object(fs_read, "ThreadPoolExecutor", side_effect=wrapped_executor):
            res = fs_read.read_files(
                self.tmp,
                [{"path": r} for r in rels],
                outline_only=True,
                max_total_chars=60000,
            )
        self.assertTrue(res["ok"])
        self.assertEqual(observed_workers, [fs_common._MAX_BATCH_READ_WORKERS])

    def test_outline_item_truncated_exact_boundary(self) -> None:
        (self.tmp / "sample.py").write_text("def a():\n    pass\n", encoding="utf-8")

        exact_res = fs_read._read_single_outline_item(
            self.tmp,
            "sample.py",
            symbol_index=_FakeSymbolIndex(fs_common._MAX_OUTLINE_SYMBOLS),
        )
        self.assertTrue(exact_res["ok"])
        self.assertEqual(exact_res["count"], fs_common._MAX_OUTLINE_SYMBOLS)
        self.assertFalse(exact_res["truncated"])

        over_res = fs_read._read_single_outline_item(
            self.tmp,
            "sample.py",
            symbol_index=_FakeSymbolIndex(fs_common._MAX_OUTLINE_SYMBOLS + 1),
        )
        self.assertTrue(over_res["ok"])
        self.assertEqual(over_res["count"], fs_common._MAX_OUTLINE_SYMBOLS)
        self.assertTrue(over_res["truncated"])

    def test_server_read_files_param_schema_zero_defs(self) -> None:
        schema_meta = server._ReadFilesParam.__metadata__[0].json_schema
        dumped = json.dumps(schema_meta, ensure_ascii=False)
        self.assertNotIn("$defs", dumped)
        self.assertNotIn("$ref", dumped)
        self.assertIn("64", schema_meta["description"])
        self.assertIn("32", schema_meta["description"])

    def test_batch_small_file_cache_concurrent_errors_no_deadlock(self) -> None:
        """Wave 1 P2 回归：并发触发 OSError / 二进制 / 未捕获异常时，finally: wait_evt.set() 必须唤醒全部等待线程。"""
        # 1) 并发 OSError
        err_file = self.tmp / "broken.py"
        err_file.write_text("x = 1\n", encoding="utf-8")
        cache_os = fs_read._BatchSmallFileCache()
        entered = threading.Event()
        release_err = threading.Event()

        def failing_read_bytes(p: Path) -> bytes:
            entered.set()
            release_err.wait(timeout=2.0)
            raise OSError("simulated disk error")

        with patch.object(Path, "read_bytes", autospec=True, side_effect=failing_read_bytes):
            with ThreadPoolExecutor(max_workers=3) as pool:
                futs = [
                    pool.submit(cache_os.get_or_load, "k_os", err_file, 6)
                    for _ in range(3)
                ]
                self.assertTrue(entered.wait(timeout=2.0))
                release_err.set()
                outcomes = [f.result(timeout=2.0) for f in futs]

        for entry, err_msg in outcomes:
            self.assertIsNone(entry)
            self.assertIn("simulated disk error", err_msg or "")
        self.assertEqual(cache_os._inflight, {})

        # 2) 并发二进制文件拒绝
        bin_file = self.tmp / "raw.bin"
        bin_file.write_bytes(b"\x00\x01\x02binary")
        cache_bin = fs_read._BatchSmallFileCache()
        with ThreadPoolExecutor(max_workers=3) as pool:
            bin_outcomes = [
                f.result(timeout=2.0)
                for f in [
                    pool.submit(cache_bin.get_or_load, "k_bin", bin_file, 10)
                    for _ in range(3)
                ]
            ]
        for entry, err_msg in bin_outcomes:
            self.assertIsNone(entry)
            self.assertIn("二进制", err_msg or "")
        self.assertEqual(cache_bin._inflight, {})

        # 3) 并发未捕获异常（RuntimeError）也绝不死锁
        cache_boom = fs_read._BatchSmallFileCache()
        boom_entered = threading.Event()
        boom_release = threading.Event()
        call_n = 0
        call_lock = threading.Lock()

        def boom_then_ok(p: Path) -> bytes:
            nonlocal call_n
            with call_lock:
                call_n += 1
                cur = call_n
            if cur == 1:
                boom_entered.set()
                boom_release.wait(timeout=2.0)
                raise RuntimeError("unexpected boom")
            return b"recovered = True\n"

        with patch.object(Path, "read_bytes", autospec=True, side_effect=boom_then_ok):
            with ThreadPoolExecutor(max_workers=3) as pool:
                futs = [
                    pool.submit(cache_boom.get_or_load, "k_boom", err_file, 17)
                    for _ in range(3)
                ]
                self.assertTrue(boom_entered.wait(timeout=2.0))
                boom_release.set()
                errors = 0
                ok_entries = 0
                for f in futs:
                    try:
                        entry, err_msg = f.result(timeout=2.0)
                        if entry is not None and err_msg is None:
                            ok_entries += 1
                    except RuntimeError:
                        errors += 1

        self.assertEqual(errors, 1)
        self.assertEqual(ok_entries, 2)
        self.assertEqual(cache_boom._inflight, {})

    def test_read_files_redacts_strong_secret_and_keeps_disk_hash(self) -> None:
        import hashlib

        target = self.tmp / "creds_demo.py"
        fake_secret = "ghp_" + "wave1secret1234567890abcdef"
        raw_text = (
            'password = "plain_config_value"\n'
            f'gh = "{fake_secret}"\n'
        )
        target.write_text(raw_text, encoding="utf-8")
        expected_hash = hashlib.sha256(target.read_bytes()).hexdigest()[:12]

        res = fs_read.read_files(self.tmp, [{"path": "creds_demo.py", "start_line": 1, "end_line": 5}])
        self.assertTrue(res["ok"])
        item = res["files"][0]
        self.assertIn('1| password = "plain_config_value"', item["content"])
        self.assertIn('2| gh = "[REDACTED]"', item["content"])
        self.assertNotIn(fake_secret, item["content"])
        self.assertEqual(item["content_hash"], expected_hash)


class TestAgyFastWave1SearchCount(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ggw_wave1_search_"))
        (self.tmp / "alpha.py").write_text(
            "NEEDLE one\nother line\nNEEDLE two\nNEEDLE three\n",
            encoding="utf-8",
        )
        (self.tmp / "beta.py").write_text(
            "NEEDLE a\nNEEDLE b\nNEEDLE c\nNEEDLE d\nNEEDLE e\n",
            encoding="utf-8",
        )
        (self.tmp / "gamma.py").write_text(
            "single NEEDLE NEEDLE on same line\nno match\n",
            encoding="utf-8",
        )
        (self.tmp / ".env").write_text(
            "API_KEY=NEEDLE_SECRET_1\nDB_PASS=NEEDLE_SECRET_2\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_search_files_count_rg_and_python_consistent_and_filters_sensitive(self) -> None:
        with patch.object(fs_read, "_find_rg", return_value=None):
            py_res = fs_read.search_files(self.tmp, "NEEDLE", output_mode="count")

        self.assertTrue(py_res["ok"])
        self.assertEqual(py_res["engine"], "python")
        self.assertEqual(py_res["output_mode"], "count")
        self.assertEqual(py_res["file_count"], 3)
        self.assertEqual(py_res["total_matches"], 10)
        self.assertFalse(py_res["truncated"])
        self.assertEqual(
            py_res["counts"],
            [
                {"path": "beta.py", "count": 5},
                {"path": "alpha.py", "count": 3},
                {"path": "gamma.py", "count": 2},
            ],
        )
        self.assertNotIn(".env", [c["path"] for c in py_res["counts"]])

        if fs_read._find_rg():
            rg_res = fs_read.search_files(self.tmp, "NEEDLE", output_mode="count")
            self.assertTrue(rg_res["ok"])
            self.assertEqual(rg_res["engine"], "rg")
            self.assertEqual(rg_res["output_mode"], "count")
            self.assertEqual(rg_res["file_count"], py_res["file_count"])
            self.assertEqual(rg_res["total_matches"], py_res["total_matches"])
            self.assertEqual(rg_res["truncated"], py_res["truncated"])
            self.assertEqual(rg_res["counts"], py_res["counts"])
            self.assertNotIn(".env", [c["path"] for c in rg_res["counts"]])

    def test_search_files_invalid_output_mode_rejected(self) -> None:
        res = fs_read.search_files(self.tmp, "NEEDLE", output_mode="invalid_mode")
        self.assertFalse(res["ok"])
        self.assertIn("output_mode", res["error"])

        empty_res = fs_read.search_files(self.tmp, "NEEDLE", output_mode="")
        self.assertFalse(empty_res["ok"])
        self.assertIn("output_mode", empty_res["error"])

    def test_search_files_files_only_backward_compat(self) -> None:
        with patch.object(fs_read, "_find_rg", return_value=None):
            py_compat = fs_read.search_files(self.tmp, "NEEDLE", files_only=True)
            py_mode = fs_read.search_files(self.tmp, "NEEDLE", output_mode="files_only")

        for res in (py_compat, py_mode):
            self.assertTrue(res["ok"])
            self.assertTrue(res["files_only"])
            self.assertEqual(res["output_mode"], "files_only")
            self.assertEqual(set(res["files"]), {"alpha.py", "beta.py", "gamma.py"})
            self.assertEqual(res["count"], 3)

        if fs_read._find_rg():
            rg_compat = fs_read.search_files(self.tmp, "NEEDLE", files_only=True)
            self.assertTrue(rg_compat["ok"])
            self.assertTrue(rg_compat["files_only"])
            self.assertEqual(set(rg_compat["files"]), {"alpha.py", "beta.py", "gamma.py"})

    def test_search_files_count_truncation_by_max_results_and_chars(self) -> None:
        with patch.object(fs_read, "_find_rg", return_value=None):
            top2 = fs_read.search_files(self.tmp, "NEEDLE", output_mode="count", max_results=2)
        self.assertTrue(top2["ok"])
        self.assertTrue(top2["truncated"])
        self.assertEqual(top2["file_count"], 2)
        self.assertEqual(top2["total_matches"], 8)
        self.assertEqual(
            top2["counts"],
            [
                {"path": "beta.py", "count": 5},
                {"path": "alpha.py", "count": 3},
            ],
        )

        with patch.object(fs_read, "_find_rg", return_value=None):
            tiny_budget = fs_read.search_files(
                self.tmp, "NEEDLE", output_mode="count", max_total_chars=40
            )
        self.assertTrue(tiny_budget["ok"])
        self.assertTrue(tiny_budget["truncated"])
        self.assertEqual(tiny_budget["file_count"], 1)
        self.assertEqual(tiny_budget["counts"], [{"path": "beta.py", "count": 5}])
        self.assertEqual(tiny_budget["page_matches"], 5)
        self.assertFalse(tiny_budget["exhausted"])
        self.assertTrue(tiny_budget["total_matches_exact"])
        self.assertIsNotNone(tiny_budget["next_cursor"])

        # 利用游标继续翻完剩余 count 页，确保不重不漏
        with patch.object(fs_read, "_find_rg", return_value=None):
            page2 = fs_read.search_files(
                self.tmp,
                "NEEDLE",
                output_mode="count",
                max_results=2,
                cursor=top2["next_cursor"],
            )
        self.assertTrue(page2["ok"])
        self.assertTrue(page2["exhausted"])
        self.assertFalse(page2["truncated"])
        self.assertIsNone(page2["next_cursor"])
        self.assertEqual(page2["page_matches"], 2)
        self.assertEqual(page2["counts"], [{"path": "gamma.py", "count": 2}])


if __name__ == "__main__":
    unittest.main()
