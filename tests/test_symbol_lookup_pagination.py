"""Regression: symbol lookup is independent of outline presentation pages."""
import asyncio
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import fs_read as fs
from v3_index import symbol_index as parser
from v3_index.symbol_index import SymbolIndex


class TestSymbolLookupPagination(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.source = self.root / "many.py"
        self.source.write_text(
            "".join(f"def f{i}(): return {i}\n" for i in range(1, 325)),
            encoding="utf-8",
        )

    def test_read_and_batch_lookup_past_first_page(self):
        first = fs.outline_file(self.root, "many.py", local_drive=True)
        self.assertEqual((first["count"], first["next_offset"]), (300, 300))
        last = fs.outline_file(self.root, "many.py", offset=300, local_drive=True)
        self.assertEqual((last["count"], last["next_offset"]), (24, None))
        self.assertEqual(last["symbols"][-1]["name"], "f324")

        unused_index = Mock()
        for opts in ({}, {"local_drive": True, "symbol_index": unused_index}):
            with self.subTest(volume=bool(opts)):
                hit = fs.read_file(self.root, "many.py", symbol="f301", **opts)
                self.assertTrue(hit["symbol_found"])
                self.assertEqual(hit["content"], "301| def f301(): return 301")
                batch = fs.read_files(self.root, [{"path": "many.py", "symbol": "f324"}], **opts)
                item = batch["files"][0]
                self.assertTrue(item["symbol_found"])
                self.assertEqual(item["start_line"], 324)
                self.assertEqual(item["content_hash"], hit["content_hash"])
        self.assertFalse(unused_index.mock_calls)

    def test_ambiguity_and_exact_priority_span_pages(self):
        self.source.write_text(
            "class A:" "\n    def run(self): pass\ndef repeated(): pass\n"
            + self.source.read_text(encoding="utf-8")
            + "def run(): return 42\ndef repeated(): pass\n",
            encoding="utf-8",
        )
        result = fs.read_file(self.root, "many.py", symbol="repeated", local_drive=True)
        self.assertFalse(result["symbol_found"])
        self.assertEqual(result["matched_count"], 2)
        self.assertEqual([s["line"] for s in result["candidates"]], [3, 329])
        exact = fs.read_file(self.root, "many.py", symbol="run", local_drive=True)
        self.assertEqual(exact["matched_symbol"]["name"], "run")
        self.assertIn("return 42", exact["content"])

    def test_streamed_lookup_crosses_page_boundary_in_one_pass(self):
        self.source.write_text(
            "".join(f"def f{i}():\n    return {i}\n" for i in range(1, 2102))
            + "# padding\n" * 110_000,
            encoding="utf-8",
        )
        self.assertGreater(self.source.stat().st_size, fs._MAX_OUTLINE_BYTES)
        opened = []
        original_open = Path.open

        def count_open(path, mode="r", *args, **kwargs):
            if path == self.source and mode == "r":
                opened.append(path)
            return original_open(path, mode, *args, **kwargs)

        with patch.object(Path, "open", count_open), patch.object(Path, "read_bytes", side_effect=AssertionError):
            hit = fs.read_file(self.root, "many.py", symbol="f2100", local_drive=True)
        self.assertTrue(hit["symbol_found"])
        self.assertEqual((hit["start_line"], hit["end_line"]), (4199, 4200))
        self.assertEqual(len(opened), 1)
        boundary = fs.read_file(self.root, "many.py", symbol="f300", local_drive=True)
        self.assertEqual((boundary["start_line"], boundary["end_line"]), (599, 600))
        page = fs.outline_file(self.root, "many.py", local_drive=True)
        self.assertEqual((page["count"], page["next_offset"]), (300, 300))
        self.assertIsNone(page["total_lines"])

    def test_full_lookup_and_page_cursor_do_not_inherit_index_quota(self):
        base = "# dup\n" + "".join(f"# f{i}\n" for i in range(1, 2101)) + "# dup\n"
        for big in (False, True):
            name = "big.md" if big else "small.md"
            body = base + (("x" * 256 + "\n") * 4200 if big else "")
            (self.root / name).write_bytes(body.encode("utf-8"))
            index = SymbolIndex()
            indexed, _ = index.get_file_symbols(self.root, name)
            self.assertEqual(len(indexed), 2000)
            for opts in ({}, {"local_drive": True}, {"symbol_index": index}):
                with self.subTest(name=name, mode=list(opts)):
                    hit = fs.read_file(self.root, name, symbol="f2100", **opts)
                    self.assertEqual(hit["content"], "2101| # f2100")
                    dup = fs.read_file(self.root, name, symbol="dup", **opts)
                    self.assertFalse(dup["symbol_found"])
                    self.assertEqual(dup["matched_count"], 2)
                    page = fs.outline_file(self.root, name, offset=1800, **opts)
                    self.assertEqual((page["count"], page["next_offset"]), (300, 2100))
                    last = fs.outline_file(self.root, name, offset=page["next_offset"], **opts)
                    self.assertEqual([s["name"] for s in last["symbols"]], ["f2100", "dup"])
                    self.assertEqual(last["total_symbols"], 2102)
                    self.assertIsNone(last["next_offset"])
            self.assertEqual(len(index.get_file_symbols(self.root, name)[0]), 2000)

    def test_regex_rules_and_exact_match_across_both_sizes(self):
        for ext, decl in (("rs", "pub fn"), ("js", "export default function")):
            for big in (False, True):
                name = f"{big}.{ext}"
                code = "".join(f"{decl} f{i}() {{}}\n" for i in range(1, 2103))
                padding = ("//" + "x" * 256 + "\n") * 4200 if big else ""
                (self.root / name).write_text(code + padding, encoding="utf8")
                with self.subTest(name=name), patch.object(parser, "is_treesitter_enabled", return_value=False):
                    hit = fs.read_file(self.root, name, symbol="f2101", symbol_index=SymbolIndex())
                    self.assertEqual((hit["start_line"], hit["end_line"]), (2101, 2101))

        (self.root / "same.md").write_text(
            "".join(f"# A{i}.final\n# same\n" for i in range(2222)) + "# final\n",
            encoding="utf8",
        )
        exact = fs.read_file(self.root, "same.md", symbol="final", local_drive=True)
        self.assertEqual(exact["start_line"], 4445)
        all_hits = fs.read_file(self.root, "same.md", symbol="same", symbol_index=SymbolIndex())
        self.assertEqual((all_hits["matched_count"], len(all_hits["candidates"])), (2222, 30))

    def test_search_expansion_and_estimated_end_use_actual_next_symbol(self):
        (self.root / "sections.md").write_text(
            "".join(f"# h{i}\nbody{i}\n" for i in range(1, 2102)), encoding="utf8",
        )
        for opts in ({}, {"local_drive": True}, {"symbol_index": SymbolIndex()}):
            with self.subTest(mode=list(opts)):
                res = fs.search_files(
                    self.root, r"^body(301|2001)$", is_regex=True,
                    subpath="sections.md", expand_symbol=True, **opts,
                )
                self.assertEqual([r["enclosing_symbol"]["name"] for r in res["matches"]], ["h301", "h2001"])
                hit = fs.read_file(self.root, "sections.md", symbol="h2000", **opts)
                self.assertEqual((hit["start_line"], hit["end_line"]), (3999, 4000))

    def test_batch_outline_cursor_follows_delivered_count(self):
        for size in (150, 324):
            name = f"{size}.md"
            (self.root / name).write_text("".join(f"# title{i}\n" for i in range(size)), encoding="utf8")
            for opts in ({"local_drive": True}, {"symbol_index": SymbolIndex()}):
                with self.subTest(name=name, mode=list(opts)):
                    res = fs.read_files(self.root, [{"path": name}], outline_only=True, max_total_chars=1000, **opts)
                    first = res["files"][0]
                    self.assertTrue(first["truncated"])
                    self.assertEqual(first["next_offset"], first["count"])
                    rest = fs.outline_file(self.root, name, offset=first["next_offset"], **opts)
                    self.assertEqual(rest["symbols"][0]["name"], f"title{first['count']}")

    def test_cancel_or_timeout_is_not_a_match_or_a_miss(self):
        cancel = threading.Event()
        original = parser.iter_regex_symbols

        def interrupt(*args, **kwargs):
            for item in original(*args, **kwargs):
                yield item
                if item.start_line == 5:
                    cancel.set()

        (self.root / "partial.md").write_text("# match\n" + "# middle\n" * 400 + "# match\n", encoding="utf8")
        with patch.object(parser, "iter_regex_symbols", interrupt):
            for query in ("match", "unknown"):
                cancel.clear()
                res = fs.read_file(self.root, "partial.md", symbol=query, cancel_event=cancel)
                self.assertEqual(res["error_code"], "SYMBOL_SCAN_CANCELLED")
                self.assertNotIn("symbol_found", res)
        timeout = fs.read_file(self.root, "partial.md", symbol="unknown", deadline=0.0)
        self.assertTrue(timeout["truncated"] and timeout["timed_out"])
        self.assertNotIn("symbol_found", timeout)

    def test_sparse_regex_scan_checks_cancel_even_without_symbol_hits(self):
        (self.root / "sparse.md").write_text(
            "# first\n" + "ordinary\n" * 10_000 + "# first\n", encoding="utf8",
        )
        original = parser._GENERIC_PATTERNS[0][1]
        index = SymbolIndex()
        for opts in ({"local_drive": True}, {"symbol_index": index}):
            cancel = threading.Event()
            seen = []

            def count_lines(line):
                seen.append(line)
                if len(seen) == 6:
                    cancel.set()
                return original.match(line)

            probe = Mock(match=count_lines)
            with self.subTest(mode=list(opts)), patch.object(parser, "_GENERIC_PATTERNS", (("heading", probe),)):
                result = fs.read_file(self.root, "sparse.md", symbol="first", cancel_event=cancel, **opts)
                self.assertEqual(result["error_code"], "SYMBOL_SCAN_CANCELLED")
                self.assertNotIn("symbol_found", result)
                self.assertEqual(len(seen), 6)
        self.assertEqual(index.stats()["cached_files"], 0)

    def test_outline_pagination_result_cache_hits_on_repeated_pages(self):
        """Minor 7: SymbolIndex 重复大纲翻页应命中结果缓存，避免按新 list 对象身份每次 miss。"""
        with fs._OUTLINE_RESULT_CACHE_LOCK:
            fs._OUTLINE_RESULT_CACHE.clear()

        index = SymbolIndex()
        recs1, _, _ = index.get_file_symbols_with_meta(self.root, "many.py")
        recs2, _, _ = index.get_file_symbols_with_meta(self.root, "many.py")
        self.assertIsInstance(recs1, tuple)
        self.assertIs(recs1, recs2)

        with patch.object(fs, "_outline_page", wraps=fs._outline_page) as spy:
            p0_a = fs.outline_file(self.root, "many.py", symbol_index=index, offset=0)
            p0_b = fs.outline_file(self.root, "many.py", symbol_index=index, offset=0)
            p1_a = fs.outline_file(self.root, "many.py", symbol_index=index, offset=300)
            p1_b = fs.outline_file(self.root, "many.py", symbol_index=index, offset=300)
            p0_c = fs.outline_file(self.root, "many.py", symbol_index=index, offset=0)
            p1_c = fs.outline_file(self.root, "many.py", symbol_index=index, offset=300)

            # 6 次翻页请求中仅 2 个唯一页码首次 miss，其余 4 次全部命中（命中率 4/6 >= 2/3）
            self.assertEqual(spy.call_count, 2)
            self.assertEqual(p0_a, p0_b)
            self.assertEqual(p0_a, p0_c)
            self.assertEqual(p1_a, p1_b)
            self.assertEqual(p1_a, p1_c)
            self.assertEqual((p0_a["count"], p0_a["next_offset"]), (300, 300))
            self.assertEqual((p1_a["count"], p1_a["next_offset"]), (24, None))

            # 失效后应重新生成缓存页，不返回陈旧结果
            self.source.write_text(
                self.source.read_text(encoding="utf-8") + "def f325(): return 325\n",
                encoding="utf-8",
            )
            index.invalidate(self.root, ["many.py"])
            p1_after = fs.outline_file(self.root, "many.py", symbol_index=index, offset=300)
            self.assertEqual(spy.call_count, 3)
            self.assertEqual(p1_after["count"], 25)
            self.assertEqual(p1_after["symbols"][-1]["name"], "f325")


class TestSymbolCancellation(unittest.IsolatedAsyncioTestCase):
    async def test_real_mcp_cancellation_stops_worker_before_eof(self):
        import server
        from config import GatewayConfig

        home = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(Path, "home", return_value=home))
        root = home / "demo"
        root.mkdir()
        (root / "many.md").write_text("# first\n" + ("x" * 120 + "\n") * 10_000 + "# first\n", encoding="utf8")
        cfg = GatewayConfig(project_root=root, data_dir=home / "data",
                            public_base_url="http://127.0.0.1:8787", login_password="fixture")
        app = server.build_app(cfg, projects_file=home / "projects.json", shared_symbol_index=SymbolIndex())
        self.addCleanup(server.flush_diag_logs)
        mcp = app.state.mcp
        original = parser.iter_regex_symbols
        for name, args in (
            ("read_file", {"rel_path": "many.md", "symbol": "first"}),
            ("read_files", {"files": [{"path": "many.md", "symbol": "first"}]}),
            ("outline_file", {"rel_path": "many.md"}),
        ):
            started, release, done = threading.Event(), threading.Event(), threading.Event()
            seen = []

            def track(rel_path, lines, is_md):
                def gated():
                    for i, line in enumerate(lines):
                        seen.append(i)
                        if i == 5:
                            started.set()
                            release.wait(3)
                        yield line

                try:
                    yield from original(rel_path, gated(), is_md)
                finally:
                    done.set()

            with self.subTest(tool=name), patch.object(parser, "iter_regex_symbols", track):
                task = asyncio.create_task(mcp.call_tool(name, args))
                try:
                    self.assertTrue(await asyncio.to_thread(started.wait, 3))
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                finally:
                    release.set()
                self.assertTrue(await asyncio.to_thread(done.wait, 3))
                self.assertLess(len(seen), 10)

    def test_outline_file_cache_returns_isolated_copies(self) -> None:
        import tempfile
        import fs_read

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sample.py").write_text("def alpha():\n    return 1\n\ndef beta():\n    return 2\n", encoding="utf-8")
            r1 = fs_read.outline_file(root, "sample.py")
            self.assertTrue(r1["ok"], r1)
            self.assertGreaterEqual(len(r1["symbols"]), 2)
            orig_name = r1["symbols"][0]["name"]
            r1["symbols"][0]["name"] = "MUTATED_BY_CALLER"
            r1["symbols"].append({"name": "INJECTED"})

            r2 = fs_read.outline_file(root, "sample.py")
            self.assertTrue(r2["ok"], r2)
            self.assertEqual(r2["symbols"][0]["name"], orig_name)
            self.assertEqual(len(r2["symbols"]), 2)
