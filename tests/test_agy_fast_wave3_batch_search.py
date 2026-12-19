"""Wave 3.1 单元测试：fs_read.py 瘦身版批量搜索 search_files(queries=[...])、信号量与取消协同。"""
from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import fs_read
from config import GatewayConfig
from server import build_app


class TestAgyFastWave3BatchSearch(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ggw_wave3_batch_"))
        (self.tmp / "alpha.py").write_text(
            "def alpha_fn():\n    return 'ALPHA_TOKEN'\n# ALPHA_TOKEN again\n",
            encoding="utf-8",
        )
        (self.tmp / "beta.py").write_text(
            "def beta_fn():\n    return 'BETA_TOKEN'\n",
            encoding="utf-8",
        )
        sub = self.tmp / "sub"
        sub.mkdir()
        (sub / "gamma.txt").write_text("ALPHA_TOKEN in sub\n", encoding="utf-8")
        (self.tmp / ".env").write_text("SECRET=ALPHA_TOKEN\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_invalid_batch_search_arguments(self) -> None:
        cases = (
            ("missing_pattern", {}, None),
            ("blank_pattern", {"pattern": "   "}, None),
            ("pattern_and_queries", {"pattern": "ALPHA_TOKEN", "queries": [{"pattern": "BETA_TOKEN"}]}, None),
            ("empty_queries", {"queries": []}, None),
            ("over_16_queries", {"queries": [{"pattern": f"tok_{i}"} for i in range(17)]}, "16"),
        )
        for case, arguments, error_hint in cases:
            with self.subTest(case=case):
                result = fs_read.search_files(self.tmp, **arguments)
                self.assertFalse(result["ok"])
                self.assertEqual(result.get("error_code"), "INVALID_ARGS")
                if error_hint is not None:
                    self.assertIn(error_hint, result["error"])

    def test_kind_git_rejected_without_blocking_other_queries(self) -> None:
        res = fs_read.search_files(
            self.tmp,
            queries=[
                {"kind": "git", "pattern": "status"},
                {"kind": "content", "pattern": "BETA_TOKEN"},
            ],
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["batch"])
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["ok_count"], 1)

        first, second = res["results"]
        self.assertFalse(first["ok"])
        self.assertEqual(first.get("error_code"), "INVALID_ARGS")
        self.assertEqual(first.get("kind"), "git")
        self.assertTrue(second["ok"])
        self.assertEqual(second.get("kind"), "content")
        self.assertEqual(second["count"], 1)

    def test_mixed_content_count_files_only_and_glob_ordered(self) -> None:
        res = fs_read.search_files(
            self.tmp,
            queries=[
                {"kind": "content", "pattern": "ALPHA_TOKEN", "output_mode": "count"},
                {"kind": "content", "pattern": "ALPHA_TOKEN", "files_only": True},
                {"kind": "glob", "pattern": "*.py"},
                {"kind": "content", "pattern": "BETA_TOKEN", "expand_symbol": True},
            ],
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["batch"])
        self.assertEqual(res["count"], 4)
        self.assertEqual(res["ok_count"], 4)

        r0, r1, r2, r3 = res["results"]
        # 0: count mode（过滤 .env）
        self.assertEqual(r0["index"], 0)
        self.assertEqual(r0["output_mode"], "count")
        self.assertEqual(r0["file_count"], 2)
        self.assertEqual(r0["total_matches"], 3)
        self.assertNotIn(".env", [c["path"] for c in r0["counts"]])

        # 1: files_only mode
        self.assertEqual(r1["index"], 1)
        self.assertTrue(r1["files_only"])
        self.assertEqual(set(r1["files"]), {"alpha.py", "sub/gamma.txt"})

        # 2: glob mode（转发 list_files）
        self.assertEqual(r2["index"], 2)
        self.assertEqual(r2["kind"], "glob")
        glob_paths = {e["path"] for e in r2["entries"]}
        self.assertEqual(glob_paths, {"alpha.py", "beta.py"})

        # 3: content mode（强制禁用 expand_symbol）
        self.assertEqual(r3["index"], 3)
        self.assertEqual(r3["kind"], "content")
        self.assertFalse(r3.get("expand_symbol", False))
        self.assertEqual(r3["count"], 1)

    def test_two_phase_budget_prevents_starvation_and_rolls_over(self) -> None:
        # 构造高频命中文件，使第 1 条查询远超单条保底配额
        noisy = "\n".join(f"NOISY_HIT_{i:03d} " + ("x" * 120) for i in range(60))
        (self.tmp / "noisy.txt").write_text(noisy + "\n", encoding="utf-8")

        res = fs_read.search_files(
            self.tmp,
            queries=[
                {"kind": "content", "pattern": "NOISY_HIT_", "max_results": 60},
                {"kind": "content", "pattern": "BETA_TOKEN"},
            ],
            max_total_chars=3000,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["ok_count"], 2)
        self.assertEqual(res["budget_chars"], 3000)

        r0, r1 = res["results"]
        # 首条被截断在保底配额内，不会饿死第 2 条
        self.assertTrue(r0["ok"])
        self.assertTrue(r0["truncated"])
        self.assertLess(r0["count"], 60)

        self.assertTrue(r1["ok"])
        self.assertEqual(r1["count"], 1)
        self.assertFalse(r1["truncated"])
        self.assertEqual(r1["matches"][0]["path"], "beta.py")

        # 反向验证余量滚存：第 1 条轻查询未用完配额，滚存给第 2 条高频查询
        res_rollover = fs_read.search_files(
            self.tmp,
            queries=[
                {"kind": "content", "pattern": "BETA_TOKEN"},
                {"kind": "content", "pattern": "NOISY_HIT_", "max_results": 60},
            ],
            max_total_chars=3000,
        )
        self.assertTrue(res_rollover["ok"])
        self.assertGreater(
            res_rollover["results"][1]["count"],
            r0["count"],
            "首条轻查询的未用完配额应滚存给第 2 条高频查询",
        )

    def test_rg_semaphore_balanced_on_timeout_and_normal_calls(self) -> None:
        # 1) 正常批量调用后，4 个信号量槽位全部归还
        res = fs_read.search_files(
            self.tmp,
            queries=[
                {"pattern": "ALPHA_TOKEN"},
                {"pattern": "BETA_TOKEN"},
                {"pattern": "alpha_fn"},
                {"pattern": "beta_fn"},
            ],
        )
        self.assertTrue(res["ok"])

        # 尝试抢占全部 4 个槽位，确认没有泄漏
        acquired_count = 0
        try:
            for _ in range(4):
                self.assertTrue(fs_read._RG_SEMAPHORE.acquire(blocking=False))
                acquired_count += 1
            # 第 5 次应失败（BoundedSemaphore 上限为 4）
            self.assertFalse(fs_read._RG_SEMAPHORE.acquire(blocking=False))

            # 2) 当信号量全被占满且超时为极短值时，_search_with_rg 应安全返回 ([], True) 且不误调 release()
            with patch.object(fs_read, "_find_rg", return_value="rg"):
                timeout_res = fs_read._search_with_rg(
                    self.tmp,
                    self.tmp,
                    "ALPHA_TOKEN",
                    False,
                    10,
                    deadline=time.monotonic() + 0.02,
                )
            self.assertEqual(timeout_res, ([], True))
            # 确认未被误 release：仍然无法 acquire
            self.assertFalse(fs_read._RG_SEMAPHORE.acquire(blocking=False))
        finally:
            for _ in range(acquired_count):
                fs_read._RG_SEMAPHORE.release()

        # 验证归还后再次完全配平（如果误 release 会抛 ValueError）
        with self.assertRaises(ValueError):
            fs_read._RG_SEMAPHORE.release()

    def test_rg_cancel_event_kills_subprocess_and_releases_semaphore(self) -> None:
        # 用一个阻塞输出的子进程模拟慢 rg，验证 cancel_event 立即 kill + wait 回收
        real_popen = subprocess.Popen
        spawned_procs: list[subprocess.Popen] = []

        def fake_popen(cmd, **kwargs):
            # 启动一个长时间睡眠的 python 子进程替代 rg
            p = real_popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            spawned_procs.append(p)
            return p

        cancel_evt = threading.Event()
        timer = threading.Timer(0.15, cancel_evt.set)
        timer.daemon = True
        timer.start()

        start_t = time.monotonic()
        try:
            with patch.object(fs_read, "_find_rg", return_value="fake_rg"), patch.object(
                fs_read.subprocess, "Popen", side_effect=fake_popen
            ):
                out = fs_read._search_with_rg(
                    self.tmp,
                    self.tmp,
                    "ALPHA_TOKEN",
                    False,
                    10,
                    cancel_event=cancel_evt,
                    deadline=time.monotonic() + 10.0,
                )
        finally:
            timer.cancel()

        elapsed = time.monotonic() - start_t
        self.assertLess(elapsed, 3.0)
        self.assertEqual(out, ([], True))
        self.assertEqual(len(spawned_procs), 1)
        self.assertIsNotNone(spawned_procs[0].poll(), "子进程必须已被 kill 并 wait 回收")

        # 验证信号量已正常释放
        self.assertTrue(fs_read._RG_SEMAPHORE.acquire(blocking=False))
        fs_read._RG_SEMAPHORE.release()

    def test_mcp_search_files_schema_json_str_coercion_call_and_instructions(self) -> None:
        data_dir = Path(tempfile.mkdtemp(prefix="ggw_wave3_data_"))
        self.addCleanup(shutil.rmtree, data_dir, True)
        cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=self.tmp.resolve(),
            data_dir=data_dir,
            login_password="pw",
            port=8787,
            allow_write=False,
            exec_armed=False,
            enable_dispatch=True,
        )
        app = build_app(cfg, projects_file=data_dir / "projects.json")
        mcp = app.state.mcp

        # 1) instructions 总长 <= 1500 且保留 v4 派发纪律（去除 12 轮硬上限，改为进展驱动）
        instr = getattr(mcp, "instructions", "") or ""
        self.assertLessEqual(len(instr), 1500, f"instructions 过长：{len(instr)} 字符")
        self.assertIn("场景 → 工具路由", instr)
        self.assertIn("v4", instr)
        self.assertIn("wait_s=15", instr)
        self.assertNotIn("12 轮", instr)
        self.assertIn("log_bytes_delta", instr)
        self.assertIn("health_status", instr)

        async def _verify_mcp() -> tuple[dict, dict, dict]:
            tools = await mcp.list_tools()
            sf_tool = next(t for t in tools if t.name == "search_files")
            schema = sf_tool.inputSchema
            dumped = json.dumps(schema, ensure_ascii=False)
            self.assertNotIn("$defs", dumped)
            self.assertNotIn("$ref", dumped)
            q_schema = schema["properties"]["queries"]
            self.assertIn("anyOf", q_schema)
            arr_branch = next(x for x in q_schema["anyOf"] if x.get("type") == "array")
            self.assertEqual(arr_branch.get("maxItems"), 16)
            self.assertEqual(arr_branch["items"]["properties"]["kind"]["enum"], ["content", "glob"])
            self.assertEqual(
                arr_branch["items"]["properties"]["output_mode"]["enum"],
                ["content", "files_only", "count"],
            )

            # 2) 原生 list 调用 queries[]
            res_list_blocks = await mcp.call_tool(
                "search_files",
                {
                    "queries": [
                        {"kind": "content", "pattern": "ALPHA_TOKEN", "output_mode": "count"},
                        {"kind": "glob", "pattern": "*.py"},
                    ]
                },
            )
            txt1 = res_list_blocks[0][0].text if isinstance(res_list_blocks, tuple) else res_list_blocks[0].text
            out_list = json.loads(txt1)

            # 3) JSON 字符串 queries 经 BeforeValidator(_coerce_json_list) 反序列化
            json_str_queries = json.dumps(
                [{"kind": "content", "pattern": "BETA_TOKEN"}],
                ensure_ascii=False,
            )
            res_str_blocks = await mcp.call_tool(
                "search_files",
                {"queries": json_str_queries},
            )
            txt2 = res_str_blocks[0][0].text if isinstance(res_str_blocks, tuple) else res_str_blocks[0].text
            out_str = json.loads(txt2)

            return schema, out_list, out_str

        _, out_list, out_str = asyncio.run(_verify_mcp())
        self.assertTrue(out_list["ok"])
        self.assertTrue(out_list["batch"])
        self.assertEqual(out_list["budget_chars"], 24000)
        self.assertEqual(out_list["ok_count"], 2)
        self.assertEqual(out_list["results"][0]["output_mode"], "count")
        self.assertEqual(out_list["results"][1]["kind"], "glob")

        self.assertTrue(out_str["ok"])
        self.assertTrue(out_str["batch"])
        self.assertEqual(out_str["ok_count"], 1)
        self.assertEqual(out_str["results"][0]["matches"][0]["path"], "beta.py")

    def test_small_explicit_budget_no_tail_starvation(self) -> None:
        """P2-2 回归：4 条查询 + 极小预算 max_total_chars=3000 时，末条查询不被饿死。"""
        for idx in range(3):
            content = "\n".join(
                f"HEAVY_{idx}_{line_i:03d} " + ("z" * 100) for line_i in range(40)
            )
            (self.tmp / f"heavy_{idx}.txt").write_text(content + "\n", encoding="utf-8")

        res = fs_read.search_files(
            self.tmp,
            queries=[
                {"kind": "content", "pattern": "HEAVY_0_", "max_results": 40},
                {"kind": "content", "pattern": "HEAVY_1_", "max_results": 40},
                {"kind": "content", "pattern": "HEAVY_2_", "max_results": 40},
                {"kind": "content", "pattern": "BETA_TOKEN"},
            ],
            max_total_chars=3000,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["ok_count"], 4)
        tail = res["results"][3]
        self.assertTrue(tail["ok"])
        self.assertEqual(tail["count"], 1)
        self.assertFalse(tail["truncated"])
        self.assertEqual(tail["matches"][0]["path"], "beta.py")

    def test_search_files_error_codes_and_engine_populated(self) -> None:
        """W1-3: 所有 search_files / list_files 失败路径必须返回非空 error_code 与 engine。"""
        # 单查各类校验失败
        r_empty = fs_read._search_files_single(self.tmp, "")
        self.assertFalse(r_empty["ok"])
        self.assertEqual(r_empty.get("error_code"), "EMPTY_PATTERN")
        self.assertEqual(r_empty.get("engine"), "validation")

        r_long = fs_read.search_files(self.tmp, pattern="x" * (fs_read._MAX_SEARCH_PATTERN_LEN + 1))
        self.assertFalse(r_long["ok"])
        self.assertEqual(r_long.get("error_code"), "PATTERN_TOO_LONG")
        self.assertEqual(r_long.get("engine"), "validation")

        r_mode = fs_read.search_files(self.tmp, pattern="ALPHA_TOKEN", output_mode="bad_mode")
        self.assertFalse(r_mode["ok"])
        self.assertEqual(r_mode.get("error_code"), "INVALID_OUTPUT_MODE")
        self.assertEqual(r_mode.get("engine"), "validation")

        r_sub_missing = fs_read.search_files(self.tmp, pattern="ALPHA_TOKEN", subpath="no_such_dir")
        self.assertFalse(r_sub_missing["ok"])
        self.assertEqual(r_sub_missing.get("error_code"), "INVALID_SUBPATH")
        self.assertEqual(r_sub_missing.get("engine"), "validation")

        # 单文件路径传入 subpath：直接兼容单文件搜索（消除高频 INVALID_SUBPATH 误报）
        r_sub_file = fs_read.search_files(self.tmp, pattern="ALPHA_TOKEN", subpath="alpha.py")
        self.assertTrue(r_sub_file["ok"], f"单文件 subpath 应直接命中，实际: {r_sub_file}")
        self.assertGreaterEqual(r_sub_file["count"], 1)
        self.assertTrue(all(m["path"] == "alpha.py" for m in r_sub_file["matches"]))

        r_sub_file_cnt = fs_read.search_files(
            self.tmp, pattern="ALPHA_TOKEN", subpath="alpha.py", output_mode="count"
        )
        self.assertTrue(r_sub_file_cnt["ok"])
        self.assertEqual(r_sub_file_cnt.get("total_matches"), r_sub_file["count"])

        # 敏感单文件仍由 is_sensitive_path 拦截，不因支持单文件而绕过
        (self.tmp / ".env").write_text("ALPHA_TOKEN=secret\n", encoding="utf-8")
        r_sub_sens = fs_read.search_files(self.tmp, pattern="ALPHA_TOKEN", subpath=".env")
        self.assertFalse(r_sub_sens["ok"])
        self.assertEqual(r_sub_sens.get("error_code"), "SENSITIVE_PATH")

        r_escape = fs_read.search_files(self.tmp, pattern="ALPHA_TOKEN", subpath="../outside")
        self.assertFalse(r_escape["ok"])
        self.assertEqual(r_escape.get("error_code"), "PATH_ESCAPE")
        self.assertEqual(r_escape.get("engine"), "validation")

        r_regex = fs_read.search_files(self.tmp, pattern="[unclosed", is_regex=True)
        self.assertFalse(r_regex["ok"])
        self.assertEqual(r_regex.get("error_code"), "INVALID_REGEX")
        self.assertEqual(r_regex.get("engine"), "validation")

        # 批量模式：单文件 subpath 正常命中，不存在路径仍返回 INVALID_SUBPATH
        r_batch_single_file = fs_read.search_files(
            self.tmp,
            queries=[
                {"kind": "content", "pattern": "ALPHA_TOKEN", "subpath": "alpha.py"},
            ],
        )
        self.assertTrue(r_batch_single_file["ok"])
        self.assertEqual(r_batch_single_file["ok_count"], 1)
        self.assertTrue(all(m["path"] == "alpha.py" for m in r_batch_single_file["results"][0]["matches"]))

        # 批量全失败时顶层必须带 engine="batch" 与非空 error_code
        r_batch_fail = fs_read.search_files(
            self.tmp,
            queries=[
                {"kind": "content", "pattern": "ALPHA_TOKEN", "subpath": "no_such_file.py"},
                {"kind": "glob", "pattern": "*.py", "subpath": "no_such_dir"},
            ],
        )
        self.assertFalse(r_batch_fail["ok"])
        self.assertEqual(r_batch_fail.get("engine"), "batch")
        self.assertEqual(r_batch_fail.get("error_code"), "INVALID_SUBPATH")
        self.assertEqual(r_batch_fail["results"][0].get("error_code"), "INVALID_SUBPATH")
        self.assertEqual(r_batch_fail["results"][1].get("error_code"), "INVALID_SUBPATH")

    def test_rg_static_iglob_and_known_safe_index_skips_realpath(self) -> None:
        """W1-3: 静态 --iglob 预构建元组存在，且 IndexDaemon READY 时跳过已索引文件的 resolve_safe_path。"""
        from v3_index import IndexDaemon

        self.assertIsInstance(fs_read._RG_SKIP_DIR_ARGS, tuple)
        self.assertIsInstance(fs_read._RG_EXCLUDE_ASSETS_ARGS, tuple)
        self.assertIn("--iglob", fs_read._RG_SKIP_DIR_ARGS)
        self.assertGreater(len(fs_read._RG_EXCLUDE_ASSETS_ARGS), len(fs_read._RG_SKIP_DIR_ARGS))

        daemon = IndexDaemon(enable_watcher=False)
        try:
            idx = daemon.get_index(self.tmp, create=True)
            assert idx is not None
            self.assertTrue(idx.warm_sync())

            with patch.object(
                fs_read,
                "resolve_safe_path",
                wraps=fs_read.resolve_safe_path,
            ) as spy_resolve:
                res = fs_read.search_files(
                    self.tmp,
                    pattern="ALPHA_TOKEN",
                    index_daemon=daemon,
                )
            self.assertTrue(res["ok"])
            paths = {m["path"] for m in res["matches"]}
            self.assertEqual(paths, {"alpha.py", "sub/gamma.txt"})
            self.assertNotIn(".env", paths)
            # 当走 rg 引擎且命中文件均在 READY 索引内时，不应再逐文件调用 resolve_safe_path
            if res.get("engine") == "rg":
                self.assertEqual(spy_resolve.call_count, 0)
        finally:
            daemon.shutdown()

    def test_python_fallback_merges_binary_probe_and_read(self) -> None:
        """W1-3: Python 回退单次 read_bytes() 合并 NUL 探测与解码，正确跳过二进制文件。"""
        (self.tmp / "bin_blob.dat").write_bytes(b"ALPHA_TOKEN\x00binary_payload")
        with patch.object(fs_read, "_find_rg", return_value=None), patch.object(
            fs_read,
            "_is_binary",
            side_effect=AssertionError("不应再额外调用 _is_binary 重复开文件"),
        ):
            res = fs_read.search_files(self.tmp, pattern="ALPHA_TOKEN")
        self.assertTrue(res["ok"])
        self.assertEqual(res.get("engine"), "python")
        paths = {m["path"] for m in res["matches"]}
        self.assertEqual(paths, {"alpha.py", "sub/gamma.txt"})
        self.assertNotIn("bin_blob.dat", paths)

    def test_h1_5_search_depth_64_finds_15_level_deep_file(self) -> None:
        """H1-5: _SEARCH_MAX_DEPTH 提升至 64，15 层深目录文件在 rg 与 Python 回退下均可搜到。"""
        import fs_common

        self.assertEqual(fs_common._SEARCH_MAX_DEPTH, 64)
        self.assertEqual(fs_read._SEARCH_MAX_DEPTH, 64)

        deep_dir = self.tmp
        for level in range(1, 16):
            deep_dir = deep_dir / f"d{level:02d}"
        deep_dir.mkdir(parents=True, exist_ok=True)
        target = deep_dir / "deep_target.py"
        target.write_text("DEEP_LEVEL_15_TOKEN = True\n", encoding="utf-8")
        expected_rel = target.relative_to(self.tmp).as_posix()

        # 1) 默认引擎（优先 rg）
        res_default = fs_read.search_files(self.tmp, pattern="DEEP_LEVEL_15_TOKEN")
        self.assertTrue(res_default["ok"], res_default)
        self.assertIn(expected_rel, {m["path"] for m in res_default["matches"]})

        # 2) Python 回退引擎
        with patch.object(fs_read, "_find_rg", return_value=None):
            res_py = fs_read.search_files(self.tmp, pattern="DEEP_LEVEL_15_TOKEN")
        self.assertTrue(res_py["ok"], res_py)
        self.assertEqual(res_py.get("engine"), "python")
        self.assertIn(expected_rel, {m["path"] for m in res_py["matches"]})


if __name__ == "__main__":
    unittest.main()
