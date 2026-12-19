"""性能优化裁决与并发写入锁加固回归测试。"""
from __future__ import annotations

import asyncio
import gc
import io
import json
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

GATEWAY_DIR = Path(__file__).resolve().parent.parent
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import admin  # noqa: E402
import fs_backup  # noqa: E402
import fs_common  # noqa: E402
import fs_read  # noqa: E402
import fs_tools  # noqa: E402
import path_guard  # noqa: E402
from config import GatewayConfig  # noqa: E402
from jobs import JobManager  # noqa: E402
from server import build_app, flush_diag_logs  # noqa: E402
from v3_state import OAuthRepo, StateDB, TelemetryBuffer  # noqa: E402


class PerformanceAndConcurrencyHardeningTests(unittest.TestCase):
    def test_search_files_only_rg_uses_files_with_matches_no_premature_truncation(self) -> None:
        """单文件 80 次命中时，files_only=True(max_results=50) 不得提前截断漏掉其它文件。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            (proj / "a_many.py").write_text(
                "\n".join(f"x_{i} = 'NEEDLE_TOKEN'" for i in range(80)) + "\n",
                encoding="utf-8",
            )
            for idx in range(3):
                (proj / f"z_other_{idx}.py").write_text("val = 'NEEDLE_TOKEN'\n", encoding="utf-8")

            res = fs_tools.search_files(proj, "NEEDLE_TOKEN", files_only=True, max_results=50)
            self.assertTrue(res["ok"], res)
            self.assertFalse(res["truncated"], res)
            self.assertEqual(
                set(res["files"]),
                {"a_many.py", "z_other_0.py", "z_other_1.py", "z_other_2.py"},
            )

    def test_list_files_default_max_entries_and_explicit_override(self) -> None:
        """list_files 默认上限收敛为 400，显式传 max_entries 可放大至 2000。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            for i in range(420):
                (proj / f"f_{i:04d}.txt").write_text("x", encoding="utf-8")

            default_res = fs_tools.list_files(proj)
            self.assertTrue(default_res["ok"])
            self.assertEqual(default_res["count"], 400)
            self.assertTrue(default_res["truncated"])

            expanded_res = fs_tools.list_files(proj, max_entries=500)
            self.assertTrue(expanded_res["ok"])
            self.assertEqual(expanded_res["count"], 420)
            self.assertFalse(expanded_res["truncated"])

    def test_jobs_list_early_stop_by_reverse_job_id(self) -> None:
        """list_jobs 按 job_id 倒序早停，limit=3 时不应全量读取所有 meta.json。"""
        with tempfile.TemporaryDirectory() as td:
            jm = JobManager(Path(td))
            for i in range(15):
                jid = f"job_20261202_1000{i:02d}_abcdef"
                jdir = jm.jobs_dir / jid
                jdir.mkdir(parents=True, exist_ok=True)
                meta = {
                    "job_id": jid,
                    "kind": "command",
                    "profile": None,
                    "command": f"echo {i}",
                    "state": "completed",
                    "exit_code": 0,
                    "duration_ms": 10,
                    "idle_seconds": 0.0,
                    "created_at": 1000.0 + i,
                }
                (jdir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")

            read_calls = 0
            orig_load = jm._load_meta

            def _counting_load(jid: str):
                nonlocal read_calls
                read_calls += 1
                return orig_load(jid)

            with mock.patch.object(jm, "_load_meta", side_effect=_counting_load):
                res = jm.list_jobs(include_finished=True, limit=3)

            self.assertTrue(res["ok"])
            self.assertEqual(res["count"], 3)
            self.assertEqual(
                [j["job_id"] for j in res["jobs"]],
                [
                    "job_20261202_100014_abcdef",
                    "job_20261202_100013_abcdef",
                    "job_20261202_100012_abcdef",
                ],
            )
            self.assertLessEqual(read_calls, 7)

    def test_oauth_store_and_projects_mtime_cache_invalidation(self) -> None:
        """OAuthRepo.load_access_token 与 admin.load_projects 命中缓存且写后自动失效。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = StateDB(data_dir=root / "oauth")
            try:
                store = OAuthRepo(db, access_token_ttl_s=3600, auth_code_ttl_s=60)
                tok = store.issue_token("cid-1", ["gateway"], None)

                # write-through 内存缓存命中：load_access_token 不再查询 SQLite
                first = store.load_access_token(tok.token)
                self.assertIsNotNone(first)
                with (
                    mock.patch.object(db, "get_oauth_token", side_effect=AssertionError("应命中内存缓存")),
                    mock.patch.object(db, "list_active_oauth_tokens", side_effect=AssertionError("应命中内存缓存")),
                ):
                    second = store.load_access_token(tok.token)
                    self.assertIsNotNone(second)
                    self.assertEqual(second.client_id, "cid-1")

                # revoke 后缓存失效，立即返回 None
                self.assertTrue(store.revoke_token(tok.token))
                self.assertIsNone(store.load_access_token(tok.token))
            finally:
                db.close()

            # admin.load_projects 缓存命中与写后失效
            pfile = root / "projects.json"
            admin.save_projects(pfile, {"projects": {"demo": str(root)}, "active": "demo", "recent": [], "default": "demo"})
            d1 = admin.load_projects(pfile)
            self.assertEqual(d1["active"], "demo")
            with mock.patch("admin._read_projects_unlocked", side_effect=AssertionError("应命中项目缓存")):
                d2 = admin.load_projects(pfile)
                self.assertEqual(d2["active"], "demo")

            admin.save_projects(pfile, {"projects": {"demo2": str(root)}, "active": "demo2", "recent": [], "default": "demo2"})
            d3 = admin.load_projects(pfile)
            self.assertEqual(d3["active"], "demo2")

    def test_batch_edit_coalesces_backup_index_writes_and_concurrent_write_safety(self) -> None:
        """batch_edit 5 文件仅触发 1 次备份事务提交，且多线程并发写入无坏索引/异常。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            for i in range(5):
                (proj / f"m_{i}.py").write_text(f"VAL = {i}\n", encoding="utf-8")

            with mock.patch(
                "fs_backup._commit_backup_records_unlocked",
                wraps=fs_backup._commit_backup_records_unlocked,
            ) as spy_save:
                res = fs_tools.batch_edit(
                    proj,
                    [
                        {"path": f"m_{i}.py", "old_text": f"VAL = {i}", "new_text": f"VAL = {i + 10}"}
                        for i in range(5)
                    ],
                    data_dir=data_dir,
                )
                self.assertTrue(res["ok"], res)
                self.assertEqual(spy_save.call_count, 1)

            undone = fs_tools.undo_edit(data_dir, proj)
            self.assertTrue(undone["ok"], undone)
            self.assertEqual((proj / "m_0.py").read_text(encoding="utf-8"), "VAL = 0\n")

            # 多线程并发 write_file + edit_file 竞争测试
            (proj / "shared.py").write_text("X = 0\n", encoding="utf-8")

            def _worker(idx: int) -> dict:
                return fs_tools.write_file(
                    proj,
                    "shared.py",
                    f"X = {idx}\n",
                    overwrite=True,
                    data_dir=data_dir,
                )

            with ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(_worker, range(12)))
            self.assertTrue(all(r["ok"] for r in results), results)
            # backups.sqlite3 必须位于 data_dir 根目录且 list_backups 返回完整合法列表
            self.assertTrue((data_dir / "backups.sqlite3").is_file())
            self.assertFalse((data_dir / "backups" / "backups.sqlite3").exists())
            listed = fs_backup.list_backups(data_dir, limit=50)
            self.assertIsInstance(listed, list)
            self.assertGreaterEqual(len(listed), 12)

    def test_telemetry_enriched_fields_and_async_write_tools(self) -> None:
        """StateDB.tool_telemetry 落库记录 engine/truncated 字段，且写工具经 async 入口正常执行。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            (proj / "a.py").write_text("hello = 'world'\n", encoding="utf-8")
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="test-password",
                allow_write=True,
                enable_dispatch=False,
            )
            db = StateDB(data_dir=data_dir)
            tbuf = TelemetryBuffer(db)
            try:
                app = build_app(cfg, shared_state_db=db, shared_telemetry_buffer=tbuf)
                mcp = app.state.mcp

                async def _run():
                    await mcp.call_tool("search_files", {"pattern": "world"})
                    await mcp.call_tool(
                        "edit_file",
                        {"rel_path": "a.py", "old_text": "world", "new_text": "gateway"},
                    )
                    await mcp.call_tool("undo_edit", {})

                asyncio.run(_run())
                tbuf.flush_now()
                flush_diag_logs()
                self.assertEqual((proj / "a.py").read_text(encoding="utf-8"), "hello = 'world'\n")
                self.assertFalse((data_dir / "tool_calls.jsonl").exists())

                rows = db.query_recent_telemetry(limit=20)
                sf_row = next(r for r in rows if r["tool_name"] == "search_files")
                self.assertIn(sf_row.get("engine"), ("rg", "python"))
                self.assertIn("truncated", sf_row)
            finally:
                db.close()

    def test_find_rg_env_override_cache_and_iglob_skip_dirs(self) -> None:
        """_find_rg 支持环境变量覆盖与探测缓存；_search_with_rg 使用 --iglob 排除目录。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            fake_rg = proj / "fake_rg.exe"
            fake_rg.write_text("stub", encoding="utf-8")

            fs_read.reset_rg_cache()
            try:
                with mock.patch.dict(os.environ, {"GEMINI_GATEWAY_RG_PATH": str(fake_rg)}, clear=False):
                    self.assertEqual(fs_read._find_rg(), str(fake_rg))

                # 未命中时缓存短 TTL，不重复扫 shutil.which
                fs_read.reset_rg_cache()
                with (
                    mock.patch.dict(os.environ, {"GEMINI_GATEWAY_RG_PATH": ""}, clear=False),
                    mock.patch.object(fs_read.shutil, "which", return_value=None) as spy_which,
                    mock.patch.object(fs_read, "_iter_rg_fallback_candidates", return_value=[]),
                ):
                    self.assertIsNone(fs_read._find_rg())
                    self.assertIsNone(fs_read._find_rg())
                    self.assertEqual(spy_which.call_count, 1)

                # _search_with_rg 必须使用 --iglob 排除 _SKIP_DIRS（含 usersettings/memorycaptures）
                captured_cmds: list[list[str]] = []

                class _DummyProc:
                    stdout = io.StringIO("")
                    returncode = 1

                    def poll(self):
                        return 1

                    def wait(self, timeout=None):
                        return 1

                    def terminate(self):
                        pass

                    def kill(self):
                        pass

                def _fake_popen(cmd, **kwargs):
                    captured_cmds.append(list(cmd))
                    return _DummyProc()

                with (
                    mock.patch.object(fs_read, "_find_rg", return_value=str(fake_rg)),
                    mock.patch.object(fs_read.subprocess, "Popen", side_effect=_fake_popen),
                ):
                    res = fs_read._search_with_rg(proj, proj, "needle", False, 10)
                    self.assertEqual(res, [])
                self.assertEqual(len(captured_cmds), 1)
                cmd = captured_cmds[0]
                self.assertIn("--iglob", cmd)
                self.assertIn("!usersettings/**", cmd)
                self.assertIn("!memorycaptures/**", cmd)
                self.assertNotIn("!Usersettings/**", cmd)
            finally:
                fs_read.reset_rg_cache()

    def test_search_files_only_python_fallback_no_premature_truncation(self) -> None:
        """强制走 Python 回退引擎时，单文件多次命中 + files_only=True 必须在首次命中后立即 break。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            (proj / "a_many.py").write_text(
                "\n".join(f"x_{i} = 'NEEDLE_TOKEN'" for i in range(80)) + "\n",
                encoding="utf-8",
            )
            for idx in range(3):
                (proj / f"z_other_{idx}.py").write_text("val = 'NEEDLE_TOKEN'\n", encoding="utf-8")

            with mock.patch.object(fs_read, "_find_rg", return_value=None):
                res = fs_tools.search_files(proj, "NEEDLE_TOKEN", files_only=True, max_results=50)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["engine"], "python")
            self.assertFalse(res["truncated"], res)
            self.assertEqual(
                set(res["files"]),
                {"a_many.py", "z_other_0.py", "z_other_1.py", "z_other_2.py"},
            )

    def test_walk_entries_junction_guard_and_sensitive_walk_path(self) -> None:
        """_walk_entries 仅对目录做 junction 检查；is_sensitive_walk_path 与 is_sensitive_path 规则一致且不调 realpath。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(os.path.realpath(td))
            (proj / "good_dir").mkdir()
            (proj / "good_dir" / "a.py").write_text("x = 1\n", encoding="utf-8")
            (proj / "junc_dir").mkdir()
            (proj / "junc_dir" / "secret.py").write_text("secret = 1\n", encoding="utf-8")
            (proj / ".env").write_text("API_KEY=123\n", encoding="utf-8")
            (proj / ".env.example").write_text("API_KEY=\n", encoding="utf-8")
            (proj / "id_rsa").write_text("KEY\n", encoding="utf-8")

            junc_checks: list[str] = []

            def _fake_isjunction(p):
                junc_checks.append(str(p))
                return Path(p).name == "junc_dir"

            with mock.patch.object(os.path, "isjunction", side_effect=_fake_isjunction, create=True):
                walked = list(fs_read._walk_entries(proj, max_depth=3, sort=True))

            walked_rels = {p.relative_to(proj).as_posix() for p, _, _ in walked}
            self.assertIn("good_dir/a.py", walked_rels)
            self.assertNotIn("junc_dir", walked_rels)
            self.assertNotIn("junc_dir/secret.py", walked_rels)
            # junction 检查仅针对目录项，不对普通文件触发
            self.assertTrue(all(Path(p).is_dir() for p in junc_checks), junc_checks)

            # is_sensitive_walk_path 规则与 is_sensitive_path 一致，且不调用 os.path.realpath
            with mock.patch.object(path_guard.os.path, "realpath", side_effect=AssertionError("不应调用 realpath")):
                self.assertTrue(path_guard.is_sensitive_walk_path(proj / ".env"))
                self.assertFalse(path_guard.is_sensitive_walk_path(proj / ".env.example"))
                self.assertTrue(path_guard.is_sensitive_walk_path(proj / "id_rsa"))
                self.assertTrue(path_guard.is_sensitive_walk_path(proj / ".git" / "config"))
                self.assertFalse(path_guard.is_sensitive_walk_path(proj / "good_dir" / "a.py"))

    def test_read_file_large_streaming_and_outline_volume_guard(self) -> None:
        """超阈值大文件 read_file 走无状态流式读取，outline_file 跳过 ast.parse 走轻量正则。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            big_py = proj / "big.py"
            body = "\n".join(f"def fn_{i}():\n    return {i}" for i in range(120)) + "\n"
            big_py.write_bytes(b"\xef\xbb\xbf" + body.encode("utf-8"))

            # 1) > _STREAM_READ_THRESHOLD_BYTES 且 <= _STREAM_SKIP_LINE_COUNT_BYTES：精确计行且不调 _read_text_with_meta
            with (
                mock.patch.object(fs_read, "_STREAM_READ_THRESHOLD_BYTES", 128),
                mock.patch.object(fs_read, "_STREAM_SKIP_LINE_COUNT_BYTES", 1024 * 1024),
                mock.patch.object(fs_read, "_read_text_with_meta", side_effect=AssertionError("大文件不应全量读取")),
            ):
                res = fs_read.read_file(proj, "big.py", start_line=1, end_line=4)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["total_lines"], 240)
            self.assertTrue(res["lines_truncated"])
            self.assertIn("1| def fn_0():", res["content"])
            self.assertIn("4|     return 1", res["content"])

            # 2) > _STREAM_SKIP_LINE_COUNT_BYTES：跳过全量计行并在 notice 标注大文件流式模式
            with (
                mock.patch.object(fs_read, "_STREAM_READ_THRESHOLD_BYTES", 128),
                mock.patch.object(fs_read, "_STREAM_SKIP_LINE_COUNT_BYTES", 256),
                mock.patch.object(fs_read, "_count_lines_binary", side_effect=AssertionError("超大文件不应全量计行")),
            ):
                res_huge = fs_read.read_file(proj, "big.py", start_line=3, end_line=6)
            self.assertTrue(res_huge["ok"], res_huge)
            self.assertIsNone(res_huge["total_lines"])
            self.assertTrue(res_huge["lines_truncated"])
            self.assertIn("大文件流式模式", res_huge.get("notice", ""))
            self.assertIn("3| def fn_1():", res_huge["content"])

            # 3) outline_file 体积护栏：跳过 ast.parse 改走流式正则
            with (
                mock.patch.object(fs_read, "_MAX_OUTLINE_BYTES", 128),
                mock.patch("ast.parse", side_effect=AssertionError("大文件不应调用 ast.parse")),
            ):
                out = fs_read.outline_file(proj, "big.py")
            self.assertTrue(out["ok"], out)
            self.assertGreaterEqual(out["count"], 120)
            self.assertEqual(out["symbols"][0]["name"], "fn_0")
            self.assertIn("跳过完整 AST", out.get("notice", ""))

    def test_workspace_snapshot_truncation_flag_git_merge_and_instr_cap(self) -> None:
        """workspace_snapshot 返回截断标识、融合 Git 深层变更且对超大指令文件限长读取。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(os.path.realpath(td))
            for i in range(8):
                (proj / f"f_{i}.py").write_text(f"v = {i}\n", encoding="utf-8")
            deep_dir = proj / "a" / "b" / "c"
            deep_dir.mkdir(parents=True)
            (deep_dir / "deep_changed.py").write_text("deep = True\n", encoding="utf-8")
            (proj / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (proj / "AGENTS.md").write_text("A" * (80 * 1024), encoding="utf-8")

            def _fake_subproc_run(cmd, **kwargs):
                args = list(cmd[1:])
                while len(args) >= 2 and args[0] == "-c":
                    args = args[2:]
                if args[:2] == ["rev-parse", "--show-toplevel"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=str(proj) + "\n", stderr="")
                if args[:1] == ["status"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout="## main\n M a/b/c/deep_changed.py\n?? .env\n",
                        stderr="",
                    )
                if args[:1] == ["log"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="abc1234 init\n", stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

            with (
                mock.patch.object(fs_read, "_MTIME_SCAN_TIME_BUDGET_S", 0.0),
                mock.patch.object(fs_read.subprocess, "run", side_effect=_fake_subproc_run),
                mock.patch(
                    "v3_index.git_engine.get_git_status_fast",
                    return_value={
                        "ok": True,
                        "branch": "main",
                        "status": " M a/b/c/deep_changed.py\n?? .env\n",
                        "recent_log": "abc1234 init\n",
                    },
                ),
            ):
                snap = fs_read.workspace_snapshot(proj)

            self.assertTrue(snap["ok"], snap)
            self.assertTrue(snap["recent_files_truncated"])
            self.assertIn("git_status", snap["recent_files_scope"])
            self.assertIn("a/b/c/deep_changed.py", snap["recent_files"])
            self.assertNotIn(".env", snap["recent_files"])
            self.assertEqual(len(snap["instruction_files"]), 1)
            instr = snap["instruction_files"][0]
            self.assertTrue(instr["truncated"])
            self.assertLessEqual(len(instr["content"].encode("utf-8")), fs_common._SNAPSHOT_INSTR_MAX_BYTES)

    def test_file_locks_weak_reference_gc(self) -> None:
        """_FILE_LOCKS 使用 WeakValueDictionary，释放强引用并 GC 后自动回收。"""
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "ephemeral_lock_test.py"
            target.write_text("x = 1\n", encoding="utf-8")
            key = os.path.normcase(os.path.realpath(str(target)))

            lock = fs_common._get_file_lock(target)
            self.assertIn(key, fs_common._FILE_LOCKS)
            self.assertIs(fs_common._get_file_lock(target), lock)

            del lock
            gc.collect()
            self.assertNotIn(key, fs_common._FILE_LOCKS)

    def test_read_semaphore_cross_event_loops_and_concurrency_cap(self) -> None:
        """跨两个独立事件循环使用只读信号量无报错，且 GW_MAX_CONCURRENT_READS 严格限制并发峰值并计入 duration_ms。"""
        import server as server_mod

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            proj.mkdir()
            (proj / "a.py").write_text("x = 1\n", encoding="utf-8")
            data_dir = Path(td) / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
            )
            db = StateDB(data_dir=data_dir)
            tbuf = TelemetryBuffer(db)
            try:
                app = build_app(cfg, shared_state_db=db, shared_telemetry_buffer=tbuf)
                mcp = app.state.mcp

                in_flight = 0
                peak = 0
                counter_lock = threading.Lock()

                def _slow_read_file(*args, **kwargs):
                    nonlocal in_flight, peak
                    with counter_lock:
                        in_flight += 1
                        peak = max(peak, in_flight)
                    try:
                        time.sleep(0.04)
                        return {"ok": True, "path": "a.py", "content": "1| x = 1"}
                    finally:
                        with counter_lock:
                            in_flight -= 1

                async def _burst(n: int) -> None:
                    await asyncio.gather(
                        *(mcp.call_tool("read_file", {"rel_path": "a.py"}) for _ in range(n))
                    )

                with (
                    mock.patch.dict(os.environ, {"GW_MAX_CONCURRENT_READS": "2"}, clear=False),
                    mock.patch.object(server_mod.fs_tools, "read_file", side_effect=_slow_read_file),
                ):
                    # 两个独立事件循环依次并发触发，不应出现 bound to a different event loop
                    asyncio.run(_burst(6))
                    asyncio.run(_burst(6))
                tbuf.flush_now()
                flush_diag_logs()

                self.assertLessEqual(peak, 2, f"并发峰值超限：{peak}")
                self.assertEqual(peak, 2, f"应允许达到信号量上限 2，实际峰值：{peak}")

                rows = db.query_recent_telemetry(limit=50)
                durations = [float(r["tool_ms"]) for r in rows if r["tool_name"] == "read_file"]
                self.assertEqual(len(durations), 12)
                # 6 个并发请求在上限 2、单次 40ms 下至少排 3 批，末批耗时应明显大于单次执行耗时
                self.assertGreaterEqual(max(durations), 80)
            finally:
                db.close()

    def test_read_file_negative_max_chars_and_git_inspect_budget_clamp(self) -> None:
        """read_file 常规分支与 >1MB 流式分支对 max_chars=-5 均钳位为 <=1 字符；git_inspect 超大 max_chars 钳位至 64000。"""
        from v3_index import git_engine

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            small = proj / "small.txt"
            small.write_text("abcdefghij\n1234567890\n", encoding="utf-8")
            r_small = fs_read.read_file(proj, "small.txt", max_chars=-5)
            self.assertTrue(r_small["ok"], r_small)
            self.assertLessEqual(len(r_small["content"]), 1)

            big = proj / "big.txt"
            big.write_text(("0123456789abcdef" * 64 + "\n") * 1200, encoding="utf-8")
            self.assertGreater(big.stat().st_size, 1024 * 1024)
            r_big = fs_read.read_file(proj, "big.txt", start_line=1, end_line=10, max_chars=-5)
            self.assertTrue(r_big["ok"], r_big)
            self.assertLessEqual(len(r_big["content"]), 1)

            captured_budgets: list[int] = []
            orig_trim = git_engine._trim_sections_to_budget

            def _spy_trim(sections_map, max_chars, **kwargs):
                captured_budgets.append(int(max_chars))
                return orig_trim(sections_map, max_chars, **kwargs)

            with (
                mock.patch.object(
                    git_engine,
                    "get_git_status_fast",
                    return_value={
                        "ok": True,
                        "engine": "pygit2",
                        "branch": "main",
                        "head": "abc1234",
                        "clean": True,
                        "entries": [],
                        "total_entries": 0,
                        "truncated": False,
                    },
                ),
                mock.patch.object(git_engine, "_trim_sections_to_budget", side_effect=_spy_trim),
            ):
                res = git_engine.git_inspect(proj, sections=["status"], max_chars=9999999)
            self.assertTrue(res["ok"], res)
            self.assertEqual(captured_budgets, [fs_common._MAX_MAX_CHARS])
            self.assertEqual(captured_budgets[0], 128000)

    def test_diag_log_pool_survives_multiple_testclient_lifespans(self) -> None:
        """多个 TestClient 连续启停 lifespan 后，独立诊断日志池仍可正常写入不抛 shutdown 错误。"""
        from starlette.testclient import TestClient

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            proj.mkdir()
            data_dir = Path(td) / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
            )
            for _ in range(2):
                app = build_app(cfg)
                with TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000)) as client:
                    resp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
                    self.assertIn(resp.status_code, (200, 400, 401, 406))
            flush_diag_logs()
            log_path = data_dir / "mcp_sessions.log"
            self.assertTrue(log_path.is_file())
            lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if "[mcp-diag]" in ln]
            self.assertGreaterEqual(len(lines), 2)


if __name__ == "__main__":
    unittest.main()
