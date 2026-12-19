"""Phase 0-D 单元测试：server.py 接线、Schema 瘦身、stdout 开关、dispatch 埋点与异步项目解析。"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from admin import save_projects
from config import GatewayConfig
import server
from server import McpSessionLogger, _ProjectParam, build_app
import verify_runner


def _extract_tool_result(raw_res) -> dict:
    """兼容 FastMCP call_tool 返回 (content_list, structured_dict) 或 list[TextContent]。"""
    if isinstance(raw_res, tuple) and len(raw_res) == 2 and isinstance(raw_res[1], dict):
        return raw_res[1]
    if isinstance(raw_res, dict):
        return raw_res
    if isinstance(raw_res, list) and raw_res:
        txt = getattr(raw_res[0], "text", None)
        if txt:
            return json.loads(txt)
    raise AssertionError(f"无法解析 call_tool 返回值: {raw_res!r}")


def _py_cmd(args: str) -> str:
    prefix = f'& "{sys.executable}"' if os.name == "nt" else f'"{sys.executable}"'
    return f"{prefix} {args}"


def _wait_for_jsonl_tools(log_path: Path, expected_tools: set[str], timeout_s: float = 3.0) -> list[dict]:
    deadline = time.monotonic() + timeout_s
    records: list[dict] = []
    while time.monotonic() < deadline:
        if log_path.is_file():
            lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            records = [json.loads(ln) for ln in lines]
            seen = {r.get("tool") for r in records}
            if expected_tools.issubset(seen):
                return records
        time.sleep(0.03)
    return records


class Phase0ServerWiringTests(unittest.TestCase):
    def _make_workspace(
        self,
        td: str,
        *,
        allow_write: bool = True,
        exec_armed: bool = False,
        enable_dispatch: bool = False,
        writable_projects: set[str] | None = None,
    ) -> tuple[Path, Path, Path, Path, GatewayConfig, object]:
        base = Path(td)
        main_proj = base / "main_proj"
        sub_proj = base / "sub_proj"
        data_dir = base / "_gw_data"
        projects_file = base / "projects.json"

        main_proj.mkdir(parents=True, exist_ok=True)
        sub_proj.mkdir(parents=True, exist_ok=True)
        (main_proj / "sample.py").write_text(
            "def alpha():\n"
            "    return 1\n\n"
            "def beta():\n"
            "    target = 'needle'\n"
            "    return target\n",
            encoding="utf-8",
        )
        (sub_proj / "sub_mod.py").write_text(
            "SUB_VAL = 42\n",
            encoding="utf-8",
        )

        save_projects(
            projects_file,
            {
                "projects": {
                    "main": str(main_proj.resolve()),
                    "sub": str(sub_proj.resolve()),
                },
                "active": "main",
                "recent": [],
                "default": str(main_proj.resolve()),
            },
        )
        cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=main_proj.resolve(),
            data_dir=data_dir,
            login_password="secret-pw",
            allow_write=allow_write,
            exec_armed=exec_armed,
            enable_dispatch=enable_dispatch,
            writable_projects=set(writable_projects or set()),
        )
        app = build_app(cfg, projects_file=projects_file)
        return main_proj.resolve(), sub_proj.resolve(), data_dir, projects_file, cfg, app

    # 1. McpSessionLogger stdout 开关
    def test_mcp_session_logger_stdout_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "mcp_sessions.log"

            async def _dummy_app(scope, receive, send):
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"{}"})

            sm = SimpleNamespace(stateless=True, _server_instances={})
            middleware = McpSessionLogger(_dummy_app, sm, log_path)
            scope = {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [],
                "client": ("127.0.0.1", 12345),
            }

            async def _invoke() -> None:
                async def _receive():
                    return {"type": "http.request", "body": b'{"method":"tools/list"}'}

                async def _send(msg):
                    return None

                await middleware(scope, _receive, _send)

            # 默认关闭：不调 print，但异步写 mcp_sessions.log 照常工作
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GATEWAY_MCP_DIAG_STDOUT", None)
                with mock.patch("builtins.print") as mock_print:
                    asyncio.run(_invoke())
                    server.flush_diag_logs()
                    mock_print.assert_not_called()
            self.assertTrue(log_path.is_file())
            self.assertIn("[mcp-diag]", log_path.read_text(encoding="utf-8"))

            # 开启 GATEWAY_MCP_DIAG_STDOUT=1：调用 print(line, flush=True)
            with mock.patch.dict(os.environ, {"GATEWAY_MCP_DIAG_STDOUT": "1"}):
                with mock.patch("builtins.print") as mock_print:
                    asyncio.run(_invoke())
                    self.assertEqual(mock_print.call_count, 1)
                    args, kwargs = mock_print.call_args
                    self.assertIn("[mcp-diag]", args[0])
                    self.assertTrue(kwargs.get("flush"))

            # 开启 GATEWAY_MCP_DIAG_STDOUT=true：同样打印
            with mock.patch.dict(os.environ, {"GATEWAY_MCP_DIAG_STDOUT": "true"}):
                with mock.patch("builtins.print") as mock_print:
                    asyncio.run(_invoke())
                    self.assertEqual(mock_print.call_count, 1)

    # 2. _ProjectParam Schema 瘦身（<= 20 字符）
    def test_project_param_schema_slim(self) -> None:
        field_info = _ProjectParam.__metadata__[0]
        desc = str(getattr(field_info, "description", "") or "")
        self.assertTrue(desc)
        self.assertLessEqual(len(desc), 20, f"_ProjectParam 描述过长 ({len(desc)}): {desc!r}")

        with tempfile.TemporaryDirectory() as td:
            _, _, _, _, _, app = self._make_workspace(td)
            tools = asyncio.run(app.state.mcp.list_tools())
            checked = 0
            for tool in tools:
                props = (tool.inputSchema or {}).get("properties") or {}
                if "project" in props:
                    proj_desc = str(props["project"].get("description") or "")
                    self.assertLessEqual(
                        len(proj_desc),
                        20,
                        f"工具 {tool.name} 的 project 描述超长 ({len(proj_desc)}): {proj_desc!r}",
                    )
                    checked += 1
            self.assertGreaterEqual(checked, 15)

    # 3. run_command 失败带诊断时自动附带 diagnostic_contexts（工作线程执行）
    def test_run_command_attaches_diagnostic_contexts_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            main_proj, _, _, _, _, app = self._make_workspace(td, exec_armed=True)
            buggy = main_proj / "buggy.py"
            buggy.write_text(
                "\n".join(
                    [
                        "def helper(x):",
                        "    return x + 1",
                        "",
                        "def boom():",
                        "    val = helper(1)",
                        "    raise RuntimeError('kaboom_phase0')",
                        "",
                        "if __name__ == '__main__':",
                        "    boom()",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            call_threads: list[int] = []
            orig_attach = verify_runner.attach_diagnostic_contexts

            def _spy_attach(*args, **kwargs):
                call_threads.append(threading.get_ident())
                return orig_attach(*args, **kwargs)

            async def _run_both():
                loop_tid = threading.get_ident()
                with mock.patch.object(verify_runner, "attach_diagnostic_contexts", side_effect=_spy_attach):
                    fail_res = _extract_tool_result(
                        await app.state.mcp.call_tool(
                            "run_command",
                            {"command": _py_cmd("buggy.py")},
                        )
                    )
                    ok_res = _extract_tool_result(
                        await app.state.mcp.call_tool(
                            "run_command",
                            {"command": _py_cmd("-c \"print('ok')\"")},
                        )
                    )
                return loop_tid, fail_res, ok_res

            loop_tid, fail_res, ok_res = asyncio.run(_run_both())
            self.assertEqual(fail_res.get("state"), "completed")
            self.assertNotEqual(fail_res.get("exit_code"), 0)
            self.assertTrue(fail_res.get("diagnostics"))
            ctxs = fail_res.get("diagnostic_contexts")
            self.assertIsInstance(ctxs, list)
            self.assertGreaterEqual(len(ctxs), 1)
            self.assertEqual(ctxs[0]["path"], "buggy.py")
            self.assertIn("kaboom_phase0", ctxs[0]["snippet"])
            # 确认 attach_diagnostic_contexts 在工作线程中执行，未阻塞事件循环
            self.assertTrue(call_threads)
            self.assertNotEqual(call_threads[0], loop_tid)

            # 成功命令不附带 diagnostic_contexts
            self.assertEqual(ok_res.get("exit_code"), 0)
            self.assertNotIn("diagnostic_contexts", ok_res)

    # 4. 3 个独立本地 Agent 派发工具补齐 @_instrument 遥测埋点
    def test_dispatch_tools_instrumented(self) -> None:
        from v3_state import StateDB, TelemetryBuffer

        with tempfile.TemporaryDirectory() as td:
            _, _, data_dir, projects_file, cfg, _ = self._make_workspace(
                td, enable_dispatch=True, exec_armed=True
            )
            db = StateDB(data_dir=data_dir)
            tbuf = TelemetryBuffer(db)
            try:
                app = build_app(
                    cfg,
                    projects_file=projects_file,
                    shared_state_db=db,
                    shared_telemetry_buffer=tbuf,
                )
                mcp = app.state.mcp
                dispatcher = app.state.agent_dispatcher

                def _fake_dispatch(*args, **kwargs):
                    return {"ok": True, "task_id": "t-1", "stop_polling": True}

                def _fake_status(*args, **kwargs):
                    return {"ok": True, "status": "idle", "stop_polling": True}

                def _fake_interrupt(*args, **kwargs):
                    return {"ok": True, "interrupted": True, "stop_polling": True}

                async def _call_all():
                    await mcp.call_tool(
                        "dispatch_task",
                        {"title": "T", "goal": "G", "allowed_write_files": ["a.py"]},
                    )
                    await mcp.call_tool("get_task_status", {})
                    await mcp.call_tool("interrupt_task", {})
                    await asyncio.sleep(0.08)

                with (
                    mock.patch.object(dispatcher, "dispatch_task", side_effect=_fake_dispatch),
                    mock.patch.object(dispatcher, "get_task_status", side_effect=_fake_status),
                    mock.patch.object(dispatcher, "interrupt_task", side_effect=_fake_interrupt),
                ):
                    asyncio.run(_call_all())

                tbuf.flush_now()
                expected = {"dispatch_task", "get_task_status", "interrupt_task"}
                records = db.query_recent_telemetry(limit=20)
                recorded_tools = {r.get("tool_name") for r in records}
                self.assertTrue(
                    expected.issubset(recorded_tools),
                    f"缺少 dispatch 遥测记录，已记录: {recorded_tools}",
                )
            finally:
                db.close()

    # 5. search_files / read_file / edit_file 新参数接线 + 跨项目解析不阻塞事件循环
    def test_fs_new_params_wiring_and_nonblocking_project_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, _, _, _, app = self._make_workspace(
                td,
                allow_write=True,
                writable_projects={"sub"},
            )
            mcp = app.state.mcp

            # Schema 检查新参数已暴露
            tools_map = {t.name: t for t in asyncio.run(mcp.list_tools())}
            sf_props = tools_map["search_files"].inputSchema["properties"]
            self.assertIn("merge_windows", sf_props)
            self.assertIn("max_total_chars", sf_props)
            self.assertIn("0-20", tools_map["search_files"].description or "")

            rf_props = tools_map["read_file"].inputSchema["properties"]
            self.assertIn("symbol", rf_props)

            ef_props = tools_map["edit_file"].inputSchema["properties"]
            self.assertIn("expected_hash", ef_props)

            # (a) search_files 透传 merge_windows / max_total_chars / context_lines
            sr = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "search_files",
                        {
                            "pattern": "needle",
                            "context_lines": 10,
                            "merge_windows": True,
                            "max_total_chars": 4096,
                        },
                    )
                )
            )
            self.assertTrue(sr.get("ok"))
            self.assertGreaterEqual(sr.get("count", 0), 1)

            # (b) read_file 支持 symbol 并返回 content_hash
            rf = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "read_file",
                        {"rel_path": "sample.py", "symbol": "beta"},
                    )
                )
            )
            self.assertTrue(rf.get("ok"))
            self.assertIn("def beta", rf.get("content", ""))
            content_hash = rf.get("content_hash", "")
            self.assertTrue(content_hash)

            # (c) edit_file 透传 expected_hash：错 hash 拦截，对 hash 放行
            bad_edit = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "edit_file",
                        {
                            "rel_path": "sample.py",
                            "old_text": "target = 'needle'",
                            "new_text": "target = 'updated'",
                            "expected_hash": "0" * 64,
                        },
                    )
                )
            )
            self.assertFalse(bad_edit.get("ok"))
            self.assertEqual(bad_edit.get("error_code"), "HASH_MISMATCH")

            good_edit = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "edit_file",
                        {
                            "rel_path": "sample.py",
                            "old_text": "target = 'needle'",
                            "new_text": "target = 'updated'",
                            "expected_hash": content_hash,
                        },
                    )
                )
            )
            self.assertTrue(good_edit.get("ok"))

            # (d) 跨项目解析（read_file / edit_file）必须在工作线程调用 load_projects，绝不在事件循环线程持锁
            load_threads: list[int] = []
            orig_load_projects = server.load_projects

            def _spy_load_projects(*args, **kwargs):
                load_threads.append(threading.get_ident())
                return orig_load_projects(*args, **kwargs)

            async def _run_cross_project():
                loop_tid = threading.get_ident()
                with mock.patch.object(server, "load_projects", side_effect=_spy_load_projects):
                    sub_read = _extract_tool_result(
                        await mcp.call_tool(
                            "read_file",
                            {"rel_path": "sub_mod.py", "project": "sub"},
                        )
                    )
                    sub_edit = _extract_tool_result(
                        await mcp.call_tool(
                            "edit_file",
                            {
                                "rel_path": "sub_mod.py",
                                "old_text": "SUB_VAL = 42",
                                "new_text": "SUB_VAL = 99",
                                "project": "sub",
                            },
                        )
                    )
                return loop_tid, sub_read, sub_edit

            loop_tid, sub_read, sub_edit = asyncio.run(_run_cross_project())
            self.assertTrue(sub_read.get("ok"))
            self.assertTrue(sub_edit.get("ok"))
            self.assertGreaterEqual(len(load_threads), 2)
            for tid in load_threads:
                self.assertNotEqual(
                    tid,
                    loop_tid,
                    "load_projects 在事件循环主线程被同步调用，可能触发 msvcrt.locking 阻塞！",
                )

    # 8. POST /mcp 在 http.response.start 前/后发生 CancelledError 不双写并记录 err=，及启动 boot 指纹
    def test_post_mcp_abort_logging_and_boot_fingerprint(self) -> None:
        from config import UVICORN_GRACEFUL_SHUTDOWN_S, UVICORN_KEEP_ALIVE_S

        with tempfile.TemporaryDirectory() as td:
            log_pre = Path(td) / "pre_abort.log"
            log_post = Path(td) / "post_abort.log"
            sm = SimpleNamespace(stateless=True, _server_instances={})
            scope = {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [],
                "client": ("127.0.0.1", 12345),
            }

            async def _recv():
                return {"type": "http.request", "body": b'{"method":"tools/call"}'}

            async def _noop_send(msg):
                return None

            # 1) http.response.start 前取消：只写 1 条 ERR 且包含 err=CancelledError 与 elapsed_ms=
            async def _app_pre_cancel(sc, rc, sd):
                await rc()
                raise asyncio.CancelledError()

            mw_pre = McpSessionLogger(_app_pre_cancel, sm, log_pre)

            async def _run_pre():
                with self.assertRaises(asyncio.CancelledError):
                    await mw_pre(scope, _recv, _noop_send)

            asyncio.run(_run_pre())
            server.flush_diag_logs()
            pre_lines = [ln for ln in log_pre.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(pre_lines), 1, f"首包前取消不应双写：{pre_lines}")
            self.assertIn("status=ERR", pre_lines[0])
            self.assertIn("err=CancelledError", pre_lines[0])
            self.assertIn("elapsed_ms=", pre_lines[0])

            # 2) http.response.start 后流式传输中途取消：先 200，再补 1 条 event=abort
            async def _app_post_cancel(sc, rc, sd):
                await rc()
                await sd({"type": "http.response.start", "status": 200, "headers": []})
                raise asyncio.CancelledError()

            mw_post = McpSessionLogger(_app_post_cancel, sm, log_post)

            async def _run_post():
                with self.assertRaises(asyncio.CancelledError):
                    await mw_post(scope, _recv, _noop_send)

            asyncio.run(_run_post())
            server.flush_diag_logs()
            post_lines = [ln for ln in log_post.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(post_lines), 2, f"首包后取消应记录 200 + event=abort：{post_lines}")
            self.assertIn("status=200", post_lines[0])
            self.assertIn("event=abort", post_lines[1])
            self.assertIn("err=CancelledError", post_lines[1])
            self.assertIn("elapsed_ms=", post_lines[1])

            # 3) _v3_lifespan 启动写入 boot 指纹
            _, _, data_dir, _, _, app = self._make_workspace(td)

            async def _boot():
                async with app.router.lifespan_context(app):
                    pass

            asyncio.run(_boot())
            server.flush_diag_logs()
            boot_log = (data_dir / "mcp_sessions.log").read_text(encoding="utf-8")
            self.assertIn("BOOT", boot_log)
            self.assertIn(f"pid={os.getpid()}", boot_log)
            self.assertIn(f"keep_alive={UVICORN_KEEP_ALIVE_S}", boot_log)
            self.assertIn(f"graceful_shutdown={UVICORN_GRACEFUL_SHUTDOWN_S}", boot_log)

    def test_mcp_session_logger_perf_counter_clock_alignment(self) -> None:
        """W1-5：McpSessionLogger 的 t_start/ttfb_ms/e2e_ms 必须与 tool_ms 统一使用 time.perf_counter()，不受 monotonic 15.625ms 步进影响。"""
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "mcp_sessions.log"
            sm = SimpleNamespace(_server_instances={})
            enqueued: list[dict] = []

            class _FakeTelemetryBuffer:
                def enqueue(self, item: dict) -> None:
                    enqueued.append(item)

            runtime = {"channel_id": "gemini", "telemetry_buffer": _FakeTelemetryBuffer()}

            # 模拟 perf_counter 精确推进（单位：秒）：
            # t_start=100.000, tool_ms 耗时 4.5ms, http.response.start 在 100.006 (ttfb=6.0ms),
            # http.response.body 结束在 100.008 (e2e=8.0ms) -> overhead = 3.5ms >= 0
            perf_ticks = iter([100.000, 100.006, 100.008, 100.008])

            async def _app(scope, receive, send):
                ctx = server.CURRENT_RPC_CONTEXT.get()
                assert isinstance(ctx, dict)
                ctx["tool_records"].append(
                    {
                        "tool": "read_file",
                        "tool_ms": 4.5,
                        "ok": True,
                        "project": "demo",
                    }
                )
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})

            mw = McpSessionLogger(_app, sm, log_path, v3_runtime=runtime)
            scope = {
                "type": "http",
                "path": "/mcp",
                "method": "POST",
                "headers": [],
                "client": ("127.0.0.1", 12345),
            }

            async def _recv():
                return {"type": "http.request", "body": b'{"method":"tools/call"}', "more_body": False}

            async def _send(msg):
                pass

            # 冻结 time.monotonic 模拟 Windows 15.625ms 低精度步进不走表；若未统一到 perf_counter，ttfb/e2e 会塌缩为 0.0
            try:
                with unittest.mock.patch.object(
                    server.time, "perf_counter", side_effect=lambda: next(perf_ticks)
                ), unittest.mock.patch.object(server.time, "monotonic", return_value=50.0):
                    asyncio.run(mw(scope, _recv, _send))
            finally:
                server.flush_diag_logs()

            self.assertEqual(len(enqueued), 1)
            rec = enqueued[0]
            self.assertAlmostEqual(rec["ttfb_ms"], 6.0, places=3)
            self.assertAlmostEqual(rec["e2e_ms"], 8.0, places=3)
            self.assertAlmostEqual(rec["overhead_ms"], 3.5, places=3)
            self.assertGreaterEqual(rec["e2e_ms"], rec["tool_ms"])

    def test_h1_rpc_method_context_backfill_and_4096_probe_window(self) -> None:
        """H1-5：工具调用通过 rpc_ctx 回填精确 rpc_method=tools/call，握手兜底探测窗放宽至 4096B。"""
        with tempfile.TemporaryDirectory() as td:
            sm = SimpleNamespace(_server_instances={})
            scope = {
                "type": "http",
                "path": "/mcp",
                "method": "POST",
                "headers": [],
                "client": ("127.0.0.1", 23456),
            }

            async def _send(msg):
                pass

            # 1) 大请求体把 "method" 放在 8KB 之后（超过 512B 与 4096B），但内部走 @_instrument 回填 rpc_ctx["rpc_method"]
            log_tool = Path(td) / "diag_tool.log"
            huge_body = (
                b'{"jsonrpc":"2.0","params":{"pad":"'
                + b"x" * 8192
                + b'"},"method":"tools/call"}'
            )

            async def _app_tool_call(sc, receive, send):
                await receive()
                ctx = server.CURRENT_RPC_CONTEXT.get()
                self.assertIsInstance(ctx, dict)
                ctx["rpc_method"] = "tools/call"
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"{}", "more_body": False})

            mw_tool = McpSessionLogger(_app_tool_call, sm, log_tool)

            async def _recv_huge():
                return {"type": "http.request", "body": huge_body, "more_body": False}

            try:
                asyncio.run(mw_tool(scope, _recv_huge, _send))
            finally:
                server.flush_diag_logs()

            tool_diag = log_tool.read_text(encoding="utf-8")
            self.assertIn("rpc=tools/call", tool_diag)

            # 2) 未进入 @_instrument 的协议握手请求，"method":"initialize" 位于 2048B 处（>512B 且 <4096B）
            log_hs = Path(td) / "diag_handshake.log"
            hs_body = (
                b'{"jsonrpc":"2.0","params":{"pad":"'
                + b"y" * 2048
                + b'"},"method":"initialize"}'
            )

            async def _app_handshake(sc, receive, send):
                await receive()
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"{}", "more_body": False})

            mw_hs = McpSessionLogger(_app_handshake, sm, log_hs)

            async def _recv_hs():
                return {"type": "http.request", "body": hs_body, "more_body": False}

            try:
                asyncio.run(mw_hs(scope, _recv_hs, _send))
            finally:
                server.flush_diag_logs()

            hs_diag = log_hs.read_text(encoding="utf-8")
            self.assertIn("rpc=initialize", hs_diag)

            # 3) 验证 build_app 中真实注册的 @_instrument 工具执行时自动向 CURRENT_RPC_CONTEXT 回填 tools/call
            proj_dir = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj_dir.mkdir(parents=True, exist_ok=True)
            data_dir.mkdir(parents=True, exist_ok=True)
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj_dir.resolve(),
                data_dir=data_dir,
                login_password="secret-pw",
            )
            app = build_app(cfg, projects_file=data_dir / "projects.json")
            tool_mgr = app.state.mcp._tool_manager
            list_proj_tool = tool_mgr._tools["list_projects"]
            ctx_probe: dict = {"request_id": "rid_h1_5", "req_bytes": 0, "rpc_method": None, "tool_records": []}
            tok = server.CURRENT_RPC_CONTEXT.set(ctx_probe)
            try:
                res = list_proj_tool.fn()
                if asyncio.iscoroutine(res):
                    asyncio.run(res)
            finally:
                server.CURRENT_RPC_CONTEXT.reset(tok)
            self.assertEqual(ctx_probe["rpc_method"], "tools/call")

    def test_h2_mcp_schema_alignment_and_progress_driven_instructions(self) -> None:
        """H2-2/H2-3: 验证新分页/守卫参数、批量上限 Schema 与去 12 轮硬顶 instructions 对齐。"""
        with tempfile.TemporaryDirectory() as td:
            proj_dir = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj_dir.mkdir(parents=True, exist_ok=True)
            data_dir.mkdir(parents=True, exist_ok=True)
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj_dir.resolve(),
                data_dir=data_dir,
                login_password="secret-pw",
                allow_write=True,
                enable_dispatch=True,
            )
            app = build_app(cfg, projects_file=data_dir / "projects.json")
            mcp = app.state.mcp
            instr = getattr(mcp, "instructions", "") or ""
            self.assertNotIn("12 轮", instr)
            self.assertIn("log_bytes_delta", instr)
            self.assertIn("health_status", instr)

            tools = asyncio.run(mcp.list_tools())
            by_name = {t.name: t for t in tools}
            self.assertIn("expected_hash", by_name["write_file"].inputSchema["properties"])
            self.assertIn("allow_shrink", by_name["write_file"].inputSchema["properties"])
            self.assertIn("offset", by_name["list_files"].inputSchema["properties"])
            self.assertIn("offset", by_name["outline_file"].inputSchema["properties"])
            self.assertIn("char_offset", by_name["git_diff"].inputSchema["properties"])
            self.assertIn("skip", by_name["git_history"].inputSchema["properties"])
            self.assertIn("100", by_name["batch_edit"].description or "")
            self.assertIn("32", by_name["read_files"].description or "")
            self.assertIn("64", by_name["read_files"].description or "")


if __name__ == "__main__":
    unittest.main()
