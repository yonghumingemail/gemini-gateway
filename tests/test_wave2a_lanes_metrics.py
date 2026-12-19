"""Wave 2A-2 单测：快慢车道隔离 + ASGI 字节统计 + 观测去冗余。"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import main_v3
import server as server_mod
from config import GatewayConfig
from v3_state import CURRENT_RPC_CONTEXT, StateDB, TelemetryBuffer


class TestWave2ALanesAndMetrics(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. 快慢车道隔离：重车道满载时，快车道并发不受阻塞且极快完成
    # ------------------------------------------------------------------
    def test_fast_lane_not_blocked_when_heavy_lane_saturated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gw_wave2a_lanes_") as td:
            proj = Path(td) / "proj"
            proj.mkdir()
            (proj / "a.py").write_text("def foo():\n    return 1\n", encoding="utf-8")
            (proj / "b.py").write_text("class Bar:\n    pass\n", encoding="utf-8")
            data_dir = Path(td) / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
            )
            app = server_mod.build_app(cfg)
            mcp = app.state.mcp

            heavy_entered = threading.Event()
            heavy_release = threading.Event()
            heavy_lock = threading.Lock()
            heavy_in_flight = 0
            heavy_peak = 0
            heavy_threads: list[str] = []

            def _blocking_search(*args, **kwargs):
                nonlocal heavy_in_flight, heavy_peak
                with heavy_lock:
                    heavy_in_flight += 1
                    heavy_peak = max(heavy_peak, heavy_in_flight)
                    heavy_threads.append(threading.current_thread().name)
                    if heavy_in_flight >= 4:
                        heavy_entered.set()
                try:
                    # 阻塞等待快车道完成后再放行，验证物理隔离
                    heavy_release.wait(timeout=3.0)
                    return {"ok": True, "matches": [], "engine": "mock"}
                finally:
                    with heavy_lock:
                        heavy_in_flight -= 1

            async def _run() -> tuple[float, list]:
                with mock.patch.object(
                    server_mod.fs_tools, "search_files", side_effect=_blocking_search
                ):
                    # 发起 6 个重车道请求（重车道并发上限为 4，前 4 个占满，后 2 个排队）
                    heavy_tasks = [
                        asyncio.create_task(
                            mcp.call_tool("search_files", {"pattern": f"p{i}"})
                        )
                        for i in range(6)
                    ]
                    # 等待前 4 个重车道任务全部进入 gw-heavy 线程池
                    entered = await asyncio.to_thread(heavy_entered.wait, 2.0)
                    self.assertTrue(entered, "4 个重车道任务未在预期时间内占满重车道")

                    # 重车道完全阻塞期间，并发执行 8 个快车道工具
                    t0 = time.perf_counter()
                    fast_results = await asyncio.gather(
                        mcp.call_tool("list_files", {}),
                        mcp.call_tool("list_projects", {}),
                        mcp.call_tool("read_file", {"rel_path": "a.py"}),
                        mcp.call_tool("read_file", {"rel_path": "b.py"}),
                        mcp.call_tool("outline_file", {"rel_path": "a.py"}),
                        mcp.call_tool("outline_file", {"rel_path": "b.py"}),
                        mcp.call_tool("list_files", {"glob": "*.py"}),
                        mcp.call_tool("list_projects", {}),
                    )
                    fast_elapsed_s = time.perf_counter() - t0

                    # 快车道全部完成后再释放重车道
                    heavy_release.set()
                    await asyncio.gather(*heavy_tasks)
                    return fast_elapsed_s, fast_results

            with mock.patch.dict(
                os.environ,
                {
                    "GATEWAY_FAST_LANE_CONCURRENCY": "24",
                    "GATEWAY_HEAVY_LANE_CONCURRENCY": "4",
                },
                clear=False,
            ):
                fast_elapsed_s, fast_results = asyncio.run(_run())

            self.assertEqual(len(fast_results), 8)
            # 快车道在重车道持续阻塞期间应快速完成（远小于 3s 超时）
            self.assertLess(
                fast_elapsed_s,
                1.0,
                f"重车道满载时快车道耗时过高：{fast_elapsed_s:.3f}s",
            )
            # 重车道严格受 Semaphore(4) 限制，且运行在独立 gw-heavy 线程池
            self.assertEqual(heavy_peak, 4, f"重车道并发峰值应为 4，实际：{heavy_peak}")
            self.assertTrue(
                all(name.startswith("gw-heavy") for name in heavy_threads),
                f"重车道任务未全部运行在 gw-heavy 线程池：{heavy_threads}",
            )
            # 等待后台诊断日志写入完成，避免 Windows 临时目录清理竞态（WinError 145）
            server_mod.flush_diag_logs()

    # ------------------------------------------------------------------
    # 2. ASGI McpSessionLogger 字节统计 + v3 模式停止重复写 tool_calls.jsonl
    # ------------------------------------------------------------------
    def test_asgi_byte_counting_and_v3_no_duplicate_jsonl(self) -> None:
        # 确认事件循环同步遍历函数已彻底移除
        self.assertFalse(hasattr(server_mod, "_estimate_payload_chars"))

        with tempfile.TemporaryDirectory(prefix="gw_wave2a_asgi_") as td:
            proj = Path(td) / "proj"
            proj.mkdir()
            (proj / "hello.py").write_text("print('hi')\n", encoding="utf-8")
            data_dir = Path(td) / "data"
            db = StateDB(data_dir=data_dir)
            tbuf = TelemetryBuffer(db, flush_interval_s=0.05, prune_on_start=False)
            try:
                cfg = GatewayConfig(
                    public_base_url="http://127.0.0.1:8787",
                    project_root=proj,
                    data_dir=data_dir,
                    login_password="pw",
                )
                app = server_mod.build_app(
                    cfg,
                    channel_id="gemini",
                    shared_state_db=db,
                    shared_telemetry_buffer=tbuf,
                )
                mcp = app.state.mcp

                req_parts = [
                    b'{"jsonrpc":"2.0","id":1,"method":"tools/call",',
                    b'"params":{"name":"read_file","arguments":{"rel_path":"hello.py"}}}',
                ]
                resp_parts = [
                    b'{"jsonrpc":"2.0","id":1,"result":{"content":[',
                    b'{"type":"text","text":"1| print(\'hi\')"}]}}',
                ]
                observed_ctx_bytes: dict[str, int] = {}

                async def _downstream_app(scope, receive, send):
                    while True:
                        msg = await receive()
                        if not msg.get("more_body", False):
                            break
                    # 调用真实 MCP 工具，验证 v3 模式下入库且不重复写 tool_calls.jsonl
                    await mcp.call_tool("read_file", {"rel_path": "hello.py"})
                    await send({"type": "http.response.start", "status": 200, "headers": []})
                    await send({"type": "http.response.body", "body": resp_parts[0], "more_body": True})
                    await send({"type": "http.response.body", "body": resp_parts[1], "more_body": False})
                    ctx = CURRENT_RPC_CONTEXT.get()
                    assert isinstance(ctx, dict)
                    observed_ctx_bytes["req_bytes"] = int(ctx["req_bytes"])
                    observed_ctx_bytes["resp_bytes"] = int(ctx["resp_bytes"])

                async def _invoke() -> None:
                    mw = server_mod.McpSessionLogger(
                        _downstream_app,
                        types.SimpleNamespace(stateless=True),
                        data_dir / "mcp_sessions.log",
                        v3_runtime={
                            "channel_id": "gemini",
                            "state_db": db,
                            "telemetry_buffer": tbuf,
                        },
                    )
                    it = iter(
                        [
                            {"type": "http.request", "body": req_parts[0], "more_body": True},
                            {"type": "http.request", "body": req_parts[1], "more_body": False},
                        ]
                    )

                    async def _recv():
                        return next(it)

                    async def _send(msg):
                        return None

                    scope = {
                        "type": "http",
                        "method": "POST",
                        "path": "/mcp",
                        "headers": [],
                        "client": ("127.0.0.1", 12345),
                    }
                    await mw(scope, _recv, _send)

                asyncio.run(_invoke())
                tbuf.flush_now()
                server_mod.flush_diag_logs()

                expected_req = sum(len(p) for p in req_parts)
                expected_resp = sum(len(p) for p in resp_parts)
                self.assertEqual(observed_ctx_bytes["req_bytes"], expected_req)
                self.assertEqual(observed_ctx_bytes["resp_bytes"], expected_resp)

                rows = db.query_recent_telemetry(limit=10)
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["tool_name"], "read_file")
                self.assertEqual(rows[0]["req_chars"], expected_req)
                self.assertEqual(rows[0]["resp_chars"], expected_resp)

                # v3 模式下不应再重复写入 tool_calls.jsonl
                self.assertFalse(
                    (data_dir / "tool_calls.jsonl").exists(),
                    "v3 模式下已接入 StateDB，不应重复写入 tool_calls.jsonl",
                )
            finally:
                tbuf.stop()
                db.close()

    # ------------------------------------------------------------------
    # 3. main_v3.py 关闭 uvicorn.access（access_log=False）
    # ------------------------------------------------------------------
    def test_main_v3_passes_access_log_false(self) -> None:
        fake_cfg_a = types.SimpleNamespace(host="127.0.0.1", port=8787, data_dir=None)
        fake_cfg_b = types.SimpleNamespace(host="127.0.0.1", port=8787, data_dir=None)
        fake_app = types.SimpleNamespace(state=types.SimpleNamespace())

        with (
            mock.patch.object(main_v3, "_acquire_single_instance_mutex", return_value=None),
            mock.patch.object(main_v3, "startup_native_status", return_value="rust_native") as native,
            mock.patch.object(
                main_v3, "load_v3_configs", return_value=(fake_cfg_a, fake_cfg_b)
            ),
            mock.patch.object(main_v3, "build_v3_host_app", return_value=fake_app),
            mock.patch.object(main_v3.uvicorn, "Config", wraps=main_v3.uvicorn.Config) as mock_cfg,
            mock.patch.object(main_v3.uvicorn, "Server") as mock_server_cls,
        ):
            main_v3.main([])

        native.assert_called_once_with()
        self.assertEqual(fake_app.state.native_status, "rust_native")
        mock_cfg.assert_called_once()
        mock_server_cls.return_value.run.assert_called_once_with()
        _, kwargs = mock_cfg.call_args
        self.assertIn("access_log", kwargs)
        self.assertFalse(kwargs["access_log"])

    # ------------------------------------------------------------------
    # 4. analyze_tool_calls.py 支持从 StateDB.tool_telemetry 读取与聚合
    # ------------------------------------------------------------------
    def test_analyze_tool_calls_reads_from_state_db_and_keeps_jsonl_fallback(self) -> None:
        from scripts import analyze_tool_calls

        with tempfile.TemporaryDirectory(prefix="gw_wave2a_analyze_") as td:
            data_dir = Path(td)
            db = StateDB(data_dir=data_dir)
            try:
                base_ts = 1765000000.0
                db.flush_telemetry_batch(
                    [
                        {
                            "ts": base_ts + 1.0,
                            "request_id": "r1",
                            "channel_id": "gemini",
                            "tool_name": "list_files",
                            "project_name": "demo",
                            "ok": True,
                            "tool_ms": 12.4,
                            "e2e_ms": 15.0,
                            "req_chars": 120,
                            "resp_chars": 800,
                            "engine": "index_daemon",
                            "truncated": False,
                        },
                        {
                            "ts": base_ts + 2.0,
                            "request_id": "r2",
                            "channel_id": "gemini",
                            "tool_name": "read_file",
                            "project_name": "demo",
                            "ok": True,
                            "tool_ms": 25.6,
                            "e2e_ms": 30.0,
                            "req_chars": 150,
                            "resp_chars": 2400,
                            "engine": "",
                            "truncated": True,
                        },
                        {
                            "ts": base_ts + 3.0,
                            "request_id": "r3",
                            "channel_id": "gpt",
                            "tool_name": "search_files",
                            "project_name": "demo",
                            "ok": False,
                            "tool_ms": 88.2,
                            "e2e_ms": 95.0,
                            "req_chars": 200,
                            "resp_chars": 500,
                            "engine": "rg",
                            "truncated": False,
                        },
                    ]
                )
            finally:
                db.close()

            all_recs = analyze_tool_calls._load_records(data_dir)
            self.assertEqual(len(all_recs), 3)
            self.assertEqual([r["tool"] for r in all_recs], ["list_files", "read_file", "search_files"])
            self.assertEqual([r["duration_ms"] for r in all_recs], [12.4, 25.6, 88.2])
            self.assertEqual([r["channel_id"] for r in all_recs], ["gemini", "gemini", "gpt"])
            self.assertEqual([r["ok"] for r in all_recs], [True, True, False])

            # 按 channel_id 过滤
            gemini_recs = analyze_tool_calls._load_records(data_dir, channel_id="gemini")
            self.assertEqual(len(gemini_recs), 2)
            self.assertTrue(all(r["channel_id"] == "gemini" for r in gemini_recs))

            # limit 仅取最近 N 条并保持时间正序
            tail_recs = analyze_tool_calls._load_records(data_dir, limit=2)
            self.assertEqual([r["tool"] for r in tail_recs], ["read_file", "search_files"])

            stats = analyze_tool_calls.analyze_records(all_recs)
            self.assertEqual(stats["total"], 3)
            self.assertEqual(stats["errors_total"], 1)
            self.assertEqual(stats["truncated_cnt"], 1)
            self.assertEqual(stats["engines"], {"index_daemon": 1, "rg": 1})

            report = analyze_tool_calls.summarize_channel("Gemini", data_dir)
            self.assertIn("总调用数: 3", report)
            self.assertIn("list_files", report)
            self.assertIn("search_files", report)

        # 向后兼容：无 state.db 时回退读取 tool_calls.jsonl
        with tempfile.TemporaryDirectory(prefix="gw_wave2a_jsonl_") as td2:
            jsonl_dir = Path(td2)
            (jsonl_dir / "tool_calls.jsonl").write_text(
                json.dumps(
                    {
                        "ts": "2026-12-04T08:00:00.000",
                        "tool": "outline_file",
                        "duration_ms": 9,
                        "ok": True,
                        "resp_chars": 300,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            fallback_recs = analyze_tool_calls._load_records(jsonl_dir)
            self.assertEqual(len(fallback_recs), 1)
            self.assertEqual(fallback_recs[0]["tool"], "outline_file")


if __name__ == "__main__":
    unittest.main()
