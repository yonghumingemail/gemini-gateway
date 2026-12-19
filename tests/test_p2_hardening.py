"""P2 阶段稳定性、性能与体验优化回归测试。"""
from __future__ import annotations

from tests.helpers.gateway_test_env import admin_client
import io
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import config as config_mod
import folder_picker
import fs_read
import server
from config import GatewayConfig
from server import McpSessionLogger, _append_rotating_log, build_app
from v3_state import CURRENT_RPC_CONTEXT


class P2HardeningTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. Chrome 扩展 ID 白名单（精确白名单 + 空列表向后兼容 + 配置加载）
    # ------------------------------------------------------------------
    def test_allowed_extension_ids_config_loading(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            data_dir = proj / "data"
            with mock.patch.dict(
                os.environ,
                {
                    "GATEWAY_ALLOWED_EXTENSION_IDS": " AbCdEfGh, ijklmnop , abcdefgh , ",
                },
                clear=False,
            ):
                cfg = config_mod.load_config(
                    [
                        "--project-dir",
                        str(proj),
                        "--data-dir",
                        str(data_dir),
                        "--public-base-url",
                        "https://example.ts.net",
                    ]
                )
            self.assertEqual(cfg.allowed_extension_ids, ["abcdefgh", "ijklmnop"])

    def test_cockpit_api_extension_id_whitelist_and_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            # 1) 空列表：Fail-Closed 拒绝所有 chrome-extension:// 来源
            cfg_empty = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj,
                data_dir=proj / "data_empty",
                login_password="pw",
                allowed_extension_ids=[],
            )
            app_empty = build_app(cfg_empty)
            with admin_client(app_empty) as client:
                r_denied = client.get(
                    "/admin/live_state",
                    headers={
                        "Host": "127.0.0.1:8788",
                        "X-Gateway-CSRF": "1",
                        "Origin": "chrome-extension://anyrandomextensionid",
                    },
                )
                self.assertEqual(r_denied.status_code, 403, r_denied.text)

            # 2) 非空列表：仅放行白名单中的扩展 ID，拦截其他扩展 ID
            cfg_strict = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj,
                data_dir=proj / "data_strict",
                login_password="pw",
                allowed_extension_ids=["aaaabbbbccccddddeeeeffffgggghhhh"],
            )
            app_strict = build_app(cfg_strict)
            with admin_client(app_strict) as client:
                r_allow = client.get(
                    "/admin/live_state",
                    headers={
                        "Host": "127.0.0.1:8788",
                        "X-Gateway-CSRF": "1",
                        "Origin": "chrome-extension://AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH",
                    },
                )
                self.assertEqual(r_allow.status_code, 200, r_allow.text)

                r_deny = client.get(
                    "/admin/live_state",
                    headers={
                        "Host": "127.0.0.1:8788",
                        "X-Gateway-CSRF": "1",
                        "Origin": "chrome-extension://evilotherextensionid",
                    },
                )
                self.assertEqual(r_deny.status_code, 403, r_deny.text)

    # ------------------------------------------------------------------
    # 2. fs_read 流式 ripgrep 搜索与 Python 正则 ReDoS 防护
    # ------------------------------------------------------------------
    def test_rg_streaming_early_stop_terminates_process(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            (proj / "big.txt").write_text(
                "\n".join(f"MATCH_TOKEN line {i}" for i in range(1, 51)) + "\n",
                encoding="utf-8",
            )

            class _FakeProc:
                def __init__(self) -> None:
                    self.stdout = io.StringIO(
                        "".join(f"./big.txt:{i}:MATCH_TOKEN line {i}\n" for i in range(1, 51))
                    )
                    self.terminated = False
                    self.waited = False
                    self.returncode = -15

                def poll(self):
                    return self.returncode if self.terminated else None

                def terminate(self) -> None:
                    self.terminated = True

                def kill(self) -> None:
                    self.terminated = True

                def wait(self, timeout=None) -> int:
                    self.waited = True
                    return self.returncode

            fake_proc = _FakeProc()
            with (
                mock.patch.object(fs_read, "_find_rg", return_value="rg"),
                mock.patch.object(fs_read.subprocess, "Popen", return_value=fake_proc),
            ):
                matches = fs_read._search_with_rg(proj, proj, "MATCH_TOKEN", False, max_results=5)

            self.assertIsNotNone(matches)
            self.assertEqual(len(matches), 5)
            self.assertTrue(fake_proc.terminated)
            self.assertTrue(fake_proc.waited)
            self.assertTrue(fake_proc.stdout.closed)

    def test_search_files_pattern_length_limit_and_python_line_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            # 1) 超长 pattern 直接拦截
            too_long = "a" * (fs_read._MAX_SEARCH_PATTERN_LEN + 1)
            res_long = fs_read.search_files(proj, too_long, is_regex=True)
            self.assertFalse(res_long["ok"])
            self.assertIn("过长", res_long["error"])

            # 2) Python 正则回退对超长单行（>8192）截断后再匹配
            (proj / "longline.txt").write_text(
                ("x" * (fs_read._PY_REGEX_LINE_CAP + 50)) + "TAIL_MARKER\n",
                encoding="utf-8",
            )
            with mock.patch.object(fs_read, "_search_with_rg", return_value=None):
                res_cap = fs_read.search_files(proj, "TAIL_MARKER", is_regex=True)
            self.assertTrue(res_cap["ok"])
            self.assertEqual(res_cap["engine"], "python")
            self.assertEqual(res_cap["count"], 0)

            # 3) Python 回退超过时间预算时提前结束并标记 truncated=True
            (proj / "a.txt").write_text("needle\n", encoding="utf-8")
            with (
                mock.patch.object(fs_read, "_search_with_rg", return_value=None),
                mock.patch.object(fs_read, "_PY_SEARCH_TIMEOUT_S", 0.0),
            ):
                res_to = fs_read.search_files(proj, "needle", is_regex=False)
            self.assertTrue(res_to["ok"])
            self.assertEqual(res_to["engine"], "python")
            self.assertTrue(res_to["truncated"])

    # ------------------------------------------------------------------
    # 3. 诊断日志轮转 & ASGI 字节计数（Wave 2A-2 移除 _estimate_payload_chars）
    # ------------------------------------------------------------------
    def test_append_rotating_log_rotates_to_dot1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "diag.log"
            _append_rotating_log(log_path, "A" * 60 + "\n", max_bytes=50)
            self.assertTrue(log_path.is_file())
            self.assertFalse((Path(td) / "diag.log.1").exists())

            _append_rotating_log(log_path, "SECOND\n", max_bytes=50)
            backup = Path(td) / "diag.log.1"
            self.assertTrue(backup.is_file())
            self.assertIn("A" * 60, backup.read_text(encoding="utf-8"))
            self.assertEqual(log_path.read_text(encoding="utf-8"), "SECOND\n")

    def test_asgi_byte_counting_replaces_estimate_payload_chars(self) -> None:
        import asyncio
        import types

        self.assertFalse(hasattr(server, "_estimate_payload_chars"))
        enqueued: list[dict] = []

        class _FakeTelemetryBuf:
            def enqueue(self, item: dict) -> bool:
                enqueued.append(item)
                return True

        req_chunks = [b'{"jsonrpc":"2.0","method":"tools/call",', b'"params":{"name":"list_files"}}']
        resp_chunks = [b"chunk-1-bytes-", b"chunk-2-bytes-end"]

        async def _dummy_app(scope, receive, send):
            while True:
                msg = await receive()
                if not msg.get("more_body", False):
                    break
            ctx = CURRENT_RPC_CONTEXT.get()
            assert isinstance(ctx, dict)
            ctx["tool_records"].append({"ts": 1.0, "tool_name": "list_files", "ok": True, "tool_ms": 1.2})
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": resp_chunks[0], "more_body": True})
            await send({"type": "http.response.body", "body": resp_chunks[1], "more_body": False})

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                mw = McpSessionLogger(
                    _dummy_app,
                    types.SimpleNamespace(stateless=True),
                    Path(td) / "mcp_sessions.log",
                    v3_runtime={"channel_id": "gemini", "telemetry_buffer": _FakeTelemetryBuf()},
                )
                it = iter(
                    [
                        {"type": "http.request", "body": req_chunks[0], "more_body": True},
                        {"type": "http.request", "body": req_chunks[1], "more_body": False},
                    ]
                )

                async def _recv():
                    return next(it)

                async def _send(msg):
                    return None

                scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": [], "client": ("127.0.0.1", 1)}
                await mw(scope, _recv, _send)

        asyncio.run(_run())
        self.assertEqual(len(enqueued), 1)
        expected_req = sum(len(c) for c in req_chunks)
        expected_resp = sum(len(c) for c in resp_chunks)
        self.assertEqual(enqueued[0]["req_bytes"], expected_req)
        self.assertEqual(enqueued[0]["resp_bytes"], expected_resp)
        self.assertEqual(enqueued[0]["req_chars"], expected_req)
        self.assertEqual(enqueued[0]["resp_chars"], expected_resp)

    # ------------------------------------------------------------------
    # 6. folder_picker 超时临界点复核 result_box
    # ------------------------------------------------------------------
    def test_folder_picker_timeout_rechecks_result_box(self) -> None:
        if not folder_picker.IS_WINDOWS:
            self.skipTest("仅 Windows 适用")

        class _FakeThread:
            def __init__(self, target=None, args=(), daemon=True) -> None:
                self._result_box = args[1]
                self._join_calls = 0

            def start(self) -> None:
                pass

            def join(self, timeout=None) -> None:
                self._join_calls += 1
                if self._join_calls == 2:
                    # 模拟超时瞬间用户刚点击确定并写入结果
                    self._result_box["path"] = r"C:\example\Users\demo\PickedDir"
                    self._result_box["error"] = ""
                    self._result_box["done"] = True

            def is_alive(self) -> bool:
                return self._join_calls < 2

        with (
            mock.patch.object(folder_picker.threading, "Thread", _FakeThread),
            mock.patch.object(folder_picker, "_find_own_window_by_title", return_value=None),
        ):
            picked, err = folder_picker.pick_folder("选择目录", timeout_s=1)
        self.assertEqual(picked, r"C:\example\Users\demo\PickedDir")
        self.assertEqual(err, "")

    # ------------------------------------------------------------------
    # 7. exec_armed 手动开关、驾驶舱/管理页状态与删除二次确认
    # ------------------------------------------------------------------
    def test_exec_remaining_seconds_countdown_and_expiry(self) -> None:
        cfg = GatewayConfig()
        self.assertEqual(cfg.exec_remaining_seconds(), 0)
        self.assertFalse(cfg.is_exec_armed())

        cfg.arm_exec(2)
        self.assertIsNone(cfg.exec_armed_until)
        self.assertEqual(cfg.exec_remaining_seconds(), 0)
        self.assertTrue(cfg.is_exec_armed())

        # 推进未来时间仍保持开启（不自动过期）
        future = time.monotonic() + 86400.0
        self.assertTrue(cfg.is_exec_armed(now=future))
        self.assertEqual(cfg.exec_remaining_seconds(now=future), 0)
        self.assertTrue(cfg.exec_armed)
        self.assertIsNone(cfg.exec_armed_until)

        # 仅手动 disarm_exec() 后关闭
        cfg.disarm_exec()
        self.assertFalse(cfg.is_exec_armed())
        self.assertFalse(cfg.exec_armed)
        self.assertEqual(cfg.exec_remaining_seconds(), 0)

    def test_cockpit_and_live_state_return_exec_remaining_s(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            cfg = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj,
                data_dir=proj / "data",
                login_password="pw",
            )
            app = build_app(cfg)
            with admin_client(app) as client:
                headers = {"Host": "127.0.0.1:8788", "X-Gateway-CSRF": "1"}
                r0 = client.get("/admin/live_state", headers=headers)
                self.assertEqual(r0.status_code, 200, r0.text)
                d0 = r0.json()
                self.assertFalse(d0["exec_armed"])
                self.assertEqual(d0["exec_remaining_s"], 0)

                cfg.arm_exec(15)
                r1 = client.get("/admin/live_state", headers=headers)
                self.assertEqual(r1.status_code, 200, r1.text)
                d1 = r1.json()
                self.assertTrue(d1["exec_armed"])
                self.assertEqual(d1["exec_remaining_s"], 0)

                r_page = client.get("/admin", headers={"Host": "127.0.0.1:8788"})
                self.assertEqual(r_page.status_code, 200)
                self.assertIn("/admin/static/v2/main.js", r_page.text)
                r_js = client.get("/admin/static/v2/main.js", headers={"Host": "127.0.0.1:8788"})
                self.assertEqual(r_js.status_code, 200)
                self.assertNotIn("formatRemaining", r_js.text)

    def test_admin_page_renders_remove_project_confirm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            cfg = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj,
                data_dir=proj / "data",
                login_password="pw",
            )
            app = build_app(cfg)
            with admin_client(app) as client:
                r = client.get("/admin", headers={"Host": "127.0.0.1:8788"})
                self.assertEqual(r.status_code, 200)
                self.assertIn("/admin/static/v2/main.js", r.text)
                r_js = client.get(
                    "/admin/static/v2/features/settings/projects_panel.js",
                    headers={"Host": "127.0.0.1:8788"},
                )
                self.assertEqual(r_js.status_code, 200)
                self.assertIn('op: "remove_project"', r_js.text)
                self.assertIn("btn-remove-project-", r_js.text)

if __name__ == "__main__":
    unittest.main(verbosity=2)
