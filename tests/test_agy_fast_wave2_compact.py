"""Wave 2 (W2.2) 单元测试：统一 ANSI 清理与脱敏后 output_mode="compact" 折叠。"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import exec_runner
import verify_runner
from config import GatewayConfig
from server import build_app


def _py_cmd(code: str) -> str:
    return f'"{sys.executable}" -c "{code}"'


class TestAnsiCleanup(unittest.TestCase):
    def test_strip_ansi_csi_and_osc_sequences(self) -> None:
        raw = (
            "\x1b]0;pytest title\x07"
            "\x1b[1;32mPASSED\x1b[0m "
            "\x1b]8;;https://example.com/doc\x1b\\link\x1b]8;;\x1b\\ "
            "\x1b[?25h\x1b[2Kdone"
        )
        cleaned = exec_runner.strip_ansi(raw)
        self.assertEqual(cleaned, "PASSED link done")
        self.assertNotIn("\x1b", cleaned)

    def test_decode_and_normalize_log_strips_ansi_before_redaction(self) -> None:
        # ANSI 颜色码夹在 secret 周围或内部，去 ANSI 后应被正确脱敏
        payload = (
            b"\x1b[31mAuthorization: Bearer "
            b"\x1b[1msuper_secret_token_1234567890abcdef\x1b[0m\r\n"
            b"\x1b]0;win-title\x07ok\r\n"
        )
        text = exec_runner.decode_and_normalize_log(payload, is_stream_start=True)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("super_secret_token_1234567890abcdef", text)
        self.assertIn("[REDACTED]", text)
        self.assertTrue(text.endswith("ok\n"))

    def test_streaming_collector_strips_ansi_for_diagnostics(self) -> None:
        collector = verify_runner.StreamingDiagnosticCollector()
        collector.feed_text(
            "\x1b[31msrc/app.py:42:10: error: boom\x1b[0m\n"
            "\x1b]0;title\x07\x1b[32m1 failed in 0.12s\x1b[0m\n"
        )
        snap = collector.snapshot()
        self.assertNotIn("\x1b", snap["output"])
        self.assertEqual(len(snap["diagnostics"]), 1)
        self.assertEqual(snap["diagnostics"][0]["file"], "src/app.py")
        self.assertEqual(snap["diagnostics"][0]["line"], 42)


class TestCompactPassFormatting(unittest.TestCase):
    def test_short_pass_output_passthrough(self) -> None:
        out = verify_runner.format_compact_pass_output(
            "unit",
            "line1\nVERIFIED\n",
            0,
            120,
        )
        self.assertEqual(out, "line1\nVERIFIED")

    def test_long_pass_output_folds_to_single_line_and_redacts_tail_secrets(self) -> None:
        # 构造 >3 行且尾行含多种模拟 Secret（含跨 160 字符边界的 Secret）
        prefix_pad = "x" * 135
        lines = [
            "collecting ... collected 42 items",
            "tests/test_a.py ....",
            "tests/test_b.py ....",
            "tests/test_c.py ....",
            (
                f"42 passed; token={'sk-' + 'live1234567890abcdefghij'} "
                f"{'ghp_' + 'abcdefghijklmnopqrstuvwxyz123456'} "
                f"Authorization: Bearer tok_9876543210abcdef123456 {prefix_pad} "
                f"{'sk-' + 'tailsecret9999999999999999'}"
            ),
        ]
        raw = "\n".join(lines)
        compact = verify_runner.format_compact_pass_output(
            "pytest",
            raw,
            0,
            1420,
            total_lines=84,
            total_bytes=4120,
        )
        self.assertEqual(len(compact.splitlines()), 1)
        self.assertTrue(
            compact.startswith("PASS [pytest] exit=0 duration=1420ms lines=84 bytes=4120 | "),
            compact,
        )
        self.assertNotIn("sk-" + "live1234567890abcdefghij", compact)
        self.assertNotIn("ghp_" + "abcdefghijklmnopqrstuvwxyz123456", compact)
        self.assertNotIn("tok_9876543210abcdef123456", compact)
        self.assertNotIn("sk-" + "tailsecret9999999999999999", compact)
        self.assertIn("[REDACTED]", compact)
        tail_part = compact.split(" | ", 1)[1]
        self.assertLessEqual(len(tail_part), 160)
        self.assertTrue(tail_part.endswith("..."))


class TestVerifyRunnerCompactModes(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        self.data_dir = root / "data"
        self.project_root = root / "proj"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.project_root.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_run_verify_with_jobs_compact_pass_short_and_long_and_default_full(self) -> None:
        verify_runner.add_project_profile(
            self.data_dir, self.project_root, "unit", _py_cmd("print('ok')")
        )

        long_log = "\n".join(
            [f"test_{i} ... ok" for i in range(1, 20)]
            + [
                "\x1b[32mRan 19 tests in 0.50s OK token=sk-" + "verifysecret1234567890abcdef\x1b[0m"
            ]
        )

        class FakeLongPassJM:
            def start_job(self, **kwargs):
                return SimpleNamespace(job_id="job_compact_1"), None

            async def wait_for_initial(self, live, budget):
                await asyncio.sleep(0)

            async def get_job_output(self, job_id, **kwargs):
                return {
                    "state": "completed",
                    "exit_code": 0,
                    "duration_ms": 512,
                    "total_bytes": len(long_log.encode("utf-8")),
                    "output": "",
                }

            def read_log_text(self, job_id):
                return long_log, len(long_log.encode("utf-8")), True

        # 1) 默认 output_mode="full" 向后兼容：保留多行原文（且已清 ANSI + 脱敏）
        full_res = asyncio.run(
            verify_runner.run_verify_with_jobs(
                FakeLongPassJM(),
                self.data_dir,
                self.project_root,
                profile="unit",
            )
        )
        self.assertTrue(full_res["ok"])
        self.assertEqual(full_res["job_id"], "job_compact_1")
        self.assertGreater(len(full_res["output"].splitlines()), 5)
        self.assertNotIn("\x1b", full_res["output"])
        self.assertNotIn("sk-" + "verifysecret1234567890abcdef", full_res["output"])

        # 2) output_mode="compact" 绿灯长输出折叠为 1 行、truncated=False、保留 job_id 且脱敏
        compact_res = asyncio.run(
            verify_runner.run_verify_with_jobs(
                FakeLongPassJM(),
                self.data_dir,
                self.project_root,
                profile="unit",
                output_mode="compact",
            )
        )
        self.assertTrue(compact_res["ok"])
        self.assertEqual(compact_res["job_id"], "job_compact_1")
        self.assertFalse(compact_res["truncated"])
        self.assertEqual(len(compact_res["output"].splitlines()), 1)
        self.assertTrue(compact_res["output"].startswith("PASS [unit] exit=0 duration=512ms "))
        self.assertIn("Ran 19 tests in 0.50s OK", compact_res["output"])
        self.assertNotIn("sk-" + "verifysecret1234567890abcdef", compact_res["output"])
        self.assertIn("[REDACTED]", compact_res["output"])

    def test_run_verify_with_jobs_compact_streaming_summary_pass(self) -> None:
        verify_runner.add_project_profile(
            self.data_dir, self.project_root, "unit", _py_cmd("print('ok')")
        )

        class FakeStreamingPassJM:
            def start_job(self, **kwargs):
                return SimpleNamespace(job_id="job_stream_1"), None

            async def wait_for_initial(self, live, budget):
                await asyncio.sleep(0)

            async def get_job_output(self, job_id, **kwargs):
                return {
                    "state": "completed",
                    "exit_code": 0,
                    "duration_ms": 88,
                    "total_bytes": 999,
                    "output": "",
                }

            def get_streaming_summary(self, job_id):
                return {
                    "output": "\n".join([f"step {i}" for i in range(10)] + ["10 passed in 0.08s"]),
                    "truncated": True,
                    "diagnostics": [],
                    "total_bytes": 999,
                    "total_lines": 11,
                }

        res = asyncio.run(
            verify_runner.run_verify_with_jobs(
                FakeStreamingPassJM(),
                self.data_dir,
                self.project_root,
                profile="unit",
                output_mode="compact",
            )
        )
        self.assertTrue(res["ok"])
        self.assertFalse(res["truncated"])
        self.assertEqual(res["job_id"], "job_stream_1")
        self.assertEqual(
            res["output"],
            "PASS [unit] exit=0 duration=88ms lines=11 bytes=999 | 10 passed in 0.08s",
        )

    def test_run_verify_with_jobs_compact_failure_keeps_errors_first_and_contexts(self) -> None:
        broken_py = self.project_root / "src" / "broken.py"
        broken_py.parent.mkdir(parents=True, exist_ok=True)
        broken_py.write_text("def boom():\n    return 1 / 0\n", encoding="utf-8")

        verify_runner.add_project_profile(
            self.data_dir, self.project_root, "unit", _py_cmd("print('fail')")
        )

        fail_log = "\n".join(
            [f"info line {i}" for i in range(1, 70)]
            + [
                "Traceback (most recent call last):",
                f'  File "{broken_py}", line 2, in boom',
                "    return 1 / 0",
                "ZeroDivisionError: division by zero",
            ]
        )

        class FakeFailJM:
            def start_job(self, **kwargs):
                return SimpleNamespace(job_id="job_fail_1"), None

            async def wait_for_initial(self, live, budget):
                await asyncio.sleep(0)

            async def get_job_output(self, job_id, **kwargs):
                return {
                    "state": "completed",
                    "exit_code": 1,
                    "duration_ms": 200,
                    "total_bytes": len(fail_log.encode("utf-8")),
                    "output": "",
                }

            def read_log_text(self, job_id):
                return fail_log, len(fail_log.encode("utf-8")), False

        res = asyncio.run(
            verify_runner.run_verify_with_jobs(
                FakeFailJM(),
                self.data_dir,
                self.project_root,
                profile="unit",
                output_mode="compact",
            )
        )
        self.assertFalse(res["ok"])
        self.assertFalse(res["output"].startswith("PASS ["))
        self.assertIn("ZeroDivisionError", res["output"])
        self.assertIn("errors_first", res["output"])
        self.assertIn("diagnostics", res)
        self.assertIn("diagnostic_contexts", res)
        self.assertEqual(res["diagnostic_contexts"][0]["path"], "src/broken.py")

    def test_run_verify_sync_compact_short_and_long(self) -> None:
        short_py = self.project_root / "emit_short.py"
        short_py.write_text("print('SHORT_OK')\n", encoding="utf-8")
        long_py = self.project_root / "emit_long.py"
        long_py.write_text(
            "for i in range(10):\n"
            "    print(f'row {i}')\n"
            "print('\\x1b[32mALL_DONE token=ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz\\x1b[0m')\n",
            encoding="utf-8",
        )
        py_prefix = f'& "{sys.executable}"' if " " in sys.executable else sys.executable
        verify_runner.add_project_profile(
            self.data_dir,
            self.project_root,
            "short_ok",
            f"{py_prefix} emit_short.py",
        )
        verify_runner.add_project_profile(
            self.data_dir,
            self.project_root,
            "long_ok",
            f"{py_prefix} emit_long.py",
        )

        short_res = verify_runner.run_verify_sync(
            self.data_dir, self.project_root, profile="short_ok", output_mode="compact"
        )
        self.assertTrue(short_res["ok"], short_res)
        self.assertEqual(short_res["output"], "SHORT_OK")

        long_res = verify_runner.run_verify_sync(
            self.data_dir, self.project_root, profile="long_ok", output_mode="compact"
        )
        self.assertTrue(long_res["ok"], long_res)
        self.assertFalse(long_res["truncated"])
        self.assertEqual(len(long_res["output"].splitlines()), 1)
        self.assertTrue(long_res["output"].startswith("PASS [long_ok] exit=0 "))
        self.assertIn("ALL_DONE", long_res["output"])
        self.assertNotIn("ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz", long_res["output"])
        self.assertIn("[REDACTED]", long_res["output"])

    def test_mcp_run_command_compact_uses_streaming_total_lines(self) -> None:
        """P2-1 回归：run_command(output_mode='compact') 在输出超截断上限时，lines= 准确反映原始 total_lines。"""
        data_dir = self.data_dir / "_gw_data_p2_1"
        data_dir.mkdir(parents=True, exist_ok=True)
        cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=self.project_root.resolve(),
            data_dir=data_dir,
            login_password="pw",
            port=8787,
            allow_write=True,
            exec_armed=True,
            enable_dispatch=False,
        )
        app = build_app(cfg, projects_file=data_dir / "projects.json")
        mcp = app.state.mcp

        script_path = self.project_root / "emit_200.py"
        script_path.write_text(
            "for i in range(1, 201):\n"
            "    print(f'line_{i:03d} padding_text_1234567890')\n",
            encoding="utf-8",
        )
        cmd = f'"{sys.executable}" emit_200.py'

        async def _run_cmd() -> dict:
            blocks = await mcp.call_tool(
                "run_command",
                {
                    "command": cmd,
                    "max_output_chars": 500,
                    "output_mode": "compact",
                },
            )
            txt = blocks[0][0].text if isinstance(blocks, tuple) else blocks[0].text
            return json.loads(txt)

        out = asyncio.run(_run_cmd())
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["exit_code"], 0)
        self.assertFalse(out["truncated"])
        self.assertIn("PASS [command]", out["output"])
        self.assertIn("lines=200 ", out["output"])


if __name__ == "__main__":
    unittest.main()
