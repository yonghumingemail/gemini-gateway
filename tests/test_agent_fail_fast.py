# === FILE: tests/test_agent_fail_fast.py ===
"""本地 CLI 预设、异常检测、快速失败与结构化错误摘要。"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_dispatch import AgentDispatcher, _TERMINAL_SSE_MAX_BYTES
from agent_monitor import AgentStreamMonitor, ERROR_SUMMARY_MAX_BYTES, build_error_summary
from cli_presets import KNOWN_CLI_SPECS, validate_preset_config
from jobs import JobManager
from tests.helpers.node_vm_harness import require_node
from v3_state.db import StateDB


def _ev_line(obj: dict) -> bytes:
    return (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")


class TestCliPresetsTimeout(unittest.TestCase):
    def test_known_long_task_presets_default_unlimited(self) -> None:
        for key, spec in KNOWN_CLI_SPECS.items():
            self.assertEqual(spec["timeout_s"], 0, msg=f"preset={key}")

    def test_aider_accepts_one_file_argument_without_auto_confirmation(self) -> None:
        spec = KNOWN_CLI_SPECS["aider"]
        self.assertEqual(spec["prompt_mode"], "file_arg")
        self.assertEqual(spec["args"], ["--message-file"])

    def test_validate_preset_config_allows_zero_and_clamps_positive(self) -> None:
        unlim = validate_preset_config({"exe": "agy.exe", "timeout_s": 0})
        low = validate_preset_config({"exe": "agy.exe", "timeout_s": 3})
        high = validate_preset_config({"exe": "agy.exe", "timeout_s": 999999})
        self.assertEqual(unlim["timeout_s"], 0)
        self.assertEqual(low["timeout_s"], 10)
        self.assertEqual(high["timeout_s"], 999999)


class TestAgentStreamMonitor(unittest.TestCase):
    def test_idle_stall_three_tiers_no_false_kill(self) -> None:
        mon = AgentStreamMonitor(
            startup_idle_s=120.0,
            active_idle_s=900.0,
            between_steps_idle_s=300.0,
            start_mono=1000.0,
        )
        self.assertEqual(mon.phase, "startup")
        # 启动阶段 100s 不触发
        self.assertIsNone(mon.check_idle(1100.0))
        # 收到 init 进入 between_steps (300s)
        mon.feed_bytes(_ev_line({"event": "init", "init": {"model": "gemini-4"}}), now_mono=1110.0)
        self.assertEqual(mon.phase, "between_steps")
        self.assertIsNone(mon.check_idle(1350.0))  # 静默 240s < 300s
        # 进入长工具执行 active_tool (900s)
        mon.feed_bytes(
            _ev_line({
                "event": "step_update",
                "step_update": {
                    "step_index": 1,
                    "step_type": "tool",
                    "tool_name": "run_command",
                    "state": "ACTIVE",
                    "tool_info": {"parameters": {"CommandLine": "pytest -q"}},
                },
            }),
            now_mono=1360.0,
        )
        self.assertEqual(mon.phase, "active_tool")
        # 500s 无输出在 active_tool 下绝不误杀
        self.assertIsNone(mon.check_idle(1860.0))
        # 超过 900s 触发 idle_stall
        self.assertEqual(mon.check_idle(2261.0), "idle_stall")

    def test_startup_idle_stall_triggers_at_120s(self) -> None:
        mon = AgentStreamMonitor(startup_idle_s=120.0, start_mono=100.0)
        self.assertIsNone(mon.check_idle(219.0))
        self.assertEqual(mon.check_idle(220.5), "idle_stall")

    def test_non_stream_json_cli_uses_active_idle_tier(self) -> None:
        mon = AgentStreamMonitor(
            startup_idle_s=10.0,
            active_idle_s=900.0,
            between_steps_idle_s=300.0,
            start_mono=0.0,
        )
        mon.feed_bytes(b"Starting plain text CLI...\n", now_mono=2.0)
        self.assertEqual(mon.phase, "between_steps")
        # 静默 400s 绝不误杀（使用 active_idle_s=900s 而非 300s）
        self.assertIsNone(mon.check_idle(402.0))
        # 超过 900s 才触发 idle_stall
        self.assertEqual(mon.check_idle(903.0), "idle_stall")

    def test_benign_http_log_line_does_not_trigger_fatal_cli_error(self) -> None:
        mon = AgentStreamMonitor(fatal_grace_s=1.0, start_mono=0.0)
        for idx, line in enumerate(
            (
                b"INFO: HTTP/1.1 401 Unauthorized\n",
                b'INFO:httpx:HTTP Request: POST http://testserver/api "HTTP/1.1 401 Unauthorized"\n',
                b"DEBUG: auth test returned 403 Forbidden\n",
                b"WARNING: PERMISSION_DENIED on optional cache\n",
            ),
            start=1,
        ):
            r = mon.feed_bytes(line, now_mono=float(idx))
            self.assertIsNone(r)
        self.assertIsNone(mon.pending_fatal_reason)
        self.assertIsNone(mon.check_idle(20.0))

    def test_valid_json_frame_with_403_does_not_trigger_fatal_cli_error(self) -> None:
        """合法 JSON 对象帧（Codex/Claude/Qodercli 等）含 403 Forbidden/AuthenticationError 不得穿透触发 fatal_cli_error。"""
        mon = AgentStreamMonitor(fatal_grace_s=1.0, start_mono=0.0)
        frames = [
            {"type": "item.completed", "item": {"text": "Testing 403 Forbidden response in unit test"}},
            {"role": "assistant", "content": "Handled AuthenticationError and 401 Unauthorized"},
            {"type": "message", "delta": "PERMISSION_DENIED is expected here"},
        ]
        for idx, frame in enumerate(frames, start=1):
            r = mon.feed_bytes(_ev_line(frame), now_mono=float(idx))
            self.assertIsNone(r)
        self.assertIsNone(mon.pending_fatal_reason)
        self.assertIsNone(mon.check_idle(20.0))

    def test_single_raw_403_line_ignored_but_consecutive_auth_errors_trigger(self) -> None:
        """单行非 JSON 403 Forbidden（如测试打印）不触发；连续真实鉴权错误触发 fatal_cli_error。"""
        mon = AgentStreamMonitor(fatal_grace_s=1.0, start_mono=0.0)
        self.assertIsNone(mon.feed_bytes(b'print("Testing 403 Forbidden")\n', now_mono=1.0))
        self.assertIsNone(mon.pending_fatal_reason)
        self.assertIsNone(mon.feed_bytes(b"All 12 tests passed\n", now_mono=2.0))
        self.assertIsNone(mon.pending_fatal_reason)
        self.assertIsNone(mon.check_idle(10.0))

        # 连续 2 行真实鉴权错误 -> 挂起并在宽限期后触发 fatal_cli_error
        self.assertIsNone(mon.feed_bytes(b"AuthenticationError: invalid api key\n", now_mono=11.0))
        self.assertIsNone(mon.pending_fatal_reason)
        self.assertIsNone(mon.feed_bytes(b"401 Unauthorized: check credentials\n", now_mono=11.2))
        self.assertEqual(mon.pending_fatal_reason, "fatal_cli_error")
        self.assertEqual(mon.check_idle(12.5), "fatal_cli_error")

    def test_run_command_exit_zero_with_traceback_not_counted_as_failure(self) -> None:
        mon = AgentStreamMonitor(start_mono=0.0)
        mon.feed_bytes(_ev_line({"event": "init", "init": {"model": "m"}}), now_mono=1.0)
        for idx in range(1, 7):
            r = mon.feed_bytes(
                _ev_line({
                    "event": "step_update",
                    "step_update": {
                        "step_index": idx,
                        "step_type": "tool",
                        "tool_name": "run_command",
                        "state": "DONE",
                        "tool_info": {
                            "exit_code": 0,
                            "parameters": {"CommandLine": "pytest -q tests/"},
                            "output": "Traceback (most recent call last):\nValueError: expected in negative test\nOK (passed)",
                        },
                    },
                }),
                now_mono=1.0 + idx,
            )
            self.assertIsNone(r)
        self.assertIsNone(mon.fail_fast_reason)

    def test_repeat_tool_failure_trips_on_4_consecutive_same_signature(self) -> None:
        mon = AgentStreamMonitor(start_mono=0.0)
        mon.feed_bytes(_ev_line({"event": "init", "init": {"model": "m"}}), now_mono=1.0)
        reason = None
        for idx in range(1, 5):
            reason = mon.feed_bytes(
                _ev_line({
                    "event": "step_update",
                    "step_update": {
                        "step_index": idx,
                        "step_type": "tool",
                        "tool_name": "run_command",
                        "state": "DONE",
                        "tool_info": {
                            "parameters": {"CommandLine": "pytest tests/test_foo.py"},
                            "output": "Command exited with code 1\nAssertionError: 1 != 2",
                        },
                    },
                }),
                now_mono=1.0 + idx,
            )
            if idx < 4:
                self.assertIsNone(reason)
        self.assertEqual(reason, "repeat_tool_failure")

    def test_repeat_tool_failure_does_not_kill_normal_tdd_loop(self) -> None:
        mon = AgentStreamMonitor(start_mono=0.0)
        mon.feed_bytes(_ev_line({"event": "init", "init": {"model": "m"}}), now_mono=1.0)
        step = 1
        for round_i in range(6):
            # 1) 跑测试失败
            r1 = mon.feed_bytes(
                _ev_line({
                    "event": "step_update",
                    "step_update": {
                        "step_index": step,
                        "step_type": "tool",
                        "tool_name": "run_command",
                        "state": "DONE",
                        "tool_info": {
                            "parameters": {"CommandLine": "pytest tests/test_foo.py"},
                            "output": "Command exited with code 1\nAssertionError: fail",
                        },
                    },
                }),
                now_mono=10.0 + step,
            )
            step += 1
            self.assertIsNone(r1, msg=f"TDD round {round_i} should not trip")
            # 2) 中间修改代码成功 -> 清零连续计数与窗口
            r2 = mon.feed_bytes(
                _ev_line({
                    "event": "step_update",
                    "step_update": {
                        "step_index": step,
                        "step_type": "tool",
                        "tool_name": "edit_file",
                        "state": "DONE",
                        "tool_info": {
                            "parameters": {"rel_path": "foo.py"},
                            "output": '{"ok": true}',
                        },
                    },
                }),
                now_mono=10.0 + step,
            )
            step += 1
            self.assertIsNone(r2)
        self.assertIsNone(mon.fail_fast_reason)

    def test_readonly_tool_text_match_is_ignored(self) -> None:
        mon = AgentStreamMonitor(start_mono=0.0)
        for idx in range(1, 7):
            r = mon.feed_bytes(
                _ev_line({
                    "event": "step_update",
                    "step_update": {
                        "step_index": idx,
                        "step_type": "tool",
                        "tool_name": "grep_search",
                        "state": "DONE",
                        "tool_info": {
                            "parameters": {"Query": "ERROR:"},
                            "output": "jobs.py:12: # Traceback (most recent call last): example",
                        },
                    },
                }),
                now_mono=float(idx),
            )
            self.assertIsNone(r)
        self.assertIsNone(mon.fail_fast_reason)

    def test_fatal_cli_error_waits_3s_grace_period(self) -> None:
        mon = AgentStreamMonitor(fatal_grace_s=3.0, start_mono=100.0)
        r = mon.feed_bytes(b"AGY_ERROR: 401 Unauthorized invalid token\n", now_mono=101.0)
        self.assertIsNone(r)
        self.assertEqual(mon.pending_fatal_reason, "fatal_cli_error")
        # 2.5s 仍在宽限期，不提前杀
        self.assertIsNone(mon.check_idle(103.5))
        # 超过 3s 触发 fatal_cli_error
        self.assertEqual(mon.check_idle(104.1), "fatal_cli_error")

    def test_result_error_timeout_categorized_as_timeout(self) -> None:
        mon = AgentStreamMonitor(fatal_grace_s=3.0, start_mono=10.0)
        mon.feed_bytes(
            _ev_line({
                "event": "result",
                "result": {"status": "ERROR", "finished_reason": "print_timeout"},
            }),
            now_mono=12.0,
        )
        self.assertEqual(mon.pending_fatal_reason, "timeout")
        self.assertEqual(mon.check_idle(15.5), "timeout")

    def test_build_error_summary_redacts_strips_paths_and_caps_1800b(self) -> None:
        fake_token = "sk-" + "x" * 40
        proj = Path(r"C:\example\SecretProj\gemini-gateway")
        mon = AgentStreamMonitor(start_mono=0.0)
        mon.feed_bytes(
            _ev_line({
                "event": "step_update",
                "step_update": {
                    "step_index": 1,
                    "step_type": "tool",
                    "tool_name": "run_command",
                    "state": "ERROR",
                    "tool_info": {
                        "parameters": {"CommandLine": rf"python {proj}\app.py --token {fake_token}"},
                        "output": ("ERROR: boom at C:\\example\\SecretProj\\gemini-gateway\\app.py " + "x" * 2500),
                    },
                },
            }),
            now_mono=1.0,
        )
        summary = build_error_summary(
            task_state="failed",
            error_code="REPEAT_TOOL_FAILURE",
            kill_reason="repeat_tool_failure",
            monitor=mon,
            project_root=proj,
        )
        encoded = json.dumps(summary, ensure_ascii=False).encode("utf-8")
        self.assertLessEqual(len(encoded), ERROR_SUMMARY_MAX_BYTES)
        dumped = encoded.decode("utf-8")
        self.assertNotIn("SecretProj", dumped)
        self.assertNotIn(fake_token, dumped)
        self.assertEqual(summary["category"], "repeat_tool_failure")
        self.assertEqual(summary["code"], "REPEAT_TOOL_FAILURE")


class TestJobsFailFastIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="gw_ff_jobs_"))
        self.jm = JobManager(
            self._tmp / "data",
            channel_id="test_ff",
            auto_kill_getter=lambda: True,
        )

    def tearDown(self) -> None:
        try:
            self.jm.kill_all_running()
            self.jm.close()
        finally:
            shutil.rmtree(self._tmp, ignore_errors=True)

    def test_jobs_kills_idle_stall_process_via_watchdog(self) -> None:
        mon = AgentStreamMonitor(startup_idle_s=0.18, active_idle_s=0.18, between_steps_idle_s=0.18)
        done_meta: list[dict] = []
        live, err = self.jm.start_job(
            kind="agent_task",
            command="sleep-stall",
            project_root=self._tmp,
            cwd=self._tmp,
            job_max_s=30,
            explicit_argv=[sys.executable, "-c", "import time; time.sleep(15)"],
            on_finish_callback=lambda m: done_meta.append(m),
            stream_monitor=mon,
            watchdog_interval_s=0.05,
        )
        self.assertIsNone(err)
        self.assertIsNotNone(live)
        assert live is not None
        self.assertTrue(live.done_event.wait(timeout=5.0))
        self.assertEqual(live.meta["state"], "timeout")
        self.assertEqual(live.meta["kill_reason"], "idle_stall")
        self.assertEqual(done_meta[0]["kill_reason"], "idle_stall")

    def test_jobs_kills_repeat_tool_failure_stream_immediately(self) -> None:
        mon = AgentStreamMonitor(startup_idle_s=30.0, active_idle_s=30.0, between_steps_idle_s=30.0)
        py_code = (
            "import json, sys, time\n"
            "print(json.dumps({'event':'init','init':{'model':'m'}}), flush=True)\n"
            "for i in range(1, 6):\n"
            "    ev = {'event':'step_update','step_update':{'step_index':i,'step_type':'tool',"
            "'tool_name':'run_command','state':'DONE','tool_info':{'parameters':{'CommandLine':'pytest'},"
            "'output':'Command exited with code 1\\nAssertionError: x'}}}\n"
            "    print(json.dumps(ev), flush=True)\n"
            "time.sleep(15)\n"
        )
        live, err = self.jm.start_job(
            kind="agent_task",
            command="repeat-fail",
            project_root=self._tmp,
            cwd=self._tmp,
            job_max_s=30,
            explicit_argv=[sys.executable, "-c", py_code],
            stream_monitor=mon,
            watchdog_interval_s=0.1,
        )
        self.assertIsNone(err)
        assert live is not None
        self.assertTrue(live.done_event.wait(timeout=5.0))
        self.assertEqual(live.meta["state"], "failed")
        self.assertEqual(live.meta["kill_reason"], "repeat_tool_failure")


class TestAgentDispatchErrorSummaryAndSSE(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="gw_ff_disp_"))
        self.db = StateDB(data_dir=self._tmp / "data")
        self.jm = JobManager(self._tmp / "data", channel_id="gemini")
        self.jm.attach_state_db(self.db)
        self.dispatcher = AgentDispatcher(self.jm, state_db=self.db)

    def tearDown(self) -> None:
        try:
            self.jm.close()
            self.db.close()
        finally:
            shutil.rmtree(self._tmp, ignore_errors=True)

    def test_finalize_writes_error_summary_and_compact_preserves_it(self) -> None:
        cases = [
            ("idle_stall", "timeout", "timed_out", "IDLE_STALL", "idle_stall"),
            ("repeat_tool_failure", "failed", "failed", "REPEAT_TOOL_FAILURE", "repeat_tool_failure"),
            ("fatal_cli_error", "failed", "failed", "FATAL_CLI_ERROR", "fatal_cli_error"),
            ("output_loop", "failed", "failed", "OUTPUT_LOOP", "output_loop"),
            ("cpu_spin", "failed", "failed", "CPU_SPIN", "cpu_spin"),
            ("cli_timeout", "timeout", "timed_out", "CLI_TIMEOUT", "timeout"),
            ("eof_exit_timeout", "failed", "failed", "EOF_EXIT_TIMEOUT", "exit_error"),
            ("timeout", "timeout", "timed_out", "TIMEOUT", "timeout"),
        ]
        for idx, (kr, job_state, exp_state, exp_code, exp_cat) in enumerate(cases):
            tid = f"agent_ff_case_{idx}"
            self.dispatcher._save_task_if_absent({
                "client_request_id": f"req_ff_{idx}",
                "task_id": tid,
                "channel": "gemini",
                "source": "mcp",
                "project_name": "demo",
                "project_root": str(self._tmp),
                "preset": "agy",
                "state": "running",
                "created_at": 1.0,
            })
            mon = AgentStreamMonitor(start_mono=0.0)
            mon.feed_bytes(b"AGY_ERROR: auth failed\n", now_mono=1.0)
            kill_detail = f"monitor_detail_for_{kr}"
            self.dispatcher._finalize_task_review_bundle(
                task_id=tid,
                job_manager=self.jm,
                data_dir=self._tmp / "data",
                project_root=self._tmp,
                base_head="",
                verify_profile="",
                meta={
                    "state": job_state,
                    "exit_code": None,
                    "kill_reason": kr,
                    "kill_detail": kill_detail,
                    "idle_seconds": 125.0,
                    "finished_at": 10.0,
                },
                stream_monitor=mon,
            )
            row = self.dispatcher._load_task(tid)
            assert row is not None
            self.assertEqual(row["state"], exp_state)
            self.assertEqual(row["error_code"], exp_code)
            bundle = json.loads(row["review_bundle_json"])
            self.assertEqual(bundle.get("monitor_detail"), kill_detail)
            if kr in ("output_loop", "cpu_spin", "cli_timeout", "eof_exit_timeout"):
                self.assertIn(kill_detail, bundle["error_summary"]["headline"])
            self.assertIn("error_summary", bundle)
            es = bundle["error_summary"]
            self.assertEqual(es["category"], exp_cat)
            self.assertEqual(es["code"], exp_code)

            compact = self.dispatcher._apply_detail_mode(
                {"ok": True, "task_id": tid, "state": exp_state, "review_bundle": bundle},
                "compact",
            )
            self.assertEqual(compact["review_bundle"]["error_summary"], es)

    def test_terminal_sse_payload_prioritizes_error_summary_under_6kb(self) -> None:
        es = {
            "category": "repeat_tool_failure",
            "code": "REPEAT_TOOL_FAILURE",
            "headline": "工具 run_command 重复失败 4 次：AssertionError",
            "idle_seconds": 0.0,
            "failed_command": "pytest tests/test_core.py",
            "last_steps": [{"step_index": 3, "kind": "tool", "title": "工具调用 · run_command", "state": "ERROR", "meta": "pytest"}],
            "stderr_tail": "AssertionError: expected 1 got 2\n" * 10,
        }
        task_data = {
            "task_id": "agent_sse_big",
            "channel": "gemini",
            "project": "demo",
            "state": "failed",
            "error_code": "REPEAT_TOOL_FAILURE",
            "review_bundle": {
                "changed_files": [f"src/module_{i}.py" for i in range(30)],
                "diff_stat": ("src/module.py | 10 +++---\n" * 80),
                "verify_summary": ("FAIL: " + "z" * 900),
                "log_tail": ("LOG: " + "y" * 1400),
                "structured_summary": {"digest": {"summary": "w" * 1500, "extra": "v" * 1500}},
                "error_summary": es,
            },
        }
        payload = AgentDispatcher._build_terminal_sse_payload(task_data, project_root=self._tmp)
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.assertLessEqual(len(encoded), _TERMINAL_SSE_MAX_BYTES)
        self.assertEqual(payload["error_code"], "REPEAT_TOOL_FAILURE")
        self.assertIsInstance(payload["error_summary"], dict)
        self.assertEqual(payload["error_summary"]["category"], "repeat_tool_failure")
        self.assertEqual(payload["error_summary"]["code"], "REPEAT_TOOL_FAILURE")
        self.assertEqual(payload["error_summary"]["headline"], es["headline"])
        self.assertEqual(payload["error_summary"]["failed_command"], es["failed_command"])


class TestSubagentMonitorAndNonAutoKillSummary(unittest.TestCase):
    def test_subagent_step_refreshes_activity_and_uses_active_idle_tier(self) -> None:
        mon = AgentStreamMonitor(
            startup_idle_s=120.0,
            active_idle_s=900.0,
            between_steps_idle_s=300.0,
            start_mono=100.0,
        )
        mon.feed_bytes(_ev_line({"event": "init", "init": {"model": "demo-pro"}}), now_mono=101.0)
        mon.feed_bytes(
            _ev_line({
                "event": "step_update",
                "step_update": {
                    "step_index": 2,
                    "step_type": "subagent",
                    "state": "ACTIVE",
                    "subagent_info": {
                        "subagents": [
                            {"id": "sub_1", "name": "reviewer", "state": "RUNNING"},
                            {"id": "sub_2", "name": "tester", "state": "ACTIVE"},
                        ]
                    },
                },
            }),
            now_mono=110.0,
        )
        self.assertEqual(mon.phase, "subagent")
        self.assertEqual(mon.snapshot_diagnostics()["active_subagents"], 1)
        # 静默 450s（> between_steps 300s 但 < active_idle 900s）绝不误报 idle_stall
        self.assertIsNone(mon.check_idle(560.0))
        # 子代理全部完成后回归 between_steps
        mon.feed_bytes(
            _ev_line({
                "event": "step_update",
                "step_update": {
                    "step_index": 2,
                    "step_type": "subagent",
                    "state": "DONE",
                    "subagent_info": {
                        "subagents": [
                            {"id": "sub_1", "name": "reviewer", "state": "DONE"},
                            {"id": "sub_2", "name": "tester", "state": "DONE"},
                        ]
                    },
                },
            }),
            now_mono=570.0,
        )
        self.assertEqual(mon.phase, "between_steps")
        self.assertEqual(mon.snapshot_diagnostics()["active_subagents"], 0)

    def test_non_auto_kill_monitor_does_not_pollute_error_summary(self) -> None:
        mon = AgentStreamMonitor(
            startup_idle_s=10.0,
            active_idle_s=20.0,
            between_steps_idle_s=10.0,
            start_mono=0.0,
        )
        mon.feed_bytes(_ev_line({"event": "init", "init": {"model": "m"}}), now_mono=1.0)
        # 触发瞬态 idle_stall（假设未开启自动熔断，进程继续运行）
        self.assertEqual(mon.check_idle(25.0), "idle_stall")
        # 随后恢复输出 -> 自动清除瞬态 idle_stall
        mon.feed_bytes(_ev_line({"event": "result", "result": {"status": "SUCCESS"}}), now_mono=30.0)
        self.assertIsNone(mon.fail_fast_reason)

        # 即使 monitor 上有未执行熔断的 fail_fast_reason，在 kill_reason="" 且 verify_failed 时也不应污染为 idle_stall
        mon2 = AgentStreamMonitor(startup_idle_s=5.0, start_mono=0.0)
        self.assertEqual(mon2.check_idle(10.0), "idle_stall")
        summary = build_error_summary(
            task_state="verify_failed",
            error_code="VERIFY_FAILED",
            kill_reason="",
            exit_code=0,
            monitor=mon2,
            verify_summary="AssertionError: expected True",
        )
        self.assertEqual(summary["category"], "verify_failed")
        self.assertEqual(summary["code"], "VERIFY_FAILED")

    def test_codex_preset_includes_json_flag(self) -> None:
        self.assertEqual(KNOWN_CLI_SPECS["codex"]["args"], ["exec", "--json"])


if __name__ == "__main__":
    unittest.main()
