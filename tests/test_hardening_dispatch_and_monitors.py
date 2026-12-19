# === FILE: tests/test_hardening_dispatch_and_monitors.py ===
"""子代理 I 加固回归测试：派发状态机、命令门禁、进程/Agent 流式监控、工作流解析。"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

GATEWAY_ROOT = Path(__file__).resolve().parent.parent
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

import agent_dispatch
from agent_dispatch import (
    AgentDispatcher,
    _SAME_WAVE_TIME_WINDOW_S,
    _check_scope_and_redlines,
    _collect_git_head_and_diff_summary,
    _parse_numstat_and_stat,
    _parse_porcelain_v2_head_and_paths,
)
from agent_monitor import AgentStreamMonitor
from admin import StateEventBus
from config import GatewayConfig
from exec_guard import check_accident_guard
from process_monitor import ProcessHealthMonitor
from workflow_parser import _WorkflowLogParser


class _FakeJM:
    def __init__(self, jobs_dir: Path, *, kill_res: dict | None = None, start_exc: Exception | None = None) -> None:
        self.jobs_dir = jobs_dir
        self._kill_res = kill_res or {"ok": True, "already_finished": False}
        self._start_exc = start_exc

    def start_job(self, **kwargs):
        if self._start_exc is not None:
            raise self._start_exc
        return object(), None

    def kill_job(self, job_id: str):
        return dict(self._kill_res)

    def read_log_text(self, task_id: str, max_bytes: int = 65536):
        return "", 0, False


class TestAgentDispatchHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gw_sub_i_")
        self.root = Path(self._tmp.name)
        self.proj = self.root / "demo_proj"
        self.proj.mkdir(parents=True, exist_ok=True)
        self.data_dir = self.root / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.jobs_dir = self.data_dir / "jobs"
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=self.proj,
            data_dir=self.data_dir,
            login_password="pw",
            port=8787,
            enable_dispatch=True,
            agent_presets={
                "demo": {
                    "exe": sys.executable,
                    "args": ["-c", "print('ok')"],
                    "prompt_mode": "stdin",
                }
            },
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_m8_p1_02_rename_extracts_both_new_and_old_paths(self) -> None:
        v2_out = (
            "# branch.oid 1234567890abcdef1234567890abcdef12345678\n"
            "2 R. N... 100644 100644 100644 aaa bbb R100 allowed/new.py\tforbidden/old.py\n"
        )
        head, paths = _parse_porcelain_v2_head_and_paths(v2_out)
        self.assertEqual(head, "1234567890ab")
        self.assertIn("allowed/new.py", paths)
        self.assertIn("forbidden/old.py", paths)

        numstat_out = (
            "3\t1\tsrc/{old_dir => new_dir}/file.py\n"
            "0\t0\tsecret/orig.py => allowed/moved.py\n"
            " 2 files changed, 3 insertions(+), 1 deletion(-)\n"
        )
        diff_paths, _stat = _parse_numstat_and_stat(numstat_out)
        self.assertIn("src/new_dir/file.py", diff_paths)
        self.assertIn("src/old_dir/file.py", diff_paths)
        self.assertIn("allowed/moved.py", diff_paths)
        self.assertIn("secret/orig.py", diff_paths)

        # 旧路径越界必须被 _check_scope_and_redlines 拦截
        violations, _redlines = _check_scope_and_redlines(
            self.proj,
            paths,
            ["allowed/"],
        )
        self.assertIn("forbidden/old.py", violations)
        self.assertNotIn("allowed/new.py", violations)

    def test_m8_p1_03_git_capture_failure_and_sensitive_path_fail_closed(self) -> None:
        # 1) 非 Git 目录降级为空，不标 git_capture_failed
        non_git_meta: dict = {}
        with mock.patch.object(agent_dispatch, "_run_git_capture", return_value=(False, "")):
            _h, ch, _st = _collect_git_head_and_diff_summary(self.proj, "", collect_meta=non_git_meta)
        self.assertEqual(ch, [])
        self.assertFalse(non_git_meta["is_git_repo"])
        self.assertFalse(non_git_meta["git_capture_failed"])

        # 2) Git 仓库采集失败 + 存在写域约束 -> fail-closed 并记 REVIEW_UNAVAILABLE
        git_proj = self.root / "git_proj"
        git_proj.mkdir(parents=True, exist_ok=True)
        (git_proj / ".git").mkdir()
        dispatcher = AgentDispatcher(self.cfg)
        tid = "task_git_fail_01"
        dispatcher._save_task_if_absent(
            {
                "client_request_id": "req_gf1",
                "task_id": tid,
                "channel": "gemini",
                "source": "mcp",
                "project_name": "git_proj",
                "project_root": str(git_proj),
                "preset": "demo",
                "state": "running",
                "base_head": "abcdef123456",
                "review_bundle_json": "{}",
                "created_at": time.time(),
            }
        )
        fake_jm = _FakeJM(self.jobs_dir)
        with mock.patch.object(agent_dispatch, "_run_git_capture", return_value=(False, "")):
            dispatcher._finalize_task_review_bundle(
                task_id=tid,
                job_manager=fake_jm,  # type: ignore[arg-type]
                data_dir=self.data_dir,
                project_root=git_proj,
                base_head="abcdef123456",
                verify_profile="",
                meta={"state": "completed", "exit_code": 0, "finished_at": time.time()},
                allowed_write_files=["allowed.py"],
            )
        row = dispatcher._load_task(tid)
        self.assertIsNotNone(row)
        self.assertEqual(row["state"], "failed")
        self.assertEqual(row["error_code"], "REVIEW_UNAVAILABLE")

        # 3) is_sensitive_path 异常按 fail-closed 计入 redline_hits
        with mock.patch.object(agent_dispatch, "is_sensitive_path", side_effect=RuntimeError("boom")):
            with self.assertLogs("gateway.dispatch", level="WARNING") as cm:
                _v, redlines = _check_scope_and_redlines(self.proj, ["foo.py"], None)
        self.assertEqual(redlines, ["foo.py"])
        self.assertTrue(any("fail-closed" in msg for msg in cm.output))

    def test_m8_p1_04_dispatch_exception_rolls_back_scope_row_and_jdir(self) -> None:
        fake_jm = _FakeJM(self.jobs_dir, start_exc=RuntimeError("spawn crash"))
        dispatcher = AgentDispatcher(self.cfg, job_manager=fake_jm)  # type: ignore[arg-type]
        with mock.patch.object(agent_dispatch, "_capture_dispatch_git_baseline", return_value=("", {}, True)):
            with self.assertRaises(RuntimeError):
                dispatcher.dispatch_task(
                    preset="demo",
                    prompt="hello",
                    project_name="demo_proj",
                    project_root=self.proj,
                    allowed_write_files=["a.py"],
                    idempotency_key="idem_rollback_1",
                )
        self.assertEqual(len(dispatcher._task_scopes), 0)
        self.assertEqual(dispatcher.list_tasks(limit=10), [])
        self.assertEqual(list(self.jobs_dir.iterdir()), [])

    def test_m8_p1_05_finish_task_scope_and_same_wave_time_lower_bound(self) -> None:
        dispatcher = AgentDispatcher(self.cfg)
        now = 100_000.0
        # 历史同名 wave_id（超过时间下界）不应被豁免
        dispatcher._register_task_scope(
            "old_t",
            project_root=self.proj,
            wave_id="wave_x",
            allowed_write_files=["old_only.py"],
            started_at=now - _SAME_WAVE_TIME_WINDOW_S - 600.0,
        )
        dispatcher._finish_task_scope("old_t", now - _SAME_WAVE_TIME_WINDOW_S - 300.0)

        # 已在 cur_t 启动前结束的同波次前序任务不应再被借用写域
        dispatcher._register_task_scope(
            "peer_done",
            project_root=self.proj,
            wave_id="wave_x",
            allowed_write_files=["peer_done.py"],
            started_at=now - 100.0,
        )
        dispatcher._finish_task_scope("peer_done", now - 50.0)

        # 与 cur_t 执行时间重叠的兄弟写任务应被收集
        dispatcher._register_task_scope(
            "peer_overlap",
            project_root=self.proj,
            wave_id="wave_x",
            allowed_write_files=["peer_overlap.py"],
            started_at=now - 20.0,
        )
        dispatcher._finish_task_scope("peer_overlap", now + 5.0)

        peers = dispatcher._collect_peer_allowed_write_files(
            "cur_t",
            project_root=self.proj,
            wave_id="wave_x",
            started_at=now,
            finished_at=now + 10.0,
        )
        self.assertIn("peer_overlap.py", peers)
        self.assertNotIn("peer_done.py", peers)
        self.assertNotIn("old_only.py", peers)

        # _delete_task 也应收口 _finish_task_scope
        dispatcher._save_task_if_absent(
            {
                "client_request_id": "req_del_scope",
                "task_id": "del_t",
                "channel": "gemini",
                "project_name": "demo_proj",
                "project_root": str(self.proj),
                "preset": "demo",
                "state": "running",
                "review_bundle_json": "{}",
                "created_at": now,
            }
        )
        dispatcher._register_task_scope(
            "del_t",
            project_root=self.proj,
            wave_id="w_del",
            allowed_write_files=["d.py"],
            started_at=now,
        )
        self.assertIsNone(dispatcher._task_scopes["del_t"]["finished_at"])
        self.assertTrue(dispatcher._delete_task("del_t"))
        self.assertIsNotNone(dispatcher._task_scopes["del_t"]["finished_at"])

    def test_m8_p1_06_interrupt_task_persists_cancelled_when_kill_reports_already_finished_but_db_running(self) -> None:
        bus = StateEventBus()
        loop = asyncio.new_event_loop()
        try:
            sub = bus.subscribe(topics=frozenset({"core"}), loop=loop)
            fake_jm = _FakeJM(self.jobs_dir, kill_res={"ok": True, "already_finished": True})
            dispatcher = AgentDispatcher(self.cfg, job_manager=fake_jm)  # type: ignore[arg-type]
            dispatcher.set_event_bus(bus)
            tid = "task_int_06"
            dispatcher._save_task_if_absent(
                {
                    "client_request_id": "req_int_06",
                    "task_id": tid,
                    "channel": "gemini",
                    "source": "mcp",
                    "project_name": "demo_proj",
                    "project_root": str(self.proj),
                    "preset": "demo",
                    "state": "running",
                    "review_bundle_json": "{}",
                    "created_at": time.time(),
                }
            )
            dispatcher._register_task_scope(
                tid,
                project_root=self.proj,
                wave_id="w_int",
                allowed_write_files=["x.py"],
                started_at=time.time(),
            )

            res = dispatcher.interrupt_task(task_id=tid, project_root=self.proj)
            self.assertTrue(res["ok"])
            self.assertEqual(res["state"], "cancelled")
            self.assertFalse(res.get("already_finished", False))
            row = dispatcher._load_task(tid)
            self.assertEqual(row["state"], "cancelled")
            self.assertIsNotNone(dispatcher._task_scopes[tid]["finished_at"])

            loop.run_until_complete(asyncio.sleep(0.05))
            self.assertFalse(sub.queue.empty())
            ev = sub.queue.get_nowait()
            self.assertEqual(ev["type"], "agent_task_terminal")
            self.assertEqual(ev["task"]["state"], "cancelled")
            bus.unsubscribe(sub)
        finally:
            loop.close()


class TestExecGuardHardening(unittest.TestCase):
    def test_del_erase_and_remove_item_short_r(self) -> None:
        self.assertIsNotNone(check_accident_guard("del /s *"))
        self.assertIsNotNone(check_accident_guard("erase /s /q ..\\*"))
        self.assertIsNotNone(check_accident_guard("del /s"))
        self.assertIsNone(check_accident_guard("del /s temp_build.tmp"))

        self.assertIsNotNone(check_accident_guard("Remove-Item -r *"))
        self.assertIsNotNone(check_accident_guard("Remove-Item -r .."))
        self.assertIsNone(check_accident_guard("Remove-Item -r ./tmp_cache"))

    def test_git_global_options_and_nested_shell_unwrap(self) -> None:
        self.assertIsNone(check_accident_guard("git --no-pager status"))
        self.assertIsNone(check_accident_guard("git --no-pager config --list"))

        # 嵌套 shell 3-4 层均可解包拦截
        self.assertIsNotNone(
            check_accident_guard('cmd /c "cmd /c \'cmd /c "cmd /c del /s *"\'"')
        )


class TestProcessMonitorHardening(unittest.TestCase):
    def test_json_heartbeat_does_not_trigger_output_loop(self) -> None:
        mon = ProcessHealthMonitor(loop_consecutive=5, loop_window=10, loop_window_same=6, start_mono=0.0)
        for i in range(15):
            hb = json.dumps({"type": "heartbeat", "ts": 1700000000 + i, "seq": i}) + "\n"
            evs = mon.feed_bytes(hb.encode("utf-8"), now_mono=float(i + 1))
            self.assertEqual(evs, [])
        for i in range(15):
            hb2 = json.dumps({"ts": 1700000100 + i, "seq": i}) + "\n"
            evs = mon.feed_bytes(hb2.encode("utf-8"), now_mono=20.0 + i)
            self.assertEqual(evs, [])
        self.assertEqual(mon.snapshot()["health_status"], "healthy")
        self.assertIsNone(mon.get_kill_candidate())

        # 真正重复的 JSON 错误帧仍应检出 output_loop
        err_evs = []
        for i in range(6):
            err_line = json.dumps({"event": "error", "error": "rate limit", "attempt": i}) + "\n"
            err_evs.extend(mon.feed_bytes(err_line.encode("utf-8"), now_mono=50.0 + i))
        self.assertTrue(any(e["anomaly_type"] == "output_loop" for e in err_evs))

    def test_silent_working_recovery_clears_idle_stall(self) -> None:
        mon = ProcessHealthMonitor(idle_warn_s=10.0, idle_stall_s=20.0, start_mono=0.0)
        mon.sample_and_evaluate(
            1.0,
            0.0,
            0,
            accounting={"active_processes": 1, "total_cpu_time_s": 0.1, "total_io_bytes": 0, "pids": [1]},
        )
        _evs1, kill1 = mon.sample_and_evaluate(
            25.0,
            0.0,
            0,
            accounting={"active_processes": 1, "total_cpu_time_s": 0.1, "total_io_bytes": 0, "pids": [1]},
        )
        self.assertEqual(kill1, "idle_stall")
        self.assertEqual(mon.snapshot()["health_status"], "anomaly")

        # 后续检测到活跃 I/O 进入 silent_working=True -> 同步清除 idle_stall 并上报 recovered
        evs2, kill2 = mon.sample_and_evaluate(
            35.0,
            0.0,
            0,
            accounting={"active_processes": 1, "total_cpu_time_s": 0.1, "total_io_bytes": 500_000, "pids": [1]},
        )
        self.assertIsNone(kill2)
        self.assertTrue(mon.snapshot()["silent_working"])
        self.assertEqual(mon.snapshot()["health_status"], "healthy")
        self.assertTrue(any(e["action"] == "recovered" and e["anomaly_type"] == "idle_stall" for e in evs2))


class TestAgentMonitorHardening(unittest.TestCase):
    def test_oversize_line_drain_skips_fatal_raw_line_re(self) -> None:
        mon = AgentStreamMonitor(fatal_grace_s=0.0, raw_fatal_consecutive=1, start_mono=0.0)
        # 先喂入超过 32768 字节的无换行超长行，随后在残片中包含致命关键字，不应触发 fatal_cli_error
        chunk1 = b"A" * 40000
        chunk2 = b"AuthenticationError: 401 Unauthorized invalid_api_key\n"
        self.assertIsNone(mon.feed_bytes(chunk1, now_mono=1.0))
        self.assertIsNone(mon.feed_bytes(chunk2, now_mono=2.0))
        self.assertIsNone(mon.fail_fast_reason)
        self.assertIsNone(mon.pending_fatal_reason)

    def test_active_tools_phase_priority(self) -> None:
        mon = AgentStreamMonitor(start_mono=0.0)
        # 两个并发工具 + 一个子代理
        for ev in (
            {"event": "init", "init": {"model": "m"}},
            {"event": "step_update", "step_update": {"step_index": 1, "step_type": "subagent", "state": "ACTIVE", "subagent_info": {"subagents": [{"state": "ACTIVE"}]}}},
            {"event": "step_update", "step_update": {"step_index": 2, "step_type": "tool", "state": "ACTIVE", "tool_name": "read"}},
            {"event": "step_update", "step_update": {"step_index": 3, "step_type": "tool", "state": "ACTIVE", "tool_name": "grep"}},
        ):
            mon.feed_bytes((json.dumps(ev) + "\n").encode("utf-8"), now_mono=1.0)
        self.assertEqual(mon.phase, "active_tool")

        # 结束 1 个工具，仍有 1 个工具活跃 -> 保持 active_tool
        mon.feed_bytes(
            (json.dumps({"event": "step_update", "step_update": {"step_index": 2, "step_type": "tool", "state": "DONE", "tool_name": "read"}}) + "\n").encode("utf-8"),
            now_mono=2.0,
        )
        self.assertEqual(mon.phase, "active_tool")

        # 结束第 2 个工具，子代理仍在运行 -> 回落 subagent
        mon.feed_bytes(
            (json.dumps({"event": "step_update", "step_update": {"step_index": 3, "step_type": "tool", "state": "DONE", "tool_name": "grep"}}) + "\n").encode("utf-8"),
            now_mono=3.0,
        )
        self.assertEqual(mon.phase, "subagent")

        # 子代理完成 -> 回落 between_steps
        mon.feed_bytes(
            (json.dumps({"event": "step_update", "step_update": {"step_index": 1, "step_type": "subagent", "state": "DONE", "subagent_info": {"subagents": [{"state": "DONE"}]}}}) + "\n").encode("utf-8"),
            now_mono=4.0,
        )
        self.assertEqual(mon.phase, "between_steps")

    def test_tightened_implicit_status_and_touch_clears_idle_stall(self) -> None:
        mon = AgentStreamMonitor(startup_idle_s=5.0, active_idle_s=10.0, fatal_grace_s=0.0, start_mono=0.0)
        # 非 stream-json 下普通 JSON {"status": "ERROR"} 无终态特征字段 -> 不应误判为终态致命错误
        mon.feed_bytes(b'{"status": "ERROR", "detail": "subcommand json"}\n', now_mono=1.0)
        self.assertIsNone(mon.fail_fast_reason)
        self.assertIsNone(mon.pending_fatal_reason)
        self.assertFalse(mon._is_stream_json)

        # 触发 idle_stall 后调用 touch() 应同步清除瞬态 idle_stall
        self.assertEqual(mon.check_idle(20.0), "idle_stall")
        self.assertEqual(mon.fail_fast_reason, "idle_stall")
        mon.touch(now_mono=21.0)
        self.assertIsNone(mon.fail_fast_reason)

        # 含终态特征字段的 status=ERROR 仍能触发致命错误
        mon.feed_bytes(b'{"status": "ERROR", "finished_reason": "print_timeout"}\n', now_mono=22.0)
        self.assertEqual(mon.fail_fast_reason, "timeout")


class TestWorkflowParser(unittest.TestCase):
    def test_codex_pure_tool_turn_usage_preserved(self) -> None:
        parser = _WorkflowLogParser(default_model="gpt-5.3-codex")
        lines = [
            json.dumps({"type": "thread.started", "model": "gpt-5.3-codex", "thread_id": "t1"}),
            json.dumps({"type": "turn.started"}),
            json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "planning"}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 100, "output_tokens": 20}}),
            # Turn 2: 纯工具调用，无 reasoning/agent_message
            json.dumps({"type": "turn.started"}),
            json.dumps({"type": "item.completed", "item": {"id": "c1", "type": "command_execution", "command": "pytest", "exit_code": 0}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 250, "output_tokens": 30}}),
        ]
        for ln in lines:
            parser.feed_line(ln)
        wf = parser.build_workflow(
            task_id="t1",
            preset="codex",
            project="demo",
            channel="gemini",
            title="codex pure tool turn",
            state="succeeded",
        )
        metrics = wf["metrics"]
        self.assertEqual(metrics["input_tokens"], 350)
        self.assertEqual(metrics["output_tokens"], 50)

    def test_prune_old_step_payloads_linear_with_early_running_step(self) -> None:
        parser = _WorkflowLogParser(max_detailed_steps=10)
        # 第 0 步保持 running
        st0 = parser._upsert("early_running", kind="tool", title_str="long tool", step_state="running")
        st0["output"] = "live output"
        # 随后插入 1500 个已完成步骤
        for i in range(1500):
            st = parser._upsert(f"step_{i}", kind="tool", title_str=f"t{i}", step_state="done")
            st["output"] = f"payload_{i}"
        # 游标必须推进至 excess=1491，而不是停滞在 0
        self.assertEqual(parser._pruned_cursor, 1491)
        self.assertIn("early_running", parser._unpruned_running_keys)
        self.assertEqual(parser.steps_by_key["early_running"]["output"], "live output")
        self.assertTrue(parser.steps_by_key["step_0"]["_payload_pruned"])

        # 当 early_running 完成时应立即剪枝并移出追踪集合
        parser._upsert("early_running", kind="tool", title_str="long tool", step_state="done")
        self.assertNotIn("early_running", parser._unpruned_running_keys)
        self.assertTrue(parser.steps_by_key["early_running"]["_payload_pruned"])
        self.assertEqual(parser.steps_by_key["early_running"]["output"], "")


if __name__ == "__main__":
    unittest.main()
