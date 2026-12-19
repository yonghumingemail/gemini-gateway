# === FILE: tests/test_wave3_terminal_sse_toast.py ===
"""Wave 3.1 (terminal SSE + closed-tab snapshot + silent-in-test Toast) & Wave 2.3 (config.local.json) tests."""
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
from unittest import mock

GATEWAY_ROOT = Path(__file__).resolve().parent.parent
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

from tests.helpers.gateway_test_env import admin_client

from admin import StateEventBus, build_admin_routes
from agent_dispatch import (
    AgentDispatcher,
    _TERMINAL_SSE_MAX_BYTES,
    _is_toast_disabled,
    _notify_task_terminal_toast,
)
from config import GatewayConfig, load_config, session_token
from jobs import JobManager
from starlette.applications import Starlette
from starlette.testclient import TestClient


class _FakeJobManager:
    def __init__(self, log_text: str = "") -> None:
        self._log_text = log_text
        self._bus = None

    def set_event_bus(self, bus) -> None:
        self._bus = bus

    def read_log_text(self, task_id: str, max_bytes: int = 65536):
        return self._log_text, len(self._log_text.encode("utf-8")), False

    def list_jobs(self, include_finished: bool = False, limit: int = 10):
        return {"ok": True, "jobs": []}


class TestWave3TerminalSseAndToast(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gw_w3_")
        self.root = Path(self._tmp.name)
        self.proj = self.root / "demo_proj"
        self.proj.mkdir(parents=True, exist_ok=True)
        self.data_dir = self.root / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.projects_path = self.root / "projects.json"
        self.projects_path.write_text(
            json.dumps({"default": "demo_proj", "projects": {"demo_proj": str(self.proj)}}, ensure_ascii=False),
            encoding="utf-8",
        )
        self.cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=self.proj,
            data_dir=self.data_dir,
            login_password="pw",
            port=8787,
            enable_dispatch=True,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_terminal_sse_published_sanitized_and_within_6kb(self) -> None:
        bus = StateEventBus()
        loop = asyncio.new_event_loop()
        try:
            sub = bus.subscribe(topics=frozenset({"core"}), loop=loop)
            dispatcher = AgentDispatcher(self.cfg)
            dispatcher.set_event_bus(bus)

            task_id = "task_w31_sse_001"
            dispatcher._save_task_if_absent(
                {
                    "client_request_id": "req_w31_001",
                    "task_id": task_id,
                    "channel": "gemini",
                    "source": "mcp",
                    "project_name": "demo_proj",
                    "project_root": str(self.proj),
                    "preset": "bridge_round",
                    "state": "running",
                    "base_head": "",
                    "review_bundle_json": "{}",
                    "created_at": time.time() - 5.0,
                }
            )

            secret_token = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz0123456789"
            big_log = (
                f"running in {self.proj}\\src\\main.py with token={secret_token}\n"
                + ("x" * 5000)
                + "\n"
                + '<<<BRIDGE_SUMMARY_JSON>>>{"digest":{"goal_brief":"fix sse","duration_s":5.2,"tests":"ok"}}<<<END_BRIDGE_SUMMARY_JSON>>>'
            )
            fake_jm = _FakeJobManager(log_text=big_log)

            dispatcher._finalize_task_review_bundle(
                task_id=task_id,
                job_manager=fake_jm,  # type: ignore[arg-type]
                data_dir=self.data_dir,
                project_root=self.proj,
                base_head="",
                verify_profile="",
                meta={"state": "completed", "exit_code": 0, "finished_at": time.time()},
            )

            # Drain event enqueued via call_soon_threadsafe
            loop.run_until_complete(asyncio.sleep(0.05))
            self.assertFalse(sub.queue.empty(), "agent_task_terminal event should be published on core topic")
            ev = sub.queue.get_nowait()
            self.assertEqual(ev["topic"], "core")
            self.assertEqual(ev["type"], "agent_task_terminal")
            # Compatible with both standard bus payload and Wave 3.2 content.js msg.data.task
            self.assertIsInstance(ev.get("payload"), dict)
            self.assertIsInstance(ev.get("task"), dict)
            payload = ev["task"]
            self.assertEqual(payload["task_id"], task_id)
            self.assertEqual(payload["channel"], "gemini")
            self.assertEqual(payload["project"], "demo_proj")
            self.assertEqual(payload["state"], "succeeded")
            self.assertEqual(payload["exit_code"], 0)
            for req_key in (
                "task_id",
                "channel",
                "project",
                "state",
                "exit_code",
                "verify_status",
                "head_changed",
                "changed_count",
                "changed_files",
                "scope_violations",
                "redline_hits",
                "diff_stat",
                "structured_summary",
                "verify_summary",
                "log_tail",
            ):
                self.assertIn(req_key, payload)

            raw_json = json.dumps(payload, ensure_ascii=False)
            self.assertLessEqual(len(raw_json.encode("utf-8")), _TERMINAL_SSE_MAX_BYTES)
            self.assertNotIn(str(self.proj), raw_json)
            self.assertNotIn(secret_token, raw_json)
            bus.unsubscribe(sub)
        finally:
            loop.close()

    def test_build_terminal_sse_payload_enforces_6kb_cap_on_oversized_inputs(self) -> None:
        oversized = {
            "task_id": "task_big_001",
            "channel": "gemini",
            "project_name": "demo_proj",
            "project_root": str(self.proj),
            "state": "failed",
            "exit_code": 1,
            "review_bundle": {
                "verify_status": "failed",
                "head_changed": True,
                "changed_count": 50,
                "changed_files": [f"{self.proj}/dir_{i}/file_{i}_" + ("a" * 80) + ".py" for i in range(50)],
                "scope_violations": [f"viol_{i}_" + ("b" * 100) for i in range(25)],
                "redline_hits": [f"red_{i}_" + ("c" * 100) for i in range(25)],
                "diff_stat": "D" * 4000,
                "verify_summary": "V" * 4000,
                "log_tail": "L" * 4000,
                "structured_summary": {"digest": {"goal_brief": "G" * 2000, "failure_reason": "F" * 2000}},
            },
        }
        compact = AgentDispatcher._build_terminal_sse_payload(oversized, project_root=self.proj)
        raw_bytes = json.dumps(compact, ensure_ascii=False).encode("utf-8")
        self.assertLessEqual(len(raw_bytes), _TERMINAL_SSE_MAX_BYTES)
        self.assertNotIn(str(self.proj), raw_bytes.decode("utf-8"))

    def test_admin_wires_event_bus_and_collect_channel_state_filters_last_terminal_task(self) -> None:
        bus = StateEventBus()
        dispatcher = AgentDispatcher(self.cfg)
        jm_primary = _FakeJobManager()
        jm_extra = _FakeJobManager()

        now = time.time()
        dispatcher._save_task_if_absent(
            {
                "client_request_id": "req_g1",
                "task_id": "task_gem_done",
                "channel": "gemini",
                "project_name": "demo_proj",
                "project_root": str(self.proj),
                "preset": "bridge_round",
                "state": "succeeded",
                "exit_code": 0,
                "review_bundle_json": json.dumps(
                    {"verify_status": "passed", "changed_files": ["a.py"], "changed_count": 1, "log_tail": f"path={self.proj}\\a.py"}
                ),
                "created_at": now - 20.0,
                "finished_at": now - 10.0,
            }
        )
        dispatcher._save_task_if_absent(
            {
                "client_request_id": "req_g2",
                "task_id": "task_gem_running",
                "channel": "gemini",
                "project_name": "demo_proj",
                "project_root": str(self.proj),
                "preset": "bridge_round",
                "state": "running",
                "review_bundle_json": "{}",
                "created_at": now - 1.0,
            }
        )
        dispatcher._save_task_if_absent(
            {
                "client_request_id": "req_c1",
                "task_id": "task_chat_done",
                "channel": "chatgpt",
                "project_name": "demo_proj",
                "project_root": str(self.proj),
                "preset": "bridge_round",
                "state": "failed",
                "exit_code": 2,
                "review_bundle_json": json.dumps({"verify_status": "skipped", "changed_files": [], "changed_count": 0}),
                "created_at": now - 15.0,
                "finished_at": now - 5.0,
            }
        )

        routes = build_admin_routes(
            self.cfg,
            self.projects_path,
            job_manager=jm_primary,
            extra_channels={"chatgpt": {"config": self.cfg, "job_manager": jm_extra}},
            event_bus=bus,
            agent_dispatcher=dispatcher,
        )
        # Verify event_bus was wired onto agent_dispatcher
        self.assertIs(dispatcher._event_bus, bus)

        app = Starlette(routes=routes)
        client = TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
        client.cookies.set(self.cfg.session_cookie, session_token("pw"))
        resp = client.get("/admin/live_state?channel=all", headers={"X-Gateway-CSRF": "1"})
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["ok"])
        gem_last = body["channels"]["gemini"]["last_terminal_task"]
        chat_last = body["channels"]["chatgpt"]["last_terminal_task"]
        self.assertIsNotNone(gem_last)
        self.assertEqual(gem_last["task_id"], "task_gem_done")
        self.assertEqual(gem_last["channel"], "gemini")
        self.assertNotIn(str(self.proj), json.dumps(gem_last, ensure_ascii=False))
        self.assertLessEqual(len(json.dumps(gem_last, ensure_ascii=False).encode("utf-8")), _TERMINAL_SSE_MAX_BYTES)
        self.assertIsNotNone(chat_last)
        self.assertEqual(chat_last["task_id"], "task_chat_done")
        self.assertEqual(chat_last["channel"], "chatgpt")

        # Degrade to None if get_last_terminal_task raises
        with mock.patch.object(dispatcher, "get_last_terminal_task", side_effect=RuntimeError("boom")):
            resp2 = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(resp2.status_code, 200)
            self.assertIsNone(resp2.json()["last_terminal_task"])

    def test_toast_disabled_guards_and_nonblocking_behavior(self) -> None:
        # Under unittest, must always be disabled
        self.assertTrue(_is_toast_disabled())

        with mock.patch("agent_dispatch.subprocess.Popen") as popen_mock:
            _notify_task_terminal_toast({"task_id": "t1", "project": "p1", "state": "succeeded"})
            popen_mock.assert_not_called()

        # Simulate non-unittest environment and verify opt-in GATEWAY_ENABLE_NOTIFY=1 & guards
        fake_modules = {k: v for k, v in sys.modules.items() if k != "unittest"}
        with mock.patch.dict(sys.modules, fake_modules, clear=True):
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertTrue(_is_toast_disabled())
            with mock.patch.dict(
                os.environ,
                {"GATEWAY_ENABLE_NOTIFY": "1", "PYTEST_CURRENT_TEST": "tests/test_x.py::test_y"},
                clear=True,
            ):
                self.assertTrue(_is_toast_disabled())
            with mock.patch.dict(
                os.environ,
                {"GATEWAY_ENABLE_NOTIFY": "1", "GATEWAY_DISABLE_NOTIFY": "1"},
                clear=True,
            ):
                self.assertTrue(_is_toast_disabled())
            with mock.patch.dict(os.environ, {"GATEWAY_ENABLE_NOTIFY": "1"}, clear=True):
                self.assertFalse(_is_toast_disabled())
                if os.name == "nt":
                    with mock.patch("agent_dispatch.subprocess.Popen") as popen_mock:
                        _notify_task_terminal_toast(
                            {"task_id": "t_ok", "project": "demo", "state": "succeeded", "changed_count": 2}
                        )
                        popen_mock.assert_called_once()
                        args, kwargs = popen_mock.call_args
                        cmd = args[0]
                        self.assertIn("$env:GW_TOAST_XML", cmd[-1])
                        self.assertNotIn("ToastText02", cmd[-1])
                        self.assertIn("ToastText02", (kwargs.get("env") or {}).get("GW_TOAST_XML", ""))
                        self.assertEqual(kwargs.get("creationflags"), getattr(os.sys.modules["subprocess"], "CREATE_NO_WINDOW", 0))
                    # Verify exceptions are swallowed
                    with mock.patch("agent_dispatch.subprocess.Popen", side_effect=OSError("no powershell")):
                        _notify_task_terminal_toast({"task_id": "t_err", "project": "demo", "state": "failed"})

    def test_w2_3_config_local_json_loads_bridge_round_cleanly(self) -> None:
        # 1) 若本机存在 config.local.json，校验其可被 load_config 无错加载（不强绑定特定旧预设名）
        local_cfg_path = GATEWAY_ROOT / "config.local.json"
        if local_cfg_path.is_file():
            raw = json.loads(local_cfg_path.read_text(encoding="utf-8"))
            self.assertIsInstance(raw, dict)
            cfg_real = load_config([])
            self.assertIsInstance(cfg_real.agent_presets, dict)

        # 2) 用隔离配置验证 file_arg 预设（bridge_round / bridge_round_auto）的完整解析契约
        synthetic_local = {
            "enable_dispatch": True,
            "allowed_extension_ids": ["gcocfmbboglogedailhkhhenkgiodegm"],
            "agent_presets": {
                "bridge_round": {
                    "exe": "C:\\example\\Tools\\bridge_round.exe",
                    "prompt_mode": "file_arg",
                    "timeout_s": 600,
                    "args": [
                        "--goal-file",
                        "{prompt_file}",
                        "--round",
                        "{task_id}",
                        "--human-gate-timeout",
                        "0",
                        "--round-timeout-s",
                        "480",
                        "--summary-mode",
                        "rich",
                    ],
                },
                "bridge_round_auto": {
                    "exe": "C:\\example\\Tools\\bridge_round.exe",
                    "prompt_mode": "file_arg",
                    "timeout_s": 3600,
                    "args": [
                        "--goal-file",
                        "{prompt_file}",
                        "--round",
                        "{task_id}",
                        "--round-timeout-s",
                        "3000",
                        "--summary-mode",
                        "rich",
                        "--review-policy",
                        "majority",
                        "--review-panel",
                        "r1",
                        "--review-panel",
                        "r2",
                        "--review-panel",
                        "r3",
                    ],
                },
            },
        }
        with mock.patch("config.load_local_config", return_value=synthetic_local):
            cfg = load_config([])
        self.assertTrue(cfg.enable_dispatch)
        self.assertIn("gcocfmbboglogedailhkhhenkgiodegm", cfg.allowed_extension_ids)

        # W3-B1: bridge_round (Track A-Direct: 480s / 600s)
        self.assertIn("bridge_round", cfg.agent_presets)
        preset = cfg.agent_presets["bridge_round"]
        self.assertTrue(preset["exe"].lower().endswith(".exe"))
        self.assertEqual(preset["prompt_mode"], "file_arg")
        self.assertEqual(preset["timeout_s"], 600)
        self.assertNotIn("verify_profile", preset)
        args = preset["args"]
        self.assertIn("--goal-file", args)
        self.assertIn("{prompt_file}", args)
        self.assertIn("--round", args)
        self.assertIn("{task_id}", args)
        self.assertIn("--human-gate-timeout", args)
        self.assertIn("0", args)
        self.assertIn("--round-timeout-s", args)
        self.assertIn("480", args)
        self.assertIn("--summary-mode", args)
        self.assertIn("rich", args)

        # W3-B1: bridge_round_auto (Track D: 3000s / 3600s + 3 odd reviewers + majority)
        self.assertIn("bridge_round_auto", cfg.agent_presets)
        auto_preset = cfg.agent_presets["bridge_round_auto"]
        self.assertTrue(auto_preset["exe"].lower().endswith(".exe"))
        self.assertEqual(auto_preset["prompt_mode"], "file_arg")
        self.assertEqual(auto_preset["timeout_s"], 3600)
        auto_args = auto_preset["args"]
        self.assertIn("--round-timeout-s", auto_args)
        self.assertIn("3000", auto_args)
        self.assertIn("--summary-mode", auto_args)
        self.assertIn("rich", auto_args)
        self.assertIn("--review-policy", auto_args)
        self.assertIn("majority", auto_args)
        panel_count = auto_args.count("--review-panel")
        self.assertEqual(panel_count, 3)

    def test_w3_g3_interrupt_task_populates_review_bundle_before_wakeup(self) -> None:
        dispatcher = AgentDispatcher(self.cfg)
        task_id = "task_w3_g3_cancel_001"
        dispatcher._save_task_if_absent(
            {
                "client_request_id": "req_w3_g3_001",
                "task_id": task_id,
                "channel": "gemini",
                "source": "mcp",
                "project_name": "demo_proj",
                "project_root": str(self.proj),
                "preset": "bridge_round",
                "state": "running",
                "base_head": "",
                "review_bundle_json": "{}",
                "created_at": time.time() - 2.0,
            }
        )
        fake_jm = _FakeJobManager(log_text="partial progress line\n")
        fake_jm.kill_job = lambda _tid: {"ok": True, "already_finished": False}  # type: ignore[attr-defined]
        dispatcher._get_job_manager = lambda _ch=None: fake_jm  # type: ignore[method-assign]

        async def _wait_and_read() -> dict:
            waiter = asyncio.create_task(
                dispatcher.wait_for_task_terminal(
                    task_id=task_id,
                    wait_s=5.0,
                    project_name="demo_proj",
                    project_root=self.proj,
                    channel="gemini",
                )
            )
            await asyncio.sleep(0.05)
            cancel_res = dispatcher.interrupt_task(
                task_id=task_id,
                project_root=self.proj,
                channel="gemini",
            )
            self.assertTrue(cancel_res.get("ok"))
            self.assertEqual(cancel_res.get("state"), "cancelled")
            await waiter
            return dispatcher.get_task_status(
                task_id=task_id,
                project_name="demo_proj",
                project_root=self.proj,
                channel="gemini",
                bypass_cache=True,
                detail="full",
            )

        status = asyncio.run(_wait_and_read())
        self.assertEqual(status.get("state"), "cancelled")
        self.assertTrue(status.get("stop_polling"))
        bundle = status.get("review_bundle") or {}
        self.assertTrue(bundle.get("cancelled"))
        self.assertIn("partial progress line", bundle.get("log_tail", ""))

    def test_w3_g1_g2_server_instructions_and_sync_wait_stop_polling(self) -> None:
        from server import build_app

        cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=self.proj.resolve(),
            data_dir=self.data_dir,
            login_password="pw",
            port=8787,
            allow_write=True,
            exec_armed=True,
            enable_dispatch=True,
            agent_presets={
                "slow": {
                    "exe": sys.executable,
                    "args": ["-c", "import time; time.sleep(5)"],
                    "prompt_mode": "stdin",
                    "timeout_s": 30,
                }
            },
        )
        jm = JobManager(self.data_dir)
        dispatcher = AgentDispatcher(cfg, jm, channel_id="gemini")
        app = build_app(
            cfg,
            projects_file=self.projects_path,
            shared_agent_dispatcher=dispatcher,
        )
        mcp = app.state.mcp
        instr = getattr(mcp, "instructions", "") or ""
        self.assertIn("v4", instr)
        self.assertIn("wait_s=15", instr)
        self.assertNotIn("get_workflow_guide(name='daily-dispatch')", instr)
        self.assertIn("get_workflow_guide(name='dual-team')", instr)
        self.assertNotIn("轨道 D", instr)
        self.assertNotIn("bridge_round", instr)
        self.assertNotIn("LATEST_HANDOFF.md", instr)
        self.assertNotIn("wait_s=30", instr)
        self.assertNotIn("路径 C-Lite", instr)

        # W3-G1: dispatch_task with sync_wait_s > 0 returns stop_polling=False when still running
        async def _call_dispatch() -> dict:
            res_blocks = await mcp.call_tool(
                "dispatch_task",
                {"preset": "slow", "prompt": "go", "sync_wait_s": 0.2, "idempotency_key": "k_w3_g1"},
            )
            text = res_blocks[0][0].text if isinstance(res_blocks, tuple) else res_blocks[0].text
            return json.loads(text)

        # interrupt_task 只等进程终止；终态钩子、审计句柄关闭和目录清理仍由采集线程完成。
        collector_done = threading.Event()
        collect = app.state.job_manager._collect_job_loop

        def _collect_and_signal(live) -> None:
            try:
                collect(live)
            finally:
                collector_done.set()

        with mock.patch.object(app.state.job_manager, "_collect_job_loop", _collect_and_signal):
            out = asyncio.run(_call_dispatch())
        try:
            self.assertTrue(out.get("ok"))
            self.assertEqual(out.get("state"), "running")
            self.assertIs(out.get("stop_polling"), False)
        finally:
            tid = str(out.get("task_id") or "")
            if tid:
                try:
                    asyncio.run(mcp.call_tool("interrupt_task", {"task_id": tid}))
                finally:
                    self.assertTrue(collector_done.wait(timeout=5.0), "临时目录清理前采集线程未收尾")


if __name__ == "__main__":
    unittest.main()


class TestTerminalReviewBackend(unittest.TestCase):
    """Terminal task listing, concurrency and slim admin API regressions."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.data_dir = self.tmp_path / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.projects_file = self.tmp_path / "projects.json"
        self.proj_a = self.tmp_path / "proj_a"
        self.proj_b = self.tmp_path / "proj_b"
        self.proj_c = self.tmp_path / "proj_c"
        for p in (self.proj_a, self.proj_b, self.proj_c):
            p.mkdir(parents=True, exist_ok=True)
        self.projects_file.write_text(
            json.dumps(
                {
                    "default": "proj_a",
                    "projects": {
                        "proj_a": str(self.proj_a),
                        "proj_b": str(self.proj_b),
                        "proj_c": str(self.proj_c),
                    },
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_dispatcher_keeps_recent_projects_separate_and_running_count(self) -> None:
        import jobs as jobs_mod
        from jobs import JobManager
        from agent_dispatch import AgentDispatcher, _REVIEW_ELIGIBLE_STATES
        from admin import StateEventBus

        self.assertEqual(jobs_mod._MAX_CHANNEL_CONCURRENT, 8)
        self.assertEqual(jobs_mod._MAX_GLOBAL_CONCURRENT, 10)
        self.assertEqual(
            _REVIEW_ELIGIBLE_STATES,
            frozenset({"succeeded", "failed", "timed_out", "verify_failed", "scope_violation"}),
        )

        cfg = GatewayConfig(
            project_root=self.proj_a,
            data_dir=self.data_dir,
            login_password="pw",
            port=8787,
        )
        jm = JobManager(self.data_dir, channel_id="gemini")
        # 验证 _running_count 读取 _channel_running（即使 _live 为空仍返回 >= 1）
        err, _ = jm._acquire_slot_ex()
        self.assertIsNone(err)
        self.assertEqual(jm._running_count(), 1)
        jm._release_slot()
        self.assertEqual(jm._running_count(), 0)

        # 验证同通道 3 项目可并发占位而不触发 CONCURRENCY_LIMIT
        keys = [jobs_mod._normalize_project_key(p) for p in (self.proj_a, self.proj_b, self.proj_c)]
        for i, pk in enumerate(keys):
            e, _ = jm._acquire_slot_ex(project_write_key=pk, job_id=f"j_{i}")
            self.assertIsNone(e, f"第 {i+1} 个项目不应触发并发上限")
        self.assertEqual(jm._running_count(), 3)
        for pk in keys:
            jm._release_slot(project_write_key=pk)

        bus = StateEventBus()
        dispatcher = AgentDispatcher(cfg, jm, channel_id="gemini")
        dispatcher.set_event_bus(bus)

        # recent_terminal_tasks preserves distinct projects
        now = time.time()
        for idx, (tid, pname, st) in enumerate(
            [
                ("t_a1", "proj_a", "succeeded"),
                ("t_b1", "proj_b", "scope_violation"),
            ]
        ):
            dispatcher._save_task_if_absent(
                {
                    "client_request_id": f"req_{tid}",
                    "task_id": tid,
                    "channel": "gemini",
                    "source": "mcp",
                    "project_name": pname,
                    "project_root": str(self.tmp_path / pname),
                    "state": "running",
                    "created_at": now + idx,
                    "updated_at": now + idx,
                }
            )
            dispatcher._finalize_selected(
                dispatcher._load_task(tid), state=st, finished_at=now + idx + 1,
            )

        recent = dispatcher.get_recent_terminal_tasks_by_project("gemini", limit_projects=8)
        self.assertEqual({r["project"] for r in recent}, {"proj_a", "proj_b"})
        st_resp = dispatcher.get_task_status(task_id="t_a1", project_name="proj_a")
        self.assertEqual(st_resp["review_status"], "pending_review")

    def test_retired_routes_and_health_loopback_vs_public(self) -> None:
        from starlette.testclient import TestClient
        from server import build_app

        cfg = GatewayConfig(
            project_root=self.proj_a,
            data_dir=self.data_dir,
            login_password="pw",
            port=8787,
            public_base_url="https://demo.ts.net",
            allowed_extension_ids=["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
        )
        app = build_app(cfg, projects_file=self.projects_file, channel_id="gemini")
        dispatcher = app.state.agent_dispatcher
        with TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000)) as client:
            dispatcher._save_task_if_absent(
                {
                    "client_request_id": "req_api_1",
                    "task_id": "task_api_1",
                    "channel": "gemini",
                    "source": "mcp",
                    "project_name": "proj_a",
                    "project_root": str(self.proj_a),
                    "state": "running",
                    "created_at": time.time(),
                    "updated_at": time.time(),
                }
            )
            dispatcher._finalize_selected(
                dispatcher._load_task("task_api_1"), state="succeeded", finished_at=time.time(),
            )
            admin = self.enterContext(admin_client(app))

            # The local health response still includes running jobs, not retired wakeup state.
            h_local = client.get("/health")
            self.assertEqual(h_local.status_code, 200)
            self.assertIn("running_jobs_count", h_local.json())
            self.assertNotIn("pending_wakeup_count", h_local.json())

            # /health 公网分支严格仅返回 {"ok": True}（不重复进入 lifespan）
            pub_client = TestClient(app, base_url="https://demo.ts.net", client=("203.0.113.10", 50000))
            h_pub = pub_client.get("/health")
            self.assertEqual(h_pub.status_code, 200)
            self.assertEqual(h_pub.json(), {"ok": True})

            r_list = admin.get("/admin/api/tasks?channel=all&review_status=pending_review",
                                headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_list.status_code, 200)
            body = r_list.json()
            self.assertEqual(len(body["tasks"]), 1)
            self.assertEqual(body["tasks"][0]["task_id"], "task_api_1")
            self.assertEqual(body["tasks"][0]["review_status"], "pending_review")
            self.assertTrue({"wakeup_status", "wakeup_reason", "review_url"}.isdisjoint(body["tasks"][0]))
            self.assertIn("exec_armed", body)
            self.assertIn("exec_armed_by_channel", body)

            # Inspect declarations instead of assuming an unknown admin URL's status code.
            registered = {getattr(route, "path", "") for route in app.state.admin_app.routes}
            mcp_routes = {getattr(route, "path", "") for route in app.routes}
            self.assertNotIn("/admin/api/tasks/{task_id:str}/ack", registered)
            self.assertNotIn("/admin/api/session_probe/{probe_id:str}", registered)
            self.assertIn("/admin/api/tasks/{task_id:str}/review", registered)
            self.assertNotIn("/admin/api/tasks/{task_id:str}/review", mcp_routes)
