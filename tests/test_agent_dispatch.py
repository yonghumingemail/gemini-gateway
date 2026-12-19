# === FILE: tests/test_agent_dispatch.py ===
"""独立本地 Agent 分波派发、增量审查包与安全门禁全链路测试。"""
from __future__ import annotations

from tests.helpers.gateway_test_env import admin_client
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from agent_dispatch import (
    AgentDispatcher,
    _NON_STREAM_STARTUP_IDLE_CAP_S,
    _TERMINAL_TASK_STATES,
    _compose_prompt_markdown,
    _project_task_status,
    _resolve_startup_idle_s,
    is_gateway_root_overlap,
    validate_allowed_write_files,
)
from config import GatewayConfig
from exec_guard import check_accident_guard
from exec_runner import build_agent_env, build_direct_or_shell_argv, build_exec_env
from gateway_host import build_v3_host_app
from jobs import JobManager
from path_guard import _GATEWAY_ROOT, is_sensitive_path
from redact import redact_object, redact_secrets
from server import build_app
from v3_state.db import StateDB
from verify_runner import add_project_profile


def _wait_for_task_terminal(
    dispatcher: AgentDispatcher,
    task_id: str,
    *,
    timeout_s: float = 15.0,
) -> dict:
    deadline = time.monotonic() + timeout_s
    last: dict = {}
    while time.monotonic() < deadline:
        last = dispatcher.get_task_status(task_id=task_id, bypass_cache=True)
        if last.get("state") in (
            "succeeded",
            "failed",
            "cancelled",
            "timed_out",
            "orphaned",
            "verify_failed",
            "scope_violation",
        ):
            return last
        time.sleep(0.1)
    return last


def _init_git_repo(repo_dir: Path) -> None:
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True, env=env)
    (repo_dir / "README.md").write_text("# demo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=str(repo_dir), check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo_dir), check=True, env=env)


class TestAgentDispatchUnitAndSecurity(unittest.TestCase):
    """安全底座：脱敏、环境变量净化、路径守卫、命令守卫与 StateDB 单调终态。"""

    def test_redact_extra_tokens_and_object(self) -> None:
        sample = {
            "oauth": "token=ya29.a0AfH6SMB_secret_google_token_12345",
            "tailscale": "tskey-auth-k1234567890CNTRL",
            "cookie": "Cookie: gw_auth=abcdef1234567890; Path=/",
            "nested": ["ok", "ya29.zzzzzzzzzzzzzzzzzz"],
        }
        redacted = redact_object(sample)
        assert isinstance(redacted, dict)
        self.assertNotIn("ya29.a0AfH6SMB", redacted["oauth"])
        self.assertNotIn("tskey-auth", redacted["tailscale"])
        self.assertNotIn("abcdef1234567890", redacted["cookie"])
        self.assertIn("gw_auth=[REDACTED]", redacted["cookie"])
        self.assertNotIn("ya29.zzzz", redacted["nested"][1])
        self.assertEqual(redact_secrets("gw_auth=secret1234"), "gw_auth=[REDACTED]")

    def test_build_agent_env_strips_gateway_and_pyi(self) -> None:
        fake_env = {
            "PATH": f"C:\\example\\Temp\\_MEI12345{os.pathsep}C:\\Windows\\System32",
            "_PYI_ARCHIVE_FILE": "gw_host.exe",
            "_MEIPASS2": "C:\\example\\Temp\\_MEI12345",
            "PYTHONHOME": "C:\\example\\Temp\\_MEI12345",
            "GATEWAY_LOGIN_PASSWORD": "super-secret-password",
            "gateway_custom_secret": "lower-secret",
            "ANTHROPIC_API_KEY": "unit-test-" + "a" * 24,
            "OPENAI_API_KEY": "unit-test-" + "b" * 24,
            "NORMAL_VAR": "hello",
        }
        with mock.patch.dict(os.environ, fake_env, clear=True):
            exec_env = build_exec_env()
            self.assertNotIn("_PYI_ARCHIVE_FILE", exec_env)
            self.assertNotIn("_MEIPASS2", exec_env)
            self.assertNotIn("PYTHONHOME", exec_env)
            self.assertNotIn("_MEI12345", exec_env.get("PATH", ""))

            agent_env = build_agent_env(["ANTHROPIC_API_KEY", "GATEWAY_LOGIN_PASSWORD"])
            self.assertEqual(agent_env.get("ANTHROPIC_API_KEY"), fake_env["ANTHROPIC_API_KEY"])
            self.assertNotIn("GATEWAY_LOGIN_PASSWORD", agent_env)
            self.assertNotIn("gateway_custom_secret", agent_env)
            self.assertEqual(agent_env.get("NORMAL_VAR"), "hello")

    def test_path_guard_and_exec_guard_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for fname in ("auth.json", ".credentials.json", "oauth_creds.json", ".git-credentials"):
                f = root / fname
                f.write_text("{}", encoding="utf-8")
                self.assertTrue(is_sensitive_path(root, f), f"应拦截敏感文件 {fname}")

            self.assertIsNone(check_accident_guard("git config --list"))
            self.assertIsNone(check_accident_guard("git config --get user.name"))

    def test_gateway_root_bidirectional_and_allowed_write_files(self) -> None:
        self.assertTrue(is_gateway_root_overlap(_GATEWAY_ROOT))
        self.assertTrue(is_gateway_root_overlap(_GATEWAY_ROOT / "tests"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertFalse(is_gateway_root_overlap(root))
            for bad in (["."], ["./"], [".\\"], ["*.py"], ["src/*.py"], ["../escape.py"], [""]):
                _, err = validate_allowed_write_files(root, bad)
                self.assertIsNotNone(err, f"应拦截非法 allowed_write_files: {bad}")
            cleaned, err = validate_allowed_write_files(root, ["src/app.py", "tests/test_a.py"])
            self.assertIsNone(err)
            self.assertEqual(cleaned, ["src/app.py", "tests/test_a.py"])

        # 自派单模式：allow_self_dispatch=False 拦截网关目录，True 放行普通源码但仍严守受保护/敏感路径
        _, err_no_self = validate_allowed_write_files(_GATEWAY_ROOT, ["exec_guard.py"])
        self.assertIsNotNone(err_no_self)
        cleaned_self, err_self = validate_allowed_write_files(
            _GATEWAY_ROOT,
            ["exec_guard.py"],
            allow_self_dispatch=True,
        )
        self.assertIsNone(err_self, f"allow_self_dispatch=True 应放行普通源码: {err_self}")
        self.assertEqual(cleaned_self, ["exec_guard.py"])
        for sensitive in (["data/settings.json"], [".env"], ["config.local.json"]):
            _, err_sens = validate_allowed_write_files(
                _GATEWAY_ROOT,
                sensitive,
                allow_self_dispatch=True,
            )
            self.assertIsNotNone(err_sens, f"allow_self_dispatch=True 仍必须拦截敏感/受保护路径: {sensitive}")

    def test_state_db_agent_tasks_monotonic_and_prune(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(data_dir=Path(td))
            try:
                created, row = db.create_agent_task_if_absent(
                    client_request_id="req-1",
                    task_id="job-1",
                    wave_id="W1",
                    channel="gemini",
                    project_name="demo",
                    preset="fake",
                )
                self.assertTrue(created)
                self.assertEqual(row["state"], "running")

                # 幂等防重
                created2, row2 = db.create_agent_task_if_absent(
                    client_request_id="req-1",
                    task_id="job-duplicate",
                    wave_id="W1",
                )
                self.assertFalse(created2)
                self.assertEqual(row2["task_id"], "job-1")

                # 进入终态后拒绝被再次覆写（单调终态守卫）
                self.assertTrue(db.update_agent_task("job-1", state="succeeded", exit_code=0))
                self.assertFalse(db.update_agent_task("job-1", state="failed", exit_code=1))
                final_row = db.get_agent_task("job-1")
                assert final_row is not None
                self.assertEqual(final_row["state"], "succeeded")
                self.assertEqual(final_row["exit_code"], 0)

                # prune 仅清理过期终态
                old_ts = time.time() - 40 * 86400
                db.create_agent_task_if_absent(
                    client_request_id="req-old",
                    task_id="job-old",
                    state="succeeded",
                    created_at=old_ts,
                )
                deleted = db.prune_agent_tasks(max_age_days=30.0, wait=True)
                self.assertGreaterEqual(deleted, 1)
                self.assertIsNone(db.get_agent_task("job-old"))
                self.assertIsNotNone(db.get_agent_task("job-1"))
            finally:
                db.close()


class TestAgentDispatchEndToEnd(unittest.TestCase):
    """使用 Fake CLI 子进程验证完整分波闭环。"""

    def _make_fake_cli_script(self, directory: Path) -> Path:
        script = directory / "fake_agent_cli.py"
        script.write_text(
            """
import os, subprocess, sys, time
from pathlib import Path

mode = sys.argv[1] if len(sys.argv) > 1 else "write"
prompt = sys.stdin.read()

if mode == "sleep":
    # 派生孙进程并落盘其 PID，用于实测 Windows Job Object 整棵进程树强杀
    gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    Path("grandchild.pid").write_text(str(gc.pid), encoding="utf-8")
    print(f"SLEEP_START GC_PID={gc.pid}", flush=True)
    time.sleep(30)
    sys.exit(0)

# 验证长计划通过 stdin 无损传递且无 GATEWAY_* 凭据泄露
Path("prompt_received.txt").write_text(prompt, encoding="utf-8")
Path("generated_wave1.py").write_text("VALUE = 42\\n", encoding="utf-8")
leaked = [k for k in os.environ if k.upper().startswith("GATEWAY_")]
print(f"PROMPT_LEN={len(prompt)} LEAKED={leaked} SECRET=ya29.fake_secret_token_99999", flush=True)
""",
            encoding="utf-8",
        )
        return script

    @staticmethod
    def _is_pid_alive(pid: int) -> bool:
        if pid <= 0:
            return False
        if os.name == "nt":
            import ctypes

            kernel32 = ctypes.windll.kernel32
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not h:
                return False
            try:
                code = ctypes.c_ulong(0)
                if not kernel32.GetExitCodeProcess(h, ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(h)
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def test_full_wave_cycle_stdin_review_bundle_verify_and_cache(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            tools_dir = base / "tools"
            proj.mkdir()
            data_dir.mkdir()
            tools_dir.mkdir()
            _init_git_repo(proj)
            fake_cli = self._make_fake_cli_script(tools_dir)

            # 登记白名单验收预设
            err = add_project_profile(
                data_dir,
                proj,
                "unit_ok",
                f'{sys.executable} -c "import generated_wave1; assert generated_wave1.VALUE == 42"',
            )
            self.assertIsNone(err)

            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "fake_ok": {
                        "exe": sys.executable,
                        "args": [str(fake_cli), "write"],
                        "prompt_mode": "stdin",
                        "env_allowlist": [],
                        "timeout_s": 60,
                    },
                    "fake_sleep": {
                        "exe": sys.executable,
                        "args": [str(fake_cli), "sleep"],
                        "prompt_mode": "stdin",
                        "env_allowlist": [],
                        "timeout_s": 60,
                    },
                },
            )
            db = StateDB(data_dir=data_dir)
            jm = JobManager(data_dir, state_db=db, channel_id="gemini")
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
            try:
                # 1) 发送 >12KB 超长 Wave 计划（超过 Windows 8KB 命令行上限），显式注入 GATEWAY_* 验证零泄露
                long_prompt = "Wave 1 详细计划：\n" + ("实现模块逻辑并补充中文注释。\n" * 900)
                self.assertGreater(len(long_prompt), 12000)

                with mock.patch.dict(os.environ, {"GATEWAY_TEST_SECRET": "must_not_leak_12345"}):
                    res = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fake_ok",
                        prompt=long_prompt,
                        wave_id="Wave-1",
                        verify_profile="unit_ok",
                        idempotency_key="wave1-req-001",
                    )
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["state"], "running")
                self.assertEqual(res["execution_state"], "running")
                self.assertEqual(res["verify_state"], "skipped")
                self.assertEqual(res["verify_status"], "skipped")
                self.assertFalse(res["stop_polling"])
                task_id = res["task_id"]
                self.assertIn(task_id, res["message"])

                # 幂等重放应返回同一 task_id，且与统一状态投影语义一致
                dup = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_ok",
                    prompt=long_prompt,
                    wave_id="Wave-1",
                    verify_profile="unit_ok",
                    idempotency_key="wave1-req-001",
                )
                self.assertTrue(dup["ok"])
                self.assertTrue(dup.get("deduplicated"))
                self.assertEqual(dup["task_id"], task_id)
                self.assertEqual(dup["stop_polling"], dup["state"] in _TERMINAL_TASK_STATES)
                self.assertEqual(
                    dup["execution_state"],
                    "terminal" if dup["state"] in _TERMINAL_TASK_STATES else "running",
                )

                # 等待后台执行 + 增量审查包收尾完成
                done = _wait_for_task_terminal(dispatcher, task_id)
                self.assertEqual(done["state"], "succeeded", done)
                self.assertEqual(done["execution_state"], "terminal")
                self.assertEqual(done["verify_state"], "passed")
                self.assertEqual(done["verify_status"], "passed")
                self.assertTrue(done["stop_polling"])
                self.assertEqual(done["exit_code"], 0)
                bundle = done["review_bundle"]
                self.assertIn("generated_wave1.py", bundle["changed_files"])
                self.assertEqual(bundle["verify_profile"], "unit_ok")
                self.assertTrue(bundle["verify_passed"], bundle)
                self.assertEqual(bundle["verify_status"], "passed")
                self.assertNotIn("ya29.fake_secret_token", bundle["log_tail"])
                self.assertIn("LEAKED=[]", bundle["log_tail"])

                # 验证 stdin 长计划完整无损送达
                received = (proj / "prompt_received.txt").read_text(encoding="utf-8")
                self.assertIn("Wave 1 详细计划", received)
                self.assertGreater(len(received), 12000)

                # 2) 验证同项目写互斥（显式开启 GATEWAY_EXCLUSIVE_PROJECT_WRITE=1）+ 10s 缓存防抖 + 急停强杀
                with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": "1"}):
                    s1 = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fake_sleep",
                        prompt="long running task",
                        wave_id="Wave-2",
                    )
                    self.assertTrue(s1["ok"], s1)
                    sleep_tid = s1["task_id"]

                    # 同项目第二单被互斥拦截（HTTP 200 结构化 JSON）
                    s2 = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fake_ok",
                        prompt="concurrent task",
                        wave_id="Wave-2b",
                    )
                    self.assertFalse(s2["ok"])
                    self.assertEqual(s2["code"], "PROJECT_AGENT_BUSY")
                    self.assertEqual(s2["active_task_id"], sleep_tid)

                # 10s 内存缓存软防抖（非终态缓存快照仍保持 stop_polling=False）
                st1 = dispatcher.get_task_status(task_id=sleep_tid)
                st2 = dispatcher.get_task_status(task_id=sleep_tid)
                self.assertFalse(st1.get("cached"))
                self.assertTrue(st2.get("cached"))
                self.assertFalse(st1.get("stop_polling"))
                self.assertFalse(st2.get("stop_polling"))
                self.assertEqual(st2.get("execution_state"), "running")
                self.assertEqual(st2.get("verify_state"), "not_required")

                # 等待孙进程 PID 落盘后再急停，实测 Windows Job Object 级联回收主/孙进程
                gc_pid_file = proj / "grandchild.pid"
                gc_deadline = time.monotonic() + 5.0
                while time.monotonic() < gc_deadline and not gc_pid_file.is_file():
                    time.sleep(0.05)
                self.assertTrue(gc_pid_file.is_file(), "sleep 模式未落盘孙进程 PID")
                gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())

                # 急停强杀进程树
                kill_res = dispatcher.interrupt_task(task_id=sleep_tid)
                self.assertTrue(kill_res["ok"], kill_res)
                done2 = _wait_for_task_terminal(dispatcher, sleep_tid, timeout_s=10.0)
                self.assertEqual(done2["state"], "cancelled")

                reap_deadline = time.monotonic() + 5.0
                while time.monotonic() < reap_deadline and self._is_pid_alive(gc_pid):
                    time.sleep(0.05)
                self.assertFalse(self._is_pid_alive(gc_pid), f"孙进程 PID={gc_pid} 未被 Job Object 回收")
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_mcp_gate_requires_exec_armed_for_dispatch_but_not_interrupt(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            projects_file = base / "projects.json"
            proj.mkdir()
            data_dir.mkdir()
            projects_file.write_text(
                json.dumps(
                    {
                        "projects": {"main": str(proj.resolve())},
                        "active": "main",
                        "recent": [],
                        "default": str(proj.resolve()),
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                exec_armed=False,
                enable_dispatch=True,
            )
            app = build_app(cfg, projects_file=projects_file)
            mcp = app.state.mcp

            async def _run():
                tools = {t.name: t for t in await mcp.list_tools()}
                self.assertIn("dispatch_task", tools)
                self.assertIn("get_task_status", tools)
                self.assertIn("interrupt_task", tools)
                self.assertNotIn("resolve_decision", tools)
                # G-3: 精确 ToolAnnotations
                self.assertFalse(tools["dispatch_task"].annotations.readOnlyHint)
                self.assertTrue(tools["dispatch_task"].annotations.destructiveHint)
                self.assertTrue(tools["get_task_status"].annotations.readOnlyHint)
                self.assertTrue(tools["get_task_status"].annotations.idempotentHint)

                # 未 exec_armed 时 dispatch_task 返回 EXEC_NOT_ARMED
                res_dispatch = await mcp.call_tool(
                    "dispatch_task",
                    {"prompt": "do work", "preset": "claude"},
                )
                payload = json.loads(res_dispatch[0].text)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload.get("error_code"), "EXEC_NOT_ARMED")

                # interrupt_task 不要求 exec_armed（不会返回 EXEC_NOT_ARMED）
                res_int = await mcp.call_tool("interrupt_task", {})
                int_payload = json.loads(res_int[0].text)
                self.assertNotEqual(int_payload.get("error_code"), "EXEC_NOT_ARMED")

            asyncio.run(_run())

    def test_multi_model_dispatch_rejected_before_first_spawn_when_exec_disarmed(self) -> None:
        from starlette.testclient import TestClient

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            projects_file = base / "projects.json"
            proj.mkdir()
            data_dir.mkdir()
            projects_file.write_text(
                json.dumps(
                    {
                        "projects": {"main": str(proj.resolve())},
                        "active": "main",
                        "recent": [],
                        "default": str(proj.resolve()),
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                exec_armed=False,
                enable_dispatch=True,
                agent_presets={
                    "multi_cli": {
                        "exe": sys.executable,
                        "args": ["-c", "print('should-not-run')"],
                        "prompt_mode": "stdin",
                        "model_flag": "--model",
                        "default_models": ["demo-m1", "demo-m2", "demo-m3"],
                        "timeout_s": 30,
                    }
                },
            )
            app = build_app(cfg, projects_file=projects_file)
            dispatcher = app.state.agent_dispatcher
            mcp = app.state.mcp
            with mock.patch.object(
                dispatcher, "dispatch_task", wraps=dispatcher.dispatch_task
            ) as spy_dispatch, mock.patch.object(
                app.state.job_manager, "start_job"
            ) as spy_start:
                async def _run_mcp():
                    res = await mcp.call_tool(
                        "dispatch_task",
                        {"prompt": "review", "preset": "multi_cli", "allowed_write_files": []},
                    )
                    payload = json.loads(res[0].text)
                    self.assertFalse(payload["ok"])
                    self.assertEqual(payload.get("error_code"), "EXEC_NOT_ARMED")

                asyncio.run(_run_mcp())

                with TestClient(app), admin_client(app) as client:
                    r_admin = client.post(
                        "/admin/api/tasks",
                        headers={
                            "X-Gateway-CSRF": "1",
                            "Origin": "http://127.0.0.1:8788",
                        },
                        json={
                            "project": "main",
                            "preset": "multi_cli",
                            "prompt": "review",
                            "allowed_write_files": [],
                        },
                    )
                    self.assertEqual(r_admin.status_code, 403, r_admin.text)
                    self.assertEqual(r_admin.json().get("error_code"), "EXEC_NOT_ARMED")

                self.assertEqual(spy_dispatch.call_count, 0)
                self.assertEqual(spy_start.call_count, 0)

    def test_admin_tasks_api_and_static_assets(self) -> None:
        from starlette.testclient import TestClient

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            tools_dir = base / "tools"
            projects_file = base / "projects.json"
            proj.mkdir()
            data_dir.mkdir()
            tools_dir.mkdir()
            fake_cli = self._make_fake_cli_script(tools_dir)
            projects_file.write_text(
                json.dumps(
                    {
                        "projects": {"main": str(proj.resolve())},
                        "active": "main",
                        "recent": [],
                        "default": str(proj.resolve()),
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "fake_ok": {
                        "exe": sys.executable,
                        "args": [str(fake_cli), "write"],
                        "prompt_mode": "stdin",
                        "env_allowlist": [],
                        "timeout_s": 60,
                    },
                },
            )
            app = build_app(cfg, projects_file=projects_file)
            with TestClient(app), admin_client(app) as client:
                # 静态资源 v2/features/tasks/index.js 放行且带 no-cache + nosniff
                r_js = client.get("/admin/static/v2/features/tasks/index.js")
                self.assertEqual(r_js.status_code, 200)
                self.assertEqual(r_js.headers.get("cache-control"), "no-cache")
                self.assertEqual(r_js.headers.get("x-content-type-options"), "nosniff")

                # 缺 CSRF 头被拦截
                r_no_csrf = client.get("/admin/api/tasks/presets")
                self.assertEqual(r_no_csrf.status_code, 403)

                # presets 路由优先于 {task_id} 参数路由
                headers_get = {"X-Gateway-CSRF": "1"}
                r_presets = client.get("/admin/api/tasks/presets", headers=headers_get)
                self.assertEqual(r_presets.status_code, 200)
                pdata = r_presets.json()
                self.assertTrue(pdata["ok"])
                self.assertIn("fake_ok", pdata["agent_presets"])

                # POST /admin/api/tasks 需 Origin 头
                r_no_origin = client.post(
                    "/admin/api/tasks",
                    headers=headers_get,
                    json={"project": "main", "preset": "fake_ok", "prompt": "hi"},
                )
                self.assertEqual(r_no_origin.status_code, 403)

                headers_post = {
                    "X-Gateway-CSRF": "1",
                    "Origin": "http://127.0.0.1:8788",
                }
                r_create = client.post(
                    "/admin/api/tasks",
                    headers=headers_post,
                    json={
                        "project": "main",
                        "preset": "fake_ok",
                        "wave_id": "Wave-Admin",
                        "prompt": "admin dispatch prompt",
                    },
                )
                self.assertEqual(r_create.status_code, 200)
                cdata = r_create.json()
                self.assertTrue(cdata["ok"], cdata)
                tid = cdata["task_id"]

                done = _wait_for_task_terminal(app.state.agent_dispatcher, tid)
                self.assertEqual(done["state"], "succeeded", done)

                r_list = client.get("/admin/api/tasks", headers=headers_get)
                self.assertEqual(r_list.status_code, 200)
                self.assertTrue(any(t["task_id"] == tid for t in r_list.json()["tasks"]))

                r_log = client.get(f"/admin/api/tasks/{tid}/log", headers=headers_get)
                self.assertEqual(r_log.status_code, 200)
                ldata = r_log.json()
                self.assertTrue(ldata["ok"])
                self.assertNotIn("ya29.fake_secret_token", ldata["log"])

                # /admin/api/tasks/{tid}/cancel 路由对已终态任务返回真实终态 + already_finished
                r_cancel = client.post(
                    f"/admin/api/tasks/{tid}/cancel",
                    headers=headers_post,
                )
                self.assertEqual(r_cancel.status_code, 200)
                cancel_data = r_cancel.json()
                self.assertTrue(cancel_data["ok"])
                self.assertEqual(cancel_data["state"], "succeeded")
                self.assertTrue(cancel_data.get("already_finished"))

                # 未登记在 projects.json 的主项目也必须补入 /admin/api/tasks/presets
                unreg_proj = base / "unregistered_main"
                unreg_proj.mkdir()
                cfg.project_root = unreg_proj.resolve()
                r_presets2 = client.get("/admin/api/tasks/presets", headers=headers_get)
                self.assertEqual(r_presets2.status_code, 200)
                names2 = [p["name"] for p in r_presets2.json()["projects"]]
                self.assertIn("unregistered_main", names2)

    def test_wave2_hardening_scope_idempotency_backfill_and_batch_stdin(self) -> None:
        """覆盖 F2-1~F2-6 与 F4-2：终态补写审查包、跨项目门禁、幂等隔离、瞬态回滚、verify 失败与 .cmd stdin。"""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj_a = base / "proj_a"
            proj_b = base / "proj_b"
            data_dir = base / "data"
            tools_dir = base / "tools"
            for d in (proj_a, proj_b, data_dir, tools_dir):
                d.mkdir()
            _init_git_repo(proj_a)
            _init_git_repo(proj_b)
            # 制造脏工作区基线文件
            (proj_a / "dirty_preexisting.txt").write_text("before\n", encoding="utf-8")
            fake_cli = self._make_fake_cli_script(tools_dir)

            # 登记必定失败的 verify_profile
            err = add_project_profile(
                data_dir,
                proj_a,
                "unit_fail",
                f'{sys.executable} -c "import sys; print(\'VERIFY_BOOM\'); sys.exit(1)"',
            )
            self.assertIsNone(err)

            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj_a.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "fake_ok": {
                        "exe": sys.executable,
                        "args": [str(fake_cli), "write"],
                        "prompt_mode": "stdin",
                        "env_allowlist": [],
                        "timeout_s": 60,
                    },
                    "fake_sleep": {
                        "exe": sys.executable,
                        "args": [str(fake_cli), "sleep"],
                        "prompt_mode": "stdin",
                        "env_allowlist": [],
                        "timeout_s": 60,
                    },
                },
            )
            db = StateDB(data_dir=data_dir)
            jm = JobManager(data_dir, state_db=db, channel_id="gemini")
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
            try:
                # 1) _compose_prompt_markdown 空白防绕过 & title/goal 与 prompt 同传拼入头部
                self.assertEqual(_compose_prompt_markdown(prompt="   ", title="  ", goal="  "), "")
                merged = _compose_prompt_markdown(prompt="body text", title="T1", goal="G1")
                self.assertIn("# T1", merged)
                self.assertIn("G1", merged)
                self.assertIn("body text", merged)

                # 2) allowed_write_files 拦截 .git/hooks/* 且错误消息不泄露宿主机路径
                _, hook_err = validate_allowed_write_files(proj_a, [".git/hooks/pre-commit"])
                self.assertIsNotNone(hook_err)
                bad_resp = dispatcher.dispatch_task(
                    project_root=proj_a,
                    project_name="proj_a",
                    preset="fake_ok",
                    prompt="test",
                    allowed_write_files=["../escape.txt"],
                )
                self.assertFalse(bad_resp["ok"])
                self.assertNotIn(str(proj_a.resolve()).lower(), json.dumps(bad_resp).lower())

                # 3) 两段式终态审查包补写：首调补写成功且 state 不可变，二次调用返回 False
                db.create_agent_task_if_absent(
                    client_request_id="req-backfill-1",
                    task_id="job_backfill_1",
                    state="cancelled",
                    review_bundle_json="{}",
                    wait=True,
                )
                ok1 = db.update_agent_task(
                    "job_backfill_1",
                    state="succeeded",
                    review_bundle_json='{"changed_files":["a.py"]}',
                    wait=True,
                )
                self.assertTrue(ok1)
                row1 = db.get_agent_task("job_backfill_1")
                self.assertEqual(row1["state"], "cancelled")
                self.assertIn("a.py", row1["review_bundle_json"])
                ok2 = db.update_agent_task(
                    "job_backfill_1",
                    review_bundle_json='{"changed_files":["b.py"]}',
                    wait=True,
                )
                self.assertFalse(ok2)

                # 4) 跨项目相同 idempotency_key 互不碰撞 + verify_profile 失败路径 + 脏工作区
                ra = dispatcher.dispatch_task(
                    project_root=proj_a,
                    project_name="proj_a",
                    preset="fake_ok",
                    prompt="run on A",
                    verify_profile="unit_fail",
                    idempotency_key="shared-wave-1",
                )
                rb = dispatcher.dispatch_task(
                    project_root=proj_b,
                    project_name="proj_b",
                    preset="fake_ok",
                    prompt="run on B",
                    idempotency_key="shared-wave-1",
                )
                self.assertTrue(ra["ok"], ra)
                self.assertTrue(rb["ok"], rb)
                self.assertNotEqual(ra["task_id"], rb["task_id"])

                done_a = _wait_for_task_terminal(dispatcher, ra["task_id"])
                done_b = _wait_for_task_terminal(dispatcher, rb["task_id"])
                self.assertEqual(done_a["state"], "verify_failed")
                self.assertEqual(done_b["state"], "succeeded")
                self.assertEqual(done_a["review_bundle"]["verify_status"], "failed")
                self.assertFalse(done_a["review_bundle"]["verify_passed"])
                self.assertIn("generated_wave1.py", done_a["review_bundle"]["changed_files"])
                self.assertNotIn("dirty_preexisting.txt", done_a["review_bundle"]["changed_files"])

                # 5) 跨项目 get_task_status（含 10s 热缓存）与 interrupt_task 拦截 + job_kill 禁杀 agent_task
                rs = dispatcher.dispatch_task(
                    project_root=proj_a,
                    project_name="proj_a",
                    preset="fake_sleep",
                    prompt="sleep on A",
                )
                self.assertTrue(rs["ok"], rs)
                stid = rs["task_id"]

                # 先预热 10s 缓存
                warm = dispatcher.get_task_status(task_id=stid, project_root=proj_a)
                self.assertTrue(warm["ok"])
                # 热缓存命中路径跨项目查询必须返回 FORBIDDEN_TASK_SCOPE
                cross_st = dispatcher.get_task_status(task_id=stid, project_root=proj_b)
                self.assertFalse(cross_st["ok"])
                self.assertEqual(cross_st["code"], "FORBIDDEN_TASK_SCOPE")

                # 跨项目 interrupt_task 返回 FORBIDDEN_TASK_SCOPE；不存在任务返回 TASK_NOT_FOUND
                cross_int = dispatcher.interrupt_task(task_id=stid, project_root=proj_b)
                self.assertFalse(cross_int["ok"])
                self.assertEqual(cross_int["code"], "FORBIDDEN_TASK_SCOPE")
                miss_int = dispatcher.interrupt_task(task_id="job_not_exist_999")
                self.assertFalse(miss_int["ok"])
                self.assertEqual(miss_int["code"], "TASK_NOT_FOUND")

                # job_kill(reject_agent_task=True) 拦截 agent_task
                jk = jm.kill_job(stid, reject_agent_task=True)
                self.assertFalse(jk["ok"])
                self.assertEqual(jk["error_code"], "USE_INTERRUPT_TASK")

                # 瞬态 PROJECT_AGENT_BUSY 回滚占位后，等前单结束可用原 idempotency_key 正常重试
                with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": "1"}):
                    # 重新用互斥模式跑一个短睡单，验证同项目写互斥与瞬态回滚
                    dispatcher.interrupt_task(task_id=stid, project_root=proj_a)
                    _wait_for_task_terminal(dispatcher, stid, timeout_s=10.0)
                    ex_s = dispatcher.dispatch_task(
                        project_root=proj_a,
                        project_name="proj_a",
                        preset="fake_sleep",
                        prompt="exclusive sleep",
                    )
                    self.assertTrue(ex_s["ok"], ex_s)
                    ex_stid = ex_s["task_id"]
                    busy_r = dispatcher.dispatch_task(
                        project_root=proj_a,
                        project_name="proj_a",
                        preset="fake_ok",
                        prompt="retry me",
                        idempotency_key="retry-after-busy",
                    )
                    self.assertFalse(busy_r["ok"])
                    self.assertEqual(busy_r["code"], "PROJECT_AGENT_BUSY")

                    dispatcher.interrupt_task(task_id=ex_stid, project_root=proj_a)
                    _wait_for_task_terminal(dispatcher, ex_stid, timeout_s=10.0)
                    # 等待回调释放写槽位
                    retry_r = None
                    for _ in range(30):
                        retry_r = dispatcher.dispatch_task(
                            project_root=proj_a,
                            project_name="proj_a",
                            preset="fake_ok",
                            prompt="retry me",
                            idempotency_key="retry-after-busy",
                        )
                        if retry_r.get("ok"):
                            break
                        time.sleep(0.1)
                    self.assertIsNotNone(retry_r)
                    self.assertTrue(retry_r["ok"], retry_r)
                    _wait_for_task_terminal(dispatcher, retry_r["task_id"])

                # 6) 非 OSError 启动异常不泄漏槽位且状态为 failed
                with mock.patch("jobs.spawn_in_job_object", side_effect=RuntimeError("boom")):
                    r_boom = dispatcher.dispatch_task(
                        project_root=proj_a,
                        project_name="proj_a",
                        preset="fake_ok",
                        prompt="boom",
                    )
                self.assertFalse(r_boom["ok"])
                # 确认槽位已归零：可立刻正常派单
                r_after_boom = dispatcher.dispatch_task(
                    project_root=proj_a,
                    project_name="proj_a",
                    preset="fake_ok",
                    prompt="after boom",
                )
                self.assertTrue(r_after_boom["ok"], r_after_boom)
                _wait_for_task_terminal(dispatcher, r_after_boom["task_id"])

                # 7) Windows .cmd + stdin_path 中文长输入无损透传
                if os.name == "nt":
                    bat = tools_dir / "echo_stdin.cmd"
                    bat.write_text(
                        f'@"{sys.executable}" "{fake_cli}" write\r\n',
                        encoding="ascii",
                    )
                    argv_batch, mode_batch = build_direct_or_shell_argv(
                        "echo_stdin",
                        cwd=proj_b,
                        explicit_argv=[str(bat)],
                        stdin_redirected=True,
                    )
                    self.assertEqual(mode_batch, "direct_batch")
                    self.assertIn("call", argv_batch)

                    cfg.agent_presets["fake_cmd"] = {
                        "exe": str(bat),
                        "args": [],
                        "prompt_mode": "stdin",
                        "env_allowlist": [],
                        "timeout_s": 60,
                    }
                    cn_prompt = "中文批处理透传测试：\n" + ("保持无损 UTF-8 输入输出。\n" * 400)
                    rcmd = dispatcher.dispatch_task(
                        project_root=proj_b,
                        project_name="proj_b",
                        preset="fake_cmd",
                        prompt=cn_prompt,
                    )
                    self.assertTrue(rcmd["ok"], rcmd)
                    done_cmd = _wait_for_task_terminal(dispatcher, rcmd["task_id"])
                    self.assertEqual(done_cmd["state"], "succeeded", done_cmd)
                    got_cn = (proj_b / "prompt_received.txt").read_text(encoding="utf-8")
                    self.assertIn("中文批处理透传测试", got_cn)
                    self.assertGreater(len(got_cn), 4000)

                # 8) create_gateway_host 默认通道为 gemini（不倒挂为 chatgpt）
                data_a = base / "host_a"
                data_b = base / "host_b"
                data_a.mkdir()
                data_b.mkdir()
                pf = base / "host_projects.json"
                pf.write_text(
                    json.dumps({"projects": {"a": str(proj_a.resolve())}, "active": "a", "recent": [], "default": str(proj_a.resolve())}),
                    encoding="utf-8",
                )
                cfg_a = GatewayConfig(
                    public_base_url="http://127.0.0.1:8787",
                    project_root=proj_a.resolve(),
                    data_dir=data_a,
                    login_password="pw",
                    enable_dispatch=True,
                )
                cfg_b = GatewayConfig(
                    public_base_url="http://127.0.0.1:8787/gpt",
                    project_root=proj_b.resolve(),
                    data_dir=data_b,
                    login_password="pw",
                    enable_dispatch=True,
                )
                host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=pf)
                try:
                    disp_a = host_app.state.app_a.state.agent_dispatcher
                    disp_b = host_app.state.app_b.state.agent_dispatcher
                    self.assertIs(disp_a, disp_b)
                    self.assertEqual(disp_a._default_channel, "gemini")
                finally:
                    host_app.state.close_v3_resources()
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_w1_2_dispatch_git_baseline_and_summary_subprocess_count(self) -> None:
        """W1-2: 派发前基线采集合为 1 次 git.exe，终态收尾合并 --numstat/--stat 并行采集且语义等价。"""
        from unittest import mock
        import agent_dispatch

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _init_git_repo(repo)
            (repo / "pre_dirty.txt").write_text("before\n", encoding="utf-8")

            calls: list[list[str]] = []
            orig_capture = agent_dispatch._run_git_capture

            def _spy_capture(project_root: Path, args: list[str], *, timeout_s: float = 5.0):
                calls.append(list(args))
                return orig_capture(project_root, args, timeout_s=timeout_s)

            with mock.patch.object(
                agent_dispatch, "_run_git_capture", side_effect=_spy_capture
            ):
                base_head, pre_fps, baseline_ok = agent_dispatch._capture_dispatch_git_baseline(repo)
                self.assertTrue(baseline_ok)
                self.assertEqual(len(base_head), 12)
                self.assertIn("pre_dirty.txt", pre_fps)
                self.assertEqual(len(calls), 1, f"派发前基线应仅启动 1 个 git 进程：{calls}")

                # 模拟 agent 修改已有文件并新增未追踪文件，不改动 pre_dirty.txt
                (repo / "README.md").write_text("hello\nworld\n", encoding="utf-8")
                (repo / "new_file.py").write_text("x = 1\n", encoding="utf-8")

                calls.clear()
                cur_head, changed, diff_stat = agent_dispatch._collect_git_head_and_diff_summary(
                    repo,
                    base_head,
                    pre_dirty_fingerprints=pre_fps,
                )
                self.assertEqual(cur_head, base_head)
                self.assertIn("README.md", changed)
                self.assertIn("new_file.py", changed)
                self.assertNotIn("pre_dirty.txt", changed)
                self.assertIn("README.md", diff_stat)
                self.assertEqual(len(calls), 2, f"无新 commit 终态收尾应仅启动 2 个 git 进程：{calls}")

    def test_parallel_wave_scope_union_readonly_enforcement_diff_stat_and_interrupt(self) -> None:
        """回归验证：同仓并行 wave 写域并集豁免、allowed_write_files=[] 严格只读、diff_stat 剔除既有脏改动、默认并行模式 interrupt_task 与 StateDB 连接池复用。"""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td)
            proj = root / "proj"
            data_dir = root / "data"
            tools_dir = root / "tools"
            proj.mkdir()
            data_dir.mkdir()
            tools_dir.mkdir()
            _init_git_repo(proj)
            # 预先制造一个既有脏改动文件
            (proj / "README.md").write_text("dirty before dispatch\n", encoding="utf-8")

            writer_script = tools_dir / "writer.py"
            writer_script.write_text(
                (
                    "import pathlib, sys, time\n"
                    "target = sys.argv[1]\n"
                    "delay = float(sys.argv[2])\n"
                    "time.sleep(delay)\n"
                    "if target != '__noop__':\n"
                    "    p = pathlib.Path(target)\n"
                    "    p.parent.mkdir(parents=True, exist_ok=True)\n"
                    "    p.write_text('written by ' + target + '\\n', encoding='utf-8')\n"
                    "time.sleep(delay)\n"
                ),
                encoding="utf-8",
            )
            sleep_script = tools_dir / "sleeper.py"
            sleep_script.write_text(
                "import time\ntime.sleep(30)\n",
                encoding="utf-8",
            )
            cfg = GatewayConfig(
                project_root=proj.resolve(),
                data_dir=data_dir,
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "write_a": {"exe": sys.executable, "args": [str(writer_script), "src/a.py", "0.15"], "timeout_s": 30},
                    "write_b": {"exe": sys.executable, "args": [str(writer_script), "src/b.py", "0.15"], "timeout_s": 30},
                    "noop": {"exe": sys.executable, "args": [str(writer_script), "__noop__", "0.05"], "timeout_s": 30},
                    "ro_bad": {"exe": sys.executable, "args": [str(writer_script), "src/illegal.py", "0.05"], "timeout_s": 30},
                    "sleeper": {"exe": sys.executable, "args": [str(sleep_script)], "timeout_s": 30},
                },
            )
            db = StateDB(data_dir=data_dir)
            jm = JobManager(data_dir, state_db=db, channel_id="gemini")
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
            try:
                # 1) 同仓并行 Wave：A 写 src/a.py，B 写 src/b.py，两者均不应误报 SCOPE_VIOLATION
                ra = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="write_a",
                    prompt="track A",
                    wave_id="wave_parallel_1",
                    allowed_write_files=["src/a.py"],
                )
                rb = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="write_b",
                    prompt="track B",
                    wave_id="wave_parallel_1",
                    allowed_write_files=["src/b.py"],
                )
                self.assertTrue(ra["ok"], ra)
                self.assertTrue(rb["ok"], rb)
                st_a = _wait_for_task_terminal(dispatcher, ra["task_id"], timeout_s=10.0)
                st_b = _wait_for_task_terminal(dispatcher, rb["task_id"], timeout_s=10.0)
                self.assertEqual(st_a["state"], "succeeded", st_a)
                self.assertEqual(st_b["state"], "succeeded", st_b)
                self.assertEqual(st_a["review_bundle"]["scope_violations"], [])
                self.assertEqual(st_b["review_bundle"]["scope_violations"], [])

                # 2) 纯只读任务（allowed_write_files=[]）无改动时：diff_stat 不得混入派发前既有脏文件 README.md
                r_ro_ok = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="noop",
                    prompt="read only ok",
                    allowed_write_files=[],
                )
                self.assertTrue(r_ro_ok["ok"], r_ro_ok)
                st_ro_ok = _wait_for_task_terminal(dispatcher, r_ro_ok["task_id"], timeout_s=10.0)
                self.assertEqual(st_ro_ok["state"], "succeeded", st_ro_ok)
                self.assertEqual(st_ro_ok["review_bundle"]["changed_files"], [])
                self.assertEqual(st_ro_ok["review_bundle"]["diff_stat"], "")

                # 3) 纯只读任务（allowed_write_files=[]）偷偷写文件时：必须触发 SCOPE_VIOLATION
                r_ro_bad = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="ro_bad",
                    prompt="read only violation",
                    allowed_write_files=[],
                )
                self.assertTrue(r_ro_bad["ok"], r_ro_bad)
                st_ro_bad = _wait_for_task_terminal(dispatcher, r_ro_bad["task_id"], timeout_s=10.0)
                self.assertEqual(st_ro_bad["state"], "scope_violation", st_ro_bad)
                self.assertEqual(st_ro_bad["error_code"], "SCOPE_VIOLATION")
                self.assertIn("src/illegal.py", st_ro_bad["review_bundle"]["scope_violations"])

                # 4) 默认并行模式下 interrupt_task(task_id="") 应能命中唯一活跃任务并急停，且运行态 get_task_status 返回 log_bytes_delta 与 health_status
                rs = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="sleeper",
                    prompt="sleep for interrupt",
                )
                self.assertTrue(rs["ok"], rs)
                st_run = dispatcher.get_task_status(
                    task_id=rs["task_id"],
                    project_root=proj,
                    bypass_cache=True,
                    detail="compact",
                )
                self.assertIn("log_bytes_delta", st_run)
                self.assertIsInstance(st_run["log_bytes_delta"], int)
                self.assertEqual(st_run.get("health_status"), "healthy")
                int_res = dispatcher.interrupt_task(task_id="", project_root=proj)
                self.assertTrue(int_res["ok"], int_res)
                self.assertEqual(int_res["task_id"], rs["task_id"])
                st_cancelled = _wait_for_task_terminal(dispatcher, rs["task_id"], timeout_s=10.0)
                self.assertIn("log_bytes_delta", st_cancelled)
                self.assertEqual(st_cancelled.get("health_status"), "cancelled")

                # 5) StateDB 有界只读连接池在多个短命线程后连接数保持有界（不随线程数无限增长）
                self.assertLessEqual(len(db._all_read_conns), 16)
            finally:
                jm.close()
                db.close()

    def test_unified_status_projection_all_paths(self) -> None:
        """验证首包、幂等重放、运行/排队轮询与各类终态验收路径的状态投影完全一致。"""
        # 1) 纯投影矩阵：accepted / running / terminal / idle 与 verify_state 四态
        p_queued = _project_task_status(state="queued", task_id="job_q1", verify_profile="")
        self.assertEqual(p_queued["execution_state"], "accepted")
        self.assertEqual(p_queued["verify_state"], "not_required")
        self.assertEqual(p_queued["verify_status"], "skipped")
        self.assertFalse(p_queued["stop_polling"])
        self.assertIn("job_q1", p_queued["message"])

        p_running = _project_task_status(state="running", task_id="job_r1", verify_profile="unit_ok")
        self.assertEqual(p_running["execution_state"], "running")
        self.assertEqual(p_running["verify_state"], "skipped")
        self.assertEqual(p_running["verify_status"], "skipped")
        self.assertFalse(p_running["stop_polling"])
        self.assertIn("job_r1", p_running["message"])

        p_term_skip = _project_task_status(
            state="succeeded",
            task_id="job_s1",
            verify_profile="unit_ok",
            review_bundle={"verify_profile": "unit_ok", "verify_status": "skipped_closing", "verify_passed": None},
        )
        self.assertEqual(p_term_skip["execution_state"], "terminal")
        self.assertEqual(p_term_skip["verify_state"], "skipped")
        self.assertEqual(p_term_skip["verify_status"], "skipped_closing")
        self.assertTrue(p_term_skip["stop_polling"])
        self.assertIn("终态不自动等于验收通过", p_term_skip["message"])

        p_term_pass = _project_task_status(
            state="succeeded",
            task_id="job_p1",
            verify_profile="unit_ok",
            review_bundle={"verify_profile": "unit_ok", "verify_status": "passed", "verify_passed": True},
        )
        self.assertEqual(p_term_pass["execution_state"], "terminal")
        self.assertEqual(p_term_pass["verify_state"], "passed")
        self.assertEqual(p_term_pass["verify_status"], "passed")
        self.assertTrue(p_term_pass["stop_polling"])
        self.assertIn("终态不自动等于", p_term_pass["message"])

        p_term_fail = _project_task_status(
            state="verify_failed",
            task_id="job_f1",
            verify_profile="unit_fail",
            review_bundle={"verify_profile": "unit_fail", "verify_status": "failed", "verify_passed": False},
        )
        self.assertEqual(p_term_fail["execution_state"], "terminal")
        self.assertEqual(p_term_fail["verify_state"], "failed")
        self.assertEqual(p_term_fail["verify_status"], "failed")
        self.assertTrue(p_term_fail["stop_polling"])

        p_idle = _project_task_status(state="idle", task_id="")
        self.assertEqual(p_idle["execution_state"], "idle")
        self.assertEqual(p_idle["verify_state"], "not_required")
        self.assertTrue(p_idle["stop_polling"])

        def _proj_tuple(payload: dict) -> tuple:
            return (
                payload["ok"],
                payload["task_id"],
                payload["state"],
                payload["execution_state"],
                payload["verify_state"],
                payload["verify_status"],
                payload["stop_polling"],
            )

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            tools_dir = base / "tools"
            for d in (proj, data_dir, tools_dir):
                d.mkdir()
            _init_git_repo(proj)
            fake_cli = self._make_fake_cli_script(tools_dir)

            self.assertIsNone(
                add_project_profile(
                    data_dir,
                    proj,
                    "unit_ok",
                    f'{sys.executable} -c "print(\'VERIFY_OK\')"',
                )
            )
            self.assertIsNone(
                add_project_profile(
                    data_dir,
                    proj,
                    "unit_fail",
                    f'{sys.executable} -c "import sys; print(\'VERIFY_FAIL\'); sys.exit(1)"',
                )
            )

            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "fake_ok": {
                        "exe": sys.executable,
                        "args": [str(fake_cli), "write"],
                        "prompt_mode": "stdin",
                        "env_allowlist": [],
                        "timeout_s": 60,
                    },
                    "fake_sleep": {
                        "exe": sys.executable,
                        "args": [str(fake_cli), "sleep"],
                        "prompt_mode": "stdin",
                        "env_allowlist": [],
                        "timeout_s": 60,
                    },
                },
            )
            db = StateDB(data_dir=data_dir)
            jm = JobManager(data_dir, state_db=db, channel_id="gemini")
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
            try:
                # 2) 运行中全路径：首包 == 幂等重放 == full 轮询 == cached 轮询 == compact 轮询
                for idx, (vprof, expected_vstate) in enumerate((("", "not_required"), ("unit_ok", "skipped"))):
                    idem = f"proj-running-{idx}"
                    first = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fake_sleep",
                        prompt=f"sleep {idx}",
                        verify_profile=vprof,
                        idempotency_key=idem,
                    )
                    self.assertTrue(first["ok"], first)
                    tid = first["task_id"]
                    replay = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fake_sleep",
                        prompt=f"sleep {idx}",
                        verify_profile=vprof,
                        idempotency_key=idem,
                    )
                    self.assertTrue(replay.get("deduplicated"), replay)
                    poll_full = dispatcher.get_task_status(task_id=tid, project_root=proj, detail="full")
                    poll_cached = dispatcher.get_task_status(task_id=tid, project_root=proj, detail="full")
                    poll_compact = dispatcher.get_task_status(
                        task_id=tid, project_root=proj, bypass_cache=True, detail="compact",
                    )
                    self.assertTrue(poll_cached.get("cached"))
                    expected = (True, tid, "running", "running", expected_vstate, "skipped", False)
                    for label, snap in (
                        ("first", first),
                        ("replay", replay),
                        ("poll_full", poll_full),
                        ("poll_cached", poll_cached),
                        ("poll_compact", poll_compact),
                    ):
                        with self.subTest(verify_profile=vprof, stage=label):
                            self.assertEqual(_proj_tuple(snap), expected, snap)
                            self.assertIn(tid, snap["message"])
                    dispatcher.interrupt_task(task_id=tid, project_root=proj)
                    _wait_for_task_terminal(dispatcher, tid, timeout_s=10.0)

                # 3) 排队态（queued -> execution_state=accepted）查询投影
                db.create_agent_task_if_absent(
                    client_request_id="req-queued-proj",
                    task_id="job_queued_proj",
                    project_name="proj",
                    project_root=str(proj),
                    preset="fake_ok",
                    state="queued",
                    wait=True,
                )
                for mode in ("full", "compact"):
                    st_q = dispatcher.get_task_status(
                        task_id="job_queued_proj", project_root=proj, bypass_cache=True, detail=mode,
                    )
                    self.assertEqual(
                        _proj_tuple(st_q),
                        (True, "job_queued_proj", "queued", "accepted", "not_required", "skipped", False),
                        st_q,
                    )
                    self.assertIn("job_queued_proj", st_q["message"])

                # 4) 执行成功但未要求自动验收（verify_profile="" -> not_required + verify_status=skipped）
                r_noreq = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_ok",
                    prompt="no verify profile",
                    idempotency_key="proj-term-not-required",
                )
                self.assertTrue(r_noreq["ok"], r_noreq)
                done_noreq = _wait_for_task_terminal(dispatcher, r_noreq["task_id"])
                replay_noreq = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_ok",
                    prompt="no verify profile",
                    idempotency_key="proj-term-not-required",
                )
                exp_noreq = (True, r_noreq["task_id"], "succeeded", "terminal", "not_required", "skipped", True)
                self.assertEqual(_proj_tuple(done_noreq), exp_noreq, done_noreq)
                self.assertEqual(_proj_tuple(replay_noreq), exp_noreq, replay_noreq)
                self.assertEqual(done_noreq["review_bundle"]["verify_status"], "skipped")
                self.assertIn("终态不自动等于验收通过", done_noreq["message"])

                # 5) 执行成功但验收跳过（jm.is_closing=True -> skipped_closing + verify_state=skipped）
                with mock.patch.object(jm, "_closing", True):
                    r_skip = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fake_ok",
                        prompt="verify skipped closing",
                        verify_profile="unit_ok",
                        idempotency_key="proj-term-skipped-closing",
                    )
                    self.assertTrue(r_skip["ok"], r_skip)
                    done_skip = _wait_for_task_terminal(dispatcher, r_skip["task_id"])
                replay_skip = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_ok",
                    prompt="verify skipped closing",
                    verify_profile="unit_ok",
                    idempotency_key="proj-term-skipped-closing",
                )
                exp_skip = (True, r_skip["task_id"], "succeeded", "terminal", "skipped", "skipped_closing", True)
                self.assertEqual(_proj_tuple(done_skip), exp_skip, done_skip)
                self.assertEqual(_proj_tuple(replay_skip), exp_skip, replay_skip)
                self.assertEqual(done_skip["review_bundle"]["verify_status"], "skipped_closing")
                self.assertIn("终态不自动等于验收通过", done_skip["message"])

                # 6) 执行成功且验收通过（verify_profile="unit_ok" -> passed）
                r_pass = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_ok",
                    prompt="verify pass",
                    verify_profile="unit_ok",
                    idempotency_key="proj-term-passed",
                )
                self.assertTrue(r_pass["ok"], r_pass)
                done_pass = _wait_for_task_terminal(dispatcher, r_pass["task_id"])
                replay_pass = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_ok",
                    prompt="verify pass",
                    verify_profile="unit_ok",
                    idempotency_key="proj-term-passed",
                )
                exp_pass = (True, r_pass["task_id"], "succeeded", "terminal", "passed", "passed", True)
                self.assertEqual(_proj_tuple(done_pass), exp_pass, done_pass)
                self.assertEqual(_proj_tuple(replay_pass), exp_pass, replay_pass)
                self.assertEqual(done_pass["review_bundle"]["verify_status"], "passed")

                # 7) 执行成功但验收失败（verify_profile="unit_fail" -> verify_failed + failed）
                r_fail = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_ok",
                    prompt="verify fail",
                    verify_profile="unit_fail",
                    idempotency_key="proj-term-failed",
                )
                self.assertTrue(r_fail["ok"], r_fail)
                done_fail = _wait_for_task_terminal(dispatcher, r_fail["task_id"])
                replay_fail = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_ok",
                    prompt="verify fail",
                    verify_profile="unit_fail",
                    idempotency_key="proj-term-failed",
                )
                exp_fail = (True, r_fail["task_id"], "verify_failed", "terminal", "failed", "failed", True)
                self.assertEqual(_proj_tuple(done_fail), exp_fail, done_fail)
                self.assertEqual(_proj_tuple(replay_fail), exp_fail, replay_fail)
                self.assertEqual(done_fail["review_bundle"]["verify_status"], "failed")
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()


class TestTaskWorkflowAndUsageSpeedEngine(unittest.TestCase):
    """覆盖 get_task_workflow：完整日志解析、subagent、codex/claude JSONL、Usage & Speed 指标与缓存。"""

    def test_get_task_workflow_agy_subagent_usage_speed_and_cache(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            data_dir = base / "data"
            data_dir.mkdir()
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=repo.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                enable_dispatch=True,
            )
            db = StateDB(data_dir=data_dir)
            jm = JobManager(data_dir, state_db=db, channel_id="gemini")
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
            try:
                tid = "job_wf_agy_001"
                dispatcher._save_task_if_absent({
                    "client_request_id": "req_wf_agy_001",
                    "task_id": tid,
                    "channel": "gemini",
                    "source": "mcp",
                    "project_name": "gemini-gateway",
                    "project_root": str(repo.resolve()),
                    "preset": "agy",
                    "state": "succeeded",
                    "created_at": 1000.0,
                    "finished_at": 1020.0,
                })
                job_dir = jm.jobs_dir / tid
                job_dir.mkdir(parents=True, exist_ok=True)
                # 构造 >256KB 的 agy stream-json 日志，确保 init 不会被截尾切掉，且包含 subagent 与多步 usage
                huge_padding = "A" * 300_000
                events = [
                    {
                        "event": "init",
                        "timestamp": 1000.0,
                        "init": {"model": "claude-sonnet-4-6", "permission_mode": "dangerously-skip"},
                    },
                    {
                        "event": "step_update",
                        "timestamp": 1001.0,
                        "step_update": {
                            "step_index": 1,
                            "step_type": "tool",
                            "tool_name": "read_file",
                            "state": "DONE",
                            "duration_s": 0.4,
                            "tool_info": {
                                "parameters": {"rel_path": "server.py"},
                                "output": huge_padding,
                            },
                        },
                    },
                    {
                        "event": "step_update",
                        "timestamp": 1002.0,
                        "step_update": {
                            "step_index": 2,
                            "step_type": "subagent",
                            "state": "DONE",
                            "duration_s": 5.0,
                            "subagent_info": {
                                "subagents": [
                                    {"id": "sa_1", "name": "Track1", "state": "DONE", "task": "audit UI"},
                                    {"id": "sa_2", "name": "Track2", "state": "DONE", "task": "audit backend"},
                                ]
                            },
                        },
                    },
                    # 步 3：耗时 0.2s < MIN_SPEED_DURATION_SECONDS(0.5)，不应计入 tps/tps_series
                    {
                        "event": "step_update",
                        "timestamp": 1007.0,
                        "step_update": {
                            "step_index": 3,
                            "step_type": "agent_response",
                            "state": "DONE",
                            "text_delta": "short ack",
                            "duration_s": 0.2,
                            "usage": {"input_tokens": 1000, "cache_read_tokens": 800, "output_tokens": 10},
                        },
                    },
                    # 步 4：耗时 1.0s >= 0.5，但 output=30 < MIN_MEAN_OUTPUT_TOKENS(50)，计入 tps_series 但不计入 avg_tps
                    {
                        "event": "step_update",
                        "timestamp": 1008.0,
                        "step_update": {
                            "step_index": 4,
                            "step_type": "agent_response",
                            "state": "DONE",
                            "text_delta": "brief reply",
                            "duration_s": 1.0,
                            "ttft_s": 0.2,
                            "usage": {"input_tokens": 2000, "cache_read_tokens": 1000, "output_tokens": 30},
                        },
                    },
                    # 步 5：耗时 2.5s，ttft=0.5s -> 有效生成 2.0s，output=160 + thinking=40 = 200 -> tps=100.0，计入 avg_tps
                    {
                        "event": "step_update",
                        "timestamp": 1010.0,
                        "step_update": {
                            "step_index": 5,
                            "step_type": "agent_response",
                            "state": "DONE",
                            "text_delta": "detailed answer",
                            "duration_s": 2.5,
                            "ttft_s": 0.5,
                            "usage": {
                                "input_tokens": 4000,
                                "cache_read_tokens": 3000,
                                "output_tokens": 160,
                                "thinking_tokens": 40,
                            },
                        },
                    },
                    {
                        "event": "result",
                        "timestamp": 1020.0,
                        "result": {"status": "SUCCESS", "finished_reason": "stop"},
                    },
                ]
                (job_dir / "output.log").write_text(
                    "\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n",
                    encoding="utf-8",
                )

                wf = dispatcher.get_task_workflow(tid)
                self.assertTrue(wf["ok"])
                self.assertTrue(wf["is_stream_json"])
                self.assertEqual(wf["model"], "claude-sonnet-4-6")
                self.assertEqual(wf["live_activity"]["phase"], "done")

                # init 步骤绝不能被 >256KB 大日志截断
                kinds = [s["kind"] for s in wf["steps"]]
                self.assertEqual(kinds[0], "init")
                self.assertIn("subagent", kinds)
                sub_step = next(s for s in wf["steps"] if s["kind"] == "subagent")
                self.assertEqual(len(sub_step["subagents"]), 2)
                tool_step = next(s for s in wf["steps"] if s["kind"] == "tool")
                # 单步超大 output 必须被截断防响应爆炸
                self.assertLess(len(tool_step["output"]), 4200)

                m = wf["metrics"]
                self.assertEqual(m["tps"], 100.0)
                self.assertEqual(m["tps_reason"], "ok")
                self.assertEqual(m["avg_tps"], 100.0)
                self.assertEqual(m["avg_tps_samples"], 1)
                self.assertEqual(m["tps_series"], [37.5, 100.0])
                self.assertEqual(m["ttft_s"], 0.5)
                self.assertEqual(m["avg_ttft_s"], 0.35)
                self.assertEqual(m["cache_hit_pct"], 75.0)
                # session cache hit: (800 + 1000 + 3000) / (1000 + 2000 + 4000) = 4800 / 7000 = 68.6%
                self.assertEqual(m["session_cache_hit_pct"], 68.6)
                self.assertTrue(m["cost_known"])
                self.assertIsNotNone(m["session_cost_usd"])
                self.assertGreater(m["session_cost_usd"], 0.0)
                self.assertEqual(m["subagent_count"], 2)
                self.assertEqual(m["tool_count"], 1)
                self.assertEqual(m["tool_error_count"], 0)
                self.assertEqual(m["duration_s"], 20.0)

                # 二次调用命中内存缓存，不应重新调用 _parse_task_workflow_log
                import agent_dispatch as _ad_mod
                with mock.patch.object(_ad_mod, "_parse_task_workflow_log") as spy_parse:
                    wf2 = dispatcher.get_task_workflow(tid)
                    spy_parse.assert_not_called()
                    self.assertEqual(wf2["metrics"]["tps"], 100.0)
            finally:
                jm.close()
                db.close()

    def test_get_task_workflow_codex_claude_and_unknown_model(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            data_dir = base / "data"
            data_dir.mkdir()
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=repo.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                enable_dispatch=True,
            )
            db = StateDB(data_dir=data_dir)
            jm = JobManager(data_dir, state_db=db, channel_id="gemini")
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
            try:
                # 1) Codex JSONL + 未知模型单价
                tid_codex = "job_wf_codex_001"
                dispatcher._save_task_if_absent({
                    "client_request_id": "req_wf_codex_001",
                    "task_id": tid_codex,
                    "channel": "gemini",
                    "source": "mcp",
                    "project_name": "demo",
                    "project_root": str(repo.resolve()),
                    "preset": "codex",
                    "state": "succeeded",
                    "created_at": 2000.0,
                    "finished_at": 2005.0,
                })
                cdir = jm.jobs_dir / tid_codex
                cdir.mkdir(parents=True, exist_ok=True)
                codex_events = [
                    {"type": "thread.started", "timestamp": 2000.0, "thread_id": "th_1", "model": "custom-unknown-99b"},
                    {"type": "turn.started", "timestamp": 2000.5},
                    {
                        "type": "item.completed",
                        "timestamp": 2002.0,
                        "item": {
                            "id": "cmd_1",
                            "type": "command_execution",
                            "command": "pytest -q",
                            "aggregated_output": "1 failed",
                            "exit_code": 1,
                            "status": "completed",
                        },
                    },
                    {
                        "type": "item.completed",
                        "timestamp": 2004.5,
                        "item": {"id": "msg_1", "type": "agent_message", "text": "done fixing", "status": "completed"},
                    },
                    {
                        "type": "turn.completed",
                        "timestamp": 2004.5,
                        "usage": {"input_tokens": 1000, "cached_input_tokens": 500, "output_tokens": 200},
                    },
                ]
                (cdir / "output.log").write_text(
                    "\n".join(json.dumps(e) for e in codex_events) + "\n",
                    encoding="utf-8",
                )
                wf_c = dispatcher.get_task_workflow(tid_codex)
                self.assertTrue(wf_c["ok"])
                self.assertTrue(wf_c["is_stream_json"])
                self.assertEqual(wf_c["metrics"]["tool_count"], 1)
                self.assertEqual(wf_c["metrics"]["tool_error_count"], 1)
                self.assertEqual(wf_c["metrics"]["cache_hit_pct"], 50.0)
                self.assertEqual(wf_c["metrics"]["tps"], 50.0)  # 200 / (2004.5 - 2000.5) = 50.0
                self.assertFalse(wf_c["metrics"]["cost_known"])
                self.assertIsNone(wf_c["metrics"]["session_cost_usd"])

                # 2) Claude / Qoder stream-json（system / assistant / user / result）
                tid_claude = "job_wf_claude_001"
                dispatcher._save_task_if_absent({
                    "client_request_id": "req_wf_claude_001",
                    "task_id": tid_claude,
                    "channel": "gemini",
                    "source": "mcp",
                    "project_name": "demo",
                    "project_root": str(repo.resolve()),
                    "preset": "claude",
                    "state": "succeeded",
                    "created_at": 3000.0,
                    "finished_at": 3004.0,
                })
                cldir = jm.jobs_dir / tid_claude
                cldir.mkdir(parents=True, exist_ok=True)
                claude_events = [
                    {"type": "system", "subtype": "init", "model": "claude-opus-4-6", "timestamp": 3000.0},
                    {
                        "type": "assistant",
                        "timestamp": 3001.0,
                        "message": {
                            "model": "claude-opus-4-6",
                            "content": [
                                {"type": "thinking", "thinking": "plan"},
                                {"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": "ls"}},
                            ],
                            "usage": {"input_tokens": 200, "cache_read_input_tokens": 800, "output_tokens": 120},
                        },
                    },
                    {
                        "type": "user",
                        "timestamp": 3002.0,
                        "message": {
                            "content": [
                                {"type": "tool_result", "tool_use_id": "tu_1", "content": "ok.py", "is_error": False}
                            ]
                        },
                    },
                    {"type": "result", "subtype": "success", "total_cost_usd": 0.0123, "duration_ms": 4000, "timestamp": 3004.0},
                ]
                (cldir / "output.log").write_text(
                    "\n".join(json.dumps(e) for e in claude_events) + "\n",
                    encoding="utf-8",
                )
                wf_cl = dispatcher.get_task_workflow(tid_claude)
                self.assertTrue(wf_cl["ok"])
                self.assertEqual(wf_cl["metrics"]["tool_count"], 1)
                self.assertEqual(wf_cl["metrics"]["tool_error_count"], 0)
                self.assertEqual(wf_cl["metrics"]["session_cache_hit_pct"], 80.0)
                self.assertTrue(wf_cl["metrics"]["cost_known"])
                self.assertEqual(wf_cl["metrics"]["session_cost_usd"], 0.0123)
            finally:
                jm.close()
                db.close()

    def test_resolve_startup_idle_unlimited_timeout_zero_uses_1800_cap(self) -> None:
        """非流式 CLI 在 timeout_s=0（无硬时长上限）时不应倒退回 300s，应使用 1800s 上限或 preset 覆盖。"""
        plain_argv = ["qodercli", "-p", "hello"]
        stream_argv = ["claude", "--output-format", "stream-json"]
        self.assertEqual(_NON_STREAM_STARTUP_IDLE_CAP_S, 1800.0)
        self.assertEqual(_resolve_startup_idle_s(plain_argv, {}, 0), 1800.0)
        self.assertEqual(_resolve_startup_idle_s(plain_argv, {}, -1), 1800.0)
        self.assertEqual(_resolve_startup_idle_s(plain_argv, {"startup_idle_s": 900}, 0), 900.0)
        self.assertEqual(_resolve_startup_idle_s(stream_argv, {}, 0), 120.0)

    def test_attach_state_db_skips_mark_orphans_when_pending_dir_scan_fails(self) -> None:
        """P1-3: 启动扫描 pending_terminal 目录抛 OSError 时跳过 mark_orphans_on_boot，目录缺失/为空则正常执行。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "data"
            data_dir.mkdir()
            cfg = GatewayConfig(
                project_root=root.resolve(),
                data_dir=data_dir,
                public_base_url="http://127.0.0.1:8787",
                login_password="pw",
            )
            jm = JobManager(data_dir)
            try:
                dispatcher = AgentDispatcher(cfg, jm)
                pending_dir = data_dir / "state.db.pending_terminal"

                class _FakeStateDB:
                    def __init__(self, path: Path) -> None:
                        self.db_path = path
                        self.orphan_calls = 0

                    def mark_orphans_on_boot(self, *args, **kwargs) -> int:
                        self.orphan_calls += 1
                        return 0

                # 1) 目录不存在 -> 正常执行 mark_orphans_on_boot
                fake_db = _FakeStateDB(data_dir / "state.db")
                dispatcher.attach_state_db(fake_db)
                self.assertEqual(fake_db.orphan_calls, 1)

                # 2) 目录存在且为空 -> 正常执行 mark_orphans_on_boot
                pending_dir.mkdir()
                fake_db2 = _FakeStateDB(data_dir / "state.db")
                dispatcher.attach_state_db(fake_db2)
                self.assertEqual(fake_db2.orphan_calls, 1)

                # 3) glob 抛 OSError -> 跳过 mark_orphans_on_boot
                fake_db3 = _FakeStateDB(data_dir / "state.db")
                orig_glob = Path.glob

                def _fail_glob(self_path: Path, pattern: str):
                    if self_path == pending_dir:
                        raise OSError("enumeration denied")
                    return orig_glob(self_path, pattern)

                with mock.patch.object(Path, "glob", new=_fail_glob):
                    dispatcher.attach_state_db(fake_db3)
                self.assertEqual(fake_db3.orphan_calls, 0)

                # 4) stat 抛 PermissionError -> 跳过 mark_orphans_on_boot
                fake_db4 = _FakeStateDB(data_dir / "state.db")
                orig_stat = Path.stat

                def _fail_stat(self_path: Path, *args, **kwargs):
                    if self_path == pending_dir:
                        raise PermissionError("access denied")
                    return orig_stat(self_path, *args, **kwargs)

                with mock.patch.object(Path, "stat", new=_fail_stat):
                    dispatcher.attach_state_db(fake_db4)
                self.assertEqual(fake_db4.orphan_calls, 0)
            finally:
                jm.close()

    def test_review_state_exit_zero_with_is_error_or_nested_agy_timeout(self) -> None:
        """P1-4: exit_code=0 但结果 JSON 含 is_error=true 或 AGY 嵌套超时时，不得先判 succeeded 再被覆盖为越界。"""
        from agent_monitor import AgentStreamMonitor, detect_agy_zero_exit_timeout

        # 1) cbx 401 以 exit_code=0 退出（is_error=true）
        cbx_mon = AgentStreamMonitor(fatal_grace_s=3.0, start_mono=0.0)
        cbx_line = json.dumps({
            "type": "result",
            "subtype": "error_during_execution",
            "is_error": True,
            "result": "API Error: 401 Unauthorized",
        })
        cbx_mon.feed_bytes((cbx_line + "\n").encode("utf-8"), now_mono=1.0)
        self.assertEqual(cbx_mon.pending_fatal_reason, "fatal_cli_error")
        state, code = AgentDispatcher._review_state(
            {"state": "completed", "exit_code": 0}, "", cbx_mon, False,
        )
        self.assertEqual((state, code), ("failed", "FATAL_CLI_ERROR"))

        # 2) AGY 嵌套超时错误（status=ERROR + finished_reason=print_timeout + dict error）
        agy_mon = AgentStreamMonitor(fatal_grace_s=3.0, start_mono=0.0)
        agy_line = json.dumps({
            "event": "result",
            "result": {
                "status": "ERROR",
                "finished_reason": "print_timeout",
                "error": {"code": "DEADLINE_EXCEEDED", "message": "context deadline exceeded"},
            },
        })
        agy_mon.feed_bytes((agy_line + "\n").encode("utf-8"), now_mono=1.0)
        self.assertEqual(agy_mon.pending_fatal_reason, "timeout")
        self.assertTrue(detect_agy_zero_exit_timeout(agy_line))
        self.assertEqual(
            AgentDispatcher._review_state({"state": "completed", "exit_code": 0}, "", agy_mon, True),
            ("timed_out", "AGY_PRINT_TIMEOUT"),
        )
        self.assertEqual(
            AgentDispatcher._review_state({"state": "completed", "exit_code": 0}, "", agy_mon, False),
            ("timed_out", "TIMEOUT"),
        )

if __name__ == "__main__":
    unittest.main()
