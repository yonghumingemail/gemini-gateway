# === FILE: tests/test_wave1_dispatch_v2.py ===
"""Wave 1 (W1.1 - W1.4) 回归单测：配置上限、终态/写域/红线门禁、指纹增量对账、长挂起内核与载荷瘦身。"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent_dispatch import (
    AgentDispatcher,
    _TERMINAL_TASK_STATES,
    _check_scope_and_redlines,
    _capture_dispatch_git_baseline,
    _collect_git_diff_summary,
    _extract_structured_summary,
    _truncate_diff_stat,
    validate_allowed_write_files,
)
from config import GatewayConfig, load_config
from exec_runner import build_agent_env
from jobs import JobManager
from server import build_app
from tests.helpers.node_vm_harness import run_esm_vm
from v3_state.db import StateDB, _AGENT_TASK_TERMINAL_STATES
from verify_runner import add_project_profile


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


def _git_commit_all(repo_dir: Path, msg: str) -> None:
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", msg], cwd=str(repo_dir), check=True, env=env)


class TestWave1ConfigAndCss(unittest.TestCase):
    def test_w1_1_poll_wait_max_s_default_and_cap(self) -> None:
        cfg = GatewayConfig()
        self.assertEqual(cfg.poll_wait_max_s, 30)
        self.assertEqual(cfg.sync_wait_s, 12)
        with patch.dict(
            os.environ,
            {
                "GATEWAY_POLL_WAIT_MAX_S": "99",
                "GATEWAY_SYNC_WAIT_S": "99",
            },
            clear=False,
        ):
            loaded = load_config([])
            self.assertEqual(loaded.poll_wait_max_s, 30)
            self.assertEqual(loaded.sync_wait_s, 20)

    def test_w1_2_terminal_states_and_css_badges(self) -> None:
        self.assertIn("verify_failed", _AGENT_TASK_TERMINAL_STATES)
        self.assertIn("scope_violation", _AGENT_TASK_TERMINAL_STATES)
        self.assertIn("verify_failed", _TERMINAL_TASK_STATES)
        self.assertIn("scope_violation", _TERMINAL_TASK_STATES)
        v2 = ROOT / "admin_static" / "v2"
        self.assertIn('href="/admin/static/v2/styles/components.css"', (v2 / "index.html").read_text(encoding="utf-8"))
        css = (v2 / "styles" / "components.css").read_text(encoding="utf-8")
        for tone in ("danger", "warn"):
            self.assertRegex(css, rf"\.gw-pill--{tone}\s*\{{")
        run_esm_vm(
            """
            import { createTaskList } from "./features/tasks/task_list.js";
            const env = globalThis.__ESM_ENV__, assert = globalThis.__ESM_ASSERT__;
            const list = createTaskList();
            env.body.appendChild(list.el);
            await list.load();
            const badge = id => env.getByTestId(`task-item-${id}`).querySelector(".gw-pill");
            assert.ok(badge("v").classList.contains("gw-pill--danger"));
            assert.strictEqual(badge("v").textContent, "验收失败");
            assert.ok(badge("s").classList.contains("gw-pill--warn"));
            assert.strictEqual(badge("s").textContent, "越界");
            list.destroy();
            env.assertNoLeaks();
            """,
            base_dir=v2, test_as_module=True,
            env_options={"fetchRoutes": {"/admin/api/tasks?channel=gemini&limit=50&include_bundle=0": {
                "status": 200, "body": {"ok": True, "tasks": [
                    {"task_id": "v", "state": "verify_failed"},
                    {"task_id": "s", "state": "scope_violation"},
                ]},
            }}},
        )


class TestWave1ScopeRedlinesAndGit(unittest.TestCase):
    def test_w1_2_trailing_slash_dir_scope_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj = Path(td) / "proj"
            proj.mkdir()
            (proj / "src").mkdir()
            cleaned, err = validate_allowed_write_files(proj, ["src/", "docs\\sub\\", "app.py"])
            self.assertIsNone(err)
            self.assertEqual(cleaned, ["src/", "docs/sub/", "app.py"])

            # Still rejects root with trailing slash
            _, root_err = validate_allowed_write_files(proj, ["./"])
            self.assertIsNotNone(root_err)

            violations, redlines = _check_scope_and_redlines(
                proj,
                [
                    "src/main.py",
                    "src/nested/util.py",
                    "docs/sub/guide.md",
                    "app.py",
                    ".smart-orchestration/run1/state.json",
                    "runs/r1/handoff.md",
                    "other/bad.py",
                    ".env",
                    ".git/hooks/pre-commit",
                ],
                cleaned,
            )
            self.assertEqual(violations, ["other/bad.py", ".env", ".git/hooks/pre-commit"])
            self.assertIn(".env", redlines)
            self.assertIn(".git/hooks/pre-commit", redlines)

    def test_w1_3_pre_dirty_fingerprints_and_caps(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj = Path(td) / "repo"
            proj.mkdir()
            _init_git_repo(proj)

            # Pre-existing dirty files
            (proj / "untouched_dirty.txt").write_text("before\n", encoding="utf-8")
            (proj / "modified_dirty.txt").write_text("v1\n", encoding="utf-8")
            (proj / "committed_dirty.txt").write_text("commit_me\n", encoding="utf-8")
            base_head, pre_fps, baseline_ok = _capture_dispatch_git_baseline(proj)
            self.assertTrue(baseline_ok)
            self.assertTrue(base_head)
            self.assertIn("untouched_dirty.txt", pre_fps)
            self.assertIn("modified_dirty.txt", pre_fps)
            self.assertIn("committed_dirty.txt", pre_fps)

            # Agent actions:
            # 1) modify modified_dirty.txt
            (proj / "modified_dirty.txt").write_text("v2\n", encoding="utf-8")
            # 2) create new nested untracked file (tests -uall)
            (proj / "nested" / "dir").mkdir(parents=True)
            (proj / "nested" / "dir" / "new_file.py").write_text("x = 1\n", encoding="utf-8")
            # 3) commit committed_dirty.txt
            env = dict(os.environ)
            env["GIT_AUTHOR_NAME"] = "Test"
            env["GIT_AUTHOR_EMAIL"] = "test@example.com"
            env["GIT_COMMITTER_NAME"] = "Test"
            env["GIT_COMMITTER_EMAIL"] = "test@example.com"
            subprocess.run(["git", "add", "committed_dirty.txt"], cwd=str(proj), check=True, env=env)
            subprocess.run(["git", "commit", "-q", "-m", "commit dirty"], cwd=str(proj), check=True, env=env)

            changed, _stat = _collect_git_diff_summary(
                proj, base_head, pre_dirty_fingerprints=pre_fps
            )
            self.assertNotIn("untouched_dirty.txt", changed)
            self.assertIn("modified_dirty.txt", changed)
            self.assertIn("committed_dirty.txt", changed)
            self.assertIn("nested/dir/new_file.py", changed)

    def test_w1_3_diff_stat_truncation_and_structured_summary(self) -> None:
        lines = [f"file_{i:02d}.py | 10 ++++++++++" for i in range(30)]
        lines.append(" 30 files changed, 300 insertions(+)")
        trunc = _truncate_diff_stat("\n".join(lines))
        self.assertIn("file_00.py", trunc)
        self.assertIn("file_19.py", trunc)
        self.assertNotIn("file_25.py", trunc)
        self.assertIn("30 files changed", trunc)
        self.assertLessEqual(len(trunc), 1500)

        huge = "\n".join([f"{'a' * 120}_{i}.py | 1 +" for i in range(25)])
        self.assertLessEqual(len(_truncate_diff_stat(huge)), 1500)

        log_text = (
            "starting...\n"
            '{"round": "r1", "ok": false, "exit_code": 1}\n'
            "retrying...\n"
            '{"round": "r2", "ok": true, "exit_code": 0, "digest": {"tests": "pass"}}\n'
            "trailing plain text\n"
        )
        summary = _extract_structured_summary(log_text)
        self.assertIsNotNone(summary)
        assert summary is not None
        self.assertEqual(summary["round"], "r2")
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["exit_code"], 0)
        self.assertEqual(summary["digest"]["tests"], "pass")

    def test_w1_3_build_agent_env_preserves_git_config_without_injecting_rules(self) -> None:
        existing = {
            "GIT_CONFIG_COUNT": "3",
            "GIT_CONFIG_KEY_0": "user.name",
            "GIT_CONFIG_VALUE_0": "ExistingUser",
            "GIT_CONFIG_KEY_1": "url.https://example.invalid/team/.pushInsteadOf",
            "GIT_CONFIG_VALUE_1": "https://example.invalid/legacy/",
            "GIT_CONFIG_KEY_2": "url.https://example.invalid/team/.pushInsteadOf",
            "GIT_CONFIG_VALUE_2": "https://example.invalid/other/",
        }
        for git_config in (existing, {}):
            with self.subTest(has_git_config=bool(git_config)):
                with patch.dict(
                    os.environ,
                    {**git_config, "GCM_INTERACTIVE": "always", "GATEWAY_TEST_SENTINEL": "test-only"},
                    clear=True,
                ):
                    env = build_agent_env(env_allowlist=("GATEWAY_TEST_SENTINEL",))
                self.assertEqual({k: v for k, v in env.items() if k.startswith("GIT_CONFIG_")}, git_config)
                self.assertEqual(env["GCM_INTERACTIVE"], "never")
                self.assertNotIn("GATEWAY_TEST_SENTINEL", env)


class TestWave1DispatcherAndMcp(unittest.TestCase):
    def _make_script(self, tools_dir: Path, name: str, code: str) -> Path:
        p = tools_dir / name
        p.write_text(code, encoding="utf-8")
        return p

    def test_w1_2_w1_3_scope_violation_skips_verify_and_file_arg_placeholders(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            tools_dir = base / "tools"
            for d in (proj, data_dir, tools_dir):
                d.mkdir()
            _init_git_repo(proj)
            (proj / "src").mkdir()

            # Script checks {task_id} and {project_root} args, writes out-of-scope file, prints JSON summary
            script = self._make_script(
                tools_dir,
                "agent_args.py",
                (
                    "import json, pathlib, sys\n"
                    "args = sys.argv[1:]\n"
                    "mode = args[0]\n"
                    "prompt_file, task_id, proj_root = args[1], args[2], args[3]\n"
                    "assert pathlib.Path(prompt_file).is_file(), prompt_file\n"
                    "assert task_id.startswith('job_'), task_id\n"
                    "assert pathlib.Path(proj_root).is_dir(), proj_root\n"
                    "if mode == 'oob':\n"
                    "    pathlib.Path('outside.txt').write_text('oops\\n', encoding='utf-8')\n"
                    "elif mode == 'ok':\n"
                    "    pathlib.Path('src/good.py').write_text('x = 1\\n', encoding='utf-8')\n"
                    "    pathlib.Path('.smart-orchestration').mkdir(exist_ok=True)\n"
                    "    pathlib.Path('.smart-orchestration/meta.json').write_text('{}', encoding='utf-8')\n"
                    "print(json.dumps({'round': task_id, 'ok': True, 'exit_code': 0}))\n"
                ),
            )

            # Verify profile that creates a marker file if executed
            verify_marker = base / "verify_ran.txt"
            err = add_project_profile(
                data_dir,
                proj,
                "mark_verify",
                f'{sys.executable} -c "import pathlib; pathlib.Path({str(verify_marker)!r}).write_text(\'ran\')"',
            )
            self.assertIsNone(err)

            cfg = GatewayConfig(
                project_root=proj.resolve(),
                data_dir=data_dir,
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "agent_oob": {
                        "exe": sys.executable,
                        "args": [str(script), "oob", "{prompt_file}", "{task_id}", "{project_root}"],
                        "prompt_mode": "file_arg",
                        "env_allowlist": [],
                        "timeout_s": 30,
                    },
                    "agent_ok": {
                        "exe": sys.executable,
                        "args": [str(script), "ok", "{prompt_file}", "{task_id}", "{project_root}"],
                        "prompt_mode": "file_arg",
                        "env_allowlist": [],
                        "timeout_s": 30,
                    },
                },
            )
            db = StateDB(data_dir / "state.db")
            jm = JobManager(data_dir)
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
            try:
                # 1) Out-of-scope write -> scope_violation & skip verify_profile
                r1 = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="agent_oob",
                    prompt="write outside",
                    allowed_write_files=["src/"],
                    verify_profile="mark_verify",
                )
                self.assertTrue(r1["ok"], r1)
                asyncio.run(dispatcher.wait_for_task_terminal(task_id=r1["task_id"], wait_s=10.0))
                st1 = dispatcher.get_task_status(task_id=r1["task_id"], bypass_cache=True, detail="full")
                self.assertEqual(st1["state"], "scope_violation")
                self.assertEqual(st1["error_code"], "SCOPE_VIOLATION")
                self.assertEqual(st1["review_bundle"]["verify_status"], "skipped")
                self.assertFalse(verify_marker.exists())
                self.assertIn("outside.txt", st1["review_bundle"]["scope_violations"])
                self.assertEqual(st1["review_bundle"]["structured_summary"]["round"], r1["task_id"])

                # Clean up outside.txt
                (proj / "outside.txt").unlink()

                # 2) In-scope write + exempt .smart-orchestration -> succeeded & verify runs
                r2 = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="agent_ok",
                    prompt="write inside src",
                    allowed_write_files=["src/"],
                    verify_profile="mark_verify",
                )
                self.assertTrue(r2["ok"], r2)
                asyncio.run(dispatcher.wait_for_task_terminal(task_id=r2["task_id"], wait_s=10.0))
                st2 = dispatcher.get_task_status(task_id=r2["task_id"], bypass_cache=True, detail="compact")
                self.assertEqual(st2["state"], "succeeded")
                self.assertTrue(verify_marker.exists())
                self.assertEqual(st2["review_bundle"]["scope_violations"], [])
                self.assertNotIn("log_tail", st2["review_bundle"])
                self.assertTrue(st2["review_bundle"]["log_tail_omitted"])
            finally:
                db.close()

    def test_w1_4_waiter_lost_wakeup_cancel_and_compact_heartbeat(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj_a = base / "proj_a"
            proj_b = base / "proj_b"
            proj_a.mkdir()
            proj_b.mkdir()
            cfg = GatewayConfig(project_root=proj_a.resolve(), data_dir=base / "data")
            dispatcher = AgentDispatcher(cfg, job_manager=None, state_db=None)

            # Seed running task
            dispatcher._save_task_if_absent(
                {
                    "client_request_id": "req_1",
                    "task_id": "job_1",
                    "channel": "gemini",
                    "project_name": "proj_a",
                    "project_root": str(proj_a),
                    "preset": "p",
                    "state": "running",
                    "review_bundle_json": "{}",
                    "created_at": time.time(),
                    "updated_at": time.time(),
                }
            )

            # 1) Compact running heartbeat carries unified projection fields and stays compact
            compact = dispatcher.get_task_status(task_id="job_1", detail="compact", bypass_cache=True)
            self.assertEqual(
                set(compact.keys()),
                {
                    "ok",
                    "task_id",
                    "state",
                    "execution_state",
                    "verify_state",
                    "verify_status",
                    "duration_ms",
                    "log_bytes_delta",
                    "health_status",
                    "stop_polling",
                    "message",
                },
            )
            self.assertFalse(compact["stop_polling"])
            self.assertEqual(compact["execution_state"], "running")
            raw_json = json.dumps(compact, separators=(",", ":"), ensure_ascii=False)
            self.assertLess(len(raw_json.encode("utf-8")), 420, raw_json)

            # 2) Cross-project wait_for_task_terminal returns immediately without blocking
            t0 = time.monotonic()
            asyncio.run(
                dispatcher.wait_for_task_terminal(
                    task_id="job_1", wait_s=5.0, project_root=proj_b, project_name="proj_b"
                )
            )
            self.assertLess(time.monotonic() - t0, 1.0)

            # 3) Cancel cleans up _task_waiters (0 leak)
            async def _test_cancel() -> None:
                task = asyncio.create_task(
                    dispatcher.wait_for_task_terminal(task_id="job_1", wait_s=10.0)
                )
                await asyncio.sleep(0.05)
                self.assertIn("job_1", dispatcher._task_waiters)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                self.assertNotIn("job_1", dispatcher._task_waiters)

            asyncio.run(_test_cancel())

            # 4) Background thread completion wakes waiter immediately
            async def _test_wakeup() -> float:
                def _finish_soon() -> None:
                    time.sleep(0.1)
                    dispatcher._finalize_selected(dispatcher._load_task("job_1"), state="succeeded", exit_code=0)

                th = threading.Thread(target=_finish_soon, daemon=True)
                th.start()
                start = time.monotonic()
                await dispatcher.wait_for_task_terminal(task_id="job_1", wait_s=5.0)
                elapsed = time.monotonic() - start
                th.join(timeout=2.0)
                return elapsed

            elapsed = asyncio.run(_test_wakeup())
            self.assertLess(elapsed, 2.0)
            self.assertNotIn("job_1", dispatcher._task_waiters)

    def test_w1_4_interrupt_race_and_finalize_error_fallback(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            cfg = GatewayConfig(project_root=proj.resolve(), data_dir=base / "data")
            jm = JobManager(base)
            dispatcher = AgentDispatcher(cfg, jm, state_db=None)

            # 1) M8-P1-06: kill_job 报 already_finished=True 但 DB 仍为 running 时必须落 cancelled 防永久僵尸；
            #    若 DB 已是终态（如 succeeded），则不得覆盖为 cancelled 且返回 already_finished=True
            dispatcher._save_task_if_absent(
                {
                    "client_request_id": "req_race",
                    "task_id": "job_race",
                    "channel": "gemini",
                    "project_name": "proj",
                    "project_root": str(proj),
                    "preset": "p",
                    "state": "running",
                    "review_bundle_json": "{}",
                    "created_at": time.time(),
                    "updated_at": time.time(),
                }
            )
            with patch.object(jm, "kill_job", return_value={"ok": True, "already_finished": True}):
                res = dispatcher.interrupt_task(task_id="job_race", project_root=proj)
                self.assertTrue(res["ok"])
                self.assertEqual(res["state"], "cancelled")
                row = dispatcher._load_task("job_race")
                assert row is not None
                self.assertEqual(row["state"], "cancelled")

            dispatcher._save_task_if_absent(
                {
                    "client_request_id": "req_done",
                    "task_id": "job_done",
                    "channel": "gemini",
                    "project_name": "proj",
                    "project_root": str(proj),
                    "preset": "p",
                    "state": "succeeded",
                    "review_bundle_json": "{}",
                    "created_at": time.time(),
                    "updated_at": time.time(),
                }
            )
            with patch.object(jm, "kill_job", return_value={"ok": True, "already_finished": True}):
                res_done = dispatcher.interrupt_task(task_id="job_done", project_root=proj)
                self.assertTrue(res_done["ok"])
                self.assertTrue(res_done["already_finished"])
                self.assertEqual(res_done["state"], "succeeded")

            # 2) _finalize_task_review_bundle exception writes FINALIZE_ERROR and notifies waiters
            dispatcher._save_task_if_absent(
                {
                    "client_request_id": "req_err",
                    "task_id": "job_err",
                    "channel": "gemini",
                    "project_name": "proj",
                    "project_root": str(proj),
                    "preset": "p",
                    "state": "running",
                    "review_bundle_json": "{}",
                    "created_at": time.time(),
                    "updated_at": time.time(),
                }
            )
            with patch("agent_dispatch._collect_git_diff_summary", side_effect=RuntimeError("boom")):
                dispatcher._finalize_task_review_bundle(
                    task_id="job_err",
                    job_manager=jm,
                    data_dir=base / "data",
                    project_root=proj,
                    base_head="",
                    verify_profile="",
                    meta={"state": "completed", "exit_code": 0},
                )
            st = dispatcher.get_task_status(task_id="job_err", bypass_cache=True)
            self.assertEqual(st["state"], "failed")
            self.assertEqual(st["error_code"], "FINALIZE_ERROR")

    def test_w1_4_mcp_schema_no_ref_and_sync_wait_and_long_poll(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            tools_dir = base / "tools"
            for d in (proj, data_dir, tools_dir):
                d.mkdir()
            _init_git_repo(proj)

            fast_script = self._make_script(
                tools_dir,
                "fast.py",
                "import pathlib; pathlib.Path('fast.txt').write_text('ok\\n', encoding='utf-8'); print('DONE')\n",
            )
            sleep_script = self._make_script(
                tools_dir,
                "slow.py",
                "import time; time.sleep(3)\n",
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
                    "fast": {"exe": sys.executable, "args": [str(fast_script)], "prompt_mode": "stdin", "timeout_s": 30},
                    "slow": {"exe": sys.executable, "args": [str(sleep_script)], "prompt_mode": "stdin", "timeout_s": 30},
                },
            )
            db = StateDB(data_dir / "state.db")
            jm = JobManager(data_dir)
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
            try:
                app = build_app(
                    cfg,
                    projects_file=data_dir / "projects.json",
                    shared_state_db=db,
                    shared_agent_dispatcher=dispatcher,
                )
                mcp = app.state.mcp

                async def _run_checks() -> None:
                    tools = await mcp.list_tools()
                    by_name = {t.name: t for t in tools}
                    self.assertIn("get_task_status", by_name)
                    self.assertIn("dispatch_task", by_name)
                    # Verify no $ref in get_task_status or dispatch_task schemas
                    for name in ("get_task_status", "dispatch_task"):
                        schema_str = json.dumps(by_name[name].inputSchema)
                        self.assertNotIn("$ref", schema_str, f"{name} schema must not contain $ref")

                    # Test dispatch_task with sync_wait_s > 0
                    res_blocks = await mcp.call_tool(
                        "dispatch_task",
                        {"preset": "fast", "prompt": "go", "sync_wait_s": 10},
                    )
                    payload = json.loads(res_blocks[0][0].text if isinstance(res_blocks, tuple) else res_blocks[0].text)
                    self.assertEqual(payload["state"], "succeeded")
                    self.assertTrue(payload["review_bundle"]["log_tail_omitted"])

                    # Test get_task_status with wait_s > 0 bypasses cache and returns stop_polling=False when running
                    r_slow_blocks = await mcp.call_tool(
                        "dispatch_task",
                        {"preset": "slow", "prompt": "sleep"},
                    )
                    r_slow = json.loads(
                        r_slow_blocks[0][0].text if isinstance(r_slow_blocks, tuple) else r_slow_blocks[0].text
                    )
                    stid = r_slow["task_id"]
                    st_blocks = await mcp.call_tool(
                        "get_task_status",
                        {"task_id": stid, "wait_s": 1, "detail": "compact"},
                    )
                    st_payload = json.loads(
                        st_blocks[0][0].text if isinstance(st_blocks, tuple) else st_blocks[0].text
                    )
                    self.assertEqual(st_payload["state"], "running")
                    self.assertFalse(st_payload["stop_polling"])
                    self.assertNotIn(stid, dispatcher._status_cache)

                    # Clean up slow task
                    dispatcher.interrupt_task(task_id=stid, project_root=proj)

                asyncio.run(_run_checks())
            finally:
                db.close()


class TestWave2DispatchFixes(unittest.TestCase):
    def _make_script(self, tools_dir: Path, name: str, code: str) -> Path:
        p = tools_dir / name
        p.write_text(code, encoding="utf-8")
        return p

    def test_m3_pre_dirty_reverted_clean_and_untracked_deleted_reported(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "repo"
            data_dir = base / "data"
            tools_dir = base / "tools"
            for d in (proj, data_dir, tools_dir):
                d.mkdir()
            _init_git_repo(proj)

            # Prepare tracked file + pre-existing dirty edit, pre-existing untracked file, and untouched dirty file
            (proj / "tracked.txt").write_text("clean_v0\n", encoding="utf-8")
            _git_commit_all(proj, "add tracked")
            (proj / "tracked.txt").write_text("pre_dirty_v1\n", encoding="utf-8")
            (proj / "untracked_gone.txt").write_text("temp_before\n", encoding="utf-8")
            (proj / "untouched_dirty.txt").write_text("stay_dirty\n", encoding="utf-8")

            base_head, pre_fps, baseline_ok = _capture_dispatch_git_baseline(proj)
            self.assertTrue(baseline_ok)
            self.assertIn("tracked.txt", pre_fps)
            self.assertIn("untracked_gone.txt", pre_fps)
            self.assertIn("untouched_dirty.txt", pre_fps)

            # Revert tracked.txt back to HEAD clean content and delete untracked_gone.txt
            (proj / "tracked.txt").write_text("clean_v0\n", encoding="utf-8")
            (proj / "untracked_gone.txt").unlink()

            changed, stat = _collect_git_diff_summary(
                proj, base_head, pre_dirty_fingerprints=pre_fps
            )
            self.assertIn("tracked.txt", changed)
            self.assertIn("untracked_gone.txt", changed)
            self.assertNotIn("untouched_dirty.txt", changed)
            self.assertTrue(stat)

            # Restore pre-dirty state and verify end-to-end dispatch review_bundle catches both
            (proj / "tracked.txt").write_text("pre_dirty_v1\n", encoding="utf-8")
            (proj / "untracked_gone.txt").write_text("temp_before\n", encoding="utf-8")
            script = self._make_script(
                tools_dir,
                "revert_and_delete.py",
                (
                    "import pathlib\n"
                    "pathlib.Path('tracked.txt').write_text('clean_v0\\n', encoding='utf-8')\n"
                    "pathlib.Path('untracked_gone.txt').unlink()\n"
                    "print('done')\n"
                ),
            )
            cfg = GatewayConfig(
                project_root=proj.resolve(),
                data_dir=data_dir,
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "cleaner": {
                        "exe": sys.executable,
                        "args": [str(script)],
                        "prompt_mode": "stdin",
                        "timeout_s": 30,
                    }
                },
            )
            db = StateDB(data_dir / "state.db")
            jm = JobManager(data_dir)
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
            try:
                res = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="repo",
                    preset="cleaner",
                    prompt="revert and delete",
                )
                self.assertTrue(res["ok"], res)
                asyncio.run(dispatcher.wait_for_task_terminal(task_id=res["task_id"], wait_s=10.0))
                st = dispatcher.get_task_status(task_id=res["task_id"], bypass_cache=True, detail="full")
                self.assertEqual(st["state"], "succeeded")
                bundle_changed = st["review_bundle"]["changed_files"]
                self.assertIn("tracked.txt", bundle_changed)
                self.assertIn("untracked_gone.txt", bundle_changed)
                self.assertNotIn("untouched_dirty.txt", bundle_changed)
            finally:
                db.close()

    def test_m4_cancel_before_spawn_skips_process_launch(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            tools_dir = base / "tools"
            for d in (proj, data_dir, tools_dir):
                d.mkdir()
            _init_git_repo(proj)
            marker = base / "should_not_run.txt"
            script = self._make_script(
                tools_dir,
                "noop.py",
                f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran', encoding='utf-8')\n",
            )
            cfg = GatewayConfig(
                project_root=proj.resolve(),
                data_dir=data_dir,
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "p": {"exe": sys.executable, "args": [str(script)], "prompt_mode": "stdin", "timeout_s": 30}
                },
            )
            db = StateDB(data_dir / "state.db")
            jm = JobManager(data_dir)
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")

            entered_baseline = threading.Event()
            release_baseline = threading.Event()
            orig_baseline = _capture_dispatch_git_baseline

            def _blocking_baseline(root: Path):
                entered_baseline.set()
                release_baseline.wait(timeout=5.0)
                return orig_baseline(root)

            dispatch_out: dict[str, object] = {}
            try:
                with patch("agent_dispatch._capture_dispatch_git_baseline", side_effect=_blocking_baseline), \
                     patch.object(jm, "start_job", wraps=jm.start_job) as spy_start:
                    th = threading.Thread(
                        target=lambda: dispatch_out.update(
                            dispatcher.dispatch_task(
                                project_root=proj, project_name="proj", preset="p", prompt="pre-spawn cancel"
                            )
                        ),
                        daemon=True,
                    )
                    th.start()
                    self.assertTrue(entered_baseline.wait(timeout=5.0))
                    # Find queued task_id
                    tasks = dispatcher.list_tasks(limit=5, strip_paths=True)
                    self.assertEqual(len(tasks), 1)
                    tid = tasks[0]["task_id"]
                    self.assertEqual(tasks[0]["state"], "queued")

                    cancel_res = dispatcher.interrupt_task(task_id=tid, project_root=proj)
                    self.assertTrue(cancel_res["ok"], cancel_res)
                    self.assertEqual(cancel_res["state"], "cancelled")
                    self.assertTrue(cancel_res.get("cancel_requested"))

                    release_baseline.set()
                    th.join(timeout=5.0)
                    self.assertFalse(th.is_alive())
                    self.assertEqual(spy_start.call_count, 0)
                    self.assertEqual(dispatch_out.get("state"), "cancelled")
                    self.assertFalse(marker.exists())
            finally:
                db.close()

    def test_m4_cancel_during_spawn_waits_for_registration_then_kills(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            tools_dir = base / "tools"
            for d in (proj, data_dir, tools_dir):
                d.mkdir()
            _init_git_repo(proj)
            script = self._make_script(tools_dir, "sleep_long.py", "import time; time.sleep(30)\n")
            cfg = GatewayConfig(
                project_root=proj.resolve(),
                data_dir=data_dir,
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "slow": {"exe": sys.executable, "args": [str(script)], "prompt_mode": "stdin", "timeout_s": 30}
                },
            )
            db = StateDB(data_dir / "state.db")
            jm = JobManager(data_dir)
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")

            entered_start = threading.Event()
            release_start = threading.Event()
            orig_start_job = jm.start_job

            def _blocking_start_job(*args, **kwargs):
                entered_start.set()
                release_start.wait(timeout=5.0)
                return orig_start_job(*args, **kwargs)

            dispatch_out: dict[str, object] = {}
            try:
                with patch.object(jm, "start_job", side_effect=_blocking_start_job):
                    th = threading.Thread(
                        target=lambda: dispatch_out.update(
                            dispatcher.dispatch_task(
                                project_root=proj, project_name="proj", preset="slow", prompt="during-spawn cancel"
                            )
                        ),
                        daemon=True,
                    )
                    th.start()
                    self.assertTrue(entered_start.wait(timeout=5.0))
                    tasks = dispatcher.list_tasks(limit=5, strip_paths=True)
                    tid = tasks[0]["task_id"]

                    # Cancel while start_job is still creating the process: must NOT prematurely mark cancelled
                    cancel_res = dispatcher.interrupt_task(task_id=tid, project_root=proj)
                    self.assertTrue(cancel_res["ok"], cancel_res)
                    self.assertTrue(cancel_res.get("cancel_requested"))
                    self.assertNotEqual(cancel_res["state"], "cancelled")
                    self.assertFalse(cancel_res["stop_polling"])
                    mid_status = dispatcher.get_task_status(task_id=tid, bypass_cache=True)
                    self.assertEqual(mid_status["state"], "running")
                    self.assertTrue(mid_status.get("cancel_requested"))

                    # Release start_job -> dispatcher must immediately kill the newly registered process & mark cancelled
                    release_start.set()
                    th.join(timeout=10.0)
                    self.assertFalse(th.is_alive())
                    self.assertEqual(dispatch_out.get("state"), "cancelled")
                    final_status = dispatcher.get_task_status(task_id=tid, bypass_cache=True)
                    self.assertEqual(final_status["state"], "cancelled")
                    self.assertEqual(final_status["error_code"], "CANCELLED_BY_USER")
            finally:
                db.close()

    def test_m4_cancel_during_verify_defers_until_finalize_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            tools_dir = base / "tools"
            for d in (proj, data_dir, tools_dir):
                d.mkdir()
            _init_git_repo(proj)
            (proj / "src").mkdir()
            script = self._make_script(
                tools_dir,
                "quick_edit.py",
                "import pathlib; pathlib.Path('src/a.py').write_text('x = 1\\n', encoding='utf-8'); print('ok')\n",
            )
            err = add_project_profile(data_dir, proj, "check_ok", f'{sys.executable} -c "print(1)"')
            self.assertIsNone(err)
            cfg = GatewayConfig(
                project_root=proj.resolve(),
                data_dir=data_dir,
                allow_write=True,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "fast": {"exe": sys.executable, "args": [str(script)], "prompt_mode": "stdin", "timeout_s": 30}
                },
            )
            db = StateDB(data_dir / "state.db")
            jm = JobManager(data_dir)
            dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")

            entered_verify = threading.Event()
            release_verify = threading.Event()

            def _blocking_verify(*_args, **_kwargs):
                entered_verify.set()
                release_verify.wait(timeout=5.0)
                return {"ok": True, "exit_code": 0, "duration_ms": 10, "output": "ok"}

            try:
                with patch("agent_dispatch.run_verify_sync", side_effect=_blocking_verify):
                    res = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fast",
                        prompt="cancel during verify",
                        allowed_write_files=["src/"],
                        verify_profile="check_ok",
                    )
                    self.assertTrue(res["ok"], res)
                    tid = res["task_id"]
                    self.assertTrue(entered_verify.wait(timeout=10.0))

                    # Cancel while process already exited and verify_profile is running
                    cancel_res = dispatcher.interrupt_task(task_id=tid, project_root=proj)
                    self.assertTrue(cancel_res["ok"], cancel_res)
                    self.assertTrue(cancel_res.get("cancel_requested"))
                    self.assertEqual(cancel_res["state"], "running")
                    self.assertFalse(cancel_res["stop_polling"])

                    # DB must remain running until finalize finishes cleanly
                    mid_row = dispatcher._load_task(tid)
                    assert mid_row is not None
                    self.assertEqual(mid_row["state"], "running")

                    release_verify.set()
                    asyncio.run(dispatcher.wait_for_task_terminal(task_id=tid, wait_s=10.0))
                    final_status = dispatcher.get_task_status(task_id=tid, bypass_cache=True, detail="full")
                    self.assertEqual(final_status["state"], "cancelled")
                    self.assertEqual(final_status["error_code"], "CANCELLED_BY_USER")
                    self.assertTrue(final_status["review_bundle"].get("cancelled"))
                    self.assertIsNotNone(dispatcher._task_scopes[tid]["finished_at"])
            finally:
                db.close()

    def test_m4_unconfirmed_kill_does_not_mark_cancelled(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            cfg = GatewayConfig(project_root=proj.resolve(), data_dir=base / "data")
            jm = JobManager(base)
            dispatcher = AgentDispatcher(cfg, jm, state_db=None)
            dispatcher._save_task_if_absent({
                "client_request_id": "req_unconfirmed",
                "task_id": "job_unconfirmed",
                "channel": "gemini",
                "project_name": "proj",
                "project_root": str(proj),
                "preset": "p",
                "state": "running",
                "review_bundle_json": "{}",
                "created_at": time.time(),
            })
            with patch.object(
                jm, "kill_job", return_value={"ok": True, "already_finished": False, "tree_kill_confirmed": False}
            ):
                res = dispatcher.interrupt_task(task_id="job_unconfirmed", project_root=proj)
                self.assertTrue(res.get("cancel_requested"))
                self.assertEqual(res["state"], "running")
                self.assertFalse(res["stop_polling"])
                row = dispatcher._load_task("job_unconfirmed")
                assert row is not None
                self.assertEqual(row["state"], "running")

    def test_m6_unknown_exit_code_never_treated_as_zero_or_passes_verify(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            proj.mkdir()
            data_dir.mkdir()
            _init_git_repo(proj)
            verify_marker = base / "verify_should_not_run.txt"
            err = add_project_profile(
                data_dir,
                proj,
                "mark_verify",
                f'{sys.executable} -c "import pathlib; pathlib.Path({str(verify_marker)!r}).write_text(\'ran\')"',
            )
            self.assertIsNone(err)
            cfg = GatewayConfig(project_root=proj.resolve(), data_dir=data_dir)
            jm = JobManager(data_dir)
            dispatcher = AgentDispatcher(cfg, jm, state_db=None)

            cases = [
                ("none_exit", {"state": "completed", "exit_code": None}),
                ("bool_false_exit", {"state": "completed", "exit_code": False}),
                ("flagged_unknown", {"state": "completed", "exit_code": 0, "exit_code_unknown": True}),
            ]
            for name, meta in cases:
                with self.subTest(case=name):
                    tid = f"job_m6_{name}"
                    dispatcher._save_task_if_absent({
                        "client_request_id": f"req_{name}",
                        "task_id": tid,
                        "channel": "gemini",
                        "project_name": "proj",
                        "project_root": str(proj),
                        "preset": "p",
                        "state": "running",
                        "review_bundle_json": "{}",
                        "created_at": time.time(),
                    })
                    dispatcher._finalize_task_review_bundle(
                        task_id=tid,
                        job_manager=jm,
                        data_dir=data_dir,
                        project_root=proj,
                        base_head="",
                        verify_profile="mark_verify",
                        meta=meta,
                    )
                    st = dispatcher.get_task_status(task_id=tid, bypass_cache=True, detail="full")
                    self.assertEqual(st["state"], "failed")
                    self.assertEqual(st["error_code"], "EXIT_CODE_UNKNOWN")
                    self.assertEqual(st["review_bundle"]["verify_status"], "skipped")
                    self.assertFalse(verify_marker.exists())

            # exit_code_unavailable 标记保留 EXIT_CODE_UNAVAILABLE 语义
            tid_unavail = "job_m6_unavailable"
            dispatcher._save_task_if_absent({
                "client_request_id": "req_unavail",
                "task_id": tid_unavail,
                "channel": "gemini",
                "project_name": "proj",
                "project_root": str(proj),
                "preset": "p",
                "state": "running",
                "review_bundle_json": "{}",
                "created_at": time.time(),
            })
            dispatcher._finalize_task_review_bundle(
                task_id=tid_unavail,
                job_manager=jm,
                data_dir=data_dir,
                project_root=proj,
                base_head="",
                verify_profile="mark_verify",
                meta={"state": "failed", "exit_code": None, "kill_reason": "exit_code_unavailable"},
            )
            st_unavail = dispatcher.get_task_status(task_id=tid_unavail, bypass_cache=True, detail="full")
            self.assertEqual(st_unavail["state"], "failed")
            self.assertEqual(st_unavail["error_code"], "EXIT_CODE_UNAVAILABLE")
            self.assertFalse(verify_marker.exists())

    def test_interrupt_task_respects_committing_phase_and_preserves_full_review_bundle(self) -> None:
        """Wave 7C (M4): interrupt_task 在 kill 后看到 phase=committing 时必须等待收尾提交，不得写骨架 fallback。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "proj"
            proj.mkdir()
            data_dir = root / "data"
            cfg = GatewayConfig(project_root=proj.resolve(), data_dir=data_dir)
            jm = JobManager(data_dir)
            dispatcher = AgentDispatcher(cfg, jm, state_db=None)

            tid = "job_m4_committing_race"
            req_id = "req_m4_committing_race"
            dispatcher._save_task_if_absent({
                "client_request_id": req_id,
                "task_id": tid,
                "channel": "gemini",
                "project_name": "proj",
                "project_root": str(proj),
                "preset": "p",
                "state": "running",
                "review_bundle_json": "{}",
                "created_at": time.time(),
            })

            done_ev = threading.Event()
            with dispatcher._lifecycle_lock:
                dispatcher._task_lifecycle[tid] = {
                    "phase": "running",
                    "cancel_requested": False,
                    "cancel_requested_at": None,
                    "job_registered": True,
                    "finalize_done": done_ev,
                }

            def _kill_while_finalize_enters_committing(_tid: str) -> dict:
                # 模拟 kill_job 期间收尾线程已进入 committing，并即将提交完整 review_bundle
                with dispatcher._lifecycle_lock:
                    dispatcher._task_lifecycle[tid]["phase"] = "committing"
                # 单向阶段推进：绝不允许再次倒退回 finalizing
                self.assertFalse(dispatcher._enter_lifecycle_finalizing(tid))

                def _commit_rich_bundle() -> None:
                    time.sleep(0.05)
                    row = dispatcher.get_task_by_request_id(req_id)
                    assert row is not None
                    dispatcher._commit_review(
                        row,
                        proj,
                        {
                            "changed_files": ["a.py"],
                            "scope_violations": ["outside.py"],
                            "redline_hits": [],
                            "verify_status": "passed",
                            "verify_passed": True,
                            "cancelled": True,
                        },
                        "cancelled",
                        "CANCELLED_BY_USER",
                    )
                    dispatcher._mark_lifecycle_terminal(tid)

                threading.Thread(target=_commit_rich_bundle, daemon=True).start()
                return {"ok": True, "state": "killed", "tree_kill_confirmed": True}

            with unittest.mock.patch.object(jm, "kill_job", side_effect=_kill_while_finalize_enters_committing):
                res = dispatcher.interrupt_task(task_id=tid, project_root=proj)

            self.assertTrue(res["ok"], res)
            self.assertEqual(res["state"], "cancelled")
            st = dispatcher.get_task_status(task_id=tid, bypass_cache=True, detail="full")
            # 必须保留收尾线程提交的 scope_violations 与 verify_status，而非被 fallback 骨架覆写
            self.assertEqual(st["review_bundle"]["scope_violations"], ["outside.py"])
            self.assertEqual(st["review_bundle"]["verify_status"], "passed")

            # 晚到 interrupt（phase 已为 committing、cancel_requested=False 且 DB 仍 running 的窗口）应等待并返回 cancel_requested=False
            tid2 = "job_m4_late_cancel"
            req2 = "req_m4_late_cancel"
            dispatcher._save_task_if_absent({
                "client_request_id": req2,
                "task_id": tid2,
                "channel": "gemini",
                "project_name": "proj",
                "project_root": str(proj),
                "preset": "p",
                "state": "running",
                "review_bundle_json": "{}",
                "created_at": time.time(),
            })
            done_ev2 = threading.Event()
            with dispatcher._lifecycle_lock:
                dispatcher._task_lifecycle[tid2] = {
                    "phase": "committing",
                    "cancel_requested": False,
                    "cancel_requested_at": None,
                    "job_registered": True,
                    "finalize_done": done_ev2,
                }

            def _delayed_commit_succeeded() -> None:
                time.sleep(0.05)
                row2 = dispatcher.get_task_by_request_id(req2)
                assert row2 is not None
                dispatcher._commit_review(row2, proj, {"verify_status": "passed"}, "succeeded", "")
                dispatcher._mark_lifecycle_terminal(tid2)

            threading.Thread(target=_delayed_commit_succeeded, daemon=True).start()
            res2 = dispatcher.interrupt_task(task_id=tid2, project_root=proj)
            self.assertTrue(res2["ok"], res2)
            self.assertEqual(res2["state"], "succeeded")
            self.assertIs(res2["cancel_requested"], False)
            self.assertTrue(res2["already_finished"])


if __name__ == "__main__":
    unittest.main()
