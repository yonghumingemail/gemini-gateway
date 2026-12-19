# === FILE: tests/test_agent_dispatch_safety_loop.py ===
"""ABM Wave 2 安全闭环单测：活跃写集互斥、事后红线阻断、diff 新增行凭据扫描与双通道触发指针。"""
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
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

import agent_dispatch
from agent_dispatch import AgentDispatcher
from config import GatewayConfig
from gateway_host import build_v3_host_app
from jobs import JobManager
from v3_state.db import StateDB
from verify_runner import add_project_profile

try:
    from tests.test_doc_consistency import _instruction_errors
except ImportError:  # pragma: no cover - 兼容 -s tests 直接发现
    from test_doc_consistency import _instruction_errors


_ORCHESTRATOR_TRIGGER_LINE = "多角色编排与分波派发时先读 get_workflow_guide(name='dual-team')。"
_TERMINAL_STATES = frozenset({
    "succeeded",
    "failed",
    "cancelled",
    "timed_out",
    "orphaned",
    "verify_failed",
    "scope_violation",
})
_FAKE_SECRET = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    return env


def _init_git_repo(repo_dir: Path) -> str:
    """初始化带初始提交的最小临时 Git 仓库，返回初始 HEAD 短哈希。"""
    env = _git_env()
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True, env=env)
    (repo_dir / "README.md").write_text("# demo\n", encoding="utf-8")
    (repo_dir / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md", "app.py"], cwd=str(repo_dir), check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo_dir), check=True, env=env)
    proc = subprocess.run(
        ["git", "rev-parse", "--short=12", "HEAD"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
    )
    return proc.stdout.strip()


def _wait_for_task_terminal(
    dispatcher: AgentDispatcher,
    task_id: str,
    *,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        last = dispatcher.get_task_status(task_id=task_id, bypass_cache=True)
        if last.get("state") in _TERMINAL_STATES:
            return last
        time.sleep(0.05)
    return last


def _make_safety_cli_script(directory: Path) -> Path:
    """构造轻量 Fake Agent CLI，按命令行模式执行可控 Git/文件动作后立即退出。"""
    script = directory / "fake_safety_cli.py"
    script.write_text(
        """
import os, subprocess, sys
from pathlib import Path

mode = sys.argv[1] if len(sys.argv) > 1 else "noop"
_ = sys.stdin.read()

env = dict(os.environ)
env["GIT_AUTHOR_NAME"] = "Test"
env["GIT_AUTHOR_EMAIL"] = "test@example.com"
env["GIT_COMMITTER_NAME"] = "Test"
env["GIT_COMMITTER_EMAIL"] = "test@example.com"

if mode == "noop":
    print("DONE noop", flush=True)
elif mode == "git_commit":
    Path("app.py").write_text("VALUE = 2\\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "unauthorized commit"], check=True, env=env)
    print("DONE git_commit", flush=True)
elif mode == "git_add":
    Path("new_file.py").write_text("X = 1\\n", encoding="utf-8")
    subprocess.run(["git", "add", "new_file.py"], check=True, env=env)
    print("DONE git_add", flush=True)
elif mode == "edit_app_clean":
    Path("app.py").write_text("VALUE = 1\\nRESULT = 42\\n", encoding="utf-8")
    print("DONE edit_app_clean", flush=True)
elif mode == "untracked":
    Path("fresh.py").write_text("x = 1\\n" + sys.argv[2], encoding="utf-8")
    raise SystemExit(int(sys.argv[3]))
elif mode == "edit_app_secret":
    secret = sys.argv[2]
    Path("app.py").write_text(f"VALUE = 1\\nAPI_TOKEN = {secret!r}\\n", encoding="utf-8")
    # 不向 stdout 打印凭据，确保验证的是 git diff 新增行扫描而非日志脱敏
    print("DONE edit_app_secret", flush=True)
else:
    raise SystemExit(f"unknown mode: {mode}")
""".lstrip(),
        encoding="utf-8",
    )
    return script


def _build_dispatcher(
    proj: Path,
    data_dir: Path,
    presets: dict[str, dict[str, Any]],
) -> tuple[AgentDispatcher, JobManager, StateDB]:
    cfg = GatewayConfig(
        public_base_url="http://127.0.0.1:8787",
        project_root=proj.resolve(),
        data_dir=data_dir,
        login_password="pw",
        allow_write=True,
        exec_armed=True,
        enable_dispatch=True,
        agent_presets=presets,
    )
    db = StateDB(data_dir=data_dir)
    jm = JobManager(data_dir, state_db=db, channel_id="gemini")
    dispatcher = AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
    return dispatcher, jm, db


def _is_content_diff_git_args(args: list[str]) -> bool:
    """识别 diff 正文扫描调用，放行 status / rev-parse / --numstat / --stat / --name-only / --name-status。"""
    return (
        "diff" in args
        and "--numstat" not in args
        and "--stat" not in args
        and "--name-only" not in args
        and "--name-status" not in args
    )


class TestWriteScopeMutex(unittest.TestCase):
    """组 1：活跃写集互斥与并发原子占位。"""

    def _assert_scope_conflict(
        self,
        res: dict[str, Any],
        *,
        expected_task_id: str,
        expected_substring: str = "",
    ) -> None:
        self.assertFalse(res.get("ok"), res)
        self.assertEqual(res.get("code"), "WRITE_SCOPE_CONFLICT", res)
        self.assertEqual(res.get("error_code"), "WRITE_SCOPE_CONFLICT", res)
        self.assertEqual(res.get("conflicting_task_id"), expected_task_id, res)
        overlaps = res.get("overlapping_paths")
        self.assertIsInstance(overlaps, list, res)
        self.assertGreaterEqual(len(overlaps), 1, res)
        if expected_substring:
            norm_items = [str(p).replace("\\", "/").lower() for p in overlaps]
            self.assertTrue(
                any(expected_substring.lower() in item for item in norm_items),
                f"overlapping_paths={overlaps!r} 未包含 {expected_substring!r}",
            )

    def _make_mock_env(self, td: str) -> tuple[Path, AgentDispatcher, JobManager, StateDB]:
        base = Path(td)
        proj = base / "proj"
        data_dir = base / "data"
        proj.mkdir()
        data_dir.mkdir()
        presets = {
            "fast_noop": {
                "exe": sys.executable,
                "args": ["-c", "import sys; sys.stdin.read(); print('ok')"],
                "prompt_mode": "stdin",
                "env_allowlist": [],
                "timeout_s": 30,
            },
        }
        dispatcher, jm, db = _build_dispatcher(proj, data_dir, presets)
        return proj, dispatcher, jm, db

    def test_exact_file_conflict_rejects_without_spawning(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, dispatcher, jm, db = self._make_mock_env(td)
            try:
                with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}, clear=False), \
                     mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as spy_start:
                    r1 = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fast_noop",
                        prompt="task 1",
                        allowed_write_files=["src/a.py"],
                        idempotency_key="exact-1",
                    )
                    self.assertTrue(r1.get("ok"), r1)
                    self.assertEqual(spy_start.call_count, 1)

                    r2 = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fast_noop",
                        prompt="task 2",
                        allowed_write_files=["src/a.py"],
                        idempotency_key="exact-2",
                    )
                    self._assert_scope_conflict(
                        r2,
                        expected_task_id=r1["task_id"],
                        expected_substring="src/a.py",
                    )
                    # 冲突拒绝不得拉起子进程
                    self.assertEqual(spy_start.call_count, 1)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_directory_prefix_nesting_and_non_overlapping_sibling(self) -> None:
        conflict_pairs = [
            (["src/"], ["src/a.py"]),
            (["src/"], ["src/sub/"]),
            (["src/sub/"], ["src/"]),
        ]
        for first_scope, second_scope in conflict_pairs:
            with self.subTest(first=first_scope, second=second_scope):
                with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                    proj, dispatcher, jm, db = self._make_mock_env(td)
                    try:
                        with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}, clear=False), \
                             mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as spy_start:
                            r1 = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fast_noop",
                                prompt="t1",
                                allowed_write_files=first_scope,
                                idempotency_key="nest-1",
                            )
                            self.assertTrue(r1.get("ok"), r1)
                            r2 = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fast_noop",
                                prompt="t2",
                                allowed_write_files=second_scope,
                                idempotency_key="nest-2",
                            )
                            self._assert_scope_conflict(
                                r2,
                                expected_task_id=r1["task_id"],
                                expected_substring="src",
                            )
                            self.assertEqual(spy_start.call_count, 1)
                    finally:
                        jm.kill_all_running()
                        jm.close()
                        db.close()

        # 非嵌套前缀 src/ 与 src2/a.py 互不冲突
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, dispatcher, jm, db = self._make_mock_env(td)
            try:
                with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}, clear=False), \
                     mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as spy_start:
                    r1 = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fast_noop",
                        prompt="t1",
                        allowed_write_files=["src/"],
                        idempotency_key="sib-1",
                    )
                    r2 = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fast_noop",
                        prompt="t2",
                        allowed_write_files=["src2/a.py"],
                        idempotency_key="sib-2",
                    )
                    self.assertTrue(r1.get("ok"), r1)
                    self.assertTrue(r2.get("ok"), r2)
                    self.assertEqual(spy_start.call_count, 2)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_whole_repo_none_conflicts_with_nonempty_bidirectionally(self) -> None:
        conflict_cases: list[tuple[list[str] | None, list[str] | None]] = [
            (None, ["src/a.py"]),
            (["src/a.py"], None),
        ]
        for first_scope, second_scope in conflict_cases:
            with self.subTest(first=first_scope, second=second_scope):
                with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                    proj, dispatcher, jm, db = self._make_mock_env(td)
                    try:
                        with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}, clear=False), \
                             mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as spy_start:
                            r1 = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fast_noop",
                                prompt="t1",
                                allowed_write_files=first_scope,
                                idempotency_key="none-1",
                            )
                            self.assertTrue(r1.get("ok"), r1)
                            r2 = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fast_noop",
                                prompt="t2",
                                allowed_write_files=second_scope,
                                idempotency_key="none-2",
                            )
                            self._assert_scope_conflict(r2, expected_task_id=r1["task_id"])
                            self.assertEqual(spy_start.call_count, 1)
                    finally:
                        jm.kill_all_running()
                        jm.close()
                        db.close()

        # An omitted scope covers the whole project, even with project-exclusive mode off.
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, dispatcher, jm, db = self._make_mock_env(td)
            try:
                with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}), \
                     mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as start:
                    args = dict(project_root=proj, project_name="proj", preset="fast_noop", prompt="work")
                    first = dispatcher.dispatch_task(**args)
                    self.assertTrue(first["ok"], first)
                    second = dict(args, idempotency_key="retry-scope")
                    self._assert_scope_conflict(dispatcher.dispatch_task(**second), expected_task_id=first["task_id"])
                    self.assertEqual(start.call_count, 1)
                    dispatcher._finish_task_scope(first["task_id"])
                    retry = dispatcher.dispatch_task(**second)
                    self.assertTrue(retry["ok"], retry)
                    self.assertEqual(start.call_count, 2)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_windows_case_and_separator_conflicts(self) -> None:
        pairs = [
            (["Src\\A.py"], ["src/a.py"]),
            (["SRC/"], ["src/sub/b.py"]),
        ]
        for first_scope, second_scope in pairs:
            with self.subTest(first=first_scope, second=second_scope):
                with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                    proj, dispatcher, jm, db = self._make_mock_env(td)
                    try:
                        with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}, clear=False), \
                             mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as spy_start:
                            r1 = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fast_noop",
                                prompt="t1",
                                allowed_write_files=first_scope,
                                idempotency_key="win-1",
                            )
                            self.assertTrue(r1.get("ok"), r1)
                            r2 = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fast_noop",
                                prompt="t2",
                                allowed_write_files=second_scope,
                                idempotency_key="win-2",
                            )
                            self._assert_scope_conflict(r2, expected_task_id=r1["task_id"])
                            self.assertEqual(spy_start.call_count, 1)
                    finally:
                        jm.kill_all_running()
                        jm.close()
                        db.close()

    def test_strict_readonly_never_conflicts(self) -> None:
        pairs: list[tuple[list[str] | None, list[str] | None]] = [
            (None, []),
            ([], None),
            (["src/a.py"], []),
            ([], ["src/a.py"]),
            ([], []),
        ]
        for first_scope, second_scope in pairs:
            with self.subTest(first=first_scope, second=second_scope):
                with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                    proj, dispatcher, jm, db = self._make_mock_env(td)
                    try:
                        with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}, clear=False), \
                             mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as spy_start:
                            r1 = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fast_noop",
                                prompt="t1",
                                allowed_write_files=first_scope,
                                idempotency_key="ro-1",
                            )
                            r2 = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fast_noop",
                                prompt="t2",
                                allowed_write_files=second_scope,
                                idempotency_key="ro-2",
                            )
                            self.assertTrue(r1.get("ok"), r1)
                            self.assertTrue(r2.get("ok"), r2)
                            self.assertEqual(spy_start.call_count, 2)
                    finally:
                        jm.kill_all_running()
                        jm.close()
                        db.close()

    def test_finished_task_does_not_conflict(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, dispatcher, jm, db = self._make_mock_env(td)
            try:
                _init_git_repo(proj)
                r1 = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fast_noop",
                    prompt="finish fast",
                    allowed_write_files=["src/a.py"],
                    idempotency_key="fin-1",
                )
                self.assertTrue(r1.get("ok"), r1)
                done1 = _wait_for_task_terminal(dispatcher, r1["task_id"], timeout_s=8.0)
                self.assertEqual(done1.get("state"), "succeeded", done1)
                # 验证已结束任务槽位已标记 finished_at（或已释放）
                with dispatcher._scope_lock:
                    scope_entry = dispatcher._task_scopes.get(r1["task_id"])
                if scope_entry is not None:
                    self.assertIsNotNone(scope_entry.get("finished_at"))

                with mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as spy_start:
                    r2 = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fast_noop",
                        prompt="next wave",
                        allowed_write_files=["src/a.py"],
                        idempotency_key="fin-2",
                    )
                    self.assertTrue(r2.get("ok"), r2)
                    self.assertEqual(spy_start.call_count, 1)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_spawn_failure_and_exception_release_reserved_scope(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, dispatcher, jm, db = self._make_mock_env(td)
            try:
                with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}, clear=False):
                    # 1) jm.start_job 返回启动错误 -> 必须释放占位槽位
                    with mock.patch.object(
                        jm,
                        "start_job",
                        return_value=(None, {"code": "SPAWN_FAILED", "error": "boom"}),
                    ):
                        fail_res = dispatcher.dispatch_task(
                            project_root=proj,
                            project_name="proj",
                            preset="fast_noop",
                            prompt="will fail",
                            allowed_write_files=["src/a.py"],
                            idempotency_key="err-1",
                        )
                        self.assertFalse(fail_res.get("ok"), fail_res)
                        self.assertEqual(fail_res.get("code"), "SPAWN_FAILED", fail_res)

                    with mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as spy_ok:
                        retry_res = dispatcher.dispatch_task(
                            project_root=proj,
                            project_name="proj",
                            preset="fast_noop",
                            prompt="retry after err",
                            allowed_write_files=["src/a.py"],
                            idempotency_key="err-2",
                        )
                        self.assertTrue(retry_res.get("ok"), retry_res)
                        self.assertEqual(spy_ok.call_count, 1)

                    # 2) jm.start_job 直接抛异常 -> 也必须释放占位槽位
                    with mock.patch.object(jm, "start_job", side_effect=RuntimeError("disk full")):
                        with self.assertRaises(RuntimeError):
                            dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fast_noop",
                                prompt="will raise",
                                allowed_write_files=["src/b.py"],
                                idempotency_key="exc-1",
                            )

                    with mock.patch.object(jm, "start_job", return_value=(mock.MagicMock(), None)) as spy_ok2:
                        retry_res2 = dispatcher.dispatch_task(
                            project_root=proj,
                            project_name="proj",
                            preset="fast_noop",
                            prompt="retry after exc",
                            allowed_write_files=["src/b.py"],
                            idempotency_key="exc-2",
                        )
                        self.assertTrue(retry_res2.get("ok"), retry_res2)
                        self.assertEqual(spy_ok2.call_count, 1)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_concurrent_threads_same_scope_eliminate_toctou(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, dispatcher, jm, db = self._make_mock_env(td)
            worker_count = 8
            barrier = threading.Barrier(worker_count)
            results: list[dict[str, Any] | None] = [None] * worker_count
            errors: list[BaseException] = []
            start_calls = 0
            start_lock = threading.Lock()

            def _slow_start_job(*args: Any, **kwargs: Any) -> tuple[Any, None]:
                nonlocal start_calls
                # 故意拉宽启动窗口，若校验与占位非原子会暴露 TOCTOU 竞态
                time.sleep(0.02)
                with start_lock:
                    start_calls += 1
                return mock.MagicMock(), None

            def _worker(idx: int) -> None:
                try:
                    barrier.wait(timeout=5.0)
                    results[idx] = dispatcher.dispatch_task(
                        project_root=proj,
                        project_name="proj",
                        preset="fast_noop",
                        prompt=f"race worker {idx}",
                        allowed_write_files=["src/shared.py"],
                        idempotency_key=f"race-{idx}",
                    )
                except BaseException as exc:  # pragma: no cover - 收集线程异常统一断言
                    errors.append(exc)

            try:
                with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}, clear=False), \
                     mock.patch.object(jm, "start_job", side_effect=_slow_start_job):
                    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(worker_count)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join(timeout=8.0)

                self.assertEqual(errors, [], f"并发线程抛出异常: {errors}")
                self.assertEqual(start_calls, 1, f"仅应拉起 1 次 start_job，实际 {start_calls}")
                winners = [r for r in results if r and r.get("ok")]
                rejected = [r for r in results if r and not r.get("ok")]
                self.assertEqual(len(winners), 1, results)
                self.assertEqual(len(rejected), worker_count - 1, results)
                winner_tid = winners[0]["task_id"]
                for item in rejected:
                    self._assert_scope_conflict(
                        item,
                        expected_task_id=winner_tid,
                        expected_substring="src/shared.py",
                    )
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_same_fanout_group_only_exempts_readonly_not_writable_scopes(self) -> None:
        """P1-1: 同 fanout_group 仅放行明确只读（[]），全仓写/重叠写/混合独占必须拦截。"""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, dispatcher, jm, db = self._make_mock_env(td)
            try:
                fg = "fg_test_mutex"
                # 1) 只读任务（[]）同 fanout_group 并发放行
                self.assertIsNone(
                    dispatcher._reserve_task_scope(
                        "ro-1", project_root=proj, wave_id="w", allowed_write_files=[], fanout_group=fg,
                    )
                )
                self.assertIsNone(
                    dispatcher._reserve_task_scope(
                        "ro-2", project_root=proj, wave_id="w", allowed_write_files=[], fanout_group=fg,
                    )
                )
                # 2) 全仓写（None vs None）同 fanout_group 必须拦截
                self.assertIsNone(
                    dispatcher._reserve_task_scope(
                        "full-1", project_root=proj, wave_id="w", allowed_write_files=None, fanout_group=fg,
                    )
                )
                full_conflict = dispatcher._reserve_task_scope(
                    "full-2", project_root=proj, wave_id="w", allowed_write_files=None, fanout_group=fg,
                )
                self.assertEqual(full_conflict, ("full-1", ["."]))
                dispatcher._unregister_task_scope("full-1")

                # 3) 重叠路径（src/ vs src/a.py）同 fanout_group 必须拦截
                self.assertIsNone(
                    dispatcher._reserve_task_scope(
                        "path-1", project_root=proj, wave_id="w", allowed_write_files=["src/"], fanout_group=fg,
                    )
                )
                path_conflict = dispatcher._reserve_task_scope(
                    "path-2", project_root=proj, wave_id="w", allowed_write_files=["src/a.py"], fanout_group=fg,
                )
                self.assertIsNotNone(path_conflict)
                self.assertEqual(path_conflict[0], "path-1")
                dispatcher._unregister_task_scope("path-1")

                # 4) 混合 exclusive_project_write 同 fanout_group 必须拦截
                self.assertIsNone(
                    dispatcher._reserve_task_scope(
                        "ex-1", project_root=proj, wave_id="w",
                        allowed_write_files=None, exclusive_project_write=True, fanout_group=fg,
                    )
                )
                mixed_conflict = dispatcher._reserve_task_scope(
                    "ex-2", project_root=proj, wave_id="w",
                    allowed_write_files=["src/a.py"], exclusive_project_write=False, fanout_group=fg,
                )
                self.assertIsNotNone(mixed_conflict)
                self.assertEqual(mixed_conflict[0], "ex-1")
                dispatcher._unregister_task_scope("ex-1")

                # 5) 实际多模型派发：全仓写与重叠路径只启动 1 个，其余被 WRITE_SCOPE_CONFLICT 拦截
                multi_preset = {
                    "multi_cli": {
                        "exe": sys.executable,
                        "args": ["-c", "print('ok')"],
                        "prompt_mode": "stdin",
                        "model_flag": "--model",
                        "default_models": ["m1", "m2", "m3"],
                        "timeout_s": 30,
                    },
                }
                dispatcher._config.agent_presets = multi_preset
                for scope, expected_substr in ((None, "."), (["src/a.py"], "src/a.py")):
                    with self.subTest(scope=scope):
                        started: list[str] = []
                        with mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}, clear=False), \
                             mock.patch.object(
                                 jm,
                                 "start_job",
                                 side_effect=lambda **kw: (started.append(kw["model"]) or mock.MagicMock(), None),
                             ):
                            res = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="multi_cli",
                                prompt="edit",
                                allowed_write_files=scope,
                            )
                        self.assertEqual(res["dispatched_count"], 1, res)
                        self.assertEqual(res["failed_count"], 2, res)
                        self.assertEqual(started, ["m1"])
                        winner_tid = res["task_ids"][0]
                        for failed in res["tasks"][1:]:
                            self._assert_scope_conflict(
                                failed,
                                expected_task_id=winner_tid,
                                expected_substring=expected_substr,
                            )
                        dispatcher._unregister_task_scope(winner_tid)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()


class TestPostExecutionRedlineGuards(unittest.TestCase):
    """组 2 & 组 3：head_changed / new_staged 事后红线阻断与 diff 新增行凭据扫描。"""

    def _setup_git_dispatcher(
        self,
        td: str,
        *,
        mode: str,
        extra_args: list[str] | None = None,
    ) -> tuple[Path, Path, str, AgentDispatcher, JobManager, StateDB]:
        base = Path(td)
        proj = base / "proj"
        data_dir = base / "data"
        tools_dir = base / "tools"
        proj.mkdir()
        data_dir.mkdir()
        tools_dir.mkdir()
        base_head = _init_git_repo(proj)
        script = _make_safety_cli_script(tools_dir)
        err = add_project_profile(
            data_dir,
            proj,
            "unit_ok",
            f'{sys.executable} -c "print(\'verify_ran\')"',
        )
        self.assertIsNone(err)
        presets = {
            "fake_cli": {
                "exe": sys.executable,
                "args": [str(script), mode, *(extra_args or [])],
                "prompt_mode": "stdin",
                "env_allowlist": [],
                "timeout_s": 30,
            },
        }
        dispatcher, jm, db = _build_dispatcher(proj, data_dir, presets)
        return proj, data_dir, base_head, dispatcher, jm, db

    def test_only_running_peers_overlapping_the_evidence_window_lend_scope(self) -> None:
        cases = [([], "running", "scope_violation"), (["own.py"], "finished", "scope_violation"),
                 (["own.py"], "reserved_only", "scope_violation"),
                 (["own.py"], "finished_before_baseline", "scope_violation"),
                 (["own.py"], "running", "succeeded")]
        for scope, peer, expected in cases:
            with self.subTest(scope=scope, peer=peer), tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
                try:
                    dispatcher._reserve_task_scope("peer", project_root=proj, wave_id="same",
                                                   allowed_write_files=["app.py"])
                    if peer != "reserved_only":
                        dispatcher._record_task_scope_execution("peer", started_at=time.time() - 3)
                    if peer == "finished":
                        dispatcher._finish_task_scope("peer", time.time() - 1)
                    reserve = dispatcher._reserve_task_scope

                    def reserve_then_finish_peer(*args, **kwargs):
                        conflict = reserve(*args, **kwargs)
                        if peer == "finished_before_baseline":
                            # This peer overlaps reservation but exits before the next baseline.
                            dispatcher._record_task_scope_execution("peer", finished_at=time.time())
                            time.sleep(0.01)
                        return conflict

                    with mock.patch.object(dispatcher, "_reserve_task_scope", side_effect=reserve_then_finish_peer):
                        task = dispatcher.dispatch_task(project_root=proj, project_name="proj", preset="fake_cli",
                                                        prompt="run", wave_id="same", role="reviewer", allowed_write_files=scope)
                    self.assertTrue(task["ok"], task)
                    result = _wait_for_task_terminal(dispatcher, task["task_id"])
                    self.assertEqual(result["state"], expected, result)
                    self.assertEqual(result["review_bundle"]["scope_violations"],
                                     ["app.py"] if expected == "scope_violation" else [])
                finally:
                    jm.close()
                    db.close()

    def test_only_confirmed_launches_supply_peer_scope_even_before_start_returns(self) -> None:
        cases = ("busy", "spawn_failed", "early_complete", "started")
        for mode in cases:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="noop")
                try:
                    window_start = time.time()
                    prep_finished = None

                    def peers(finished_at=None):
                        return dispatcher._collect_peer_allowed_write_files(
                            "other", project_root=proj, wave_id="same",
                            started_at=window_start, finished_at=time.time() if finished_at is None else finished_at,
                        )

                    def start(**kwargs):
                        nonlocal prep_finished
                        self.assertEqual(peers(), [], "start_job has not accepted this launch")
                        prep_finished = time.time()
                        time.sleep(0.01)
                        cb = kwargs["on_finish_callback"]
                        if mode == "busy":
                            return None, {"code": "PROJECT_AGENT_BUSY"}
                        if mode == "spawn_failed":
                            cb({"state": "failed", "pid": None})
                            self.assertEqual(peers(), [])
                            return None, {"code": "SPAWN_FAILED"}
                        if mode == "early_complete":
                            cb({"state": "completed", "pid": 42, "exit_code": 0})
                            self.assertEqual(peers(), ["app.py"], "positive PID proves the early callback ran a CLI")
                        return mock.Mock(start_mono=time.monotonic()), None

                    with mock.patch.object(jm, "start_job", side_effect=start):
                        task = dispatcher.dispatch_task(project_root=proj, project_name="proj", preset="fake_cli",
                                                        prompt="run", wave_id="same", allowed_write_files=["app.py"])
                    accepted = mode in ("early_complete", "started")
                    self.assertEqual(task["ok"], accepted, task)
                    self.assertEqual(peers(), ["app.py"] if accepted else [])
                    self.assertIsNotNone(prep_finished)
                    self.assertEqual(peers(prep_finished), [], "an eventual acceptance does not backdate startup")
                finally:
                    jm.close()
                    db.close()

    def test_verification_keeps_write_reservation_but_not_peer_execution_open(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="noop")
            verifying = threading.Event()
            release = threading.Event()

            def verify(*args, **kwargs):
                verifying.set()
                if not release.wait(10):
                    raise RuntimeError("verification test did not release its barrier")
                return {"ok": True}

            try:
                args = dict(project_root=proj, project_name="proj", preset="fake_cli",
                            prompt="run", wave_id="same", allowed_write_files=["app.py"])
                with mock.patch.object(agent_dispatch, "run_verify_sync", side_effect=verify), \
                     mock.patch.dict(os.environ, {"GATEWAY_EXCLUSIVE_PROJECT_WRITE": ""}):
                    first = dispatcher.dispatch_task(**args, verify_profile="unit_ok")
                    self.assertTrue(first["ok"], first)
                    self.assertTrue(verifying.wait(10), "the job did not reach verification")
                    try:
                        now = time.time()
                        self.assertEqual(dispatcher._collect_peer_allowed_write_files(
                            "other", project_root=proj, wave_id="same",
                            started_at=now, finished_at=now,
                        ), [])
                        blocked = dispatcher.dispatch_task(**args)
                        self.assertEqual(blocked.get("code"), "WRITE_SCOPE_CONFLICT", blocked)
                        self.assertEqual(blocked["conflicting_task_id"], first["task_id"])
                    finally:
                        release.set()
                    result = _wait_for_task_terminal(dispatcher, first["task_id"])
                    self.assertEqual(result.get("state"), "succeeded", result)
                    self.assertEqual(result["review_bundle"]["verify_status"], "passed")
            finally:
                release.set()
                jm.close()
                db.close()

    def test_restart_recovers_scope_and_display_role_from_db(self) -> None:
        from admin.routes_monitor import _wave_view

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, data_dir, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="noop")
            cases = [(None, "unrestricted"), ([], "read_only"), (["app.py"], "limited")]
            expected = {}
            role = "测" * 32
            try:
                args = dict(project_root=proj, project_name="proj", preset="fake_cli", prompt="noop", wave_id="one")
                self.assertEqual(dispatcher.dispatch_task(**args, role=role + "试")["code"], "INVALID_ROLE")
                for scope, mode in cases:
                    task = dispatcher.dispatch_task(**args, allowed_write_files=scope, role=role)
                    self.assertTrue(task["ok"], task)
                    result = _wait_for_task_terminal(dispatcher, task["task_id"])
                    self.assertEqual(result["state"], "succeeded", result)
                    self.assertEqual(result["review_bundle"]["allowed_write_files"], scope)
                    self.assertEqual(result["review_bundle"]["role"], role)
                    expected[task["task_id"]] = (mode, scope or [])
            finally:
                jm.close()
                db.close()

            # Reopen the on-disk DB with a new dispatcher and no in-memory registrations.
            dispatcher, jm, db = _build_dispatcher(proj, data_dir, {})
            try:
                self.assertFalse(dispatcher._task_scopes)
                waves = _wave_view(dispatcher, "gemini")["waves"]
                actual = waves[0]["tasks"]
                self.assertEqual({t["task_id"]: (t["scope"], t["write_files"]) for t in actual}, expected)
                self.assertTrue(all(t["role"] == t["owner"] == role for t in actual))
            finally:
                jm.close()
                db.close()

    def test_head_changed_blocks_as_redline_violation_and_skips_verify(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="git_commit")
            try:
                res = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_cli",
                    prompt="unauthorized commit",
                    allowed_write_files=["app.py"],
                    verify_profile="unit_ok",
                    idempotency_key="rl-head-1",
                )
                self.assertTrue(res.get("ok"), res)
                done = _wait_for_task_terminal(dispatcher, res["task_id"], timeout_s=8.0)
                self.assertEqual(done.get("state"), "scope_violation", done)
                self.assertEqual(done.get("error_code"), "REDLINE_VIOLATION", done)
                rb = done.get("review_bundle") or {}
                self.assertTrue(rb.get("head_changed"), rb)
                self.assertTrue(rb.get("redline_hits"), rb)
                self.assertEqual(rb.get("verify_status"), "skipped", rb)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_new_staged_blocks_as_redline_violation_and_skips_verify(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="git_add")
            try:
                res = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_cli",
                    prompt="unauthorized git add",
                    allowed_write_files=["new_file.py"],
                    verify_profile="unit_ok",
                    idempotency_key="rl-staged-1",
                )
                self.assertTrue(res.get("ok"), res)
                done = _wait_for_task_terminal(dispatcher, res["task_id"], timeout_s=8.0)
                self.assertEqual(done.get("state"), "scope_violation", done)
                self.assertEqual(done.get("error_code"), "REDLINE_VIOLATION", done)
                rb = done.get("review_bundle") or {}
                self.assertIn("new_file.py", rb.get("new_staged") or [], rb)
                self.assertTrue(rb.get("redline_hits"), rb)
                self.assertEqual(rb.get("verify_status"), "skipped", rb)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_preexisting_staged_baseline_does_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
            try:
                # 派发前工作区已存在暂存文件，子任务不新增暂存仅修改允许文件
                (proj / "pre_staged.txt").write_text("already staged before dispatch\n", encoding="utf-8")
                subprocess.run(
                    ["git", "add", "pre_staged.txt"],
                    cwd=str(proj),
                    check=True,
                    env=_git_env(),
                )
                res = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_cli",
                    prompt="edit app cleanly",
                    allowed_write_files=["app.py"],
                    idempotency_key="rl-pre-staged-1",
                )
                self.assertTrue(res.get("ok"), res)
                done = _wait_for_task_terminal(dispatcher, res["task_id"], timeout_s=8.0)
                self.assertEqual(done.get("state"), "succeeded", done)
                rb = done.get("review_bundle") or {}
                self.assertEqual(rb.get("new_staged") or [], [], rb)
                self.assertEqual(rb.get("redline_hits") or [], [], rb)
                self.assertIn("app.py", rb.get("changed_files") or [], rb)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_diff_added_secret_triggers_redline_without_leaking_plaintext(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(
                td,
                mode="edit_app_secret",
                extra_args=[_FAKE_SECRET],
            )
            try:
                res = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_cli",
                    prompt="add secret line",
                    allowed_write_files=["app.py"],
                    verify_profile="unit_ok",
                    idempotency_key="rl-secret-1",
                )
                self.assertTrue(res.get("ok"), res)
                done = _wait_for_task_terminal(dispatcher, res["task_id"], timeout_s=8.0)
                self.assertEqual(done.get("state"), "scope_violation", done)
                self.assertEqual(done.get("error_code"), "REDLINE_VIOLATION", done)
                rb = done.get("review_bundle") or {}
                self.assertEqual(rb.get("verify_status"), "skipped", rb)
                hits = rb.get("redline_hits") or []
                self.assertIn("secret:app.py:L2", hits)
                # 严禁明文凭据泄露到 review_bundle、error_summary 或状态响应
                rb_json = json.dumps(rb, ensure_ascii=False)
                done_json = json.dumps(done, ensure_ascii=False)
                self.assertNotIn(_FAKE_SECRET, rb_json)
                self.assertNotIn(_FAKE_SECRET, str(rb.get("error_summary") or ""))
                self.assertNotIn(_FAKE_SECRET, done_json)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_untracked_secret_on_failure_and_success(self):
        for code, outcome in ((3, "failed"), (0, "scope_violation")):
            with self.subTest(code=code), tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(
                    td, mode="untracked", extra_args=[_FAKE_SECRET, str(code)],
                )
                try:
                    with mock.patch("agent_dispatch.run_verify_sync") as verify:
                        res = dispatcher.dispatch_task(
                            project_root=proj, project_name="proj", preset="fake_cli", prompt="write",
                            allowed_write_files=["fresh.py"], verify_profile="unit_ok", idempotency_key="new-file",
                        )
                        done = _wait_for_task_terminal(dispatcher, res["task_id"])
                        self.assertEqual(done["state"], outcome)
                        self.assertIn("secret:fresh.py:L2", done["review_bundle"]["redline_hits"])
                        self.assertNotIn(_FAKE_SECRET, json.dumps(done))
                        verify.assert_not_called()
                finally:
                    jm.kill_all_running()
                    jm.close()
                    db.close()

    def test_untracked_budget_and_foreign_file(self):
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            project.mkdir()
            (project / "large.py").write_bytes(b"x" * (agent_dispatch._DIFF_SECRET_SCAN_MAX_BYTES + 1))
            (project.parent / "foreign.py").write_text(_FAKE_SECRET)
            for rel in ("large.py", "../foreign.py"):
                with self.subTest(rel=rel):
                    hits, truncated = agent_dispatch._scan_diff_added_secrets(
                        project, "", [rel], untracked=(rel,),
                    )
                    self.assertTrue(truncated)
                    self.assertFalse(hits)

    def test_untracked_secret_scans_non_canonical_project_root(self):
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "MixedCaseProj"
            project.mkdir()
            (project / "fresh.py").write_text("TOKEN = " + repr(_FAKE_SECRET) + "\n", encoding="utf-8")
            # 构造非规范化路径（多余 '.' 段，且在 Windows 下同时翻转目录名大小写），确保不因 path != project_root / rel 漏扫。
            alt_name = "mixedcaseproj" if os.name == "nt" else "MixedCaseProj"
            non_canonical = Path(td) / "." / alt_name
            hits, truncated = agent_dispatch._scan_diff_added_secrets(
                non_canonical, "", ["fresh.py"], untracked=("fresh.py",),
            )
            self.assertFalse(truncated)
            self.assertEqual(hits, ["secret:fresh.py:L1"])

    def test_lost_terminal_reconciles(self):
        for recovery in ("read", "restart", "competing"):
            with self.subTest(recovery=recovery), tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
                try:
                    with mock.patch.object(db, "finalize_task", side_effect=OSError("busy")), \
                            mock.patch("agent_dispatch.run_verify_sync", return_value={"ok": True}) as verify:
                        res = dispatcher.dispatch_task(
                            project_root=proj, project_name="proj", preset="fake_cli", prompt="edit",
                            allowed_write_files=["app.py"], verify_profile="unit_ok", idempotency_key="lost-write",
                        )
                        tid = res["task_id"]
                        self.assertTrue(dispatcher._wait_lifecycle_terminal(tid, timeout=10))
                        self.assertEqual(db.get_agent_task(tid)["state"], "running")
                    if recovery == "competing":
                        current = db.get_agent_task(tid)
                        self.assertTrue(db.finalize_task(
                            current["client_request_id"], current["revision"], "cancelled", "{}",
                            current["baseline_status"], boot_epoch=current["boot_epoch"],
                        ))
                    if recovery != "read":
                        with mock.patch.object(agent_dispatch, "_CURRENT_BOOT_EPOCH", "next-boot"):
                            dispatcher = AgentDispatcher(dispatcher._config, jm, state_db=db)
                    done = dispatcher.get_task_status(task_id=tid)
                    if recovery == "competing":
                        self.assertEqual(done["state"], "cancelled")
                    else:
                        self.assertEqual(done["state"], "succeeded")
                        self.assertEqual(done["review_bundle"]["verify_status"], "passed")
                    self.assertEqual(verify.call_args.kwargs["timeout_s"], 300)
                    self.assertEqual(db.get_agent_task(tid)["revision"], 3)
                finally:
                    jm.kill_all_running()
                    jm.close()
                    db.close()

    def test_pending_terminal_ignores_corrupt_and_extra_field_files_on_restart(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
            try:
                with mock.patch.object(db, "finalize_task", side_effect=OSError("busy")), \
                        mock.patch("agent_dispatch.run_verify_sync", return_value={"ok": True}):
                    res = dispatcher.dispatch_task(
                        project_root=proj, project_name="proj", preset="fake_cli", prompt="edit",
                        allowed_write_files=["app.py"], verify_profile="unit_ok", idempotency_key="lost-with-junk",
                    )
                    tid = res["task_id"]
                    self.assertTrue(dispatcher._wait_lifecycle_terminal(tid, timeout=10))
                folder = dispatcher._pending_folder()
                valid_files = list(folder.glob("*.json"))
                self.assertEqual(len(valid_files), 1)
                # 注入未知字段到有效补写记录，并额外写入损坏 JSON 与非法 orphaned 记录。
                payload = json.loads(valid_files[0].read_text(encoding="utf-8"))
                payload["unexpected_extra_key"] = "must-be-stripped"
                valid_files[0].write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
                (folder / "broken.json").write_text("{not-json", encoding="utf-8")
                invalid_utf8 = folder / "000-invalid-utf8.json"
                invalid_utf8.write_bytes(b"\xff\xfe")
                bad_req = "req-bad-orphan"
                dispatcher._pending_path(bad_req).write_text(json.dumps({
                    "client_request_id": bad_req, "expected_rev": 1, "boot_epoch": "e1",
                    "terminal_state": "orphaned", "bundle_json": "{}", "baseline_status": "clean",
                }), encoding="utf-8")
                with mock.patch.object(agent_dispatch, "_CURRENT_BOOT_EPOCH", "next-boot"):
                    restarted = AgentDispatcher(dispatcher._config, jm, state_db=db)
                done = restarted.get_task_status(task_id=tid)
                self.assertEqual(done["state"], "succeeded")
                self.assertFalse(valid_files[0].exists())
                self.assertNotIn(invalid_utf8, restarted._pending_retry_paths)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_normal_code_edit_without_secret_succeeds(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
            try:
                res = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="fake_cli",
                    prompt="normal code change",
                    allowed_write_files=["app.py"],
                    idempotency_key="rl-clean-1",
                )
                self.assertTrue(res.get("ok"), res)
                done = _wait_for_task_terminal(dispatcher, res["task_id"], timeout_s=8.0)
                self.assertEqual(done.get("state"), "succeeded", done)
                rb = done.get("review_bundle") or {}
                self.assertEqual(rb.get("redline_hits") or [], [], rb)
                self.assertFalse(rb.get("diff_secret_scan_truncated"), rb)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_scan_diff_added_secrets_truncates_on_size_or_line_cap_and_timeout(self) -> None:
        header = (
            "diff --git a/app.py b/app.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,0 +1,4500 @@\n"
        )
        # 1) 超过 4000 行上限（字节数低于 256KB）
        over_lines_diff = header + ("+x = 1\n" * 4200)
        # 2) 超过 256 KB 字节上限（行数低于 4000 行）
        over_bytes_diff = header + (f"+pad = '{'a' * 1024}'\n" * 300)
        self.assertGreater(len(over_bytes_diff.encode("utf-8")), 256 * 1024)

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td)
            base_head = _init_git_repo(root)
            with mock.patch.object(agent_dispatch, "_run_git_capture", return_value=(True, over_lines_diff)):
                hits_l, trunc_l = agent_dispatch._scan_diff_added_secrets(root, base_head, ["app.py"])
                self.assertEqual(hits_l, [])
                self.assertTrue(trunc_l)

            with mock.patch.object(agent_dispatch, "_run_git_capture", return_value=(True, over_bytes_diff)):
                hits_b, trunc_b = agent_dispatch._scan_diff_added_secrets(root, base_head, ["app.py"])
                self.assertEqual(hits_b, [])
                self.assertTrue(trunc_b)

            # 3) _run_git_capture 返回 (False, "")（模拟 1.5s 超时）安全降级返回 ([], True) 不抛异常
            with mock.patch.object(agent_dispatch, "_run_git_capture", return_value=(False, "")):
                res_timeout = agent_dispatch._scan_diff_added_secrets(root, base_head, ["app.py"])
                self.assertEqual(res_timeout, ([], True))

    def test_scan_diff_added_secrets_handles_plus_plus_lines_and_multi_hunk(self) -> None:
        # 回归：hunk 内新增 "++ /dev/null"（渲染为 "+++ /dev/null"）不得被误判为文件头，
        # 新增 "++<secret>"（渲染为 "+++<secret>"）不得被跳过，多 hunk 行号计算须精确。
        diff_out = (
            "diff --git a/app.py b/app.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -4,0 +5,3 @@\n"
            "+++ /dev/null\n"
            f'+API_TOKEN = "{_FAKE_SECRET}"\n'
            f"+++{_FAKE_SECRET}\n"
            "@@ -19,0 +22,2 @@\n"
            "+normal = 1\n"
            f'+SECOND = "{_FAKE_SECRET}"\n'
        )
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td)
            base_head = _init_git_repo(root)
            with mock.patch.object(agent_dispatch, "_run_git_capture", return_value=(True, diff_out)):
                hits, truncated = agent_dispatch._scan_diff_added_secrets(root, base_head, ["app.py"])
            self.assertFalse(truncated)
            self.assertEqual(hits, ["secret:app.py:L6", "secret:app.py:L7", "secret:app.py:L23"])
            self.assertTrue(all(_FAKE_SECRET not in h for h in hits))

    def test_scan_diff_over_64_files_excludes_pre_dirty_baseline(self) -> None:
        # 回归：changed_files 超过 64 个时省略 pathspec 走全量 git diff -U0，
        # 仍必须严格按 changed_files 白名单过滤，不得误报派发前基线脏文件中的凭据。
        changed_files = [f"mod_{i:02d}.py" for i in range(65)]
        diff_out = (
            "diff --git a/pre_dirty_secret.py b/pre_dirty_secret.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/pre_dirty_secret.py\n"
            "+++ b/pre_dirty_secret.py\n"
            "@@ -1,0 +2,1 @@\n"
            f'+BASELINE_TOKEN = "{_FAKE_SECRET}"\n'
            "diff --git a/mod_00.py b/mod_00.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/mod_00.py\n"
            "+++ b/mod_00.py\n"
            "@@ -1,0 +2,1 @@\n"
            "+OK = 1\n"
            "diff --git a/mod_64.py b/mod_64.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/mod_64.py\n"
            "+++ b/mod_64.py\n"
            "@@ -2,0 +3,1 @@\n"
            f'+NEW_TOKEN = "{_FAKE_SECRET}"\n'
        )
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td)
            base_head = _init_git_repo(root)
            with mock.patch.object(agent_dispatch, "_run_git_capture", return_value=(True, diff_out)) as spy_cap:
                hits, truncated = agent_dispatch._scan_diff_added_secrets(root, base_head, changed_files)
            self.assertEqual(spy_cap.call_count, 1)
            git_args = spy_cap.call_args[0][1]
            self.assertNotIn("--", git_args, f"超过 64 文件应省略 pathspec: {git_args!r}")
            self.assertFalse(truncated)
            self.assertEqual(hits, ["secret:mod_64.py:L3"])
            self.assertTrue(all("pre_dirty_secret.py" not in h for h in hits))

    def test_oversized_diff_and_timeout_mark_truncated_without_blocking_task(self) -> None:
        header = (
            "diff --git a/app.py b/app.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,0 +1,4500 @@\n"
        )
        oversized_diff = header + (f"+v = '{'x' * 70}'\n" * 4200)
        scenarios = [
            ("oversized", (True, oversized_diff)),
            ("timeout", (False, "")),
        ]
        real_capture = agent_dispatch._run_git_capture

        for label, fake_ret in scenarios:
            with self.subTest(scenario=label):
                with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                    proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
                    intercepted = 0

                    def _wrapped_capture(
                        project_root: Path,
                        args: list[str],
                        *,
                        timeout_s: float = 5.0,
                    ) -> tuple[bool, str]:
                        nonlocal intercepted
                        if _is_content_diff_git_args(args):
                            intercepted += 1
                            return fake_ret
                        return real_capture(project_root, args, timeout_s=timeout_s)

                    try:
                        with mock.patch.object(agent_dispatch, "_run_git_capture", side_effect=_wrapped_capture):
                            res = dispatcher.dispatch_task(
                                project_root=proj,
                                project_name="proj",
                                preset="fake_cli",
                                prompt=f"diff degradation {label}",
                                allowed_write_files=["app.py"],
                                idempotency_key=f"rl-deg-{label}",
                            )
                            self.assertTrue(res.get("ok"), res)
                            done = _wait_for_task_terminal(dispatcher, res["task_id"], timeout_s=8.0)

                        self.assertGreaterEqual(intercepted, 1, "未命中 diff 正文扫描调用")
                        self.assertEqual(done.get("state"), "succeeded", done)
                        rb = done.get("review_bundle") or {}
                        self.assertTrue(rb.get("diff_secret_scan_truncated"), rb)
                        self.assertEqual(rb.get("redline_hits") or [], [], rb)
                    finally:
                        jm.kill_all_running()
                        jm.close()
                        db.close()

    def test_pending_terminal_read_oserror_preserves_task_and_reconciles_when_readable(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
            try:
                with mock.patch.object(db, "finalize_task", side_effect=OSError("busy")), \
                        mock.patch("agent_dispatch.run_verify_sync", return_value={"ok": True}):
                    res = dispatcher.dispatch_task(
                        project_root=proj, project_name="proj", preset="fake_cli", prompt="edit",
                        allowed_write_files=["app.py"], verify_profile="unit_ok", idempotency_key="io-err-task",
                    )
                    tid = res["task_id"]
                    self.assertTrue(dispatcher._wait_lifecycle_terminal(tid, timeout=10))
                before = db.get_agent_task(tid)
                self.assertEqual(before["state"], "running")

                # 插入另一条无 pending 文件的旧运行任务，验证仅受保护任务免于被标为 orphaned
                db.create_agent_task_if_absent(
                    task_id="agt_unprotected_stale",
                    client_request_id="req_unprotected_stale",
                    channel="gemini",
                    source="mcp",
                    project_name="proj",
                    project_root=str(proj),
                    preset="fake_cli",
                    state="running",
                    boot_epoch=before["boot_epoch"],
                    baseline_status="clean",
                )

                # The oldest run must still be protected after newer active rows fill the history list.
                for i in range(500):
                    db.create_agent_task_if_absent(
                        task_id=f"agt_newer_{i}",
                        client_request_id=f"req_newer_{i}",
                        state="running",
                        boot_epoch=before["boot_epoch"],
                        created_at=before["created_at"] + i + 1,
                    )

                pending_files = list(dispatcher._pending_folder().glob("*.json"))
                self.assertEqual(len(pending_files), 1)
                pending_file = pending_files[0]
                orig_read_text = Path.read_text

                def _fail_pending_read(path_self: Path, *args, **kwargs):
                    if path_self == pending_file:
                        raise OSError("temporary file lock")
                    return orig_read_text(path_self, *args, **kwargs)

                with mock.patch.object(agent_dispatch, "_CURRENT_BOOT_EPOCH", "next-boot"), \
                        mock.patch.object(Path, "read_text", autospec=True, side_effect=_fail_pending_read):
                    restarted = AgentDispatcher(dispatcher._config, jm, state_db=db)
                    self.assertEqual(restarted.get_task_status(task_id=tid)["state"], "running")
                    self.assertIn(tid, restarted._status_cache)

                self.assertTrue(pending_file.exists())
                still_running = db.get_agent_task(tid)
                self.assertEqual(still_running["state"], "running")
                self.assertEqual(still_running["revision"], before["revision"])
                self.assertEqual(still_running["boot_epoch"], before["boot_epoch"])
                self.assertEqual(db.get_agent_task("agt_unprotected_stale")["state"], "orphaned")

                # 恢复可读后，_reconcile_terminal 补写真实终态且清理文件（只写一次）
                done = restarted.get_task_status(task_id=tid)
                self.assertEqual(done["state"], "succeeded")
                self.assertFalse(pending_file.exists())
                self.assertEqual(db.get_agent_task(tid)["revision"], before["revision"] + 1)
                done_again = restarted.get_task_status(task_id=tid)
                self.assertEqual(done_again["state"], "succeeded")
                self.assertEqual(db.get_agent_task(tid)["revision"], before["revision"] + 1)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_pending_terminal_finalize_operational_error_does_not_abort_attach_and_retries(self) -> None:
        import sqlite3

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
            try:
                with mock.patch.object(db, "finalize_task", side_effect=OSError("busy")), \
                        mock.patch("agent_dispatch.run_verify_sync", return_value={"ok": True}):
                    res1 = dispatcher.dispatch_task(
                        project_root=proj, project_name="proj", preset="fake_cli", prompt="edit1",
                        allowed_write_files=["app.py"], verify_profile="unit_ok", idempotency_key="op-err-1",
                    )
                    tid1 = res1["task_id"]
                    self.assertTrue(dispatcher._wait_lifecycle_terminal(tid1, timeout=10))
                    res2 = dispatcher.dispatch_task(
                        project_root=proj, project_name="proj", preset="fake_cli", prompt="edit2",
                        allowed_write_files=["app.py"], verify_profile="unit_ok", idempotency_key="op-err-2",
                    )
                    tid2 = res2["task_id"]
                    self.assertTrue(dispatcher._wait_lifecycle_terminal(tid2, timeout=10))

                row1_before = db.get_agent_task(tid1)
                req1 = row1_before["client_request_id"]
                orig_finalize = db.finalize_task

                def _fail_req1_once(client_request_id, *args, **kwargs):
                    if client_request_id == req1:
                        raise sqlite3.OperationalError("database is locked")
                    return orig_finalize(client_request_id, *args, **kwargs)

                with mock.patch.object(agent_dispatch, "_CURRENT_BOOT_EPOCH", "next-boot"), \
                        mock.patch.object(db, "finalize_task", side_effect=_fail_req1_once):
                    restarted = AgentDispatcher(dispatcher._config, jm, state_db=db)

                # req2 不被 req1 异常中断，已在启动阶段补写成功；req1 保留 running 与原 revision
                self.assertEqual(db.get_agent_task(tid2)["state"], "succeeded")
                row1_mid = db.get_agent_task(tid1)
                self.assertEqual(row1_mid["state"], "running")
                self.assertEqual(row1_mid["revision"], row1_before["revision"])
                self.assertEqual(row1_mid["boot_epoch"], row1_before["boot_epoch"])
                self.assertTrue(restarted._pending_path(req1).exists())

                # DB 恢复后，后续状态查询触发 _reconcile_terminal 补写成功
                done1 = restarted.get_task_status(task_id=tid1)
                self.assertEqual(done1["state"], "succeeded")
                self.assertFalse(restarted._pending_path(req1).exists())
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_reconcile_terminal_emits_toast_once_same_boot_and_skips_cross_restart(self) -> None:
        import sqlite3

        # 1) 同 boot_epoch 内补写成功：仅触发一次 _emit_terminal_event_and_toast
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
            try:
                with mock.patch.object(db, "finalize_task", side_effect=OSError("busy")), \
                        mock.patch("agent_dispatch.run_verify_sync", return_value={"ok": True}), \
                        mock.patch.object(agent_dispatch, "_notify_task_terminal_toast") as toast_mock:
                    res = dispatcher.dispatch_task(
                        project_root=proj, project_name="proj", preset="fake_cli", prompt="edit",
                        allowed_write_files=["app.py"], verify_profile="unit_ok", idempotency_key="toast-same-boot",
                    )
                    tid = res["task_id"]
                    self.assertTrue(dispatcher._wait_lifecycle_terminal(tid, timeout=10))
                    self.assertEqual(toast_mock.call_count, 0)

                with mock.patch.object(agent_dispatch, "_notify_task_terminal_toast") as toast_mock:
                    done1 = dispatcher.get_task_status(task_id=tid)
                    done2 = dispatcher.get_task_status(task_id=tid)
                self.assertEqual(done1["state"], "succeeded")
                self.assertEqual(done2["state"], "succeeded")
                self.assertEqual(toast_mock.call_count, 1)
                self.assertEqual(toast_mock.call_args[0][0]["state"], "succeeded")
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

        # 2) 跨重启后经 _reconcile_terminal 延迟补写：不追发历史桌面 Toast
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj, _, _, dispatcher, jm, db = self._setup_git_dispatcher(td, mode="edit_app_clean")
            try:
                with mock.patch.object(db, "finalize_task", side_effect=OSError("busy")), \
                        mock.patch("agent_dispatch.run_verify_sync", return_value={"ok": True}):
                    res = dispatcher.dispatch_task(
                        project_root=proj, project_name="proj", preset="fake_cli", prompt="edit",
                        allowed_write_files=["app.py"], verify_profile="unit_ok", idempotency_key="toast-cross-boot",
                    )
                    tid = res["task_id"]
                    self.assertTrue(dispatcher._wait_lifecycle_terminal(tid, timeout=10))

                with mock.patch.object(agent_dispatch, "_CURRENT_BOOT_EPOCH", "next-boot"), \
                        mock.patch.object(db, "finalize_task", side_effect=sqlite3.OperationalError("locked")):
                    restarted = AgentDispatcher(dispatcher._config, jm, state_db=db)

                with mock.patch.object(agent_dispatch, "_notify_task_terminal_toast") as toast_mock:
                    done = restarted.get_task_status(task_id=tid)
                self.assertEqual(done["state"], "succeeded")
                self.assertEqual(toast_mock.call_count, 0)
            finally:
                jm.kill_all_running()
                jm.close()
                db.close()

    def test_scan_diff_added_secrets_skips_binary_untracked_and_continues_to_git_diff(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td)
            base_head = _init_git_repo(root)
            # 修改已跟踪文件 app.py 注入凭据（应由 git diff 检出）
            (root / "app.py").write_text(f'print("hello")\nTRACKED_SECRET = "{_FAKE_SECRET}"\n', encoding="utf-8")
            # 写入 >256 KB 二进制未跟踪文件（前 8KB 含 NUL，应跳过且不计入 256 KB 预算）
            (root / "blob.bin").write_bytes(b"\x00BIN" + b"\xff" * (agent_dispatch._DIFF_SECRET_SCAN_MAX_BYTES + 4096))
            # 写入位于子目录的文本未跟踪文件，并用非规范路径验证归一化匹配
            sub = root / "sub"
            sub.mkdir()
            (sub / "fresh.py").write_text(f'UNTRACKED_SECRET = "{_FAKE_SECRET}"\n', encoding="utf-8")

            hits, truncated = agent_dispatch._scan_diff_added_secrets(
                root,
                base_head,
                ["blob.bin", "sub/fresh.py", "app.py"],
                untracked=("blob.bin", ".\\sub\\fresh.py"),
            )
            self.assertFalse(truncated)
            self.assertIn("secret:sub/fresh.py:L1", hits)
            self.assertTrue(any(h.startswith("secret:app.py:L") for h in hits), hits)

            # 再验证：当未跟踪文本超过 256 KB 预算时仅标记 truncated 并 break，后续 git diff 仍照常检出
            (root / "huge_text.txt").write_text("a" * (agent_dispatch._DIFF_SECRET_SCAN_MAX_BYTES + 1024), encoding="utf-8")
            hits_trunc, truncated2 = agent_dispatch._scan_diff_added_secrets(
                root,
                base_head,
                ["huge_text.txt", "app.py"],
                untracked=("huge_text.txt",),
            )
            self.assertTrue(truncated2)
            self.assertTrue(any(h.startswith("secret:app.py:L") for h in hits_trunc), hits_trunc)


class TestOrchestratorTriggerPointerConsistency(unittest.TestCase):
    """组 4：server.py 触发指针与双通道（Gemini + ChatGPT）文档一致性。"""

    def test_dual_channel_instructions_include_pointer_only_when_dispatch_enabled(self) -> None:
        for enable_dispatch in (True, False):
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
                 mock.patch.object(Path, "home", return_value=Path(tmp)):
                root = Path(tmp)
                cfg_a = GatewayConfig(
                    project_root=root,
                    data_dir=root / "data",
                    public_base_url="https://example.test",
                    login_password="offline-test",
                    enable_dispatch=enable_dispatch,
                )
                cfg_b = replace(
                    cfg_a,
                    public_base_url=cfg_a.public_base_url + "/gpt",
                    data_dir=root / "data-gpt",
                )
                host = build_v3_host_app(cfg_a, cfg_b, projects_file=root / "projects.json")
                try:
                    for app in (host.state.app_a, host.state.app_b):
                        mcp = app.state.mcp
                        instructions = mcp.instructions or ""
                        tools = asyncio.run(mcp.list_tools())
                        schemas = {t.name: t.inputSchema for t in tools}
                        with self.subTest(channel=app.state.channel_id, enable_dispatch=enable_dispatch):
                            self.assertEqual(_instruction_errors(instructions, schemas), [])
                            if enable_dispatch:
                                self.assertIn(_ORCHESTRATOR_TRIGGER_LINE, instructions)
                            else:
                                self.assertNotIn(_ORCHESTRATOR_TRIGGER_LINE, instructions)
                finally:
                    host.state.close_v3_resources()


if __name__ == "__main__":
    unittest.main()
