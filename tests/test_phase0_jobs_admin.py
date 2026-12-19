"""Phase 0-A 单元测试：jobs.py 事件驱动等待/句柄单一所有权/内存直读/清理节流，及 admin.py 异步卸载。"""
from __future__ import annotations

from tests.helpers.gateway_test_env import admin_client
import asyncio
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import admin as admin_mod
import jobs as jobs_mod
from config import GatewayConfig
from jobs import JobManager, _LiveJob
from server import build_app
from v3_state.db import StateDB


def _py_cmd(args: str) -> str:
    prefix = f'& "{sys.executable}"' if os.name == "nt" else f'"{sys.executable}"'
    return f"{prefix} {args}"


class _BlockingBytesPipe(io.BytesIO):
    """阻塞到进程退出信号后返回 EOF 的伪管道，用于验证管道路径下的 kill_job 语义。"""

    def __init__(self, exited: threading.Event, data: bytes = b"") -> None:
        super().__init__(data)
        self._exited = exited

    def read(self, size: int = -1) -> bytes:
        chunk = super().read(size)
        if chunk:
            return chunk
        self._exited.wait()
        return b""


class _FakeShortProc:
    """可控退出时机的轻量伪子进程，用于精确测量 _monitor_loop 事件驱动唤醒延迟。"""

    def __init__(
        self,
        exit_after_s: float = 0.03,
        returncode: int = 0,
        output: bytes = b"ok\n",
    ) -> None:
        self.pid = 99999
        self._exit_at = time.monotonic() + exit_after_s
        self._rc = returncode
        self._exited = threading.Event()
        self.stdout = io.BytesIO(output)
        t = threading.Timer(exit_after_s, self._exited.set)
        t.daemon = True
        t.start()

    def poll(self) -> int | None:
        return self._rc if self._exited.is_set() else None

    def wait(self, timeout: float | None = None) -> int:
        if self._exited.wait(timeout=timeout):
            return self._rc
        raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout or 0.0)


class _FakeBlockingProc:
    """可控外部终止的伪子进程，用于验证 kill_job 与 _monitor_loop 句柄单一所有权。"""

    def __init__(self) -> None:
        self.pid = 88888
        self._exited = threading.Event()
        self._rc: int | None = None
        self.stdout = _BlockingBytesPipe(self._exited)

    def terminate_now(self, rc: int = 1) -> None:
        self._rc = rc
        self._exited.set()

    def poll(self) -> int | None:
        return self._rc if self._exited.is_set() else None

    def wait(self, timeout: float | None = None) -> int:
        if self._exited.wait(timeout=timeout):
            return self._rc if self._rc is not None else 1
        raise subprocess.TimeoutExpired(cmd="fake-block", timeout=timeout or 0.0)


class Phase0JobsAndAdminTests(unittest.TestCase):
    def test_01_list_jobs_running_only_reads_memory_without_iterdir(self) -> None:
        """① list_jobs(include_finished=False) 直接从内存读取，绝不触发 jobs_dir.iterdir()。"""
        with tempfile.TemporaryDirectory() as td:
            jm = JobManager(Path(td) / "_gw_data")

            # 在磁盘上放一个历史终态目录，验证不会被扫描
            hist_dir = jm.jobs_dir / "job_20260101_000000_aaaaaa"
            hist_dir.mkdir(parents=True, exist_ok=True)
            (hist_dir / "meta.json").write_text(
                json.dumps(
                    {
                        "job_id": "job_20260101_000000_aaaaaa",
                        "kind": "exec",
                        "state": "completed",
                        "exit_code": 0,
                        "created_at": 100.0,
                    }
                ),
                encoding="utf-8",
            )

            # 在内存注入 1 个 running 和 1 个已完成作业
            run_id = "job_20261202_120001_111111"
            done_id = "job_20261202_120002_222222"
            jm._live[run_id] = _LiveJob(
                job_id=run_id,
                meta={
                    "job_id": run_id,
                    "kind": "exec",
                    "profile": None,
                    "command": "echo run",
                    "state": "running",
                    "exit_code": None,
                    "duration_ms": 120,
                    "idle_seconds": 0.1,
                    "created_at": 200.0,
                },
                meta_path=jm.jobs_dir / run_id / "meta.json",
                log_path=jm.jobs_dir / run_id / "output.log",
            )
            jm._live[done_id] = _LiveJob(
                job_id=done_id,
                meta={
                    "job_id": done_id,
                    "kind": "exec",
                    "profile": None,
                    "command": "echo done",
                    "state": "completed",
                    "exit_code": 0,
                    "duration_ms": 50,
                    "idle_seconds": 0.0,
                    "created_at": 300.0,
                },
                meta_path=jm.jobs_dir / done_id / "meta.json",
                log_path=jm.jobs_dir / done_id / "output.log",
            )

            orig_iterdir = Path.iterdir

            def _forbid_jobs_iterdir(path_self: Path):
                if path_self == jm.jobs_dir:
                    raise AssertionError("list_jobs(include_finished=False) 不应调用 jobs_dir.iterdir()")
                return orig_iterdir(path_self)

            with mock.patch.object(Path, "iterdir", autospec=True, side_effect=_forbid_jobs_iterdir):
                res = jm.list_jobs(include_finished=False, limit=10)

            self.assertTrue(res["ok"])
            self.assertEqual(res["count"], 1)
            self.assertEqual(len(res["jobs"]), 1)
            item = res["jobs"][0]
            self.assertEqual(item["job_id"], run_id)
            self.assertEqual(item["state"], "running")
            self.assertIsNone(item["exit_code"])
            core_keys = {
                "job_id",
                "kind",
                "profile",
                "command",
                "state",
                "exit_code",
                "duration_ms",
                "idle_seconds",
                "created_at",
            }
            self.assertTrue(core_keys.issubset(set(item.keys())))
            for obs_key in ("health_status", "anomalies", "cpu_pct", "active_processes"):
                self.assertIn(obs_key, item)

    def test_02_event_driven_wait_wakes_far_under_250ms(self) -> None:
        """② 短命令退出唤醒耗时显著小于 250ms（事件驱动 proc.wait(timeout=0.25)）。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            jm = JobManager(proj / "_gw_data")

            fake_proc = _FakeShortProc(exit_after_s=0.03, returncode=0, output=b"ok\n")

            def _fake_spawn(argv, *, cwd, env=None, stdin_path=None, **kwargs):
                return fake_proc, None

            with mock.patch.object(jobs_mod, "spawn_in_job_object", side_effect=_fake_spawn):
                t0 = time.monotonic()
                live, err = jm.start_job(
                    kind="exec",
                    command="fake-short",
                    project_root=proj,
                    cwd=proj,
                    job_max_s=10,
                )
                self.assertIsNone(err)
                assert live is not None
                asyncio.run(jm.wait_for_initial(live, wait_s=2.0))
                elapsed_ms = (time.monotonic() - t0) * 1000.0

            self.assertTrue(live.done_event.wait(timeout=0.5))
            self.assertEqual(live.meta["state"], "completed")
            self.assertEqual(live.meta["exit_code"], 0)
            # 30ms 退出 + 极短调度开销，应显著低于原来的 250ms 轮询延迟
            self.assertLess(elapsed_ms, 180.0, f"事件驱动唤醒过慢: {elapsed_ms:.1f}ms")

    def test_03_kill_job_uses_done_event_and_single_close_handle(self) -> None:
        """③ kill_job 在存在 job_handle 时调用 terminate_job_only、使用 done_event 等待且绝不双重关闭句柄。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            jm = JobManager(proj / "_gw_data")

            fake_proc = _FakeBlockingProc()
            fake_handle = 0x123456
            closed_handles: list[int | None] = []
            job_term_calls: list[int | None] = []
            term_calls: list[tuple[object, int | None]] = []

            def _fake_spawn(argv, *, cwd, env=None, stdin_path=None, **kwargs):
                return fake_proc, fake_handle

            def _fake_close(jh: int | None) -> None:
                if jh is not None:
                    closed_handles.append(jh)

            def _fake_terminate_job_only(jh: int | None) -> bool:
                job_term_calls.append(jh)
                fake_proc.terminate_now(rc=1)
                return True

            def _fake_terminate(proc, jh: int | None = None) -> bool:
                term_calls.append((proc, jh))
                proc.terminate_now(rc=1)
                if jh is not None:
                    closed_handles.append(jh)
                return True

            with (
                mock.patch.object(jobs_mod, "spawn_in_job_object", side_effect=_fake_spawn),
                mock.patch.object(jobs_mod, "close_job_handle", side_effect=_fake_close),
                mock.patch.object(jobs_mod, "terminate_job_only", side_effect=_fake_terminate_job_only),
                mock.patch.object(jobs_mod, "terminate_process_tree", side_effect=_fake_terminate),
            ):
                live, err = jm.start_job(
                    kind="exec",
                    command="fake-long",
                    project_root=proj,
                    cwd=proj,
                    job_max_s=30,
                )
                self.assertIsNone(err)
                assert live is not None
                # 等待监控线程进入 proc.wait
                time.sleep(0.05)

                wait_called = False
                orig_wait = live.done_event.wait

                def _spy_wait(timeout: float | None = None) -> bool:
                    nonlocal wait_called
                    wait_called = True
                    return orig_wait(timeout=timeout)

                with mock.patch.object(live.done_event, "wait", side_effect=_spy_wait):
                    res = jm.kill_job(live.job_id)

            self.assertTrue(res["ok"], res)
            self.assertEqual(res["state"], "killed")
            self.assertFalse(res["already_finished"])
            self.assertTrue(res["tree_kill_confirmed"])
            self.assertTrue(wait_called, "kill_job 应通过 live.done_event.wait 等待终态")
            self.assertTrue(live.done_event.is_set(), "_monitor_loop 退出时应设置 done_event")
            # 存在 job_handle 时应优先调用 terminate_job_only（不关闭句柄），无需回退 terminate_process_tree
            self.assertEqual(job_term_calls, [fake_handle], f"job_term_calls={job_term_calls}")
            self.assertEqual(term_calls, [], f"term_calls={term_calls}")
            # job_handle 仅被 _monitor_loop 关闭一次，杜绝双重 CloseHandle
            self.assertEqual(closed_handles, [fake_handle], f"closed_handles={closed_handles}")
            # 终态作业应已从 _live 中清理，防止内存泄漏
            with jm._lock:
                self.assertNotIn(live.job_id, jm._live)

    def test_04_prune_old_jobs_throttle_and_nonblocking_lock(self) -> None:
        """④ _prune_old_jobs 非阻塞锁与 60s 冷却节流生效。"""
        with tempfile.TemporaryDirectory() as td:
            jm = JobManager(Path(td) / "_gw_data")

            scan_count = 0
            orig_iterdir = Path.iterdir

            def _counting_iterdir(path_self: Path):
                nonlocal scan_count
                if path_self == jm.jobs_dir:
                    scan_count += 1
                return orig_iterdir(path_self)

            fake_mono = [1000.0]
            with (
                mock.patch.object(Path, "iterdir", autospec=True, side_effect=_counting_iterdir),
                mock.patch.object(jobs_mod.time, "monotonic", side_effect=lambda: fake_mono[0]),
            ):
                # 首次调用触发扫描
                jm._prune_old_jobs()
                self.assertEqual(scan_count, 1)

                # 30 秒内再次调用被 60s 冷却拦截，不扫描目录
                fake_mono[0] = 1030.0
                jm._prune_old_jobs()
                self.assertEqual(scan_count, 1)

                # 超过 60 秒后，若 _prune_lock 已被占用，非阻塞锁直接跳过不阻塞
                fake_mono[0] = 1065.0
                acquired = jm._prune_lock.acquire(blocking=False)
                self.assertTrue(acquired)
                try:
                    jm._prune_old_jobs()
                    self.assertEqual(scan_count, 1)
                finally:
                    jm._prune_lock.release()

                # 释放锁后再次调用，超过 60s 冷却允许扫描
                jm._prune_old_jobs()
                self.assertEqual(scan_count, 2)

    def test_05_admin_async_routes_live_state_and_kill(self) -> None:
        """⑤ admin.py 的 live_state / exec_kill_job / exec_kill_all 异步路由正常且卸载至线程池。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            data_dir = proj / "_gw_data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                enable_dispatch=False,
            )
            cfg.arm_exec(60)
            app = build_app(cfg)
            jm: JobManager = app.state.job_manager

            client = admin_client(app)

            to_thread_funcs: list[object] = []
            orig_to_thread = asyncio.to_thread

            async def _spy_to_thread(func, /, *args, **kwargs):
                to_thread_funcs.append(func)
                return await orig_to_thread(func, *args, **kwargs)

            # 1. live_state 默认不拉取 list_backups（切断高频锁争抢），仅 load_projects 走 asyncio.to_thread；
            # 显式传 ?topics=backups 时才卸载调用 list_backups。
            with (
                mock.patch.object(admin_mod, "get_projects_snapshot_if_fresh", return_value=None),
                mock.patch.object(admin_mod.asyncio, "to_thread", side_effect=_spy_to_thread),
            ):
                r_live = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_live.status_code, 200)
            body = r_live.json()
            self.assertTrue(body["ok"])
            self.assertEqual(body["running_jobs"], [])
            self.assertTrue(
                any(getattr(f, "__name__", "") == "_collect_channel_sync" for f in to_thread_funcs),
                msg=f"expected _collect_channel_sync in {to_thread_funcs!r}",
            )
            self.assertNotIn(admin_mod.list_backups, to_thread_funcs)

            to_thread_funcs.clear()
            with mock.patch.object(admin_mod.asyncio, "to_thread", side_effect=_spy_to_thread):
                r_live_bk = client.get("/admin/live_state?topics=backups", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_live_bk.status_code, 200)
            self.assertIn(admin_mod.list_backups, to_thread_funcs)

            # 2. 启动一个长睡眠真实进程，通过 /admin/exec/kill_job 终止并验证走 asyncio.to_thread
            live1, err1 = jm.start_job(
                kind="exec",
                command=_py_cmd('-c "import time; time.sleep(30)"'),
                project_root=proj,
                cwd=proj,
                job_max_s=60,
            )
            self.assertIsNone(err1)
            assert live1 is not None
            self.addCleanup(lambda: jm.kill_job(live1.job_id))

            # live_state 内存直读应能看到该运行中作业
            r_live2 = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_live2.status_code, 200)
            running_ids = [j["job_id"] for j in r_live2.json()["running_jobs"]]
            self.assertIn(live1.job_id, running_ids)

            to_thread_funcs.clear()
            with mock.patch.object(admin_mod.asyncio, "to_thread", side_effect=_spy_to_thread):
                r_kill = client.post(
                    "/admin/api/action",
                    json={"op": "kill_job", "job_id": live1.job_id},
                    headers={"Origin": "http://127.0.0.1:8788", "X-Gateway-CSRF": "1"},
                )
            self.assertEqual(r_kill.status_code, 200)
            self.assertTrue(r_kill.json().get("ok"))
            self.assertIn(jm.kill_job, to_thread_funcs)
            self.assertTrue(live1.done_event.wait(timeout=2.0))
            self.assertEqual(live1.meta["state"], "killed")

            # 3. 启动另一个长睡眠进程，通过 /admin/exec/kill_all 终止并验证走 asyncio.to_thread
            live2, err2 = jm.start_job(
                kind="exec",
                command=_py_cmd('-c "import time; time.sleep(30)"'),
                project_root=proj,
                cwd=proj,
                job_max_s=60,
            )
            self.assertIsNone(err2)
            assert live2 is not None
            self.addCleanup(lambda: jm.kill_job(live2.job_id))

            to_thread_funcs.clear()
            with mock.patch.object(admin_mod.asyncio, "to_thread", side_effect=_spy_to_thread):
                r_kill_all = client.post(
                    "/admin/api/action",
                    json={"op": "kill_all"},
                    headers={"Origin": "http://127.0.0.1:8788", "X-Gateway-CSRF": "1"},
                )
            self.assertEqual(r_kill_all.status_code, 200)
            self.assertTrue(r_kill_all.json().get("ok"))
            self.assertIn(jm.kill_all_running, to_thread_funcs)
            self.assertTrue(live2.done_event.wait(timeout=2.0))
            self.assertEqual(live2.meta["state"], "killed")

    def test_06_live_dict_evicts_terminal_job_and_falls_back_to_disk(self) -> None:
        """⑥ 作业进入终态后 _live 不残留条目，且 get_job_output / kill_job / list_jobs 正确回落磁盘 meta.json。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            jm = JobManager(proj / "_gw_data")

            fake_proc = _FakeShortProc(exit_after_s=0.02, returncode=0, output=b"hello-finished\n")

            def _fake_spawn(argv, *, cwd, env=None, stdin_path=None, **kwargs):
                return fake_proc, None

            with mock.patch.object(jobs_mod, "spawn_in_job_object", side_effect=_fake_spawn):
                live, err = jm.start_job(
                    kind="exec",
                    command="fake-done",
                    project_root=proj,
                    cwd=proj,
                    job_max_s=10,
                )
                self.assertIsNone(err)
                assert live is not None
                self.assertTrue(live.done_event.wait(timeout=1.0))

            # 等待 finally 中 done_event.set() 之后的 pop 完成
            deadline = time.monotonic() + 0.5
            while time.monotonic() < deadline:
                with jm._lock:
                    if live.job_id not in jm._live:
                        break
                time.sleep(0.01)

            with jm._lock:
                self.assertNotIn(live.job_id, jm._live, "终态作业不应残留在 _live 中")

            # _live 中不存在时，get_job_output / kill_job / list_jobs 均应回落磁盘正常响应
            out = asyncio.run(jm.get_job_output(live.job_id, wait_s=0))
            self.assertTrue(out["ok"], out)
            self.assertEqual(out["state"], "completed")
            self.assertIn("hello-finished", out["output"])

            kres = jm.kill_job(live.job_id)
            self.assertTrue(kres["ok"], kres)
            self.assertTrue(kres["already_finished"])
            self.assertEqual(kres["state"], "completed")

            lres = jm.list_jobs(include_finished=True, limit=10)
            self.assertTrue(lres["ok"], lres)
            self.assertIn(live.job_id, [j["job_id"] for j in lres["jobs"]])

    def test_07_api_action_offloads_switch_and_write_toggles_to_thread(self) -> None:
        """⑦ /admin/api/action 的 switch / toggle_write / toggle_project_write 均经 asyncio.to_thread 卸载。"""
        with tempfile.TemporaryDirectory() as td, StateDB(data_dir=Path(td) / "_gw_data") as db:
            base = Path(td)
            proj1 = base / "proj1"
            proj2 = base / "proj2"
            proj1.mkdir()
            proj2.mkdir()
            data_dir = base / "_gw_data"
            data_dir.mkdir(exist_ok=True)
            (data_dir / "projects.json").write_text(
                json.dumps(
                    {
                        "active": "p1",
                        "default": "p1",
                        "projects": {"p1": str(proj1), "p2": str(proj2)},
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj1,
                data_dir=data_dir,
                login_password="pw",
                allow_write=False,
                enable_dispatch=False,
            )
            app = build_app(cfg, projects_file=data_dir / "projects.json", shared_state_db=db)
            client = admin_client(app)
            headers = {
                "Origin": "http://127.0.0.1:8788",
                "X-Gateway-CSRF": "1",
            }

            to_thread_funcs: list[object] = []
            orig_to_thread = asyncio.to_thread

            async def _spy_to_thread(func, /, *args, **kwargs):
                to_thread_funcs.append(func)
                return await orig_to_thread(func, *args, **kwargs)

            with mock.patch.object(admin_mod.asyncio, "to_thread", side_effect=_spy_to_thread):
                # 1. switch
                to_thread_funcs.clear()
                r_sw = client.post("/admin/api/action", json={"op": "switch", "name": "p2"}, headers=headers)
                self.assertEqual(r_sw.status_code, 200, r_sw.text)
                self.assertTrue(r_sw.json()["ok"])
                self.assertEqual(r_sw.json()["current_project"], "p2")
                self.assertIn(admin_mod.update_projects, to_thread_funcs)

                # 2. toggle_write
                to_thread_funcs.clear()
                r_tw = client.post("/admin/api/action", json={"op": "toggle_write"}, headers=headers)
                self.assertEqual(r_tw.status_code, 200, r_tw.text)
                self.assertTrue(r_tw.json()["ok"])
                self.assertTrue(r_tw.json()["allow_write"])
                self.assertTrue(
                    admin_mod.save_allow_write in to_thread_funcs
                    or any(getattr(fn, "__name__", "") == "_persist_and_apply_write" for fn in to_thread_funcs),
                    to_thread_funcs,
                )

                # 3. toggle_project_write
                to_thread_funcs.clear()
                r_tpw = client.post(
                    "/admin/api/action",
                    json={"op": "toggle_project_write", "name": "p2", "channel": "gemini",
                          "expected_enabled": False, "enabled": True, "expected_root": str(proj2.resolve())},
                    headers=headers,
                )
                self.assertEqual(r_tpw.status_code, 200, r_tpw.text)
                self.assertTrue(r_tpw.json()["ok"])
                self.assertTrue(r_tpw.json()["writable"])
                self.assertIn(admin_mod.load_projects, to_thread_funcs)
                self.assertTrue(
                    admin_mod.save_writable_projects in to_thread_funcs
                    or any(getattr(fn, "__name__", "") == "toggle_channel_project" for fn in to_thread_funcs),
                    to_thread_funcs,
                )


if __name__ == "__main__":
    unittest.main()
