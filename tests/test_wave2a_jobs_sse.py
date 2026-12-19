"""Wave 2A-4 单元测试：win_job 无竞态派生、事件驱动采集、三条件唤醒、流式诊断与 SSE 总线。"""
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
from typing import Any, Sequence
from unittest import mock

from starlette.applications import Starlette
from starlette.testclient import TestClient

import admin as admin_mod
import jobs as jobs_mod
import redact as redact_mod
import verify_runner
import win_job
from config import GatewayConfig, session_token


class _FakeContractStateDB:
    """模拟 Wave 2A-3 约定的 StateDB Jobs/Audit 接口，用于验证 StateDB 唯一事实源。"""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.jobs: dict[str, dict[str, Any]] = {}
        self.record_calls: list[tuple[dict[str, Any], bool]] = []
        self.audits: list[dict[str, Any]] = []
        self.orphaned_calls: list[str] = []
        self.deleted_ids: list[str] = []

    def record_job(self, job: dict[str, Any] | None = None, *, wait: bool = True, **kwargs: Any) -> str:
        payload = dict(job or {})
        payload.update(kwargs)
        jid = str(payload["job_id"])
        with self.lock:
            existing = dict(self.jobs.get(jid, {}))
            for k, v in payload.items():
                if v not in (None, "") or k not in existing:
                    existing[k] = v
            self.jobs[jid] = existing
            self.record_calls.append((dict(payload), bool(wait)))
        return jid

    def get_job(self, job_id: str, channel_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.jobs.get(job_id)
            if row is None or str(row.get("channel_id") or "") != str(channel_id):
                return None
            return dict(row)

    def query_recent_jobs(
        self,
        channel_id: str | None = None,
        *,
        limit: int = 50,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        with self.lock:
            rows = list(self.jobs.values())
        if channel_id is not None:
            rows = [r for r in rows if r.get("channel_id") == channel_id]
        if status is not None:
            rows = [r for r in rows if r.get("state") == status]
        rows.sort(key=lambda r: float(r.get("created_at") or 0.0), reverse=True)
        return [dict(r) for r in rows[:limit]]

    def mark_orphaned_jobs(self, channel_id: str, *, finished_at: float | None = None) -> int:
        self.orphaned_calls.append(channel_id)
        cnt = 0
        with self.lock:
            for row in self.jobs.values():
                if row.get("channel_id") == channel_id and row.get("state") == "running":
                    row["state"] = "orphaned"
                    row["finished_at"] = finished_at or time.time()
                    cnt += 1
        return cnt

    def delete_jobs(
        self, job_ids: Sequence[str], channel_id: str, *, wait: bool = False
    ) -> int:
        cnt = 0
        with self.lock:
            for jid in job_ids:
                row = self.jobs.get(jid)
                if row is not None and str(row.get("channel_id") or "") == str(channel_id):
                    del self.jobs[jid]
                    self.deleted_ids.append(jid)
                    cnt += 1
        return cnt

    def record_audit(
        self,
        category: str,
        event: str,
        *,
        channel_id: str = "",
        source_ip: str = "",
        detail: Any = None,
        wait: bool = False,
    ) -> int:
        with self.lock:
            self.audits.append(
                {
                    "category": category,
                    "event": event,
                    "channel_id": channel_id,
                    "source_ip": source_ip,
                    "detail": detail,
                }
            )
            return len(self.audits)


class TestWinJobSpawnInJobObject(unittest.TestCase):
    """1. win_job.spawn_in_job_object 无竞态绑定、进程树清理与句柄回收测试。"""

    def test_spawn_in_job_object_captures_output_and_closes_handles(self) -> None:
        proc, jh = win_job.spawn_in_job_object(
            [sys.executable, "-c", "import sys; print('hello-out'); print('hello-err', file=sys.stderr)"],
        )
        try:
            self.assertIsNotNone(proc.stdout)
            data = proc.stdout.read()
            rc = proc.wait(timeout=5)
            self.assertEqual(rc, 0)
            text = data.decode("utf-8", errors="replace")
            self.assertIn("hello-out", text)
            self.assertIn("hello-err", text)
            if os.name == "nt":
                self.assertIsNotNone(jh)
        finally:
            win_job.close_job_handle(jh)
            if hasattr(proc, "close"):
                proc.close()

    def test_spawn_in_job_object_kills_grandchild_process_tree(self) -> None:
        # 子进程立即派生孙进程并打印孙进程 PID，随后双方均休眠；终止 Job Object 必须连带清理孙进程
        script = (
            "import subprocess, sys, time; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            "print(f'CHILD_PID={p.pid}', flush=True); "
            "time.sleep(30)"
        )
        proc, jh = win_job.spawn_in_job_object([sys.executable, "-c", script])
        grandchild_pid: int | None = None
        try:
            assert proc.stdout is not None
            line = b""
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and b"\n" not in line:
                chunk = proc.stdout.read(64)
                if not chunk:
                    break
                line += chunk
            decoded = line.decode("utf-8", errors="replace").strip()
            self.assertTrue(decoded.startswith("CHILD_PID="), f"unexpected output: {decoded!r}")
            grandchild_pid = int(decoded.split("=", 1)[1].strip())

            confirmed = win_job.terminate_process_tree(proc, jh)
            jh = None
            self.assertTrue(confirmed)
            self.assertIsNotNone(proc.poll())

            # 等待极短时间确认孙进程已彻底退出
            if os.name == "nt" and grandchild_pid is not None:
                import ctypes
                from ctypes import wintypes

                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                SYNCHRONIZE = 0x00100000
                h_child = k32.OpenProcess(SYNCHRONIZE, False, wintypes.DWORD(grandchild_pid))
                if h_child:
                    try:
                        wait_res = k32.WaitForSingleObject(wintypes.HANDLE(h_child), 2000)
                        self.assertEqual(wait_res, 0, "孙进程未被 Job Object 级联终止")
                    finally:
                        k32.CloseHandle(wintypes.HANDLE(h_child))
        finally:
            win_job.close_job_handle(jh)
            if hasattr(proc, "close"):
                proc.close()

    def test_active_process_limit_default_512_env_clamp_and_dynamic_pid_buffer(self) -> None:
        self.assertEqual(win_job._DEFAULT_ACTIVE_PROCESS_LIMIT, 512)
        self.assertEqual(win_job._MAX_ACTIVE_PROCESS_LIMIT, 2048)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(win_job._ACTIVE_PROCESS_LIMIT_ENV, None)
            self.assertEqual(win_job._resolve_active_process_limit(), 512)
            # 严禁 0 / 负数 / 非法值关闭防线
            self.assertEqual(win_job._resolve_active_process_limit(0), 512)
            self.assertEqual(win_job._resolve_active_process_limit(-10), 512)
            self.assertEqual(win_job._resolve_active_process_limit(9999), 2048)
            self.assertEqual(win_job._resolve_active_process_limit(300), 300)

        with mock.patch.dict(os.environ, {win_job._ACTIVE_PROCESS_LIMIT_ENV: "768"}):
            self.assertEqual(win_job._resolve_active_process_limit(), 768)
        with mock.patch.dict(os.environ, {win_job._ACTIVE_PROCESS_LIMIT_ENV: "5000"}):
            self.assertEqual(win_job._resolve_active_process_limit(), 2048)
        with mock.patch.dict(os.environ, {win_job._ACTIVE_PROCESS_LIMIT_ENV: "0"}):
            self.assertEqual(win_job._resolve_active_process_limit(), 512)

        if os.name == "nt":
            import ctypes

            buf, cap = win_job._make_job_pid_list_buffer(80)
            self.assertGreaterEqual(cap, 80)
            self.assertEqual(len(buf.ProcessIdList), cap)

            # 模拟 ActiveProcesses=10 且首次查询 PID 列表触发 ERROR_MORE_DATA(234) 后自动扩容重试
            call_caps: list[int] = []

            def _fake_query(handle, info_class, buf_ptr, buf_size, ret_ptr):
                if info_class == win_job._JOB_OBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION:
                    acct = ctypes.cast(
                        buf_ptr,
                        ctypes.POINTER(win_job._JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION),
                    ).contents
                    acct.BasicInfo.ActiveProcesses = 10
                    acct.BasicInfo.TotalProcesses = 80
                    return 1
                if info_class == win_job._JOB_OBJECT_BASIC_PROCESS_ID_LIST:
                    # 第一次故意返回 ERROR_MORE_DATA，第二次填充 75 个 PID
                    header = ctypes.cast(buf_ptr, ctypes.POINTER(ctypes.c_uint32 * 2)).contents
                    call_caps.append(buf_size)
                    if len(call_caps) == 1:
                        header[0] = 75
                        header[1] = 0
                        ctypes.set_last_error(win_job._ERROR_MORE_DATA)
                        return 0
                    header[0] = 75
                    header[1] = 75
                    # ProcessIdList 紧随两个 DWORD（8 字节）之后
                    arr_addr = ctypes.addressof(header) + 8
                    arr = (ctypes.c_size_t * 75).from_address(arr_addr)
                    for idx in range(75):
                        arr[idx] = 1000 + idx
                    return 1
                return 0

            with mock.patch.object(win_job._kernel32, "QueryInformationJobObject", side_effect=_fake_query):
                res = win_job.query_job_accounting(12345)
            self.assertIsNotNone(res)
            assert res is not None
            self.assertEqual(len(call_caps), 2)
            self.assertGreater(call_caps[1], call_caps[0])
            self.assertEqual(len(res["pids"]), 75)
            self.assertEqual(res["pids"][0], 1000)
            self.assertEqual(res["pids"][-1], 1074)


class TestJobsEventDrivenAndThreeWayWake(unittest.TestCase):
    """2. jobs.py：StateDB 唯一事实源、精确硬截断、三条件联合唤醒与终态钩子测试。"""

    def test_state_db_single_source_of_truth_no_meta_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            db = _FakeContractStateDB()
            db.jobs["job_old_orphan"] = {
                "job_id": "job_old_orphan",
                "channel_id": "ch-sot",
                "state": "running",
                "created_at": time.time() - 100,
            }

            terminal_events: list[dict[str, Any]] = []
            bus = admin_mod.StateEventBus()
            sub = bus.subscribe(topics={"core"})

            jm = jobs_mod.JobManager(
                data_dir,
                state_db=db,
                channel_id="ch-sot",
                event_bus=bus,
            )
            try:
                self.assertEqual(db.orphaned_calls, ["ch-sot"])
                self.assertEqual(db.get_job("job_old_orphan", "ch-sot")["state"], "orphaned")

                live, err = jm.start_job(
                    kind="exec",
                    command="python -c print(1)",
                    project_root=root,
                    cwd=root,
                    job_max_s=15,
                    explicit_argv=[sys.executable, "-c", "print('sot-hello')"],
                    on_terminal=lambda m: terminal_events.append(m),
                )
                self.assertIsNone(err)
                assert live is not None
                self.assertTrue(live.done_event.wait(timeout=8.0))

                # StateDB 存在时不再写入 jobs/*/meta.json
                self.assertFalse(live.meta_path.exists(), "StateDB 模式下不应落盘 meta.json")
                rec = db.get_job(live.job_id, "ch-sot")
                self.assertIsNotNone(rec)
                assert rec is not None
                self.assertEqual(rec["state"], "completed")
                self.assertEqual(rec["exit_code"], 0)
                self.assertTrue(all(w is True for _, w in db.record_calls))
                self.assertGreaterEqual(len(db.audits), 2)

                # list_jobs 与 get_job_output 正常从 StateDB 查询
                listed = jm.list_jobs(include_finished=True, limit=10)
                jids = [j["job_id"] for j in listed["jobs"]]
                self.assertIn(live.job_id, jids)

                out = asyncio.run(jm.get_job_output(live.job_id, offset=0, wait_s=0))
                self.assertTrue(out["ok"])
                self.assertIn("sot-hello", out["output"])
                self.assertEqual(len(terminal_events), 1)
                self.assertEqual(terminal_events[0]["job_id"], live.job_id)

                # StateEventBus 应收到 job_started 与 job_terminal 事件
                ev_types = []
                while not sub.queue.empty():
                    ev_types.append(sub.queue.get_nowait()["type"])
                self.assertIn("job_started", ev_types)
                self.assertIn("job_terminal", ev_types)
            finally:
                bus.unsubscribe(sub)
                jm.close()

    def test_exact_log_byte_hard_truncation_and_pipe_drain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            jm = jobs_mod.JobManager(data_dir)
            try:
                # 将硬截断上限 monkeypatch 为 4096 字节，验证子进程输出 128KB 时不写阻塞且落盘严格 == 4096B
                with mock.patch.object(jobs_mod, "_MAX_LOG_BYTES", 4096):
                    live, err = jm.start_job(
                        kind="exec",
                        command="python emit 128kb",
                        project_root=root,
                        cwd=root,
                        job_max_s=15,
                        explicit_argv=[
                            sys.executable,
                            "-c",
                            "import sys; sys.stdout.write('A' * (128 * 1024)); sys.stdout.flush()",
                        ],
                    )
                    self.assertIsNone(err)
                    assert live is not None
                    self.assertTrue(live.done_event.wait(timeout=8.0))

                self.assertEqual(live.log_path.stat().st_size, 4096)
                out = asyncio.run(jm.get_job_output(live.job_id, offset=0, wait_s=0))
                self.assertTrue(out["ok"])
                self.assertEqual(out["state"], "completed")
                self.assertEqual(out["exit_code"], 0)
                self.assertTrue(out.get("log_truncated"))
                self.assertEqual(out["total_bytes"], 4096)
            finally:
                jm.close()

    def test_log_cap_decoupled_keeps_stream_monitor_collector_and_heartbeat_alive(self) -> None:
        """超日志落盘上限后仅停止落盘，stream_monitor/collector/hot_buf/last_output_mono 必须持续更新，且旧无管道路径不强杀。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            jm = jobs_mod.JobManager(data_dir)
            try:
                fed_chunks: list[bytes] = []
                collector_chunks: list[bytes] = []

                class _SpyStreamMonitor:
                    def feed_bytes(self, data: bytes, now_mono: float) -> str | None:
                        fed_chunks.append(bytes(data))
                        return None

                    def check_idle(self, now_mono: float, last_out: float) -> str | None:
                        return None

                    def snapshot_diagnostics(self) -> dict[str, Any]:
                        return {}

                    def flush(self, now_mono: float) -> None:
                        return None

                class _SpyCollector:
                    def feed_bytes(self, data: bytes) -> None:
                        collector_chunks.append(bytes(data))

                    def flush(self) -> None:
                        return None

                    def snapshot(self) -> dict[str, Any]:
                        return {"bytes": sum(len(c) for c in collector_chunks)}

                script = (
                    "import sys, time\n"
                    "sys.stdout.write('HEAD_' + 'A' * 512 + '\\n'); sys.stdout.flush()\n"
                    "time.sleep(0.15)\n"
                    "sys.stdout.write('TAIL_MARKER_AFTER_CAP\\n'); sys.stdout.flush()\n"
                )
                with mock.patch.object(jobs_mod, "_MAX_LOG_BYTES", 256):
                    live, err = jm.start_job(
                        kind="exec",
                        command="python emit across cap",
                        project_root=root,
                        cwd=root,
                        job_max_s=15,
                        explicit_argv=[sys.executable, "-c", script],
                        stream_monitor=_SpyStreamMonitor(),
                    )
                    self.assertIsNone(err)
                    assert live is not None
                    live.collector = _SpyCollector()
                    start_out_mono = live.last_output_mono
                    self.assertTrue(live.done_event.wait(timeout=8.0))

                self.assertEqual(live.log_path.stat().st_size, 256)
                self.assertTrue(live.meta.get("log_truncated"))
                self.assertEqual(live.meta.get("state"), "completed")
                self.assertEqual(live.meta.get("exit_code"), 0)
                self.assertGreater(live.last_output_mono, start_out_mono)
                all_mon_bytes = b"".join(fed_chunks)
                self.assertIn(b"TAIL_MARKER_AFTER_CAP", all_mon_bytes)
                hot_bytes = b"".join(live.hot_buf)
                self.assertNotIn(b"TAIL_MARKER_AFTER_CAP", hot_bytes)
                self.assertLessEqual(live.hot_buf_start + live.hot_buf_bytes, live.last_size)
            finally:
                jm.close()

    def test_three_condition_wakeup_terminal_chunk_and_quiet_window(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            jm = jobs_mod.JobManager(data_dir)
            try:
                # 条件 1：终态立即返回（wait_s=12 绝不死等）
                async def _case_terminal() -> float:
                    live, err = jm.start_job(
                        kind="exec",
                        command="fast-exit",
                        project_root=root,
                        cwd=root,
                        job_max_s=15,
                        explicit_argv=[sys.executable, "-c", "import time; time.sleep(0.1); print('done')"],
                    )
                    self.assertIsNone(err)
                    assert live is not None
                    t0 = time.monotonic()
                    res = await jm.get_job_output(live.job_id, offset=0, wait_s=12.0)
                    dt = time.monotonic() - t0
                    self.assertEqual(res["state"], "completed")
                    self.assertIn("done", res["output"])
                    return dt

                dt1 = asyncio.run(_case_terminal())
                self.assertLess(dt1, 3.0, f"终态未立即唤醒：耗时 {dt1:.2f}s")

                # 条件 2：增量达 min(8192, target_bytes) 立即返回（子进程继续休眠，wait_s=12 立即返回）
                async def _case_chunk_threshold() -> float:
                    live, err = jm.start_job(
                        kind="exec",
                        command="emit-10k-then-sleep",
                        project_root=root,
                        cwd=root,
                        job_max_s=20,
                        explicit_argv=[
                            sys.executable,
                            "-c",
                            "import sys, time; time.sleep(0.1); sys.stdout.write('X' * 10240); sys.stdout.flush(); time.sleep(10)",
                        ],
                    )
                    self.assertIsNone(err)
                    assert live is not None
                    try:
                        t0 = time.monotonic()
                        res = await jm.get_job_output(live.job_id, offset=0, wait_s=12.0, max_chars=20000)
                        dt = time.monotonic() - t0
                        self.assertEqual(res["state"], "running")
                        self.assertGreaterEqual(res["next_offset"], 8192)
                        return dt
                    finally:
                        jm.kill_job(live.job_id)

                dt2 = asyncio.run(_case_chunk_threshold())
                self.assertLess(dt2, 3.0, f"达到 8192B 阈值未立即唤醒：耗时 {dt2:.2f}s")

                # 条件 3：有少量新输出后连续静默 _QUIET_WAKE_SECONDS 提前返回（不死等 12s）
                async def _case_quiet_window() -> float:
                    with mock.patch.object(jobs_mod, "_QUIET_WAKE_SECONDS", 0.35):
                        live, err = jm.start_job(
                            kind="exec",
                            command="emit-small-then-stall",
                            project_root=root,
                            cwd=root,
                            job_max_s=20,
                            explicit_argv=[
                                sys.executable,
                                "-c",
                                "import sys, time; time.sleep(0.1); print('small-chunk', flush=True); time.sleep(10)",
                            ],
                        )
                        self.assertIsNone(err)
                        assert live is not None
                        try:
                            t0 = time.monotonic()
                            res = await jm.get_job_output(live.job_id, offset=0, wait_s=12.0, max_chars=20000)
                            dt = time.monotonic() - t0
                            self.assertEqual(res["state"], "running")
                            self.assertIn("small-chunk", res["output"])
                            return dt
                        finally:
                            jm.kill_job(live.job_id)

                dt3 = asyncio.run(_case_quiet_window())
                self.assertGreaterEqual(dt3, 0.30, f"静默窗口尚未届满就过早返回：{dt3:.2f}s")
                self.assertLess(dt3, 3.0, f"静默窗口未提前唤醒（疑似死等 12s）：{dt3:.2f}s")
            finally:
                jm.close()


class TestVerifyStreamingAndContextOptimizations(unittest.TestCase):
    """3. verify_runner.py：流式诊断状态机、attach_diagnostic_contexts 优化与终态钩子测试。"""

    def test_streaming_collector_errors_first_and_top20_diagnostics(self) -> None:
        collector = verify_runner.StreamingDiagnosticCollector()
        lines: list[str] = []
        for i in range(1, 26):
            lines.append(f"src/mod_{i}.py:{i}:1 - error E10{i:02d}: broken symbol {i}")
        for i in range(1, 80):
            lines.append(f"info line {i}")
        lines.append('  File "src/app.py", line 42, in run')
        lines.append("    raise ValueError('bad')")
        lines.append("ValueError: bad input")
        lines.append("final summary line")

        payload = ("\n".join(lines) + "\n").encode("utf-8")
        # 分块喂入以验证跨 chunk UTF-8 与行拼接
        for pos in range(0, len(payload), 37):
            collector.feed_bytes(payload[pos : pos + 37])
        snap = collector.snapshot()

        self.assertTrue(snap["truncated"])
        self.assertIn("errors_first", snap["output"])
        self.assertIn("final summary line", snap["output"])
        self.assertEqual(len(snap["diagnostics"]), 20)
        self.assertEqual(snap["diagnostics"][0]["file"], "src/mod_1.py")

    def test_run_verify_with_jobs_uses_streaming_summary_without_read_log_text_and_fires_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            (root / "src").mkdir()
            (root / "src" / "bad.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
            (root / "run_bad.py").write_text(
                "import sys\nprint('src/bad.py:2:1 - error E999: boom')\nsys.exit(1)\n",
                encoding="utf-8",
            )
            (root / "run_bg.py").write_text(
                "import time\ntime.sleep(0.35)\nprint('bg-ok')\n",
                encoding="utf-8",
            )
            verify_runner.add_project_profile(
                data_dir,
                root,
                "check",
                f'"{sys.executable}" run_bad.py',
            )
            jm = jobs_mod.JobManager(data_dir)
            flushed: list[str] = []
            bumped: list[str] = []
            try:
                with mock.patch.object(
                    jm,
                    "read_log_text",
                    side_effect=AssertionError("终态应直接消费流式摘要，不应二次调用 read_log_text"),
                ):
                    res = asyncio.run(
                        verify_runner.run_verify_with_jobs(
                            jm,
                            data_dir,
                            root,
                            profile="check",
                            flush_watch_debounce=lambda: flushed.append("flushed"),
                            bump_git_gen=lambda: bumped.append("bumped"),
                        )
                    )
                self.assertFalse(res["ok"])
                self.assertEqual(res["state"], "completed")
                self.assertEqual(res["exit_code"], 1)
                self.assertTrue(res.get("diagnostics"))
                self.assertTrue(res.get("diagnostic_contexts"))
                self.assertEqual(flushed, ["flushed"])
                self.assertEqual(bumped, ["bumped"])

                # 后台转异步任务在终态也必须触发 flush_watch_debounce 与 bump_git_gen
                verify_runner.add_project_profile(
                    data_dir, root, "bgcheck", f'"{sys.executable}" run_bg.py'
                )
                bg_done = threading.Event()
                bg_events: list[str] = []

                def _bg_bump() -> None:
                    bg_events.append("bumped")
                    bg_done.set()

                bg_res = asyncio.run(
                    verify_runner.run_verify_with_jobs(
                        jm,
                        data_dir,
                        root,
                        profile="bgcheck",
                        background=True,
                        flush_watch_debounce=lambda: bg_events.append("flushed"),
                        bump_git_gen=_bg_bump,
                    )
                )
                self.assertEqual(bg_res["state"], "running")
                self.assertTrue(bg_done.wait(timeout=5.0), "后台作业终态未触发 bump_git_gen 钩子")
                self.assertEqual(bg_events, ["flushed", "bumped"])
            finally:
                jm.close()

    def test_attach_diagnostic_contexts_cache_lazy_validation_pem_shortcut_and_single_redact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            root.mkdir()
            for idx in range(1, 6):
                p = root / f"f{idx}.py"
                content = "\n".join(f"line_{n} = {n}" for n in range(1, 40)) + "\n"
                p.write_text(content, encoding="utf-8")

            # f1 有 3 条诊断（同文件应仅解析一次），共有 5 个不同文件，max_items=2 应懒校验跳过 f3..f5
            diags = [
                {"file": "f1.py", "line": 10},
                {"file": "f1.py", "line": 12},
                {"file": "f1.py", "line": 14},
                {"file": "f2.py", "line": 15},
                {"file": "f3.py", "line": 15},
                {"file": "f4.py", "line": 15},
                {"file": "f5.py", "line": 15},
            ]

            orig_resolve = verify_runner._resolve_diag_safe_file
            resolved_calls: list[str] = []

            def _spy_resolve(proj_root, real_root, abs_root, raw_file):
                resolved_calls.append(raw_file)
                return orig_resolve(proj_root, real_root, abs_root, raw_file)

            orig_redact = redact_mod.redact_secrets
            redact_calls = 0

            def _spy_redact(text: str) -> str:
                nonlocal redact_calls
                redact_calls += 1
                return orig_redact(text)

            with (
                mock.patch.object(verify_runner, "_resolve_diag_safe_file", side_effect=_spy_resolve),
                mock.patch.object(redact_mod, "redact_secrets", side_effect=_spy_redact),
            ):
                ctxs = verify_runner.attach_diagnostic_contexts(root, diags, max_items=2)

            self.assertEqual(len(ctxs), 2)
            # f1 仅解析一次，f2 解析一次，f3..f5 因达到 max_items=2 被懒校验短路跳过
            self.assertEqual(resolved_calls, ["f1.py", "f2.py"])
            # 2 个窗口，每个窗口仅执行单次脱敏（总计 2 次，而非逐行 60+ 次）
            self.assertEqual(redact_calls, 2)


class TestStateEventBusAndAdminSSE(unittest.TestCase):
    """4. admin.py：StateEventBus、GET /admin/events、live_state 备份开关与 api_action 内联快照测试。"""

    def test_state_event_bus_drop_oldest_needs_resync_and_threadsafe(self) -> None:
        bus = admin_mod.StateEventBus(maxsize=4)
        sub = bus.subscribe(topics={"core"})
        try:
            # 连续发布 10 条超过 maxsize=4：绝不阻塞，丢弃最旧并标记 needs_resync
            for i in range(10):
                bus.publish("core", "tick", {"seq": i})
            self.assertEqual(sub.queue.qsize(), 4)
            items = [sub.queue.get_nowait() for _ in range(4)]
            seqs = [it["payload"]["seq"] for it in items]
            self.assertEqual(seqs, [6, 7, 8, 9])
            self.assertTrue(any(it.get("needs_resync") for it in items))

            # 兼容 SSE_STANDARD_TOPICS（如 backups）会路由给 core 订阅者
            bus.publish("backups", "backup_added", {"id": "b1"})
            self.assertEqual(sub.queue.qsize(), 1)
            self.assertEqual(sub.queue.get_nowait()["payload"]["id"], "b1")

            # 不匹配的 topic（非标准 topic 且未订阅）不投递
            bus.publish("bridge", "bridge_ping", {"id": "p1"})
            self.assertTrue(sub.queue.empty())
        finally:
            bus.unsubscribe(sub)

    def test_state_event_bus_disconnect_unsubscribes_when_loop_closes(self) -> None:
        for already_closed in (False, True):
            with self.subTest(already_closed=already_closed):
                bus = admin_mod.StateEventBus()
                loop = mock.Mock()
                loop.is_closed.return_value = already_closed
                loop.call_soon_threadsafe.side_effect = RuntimeError("Event loop is closed")
                sub = bus.subscribe(topics={"core"}, loop=loop)
                self.assertIn(sub, bus._subscribers)
                bus.disconnect(sub)
                self.assertNotIn(sub, bus._subscribers)
                if already_closed:
                    loop.call_soon_threadsafe.assert_not_called()
                else:
                    loop.call_soon_threadsafe.assert_called_once()

    def _build_admin_test_app(self, td: Path, *, extra_channels: dict[str, Any] | None = None):
        proj_a = td / "proj_a"
        proj_b = td / "proj_b"
        data_dir = td / "data"
        proj_a.mkdir(exist_ok=True)
        proj_b.mkdir(exist_ok=True)
        data_dir.mkdir(exist_ok=True)
        projects_path = data_dir / "projects.json"
        admin_mod.save_projects(
            projects_path,
            {"active": "proj_a", "projects": {"proj_a": str(proj_a), "proj_b": str(proj_b)}},
        )
        cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=proj_a,
            data_dir=data_dir,
            login_password="pw",
            allow_write=False,
            enable_dispatch=False,
        )
        bus = admin_mod.StateEventBus()
        jm = jobs_mod.JobManager(data_dir, event_bus=bus)
        routes = admin_mod.build_admin_routes(
            cfg,
            projects_path,
            job_manager=jm,
            extra_channels=extra_channels,
            event_bus=bus,
        )
        app = Starlette(routes=routes)
        client = TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
        client.cookies.set(cfg.session_cookie, session_token("pw"))
        return cfg, jm, bus, client

    def test_live_state_skips_list_backups_by_default_and_handles_channel_all_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)

            class _BrokenJM:
                def list_jobs(self, **kwargs: Any) -> dict[str, Any]:
                    raise RuntimeError("simulated channel failure")

            broken_cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=base,
                data_dir=base / "broken_data",
                login_password="pw",
                enable_dispatch=False,
            )
            _cfg, jm, _bus, client = self._build_admin_test_app(
                base,
                extra_channels={"chatgpt": {"config": broken_cfg, "job_manager": _BrokenJM()}},
            )
            try:
                with mock.patch.object(admin_mod, "list_backups", return_value=[{"id": "b1", "rel_path": "a.py", "action": "edit"}]) as m_bk:
                    r_default = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
                    self.assertEqual(r_default.status_code, 200)
                    self.assertEqual(m_bk.call_count, 0, "默认 live_state 不应调用 list_backups")
                    self.assertEqual(r_default.json()["recent_backups"], [])

                    r_inc = client.get("/admin/live_state?include_backups=1", headers={"X-Gateway-CSRF": "1"})
                    self.assertEqual(r_inc.status_code, 200)
                    self.assertEqual(m_bk.call_count, 1)
                    self.assertEqual(len(r_inc.json()["recent_backups"]), 1)

                    r_topic = client.get("/admin/live_state?topics=core,backups", headers={"X-Gateway-CSRF": "1"})
                    self.assertEqual(r_topic.status_code, 200)
                    self.assertEqual(m_bk.call_count, 2)

                # channel=all 中单个通道异常时容错不 500
                r_all = client.get("/admin/live_state?channel=all", headers={"X-Gateway-CSRF": "1"})
                self.assertEqual(r_all.status_code, 200)
                body_all = r_all.json()
                self.assertTrue(body_all["ok"])
                self.assertIn("gemini", body_all["channels"])
                self.assertIn("chatgpt", body_all["channels"])
                self.assertFalse(body_all["channels"]["chatgpt"]["ok"])
                self.assertIn("simulated channel failure", body_all["channels"]["chatgpt"]["error"])
            finally:
                jm.close()

    def test_api_action_returns_inline_snapshot_and_publishes_to_event_bus(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _cfg, jm, bus, client = self._build_admin_test_app(Path(td))
            sub = bus.subscribe(topics={"core"})
            try:
                headers = {
                    "X-Gateway-CSRF": "1",
                    "Origin": "http://127.0.0.1:8787",
                }
                r = client.post("/admin/api/action", json={"op": "toggle_write"}, headers=headers)
                self.assertEqual(r.status_code, 200)
                body = r.json()
                self.assertTrue(body["ok"])
                self.assertTrue(body["allow_write"])
                self.assertIn("snapshot", body)
                self.assertTrue(body["snapshot"]["allow_write"])
                self.assertEqual(body["snapshot"]["current_project"], "proj_a")

                self.assertFalse(sub.queue.empty())
                ev = sub.queue.get_nowait()
                self.assertEqual(ev["topic"], "core")
                self.assertEqual(ev["type"], "action:toggle_write")
                self.assertTrue(ev["payload"]["snapshot"]["allow_write"])
            finally:
                bus.unsubscribe(sub)
                jm.close()

    def test_admin_events_sse_auth_initial_snapshot_and_incremental_update(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _cfg, jm, bus, client = self._build_admin_test_app(Path(td))
            try:
                # 1. 鉴权红线：缺少 CSRF 或非法 Origin 被 403 拦截
                self.assertEqual(client.get("/admin/events").status_code, 403)
                self.assertEqual(
                    client.get(
                        "/admin/events",
                        headers={"X-Gateway-CSRF": "1", "Origin": "https://evil.example"},
                    ).status_code,
                    403,
                )

                # 2. 合法建连：响应头正确，首帧推送 event: snapshot，随后收到增量 event: update
                received_frames: list[tuple[str, dict[str, Any]]] = []

                def _publish_after_connect() -> None:
                    deadline = time.monotonic() + 3.0
                    while bus.subscriber_count == 0 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    bus.publish("core", "custom_ping", {"hello": "sse"})

                pub_thread = threading.Thread(target=_publish_after_connect, daemon=True)
                pub_thread.start()

                with client.stream(
                    "GET",
                    "/admin/events?topics=core",
                    headers={"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"},
                ) as resp:
                    self.assertEqual(resp.status_code, 200)
                    self.assertIn("text/event-stream", resp.headers.get("content-type", ""))
                    self.assertEqual(resp.headers.get("cache-control"), "no-cache")
                    self.assertEqual(resp.headers.get("x-accel-buffering"), "no")

                    cur_event = ""
                    for raw_line in resp.iter_lines():
                        if raw_line.startswith("event: "):
                            cur_event = raw_line[len("event: ") :].strip()
                        elif raw_line.startswith("data: "):
                            data_obj = json.loads(raw_line[len("data: ") :])
                            received_frames.append((cur_event, data_obj))
                            if len(received_frames) >= 2:
                                break

                pub_thread.join(timeout=2.0)
                self.assertGreaterEqual(len(received_frames), 2)
                self.assertEqual(received_frames[0][0], "snapshot")
                self.assertTrue(received_frames[0][1]["ok"])
                self.assertEqual(received_frames[0][1]["current_project"], "proj_a")
                self.assertEqual(received_frames[1][0], "update")
                self.assertEqual(received_frames[1][1]["type"], "custom_ping")
                self.assertEqual(received_frames[1][1]["payload"]["hello"], "sse")
            finally:
                jm.close()


class TestW23W42EngineHardening(unittest.TestCase):
    """覆盖 W2-3 / W2-5 / W4-2：热区 deque、两阶段 verifying 槽位、drain 栅栏、增量解码与无空等反查。"""

    def test_verifying_slot_retryable_and_drain_terminal_hooks(self) -> None:
        from jobs import JobManager

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "_data"
            jm = JobManager(data_dir, mark_orphaned=False)
            hook_entered = threading.Event()
            allow_hook_exit = threading.Event()
            active_at_removal = []

            class ObservedJobs(dict):
                def pop(self, *args):
                    active_at_removal.append(jm._active_hooks)
                    return super().pop(*args)

            jm._live = ObservedJobs()

            def _slow_verify_hook(_meta: dict[str, Any]) -> None:
                hook_entered.set()
                allow_hook_exit.wait(timeout=5.0)

            try:
                live, err = jm.start_job(
                    kind="agent_task",
                    command=f'"{sys.executable}" -c "print(\'hi\')"',
                    project_root=root,
                    cwd=root,
                    job_max_s=15,
                    exclusive_project_write=True,
                    on_finish_callback=_slow_verify_hook,
                    has_verify_hook=True,
                    model="gpt-5",
                    env_allowlist=["PATH"],
                )
                self.assertIsNone(err)
                assert live is not None
                self.assertTrue(hook_entered.wait(timeout=5.0))
                self.assertEqual(active_at_removal, [1])

                # 处于 verifying 阶段：同项目新任务返回 retryable=True, retry_after_s=5
                _live2, err2 = jm.start_job(
                    kind="agent_task",
                    command=f'"{sys.executable}" -c "print(\'hi2\')"',
                    project_root=root,
                    cwd=root,
                    job_max_s=15,
                    exclusive_project_write=True,
                )
                self.assertIsNotNone(err2)
                assert err2 is not None
                self.assertEqual(err2.get("error_code"), "PROJECT_AGENT_BUSY")
                self.assertTrue(err2.get("retryable"))
                self.assertEqual(err2.get("retry_after_s"), 5)

                # drain_terminal_hooks 超时返回 False，置 _closing=True；放行后归零返回 True
                self.assertFalse(jm.drain_terminal_hooks(timeout_s=0.05))
                self.assertTrue(jm.is_closing)
                allow_hook_exit.set()
                self.assertTrue(jm.drain_terminal_hooks(timeout_s=3.0))
            finally:
                allow_hook_exit.set()
                jm.close()

    def test_verify_line_carry_cap_and_agent_monitor_incremental_utf8(self) -> None:
        from agent_monitor import AgentStreamMonitor
        from verify_runner import StreamingDiagnosticCollector

        c = StreamingDiagnosticCollector()
        c.feed_text("A" * 40000)
        self.assertLessEqual(len(c._line_carry), 32768)

        # 中文 UTF-8 三字节按字节拆分喂入不出现 U+FFFD
        mon = AgentStreamMonitor()
        raw = "中文测试正常不乱码\n".encode("utf-8")
        for i in range(0, len(raw), 2):
            mon.feed_bytes(raw[i : i + 2])
        mon.flush()
        self.assertIn("中文测试正常不乱码", list(mon._stderr_lines))
        self.assertNotIn("\ufffd", "".join(mon._stderr_lines))

    def test_read_task_log_offset(self) -> None:
        from agent_dispatch import AgentDispatcher
        from config import GatewayConfig
        from jobs import JobManager

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "_data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=root,
                data_dir=data_dir,
                login_password="pw",
            )
            jm = JobManager(data_dir, mark_orphaned=False)
            disp = AgentDispatcher(cfg, jm, channel_id="default")
            try:
                # 构造任务与日志/超长 prompt，验证 offset 增量读取与 64KB 有界 prompt 截断
                tid = "task_inc_1"
                jdir = jm.jobs_dir / tid
                jdir.mkdir(parents=True, exist_ok=True)
                (jdir / "output.log").write_bytes(b"line1\nline2\nline3\n")
                (jdir / "prompt.md").write_text("P" * 70000, encoding="utf-8")
                disp._save_task_if_absent(
                    {
                        "client_request_id": "req_inc_1",
                        "task_id": tid,
                        "channel": "default",
                        "project_name": "proj",
                        "project_root": str(root),
                        "preset": "codex",
                        "state": "succeeded",
                    }
                )
                r1 = disp.read_task_log(tid, offset=0, max_bytes=1024)
                self.assertTrue(r1["ok"])
                self.assertEqual(r1["offset"], 0)
                self.assertEqual(r1["next_offset"], 18)
                self.assertTrue(r1["eof"])
                self.assertTrue(r1["prompt_truncated"])
                self.assertEqual(r1["prompt_chars"], 65536)
                r2 = disp.read_task_log(tid, offset=6, max_bytes=1024)
                self.assertEqual(r2["log"], "line2\nline3\n")
                self.assertEqual(r2["offset"], 6)
            finally:
                jm.close()

    def test_pipe_stream_hot_buf_aligned_at_max_log_bytes_cap(self) -> None:
        from unittest.mock import patch
        import jobs as jobs_mod
        from jobs import JobManager

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "_data"
            cap_bytes = 2048
            jm = JobManager(data_dir, mark_orphaned=False)
            try:
                script = (
                    "import sys\n"
                    "for i in range(256):\n"
                    "    sys.stdout.write(f'{i:04d}_' + 'Z' * 58 + '\\n')\n"
                    "sys.stdout.flush()\n"
                )
                with patch.object(jobs_mod, "_MAX_LOG_BYTES", cap_bytes):
                    live, err = jm.start_job(
                        kind="exec",
                        command="python emit across cap for hot_buf alignment",
                        project_root=root,
                        cwd=root,
                        job_max_s=15,
                        explicit_argv=[sys.executable, "-c", script],
                    )
                    self.assertIsNone(err)
                    assert live is not None
                    self.assertTrue(live.done_event.wait(timeout=8.0))

                with live.lock:
                    self.assertTrue(live.meta.get("log_truncated"))
                    self.assertEqual(live.last_size, cap_bytes)
                    self.assertLessEqual(live.hot_buf_start + live.hot_buf_bytes, live.last_size)
                self.assertEqual(live.log_path.stat().st_size, cap_bytes)

                # 分页读取偏移严格不越界、不错位，拼接结果与磁盘归一化内容完全一致
                disk_text = (
                    live.log_path.read_bytes()
                    .decode("utf-8", errors="replace")
                    .replace("\r\n", "\n")
                )
                collected: list[str] = []
                offset = 0
                for _ in range(32):
                    snap = asyncio.run(
                        jm.get_job_output(live.job_id, offset=offset, wait_s=0, max_chars=500)
                    )
                    self.assertTrue(snap.get("ok"))
                    self.assertEqual(snap.get("total_bytes"), cap_bytes)
                    next_off = int(snap.get("next_offset") or 0)
                    self.assertLessEqual(next_off, cap_bytes)
                    self.assertGreaterEqual(next_off, offset)
                    collected.append(str(snap.get("output") or ""))
                    if next_off == offset:
                        break
                    offset = next_off
                self.assertEqual(offset, cap_bytes)
                self.assertEqual("".join(collected), disk_text)

                tail_eof = asyncio.run(
                    jm.get_job_output(live.job_id, offset=cap_bytes, wait_s=0, max_chars=500)
                )
                self.assertEqual(tail_eof.get("output"), "")
                self.assertEqual(tail_eof.get("next_offset"), cap_bytes)
            finally:
                jm.close()

    def test_real_subprocess_eof_exit_timeout_marks_failed_not_completed(self) -> None:
        """真子进程关闭 stdout/stderr 触发管道 EOF 后仍滞留不退：超时强杀必须记 failed + EOF_EXIT_TIMEOUT，严禁假绿灯。"""
        from jobs import JobManager

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "_data"
            jm = JobManager(data_dir, mark_orphaned=False)
            jm._eof_wait_timeout_s = 0.2
            try:
                script = (
                    "import os, sys, time\n"
                    "sys.stdout.write('before-eof\\n')\n"
                    "sys.stdout.flush()\n"
                    "os.close(1)\n"
                    "os.close(2)\n"
                    "time.sleep(30)\n"
                )
                live, err = jm.start_job(
                    kind="exec",
                    command="python close stdio then hang",
                    project_root=root,
                    cwd=root,
                    job_max_s=30,
                    explicit_argv=[sys.executable, "-c", script],
                )
                self.assertIsNone(err)
                assert live is not None
                self.assertTrue(live.done_event.wait(timeout=5.0))
                with live.lock:
                    self.assertEqual(live.meta.get("state"), "failed")
                    self.assertIsNone(live.meta.get("exit_code"))
                    self.assertEqual(live.meta.get("kill_reason"), "eof_exit_timeout")
                    self.assertEqual(live.meta.get("error_code"), "EOF_EXIT_TIMEOUT")
            finally:
                jm.close()


if __name__ == "__main__":
    unittest.main()
