"""P1 阶段回归与安全隔离测试（覆盖 T03 / T04 / T05 / T06 / T07）。"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import threading
from unittest import mock

from config import GatewayConfig
from exec_runner import build_direct_or_shell_argv, trim_utf8_boundary
import jobs as jobs_mod
from jobs import JobManager, _LiveJob
from server import build_app
import verify_runner
import win_job


def _extract_tool_result(raw_res) -> dict:
    """兼容 FastMCP call_tool 返回 (content_list, structured_dict) 或 list[TextContent]。"""
    if isinstance(raw_res, tuple) and len(raw_res) == 2 and isinstance(raw_res[1], dict):
        return raw_res[1]
    if isinstance(raw_res, dict):
        return raw_res
    if isinstance(raw_res, list) and raw_res:
        txt = getattr(raw_res[0], "text", None)
        if txt:
            return json.loads(txt)
    raise AssertionError(f"无法解析 call_tool 返回值: {raw_res!r}")


def _py_cmd(args: str) -> str:
    prefix = f'& "{sys.executable}"' if os.name == "nt" else f'"{sys.executable}"'
    return f"{prefix} {args}"


def _pid_exists(pid: int) -> bool:
    if os.name == "nt":
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return str(pid) in (res.stdout or "")
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class GatewayP1Tests(unittest.TestCase):
    def test_t03_armed_gate_and_ok_semantics(self) -> None:
        """T03：off 态零派生返回 EXEC_NOT_ARMED；工具常驻；ok 语义与 exit_code 严格分离。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            data_dir = base / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
                enable_dispatch=False,
            )
            app = build_app(cfg)
            mcp = app.state.mcp

            tools = asyncio.run(mcp.list_tools())
            names = {t.name for t in tools}
            self.assertTrue({"run_command", "job_output", "job_list", "job_kill"}.issubset(names))

            # off 态调用 run_command：零派生且返回 EXEC_NOT_ARMED
            res_off = _extract_tool_result(
                asyncio.run(mcp.call_tool("run_command", {"command": "echo hi"}))
            )
            self.assertFalse(res_off["ok"])
            self.assertEqual(res_off["error_code"], "EXEC_NOT_ARMED")
            self.assertIs(res_off["retryable"], False)
            self.assertIs(res_off["user_action_required"], True)
            self.assertEqual(res_off["next_step"], "STOP_AND_ASK_USER")
            self.assertEqual(list((data_dir / "jobs").iterdir()), [])

            # 开启授权后，非零退出码命令应返回 ok=True 且 exit_code=7
            cfg.arm_exec(60)
            res_nonzero = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "run_command",
                        {"command": _py_cmd('-c "import sys; sys.exit(7)"')},
                    )
                )
            )
            self.assertTrue(res_nonzero["ok"], res_nonzero)
            self.assertEqual(res_nonzero["state"], "completed")
            self.assertEqual(res_nonzero["exit_code"], 7)

    def test_t04_auto_detach_and_idempotent_polling(self) -> None:
        """T04：超 sync_wait_s 自动转后台不杀进程；job_output 长轮询唤醒与同 offset 重放幂等。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            data_dir = base / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
                sync_wait_s=1,
                poll_wait_max_s=10,
            )
            cfg.arm_exec(60)
            app = build_app(cfg)
            mcp = app.state.mcp

            cmd = _py_cmd(
                '-c "import time; print(\'STEP1\', flush=True); time.sleep(1.6); print(\'STEP2\', flush=True)"'
            )
            first = _extract_tool_result(asyncio.run(mcp.call_tool("run_command", {"command": cmd})))
            self.assertTrue(first["ok"], first)
            self.assertEqual(first["state"], "running")
            self.assertIsNone(first["exit_code"])
            job_id = first["job_id"]
            self.addCleanup(lambda: asyncio.run(mcp.call_tool("job_kill", {"job_id": job_id})))
            offset = first["next_offset"]

            # 长轮询等待终态
            chunks = [first.get("output", "")]
            for _ in range(5):
                polled = _extract_tool_result(
                    asyncio.run(mcp.call_tool("job_output", {"job_id": job_id, "offset": offset, "wait_s": 4}))
                )
                self.assertTrue(polled["ok"], polled)
                chunks.append(polled.get("output", ""))
                # 验证同 offset 重放幂等
                replay = _extract_tool_result(
                    asyncio.run(mcp.call_tool("job_output", {"job_id": job_id, "offset": offset, "wait_s": 0}))
                )
                self.assertEqual(replay.get("output"), polled.get("output"))
                self.assertEqual(replay.get("next_offset"), polled.get("next_offset"))

                offset = polled["next_offset"]
                if polled["eof"]:
                    self.assertEqual(polled["state"], "completed")
                    self.assertEqual(polled["exit_code"], 0)
                    break
            combined = "".join(chunks)
            self.assertIn("STEP1", combined)
            self.assertIn("STEP2", combined)

    def test_t05_encoding_utf8_boundary_tail_bytes_and_audit(self) -> None:
        """T05：中文+CRLF+进度条\\r、UTF-8 边界回退、tail_bytes 与 exec_audit 脱敏。"""
        # 1. 验证 trim_utf8_boundary 在 3 字节中文中间切断能正确回退
        s = "你好世界ABC".encode("utf-8")
        # "你"(3) + "好"(3) = 6，切到第 7 字节（"世"的第1字节）
        trimmed, used = trim_utf8_boundary(s[:7])
        self.assertEqual(used, 6)
        self.assertEqual(trimmed.decode("utf-8"), "你好")

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            data_dir = base / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
            )
            cfg.arm_exec(60)
            app = build_app(cfg)
            mcp = app.state.mcp

            script = (
                "import sys\n"
                "sys.stdout.buffer.write(b'\\xef\\xbb\\xbf')\n"
                "print('进度10%\\r进度100%', flush=True)\n"
                "for i in range(400):\n"
                "    print(f'中文日志行_{i}_' + 'A'*80)\n"
                "print('FINAL_ERROR_MARKER: boom')\n"
            )
            (proj / "emit.py").write_text(script, encoding="utf-8")

            res = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "run_command",
                        {"command": _py_cmd("emit.py"), "max_output_chars": 2000},
                    )
                )
            )
            self.assertTrue(res["ok"], res)
            self.assertNotIn("\ufffd", res["output"])
            self.assertNotIn("full_output_path", res)

            tail = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "job_output",
                        {"job_id": res["job_id"], "tail_bytes": 512, "wait_s": 0},
                    )
                )
            )
            self.assertTrue(tail["ok"], tail)
            self.assertIn("FINAL_ERROR_MARKER: boom", tail["output"])
            self.assertNotIn("\ufffd", tail["output"])

            # 验证 exec_audit.log 先 started 后 finished
            audit_path = data_dir / "exec_audit.log"
            self.assertTrue(audit_path.is_file())
            events = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertGreaterEqual(len(events), 2)
            self.assertEqual(events[0]["event"], "started")
            self.assertEqual(events[-1]["event"], "finished")

    def test_t06_process_tree_kill_and_orphan_recovery(self) -> None:
        """T06：父进程拉起孙进程后 job_kill 0 残留且幂等；重启扫描 running 标为 orphaned。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            data_dir = base / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
            )
            cfg.arm_exec(60)
            app = build_app(cfg)
            mcp = app.state.mcp

            pid_file = proj / "child.pid"
            spawner = (
                "import subprocess, sys, time\n"
                "from pathlib import Path\n"
                f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                f"Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8')\n"
                "time.sleep(30)\n"
            )
            (proj / "spawn_tree.py").write_text(spawner, encoding="utf-8")

            started = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "run_command",
                        {"command": _py_cmd("spawn_tree.py"), "background": True},
                    )
                )
            )
            self.assertTrue(started["ok"], started)
            job_id = started["job_id"]
            self.addCleanup(lambda: asyncio.run(mcp.call_tool("job_kill", {"job_id": job_id})))

            # 等待孙进程 PID 落盘
            deadline = time.monotonic() + 5.0
            while not pid_file.is_file() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(pid_file.is_file(), "孙进程未及时启动")
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())

            killed = _extract_tool_result(asyncio.run(mcp.call_tool("job_kill", {"job_id": job_id})))
            self.assertTrue(killed["ok"], killed)
            self.assertEqual(killed["state"], "killed")
            self.assertTrue(killed.get("tree_kill_confirmed"))
            kill_deadline = time.monotonic() + 3.0
            while _pid_exists(child_pid) and time.monotonic() < kill_deadline:
                time.sleep(0.05)
            self.assertFalse(_pid_exists(child_pid), f"孙进程 {child_pid} 仍有残留")

            # 重复 job_kill 幂等不报错
            killed_again = _extract_tool_result(asyncio.run(mcp.call_tool("job_kill", {"job_id": job_id})))
            self.assertTrue(killed_again["ok"])
            self.assertTrue(killed_again.get("already_finished"))

            # 模拟崩溃遗留 running 作业，重启后标为 orphaned
            stale_dir = data_dir / "jobs" / "job_stale_test"
            stale_dir.mkdir(parents=True, exist_ok=True)
            (stale_dir / "meta.json").write_text(
                json.dumps({"job_id": "job_stale_test", "state": "running", "exit_code": None}),
                encoding="utf-8",
            )
            jm2 = JobManager(data_dir)
            out2 = asyncio.run(jm2.get_job_output("job_stale_test", wait_s=0))
            self.assertTrue(out2["ok"])
            self.assertEqual(out2["state"], "orphaned")
            self.assertIsNone(out2["exit_code"])

    def test_t07_cwd_guard_ttl_and_channel_isolation(self) -> None:
        """T07：cwd 越界拦截；TTL 到期禁新开不杀旧作业；A/B 通道物理隔离；run_verify 走统一内核。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "proj"
            proj.mkdir()
            data_a = root / "data_a"
            data_b = root / "data_b"

            cfg_a = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_a,
                login_password="pw",
            )
            cfg_b = GatewayConfig(
                public_base_url="http://127.0.0.1:8788",
                project_root=proj,
                data_dir=data_b,
                login_password="pw",
            )
            cfg_a.arm_exec(60)
            cfg_b.arm_exec(60)
            mcp_a = build_app(cfg_a).state.mcp
            mcp_b = build_app(cfg_b).state.mcp

            # cwd 越界直接拒绝
            bad_cwd = _extract_tool_result(
                asyncio.run(mcp_a.call_tool("run_command", {"command": "echo x", "cwd": ".."}))
            )
            self.assertFalse(bad_cwd["ok"])
            self.assertEqual(bad_cwd["error_code"], "INVALID_CWD")

            # A 通道启动后台作业
            a_job = _extract_tool_result(
                asyncio.run(
                    mcp_a.call_tool(
                        "run_command",
                        {"command": _py_cmd('-c "import time; time.sleep(1.2); print(123)"'), "background": True},
                    )
                )
            )
            self.assertTrue(a_job["ok"])
            jid = a_job["job_id"]
            self.addCleanup(lambda: asyncio.run(mcp_a.call_tool("job_kill", {"job_id": jid})))

            # 关闭开关：禁开新作业，但不杀已运行作业
            cfg_a.disarm_exec()
            blocked = _extract_tool_result(
                asyncio.run(mcp_a.call_tool("run_command", {"command": "echo new"}))
            )
            self.assertFalse(blocked["ok"])
            self.assertEqual(blocked["error_code"], "EXEC_NOT_ARMED")

            # B 通道查不到也杀不了 A 通道作业
            b_out = _extract_tool_result(asyncio.run(mcp_b.call_tool("job_output", {"job_id": jid, "wait_s": 0})))
            self.assertFalse(b_out["ok"])
            self.assertEqual(b_out["error_code"], "NOT_FOUND")

            b_kill = _extract_tool_result(asyncio.run(mcp_b.call_tool("job_kill", {"job_id": jid})))
            self.assertFalse(b_kill["ok"])
            self.assertEqual(b_kill["error_code"], "NOT_FOUND")

            # A 通道旧作业仍可跑完并读取
            fin = _extract_tool_result(asyncio.run(mcp_a.call_tool("job_output", {"job_id": jid, "wait_s": 5})))
            self.assertTrue(fin["ok"])
            self.assertEqual(fin["state"], "completed")
            self.assertEqual(fin["exit_code"], 0)
            self.assertNotIn("full_output_path", fin)

            # verify_runner 迁入统一内核后正常通过
            verify_runner.add_project_profile(data_a, proj, "ok_check", _py_cmd("-c \"print('VERIFIED')\""))
            vres = _extract_tool_result(asyncio.run(mcp_a.call_tool("run_verify", {"profile": "ok_check"})))
            self.assertTrue(vres["ok"], vres)
            self.assertEqual(vres["exit_code"], 0)
            self.assertIn("VERIFIED", vres["output"])

    def test_m7_p0_02_direct_batch_metachar_guard_and_clean_args(self) -> None:
        """M7-P0-02：direct_batch 允许干净参数（含中文/路径/普通 flag），严格拦截 cmd.exe 元字符。"""
        if os.name != "nt":
            self.skipTest("direct_batch 仅适用于 Windows")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bat = root / "tool.cmd"
            bat.write_text("@echo ok\r\n", encoding="ascii")

            # 1) 干净参数（含中文、路径、普通 flag）继续走 direct_batch
            argv, mode = build_direct_or_shell_argv(
                "tool",
                cwd=root,
                explicit_argv=[str(bat), "--model=gemini-2.5-pro", "中文参数", str(root / "sub" / "file.txt")],
                stdin_redirected=True,
            )
            self.assertEqual(mode, "direct_batch")
            self.assertIn("call", argv)
            self.assertEqual(argv[4], str(bat))

            # 2) 包含 cmd.exe 元字符的 argv[1:] 必须拒绝
            for bad_arg in (
                "foo&calc",
                "foo|bar",
                "a>b",
                "a<b",
                "a^b",
                "%COMSPEC%",
                "!PATH!",
                'a"b',
                "(evil)",
                "a\rb",
                "a\nb",
            ):
                with self.subTest(bad_arg=bad_arg):
                    with self.assertRaises(ValueError):
                        build_direct_or_shell_argv(
                            "tool",
                            cwd=root,
                            explicit_argv=[str(bat), bad_arg],
                            stdin_redirected=True,
                        )

            # 3) 批处理路径本身含危险元字符（如 & 或括号）也必须拒绝
            bad_bat = root / "bad&tool.cmd"
            bad_bat.write_text("@echo bad\r\n", encoding="ascii")
            with self.assertRaises(ValueError):
                build_direct_or_shell_argv(
                    "bad",
                    cwd=root,
                    explicit_argv=[str(bad_bat)],
                    stdin_redirected=True,
                )

    def test_m7_p0_03_job_process_handle_refcount_and_no_uac(self) -> None:
        """M7-P0-03：poll 不 CloseHandle；wait 借用期间并发 close 延迟至引用归零后再 CloseHandle；kill 持锁保护。"""
        if os.name != "nt":
            self.skipTest("JobProcess Win32 句柄测试仅适用于 Windows")

        entered_wait = threading.Event()
        release_wait = threading.Event()
        close_calls: list[int] = []
        term_calls: list[int] = []

        class _FakeKernel32:
            def WaitForSingleObject(self, handle, ms):
                if ms == 0:
                    return win_job._WAIT_OBJECT_0
                entered_wait.set()
                release_wait.wait(timeout=3.0)
                return win_job._WAIT_OBJECT_0

            def GetExitCodeProcess(self, handle, out_ptr):
                out_ptr._obj.value = 0
                return 1

            def TerminateProcess(self, handle, code):
                term_calls.append(int(handle.value or 0))
                return 1

            def CloseHandle(self, handle):
                close_calls.append(int(handle.value or 0))
                return 1

        fake_k32 = _FakeKernel32()
        with mock.patch.object(win_job, "_kernel32", fake_k32):
            # 1) poll() 返回退出码但绝不提前 CloseHandle
            p1 = win_job.JobProcess(args=["fake"], pid=1001, process_handle=777)
            self.assertEqual(p1.poll(), 0)
            self.assertEqual(close_calls, [])
            p1.kill()
            self.assertEqual(term_calls, [777])
            p1.close()
            self.assertEqual(close_calls, [777])
            # close 后再次 kill 不再触碰句柄
            p1.kill()
            self.assertEqual(term_calls, [777])

            # 2) wait() 阻塞借用期间并发 close() 延迟释放，待 wait() 返回后才 CloseHandle
            close_calls.clear()
            p2 = win_job.JobProcess(args=["fake"], pid=1002, process_handle=888)
            wait_rc: list[int] = []

            def _waiter() -> None:
                wait_rc.append(p2.wait(timeout=5.0))

            wt = threading.Thread(target=_waiter, daemon=True)
            wt.start()
            self.assertTrue(entered_wait.wait(timeout=2.0))

            # 阻塞期间调用 close()：只置待关闭，不 CloseHandle
            p2.close()
            self.assertEqual(close_calls, [])

            release_wait.set()
            wt.join(timeout=2.0)
            self.assertEqual(wait_rc, [0])
            self.assertEqual(close_calls, [888])

    def test_m7_p0_01_load_meta_channel_and_log_path_isolation(self) -> None:
        """M7-P0-01：_load_meta / _db_row_to_meta 强制校验 channel_id 一致且 log_path 严格位于 jobs_dir 内。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "data_a"
            outside = root / "outside.log"
            outside.write_text("SECRET", encoding="utf-8")

            jm = JobManager(data_dir, channel_id="chan_a")
            valid_log = jm.jobs_dir / "job_ok" / "output.log"
            valid_log.parent.mkdir(parents=True, exist_ok=True)
            valid_log.write_text("ok", encoding="utf-8")

            class _FakeStateDB:
                def __init__(self, rows: dict[str, dict]) -> None:
                    self._rows = rows

                def get_job(self, jid: str, channel_id: str):
                    return self._rows.get(jid)

            jm.attach_state_db(
                _FakeStateDB(
                    {
                        "job_ok": {
                            "job_id": "job_ok",
                            "channel_id": "chan_a",
                            "state": "completed",
                            "log_path": str(valid_log),
                        },
                        "job_wrong_chan": {
                            "job_id": "job_wrong_chan",
                            "channel_id": "chan_b",
                            "state": "completed",
                            "log_path": str(valid_log),
                        },
                        "job_escape": {
                            "job_id": "job_escape",
                            "channel_id": "chan_a",
                            "state": "completed",
                            "log_path": str(outside),
                        },
                        "job_dotdot": {
                            "job_id": "job_dotdot",
                            "channel_id": "chan_a",
                            "state": "completed",
                            "log_path": str(jm.jobs_dir / ".." / "outside.log"),
                        },
                    }
                )
            )

            meta_ok, _, lp_ok = jm._load_meta("job_ok")
            self.assertIsNotNone(meta_ok)
            self.assertEqual(lp_ok, valid_log)

            meta_wc, _, _ = jm._load_meta("job_wrong_chan")
            self.assertIsNone(meta_wc)

            meta_esc, _, _ = jm._load_meta("job_escape")
            self.assertIsNone(meta_esc)

            meta_dd, _, _ = jm._load_meta("job_dotdot")
            self.assertIsNone(meta_dd)

    def test_m7_p0_04_watchdog_exception_and_timeout_deferred_close(self) -> None:
        """M7-P0-04：采集线程异常与 watchdog join 超时均不得持锁 join 或提前 CloseHandle。"""
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td) / "data"
            jm = JobManager(data_dir, channel_id="chan_test")
            jdir = jm.jobs_dir / "job_wd_test"
            jdir.mkdir(parents=True, exist_ok=True)

            wd_entered = threading.Event()
            release_wd = threading.Event()
            closed_handles: list[int] = []

            class _SlowHealthMonitor:
                def sample_and_evaluate(self, *args, **kwargs):
                    wd_entered.set()
                    release_wd.wait(timeout=5.0)
                    return [], None

            class _FakeProc:
                def __init__(self) -> None:
                    self.pid = 9999
                    self.stdout = None
                    self.returncode = 0

                def poll(self):
                    return 0

                def close(self):
                    pass

            live = _LiveJob(
                job_id="job_wd_test",
                proc=_FakeProc(),
                job_handle=12345,
                meta={"job_id": "job_wd_test", "state": "running", "job_max_s": 0},
                meta_path=jdir / "meta.json",
                log_path=jdir / "output.log",
                start_mono=time.monotonic(),
                last_output_mono=time.monotonic(),
                health_monitor=_SlowHealthMonitor(),
                watchdog_interval_s=0.02,
            )

            def _fake_collect_pipe(_live, _proc):
                # 等待 watchdog 进入慢采样后再抛异常，模拟 except 路径遇到卡住的 watchdog
                wd_entered.wait(timeout=2.0)
                raise RuntimeError("boom_in_pipe")

            orig_join = threading.Thread.join

            def _fast_timeout_join(self_t, timeout=None):
                # 缩短 join 超时时间以快速覆盖超时分支
                return orig_join(self_t, timeout=0.05 if timeout else timeout)

            with (
                mock.patch.object(jm, "_collect_pipe_stream", side_effect=_fake_collect_pipe),
                mock.patch.object(jobs_mod, "close_job_handle", side_effect=lambda h: closed_handles.append(h)),
                mock.patch.object(jobs_mod, "terminate_job_only", return_value=True),
                mock.patch.object(jobs_mod, "terminate_process_tree", return_value=True),
                mock.patch.object(threading.Thread, "join", _fast_timeout_join),
            ):
                jm._collect_job_loop(live)
                # watchdog 仍卡住期间，绝不可提前关闭 12345
                self.assertEqual(closed_handles, [])
                # 放行 watchdog 后，托管释放立刻关闭 12345
                release_wd.set()
                deadline = time.monotonic() + 2.0
                while not closed_handles and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(closed_handles, [12345])

    def test_m7_p1_07_verify_sync_timeout_and_close_serialized(self) -> None:
        """M7-P1-07：run_verify_sync 的 _on_timeout 与 finally proc.close() 经 kill_lock 串行化且不竞态。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "data"
            proj = root / "proj"
            proj.mkdir()
            verify_runner.add_project_profile(data_dir, proj, "p_sync", _py_cmd("-c \"print('ok')\""))

            captured_timer_cb: list = []
            cancelled: list[bool] = []

            class _FakeTimer:
                def __init__(self, interval, fn):
                    self.daemon = False
                    captured_timer_cb.append(fn)

                def start(self):
                    pass

                def cancel(self):
                    cancelled.append(True)

            class _FakeStdout:
                def read(self, n):
                    return b""

                def close(self):
                    pass

            class _FakeProc:
                def __init__(self) -> None:
                    self.stdout = _FakeStdout()
                    self.returncode = 0
                    self.closed = False
                    self.poll_after_close = False

                def wait(self, timeout=None):
                    return 0

                def poll(self):
                    if self.closed:
                        self.poll_after_close = True
                    return 0

                def close(self):
                    self.closed = True

            fake_proc = _FakeProc()
            term_calls: list[bool] = []

            with (
                mock.patch.object(verify_runner.threading, "Timer", _FakeTimer),
                mock.patch.object(verify_runner, "spawn_in_job_object", return_value=(fake_proc, 555)),
                mock.patch.object(verify_runner, "close_job_handle"),
                mock.patch.object(verify_runner, "terminate_job_only"),
                mock.patch.object(
                    verify_runner,
                    "terminate_process_tree",
                    side_effect=lambda *a, **kw: term_calls.append(True) or True,
                ),
            ):
                res = verify_runner.run_verify_sync(data_dir, proj, profile="p_sync", timeout_s=5)
                self.assertTrue(res["ok"], res)
                self.assertTrue(cancelled)
                self.assertTrue(fake_proc.closed)
                # 模拟 timer 回调在 finally 之后晚到：受 kill_lock + proc_closed 保护，绝不再调用 poll/terminate
                self.assertEqual(len(captured_timer_cb), 1)
                captured_timer_cb[0]()
                self.assertFalse(fake_proc.poll_after_close)
                self.assertEqual(term_calls, [])

    def test_m5_job_object_bind_failure_degraded_never_confirms_tree_kill(self) -> None:
        """M5：Job Object 绑定失败进入显式降级态；Windows 降级态下绝不将 tree_kill_confirmed 置为 True。"""
        if os.name != "nt":
            self.skipTest("Windows Job Object 降级态测试仅适用于 Windows")

        # 1) spawn_in_job_object 在 _create_kill_on_close_job 失败时显式记录 job_bound=False 与 job_bind_error
        with mock.patch.object(win_job, "_create_kill_on_close_job", return_value=None):
            proc, jh = win_job.spawn_in_job_object([sys.executable, "-c", "print('degraded')"])
            try:
                self.assertIsNone(jh)
                self.assertFalse(proc.job_bound)
                self.assertEqual(proc.job_bind_error, "create_job_failed")
                rc = proc.wait(timeout=5.0)
                self.assertEqual(rc, 0)
                # 即使父进程已退出，无 Job Object 时 terminate_process_tree 也绝不可宣称整树已确认终止
                self.assertFalse(win_job.terminate_process_tree(proc, None))
            finally:
                proc.close()

        # 2) JobManager 中降级作业被 kill_job 时，meta 标记 job_object_degraded=True 且 tree_kill_confirmed=False
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            jm = JobManager(proj / "_gw_data")

            exited = threading.Event()

            class _DegradedPipe:
                def read(self, n: int = -1) -> bytes:
                    exited.wait(timeout=2.0)
                    return b""

                def close(self) -> None:
                    pass

            class _DegradedProc:
                def __init__(self) -> None:
                    self.pid = 43210
                    self.stdout = _DegradedPipe()
                    self.job_bound = False
                    self.job_bind_error = "assign_job_failed(err=5)"
                    self.returncode: int | None = None

                def poll(self) -> int | None:
                    return self.returncode

                def wait(self, timeout: float | None = None) -> int | None:
                    if exited.wait(timeout=timeout):
                        return self.returncode
                    raise subprocess.TimeoutExpired(cmd="degraded", timeout=timeout or 0.0)

                def kill(self) -> None:
                    self.returncode = 1
                    exited.set()

                def close(self) -> None:
                    pass

            fake_proc = _DegradedProc()

            def _fake_spawn(*args, **kwargs):
                return fake_proc, None

            def _fake_term_tree(p, handle=None):
                p.kill()
                return False

            with (
                mock.patch.object(jobs_mod, "spawn_in_job_object", side_effect=_fake_spawn),
                mock.patch.object(jobs_mod, "terminate_process_tree", side_effect=_fake_term_tree),
            ):
                live, err = jm.start_job(
                    kind="exec",
                    command="degraded-cmd",
                    project_root=proj,
                    cwd=proj,
                    job_max_s=30,
                )
                self.assertIsNone(err)
                assert live is not None
                self.assertTrue(live.job_object_degraded)
                self.assertTrue(live.meta.get("job_object_degraded"))
                self.assertEqual(live.meta.get("job_bind_error"), "assign_job_failed(err=5)")

                killed = jm.kill_job(live.job_id)
                self.assertTrue(killed["ok"], killed)
                self.assertEqual(killed["state"], "killed")
                self.assertIs(killed["tree_kill_confirmed"], False)
                self.assertTrue(live.done_event.wait(timeout=2.0))
                self.assertIs(live.meta.get("tree_kill_confirmed"), False)

    def test_m5_pipe_drain_timeout_prevents_hang_and_unconfirmed(self) -> None:
        """M5：中止后若后代持续持有 stdout 导致迟迟无 EOF，受排空上限保护快速收尾且 tree_kill_confirmed=False。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            jm = JobManager(proj / "_gw_data")
            jm._pipe_drain_timeout_s = 0.15

            release_pipe = threading.Event()
            exited = threading.Event()

            class _NeverEofPipe:
                def read(self, n: int = -1) -> bytes:
                    release_pipe.wait(timeout=5.0)
                    return b""

                def close(self) -> None:
                    pass

            class _ParentExitedDescendantHoldsPipeProc:
                def __init__(self) -> None:
                    self.pid = 54321
                    self.stdout = _NeverEofPipe()
                    self.returncode: int | None = None

                def poll(self) -> int | None:
                    return self.returncode

                def wait(self, timeout: float | None = None) -> int | None:
                    if exited.wait(timeout=timeout):
                        return self.returncode
                    raise subprocess.TimeoutExpired(cmd="stuck-pipe", timeout=timeout or 0.0)

                def kill(self) -> None:
                    self.returncode = 1
                    exited.set()

                def close(self) -> None:
                    pass

            fake_proc = _ParentExitedDescendantHoldsPipeProc()
            self.addCleanup(release_pipe.set)

            with (
                mock.patch.object(jobs_mod, "spawn_in_job_object", return_value=(fake_proc, 0xCAFE)),
                mock.patch.object(jobs_mod, "terminate_job_only", side_effect=lambda _h: (fake_proc.kill(), True)[1]),
                mock.patch.object(jobs_mod, "close_job_handle"),
            ):
                live, err = jm.start_job(
                    kind="exec",
                    command="stuck-pipe-cmd",
                    project_root=proj,
                    cwd=proj,
                    job_max_s=30,
                )
                self.assertIsNone(err)
                assert live is not None
                t0 = time.monotonic()
                killed = jm.kill_job(live.job_id)
                elapsed = time.monotonic() - t0

            self.assertTrue(killed["ok"], killed)
            self.assertTrue(live.done_event.wait(timeout=1.0))
            self.assertLess(elapsed, 2.0, f"管道排空超时未及时收尾: {elapsed:.2f}s")
            self.assertTrue(live.pipe_drain_timed_out)
            self.assertIs(killed["tree_kill_confirmed"], False)
            self.assertIs(live.meta.get("tree_kill_confirmed"), False)
            with jm._lock:
                self.assertNotIn(live.job_id, jm._live)

    def test_m6_win_job_exit_code_failures_never_fallback_to_zero(self) -> None:
        """M6：句柄关闭、WaitForSingleObject 失败、GetExitCodeProcess 失败时绝不兜底返回 0。"""
        if os.name != "nt":
            self.skipTest("JobProcess Win32 取码失败测试仅适用于 Windows")

        class _WaitFailedKernel32:
            def WaitForSingleObject(self, handle, ms):
                return 0xFFFFFFFF  # WAIT_FAILED

            def GetExitCodeProcess(self, handle, out_ptr):
                out_ptr._obj.value = 0
                return 1

            def CloseHandle(self, handle):
                return 1

        class _GetExitCodeFailedKernel32:
            def WaitForSingleObject(self, handle, ms):
                return win_job._WAIT_OBJECT_0

            def GetExitCodeProcess(self, handle, out_ptr):
                return 0  # API failure

            def CloseHandle(self, handle):
                return 1

        # 1) 句柄已关闭时调用 wait() 返回 None 而非 0
        with mock.patch.object(win_job, "_kernel32", _WaitFailedKernel32()):
            p_closed = win_job.JobProcess(args=["fake"], pid=2001, process_handle=111)
            p_closed.close()
            self.assertIsNone(p_closed.wait(timeout=1.0))
            self.assertIsNone(p_closed.returncode)
            self.assertEqual(p_closed.exit_code_error, "handle_closed")

            # 2) WaitForSingleObject 返回 WAIT_FAILED 时返回 None 而非 0
            p_wait_fail = win_job.JobProcess(args=["fake"], pid=2002, process_handle=222)
            self.assertIsNone(p_wait_fail.wait(timeout=1.0))
            self.assertIsNone(p_wait_fail.returncode)
            self.assertEqual(p_wait_fail.exit_code_error, "wait_failed")
            p_wait_fail.close()

        # 3) GetExitCodeProcess 返回失败(0)时 poll() 与 wait() 均返回 None 而非 0
        with mock.patch.object(win_job, "_kernel32", _GetExitCodeFailedKernel32()):
            p_code_fail = win_job.JobProcess(args=["fake"], pid=2003, process_handle=333)
            self.assertIsNone(p_code_fail.poll())
            self.assertIsNone(p_code_fail.wait(timeout=1.0))
            self.assertIsNone(p_code_fail.returncode)
            self.assertEqual(p_code_fail.exit_code_error, "get_exit_code_failed")
            p_code_fail.close()

        # 4) jobs._outcome 遇到 exit_code_error 时记 failed + EXIT_CODE_UNAVAILABLE，绝不误报 completed(0)
        state, rc, reason, code = JobManager._outcome(
            False, None, False, None, exit_code_error="get_exit_code_failed"
        )
        self.assertEqual(state, "failed")
        self.assertIsNone(rc)
        self.assertEqual(reason, "exit_code_unavailable")
        self.assertEqual(code, "EXIT_CODE_UNAVAILABLE")

    def test_m9_terminal_db_write_failure_reconciles_on_read_and_startup(self) -> None:
        """M9：终态写 DB 失败时记录带版本待补写终态，查询/重启按版本对账回补 DB，且不无条件读取陈旧 meta.json。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "data"
            proj = root / "proj"
            proj.mkdir()

            class _FlakyStateDB:
                def __init__(self) -> None:
                    self.rows: dict[str, dict] = {}
                    self.fail_terminal_writes = True

                def record_job(self, payload: dict, wait: bool = True) -> None:
                    state = str(payload.get("state") or "")
                    if self.fail_terminal_writes and state in jobs_mod._TERMINAL_STATES:
                        raise RuntimeError("simulated sqlite busy on terminal write")
                    self.rows[str(payload["job_id"])] = dict(payload)

                def get_job(self, job_id: str, channel_id: str):
                    row = self.rows.get(job_id)
                    if row is not None and row.get("channel_id") == channel_id:
                        return dict(row)
                    return None

                def query_recent_jobs(self, channel_id: str = "default", limit: int = 20):
                    return [dict(r) for r in self.rows.values() if r.get("channel_id") == channel_id][:limit]

                def mark_orphaned_jobs(self, channel_id: str, finished_at: float = 0.0) -> int:
                    cnt = 0
                    for r in self.rows.values():
                        if r.get("channel_id") == channel_id and r.get("state") == "running":
                            r["state"] = "orphaned"
                            r["finished_at"] = finished_at
                            cnt += 1
                    return cnt

            db = _FlakyStateDB()
            jm = JobManager(data_dir, state_db=db, channel_id="chan_m9")

            # 1) 启动并运行一个短作业：running 写 DB 成功，终态写 DB 失败
            live1, err1 = jm.start_job(
                kind="exec",
                command="echo m9-ok",
                project_root=proj,
                cwd=proj,
                job_max_s=30,
                explicit_argv=[sys.executable, "-c", "print('m9-ok')"],
            )
            self.assertIsNone(err1)
            assert live1 is not None
            self.assertTrue(live1.done_event.wait(timeout=10.0))

            # 等待从 _live 移除
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with jm._lock:
                    if live1.job_id not in jm._live:
                        break
                time.sleep(0.02)

            # DB 仍停留在 running，未写陈旧 meta.json，但写入了 pending_terminal.json
            self.assertEqual(db.rows[live1.job_id]["state"], "running")
            self.assertFalse(live1.meta_path.exists())
            pending_file = jm.jobs_dir / live1.job_id / jobs_mod._PENDING_TERMINAL_FILENAME
            self.assertTrue(pending_file.is_file())

            # DB 持续故障时，get_job_output 与 list_jobs 均返回真实终态而非停留在 running 或 NOT_FOUND
            out_degraded = asyncio.run(jm.get_job_output(live1.job_id, wait_s=0))
            self.assertTrue(out_degraded["ok"], out_degraded)
            self.assertEqual(out_degraded["state"], "completed")
            self.assertEqual(out_degraded["exit_code"], 0)
            listed = jm.list_jobs(include_finished=True, limit=10)
            matched = [j for j in listed["jobs"] if j["job_id"] == live1.job_id]
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0]["state"], "completed")

            # DB 恢复后，读取路径自动回补 DB 并清理 pending_terminal.json
            db.fail_terminal_writes = False
            out_reconciled = asyncio.run(jm.get_job_output(live1.job_id, wait_s=0))
            self.assertTrue(out_reconciled["ok"], out_reconciled)
            self.assertEqual(out_reconciled["state"], "completed")
            self.assertEqual(db.rows[live1.job_id]["state"], "completed")
            self.assertEqual(db.rows[live1.job_id]["exit_code"], 0)
            self.assertFalse(pending_file.exists())

            # 2) 重启恢复路径：终态写 DB 失败后直接重启，启动扫描先对账补写 DB，绝不误标 orphaned
            db.fail_terminal_writes = True
            live2, err2 = jm.start_job(
                kind="exec",
                command="echo m9-restart",
                project_root=proj,
                cwd=proj,
                job_max_s=30,
                explicit_argv=[sys.executable, "-c", "print('m9-restart')"],
            )
            self.assertIsNone(err2)
            assert live2 is not None
            self.assertTrue(live2.done_event.wait(timeout=10.0))
            self.assertEqual(db.rows[live2.job_id]["state"], "running")

            # 模拟重启且 DB 已恢复
            db.fail_terminal_writes = False
            jm_restarted = JobManager(data_dir, state_db=db, channel_id="chan_m9")
            self.assertEqual(db.rows[live2.job_id]["state"], "completed")
            self.assertEqual(db.rows[live2.job_id]["exit_code"], 0)
            self.assertFalse((jm_restarted.jobs_dir / live2.job_id / jobs_mod._PENDING_TERMINAL_FILENAME).exists())

            # 3) DB 模式下不无条件读取磁盘陈旧 meta.json
            stale_dir = jm_restarted.jobs_dir / "job_stale_meta_only"
            stale_dir.mkdir(parents=True, exist_ok=True)
            (stale_dir / "meta.json").write_text(
                json.dumps({"job_id": "job_stale_meta_only", "channel_id": "chan_m9", "state": "completed", "exit_code": 0}),
                encoding="utf-8",
            )
            stale_meta, _, _ = jm_restarted._load_meta("job_stale_meta_only")
            self.assertIsNone(stale_meta)

            # 4) 重启对账若 DB 仍失败，对应 job 绝不被 mark_orphaned_jobs 误标为 orphaned；且坏数值字段不崩溃
            bad_num_dir = jm_restarted.jobs_dir / "job_corrupt_num"
            bad_num_dir.mkdir(parents=True, exist_ok=True)
            (bad_num_dir / jobs_mod._PENDING_TERMINAL_FILENAME).write_text(
                json.dumps({
                    "schema_version": jobs_mod._PENDING_TERMINAL_SCHEMA_VERSION,
                    "job_id": "job_corrupt_num",
                    "channel_id": "chan_m9",
                    "meta_version": "not_an_int",
                    "log_bytes": "nan_str",
                    "meta": {"job_id": "job_corrupt_num", "channel_id": "chan_m9", "state": "completed"},
                }),
                encoding="utf-8",
            )
            self.assertIsNone(jm_restarted._read_pending_terminal("job_corrupt_num"))

            from v3_state.db import StateDB

            real_db = StateDB(data_dir=data_dir / "real_v3")
            try:
                real_db.record_job({
                    "job_id": "job_keep_pending",
                    "channel_id": "chan_real",
                    "kind": "exec",
                    "project_root": str(proj),
                    "command": "echo hi",
                    "state": "running",
                })
                real_db.record_job({
                    "job_id": "job_true_orphan",
                    "channel_id": "chan_real",
                    "kind": "exec",
                    "project_root": str(proj),
                    "command": "echo orphan",
                    "state": "running",
                })
                real_jobs_dir = data_dir / "real_v3_jobs"
                pdir = real_jobs_dir / "jobs" / "job_keep_pending"
                pdir.mkdir(parents=True, exist_ok=True)
                (pdir / jobs_mod._PENDING_TERMINAL_FILENAME).write_text(
                    json.dumps({
                        "schema_version": jobs_mod._PENDING_TERMINAL_SCHEMA_VERSION,
                        "job_id": "job_keep_pending",
                        "channel_id": "chan_real",
                        "meta_version": 2,
                        "log_bytes": 0,
                        "meta": {
                            "job_id": "job_keep_pending",
                            "channel_id": "chan_real",
                            "state": "completed",
                            "exit_code": 0,
                            "finished_at": time.time(),
                            "duration_ms": 12,
                        },
                    }),
                    encoding="utf-8",
                )
                with mock.patch.object(real_db, "record_job", side_effect=RuntimeError("db busy")):
                    JobManager(real_jobs_dir, state_db=real_db, channel_id="chan_real")
                # 未能回写的 job_keep_pending 仍保持 running（留待后续恢复对账），真正孤儿被标为 orphaned
                self.assertEqual(real_db.get_job("job_keep_pending", "chan_real")["state"], "running")
                self.assertEqual(real_db.get_job("job_true_orphan", "chan_real")["state"], "orphaned")
            finally:
                real_db.close()

            # Wave 7B (M9):
            # 1) DB 已终态但磁盘残留 running meta.json，启动孤儿扫描绝不可把 DB 终态覆写为 orphaned
            # 2) pending_terminal.json 存在但读取遇到瞬时 OSError，必须排除出 mark_orphaned_jobs
            real_db2 = StateDB(data_dir=data_dir / "real_v3_w7")
            try:
                real_db2.record_job({
                    "job_id": "job_db_completed",
                    "channel_id": "chan_w7",
                    "kind": "exec",
                    "project_root": str(proj),
                    "command": "echo ok",
                    "state": "completed",
                    "exit_code": 0,
                    "finished_at": time.time(),
                })
                real_db2.record_job({
                    "job_id": "job_pending_ioerr",
                    "channel_id": "chan_w7",
                    "kind": "exec",
                    "project_root": str(proj),
                    "command": "echo ioerr",
                    "state": "running",
                })
                w7_jobs_dir = data_dir / "real_v3_w7_jobs"
                d_comp = w7_jobs_dir / "jobs" / "job_db_completed"
                d_comp.mkdir(parents=True, exist_ok=True)
                (d_comp / "meta.json").write_text(
                    json.dumps({"job_id": "job_db_completed", "channel_id": "chan_w7", "state": "running"}),
                    encoding="utf-8",
                )
                d_ioerr = w7_jobs_dir / "jobs" / "job_pending_ioerr"
                d_ioerr.mkdir(parents=True, exist_ok=True)
                pending_ioerr_file = d_ioerr / jobs_mod._PENDING_TERMINAL_FILENAME
                pending_ioerr_file.write_text("{}", encoding="utf-8")

                orig_read_text = Path.read_text

                def _flaky_read_text(path_self: Path, *args, **kwargs):
                    if path_self == pending_ioerr_file:
                        raise PermissionError("transient lock on pending_terminal.json")
                    return orig_read_text(path_self, *args, **kwargs)

                with mock.patch.object(Path, "read_text", _flaky_read_text):
                    JobManager(w7_jobs_dir, state_db=real_db2, channel_id="chan_w7")

                self.assertEqual(real_db2.get_job("job_db_completed", "chan_w7")["state"], "completed")
                self.assertEqual(real_db2.get_job("job_pending_ioerr", "chan_w7")["state"], "running")

                # 3) DB 查询 get_job 抛异常时不可折叠为 None 或标 orphaned，pending_terminal.json 仍保留
                real_db2.record_job({
                    "job_id": "job_db_get_err",
                    "channel_id": "chan_w7",
                    "kind": "exec",
                    "project_root": str(proj),
                    "command": "echo dberr",
                    "state": "running",
                })
                d_dberr = w7_jobs_dir / "jobs" / "job_db_get_err"
                d_dberr.mkdir(parents=True, exist_ok=True)
                (d_dberr / jobs_mod._PENDING_TERMINAL_FILENAME).write_text(
                    json.dumps({
                        "schema_version": jobs_mod._PENDING_TERMINAL_SCHEMA_VERSION,
                        "job_id": "job_db_get_err",
                        "channel_id": "chan_w7",
                        "meta_version": 2,
                        "log_bytes": 0,
                        "meta": {"job_id": "job_db_get_err", "channel_id": "chan_w7", "state": "completed"},
                    }),
                    encoding="utf-8",
                )
                orig_get_job = real_db2.get_job

                def _flaky_get_job(jid_arg: str, ch_arg: str = ""):
                    if jid_arg == "job_db_get_err":
                        raise RuntimeError("transient db read error")
                    return orig_get_job(jid_arg, ch_arg)

                with mock.patch.object(real_db2, "get_job", side_effect=_flaky_get_job):
                    JobManager(w7_jobs_dir, state_db=real_db2, channel_id="chan_w7")

                self.assertEqual(real_db2.get_job("job_db_get_err", "chan_w7")["state"], "running")
                self.assertTrue((d_dberr / jobs_mod._PENDING_TERMINAL_FILENAME).is_file())
            finally:
                real_db2.close()


if __name__ == "__main__":
    unittest.main()
