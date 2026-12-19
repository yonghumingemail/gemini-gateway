# === FILE: tests/test_process_monitor_and_logs.py ===
"""无硬时间执行上限、根因异常监测（死循环/卡住/空转）、实时自动熔断开关与全局日志回归测试。"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from starlette.applications import Starlette
from starlette.testclient import TestClient

import admin
import gw_logging
from config import (
    DEFAULT_JOB_TIMEOUT_MAX_S,
    GatewayConfig,
    JOB_TIMEOUT_MIN_S,
    SESSION_COOKIE_NAME,
    load_auto_kill_anomalies,
    normalize_job_timeout_max_s,
    save_auto_kill_anomalies,
    session_token,
)
from jobs import JobManager
from process_monitor import ProcessHealthMonitor
from server import build_app


class TestProcessHealthMonitorUnit(unittest.TestCase):
    def test_output_loop_detection_and_recovery(self) -> None:
        mon = ProcessHealthMonitor(loop_consecutive=5, loop_window=10, loop_window_same=8, start_mono=0.0)
        events = []
        for i in range(6):
            events.extend(mon.feed_bytes(f"retrying step {i} failed: connection refused\n".encode("utf-8"), now_mono=float(i + 1)))
        self.assertTrue(any(e["action"] == "detected" and e["anomaly_type"] == "output_loop" for e in events))
        snap = mon.snapshot()
        self.assertEqual(snap["health_status"], "anomaly")
        self.assertEqual(mon.get_kill_candidate(), "output_loop")

        # 恢复多样化输出后自动解除告警
        rec_events = []
        for idx, msg in enumerate(["build step alpha", "compiling module beta", "linking gamma", "tests passed delta"]):
            rec_events.extend(mon.feed_bytes((msg + "\n").encode("utf-8"), now_mono=10.0 + idx))
        self.assertTrue(any(e["action"] == "recovered" and e["anomaly_type"] == "output_loop" for e in rec_events))
        self.assertEqual(mon.snapshot()["health_status"], "healthy")

    def test_idle_stall_vs_silent_working_and_cpu_spin(self) -> None:
        # 1) 静默但有活跃 I/O -> 判定为 silent_working（健康，不误报卡住）
        mon_io = ProcessHealthMonitor(idle_warn_s=10.0, idle_stall_s=20.0, start_mono=0.0)
        mon_io.sample_and_evaluate(
            1.0,
            0.0,
            0,
            accounting={"active_processes": 1, "total_cpu_time_s": 0.1, "total_io_bytes": 0, "pids": [101]},
        )
        evs, kill_cand = mon_io.sample_and_evaluate(
            25.0,
            0.0,
            0,
            accounting={"active_processes": 1, "total_cpu_time_s": 0.2, "total_io_bytes": 500_000, "pids": [101]},
        )
        self.assertIsNone(kill_cand)
        self.assertEqual(mon_io.snapshot()["health_status"], "healthy")
        self.assertTrue(mon_io.snapshot()["silent_working"])

        # 2) 静默且 CPU=0%、I/O=0 -> 判定为真正卡住 idle_stall
        mon_hang = ProcessHealthMonitor(idle_warn_s=10.0, idle_stall_s=20.0, start_mono=0.0)
        mon_hang.sample_and_evaluate(
            1.0,
            0.0,
            0,
            accounting={"active_processes": 1, "total_cpu_time_s": 0.1, "total_io_bytes": 0, "pids": [102]},
        )
        evs_h, kill_h = mon_hang.sample_and_evaluate(
            25.0,
            0.0,
            0,
            accounting={"active_processes": 1, "total_cpu_time_s": 0.1, "total_io_bytes": 0, "pids": [102]},
        )
        self.assertEqual(kill_h, "idle_stall")
        self.assertEqual(mon_hang.snapshot()["health_status"], "anomaly")
        self.assertTrue(any(e["anomaly_type"] == "idle_stall" for e in evs_h))

        # 3) 静默无输出且单核持续满载（核数当量 100%，16 核机）+ 低 I/O -> 必触发 cpu_spin 空转
        mon_spin = ProcessHealthMonitor(
            idle_warn_s=10.0,
            idle_stall_s=300.0,
            spin_cpu_pct=80.0,
            spin_min_idle_s=10.0,
            spin_streak_s=5.0,
            start_mono=0.0,
        )
        with mock.patch("process_monitor.os.cpu_count", return_value=16):
            mon_spin.sample_and_evaluate(
                10.0,
                0.0,
                0,
                accounting={"active_processes": 1, "total_cpu_time_s": 1.0, "total_io_bytes": 0, "pids": [103]},
            )
            mon_spin.sample_and_evaluate(
                15.0,
                0.0,
                0,
                accounting={"active_processes": 1, "total_cpu_time_s": 6.0, "total_io_bytes": 0, "pids": [103]},
            )
            evs_s, kill_s = mon_spin.sample_and_evaluate(
                21.0,
                0.0,
                0,
                accounting={"active_processes": 1, "total_cpu_time_s": 12.0, "total_io_bytes": 0, "pids": [103]},
            )
        self.assertEqual(kill_s, "cpu_spin")
        snap_s = mon_spin.snapshot()
        self.assertEqual(snap_s["health_status"], "anomaly")
        self.assertAlmostEqual(snap_s["cpu_pct"], 100.0, places=1)
        self.assertAlmostEqual(snap_s["cpu_pct_norm"], 6.2, delta=0.2)
        self.assertTrue(any(e["anomaly_type"] == "cpu_spin" for e in evs_s))

    def test_cpu_spin_bilateral_single_core_triggers_and_11core_build_does_not(self) -> None:
        """双边断言：16 核机上 1 核满载无输出无 IO 必触发 cpu_spin；11 核满载多核构建不触发 cpu_spin。"""
        # A) 1 核满载自旋（100% 核数当量）-> 必触发 cpu_spin
        mon_1c = ProcessHealthMonitor(
            idle_warn_s=10.0,
            idle_stall_s=300.0,
            spin_cpu_pct=80.0,
            spin_min_idle_s=10.0,
            spin_streak_s=5.0,
            start_mono=0.0,
        )
        with mock.patch("process_monitor.os.cpu_count", return_value=16):
            mon_1c.sample_and_evaluate(
                10.0,
                0.0,
                0,
                accounting={"active_processes": 1, "total_cpu_time_s": 0.0, "total_io_bytes": 0, "pids": [201]},
            )
            mon_1c.sample_and_evaluate(
                15.0,
                0.0,
                0,
                accounting={"active_processes": 1, "total_cpu_time_s": 5.0, "total_io_bytes": 0, "pids": [201]},
            )
            evs_1c, kill_1c = mon_1c.sample_and_evaluate(
                21.0,
                0.0,
                0,
                accounting={"active_processes": 1, "total_cpu_time_s": 11.0, "total_io_bytes": 0, "pids": [201]},
            )
        self.assertEqual(kill_1c, "cpu_spin")
        self.assertTrue(any(e.get("anomaly_type") == "cpu_spin" for e in evs_1c))
        self.assertEqual(mon_1c.snapshot()["health_status"], "anomaly")

        # B) 11 核满载多核构建（1100% 核数当量）-> 不触发 cpu_spin，归为 silent_working 健康态
        mon_11c = ProcessHealthMonitor(
            idle_warn_s=10.0,
            idle_stall_s=20.0,
            spin_cpu_pct=80.0,
            spin_min_idle_s=10.0,
            spin_streak_s=5.0,
            start_mono=0.0,
        )
        with mock.patch("process_monitor.os.cpu_count", return_value=16):
            mon_11c.sample_and_evaluate(
                10.0,
                0.0,
                0,
                accounting={"active_processes": 11, "total_cpu_time_s": 0.0, "total_io_bytes": 0, "pids": [202]},
            )
            mon_11c.sample_and_evaluate(
                15.0,
                0.0,
                0,
                accounting={"active_processes": 11, "total_cpu_time_s": 55.0, "total_io_bytes": 0, "pids": [202]},
            )
            evs_11c, kill_11c = mon_11c.sample_and_evaluate(
                25.0,
                0.0,
                0,
                accounting={"active_processes": 11, "total_cpu_time_s": 165.0, "total_io_bytes": 0, "pids": [202]},
            )
        self.assertIsNone(kill_11c)
        self.assertFalse(any(e.get("anomaly_type") == "cpu_spin" for e in evs_11c))
        snap_11c = mon_11c.snapshot()
        self.assertEqual(snap_11c["health_status"], "healthy")
        self.assertTrue(snap_11c["silent_working"])
        self.assertAlmostEqual(snap_11c["cpu_pct"], 1100.0, places=1)

    def test_carriage_return_progress_bar_does_not_trigger_output_loop(self) -> None:
        """\\r 回车覆盖进度条不触发 output_loop，普通 \\r\\n 重复死循环仍可检出。"""
        mon = ProcessHealthMonitor(loop_consecutive=5, loop_window=10, loop_window_same=8, start_mono=0.0)
        for i in range(40):
            evs = mon.feed_bytes(f"Downloading package {i}% [====>   ]\r".encode("utf-8"), now_mono=float(i + 1))
            self.assertEqual(evs, [])
        self.assertEqual(mon.snapshot()["health_status"], "healthy")
        self.assertIsNone(mon.get_kill_candidate())

        # Windows 正常 \r\n 重复行仍应检出 output_loop
        loop_evs = []
        for i in range(6):
            loop_evs.extend(mon.feed_bytes(f"retrying step {i} failed\r\n".encode("utf-8"), now_mono=50.0 + i))
        self.assertTrue(any(e["action"] == "detected" and e["anomaly_type"] == "output_loop" for e in loop_evs))
        self.assertEqual(mon.get_kill_candidate(), "output_loop")

    def test_cli_timeout_preserved_independently_from_fatal_cli_error(self) -> None:
        """ff_reason == 'timeout' 应独立透传为 anom_type='cli_timeout'，不再改写为 fatal_cli_error。"""
        from agent_monitor import AgentStreamMonitor

        smon = AgentStreamMonitor(fatal_grace_s=1.0, start_mono=0.0)
        smon.feed_bytes(
            (json.dumps({"event": "result", "result": {"status": "ERROR", "finished_reason": "print_timeout"}}) + "\n").encode("utf-8"),
            now_mono=1.0,
        )
        pmon = ProcessHealthMonitor(start_mono=0.0)
        evs, kill_cand = pmon.sample_and_evaluate(3.0, 1.0, 128, stream_monitor=smon)
        self.assertEqual(kill_cand, "cli_timeout")
        self.assertTrue(any(e["anomaly_type"] == "cli_timeout" for e in evs))
        self.assertFalse(any(e["anomaly_type"] == "fatal_cli_error" for e in evs))
        anom_types = [a["type"] for a in pmon.snapshot()["anomalies"]]
        self.assertIn("cli_timeout", anom_types)
        self.assertNotIn("fatal_cli_error", anom_types)

    def test_sliding_window_eviction_and_exact_threshold_equivalence(self) -> None:
        """验证 O(1) 增量滑窗计数在满额淘汰、精确阈值触发及恢复全流程与 Counter 等价。"""
        mon = ProcessHealthMonitor(
            loop_consecutive=5,
            loop_window=8,
            loop_window_same=6,
            start_mono=0.0,
        )

        def _assert_counts_match() -> None:
            expected = dict(Counter(mon._recent_lines))
            self.assertEqual(mon._window_counts, expected)
            self.assertTrue(all(v > 0 for v in mon._window_counts.values()))

        # 1) 喂入 8 行填满窗口：5 次 alpha + 3 次不同噪声（连续重复 <= 4 < 5，不触发 consecutive，也未达 window_same=6）
        seq_fill = [
            "alpha worker step 1",
            "noise branch one",
            "noise branch two",
            "noise branch three",
            "alpha worker step 2",
            "alpha worker step 3",
            "alpha worker step 4",
            "alpha worker step 5",
        ]
        t = 1.0
        for line in seq_fill:
            evs = mon.feed_bytes((line + "\n").encode("utf-8"), now_mono=t)
            t += 1.0
            self.assertEqual(evs, [])
            _assert_counts_match()
        self.assertEqual(mon.snapshot()["health_status"], "healthy")
        self.assertEqual(len(mon._recent_lines), 8)

        # 2) 满额淘汰队首（alpha 1 被淘汰 -> alpha 计数从 5 降为 4；noise branch one 随后被淘汰并 pop）
        for extra in ("noise branch four", "noise branch five"):
            evs = mon.feed_bytes((extra + "\n").encode("utf-8"), now_mono=t)
            t += 1.0
            self.assertEqual(evs, [])
            _assert_counts_match()
        self.assertNotIn("noise branch one", mon._window_counts)
        self.assertEqual(mon._window_counts.get("alpha worker step #"), 4)

        # 3) 补入 1 次 alpha（淘汰 noise branch two，窗口内 5 次 < 6，不触发），再补入 1 次 alpha（淘汰 noise branch three，精确达 6 次，触发 output_loop）
        evs_five = mon.feed_bytes(b"alpha worker step 99\n", now_mono=t)
        t += 1.0
        self.assertEqual(evs_five, [])
        _assert_counts_match()
        self.assertNotIn("noise branch two", mon._window_counts)
        self.assertEqual(mon._window_counts.get("alpha worker step #"), 5)

        evs_six = mon.feed_bytes(b"alpha worker step 100\n", now_mono=t)
        t += 1.0
        _assert_counts_match()
        self.assertNotIn("noise branch three", mon._window_counts)
        self.assertEqual(mon._window_counts.get("alpha worker step #"), 6)
        self.assertTrue(
            any(e["action"] == "detected" and e["anomaly_type"] == "output_loop" for e in evs_six)
        )
        self.assertEqual(mon.snapshot()["health_status"], "anomaly")

        # 4) 持续喂入多样化行把 alpha 淘汰至 < 6，应自动解除 output_loop 告警
        recovered = False
        for i in range(6):
            evs = mon.feed_bytes(f"fresh diverse log item {chr(65 + i)}\n".encode("utf-8"), now_mono=t)
            t += 1.0
            _assert_counts_match()
            if any(e["action"] == "recovered" and e["anomaly_type"] == "output_loop" for e in evs):
                recovered = True
                break
        self.assertTrue(recovered, "窗口内高频行被淘汰至阈值以下后应自动解除 output_loop")
        self.assertEqual(mon.snapshot()["health_status"], "healthy")


class TestUnlimitedExecutionAndHotAutoKill(unittest.TestCase):
    def test_defaults_are_unlimited_and_alert_only(self) -> None:
        self.assertEqual(JOB_TIMEOUT_MIN_S, 0)
        self.assertEqual(DEFAULT_JOB_TIMEOUT_MAX_S, 0)
        self.assertEqual(normalize_job_timeout_max_s(0), 0)
        self.assertEqual(normalize_job_timeout_max_s("0"), 0)

        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            self.assertFalse(load_auto_kill_anomalies(data_dir))
            save_auto_kill_anomalies(data_dir, True)
            self.assertTrue(load_auto_kill_anomalies(data_dir))

    def test_hot_toggle_auto_kill_takes_effect_immediately_without_restart(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            proj.mkdir()
            data_dir = Path(td) / "data"
            gw_logging.init_gateway_logging(data_dir)
            try:
                auto_kill_flag = {"enabled": False}
                jm = JobManager(
                    data_dir,
                    channel_id="test",
                    auto_kill_getter=lambda: auto_kill_flag["enabled"],
                )
                # 一个不断打印相同行（触发死循环检测）但持续运行的进程
                script = (
                    "import time, sys\n"
                    "for i in range(600):\n"
                    "    print(f'stuck loop error item {i}', flush=True)\n"
                    "    time.sleep(0.02)\n"
                )
                hm = ProcessHealthMonitor(loop_consecutive=5, loop_window=10, loop_window_same=8)
                live, err = jm.start_job(
                    kind="command",
                    command=f'"{sys.executable}" -c "{script}"',
                    project_root=proj,
                    cwd=proj,
                    job_max_s=0,  # 无硬时间上限
                    explicit_argv=[sys.executable, "-c", script],
                    health_monitor=hm,
                    watchdog_interval_s=0.05,
                )
                self.assertIsNone(err)
                self.assertIsNotNone(live)
                assert live is not None

                # 等待检测到死循环异常
                deadline = time.monotonic() + 3.0
                detected = False
                while time.monotonic() < deadline:
                    if hm.snapshot()["health_status"] == "anomaly":
                        detected = True
                        break
                    time.sleep(0.05)
                self.assertTrue(detected, "应检测到 output_loop 异常")

                # 默认仅告警不强杀：进程必须仍然存活
                time.sleep(0.25)
                self.assertFalse(live.done_event.is_set(), "默认纯告警模式下不应自动强杀异常进程")

                # 运行期热开启自动熔断开关（不重启），应对已在运行的进程立即生效！
                auto_kill_flag["enabled"] = True
                self.assertTrue(live.done_event.wait(timeout=3.0), "开启自动熔断后应立即终止异常进程")
                with live.lock:
                    self.assertEqual(live.meta.get("kill_reason"), "output_loop")

                # 全局日志应记录异常与自动熔断事件
                gw_logging.flush_logging(timeout_s=2.0)
                logs = gw_logging.query_global_logs(data_dir, category="anomaly", limit=50)
                self.assertTrue(logs["ok"])
                events = [e.get("event") for e in logs["entries"]]
                self.assertIn("job_anomaly_detected", events)
                self.assertIn("job_auto_killed", events)
                jm.close()
            finally:
                gw_logging.shutdown_logging()

    def test_admin_monitor_and_logs_api_and_toggle_action(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            proj.mkdir()
            data_dir = Path(td) / "data"
            gw_logging.init_gateway_logging(data_dir)
            try:
                cfg = GatewayConfig(
                    public_base_url="http://127.0.0.1:8787",
                    project_root=proj,
                    data_dir=data_dir,
                    login_password="pw",
                )
                jm = JobManager(
                    data_dir,
                    channel_id="gemini",
                    auto_kill_getter=lambda: bool(cfg.auto_kill_anomalies),
                )
                routes = admin.build_admin_routes(
                    config=cfg,
                    projects_path=data_dir / "projects.json",
                    job_manager=jm,
                )
                app = Starlette(routes=routes)
                client = TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
                client.cookies.set(SESSION_COOKIE_NAME, session_token("pw"))
                headers = {"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"}

                # 1) /admin HTML 返回 V2 SPA 壳并挂载监控面板样式与入口脚本
                r_page = client.get("/admin")
                self.assertEqual(r_page.status_code, 200)
                self.assertIn('id="gw-v2-root"', r_page.text)
                self.assertIn("/admin/static/v2/main.js", r_page.text)
                self.assertIn("/admin/static/v2/features/monitor/styles.css", r_page.text)

                # 2) /admin/api/monitor/processes 正常返回
                r_mon = client.get("/admin/api/monitor/processes", headers=headers)
                self.assertEqual(r_mon.status_code, 200)
                mon_data = r_mon.json()
                self.assertTrue(mon_data["ok"])
                self.assertFalse(mon_data["auto_kill_anomalies"])
                self.assertIn("summary", mon_data)

                # 3) 实时切换 toggle_auto_kill_anomalies 无需重启立即生效并持久化
                r_tog = client.post(
                    "/admin/api/action",
                    json={"op": "toggle_auto_kill_anomalies"},
                    headers=headers,
                )
                self.assertEqual(r_tog.status_code, 200)
                tog_data = r_tog.json()
                self.assertTrue(tog_data["ok"])
                self.assertTrue(tog_data["auto_kill_anomalies"])
                self.assertTrue(cfg.auto_kill_anomalies)
                self.assertTrue(load_auto_kill_anomalies(data_dir))

                # 4) /admin/api/logs 返回刚刚记录的切换日志
                gw_logging.flush_logging(timeout_s=2.0)
                r_logs = client.get("/admin/api/logs?category=anomaly", headers=headers)
                self.assertEqual(r_logs.status_code, 200)
                logs_data = r_logs.json()
                self.assertTrue(logs_data["ok"])
                self.assertTrue(
                    any(e.get("event") == "auto_kill_toggled" for e in logs_data["entries"]),
                    f"全局日志中应包含 auto_kill_toggled，实际：{logs_data['entries']}",
                )
                jm.close()
            finally:
                gw_logging.shutdown_logging()

    def test_stream_json_long_envelope_does_not_false_positive_output_loop(self) -> None:
        """验证 stream-json 超长固定前缀 JSONL 正常流式事件不误判死循环，真正重复错误帧仍能检出。"""
        mon = ProcessHealthMonitor(loop_consecutive=5, loop_window=10, loop_window_same=8, start_mono=0.0)
        long_prefix_meta = "x" * 165
        for i in range(30):
            ev = {
                "event": "step_update",
                "session_id": "sess_long_envelope_0001",
                "meta_padding": long_prefix_meta,
                "step_update": {
                    "step_index": 3,
                    "step_type": "agent_response",
                    "state": "ACTIVE",
                    "text_delta": f"unique_chunk_alpha_{chr(97 + (i % 26))}_{i}",
                },
            }
            evs = mon.feed_bytes((json.dumps(ev) + "\n").encode("utf-8"), now_mono=float(i + 1))
            self.assertEqual(evs, [], msg=f"正常 stream-json 第 {i} 帧不应误报死循环：{evs}")
        self.assertEqual(mon.snapshot()["health_status"], "healthy")
        self.assertIsNone(mon.get_kill_candidate())

        # 真正连续重复完全相同的 JSON 错误帧 -> 仍应准确检出 output_loop
        loop_events = []
        for i in range(6):
            dup_ev = {
                "event": "step_update",
                "meta_padding": long_prefix_meta,
                "step_update": {"step_index": i, "step_type": "tool", "state": "ERROR", "output": "same fatal boom"},
            }
            loop_events.extend(mon.feed_bytes((json.dumps(dup_ev) + "\n").encode("utf-8"), now_mono=40.0 + i))
        self.assertTrue(any(e["action"] == "detected" and e["anomaly_type"] == "output_loop" for e in loop_events))

    def test_build_app_normalizes_data_dir_channel_names(self) -> None:
        """未显式指定 channel_id/GATEWAY_CHANNEL_ID 时，data -> gemini，data-gpt -> chatgpt。"""
        import os
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            for dir_name, expected_channel in (("data", "gemini"), ("data-gpt", "chatgpt")):
                ddir = base / dir_name
                ddir.mkdir()
                cfg = GatewayConfig(
                    public_base_url="http://127.0.0.1:8787",
                    project_root=proj.resolve(),
                    data_dir=ddir,
                    login_password="pw",
                    allow_write=True,
                )
                clean_env = {k: v for k, v in os.environ.items() if k != "GATEWAY_CHANNEL_ID"}
                with mock.patch.dict(os.environ, clean_env, clear=True):
                    app = build_app(cfg, projects_file=base / f"projects_{dir_name}.json")
                self.assertEqual(app.state.channel_id, expected_channel)
                self.assertEqual(app.state.job_manager._channel_id, expected_channel)
                app.state.job_manager.close()


if __name__ == "__main__":
    unittest.main()
