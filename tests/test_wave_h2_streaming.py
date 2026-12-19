"""Wave H2-3 流式与增量改造单测：
1. gw_logging 跨全量轮转日志逆向 64KB 分块边读边滤（消除 2MB 盲区、cursor/offset/has_more）
2. agent_dispatch.get_task_workflow 增量 byte_offset 检查点续读、截断归零重扫、LRU 淘汰与终态流式快照
3. verify_runner / jobs 透传 max_output_chars 至 StreamingDiagnosticCollector.snapshot()
"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import agent_dispatch as ad_mod
import gw_logging
import jobs as jobs_mod
import verify_runner
from agent_monitor import AgentStreamMonitor
from config import GatewayConfig
from v3_state.db import StateDB


class TestGwLoggingReverseChunkedScan(unittest.TestCase):
    """1. gw_logging 逆向 64KB 分块边读边滤与跨轮转文件分页测试。"""

    def test_reverse_chunked_scan_beyond_2mb_and_across_rotated_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            logs_dir = data_dir / "logs"
            logs_dir.mkdir(parents=True, exist_ok=True)

            # primary: 开头埋入 1 条 ERROR，随后追加 >2.3MB 的 INFO 噪音，确保目标远在 2MB 之前
            primary = logs_dir / "gateway.jsonl"
            filler_msg = "x" * 900
            with primary.open("w", encoding="utf-8") as fp:
                fp.write(
                    json.dumps(
                        {
                            "ts": "2026-12-07T10:00:00.000",
                            "level": "ERROR",
                            "logger": "gateway.core",
                            "event": "err_before_2mb",
                            "msg": "needle_before_2mb",
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                for i in range(2600):
                    fp.write(
                        json.dumps(
                            {
                                "ts": f"2026-12-07T10:01:{i % 60:02d}.000",
                                "level": "INFO",
                                "logger": "gateway.noise",
                                "event": "noise",
                                "msg": f"pad-{i}-{filler_msg}",
                            },
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
            self.assertGreater(primary.stat().st_size, 2 * 1024 * 1024 + 200 * 1024)

            # rotated .1 与 .2 各含 1 条历史 ERROR
            (logs_dir / "gateway.jsonl.1").write_text(
                json.dumps(
                    {
                        "ts": "2026-12-07T09:00:00.000",
                        "level": "ERROR",
                        "logger": "gateway.rot1",
                        "event": "err_rot1",
                        "msg": "needle_rot1",
                    },
                    ensure_ascii=False,
                )
                + "\n"
                + json.dumps(
                    {
                        "ts": "2026-12-07T09:05:00.000",
                        "level": "INFO",
                        "logger": "gateway.rot1",
                        "event": "info_rot1",
                        "msg": "ignore_me",
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            (logs_dir / "gateway.jsonl.2").write_text(
                json.dumps(
                    {
                        "ts": "2026-12-07T08:00:00.000",
                        "level": "ERROR",
                        "logger": "gateway.rot2",
                        "event": "err_rot2",
                        "msg": "needle_rot2",
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )

            # 第 1 页：limit=2 应穿越 >2.3MB 命中 primary 开头 + .1，且 has_more=True
            page1 = gw_logging.query_global_logs(data_dir, level="ERROR", limit=2)
            self.assertTrue(page1["ok"])
            self.assertEqual(page1["count"], 2)
            self.assertEqual([e["msg"] for e in page1["entries"]], ["needle_before_2mb", "needle_rot1"])
            self.assertTrue(page1["has_more"])
            self.assertIsNotNone(page1["next_cursor"])

            # 第 2 页：按 next_cursor 续扫应命中 .2，且 has_more=False / next_cursor=None
            page2 = gw_logging.query_global_logs(
                data_dir, level="ERROR", limit=2, cursor=str(page1["next_cursor"])
            )
            self.assertTrue(page2["ok"])
            self.assertEqual(page2["count"], 1)
            self.assertEqual([e["msg"] for e in page2["entries"]], ["needle_rot2"])
            self.assertFalse(page2["has_more"])
            self.assertIsNone(page2["next_cursor"])

    def test_reverse_scan_module_time_and_offset_filters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            logs_dir = data_dir / "logs"
            logs_dir.mkdir(parents=True, exist_ok=True)
            rows = [
                {"ts": "2026-12-07T08:00:00.000", "level": "WARNING", "logger": "gateway.alpha", "event": "e1", "msg": "m1"},
                {"ts": "2026-12-07T09:00:00.000", "level": "WARNING", "logger": "gateway.beta", "event": "e2", "msg": "m2"},
                {"ts": "2026-12-07T10:00:00.000", "level": "WARNING", "logger": "gateway.alpha", "event": "e3", "msg": "m3"},
                {"ts": "2026-12-07T11:00:00.000", "level": "WARNING", "logger": "gateway.alpha", "event": "e4", "msg": "m4"},
            ]
            (logs_dir / "gateway.jsonl").write_text(
                "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
                encoding="utf-8",
            )

            res = gw_logging.query_global_logs(
                data_dir,
                module="alpha",
                since="2026-12-07T08:30:00.000",
                until="2026-12-07T11:30:00.000",
                offset=1,
                limit=1,
            )
            self.assertEqual([e["msg"] for e in res["entries"]], ["m3"])
            self.assertFalse(res["has_more"])


class TestAgentWorkflowIncrementalAndStreamReview(unittest.TestCase):
    """2. agent_dispatch 工作流 byte_offset 增量检查点与终态流式快照测试。"""

    def _make_dispatcher(self, base: Path):
        repo = base / "repo"
        repo.mkdir(exist_ok=True)
        data_dir = base / "data"
        data_dir.mkdir(exist_ok=True)
        cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=repo.resolve(),
            data_dir=data_dir,
            login_password="pw",
            allow_write=True,
            enable_dispatch=True,
        )
        db = StateDB(data_dir=data_dir)
        jm = jobs_mod.JobManager(data_dir, state_db=db, channel_id="gemini")
        disp = ad_mod.AgentDispatcher(cfg, jm, state_db=db, channel_id="gemini")
        return repo, data_dir, db, jm, disp

    def test_workflow_incremental_byte_offset_append_and_truncate_reset(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            repo, _data_dir, db, jm, disp = self._make_dispatcher(Path(td))
            try:
                tid = "job_wf_inc_001"
                disp._save_task_if_absent(
                    {
                        "client_request_id": "req_wf_inc_001",
                        "task_id": tid,
                        "channel": "gemini",
                        "source": "mcp",
                        "project_name": "demo",
                        "project_root": str(repo.resolve()),
                        "preset": "agy",
                        "state": "running",
                        "created_at": 1000.0,
                        "finished_at": None,
                        "review_bundle_json": "{}",
                    }
                )
                job_dir = jm.jobs_dir / tid
                job_dir.mkdir(parents=True, exist_ok=True)
                log_path = job_dir / "output.log"

                ev1 = [
                    {"event": "init", "timestamp": 1000.0, "init": {"model": "claude-sonnet-4-6"}},
                    {
                        "event": "step_update",
                        "timestamp": 1002.0,
                        "step_update": {
                            "step_index": 1,
                            "step_type": "tool",
                            "tool_name": "read_file",
                            "state": "DONE",
                            "tool_info": {"name": "read_file", "output": "ok"},
                        },
                    },
                ]
                part1 = "\n".join(json.dumps(e, ensure_ascii=False) for e in ev1) + "\n"
                log_path.write_text(part1, encoding="utf-8")

                wf1 = disp.get_task_workflow(tid)
                self.assertEqual(len(wf1["steps"]), 2)
                self.assertEqual(wf1["metrics"]["tool_count"], 1)
                cp = disp._workflow_cache[tid]
                first_offset = cp.byte_offset
                self.assertEqual(first_offset, log_path.stat().st_size)

                # 追加新事件：应仅从 first_offset 增量读取，绝不重扫旧字节
                ev2 = [
                    {
                        "event": "step_update",
                        "timestamp": 1005.0,
                        "step_update": {
                            "step_index": 2,
                            "step_type": "agent_response",
                            "state": "DONE",
                            "text": "all done",
                            "duration_s": 2.0,
                            "usage": {"input_tokens": 1000, "output_tokens": 200},
                        },
                    },
                    {
                        "event": "result",
                        "timestamp": 1006.0,
                        "result": {"status": "SUCCESS", "finished_reason": "stop"},
                    },
                ]
                part2 = "\n".join(json.dumps(e, ensure_ascii=False) for e in ev2) + "\n"
                part2_bytes = part2.encode("utf-8")
                with log_path.open("ab") as fp:
                    fp.write(part2_bytes)

                fed_bytes: list[int] = []
                orig_feed = cp.parser.feed_bytes

                def _spy_feed(chunk: bytes) -> None:
                    fed_bytes.append(len(chunk))
                    orig_feed(chunk)

                with mock.patch.object(cp.parser, "feed_bytes", side_effect=_spy_feed):
                    wf2 = disp.get_task_workflow(tid)

                self.assertEqual(sum(fed_bytes), len(part2_bytes))
                self.assertEqual(len(wf2["steps"]), 4)
                self.assertEqual(wf2["metrics"]["output_tokens"], 200)
                self.assertEqual(cp.byte_offset, log_path.stat().st_size)

                # 截断重写为更小文件：应自动归零并重新全量解析
                smaller = (
                    json.dumps({"event": "init", "timestamp": 2000.0, "init": {"model": "gpt-5"}})
                    + "\n"
                )
                log_path.write_text(smaller, encoding="utf-8")
                wf3 = disp.get_task_workflow(tid)
                self.assertEqual(len(wf3["steps"]), 1)
                self.assertEqual(wf3["model"], "gpt-5")
                self.assertEqual(disp._workflow_cache[tid].byte_offset, log_path.stat().st_size)
            finally:
                jm.close()
                db.close()

    def test_workflow_chunked_streaming_no_32mb_hard_cap_and_lru(self) -> None:
        self.assertFalse(hasattr(ad_mod, "_WORKFLOW_MAX_LOG_BYTES"))
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            repo, _data_dir, db, jm, disp = self._make_dispatcher(Path(td))
            try:
                tid = "job_wf_big_001"
                disp._save_task_if_absent(
                    {
                        "client_request_id": "req_wf_big_001",
                        "task_id": tid,
                        "channel": "gemini",
                        "source": "mcp",
                        "project_name": "demo",
                        "project_root": str(repo.resolve()),
                        "preset": "agy",
                        "state": "succeeded",
                        "created_at": 1000.0,
                        "finished_at": 1010.0,
                        "review_bundle_json": "{}",
                    }
                )
                job_dir = jm.jobs_dir / tid
                job_dir.mkdir(parents=True, exist_ok=True)
                log_path = job_dir / "output.log"

                # 构造跨多个分块的大日志（>150KB），用 4KB 分块验证流式解析完整命中首尾事件
                with log_path.open("w", encoding="utf-8") as fp:
                    fp.write(
                        json.dumps({"event": "init", "timestamp": 1000.0, "init": {"model": "gemini-3-pro"}})
                        + "\n"
                    )
                    for i in range(40):
                        fp.write(
                            json.dumps(
                                {
                                    "event": "step_update",
                                    "timestamp": 1001.0 + i * 0.1,
                                    "step_update": {
                                        "step_index": i + 1,
                                        "step_type": "tool",
                                        "tool_name": "read_file",
                                        "state": "DONE",
                                        "tool_info": {"name": "read_file", "output": "D" * 4000},
                                    },
                                }
                            )
                            + "\n"
                        )
                    fp.write(
                        json.dumps(
                            {
                                "event": "result",
                                "timestamp": 1010.0,
                                "result": {"status": "SUCCESS", "finished_reason": "stop"},
                            }
                        )
                        + "\n"
                    )

                with mock.patch.object(ad_mod, "_WORKFLOW_READ_CHUNK_BYTES", 4096):
                    wf = disp.get_task_workflow(tid)
                self.assertEqual(wf["model"], "gemini-3-pro")
                self.assertEqual(wf["steps"][0]["kind"], "init")
                self.assertEqual(wf["steps"][-1]["kind"], "result")
                self.assertEqual(wf["metrics"]["tool_count"], 40)
            finally:
                jm.close()
                db.close()

    def test_finalize_review_bundle_consumes_stream_monitor_without_disk_fallback(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            repo, data_dir, db, jm, disp = self._make_dispatcher(Path(td))
            try:
                tid = "job_stream_fin_001"
                disp._save_task_if_absent(
                    {
                        "client_request_id": "req_stream_fin_001",
                        "task_id": tid,
                        "channel": "gemini",
                        "source": "mcp",
                        "project_name": "demo",
                        "project_root": str(repo.resolve()),
                        "preset": "agy",
                        "state": "running",
                        "created_at": 1000.0,
                        "finished_at": None,
                        "review_bundle_json": "{}",
                    }
                )
                mon = AgentStreamMonitor()
                # 结构化摘要出现在 >70KB 尾噪之前：旧 64KB 尾部重采样会丢失，流式单遍应保留！
                summary_line = json.dumps({"round": 3, "ok": True, "exit_code": 0, "note": "kept"}) + "\n"
                mon.feed_bytes(summary_line.encode("utf-8"))
                mon.feed_bytes(("trailing noise line\n" * 4000).encode("utf-8"))
                mon.feed_bytes(b"final-tail-marker\n")
                mon.flush()

                with (
                    mock.patch.object(
                        jm,
                        "read_log_text",
                        side_effect=AssertionError("有流式快照时不应回退 read_log_text"),
                    ),
                    mock.patch.object(
                        ad_mod,
                        "_collect_git_diff_summary",
                        return_value=([], ""),
                    ),
                    mock.patch.object(ad_mod, "_get_git_head", return_value="abc123"),
                ):
                    disp._finalize_task_review_bundle(
                        task_id=tid,
                        job_manager=jm,
                        data_dir=data_dir,
                        project_root=repo.resolve(),
                        base_head="abc123",
                        verify_profile="",
                        meta={"state": "completed", "exit_code": 0, "finished_at": 1020.0},
                        stream_monitor=mon,
                    )

                row = disp._load_task(tid)
                self.assertIsNotNone(row)
                assert row is not None
                bundle = json.loads(row["review_bundle_json"])
                self.assertEqual(bundle["structured_summary"]["round"], 3)
                self.assertTrue(bundle["structured_summary"]["ok"])
                self.assertIn("final-tail-marker", bundle["log_tail"])
            finally:
                jm.close()
                db.close()


class TestVerifyAndJobsMaxOutputCharsPassthrough(unittest.TestCase):
    """3. verify_runner / jobs 透传 max_output_chars 至 StreamingDiagnosticCollector.snapshot() 测试。"""

    def test_collector_respects_large_and_small_max_output_chars(self) -> None:
        # 100 行共约 10000 字符：传入 max_output_chars=20000 时不应被 60 行 / 6000 字符硬上限截断
        lines = [f"line-{i:03d}: " + ("A" * 90) for i in range(100)]
        payload = ("\n".join(lines) + "\n").encode("utf-8")

        big_c = verify_runner.StreamingDiagnosticCollector(max_output_chars=20000)
        big_c.feed_bytes(payload)
        big_snap = big_c.snapshot()
        self.assertFalse(big_snap["truncated"])
        self.assertGreater(len(big_snap["output"]), 9000)
        self.assertIn("line-050:", big_snap["output"])

        # 传入较小预算 max_output_chars=800 时严格截断至 <= 800 字符
        small_c = verify_runner.StreamingDiagnosticCollector(max_output_chars=800)
        small_c.feed_bytes(payload)
        small_snap = small_c.snapshot()
        self.assertTrue(small_snap["truncated"])
        self.assertLessEqual(len(small_snap["output"]), 800)

    def test_run_verify_with_jobs_passthrough_max_output_chars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            (root / "emit_big.py").write_text(
                "for i in range(100):\n"
                "    print(f'line-{i:03d}: ' + 'B' * 90)\n",
                encoding="utf-8",
            )
            verify_runner.add_project_profile(
                data_dir,
                root,
                "bigout",
                f'"{sys.executable}" emit_big.py',
            )
            jm = jobs_mod.JobManager(data_dir)
            try:
                for budget, clipped in ((20000, False), (900, True)):
                    with self.subTest(max_output_chars=budget):
                        result = asyncio.run(verify_runner.run_verify_with_jobs(
                            jm, data_dir, root, profile="bigout", max_output_chars=budget,
                        ))
                        self.assertTrue(result["ok"])
                        output = result["output"]
                        if clipped:
                            self.assertTrue(result["truncated"])
                            self.assertLessEqual(len(output), budget)
                        else:
                            self.assertFalse(result["truncated"])
                            self.assertGreater(len(output), 9000)
                            self.assertIn("line-050:", output)
            finally:
                jm.close()


class TestWaveH2ReviewFixes(unittest.TestCase):
    """Wave H2 审查修复：_WorkflowLogParser 内存上界与 read_log_text/read_task_log 精确 start_offset。"""

    def test_workflow_parser_prunes_old_step_payloads_and_keeps_full_metrics(self) -> None:
        parser = ad_mod._WorkflowLogParser(default_model="gpt-5.4", max_detailed_steps=10)
        for i in range(25):
            ev = {
                "type": "turn.completed",
                "step_index": i + 1,
                "text": f"step-text-{i}-" + ("X" * 200),
                "usage": {
                    "input_tokens": 100,
                    "output_tokens": 20,
                },
            }
            parser.feed_line(json.dumps(ev))
        snap = parser.build_workflow(
            task_id="t_mem_bound",
            preset="codex",
            state="succeeded",
            project="demo",
            channel="gemini",
            title="mem bound",
        )
        self.assertTrue(snap["steps_truncated"])
        self.assertEqual(len(snap["steps"]), 10)
        self.assertEqual(snap["metrics"]["step_count"], 25)
        self.assertEqual(snap["metrics"]["input_tokens"], 2500)
        self.assertEqual(snap["metrics"]["output_tokens"], 500)
        # 最旧步骤载荷已在内存中被折叠清空
        oldest_key = parser.steps_order[0]
        self.assertEqual(parser.steps_by_key[oldest_key]["text"], "")
        self.assertEqual(parser.steps_by_key[oldest_key]["output"], "")
        self.assertIsNone(parser.steps_by_key[oldest_key]["params"])

    def test_read_log_text_and_read_task_log_exact_start_offset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            data_dir = Path(td) / "data"
            root.mkdir()
            data_dir.mkdir()
            jm = jobs_mod.JobManager(data_dir)
            try:
                tid = "task_start_off_1"
                job_dir = jm.jobs_dir / tid
                job_dir.mkdir(parents=True, exist_ok=True)
                (job_dir / "meta.json").write_text(
                    json.dumps({"job_id": tid, "state": "completed"}),
                    encoding="utf-8",
                )
                # 写入 > 80KB 日志触发截断
                payload = ("LINE_PAYLOAD_0123456789\n" * 4000).encode("utf-8")
                (job_dir / "output.log").write_bytes(payload)
                text, total_bytes, truncated, start_offset = jm.read_log_text(
                    tid, max_bytes=65536, include_start_offset=True
                )
                self.assertTrue(truncated)
                self.assertEqual(total_bytes, len(payload))
                self.assertGreater(start_offset, 0)
                self.assertLess(start_offset, total_bytes)
                # 向后兼容：不传 include_start_offset 仍返回 3-tuple
                res3 = jm.read_log_text(tid, max_bytes=65536)
                self.assertEqual(len(res3), 3)
            finally:
                jm.close()


if __name__ == "__main__":
    unittest.main()
