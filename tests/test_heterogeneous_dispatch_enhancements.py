# === FILE: tests/test_heterogeneous_dispatch_enhancements.py ===
"""异构模型派发增强回归测试：空格模型名、sample_cli 规格、预设空闲阈值、同步预留槽位与脱敏预设快照。"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import cli_presets
import fs_read
import jobs


class TestCliPresetsEnhancements(unittest.TestCase):
    def test_validate_model_id_allows_single_internal_space_and_blocks_injection(self) -> None:
        self.assertEqual(cli_presets.validate_model_id("Demo flash"), "Demo flash")
        self.assertEqual(cli_presets.validate_model_id("  Demo flash  "), "Demo flash")
        self.assertEqual(cli_presets.validate_model_id("demo-fast"), "demo-fast")
        self.assertEqual(cli_presets.validate_model_id("demo-lite"), "demo-lite")
        self.assertEqual(cli_presets.validate_model_id(""), "")

        for bad in (
            "Demo  flash",                         # 连续空格
            "Demo\tflash",                         # Tab
            "Demo\nflash",                         # 换行
            "-Demo flash",                         # '-' 开头防 flag 注入
            "Demo --sample-option", # 空格后 '-' 防下游脚本拆词注入
            "Demo /c",                             # 空格后 '/' 防 Windows 开关注入
            "Demo;whoami",                         # shell 元字符
            "Demo&calc",                           # shell 元字符
            "Demo..flash",                         # '..' 禁止
        ):
            with self.subTest(model=bad):
                with self.assertRaises(ValueError):
                    cli_presets.validate_model_id(bad)

        # 直接校验底层正则对尾随换行也拒绝（\Z 锚定）
        self.assertIsNone(cli_presets._MODEL_ID_RE.fullmatch("Demo flash\n"))

    def test_custom_file_preset_and_idle_thresholds_validation(self) -> None:
        # The saved profile, rather than a built-in CLI template, supplies these fields.

        validated = cli_presets.validate_preset_config(
            {
                "exe": r"C:\example\Users\demo\sample_cli\sample_cli.cmd",
                "args": ["6", "-p", "{prompt_file}"],
                "prompt_mode": "file_arg",
                "model_flag": "--model",
                "default_model": "Demo flash",
                "startup_idle_s": 180,
                "active_idle_s": 600,
                "between_steps_idle_s": 150,
            }
        )
        self.assertEqual(validated["default_model"], "Demo flash")
        self.assertEqual(validated["startup_idle_s"], 180.0)
        self.assertEqual(validated["active_idle_s"], 600.0)
        self.assertEqual(validated["between_steps_idle_s"], 150.0)

        # 上限裁剪至 7200s
        capped = cli_presets.validate_preset_config(
            {
                "exe": "sample_cli.cmd",
                "args": [],
                "between_steps_idle_s": 99999,
            }
        )
        self.assertEqual(capped["between_steps_idle_s"], 7200.0)

        # 非法值拦截
        for bad_val in (True, False, 0, -5, "nan", float("inf"), "abc"):
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(ValueError):
                    cli_presets.validate_preset_config(
                        {"exe": "sample_cli.cmd", "args": [], "between_steps_idle_s": bad_val}
                    )

    def test_summarize_enabled_presets_redacts_paths_and_secrets(self) -> None:
        presets = {
            "sample_cli": {
                "exe": r"C:\example\Users\secret_user\sample_cli\sample_cli.cmd",
                "args": ["6", "--token", "sk-secret-123"],
                "prompt_mode": "file_arg",
                "model_flag": "--model",
                "fallback_models": ["Demo flash"],
                "env_allowlist": ["MY_SECRET_KEY"],
                "between_steps_idle_s": 180,
            }
        }
        summary = cli_presets.summarize_enabled_presets(presets)
        self.assertEqual(len(summary), 1)
        item = summary[0]
        self.assertEqual(item["name"], "sample_cli")
        self.assertEqual(item["prompt_mode"], "file_arg")
        self.assertEqual(item["model_flag"], "--model")
        self.assertEqual(item["between_steps_idle_s"], 180.0)
        self.assertIn("Demo flash", item.get("models", []))
        self.assertNotIn("exe", item)
        self.assertNotIn("args", item)
        self.assertNotIn("env_allowlist", item)


class TestReservedSyncSlots(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.mkdtemp(prefix="gw_sync_slot_")
        self._orig_global_running = jobs._GLOBAL_RUNNING
        jobs._GLOBAL_RUNNING = 0
        self.jm = jobs.JobManager(
            Path(self._tmp),
            max_channel_concurrent=2,
            max_global_concurrent=2,
            mark_orphaned=False,
        )

    def tearDown(self) -> None:
        jobs._GLOBAL_RUNNING = self._orig_global_running
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_sync_slot_bypasses_normal_cap_up_to_reserved_limit(self) -> None:
        # 占满 2 个常规通道槽位
        err1, _ = self.jm._acquire_slot_ex()
        err2, _ = self.jm._acquire_slot_ex()
        self.assertIsNone(err1)
        self.assertIsNone(err2)

        # 第 3 个常规（后台）作业被拒绝
        err3, _ = self.jm._acquire_slot_ex()
        self.assertIsNotNone(err3)
        self.assertIn("上限", err3)

        # 同步命令可借用预留管理槽位（默认 2 个）
        for _ in range(jobs._RESERVED_SYNC_SLOTS):
            sync_err, _ = self.jm._acquire_slot_ex(reserve_sync_slot=True)
            self.assertIsNone(sync_err)

        # 超出预留管理槽位后仍会被拦住
        overflow_err, _ = self.jm._acquire_slot_ex(reserve_sync_slot=True)
        self.assertIsNotNone(overflow_err)


class TestWorkspaceSnapshotEnabledPresets(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.mkdtemp(prefix="gw_snap_presets_")
        self.root = Path(self._tmp)
        (self.root / "README.md").write_text("# demo\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_snapshot_includes_and_refreshes_enabled_presets_on_cache_hit(self) -> None:
        presets_v1 = [{"name": "sample_cli", "prompt_mode": "file_arg", "models": ["Demo flash"]}]
        presets_v2 = [
            {"name": "sample_cli", "prompt_mode": "file_arg", "models": ["Demo flash"]},
            {"name": "other_cli", "prompt_mode": "stdin", "models": ["Demo-Lite"]},
        ]
        snap1 = fs_read.workspace_snapshot(
            self.root,
            enabled_presets=presets_v1,
            use_cache=True,
        )
        self.assertTrue(snap1["ok"])
        self.assertEqual(snap1["enabled_presets"], presets_v1)

        snap2 = fs_read.workspace_snapshot(
            self.root,
            enabled_presets=presets_v2,
            use_cache=True,
        )
        self.assertTrue(snap2["ok"])
        self.assertEqual(snap2["enabled_presets"], presets_v2)


class TestStreamJsonFinalTextExtraction(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.mkdtemp(prefix="gw_final_text_")
        self.root = Path(self._tmp)

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_extracts_result_event_over_assistant(self) -> None:
        import json as _json
        import agent_dispatch

        log_path = self.root / "output.log"
        lines = [
            "plain banner line",
            _json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": "草稿段落"}]}}, ensure_ascii=False),
            "{broken json line",
            _json.dumps({"type": "result", "subtype": "success", "result": "# 最终审查报告\n\n- P1: 示例问题"}, ensure_ascii=False),
        ]
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        extracted = agent_dispatch._extract_stream_json_final_text(log_path)
        self.assertEqual(extracted, "# 最终审查报告\n\n- P1: 示例问题")

    def test_falls_back_to_last_assistant_text_blocks(self) -> None:
        import json as _json
        import agent_dispatch

        log_path = self.root / "output.log"
        lines = [
            _json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": "第一轮"}]}}, ensure_ascii=False),
            _json.dumps({
                "type": "assistant",
                "message": {
                    "content": [
                        {"type": "tool_use", "name": "read_file"},
                        {"type": "text", "text": "第二轮第一段"},
                        {"type": "text", "text": "第二轮第二段"},
                    ]
                },
            }, ensure_ascii=False),
        ]
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        extracted = agent_dispatch._extract_stream_json_final_text(log_path)
        self.assertEqual(extracted, "第二轮第一段\n第二轮第二段")

    def test_returns_empty_for_plain_text_log(self) -> None:
        import agent_dispatch

        log_path = self.root / "output.log"
        log_path.write_text("Running tests...\nOK\n", encoding="utf-8")
        self.assertEqual(agent_dispatch._extract_stream_json_final_text(log_path), "")


class TestApplyModelFlagOrdering(unittest.TestCase):
    def test_inserts_after_leading_positional_args(self) -> None:
        import agent_dispatch

        # sample_cli: 位置参数账号编号 "6" 必须保持在第 0 位
        self.assertEqual(
            agent_dispatch._apply_model_flag(
                ["6", "--effort", "high", "-p", "{prompt_file}"],
                "--model",
                "demo-fast",
            ),
            ["6", "--model", "demo-fast", "--effort", "high", "-p", "{prompt_file}"],
        )
        # codex: 子命令 "exec" 必须保持在第 0 位
        self.assertEqual(
            agent_dispatch._apply_model_flag(["exec", "--json"], "--model", "o3"),
            ["exec", "--model", "o3", "--json"],
        )
        # 无前导位置参数时保持原行为（插在首位）
        self.assertEqual(
            agent_dispatch._apply_model_flag(["-p", "-"], "--model", "Demo flash"),
            ["--model", "Demo flash", "-p", "-"],
        )
        # 全为位置参数时追加到末尾
        self.assertEqual(
            agent_dispatch._apply_model_flag(["6"], "--model", "Demo flash"),
            ["6", "--model", "Demo flash"],
        )
        # 已有同名 flag 时原位替换不移动位置
        self.assertEqual(
            agent_dispatch._apply_model_flag(
                ["6", "--effort", "high", "--model", "old"],
                "--model",
                "Demo flash",
            ),
            ["6", "--effort", "high", "--model", "Demo flash"],
        )


class TestMultiDefaultModelsDispatch(unittest.TestCase):
    def test_validate_and_resolve_default_models(self) -> None:
        validated = cli_presets.validate_preset_config(
            {
                "exe": "sample_cli.cmd",
                "args": ["-p"],
                "prompt_mode": "stdin",
                "model_flag": "--model",
                "default_models": ["demo-m1", "demo-m2", "demo-m1", "demo-m3"],
            }
        )
        self.assertEqual(validated["default_models"], ["demo-m1", "demo-m2", "demo-m3"])
        self.assertEqual(cli_presets.resolve_default_models(validated), ["demo-m1", "demo-m2", "demo-m3"])
        self.assertEqual(
            cli_presets.resolve_default_models({"default_model": "demo-single"}),
            ["demo-single"],
        )
        self.assertEqual(cli_presets.resolve_default_models({}), [])

        # 类型与上限、注入校验
        with self.assertRaises(ValueError):
            cli_presets.validate_preset_config({"exe": "sample_cli.cmd", "args": [], "default_models": "not-a-list"})
        with self.assertRaises(ValueError):
            cli_presets.validate_preset_config(
                {"exe": "sample_cli.cmd", "args": [], "default_models": [f"m{i}" for i in range(11)]}
            )
        with self.assertRaises(ValueError):
            cli_presets.validate_preset_config(
                {"exe": "sample_cli.cmd", "args": [], "default_models": ["demo-m1", "-bad-flag"]}
            )

        # 显式传入空列表时保留 [] 以清空配置；手改磁盘超限时 resolve_default_models 截断到上限
        cleared = cli_presets.validate_preset_config(
            {"exe": "sample_cli.cmd", "args": [], "default_models": []}
        )
        self.assertEqual(cleared["default_models"], [])
        self.assertEqual(
            cli_presets.resolve_default_models({"default_models": [f"m{i}" for i in range(15)]}),
            [f"m{i}" for i in range(cli_presets._MAX_DEFAULT_MODELS)],
        )

        summary = cli_presets.summarize_enabled_presets({"multi_cli": validated})
        self.assertEqual(summary[0]["default_models"], ["demo-m1", "demo-m2", "demo-m3"])

        probed = cli_presets.probe_preset_models("multi_cli", validated)
        self.assertEqual(probed["default_models"], ["demo-m1", "demo-m2", "demo-m3"])

    def test_dispatch_task_fans_out_for_multiple_default_models_and_allows_explicit_override(self) -> None:
        import sys
        import agent_dispatch
        from config import GatewayConfig
        from v3_state.db import StateDB

        tmp = Path(tempfile.mkdtemp(prefix="gw_multi_model_"))
        try:
            proj = tmp / "proj"
            proj.mkdir()
            data_dir = tmp / "data"
            data_dir.mkdir()
            db = StateDB(data_dir=data_dir)
            jm = jobs.JobManager(
                data_dir,
                state_db=db,
                channel_id="gemini",
                max_channel_concurrent=8,
                max_global_concurrent=8,
                mark_orphaned=False,
            )
            cfg = GatewayConfig(
                project_root=proj,
                data_dir=data_dir,
                allow_write=True,
                enable_dispatch=True,
                agent_presets={
                    "multi_cli": {
                        "exe": sys.executable,
                        "args": ["-c", "import sys; print('ok')"],
                        "prompt_mode": "stdin",
                        "model_flag": "--model",
                        "default_models": ["demo-m1", "demo-m2", "demo-m3"],
                        "timeout_s": 30,
                    },
                    "no_flag_multi": {
                        "exe": sys.executable,
                        "args": ["-c", "print('ok')"],
                        "prompt_mode": "stdin",
                        "default_models": ["demo-m1", "demo-m2"],
                        "timeout_s": 30,
                    },
                },
            )
            dispatcher = agent_dispatch.AgentDispatcher(cfg, jm, state_db=db)

            # 1) 未配置 model_flag 时多默认模型直接拒绝
            err_res = dispatcher.dispatch_task(
                project_root=proj,
                project_name="proj",
                preset="no_flag_multi",
                prompt="hello",
            )
            self.assertFalse(err_res["ok"])
            self.assertEqual(err_res["code"], "INVALID_MODEL_OPTION")

            # 2) 不传 model 且显式只读（[]）时默认并发派发全部 3 个模型（mock start_job 避免真实子进程耗时）
            captured_calls: list[dict] = []

            def fake_start_job(**kwargs):
                captured_calls.append(kwargs)
                return object(), None

            orig_start = jm.start_job
            jm.start_job = fake_start_job  # type: ignore[method-assign]
            try:
                res = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="multi_cli",
                    prompt="review this repo",
                    allowed_write_files=[],
                    idempotency_key="idem-multi-1",
                )
                self.assertTrue(res["ok"])
                self.assertTrue(res["multi_model"])
                self.assertEqual(res["models"], ["demo-m1", "demo-m2", "demo-m3"])
                self.assertEqual(res["dispatched_count"], 3)
                self.assertEqual(res["failed_count"], 0)
                self.assertEqual(len(res["task_ids"]), 3)
                self.assertEqual([c["model"] for c in captured_calls], ["demo-m1", "demo-m2", "demo-m3"])
                for call, expected_model in zip(captured_calls, ["demo-m1", "demo-m2", "demo-m3"]):
                    argv = call["explicit_argv"]
                    self.assertIn("--model", argv)
                    self.assertEqual(argv[argv.index("--model") + 1], expected_model)

                # 3) 相同 idempotency_key 重放时幂等去重，不重复启动进程
                replay = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="multi_cli",
                    prompt="review this repo",
                    allowed_write_files=[],
                    idempotency_key="idem-multi-1",
                )
                self.assertTrue(replay["ok"])
                self.assertTrue(replay.get("deduplicated"))
                self.assertEqual(replay["task_ids"], res["task_ids"])
                self.assertEqual(len(captured_calls), 3)

                # 4) 显式指定单个 model 时仅派发 1 个任务
                single = dispatcher.dispatch_task(
                    project_root=proj,
                    project_name="proj",
                    preset="multi_cli",
                    prompt="single model run",
                    allowed_write_files=[],
                    model="demo-m2",
                )
                self.assertTrue(single["ok"])
                self.assertFalse(single.get("multi_model", False))
                self.assertEqual(len(captured_calls), 4)
                self.assertEqual(captured_calls[3]["model"], "demo-m2")
            finally:
                jm.start_job = orig_start  # type: ignore[method-assign]
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
