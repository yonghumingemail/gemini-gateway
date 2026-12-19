# === FILE: tests/test_wave4_enhancements.py ===
"""Wave 4A / 4B / 4C 增强功能专项回归测试（W4.1 ~ W4.5）。"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from starlette.applications import Starlette
from starlette.testclient import TestClient

from tests.helpers.node_vm_harness import (
    CONTRACTS_PATH,
    DOM_SHIM_PATH,
    check_js_syntax,
    run_node_vm,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestWave4Enhancements(unittest.TestCase):
    def _run_node(self, script: str, *args: str) -> subprocess.CompletedProcess[str]:
        return run_node_vm(script, *args, timeout_s=30)

    def test_w4a_version_constants_and_instructions(self) -> None:
        """W4.3 + W4.1: 版本常量、git_sha 与 MCP instructions 小问题直修收尾规则。"""
        import config

        self.assertEqual(config.GATEWAY_VERSION, "3.2.0")
        sha = config.get_gateway_git_sha()
        self.assertIsInstance(sha, str)
        self.assertTrue(len(sha) > 0)

        server_src = (REPO_ROOT / "server.py").read_text(encoding="utf-8")
        self.assertIn("get_workflow_guide(name='dual-team')", server_src)
        self.assertNotIn("daily-dispatch", server_src)
        self.assertIn("DEADLINE_EXCEEDED 不重派", server_src)

    def test_w4b_agent_dispatch_has_handoff(self) -> None:
        """W4.2: _build_terminal_sse_payload 零开销探测 runs/LATEST_HANDOFF.md。"""
        from agent_dispatch import AgentDispatcher

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_false = AgentDispatcher._build_terminal_sse_payload(
                {"task_id": "t1", "channel": "gemini", "project": "demo", "state": "succeeded"},
                project_root=root,
            )
            self.assertFalse(p_false["has_handoff"])

            (root / "runs").mkdir(parents=True, exist_ok=True)
            (root / "runs" / "LATEST_HANDOFF.md").write_text("# Handoff\n", encoding="utf-8")
            p_true = AgentDispatcher._build_terminal_sse_payload(
                {"task_id": "t2", "channel": "gemini", "project": "demo", "state": "succeeded"},
                project_root=root,
            )
            self.assertTrue(p_true["has_handoff"])

    def test_w4c_cli_presets_unit_and_admin_endpoints(self) -> None:
        """W4.4: cli_presets 原子 patch、损坏 JSON 拒写、CoW 双通道刷新、安全探活与 /admin 5 个端点。"""
        import admin
        import cli_presets
        from config import GatewayConfig

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg_path = td_path / "config.local.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "allowed_extension_ids": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                        "enable_dispatch": True,
                        "public_base_url": "https://demo.example.ts.net",
                        "agent_presets": {},
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            # 1) 校验非法名称、UNC 路径、控制字符
            with self.assertRaises(ValueError):
                cli_presets.validate_preset_name("bad name!")
            with self.assertRaises(ValueError):
                cli_presets.validate_preset_config({"exe": r"\\evil\share\a.exe"})
            with self.assertRaises(ValueError):
                cli_presets.validate_preset_config({"exe": "a.exe\nrm -rf"})

            # 2) Patch-Only + CoW 双通道热刷新
            ch_a = SimpleNamespace(agent_presets={})
            ch_b = SimpleNamespace(agent_presets={})
            res_presets = cli_presets.patch_agent_presets_and_reload(
                cfg_path,
                lambda cur: {**cur, "py_cli": {"exe": sys.executable, "args": ["-V"], "prompt_mode": "stdin", "timeout_s": 60}},
                [ch_a, ch_b],
            )
            self.assertIn("py_cli", res_presets)
            self.assertIn("py_cli", ch_a.agent_presets)
            self.assertIn("py_cli", ch_b.agent_presets)
            saved_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_doc["allowed_extension_ids"], ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"])
            self.assertTrue(saved_doc["enable_dispatch"])
            self.assertEqual(saved_doc["public_base_url"], "https://demo.example.ts.net")

            # 3) 安全探活（sys.executable --version）
            probe = cli_presets.test_cli_connectivity(sys.executable)
            self.assertTrue(probe["ok"])
            self.assertEqual(probe["exit_code"], 0)
            bad_probe = cli_presets.test_cli_connectivity(r"\\evil\share\x.exe")
            self.assertFalse(bad_probe["ok"])

            # 4) 损坏 JSON 拒绝覆写
            bad_path = td_path / "broken.local.json"
            bad_path.write_text("{broken json", encoding="utf-8")
            with self.assertRaises(ValueError):
                cli_presets.patch_agent_presets_and_reload(bad_path, lambda cur: cur, [ch_a])
            self.assertEqual(bad_path.read_text(encoding="utf-8"), "{broken json")

            # 5) Admin 5 个端点 + live_state 版本 + 静态 cli_modal.js + #gw-projects-toggle
            data_dir = td_path / "data"
            data_dir.mkdir()
            proj_dir = td_path / "proj"
            proj_dir.mkdir()
            gw_cfg = GatewayConfig(
                project_root=proj_dir,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://demo.example.ts.net",
                login_password="test-password-123",
                allow_write=False,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={},
            )
            gw_cfg.local_config_path = cfg_path  # type: ignore[attr-defined]
            extra_cfg = GatewayConfig(
                project_root=proj_dir,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://demo.example.ts.net",
                login_password="test-password-123",
                allow_write=False,
                exec_armed=False,
                enable_dispatch=True,
                agent_presets={},
            )
            routes = admin.build_admin_routes(
                gw_cfg,
                data_dir / "projects.json",
                extra_channels={"chatgpt": {"config": extra_cfg, "job_manager": None}},
            )
            app = Starlette(routes=routes)
            client = TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
            from config import SESSION_COOKIE_NAME, session_token

            client.cookies.set(SESSION_COOKIE_NAME, session_token("test-password-123"))
            csrf_headers = {"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"}

            # /admin HTML 切流至 v2 SPA，cli_presets_panel.js 可访问
            r_page = client.get("/admin")
            self.assertEqual(r_page.status_code, 200)
            self.assertIn("gw-v2-root", r_page.text)
            self.assertIn("/admin/static/v2/main.js", r_page.text)

            # /admin/static/v2/features/settings/cli_presets_panel.js 可访问
            r_js = client.get("/admin/static/v2/features/settings/cli_presets_panel.js")
            self.assertEqual(r_js.status_code, 200)
            self.assertIn("createCliPresetsPanel", r_js.text)

            # /admin/live_state 含 gateway_version & git_sha
            r_ls = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_ls.status_code, 200)
            ls_data = r_ls.json()
            self.assertEqual(ls_data.get("gateway_version"), "3.2.0")
            self.assertTrue(bool(ls_data.get("git_sha")))

            # GET /discover（仅返回本机实际探测到的 CLI，不包含未安装的内置预设项）
            r_disc = client.get("/admin/api/cli_presets/discover", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_disc.status_code, 200)
            disc_payload = r_disc.json()
            self.assertTrue(disc_payload["ok"])
            for item in disc_payload["discovered"]:
                self.assertTrue(item.get("found"))
                self.assertTrue(bool(item.get("exe")))

            # POST /save -> 双通道热刷新
            r_save = client.post(
                "/admin/api/cli_presets/save",
                headers=csrf_headers,
                json={"name": "my_py", "exe": sys.executable, "args": ["-V"], "prompt_mode": "stdin", "timeout_s": 120},
            )
            self.assertEqual(r_save.status_code, 200)
            self.assertIn("my_py", gw_cfg.agent_presets)
            self.assertIn("my_py", extra_cfg.agent_presets)

            # POST /test
            r_test = client.post("/admin/api/cli_presets/test", headers=csrf_headers, json={"name": "my_py"})
            self.assertEqual(r_test.status_code, 200)
            self.assertTrue(r_test.json()["ok"])

            # POST /delete
            r_del = client.post("/admin/api/cli_presets/delete", headers=csrf_headers, json={"name": "my_py"})
            self.assertEqual(r_del.status_code, 200)
            self.assertNotIn("my_py", gw_cfg.agent_presets)
            self.assertNotIn("my_py", extra_cfg.agent_presets)

    def test_wave4_review_regressions_cli_modal_app_and_presets(self) -> None:
        """回归验证 F3/F4/F5/F7/F11/F12/F13/F14：cli_modal、app.css/js、Windows 探活与 deepcopy 隔离。"""
        import os
        from unittest import mock
        import admin
        import cli_presets

        # 3. F7 / F13 / F14: cli_presets.py Windows .cmd / shim / 缺失脚本 / deepcopy 隔离
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # 3a. 无后缀 npm shim + 同目录 .cmd：Windows 下优先走 .cmd 并通过 cmd.exe /d /c + CREATE_NO_WINDOW 启动
            shim_no_ext = td_path / "claude"
            shim_cmd = td_path / "claude.cmd"
            shim_no_ext.write_text("#!/bin/sh\necho shim\n", encoding="utf-8")
            shim_cmd.write_text("@echo off\necho 1.2.3\n", encoding="utf-8")

            fake_proc = mock.MagicMock()
            fake_proc.returncode = 0
            fake_proc.communicate.return_value = ("1.2.3\n", "")
            with mock.patch("cli_presets.subprocess.Popen", return_value=fake_proc) as m_popen:
                res_cmd = cli_presets.test_cli_connectivity(str(shim_no_ext))
                self.assertTrue(res_cmd["ok"])
                popen_args, popen_kwargs = m_popen.call_args
                self.assertFalse(popen_kwargs["shell"])
                if os.name == "nt":
                    cmd_list = popen_args[0]
                    self.assertEqual(cmd_list[1:3], ["/d", "/c"])
                    self.assertEqual(Path(cmd_list[3]).name.lower(), "claude.cmd")
                    self.assertEqual(cmd_list[4], "--version")
                    self.assertTrue(
                        bool(popen_kwargs["creationflags"] & getattr(subprocess, "CREATE_NO_WINDOW", 0))
                    )

            # 3b. F13: 解释器 + 缺失脚本探活直接返回 ok=False，不启动子进程
            missing_script = str(td_path / "deleted_bridge_round.py")
            with mock.patch("cli_presets.subprocess.Popen") as m_popen_missing:
                res_missing = cli_presets.test_cli_connectivity(sys.executable, args=[missing_script])
                self.assertFalse(res_missing["ok"])
                self.assertIn("未找到目标脚本", res_missing["error"])
                m_popen_missing.assert_not_called()

            # 3c. F13 via /admin/api/cli_presets/test 按 name 透传 args
            from config import GatewayConfig, SESSION_COOKIE_NAME, session_token

            cfg_path = td_path / "config.local.json"
            data_dir = td_path / "data"
            proj_dir = td_path / "proj"
            data_dir.mkdir(parents=True, exist_ok=True)
            proj_dir.mkdir(parents=True, exist_ok=True)
            gw_cfg = GatewayConfig(
                project_root=proj_dir,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://demo.example.ts.net",
                login_password="test-password-123",
                allow_write=False,
                exec_armed=True,
                enable_dispatch=True,
                agent_presets={
                    "bridge_broken": {
                        "exe": sys.executable,
                        "args": [missing_script],
                        "prompt_mode": "stdin",
                        "timeout_s": 600,
                        "description": "",
                        "env_allowlist": [],
                    }
                },
            )
            gw_cfg.local_config_path = cfg_path  # type: ignore[attr-defined]
            routes = admin.build_admin_routes(gw_cfg, data_dir / "projects.json")
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
            client.cookies.set(SESSION_COOKIE_NAME, session_token("test-password-123"))
            r_broken = client.post(
                "/admin/api/cli_presets/test",
                headers={"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"},
                json={"name": "bridge_broken"},
            )
            self.assertEqual(r_broken.status_code, 200)
            self.assertFalse(r_broken.json()["ok"])
            self.assertIn("未找到目标脚本", r_broken.json()["error"])

            # 3d. F14: patch_agent_presets_and_reload 使用 deepcopy 隔离通道间嵌套可变对象
            ch1 = SimpleNamespace(agent_presets={})
            ch2 = SimpleNamespace(agent_presets={})
            cli_presets.patch_agent_presets_and_reload(
                cfg_path,
                lambda cur: {
                    "demo": {
                        "exe": sys.executable,
                        "args": ["-V"],
                        "prompt_mode": "stdin",
                        "timeout_s": 900,
                        "env_allowlist": ["FOO"],
                    }
                },
                [ch1, ch2],
            )
            ch1.agent_presets["demo"]["args"].append("--mutated")
            ch1.agent_presets["demo"]["env_allowlist"].append("BAR")
            self.assertEqual(ch2.agent_presets["demo"]["args"], ["-V"])
            self.assertEqual(ch2.agent_presets["demo"]["env_allowlist"], ["FOO"])

    def test_wave5_model_selection_agy_timeout_guard_and_stale_banner(self) -> None:
        """Wave 5: 模型/思考档位探测与双层防注入、agy exit_code=0 假成功拦截、/admin 漂移告警与清理旧预设。"""
        from unittest import mock
        import agent_dispatch
        import cli_presets

        # Only public, opt-in discovery templates ship; custom settings are independent.
        self.assertEqual(set(cli_presets.KNOWN_CLI_SPECS), {"claude", "codex", "gemini", "aider"})
        probe_config = {"exe": "demo_cli", "model_flag": "--model", "models_cmd": ["models"],
                        "fallback_models": ["demo-pro"]}

        # 2. model_id 双层防注入正则校验
        self.assertEqual(cli_presets.validate_model_id("demo-pro"), "demo-pro")
        self.assertEqual(cli_presets.validate_model_id("  org/model:v1  "), "org/model:v1")
        self.assertEqual(cli_presets.validate_model_id("   "), "")
        for bad in ("--evil", "-m", "a  b", "foo;rm", "../etc", "a" * 81, "bad\nline"):
            with self.assertRaises(ValueError):
                cli_presets.validate_model_id(bad)

        # 3. _apply_model_flag 前置注入（--model 在 -p - 之前）与原位去重替换
        self.assertEqual(
            agent_dispatch._apply_model_flag(["-p", "-"], "--model", "demo-pro"),
            ["--model", "demo-pro", "-p", "-"],
        )
        self.assertEqual(
            agent_dispatch._apply_model_flag(["--model", "old", "-p"], "--model", "demo-pro"),
            ["--model", "demo-pro", "-p"],
        )
        self.assertEqual(
            agent_dispatch._apply_model_flag(["--model=old", "-p"], "--model", "demo-pro"),
            ["--model", "demo-pro", "-p"],
        )
        # 3b. validate_preset_config 保留可选模型与超时守卫扩展字段
        validated_ext = cli_presets.validate_preset_config(
            {
                "exe": sys.executable,
                "args": ["-p", "-"],
                "prompt_mode": "stdin",
                "timeout_s": 900,
                "model_flag": "--model",
                "default_model": "demo-pro",
                "zero_exit_timeout_guard": True,
            }
        )
        self.assertEqual(validated_ext["model_flag"], "--model")
        self.assertEqual(validated_ext["default_model"], "demo-pro")
        self.assertTrue(validated_ext["zero_exit_timeout_guard"])

        # 4. agy exit_code=0 假成功拦截（正例 + 反例防 diff 误杀）
        self.assertTrue(
            agent_dispatch._detect_agy_zero_exit_timeout(
                'normal output\n{"status":"ERROR","finished_reason":"print_timeout","response":""}\n'
            )
        )
        self.assertTrue(
            agent_dispatch._detect_agy_zero_exit_timeout(
                'AGY_ERROR: {"status":"DEADLINE_EXCEEDED","reason":"print_timeout","retryable":false}\n'
            )
        )
        # diff 行前缀 + / 缩进代码不得误杀
        self.assertFalse(
            agent_dispatch._detect_agy_zero_exit_timeout(
                '+AGY_ERROR: {"status":"DEADLINE_EXCEEDED"}\n    print("DEADLINE_EXCEEDED")\n{"status":"success"}\n'
            )
        )

        # 5. probe_preset_models 实时解析 id\tlabel、缓存命中与超时降级 fallback_models
        cli_presets.clear_model_probe_cache()
        fake_proc = mock.MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate.return_value = (
            "demo-pro\tDemo Pro\ndemo-lite\tDemo Lite\n",
            "",
        )
        with (
            mock.patch("cli_presets.shutil.which", return_value=sys.executable),
            mock.patch("cli_presets.subprocess.Popen", return_value=fake_proc) as m_popen,
        ):
            r1 = cli_presets.probe_preset_models("demo_cli", probe_config)
            self.assertEqual(r1["source"], "live")
            self.assertEqual(r1["models"][0]["id"], "demo-pro")
            r2 = cli_presets.probe_preset_models("demo_cli", probe_config)
            self.assertEqual(r2["source"], "cache")
            self.assertEqual(m_popen.call_count, 1)

        # 超时降级 fallback_models
        cli_presets.clear_model_probe_cache()
        timeout_proc = mock.MagicMock()
        timeout_proc.pid = 99999
        timeout_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd=["demo_cli", "models"], timeout=1.0)
        with (
            mock.patch("cli_presets.shutil.which", return_value=sys.executable),
            mock.patch("cli_presets.subprocess.Popen", return_value=timeout_proc),
            mock.patch("cli_presets._kill_process_tree"),
        ):
            r_to = cli_presets.probe_preset_models("demo_cli", probe_config)
            self.assertEqual(r_to["source"], "fallback_timeout")
            self.assertTrue(any(m["id"] == "demo-pro" for m in r_to["models"]))

        # 安全红线：models_cmd 严禁 cmd.exe 元字符（validate_preset_config 拒收 + probe_preset_models 二次防线不启动子进程）
        for bad_cmd in (["models&whoami"], ["models | calc"], ["models", "a>b"]):
            with self.assertRaises(ValueError):
                cli_presets.validate_preset_config({"exe": "demo_cli", "models_cmd": bad_cmd})
        with self.assertRaises(ValueError):
            cli_presets.validate_preset_config({"exe": "demo_cli", "zero_exit_timeout_guard": "false"})
        cli_presets.clear_model_probe_cache()
        with mock.patch("cli_presets.subprocess.Popen") as m_bad_popen:
            r_bad = cli_presets.probe_preset_models(
                "demo_cli",
                {"exe": "demo_cli.cmd", "model_flag": "--model", "models_cmd": ["models&whoami"]},
            )
            self.assertEqual(r_bad["source"], "static")
            self.assertEqual(m_bad_popen.call_count, 0)

        # 6. /admin/api/cli_presets/models 与 /admin/live_state code_stale + tasks.js / app.js 断言
        import admin
        from config import GatewayConfig, SESSION_COOKIE_NAME, session_token
        from starlette.applications import Starlette
        from starlette.testclient import TestClient

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            data_dir.mkdir(parents=True, exist_ok=True)
            gw_cfg = GatewayConfig(
                project_root=td_path,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://demo.example.ts.net",
                login_password="test-password-123",
                allow_write=False,
                exec_armed=False,
                enable_dispatch=True,
                agent_presets={
                    "claude": {"exe": "claude.exe", "args": ["-p", "-"], "prompt_mode": "stdin", "timeout_s": 900}
                },
            )
            routes = admin.build_admin_routes(gw_cfg, data_dir / "projects.json")
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
            client.cookies.set(SESSION_COOKIE_NAME, session_token("test-password-123"))

            r_ls = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_ls.status_code, 200)
            self.assertIn("code_stale", r_ls.json())
            self.assertIn("restart_pending", r_ls.json())

            with mock.patch("cli_presets.probe_preset_models", return_value={"ok": True, "supports_model": True, "models": [{"id": "demo-pro", "label": "Demo Pro"}], "default_model": "", "source": "live"}):
                r_m = client.get("/admin/api/cli_presets/models?name=claude", headers={"X-Gateway-CSRF": "1"})
                self.assertEqual(r_m.status_code, 200)
                self.assertEqual(r_m.json()["models"][0]["id"], "demo-pro")

            r_missing = client.get("/admin/api/cli_presets/models?name=not_exists", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_missing.status_code, 404)

        """Wave 5 UX 收尾：模型探测 TTL 缓存、缓存命中刷新 default_model、force 刷新、前端持久化与只读项目引导。"""
        from unittest import mock
        import cli_presets

        cli_presets.clear_model_probe_cache()
        fake_proc = mock.MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate.return_value = (
            "demo-pro\tDemo Pro\n",
            "",
        )

        try:
            with (
                mock.patch("cli_presets.shutil.which", return_value=sys.executable),
                mock.patch("cli_presets.subprocess.Popen", return_value=fake_proc) as m_popen,
            ):
                # 1. 首次探测（兼容 non_blocking=True 参数）返回 live 且 probing=False
                r1 = cli_presets.probe_preset_models("demo_cli", probe_config, non_blocking=True)
                self.assertEqual(r1["source"], "live")
                self.assertFalse(r1["probing"])
                self.assertTrue(len(r1["models"]) > 0)

                # 2. 缓存命中返回 cache、probing=False 且动态反映最新 default_model，不重复拉起子进程
                r_hit = cli_presets.probe_preset_models(
                    "demo_cli",
                    {**probe_config, "default_model": "demo-pro"},
                    non_blocking=True,
                )
                self.assertEqual(r_hit["source"], "cache")
                self.assertFalse(r_hit["probing"])
                self.assertEqual(r_hit["default_model"], "demo-pro")
                self.assertEqual(m_popen.call_count, 1)

                # 3. force=True 绕过 TTL 缓存触发实时重探
                r_force = cli_presets.probe_preset_models("demo_cli", probe_config, force=True)
                self.assertEqual(r_force["source"], "live")
                self.assertFalse(r_force["probing"])
                self.assertEqual(m_popen.call_count, 2)

            # 4. 子进程 OSError 时安全回退 fallback_models
            cli_presets.clear_model_probe_cache()
            with (
                mock.patch("cli_presets.shutil.which", return_value=sys.executable),
                mock.patch("cli_presets.subprocess.Popen", side_effect=OSError("boom")),
            ):
                r_err = cli_presets.probe_preset_models("demo_cli", probe_config, non_blocking=True)
                self.assertEqual(r_err["source"], "fallback_error")
                self.assertFalse(r_err["probing"])
                self.assertTrue(len(r_err["models"]) > 0)
        finally:
            cli_presets.clear_model_probe_cache()

        # 5. 单列输出表头过滤、ANSI 清理与超时回退 fallback_models 即时可用
        parsed_qoder = cli_presets._parse_models_output(
            "\x1b[1mMODEL\x1b[0m\n-----\nAuto\ndemo-pro\nAuto\ndemo-lite\n"
        )
        self.assertEqual([m["id"] for m in parsed_qoder], ["Auto", "demo-pro", "demo-lite"])
        cli_presets.clear_model_probe_cache()
        qoder_timeout_proc = mock.MagicMock()
        qoder_timeout_proc.pid = 88888
        qoder_timeout_proc.communicate.side_effect = subprocess.TimeoutExpired(
            cmd=["demo_cli", "models"], timeout=5.0
        )
        with (
            mock.patch("cli_presets.shutil.which", return_value=sys.executable),
            mock.patch("cli_presets.subprocess.Popen", return_value=qoder_timeout_proc),
            mock.patch("cli_presets._kill_process_tree"),
        ):
            r_qoder = cli_presets.probe_preset_models("demo_cli", probe_config, non_blocking=True)
            self.assertEqual(r_qoder["source"], "fallback_timeout")
            self.assertFalse(r_qoder["probing"])
            self.assertTrue(any(m["id"] == "demo-pro" for m in r_qoder["models"]))
        cli_presets.clear_model_probe_cache()

        # 6. 任务日志过滤与下载完整日志（download=1，后端端点验证；前端交互由下方 Node VM 行为测试覆盖）
        import admin
        from config import GatewayConfig, SESSION_COOKIE_NAME, session_token
        from starlette.applications import Starlette
        from starlette.testclient import TestClient

        class _DummyDispatcher:
            def read_task_log(self, task_id: str, *, max_bytes: int = 0, channel: str = "gemini"):
                return {"ok": True, "log": f"INFO ok\nERROR boom ({max_bytes})\n"}

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            data_dir.mkdir(parents=True, exist_ok=True)
            gw_cfg = GatewayConfig(
                project_root=td_path,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://demo.example.ts.net",
                login_password="test-password-123",
                allow_write=False,
                exec_armed=False,
                enable_dispatch=True,
            )
            routes = admin.build_admin_routes(
                gw_cfg,
                data_dir / "projects.json",
                agent_dispatcher=_DummyDispatcher(),
            )
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
            client.cookies.set(SESSION_COOKIE_NAME, session_token("test-password-123"))
            r_dl = client.get("/admin/api/tasks/task_123/log?download=1", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_dl.status_code, 200)
            self.assertIn("text/plain", r_dl.headers.get("content-type", ""))
            self.assertIn('filename="task_123.log"', r_dl.headers.get("content-disposition", ""))
            self.assertIn("ERROR boom", r_dl.text)

        # Aider still accepts a message file without approving all actions by default.
        self.assertEqual(cli_presets.KNOWN_CLI_SPECS["aider"]["args"], ["--message-file"])


if __name__ == "__main__":
    unittest.main()
