"""P2-15 入口与开机自启回归测试。

覆盖范围：
1. main_v3.py 传递给 uvicorn.run 的 proxy_headers=True 与 forwarded_allow_ips="127.0.0.1,::1"；
2. main_v3.load_v3_configs 的参数/环境变量解析、通道 B URL 派生、单 Cookie 与容器深隔离；
3. 登录和交互启动共享的项目解析、固定端口、票据与进程归属。
"""
from __future__ import annotations

import ast
import io
import json
import os
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import autostart_launcher
import folder_picker
import main_v3
from config import (
    GatewayConfig,
    SESSION_COOKIE_NAME,
    UVICORN_GRACEFUL_SHUTDOWN_S,
    UVICORN_KEEP_ALIVE_S,
)


class TestEntrypointUvicornParams(unittest.TestCase):
    """锁定 main_v3.py 传给 uvicorn.Config 的关键安全参数。"""

    def test_lock_before_config(self):
        with (
            tempfile.TemporaryDirectory() as td,
            mock.patch.object(main_v3, "startup_native_status", return_value="rust_native"),
            mock.patch.object(main_v3, "load_config", side_effect=AssertionError("credentials")) as config,
            mock.patch.object(main_v3, "_acquire_single_instance_mutex", side_effect=SystemExit(0)) as lock,
        ):
            data = Path(td) / "instance"
            with self.assertRaises(SystemExit):
                main_v3.main(["--data-dir", str(data)])
            lock.assert_called_once_with(data.resolve())
            config.assert_not_called()
            self.assertFalse(data.exists())

    def test_main_v3_passes_proxy_headers_and_loopback_forwarded_allow_ips(self) -> None:
        fake_cfg_a = mock.MagicMock(spec=GatewayConfig)
        fake_cfg_a.host = "127.0.0.1"
        fake_cfg_a.port = 8787
        fake_cfg_a.data_dir = None
        fake_cfg_b = mock.MagicMock(spec=GatewayConfig)
        fake_app = types.SimpleNamespace(state=types.SimpleNamespace())

        with (
            mock.patch.object(
                main_v3,
                "load_v3_configs",
                return_value=(fake_cfg_a, fake_cfg_b),
            ),
            mock.patch.object(main_v3, "_acquire_single_instance_mutex", return_value=None),
            mock.patch.object(main_v3, "startup_native_status", return_value="rust_native") as native,
            mock.patch.object(main_v3, "build_v3_host_app", return_value=fake_app),
            mock.patch.object(main_v3.gw_logging, "quiet_mcp_loggers") as m_quiet,
            mock.patch.object(main_v3.uvicorn, "Config", wraps=main_v3.uvicorn.Config) as m_cfg,
            mock.patch.object(main_v3.uvicorn, "Server") as m_server_cls,
        ):
            main_v3.main([])

        native.assert_called_once_with()
        m_quiet.assert_called_once()
        self.assertIs(fake_app.state.uvicorn_server, m_server_cls.return_value)
        m_cfg.assert_called_once_with(
            fake_app,
            host="127.0.0.1",
            port=8787,
            proxy_headers=True,
            forwarded_allow_ips="127.0.0.1,::1",
            timeout_keep_alive=UVICORN_KEEP_ALIVE_S,
            timeout_graceful_shutdown=UVICORN_GRACEFUL_SHUTDOWN_S,
            access_log=False,
        )
        m_server_cls.return_value.run.assert_called_once_with()


class TestLoadV3Configs(unittest.TestCase):
    """测试 main_v3.load_v3_configs 的配置派生与隔离逻辑。"""

    def test_cli_args_and_channel_b_derivation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "proj"
            data_a = root / "data-a"
            data_b = root / "data-b"
            proj.mkdir()

            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith("GATEWAY_")
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                cfg_a, cfg_b = main_v3.load_v3_configs(
                    [
                        "--port",
                        "9876",
                        "--public-base-url",
                        "https://demo.example.ts.net/",
                        "--project-dir",
                        str(proj),
                        "--data-dir",
                        str(data_a),
                        "--data-dir-b",
                        str(data_b),
                    ]
                )

            self.assertEqual(cfg_a.port, 9876)
            self.assertEqual(cfg_b.port, 9876)
            self.assertEqual(cfg_a.public_base_url, "https://demo.example.ts.net")
            self.assertEqual(cfg_b.public_base_url, "https://demo.example.ts.net/gpt")
            self.assertEqual(cfg_a.session_cookie, SESSION_COOKIE_NAME)
            self.assertEqual(cfg_b.session_cookie, SESSION_COOKIE_NAME)
            self.assertEqual(cfg_a.data_dir, Path(os.path.realpath(data_a)))
            self.assertEqual(cfg_b.data_dir, Path(os.path.realpath(data_b)))
            self.assertTrue(data_b.is_dir())

            # 通道 A/B 可变容器必须互相隔离，避免运行期串改
            self.assertIsNot(cfg_a.allowed_public_origins, cfg_b.allowed_public_origins)
            self.assertIsNot(cfg_a.allowed_extension_ids, cfg_b.allowed_extension_ids)

    def test_env_data_dir_b_and_root_origin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "proj"
            data_a = root / "data"
            data_b_env = root / "custom-data-gpt"
            proj.mkdir()

            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith("GATEWAY_")
            }
            clean_env["GATEWAY_DATA_DIR_B"] = str(data_b_env)
            with mock.patch.dict(os.environ, clean_env, clear=True):
                args = ["--project-dir", str(proj), "--data-dir", str(data_a), "--public-base-url"]
                with self.assertRaises(ValueError):
                    main_v3.load_v3_configs([*args, "https://demo.example.ts.net/gpt"])
                cfg_a, cfg_b = main_v3.load_v3_configs([*args, "https://demo.example.ts.net"])

            self.assertEqual(cfg_a.public_base_url, "https://demo.example.ts.net")
            self.assertEqual(cfg_b.public_base_url, "https://demo.example.ts.net/gpt")
            self.assertEqual(cfg_b.data_dir, Path(os.path.realpath(data_b_env)))
            self.assertTrue(data_b_env.is_dir())
            self.assertEqual(cfg_a.data_dir, Path(os.path.realpath(data_a)))

    def test_release_state_dir_persists_local_config_and_admin_context_path(self) -> None:
        from admin.context import AdminContext

        with tempfile.TemporaryDirectory() as td:
            install = Path(td) / "GeminiGateway"
            app_dir = install / "app"
            state_dir = install / "state"
            proj = Path(td) / "proj"
            app_dir.mkdir(parents=True)
            state_dir.mkdir(parents=True)
            proj.mkdir()

            state_cfg = state_dir / "config.local.json"
            state_cfg.write_text(
                json.dumps(
                    {
                        "agent_presets": {
                            "gemini_cli": {"exe": "gemini.exe", "args": ["-p"], "prompt_mode": "stdin"}
                        },
                        "job_timeout_max_s": 420,
                    }
                ),
                encoding="utf-8",
            )
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith("GATEWAY_") and k != "GW_STATE_DIR"
            }
            clean_env.update(
                {
                    "GW_STATE_DIR": str(state_dir),
                    "GATEWAY_CONFIG_FILE": str(state_cfg),
                }
            )
            with mock.patch.dict(os.environ, clean_env, clear=True):
                cfg_a, cfg_b = main_v3.load_v3_configs(
                    [
                        "--project-dir", str(proj),
                        "--data-dir", str(state_dir / "data"),
                        "--data-dir-b", str(state_dir / "data-gpt"),
                        "--projects-file", str(state_dir / "projects.json"),
                        "--public-base-url", "https://demo.example.ts.net",
                    ]
                )

            self.assertEqual(cfg_a.local_config_path, state_cfg)
            self.assertEqual(cfg_b.local_config_path, state_cfg)
            self.assertEqual(cfg_a.agent_presets["gemini_cli"]["exe"], "gemini.exe")
            self.assertEqual(cfg_b.agent_presets["gemini_cli"]["exe"], "gemini.exe")
            self.assertEqual(cfg_a.job_timeout_max_s, 420)
            self.assertEqual(cfg_b.job_timeout_max_s, 420)
            ctx = AdminContext(config=cfg_a, projects_path=state_dir / "projects.json")
            self.assertEqual(ctx.resolve_local_config_path(), state_cfg)


class TestAutostartResolveProjectDir(unittest.TestCase):
    """测试 交互和自启共用的目录校验。"""

    def test_env_dir_valid_wins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_dir = Path(td) / "from_env"
            env_dir.mkdir()
            with (
                mock.patch.object(autostart_launcher, "ROOT", Path(td)),
                mock.patch.dict(
                    os.environ, {"GATEWAY_PROJECT_DIR": str(env_dir)}, clear=False
                ),
            ):
                self.assertEqual(str(folder_picker.resolve_project(autostart_launcher.ROOT / 'projects.json')), str(env_dir))

    def test_env_invalid_falls_back_to_default_then_active_then_first_valid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            missing = str(root / "does_not_exist")
            dir_default = root / "default_proj"
            dir_active = root / "active_proj"
            dir_second = root / "second_proj"
            dir_default.mkdir()
            dir_active.mkdir()
            dir_second.mkdir()

            pj = root / "projects.json"

            # 1) env 无效 -> 回落 default（有效）
            pj.write_text(
                json.dumps(
                    {
                        "default": str(dir_default),
                        "active": "act",
                        "projects": {"act": str(dir_active), "sec": str(dir_second)},
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch.object(autostart_launcher, "ROOT", root),
                mock.patch.dict(
                    os.environ, {"GATEWAY_PROJECT_DIR": missing}, clear=False
                ),
            ):
                self.assertEqual(
                    str(folder_picker.resolve_project(autostart_launcher.ROOT / 'projects.json')), str(dir_default)
                )

            # 2) default 无效 -> 回落 active（有效）
            pj.write_text(
                json.dumps(
                    {
                        "default": missing,
                        "active": "act",
                        "projects": {"bad": missing, "act": str(dir_active)},
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch.object(autostart_launcher, "ROOT", root),
                mock.patch.dict(
                    os.environ, {"GATEWAY_PROJECT_DIR": ""}, clear=False
                ),
            ):
                self.assertEqual(
                    str(folder_picker.resolve_project(autostart_launcher.ROOT / 'projects.json')), str(dir_active)
                )

            # 3) default 与 active 均无效 -> 跳过不存在的条目，返回首个有效目录
            pj.write_text(
                json.dumps(
                    {
                        "default": missing,
                        "active": "bad_act",
                        "projects": {
                            "bad_act": missing,
                            "bad_first": str(root / "also_missing"),
                            "good_second": str(dir_second),
                        },
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch.object(autostart_launcher, "ROOT", root),
                mock.patch.dict(
                    os.environ, {"GATEWAY_PROJECT_DIR": ""}, clear=False
                ),
            ):
                self.assertEqual(
                    str(folder_picker.resolve_project(autostart_launcher.ROOT / 'projects.json')), str(dir_second)
                )

    def test_no_valid_dir_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            missing = str(root / "missing_dir")
            pj = root / "projects.json"

            # 场景 A：projects.json 缺失，且环境变量为空
            with (
                mock.patch.object(autostart_launcher, "ROOT", root),
                mock.patch.dict(
                    os.environ, {"GATEWAY_PROJECT_DIR": ""}, clear=False
                ),
            ):
                with self.assertRaises(ValueError):
                    str(folder_picker.resolve_project(autostart_launcher.ROOT / 'projects.json'))

            # 场景 B：projects.json 内所有路径均不存在，绝不回落到不存在路径或 ROOT
            pj.write_text(
                json.dumps(
                    {
                        "default": missing,
                        "active": "a",
                        "projects": {"a": missing, "b": str(root / "missing_2")},
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch.object(autostart_launcher, "ROOT", root),
                mock.patch.dict(
                    os.environ, {"GATEWAY_PROJECT_DIR": missing}, clear=False
                ),
            ):
                with self.assertRaises(ValueError):
                    str(folder_picker.resolve_project(autostart_launcher.ROOT / 'projects.json'))


class TestAutostartV3Entry(unittest.TestCase):
    def test_v3_starts_with_absolute_state_and_no_background_ticket(self):
        with tempfile.TemporaryDirectory() as td:
            state = Path(td).resolve()
            args = autostart_launcher.gateway_args(state, state, "https://test.example")
            self.assertNotIn("--bootstrap-ticket-file", args)
            self.assertEqual(dict(zip(args[::2], args[1::2], strict=True)), {
                "--port": "8787", "--admin-port": "8788", "--project-dir": str(state),
                "--data-dir": str(state / "data"), "--data-dir-b": str(state / "data-gpt"),
                "--projects-file": str(state / "projects.json"), "--public-base-url": "https://test.example",
            })

    def test_start_gateway_migrates_legacy_app_config_and_passes_state_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            install = Path(td).resolve() / "GeminiGateway"
            app_dir = install / "app"
            state_dir = install / "state"
            proj_dir = install / "proj"
            app_dir.mkdir(parents=True)
            state_dir.mkdir(parents=True)
            proj_dir.mkdir(parents=True)

            legacy_cfg = app_dir / "config.local.json"
            state_cfg = state_dir / "config.local.json"
            legacy_cfg.write_text(
                json.dumps({"agent_presets": {"legacy": {"exe": "legacy.exe"}}}),
                encoding="utf-8",
            )

            captured_env: dict[str, str] = {}

            class _FakeProc:
                def __init__(self, *args, **kwargs):
                    captured_env.update(kwargs.get("env") or {})
                    self.stdin = io.BytesIO()

                def poll(self):
                    return 1

                def wait(self, timeout=None):
                    return 1

            with (
                mock.patch.object(autostart_launcher, "ROOT", app_dir),
                mock.patch("backend_fingerprint.backend_snapshot", return_value={"fingerprint": "fp1"}),
                mock.patch.object(autostart_launcher.subprocess, "Popen", side_effect=_FakeProc),
            ):
                with self.assertRaises(RuntimeError):
                    autostart_launcher.start_gateway(state_dir, proj_dir, "http://127.0.0.1:8787", False)

            self.assertEqual(captured_env.get("GW_STATE_DIR"), str(state_dir))
            self.assertEqual(captured_env.get("GATEWAY_CONFIG_FILE"), str(state_cfg))
            self.assertTrue(state_cfg.is_file())
            self.assertEqual(
                json.loads(state_cfg.read_text(encoding="utf-8"))["agent_presets"]["legacy"]["exe"],
                "legacy.exe",
            )

            # 若 state/config.local.json 已有用户配置，再次启动绝不覆盖
            state_cfg.write_text(json.dumps({"agent_presets": {"kept": {"exe": "kept.exe"}}}), encoding="utf-8")
            with (
                mock.patch.object(autostart_launcher, "ROOT", app_dir),
                mock.patch("backend_fingerprint.backend_snapshot", return_value={"fingerprint": "fp1"}),
                mock.patch.object(autostart_launcher.subprocess, "Popen", side_effect=_FakeProc),
            ):
                with self.assertRaises(RuntimeError):
                    autostart_launcher.start_gateway(state_dir, proj_dir, "http://127.0.0.1:8787", False)
            self.assertIn("kept", json.loads(state_cfg.read_text(encoding="utf-8"))["agent_presets"])


class TestOperationalScriptContracts(unittest.TestCase):
    """锁定 check.ps1 重启保护门禁与 switch.ps1 PID 去重静态契约。"""

    def test_check_ps1_guards_mcp_busy_and_uses_shared_backend_fingerprint(self) -> None:
        text = (ROOT / "check.ps1").read_text(encoding="utf-8")
        self.assertIn('PSObject.Properties["mcp_busy"]', text)
        self.assertIn("[RESTART] Skipped: gateway has active MCP request(s)", text)
        self.assertIn('PSObject.Properties["running_jobs_count"]', text)
        self.assertIn('Join-Path $Root "backend_fingerprint.py"', text)
        self.assertIn("$BackendMeta.fingerprint", text)
        self.assertIn("$BackendMeta.latest_rel", text)
        self.assertNotIn("$BackendDirs", text)

    def test_switch_ps1_dedups_listener_pids_without_reserved_pid_var(self) -> None:
        text = (ROOT / "switch.ps1").read_text(encoding="utf-8")
        self.assertIn("Select-Object -ExpandProperty OwningProcess -Unique", text)
        self.assertIn("foreach ($procId in $listenerPids)", text)
        self.assertNotIn("foreach ($PID in", text)

    def test_private_check_ps1_wave1_wave2_contracts(self) -> None:
        check_text = (ROOT / "check.ps1").read_text(encoding="utf-8")
        self.assertIn("[switch]$AutoRestart", check_text)
        self.assertIn("[switch]$NoRestart", check_text)
        self.assertIn("$AutoRestart.IsPresent -and -not $SkipRestart", check_text)
        self.assertNotIn("gw_host.py", check_text)
        self.assertIn("native-host\\gw_host_rs", check_text)

    def test_scripts_wave1_wave2_contracts(self) -> None:
        launch_v3 = (ROOT / "launch-v3.ps1").read_text(encoding="utf-8")
        self.assertNotIn("-WithBridge", launch_v3)
        self.assertNotIn("-NoTee", launch_v3)
        self.assertNotIn("agent-bridge", launch_v3)

        setup_text = (ROOT / "setup.ps1").read_text(encoding="utf-8")
        self.assertIn("gw_core", setup_text)
        self.assertIn("maturin", setup_text)
        self.assertIn("cargo", setup_text)

    def test_ps1_utf8_bom_and_m13_contracts(self) -> None:
        self.assertTrue((ROOT / "launch-v3.ps1").read_bytes().startswith(b"\xef\xbb\xbf"),
                        "launch-v3.ps1 必须保留 UTF-8 BOM")

        launch_v3 = (ROOT / "launch-v3.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("autostart_launcher.py", launch_v3)
        self.assertIn("--interactive", launch_v3)
        self.assertNotIn("& $tailscale", launch_v3)
        self.assertTrue(launch_v3.rstrip().endswith("exit $LASTEXITCODE"))

    def test_private_switch_ps1_bom_and_m13_contracts(self) -> None:
        self.assertTrue((ROOT / "switch.ps1").read_bytes().startswith(b"\xef\xbb\xbf"),
                        "switch.ps1 必须保留 UTF-8 BOM")
        switch_ps1 = (ROOT / "switch.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("Get-CimInstance Win32_Process", switch_ps1)
        self.assertIn("main_v3", switch_ps1)
        self.assertNotIn("Start-Sleep -Milliseconds 900", switch_ps1)
        self.assertIn("AddSeconds(5)", switch_ps1)
        self.assertIn('$env:PYTHONUTF8 = "1"', switch_ps1)
        self.assertIn('$env:PYTHONIOENCODING = "utf-8"', switch_ps1)
        self.assertIn("[Console]::OutputEncoding", switch_ps1)
        self.assertTrue(switch_ps1.rstrip().endswith("exit $LASTEXITCODE"))
        self.assertNotIn("Mutex", switch_ps1)


class TestAutostartM13Fixes(unittest.TestCase):
    """覆盖 M13-P1-3（延迟导入与日志落盘）与 M13-P2-3（端口 /health 校验）。"""

    def test_no_top_level_public_url_import_before_logging(self) -> None:
        source = (ROOT / "autostart_launcher.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in tree.body:
            if isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "public_url")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "public_url")

    def test_noninteractive_errors_go_to_state_log(self):
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "GeminiGateway/state"
            state.mkdir(parents=True)
            app = state.parent / "app"
            app.mkdir()
            (app / ".install-id").write_text("test")
            (state / "installation.json").write_text(json.dumps({"id": "test", "app": str(app)}))
            with (mock.patch.dict(os.environ, LOCALAPPDATA=td),
                  mock.patch.object(autostart_launcher, "ROOT", state.parent / "app"),
                  mock.patch.object(sys, "argv", ["autostart_launcher.py"]),
                  mock.patch.object(sys, "stdout"), mock.patch.object(sys, "stderr"),
                  mock.patch.object(autostart_launcher, "launch", side_effect=lambda *_: print("test log"))):
                autostart_launcher.main()
                sys.stdout.close()
            self.assertIn("test log", (state / "autostart.log").read_text())

    def test_running_gateway_is_reused_without_mutating_projects(self):
        with (mock.patch.object(autostart_launcher.lifecycle, "current_instance", return_value={"pid": 9}),
              mock.patch("public_url.probe_funnel_active", return_value=False),
              mock.patch.object(folder_picker, "resolve_project") as select):
            autostart_launcher.launch(ROOT, None)
            select.assert_not_called()

    def test_foreign_service_never_receives_credentials_or_shutdown(self):
        lifecycle = autostart_launcher.lifecycle
        with (tempfile.TemporaryDirectory() as td,
              mock.patch.object(lifecycle, "listeners", return_value={8787: 45}),
              mock.patch.object(lifecycle, "local_json") as request):
            with self.assertRaisesRegex(RuntimeError, "45"):
                lifecycle.stop_instance(Path(td))
            request.assert_not_called()


    def test_gw_no_browser_env_skips_open_admin_and_startfile(self):
        import types

        opts = types.SimpleNamespace(interactive=True)
        for val in ("1", "true", "YES"):
            with (self.subTest(GW_NO_BROWSER=val),
                  mock.patch.dict(os.environ, {"GW_NO_BROWSER": val}),
                  mock.patch.object(autostart_launcher.os, "startfile", create=True) as startfile,
                  mock.patch.object(autostart_launcher.lifecycle, "current_instance", return_value={"pid": 9}),
                  mock.patch("public_url.probe_funnel_active", return_value=False),
                  mock.patch.object(autostart_launcher, "open_admin", wraps=autostart_launcher.open_admin) as open_mock):
                autostart_launcher.launch(ROOT, opts)
                open_mock.assert_not_called()
                autostart_launcher.open_admin("http://127.0.0.1:8788/admin")
                startfile.assert_not_called()

    def test_open_admin_oserror_warns_with_url_without_raising(self) -> None:
        with (mock.patch.dict(os.environ, {"GW_NO_BROWSER": ""}),
              mock.patch.object(autostart_launcher.os, "startfile", side_effect=OSError("no handler"), create=True),
              mock.patch("builtins.print") as output):
            autostart_launcher.open_admin("http://127.0.0.1:8788/admin")
            autostart_launcher.open_admin(None)
        self.assertEqual(output.call_count, 2)
        for call in output.call_args_list:
            self.assertIn("http://127.0.0.1:8788/admin", str(call))

    def test_open_admin_oserror_redacts_bootstrap_ticket(self) -> None:
        ticket = "ONE_TIME_SECRET_TICKET_xyz789"
        ticket_url = f"http://127.0.0.1:8788/bootstrap#{ticket}"
        exc = OSError(f"cannot open {ticket_url}")
        exc.errno = 2
        with (
            mock.patch.dict(os.environ, {"GW_NO_BROWSER": ""}),
            mock.patch.object(autostart_launcher.os, "startfile", side_effect=exc, create=True),
            mock.patch("builtins.print") as output,
        ):
            autostart_launcher.open_admin(ticket_url)
        rendered = "\n".join(str(call) for call in output.call_args_list)
        self.assertIn("http://127.0.0.1:8788/admin", rendered)
        self.assertIn("OSError", rendered)
        self.assertIn("errno=2", rendered)
        self.assertNotIn(ticket, rendered)
        self.assertNotIn("/bootstrap#", rendered)

    def test_https_origin_with_explicit_port_preserved_across_config_args_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "gw" / "state"
            proj = Path(td) / "proj"
            state.mkdir(parents=True)
            proj.mkdir()
            origin = "https://gw.example.com:8443"
            cfg = state / "config.local.json"
            cfg.write_text(json.dumps({"public_base_url": f"  {origin}/  "}), encoding="utf-8")

            # 1) 配置加载保留显式端口
            with mock.patch.dict(os.environ, {"GATEWAY_PUBLIC_BASE_URL": ""}, clear=False):
                self.assertEqual(autostart_launcher._configured_origin(state), origin)

            # 2) gateway_args 保留合法显式端口，拒绝非法端口、路径、query、fragment、userinfo 与 http
            args = autostart_launcher.gateway_args(state, proj, origin)
            arg_map = dict(zip(args[::2], args[1::2], strict=True))
            self.assertEqual(arg_map["--public-base-url"], origin)
            for bad in (
                "https://gw.example.com:0",
                "https://gw.example.com:65536",
                "https://gw.example.com:",
                "https://gw.example.com:8443/sub",
                "https://gw.example.com:8443?a=1",
                "https://gw.example.com:8443#frag",
                "https://user:pass@gw.example.com:8443",
                "http://gw.example.com:8443",
            ):
                with self.subTest(bad_origin=bad), self.assertRaises(ValueError):
                    autostart_launcher.gateway_args(state, proj, bad)

            # 3) check_public 携带显式端口探测
            seen_hosts: list[str] = []

            def fake_request(host, path):
                seen_hosts.append(host)
                if path.endswith("/mcp"):
                    return 401, b""
                issuer = origin + ("/gpt" if "/gpt" in path else "")
                return 200, json.dumps({"issuer": issuer}).encode()

            with mock.patch.object(autostart_launcher, "public_request", side_effect=fake_request):
                autostart_launcher.check_public(origin)
            self.assertTrue(seen_hosts)
            self.assertEqual(set(seen_hosts), {"gw.example.com:8443"})

            # 4) recover_origin 恢复流程保留显式端口
            opts = types.SimpleNamespace(
                project_dir=str(proj), skip_funnel=True, installing=False,
                interactive=False, recover_origin=origin,
            )
            with (
                mock.patch.dict(os.environ, {"GATEWAY_PUBLIC_BASE_URL": ""}, clear=False),
                mock.patch.object(autostart_launcher.lifecycle, "current_instance", return_value=None),
                mock.patch("public_url.probe_funnel_active", return_value=False),
                mock.patch("public_url.tailscale_exe", return_value=""),
                mock.patch.object(autostart_launcher, "start_gateway", return_value=None) as start,
            ):
                autostart_launcher.launch(state, opts)
            self.assertEqual(start.call_args.args[2], origin)

    def test_configured_origin_uses_config_local_json_and_env_without_funnel(self) -> None:
        import types

        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "gw" / "state"
            proj = Path(td) / "proj"
            state.mkdir(parents=True)
            proj.mkdir()
            cfg = state / "config.local.json"
            opts = types.SimpleNamespace(project_dir=str(proj), skip_funnel=True, installing=False,
                                         interactive=False, recover_origin=None)

            def run_launch(env_val: str = "", recover_origin=None):
                opts.recover_origin = recover_origin
                env = {"GATEWAY_PUBLIC_BASE_URL": env_val}
                with (mock.patch.dict(os.environ, env, clear=False),
                      mock.patch.object(autostart_launcher.lifecycle, "current_instance", return_value=None),
                      mock.patch("public_url.probe_funnel_active", return_value=False),
                      mock.patch("public_url.tailscale_exe", return_value=""),
                      mock.patch("public_url.ensure_funnel") as funnel,
                      mock.patch.object(autostart_launcher, "start_gateway", return_value=None) as start):
                    autostart_launcher.launch(state, opts)
                    return start.call_args.args[2], funnel.called

            # 1) config.local.json 有效地址（去空白/尾斜杠）生效，且不触发 Funnel
            cfg.write_text(json.dumps({"public_base_url": "  https://gw.example.com/  "}), encoding="utf-8")
            self.assertEqual(run_launch(), ("https://gw.example.com", False))

            # 2) env 优先于 config.local.json（与 config.py 顺序一致）
            self.assertEqual(run_launch(env_val="https://env.example.com/"), ("https://env.example.com", False))

            # 3) recover_origin 优先于 config.local.json / env
            self.assertEqual(run_launch(env_val="https://env.example.com", recover_origin="https://rec.example.com"),
                             ("https://rec.example.com", False))

            # 4) 无效 JSON、空值或非 HTTPS 根 origin 安全回退 LOCAL
            for raw in ("{", json.dumps({"public_base_url": "   "}), json.dumps({"public_base_url": "https://gw.example.com/sub"})):
                cfg.write_text(raw, encoding="utf-8")
                self.assertEqual(run_launch(), (autostart_launcher.LOCAL, False))


if __name__ == "__main__":
    unittest.main()
