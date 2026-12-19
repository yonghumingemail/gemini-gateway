"""专项回归单测：双通道配置隔离、settings.json fail-closed、单锁统一与 .cmd 探活安全。"""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import cli_presets
import config as config_mod
import main_v3


class TestDualChannelConfigIsolation(unittest.TestCase):
    """M1 P1-2 + M1 P2-9: 通道 B 独立加载持久化开关、ENV 优先级与 agent_presets 深拷贝隔离。"""

    def test_channel_b_loads_independent_settings_and_deepcopies_agent_presets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj_dir = root / "proj"
            data_a = root / "data"
            data_b = root / "data-gpt"
            proj_dir.mkdir()
            data_a.mkdir()
            data_b.mkdir()

            (data_a / "settings.json").write_text(
                json.dumps(
                    {
                        "exec_armed": True,
                        "job_timeout_max_s": 600,
                        "auto_kill_anomalies": True,
                    }
                ),
                encoding="utf-8",
            )
            (data_b / "settings.json").write_text(
                json.dumps(
                    {
                        "exec_armed": False,
                        "job_timeout_max_s": 120,
                        "auto_kill_anomalies": False,
                    }
                ),
                encoding="utf-8",
            )

            argv = [
                "--project-dir",
                str(proj_dir),
                "--data-dir",
                str(data_a),
                "--data-dir-b",
                str(data_b),
                "--public-base-url",
                "http://127.0.0.1:8787",
            ]
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GATEWAY_")}
            fake_local_cfg = {
                "agent_presets": {
                    "claude": {
                        "exe": "claude",
                        "args": ["-p"],
                        "prompt_mode": "stdin",
                        "timeout_s": 0,
                    }
                }
            }
            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch("config.load_local_config", return_value=fake_local_cfg),
                mock.patch("main_v3.load_local_config", return_value=fake_local_cfg),
            ):
                cfg_a, cfg_b = main_v3.load_v3_configs(argv)

            self.assertTrue(cfg_a.exec_armed)
            self.assertFalse(cfg_b.exec_armed)
            self.assertEqual(cfg_a.job_timeout_max_s, 600)
            self.assertEqual(cfg_b.job_timeout_max_s, 120)
            self.assertTrue(cfg_a.auto_kill_anomalies)
            self.assertFalse(cfg_b.auto_kill_anomalies)

            # agent_presets 必须深拷贝隔离
            self.assertIsNot(cfg_a.agent_presets, cfg_b.agent_presets)
            self.assertIsNot(cfg_a.agent_presets["claude"], cfg_b.agent_presets["claude"])
            self.assertIsNot(
                cfg_a.agent_presets["claude"]["args"],
                cfg_b.agent_presets["claude"]["args"],
            )
            cfg_a.agent_presets["claude"]["args"].append("--mutated")
            self.assertEqual(cfg_b.agent_presets["claude"]["args"], ["-p"])

    def test_channel_b_env_and_local_config_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj_dir = root / "proj"
            data_a = root / "data"
            data_b = root / "data-gpt"
            proj_dir.mkdir()
            data_a.mkdir()
            data_b.mkdir()

            (data_a / "settings.json").write_text(
                json.dumps({"exec_armed": False, "auto_kill_anomalies": False}),
                encoding="utf-8",
            )
            (data_b / "settings.json").write_text(
                json.dumps({"exec_armed": False, "auto_kill_anomalies": False}),
                encoding="utf-8",
            )
            argv = [
                "--project-dir",
                str(proj_dir),
                "--data-dir",
                str(data_a),
                "--data-dir-b",
                str(data_b),
                "--public-base-url",
                "http://127.0.0.1:8787",
            ]

            # 1) ENV 最高优先级覆盖双通道
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GATEWAY_")}
            clean_env.update(
                {
                    "GATEWAY_EXEC_ARMED": "1",
                    "GATEWAY_JOB_TIMEOUT_MAX_S": "300",
                    "GATEWAY_AUTO_KILL_ANOMALIES": "1",
                }
            )
            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch("config.load_local_config", return_value={"job_timeout_max_s": 900}),
                mock.patch("main_v3.load_local_config", return_value={"job_timeout_max_s": 900}),
            ):
                cfg_a, cfg_b = main_v3.load_v3_configs(argv)
            self.assertTrue(cfg_a.exec_armed)
            self.assertTrue(cfg_b.exec_armed)
            self.assertEqual(cfg_a.job_timeout_max_s, 300)
            self.assertEqual(cfg_b.job_timeout_max_s, 300)
            self.assertTrue(cfg_a.auto_kill_anomalies)
            self.assertTrue(cfg_b.auto_kill_anomalies)

            # 2) 无 ENV 时，config.local.json 的 auto_arm_exec 与 job_timeout_max_s 生效
            clean_env2 = {k: v for k, v in os.environ.items() if not k.startswith("GATEWAY_")}
            local_cfg = {"auto_arm_exec": True, "job_timeout_max_s": 450}
            with (
                mock.patch.dict(os.environ, clean_env2, clear=True),
                mock.patch("config.load_local_config", return_value=local_cfg),
                mock.patch("main_v3.load_local_config", return_value=local_cfg),
            ):
                cfg_a2, cfg_b2 = main_v3.load_v3_configs(argv)
            self.assertTrue(cfg_a2.exec_armed)
            self.assertTrue(cfg_b2.exec_armed)
            self.assertEqual(cfg_a2.job_timeout_max_s, 450)
            self.assertEqual(cfg_b2.job_timeout_max_s, 450)


class TestSettingsFailClosedAndAtomicRetry(unittest.TestCase):
    """M1 P1-3 + M1 P2-6 + M1 P2-9: settings.json fail-closed、fsync + 重试与写权限集合锁。"""

    def test_update_settings_corrupt_json_backs_up_and_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            settings_path = data_dir / "settings.json"
            raw = b"{broken json"
            settings_path.write_bytes(raw)

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                config_mod.save_allow_write(data_dir, True)

            backups = list(data_dir.glob("settings.json.corrupt.*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), raw)
            self.assertIn("自动重建", err_buf.getvalue())
            self.assertEqual(
                json.loads(settings_path.read_text(encoding="utf-8")),
                {"allow_write": True, "exec_armed": False, "writable_projects": []},
            )

    def test_update_settings_non_dict_backs_up_and_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            settings_path = data_dir / "settings.json"
            raw = b'["not", "a", "dict"]'
            settings_path.write_bytes(raw)

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                config_mod.save_exec_armed(data_dir, True)

            backups = list(data_dir.glob("settings.json.corrupt.*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), raw)
            self.assertIn("自动重建", err_buf.getvalue())
            self.assertEqual(
                json.loads(settings_path.read_text(encoding="utf-8")),
                {"allow_write": False, "exec_armed": True, "writable_projects": []},
            )

    def test_update_settings_oserror_propagates_without_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            settings_path = data_dir / "settings.json"
            settings_path.write_text('{"allow_write": false}', encoding="utf-8")

            with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("locked")):
                with self.assertRaises(PermissionError):
                    config_mod.save_allow_write(data_dir, True)

            self.assertEqual(
                json.loads(settings_path.read_text(encoding="utf-8")),
                {"allow_write": False},
            )

    def test_atomic_write_text_fsync_and_windows_permission_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "settings.json"
            real_replace = os.replace
            attempts = {"n": 0}
            sleeps: list[float] = []

            def _flaky_replace(src, dst):
                attempts["n"] += 1
                if attempts["n"] <= 2:
                    raise PermissionError("transient av lock")
                return real_replace(src, dst)

            with (
                mock.patch.object(config_mod.os, "name", "nt"),
                mock.patch("config.os.fsync") as m_fsync,
                mock.patch("config.os.replace", side_effect=_flaky_replace),
                mock.patch("config.time.sleep", side_effect=sleeps.append),
            ):
                config_mod._atomic_write_text(target, '{"ok": true}\n')

            m_fsync.assert_called_once()
            self.assertEqual(attempts["n"], 3)
            self.assertEqual(sleeps, [0.02, 0.04])
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"ok": True})
            self.assertEqual(list(Path(td).glob("*.tmp")), [])

    def test_project_write_lock_independent_and_thread_safe(self) -> None:
        from dataclasses import replace

        cfg_a = config_mod.GatewayConfig()
        cfg_b = replace(cfg_a)
        self.assertIsNot(cfg_a._project_write_lock, cfg_b._project_write_lock)

        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                for _ in range(100):
                    cfg_a.toggle_project_write(f"p{idx}")
                    cfg_a.discard_project_write(f"p{idx}")
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(cfg_a.writable_projects, frozenset())


class TestCliPresetsSingleLockAndCmdSecurity(unittest.TestCase):
    """M8-P1-08 + M8-P1-09: 统一 config._LOCAL_CONFIG_LOCK、.cmd 元字符拦截与 COMSPEC 空串回退。"""

    def test_cli_presets_uses_unified_local_config_lock(self) -> None:
        self.assertFalse(hasattr(cli_presets, "_CONFIG_LOCAL_LOCK"))
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.local.json"
            cfg_path.write_text('{"port": 8787}\n', encoding="utf-8")

            entered = threading.Event()
            finished = threading.Event()

            def _runner() -> None:
                entered.set()
                cli_presets.patch_agent_presets_and_reload(
                    cfg_path,
                    lambda cur: {**cur, "demo": {"exe": "demo.exe"}},
                    [],
                )
                finished.set()

            with config_mod._LOCAL_CONFIG_LOCK:
                t = threading.Thread(target=_runner)
                t.start()
                self.assertTrue(entered.wait(timeout=2.0))
                self.assertFalse(finished.wait(timeout=0.15))
            t.join(timeout=2.0)
            self.assertTrue(finished.is_set())
            saved = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["port"], 8787)
            self.assertIn("demo", saved["agent_presets"])

    def test_cmd_metacharacters_blocked_but_exe_in_program_files_x86_allowed(self) -> None:
        # 合法 .exe 路径含括号（如 Program Files (x86)）不应误伤
        ok_cfg = cli_presets.validate_preset_config(
            {"exe": r"C:\example\Program Files (x86)\MyTool\tool.exe"}
        )
        self.assertEqual(ok_cfg["exe"], r"C:\example\Program Files (x86)\MyTool\tool.exe")

        for ch in ("&", "|", "<", ">", "^", "%", "!", "(", ")", '"'):
            bad_cmd = rf"C:\example\tools\bad{ch}run.cmd"
            with self.subTest(char=ch):
                with self.assertRaises(ValueError):
                    cli_presets.validate_preset_config({"exe": bad_cmd})

                with (
                    mock.patch("cli_presets.Path.is_file", return_value=True),
                    mock.patch("cli_presets.subprocess.Popen") as m_popen,
                ):
                    res = cli_presets.test_cli_connectivity(bad_cmd)
                self.assertFalse(res["ok"])
                m_popen.assert_not_called()

                cli_presets.clear_model_probe_cache()
                with (
                    mock.patch("cli_presets.Path.is_file", return_value=True),
                    mock.patch("cli_presets.subprocess.Popen") as m_popen2,
                ):
                    mres = cli_presets.probe_preset_models(
                        "custom",
                        {
                            "exe": bad_cmd,
                            "model_flag": "--model",
                            "models_cmd": ["models"],
                            "fallback_models": [{"id": "m1", "label": "M1"}],
                        },
                        force=True,
                    )
                self.assertEqual(mres["source"], "fallback_error")
                m_popen2.assert_not_called()

    def test_probe_preset_models_empty_comspec_falls_back_to_cmd_exe(self) -> None:
        cli_presets.clear_model_probe_cache()
        captured_cmds: list[list[str]] = []

        class _FakeProc:
            returncode = 0
            pid = 12345

            def communicate(self, timeout=None):
                return ("m-live\tLive Model\n", "")

        def _fake_popen(cmd, *args, **kwargs):
            captured_cmds.append(list(cmd))
            return _FakeProc()

        with tempfile.TemporaryDirectory() as td:
            cmd_file = Path(td) / "tool.cmd"
            cmd_file.write_text("@echo off\n", encoding="utf-8")
            with (
                mock.patch.object(cli_presets.os, "name", "nt"),
                mock.patch.dict(os.environ, {"COMSPEC": ""}, clear=False),
                mock.patch("cli_presets.subprocess.Popen", side_effect=_fake_popen),
            ):
                res = cli_presets.probe_preset_models(
                    "agy",
                    {
                        "exe": str(cmd_file),
                        "model_flag": "--model",
                        "models_cmd": ["models"],
                    },
                    force=True,
                )
        self.assertEqual(res["source"], "live")
        self.assertEqual(len(captured_cmds), 1)
        self.assertEqual(captured_cmds[0][0], "cmd.exe")
        self.assertEqual(captured_cmds[0][1:3], ["/d", "/c"])


class TestWinPlatformPrimitivesAndConfigPartition(unittest.TestCase):
    """模块 1 根因治理：win_platform 四组原语与双通道显式清单守卫。"""

    def test_atomic_write_bytes_and_text_retry_and_cleanup(self) -> None:
        import win_platform

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "bin.dat"
            real_replace = os.replace
            calls = {"n": 0}
            sleeps: list[float] = []

            def _flaky(src, dst):
                calls["n"] += 1
                if calls["n"] <= 4:
                    raise PermissionError("transient lock")
                return real_replace(src, dst)

            with (
                mock.patch.object(win_platform.os, "name", "nt"),
                mock.patch("win_platform.os.fsync") as m_fsync,
                mock.patch("win_platform.os.replace", side_effect=_flaky),
                mock.patch("win_platform.time.sleep", side_effect=sleeps.append),
            ):
                win_platform.atomic_write_bytes(target, b"\x00\x01ok")

            m_fsync.assert_called_once()
            self.assertEqual(sleeps, [0.02, 0.04, 0.08, 0.16])
            self.assertEqual(target.read_bytes(), b"\x00\x01ok")
            self.assertEqual(list(Path(td).glob("*.tmp")), [])

            # 超过最大重试次数必须抛 PermissionError 并清理 .tmp
            target2 = Path(td) / "fail.txt"
            with (
                mock.patch.object(win_platform.os, "name", "nt"),
                mock.patch("win_platform.os.replace", side_effect=PermissionError("stuck")),
                mock.patch("win_platform.time.sleep"),
            ):
                with self.assertRaises(PermissionError):
                    win_platform.atomic_write_text(target2, "hello")
            self.assertEqual(list(Path(td).glob("*.tmp")), [])
            self.assertFalse(target2.exists())

    def test_const_time_equals(self) -> None:
        import win_platform

        self.assertTrue(win_platform.const_time_equals("secret-中文", "secret-中文"))
        self.assertFalse(win_platform.const_time_equals("secret-a", "secret-b"))
        self.assertFalse(win_platform.const_time_equals("", ""))
        self.assertFalse(win_platform.const_time_equals("abc", ""))
        self.assertFalse(win_platform.const_time_equals(None, "abc"))
        self.assertFalse(win_platform.const_time_equals("abc", None))

    def test_has_cmd_batch_metachars_and_delegation(self) -> None:
        import exec_runner
        import win_platform

        for ch in '&|<>^%!"()\r\n\x00':
            sample = f"C:\\example\\dir\\a{ch}b.cmd"
            with self.subTest(ch=repr(ch)):
                self.assertTrue(win_platform.has_cmd_batch_metachars(sample))
                self.assertTrue(exec_runner._has_unsafe_cmd_batch_chars(sample))
                self.assertTrue(cli_presets._has_cmd_metachars(sample))

        clean = r"C:\example\tools\agy-cli\agy.cmd"
        self.assertFalse(win_platform.has_cmd_batch_metachars(clean))
        self.assertFalse(exec_runner._has_unsafe_cmd_batch_chars(clean))
        self.assertFalse(cli_presets._has_cmd_metachars(clean))

    def test_is_windows_reserved_device_name(self) -> None:
        import win_platform

        for bad in ("CON", "con.txt", "CON:stream", "nul:ads", "Prn", "aux.", "NUL.tar.gz", "COM1", "com9.log", "LPT1", "lpt9 "):
            with self.subTest(bad=bad):
                self.assertTrue(win_platform.is_windows_reserved_device_name(bad))

        for ok in ("", "COM0", "COM10", "LPT0", "LPT10", "config.py", "console.log", "null.json"):
            with self.subTest(ok=ok):
                self.assertFalse(win_platform.is_windows_reserved_device_name(ok))

    def test_validate_channel_config_partition_enforces_exact_disjoint_cover(self) -> None:
        # 正常应通过
        config_mod.validate_channel_config_partition()

        # 缺失字段必须红灯
        shrunk = config_mod.SHARED_CONFIG_FIELDS - {"host"}
        with mock.patch.object(config_mod, "SHARED_CONFIG_FIELDS", shrunk):
            with self.assertRaises(ValueError) as ctx:
                config_mod.validate_channel_config_partition()
            self.assertIn("host", str(ctx.exception))

        # 重复归属必须红灯
        overlapped = config_mod.SHARED_CONFIG_FIELDS | {"data_dir"}
        with mock.patch.object(config_mod, "SHARED_CONFIG_FIELDS", overlapped):
            with self.assertRaises(ValueError) as ctx2:
                config_mod.validate_channel_config_partition()
            self.assertIn("data_dir", str(ctx2.exception))

        # 多余未知字段必须红灯
        extra = config_mod.SHARED_CONFIG_FIELDS | {"nonexistent_field"}
        with mock.patch.object(config_mod, "SHARED_CONFIG_FIELDS", extra):
            with self.assertRaises(ValueError) as ctx3:
                config_mod.validate_channel_config_partition()
            self.assertIn("nonexistent_field", str(ctx3.exception))


class TestReleaseStateLocalConfigPersistence(unittest.TestCase):
    """AGY-T1: 发行版 state/config.local.json 统一路径解析、旧版安全迁移与升级保留回归。"""

    def test_resolve_local_config_path_precedence_and_source_mode_default(self) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("GATEWAY_CONFIG_FILE", "GW_STATE_DIR", "GATEWAY_STATE_DIR")
        }
        repo_root = Path(config_mod.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            state_dir = base / "state"
            state_dir.mkdir()
            explicit_cfg = base / "custom" / "config.local.json"
            explicit_root = base / "explicit_root"

            # 1) 源码直跑默认仍指向仓库根 config.local.json（零回归）
            with mock.patch.dict(os.environ, clean_env, clear=True):
                self.assertEqual(config_mod.resolve_local_config_path(), repo_root / "config.local.json")

            # 2) GW_STATE_DIR 指向 state/config.local.json
            with mock.patch.dict(os.environ, {**clean_env, "GW_STATE_DIR": str(state_dir)}, clear=True):
                self.assertEqual(config_mod.resolve_local_config_path(), state_dir / "config.local.json")
                # 显式 gateway_root 参数保持隔离，不被全局环境变量覆盖
                self.assertEqual(
                    config_mod.resolve_local_config_path(gateway_root=explicit_root),
                    explicit_root / "config.local.json",
                )

            # 3) GATEWAY_CONFIG_FILE 优先于 GW_STATE_DIR
            with mock.patch.dict(
                os.environ,
                {**clean_env, "GW_STATE_DIR": str(state_dir), "GATEWAY_CONFIG_FILE": str(explicit_cfg)},
                clear=True,
            ):
                self.assertEqual(config_mod.resolve_local_config_path(), explicit_cfg)

            # 4) 发行版目录布局（<install>/app/.install-id + sibling state/）无需环境变量即可定位 state
            install_app = base / "install" / "app"
            install_state = base / "install" / "state"
            install_app.mkdir(parents=True)
            install_state.mkdir(parents=True)
            (install_app / ".install-id").write_text("inst-1", encoding="utf-8")
            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch.object(config_mod, "_default_gateway_root", return_value=install_app),
            ):
                self.assertEqual(config_mod.resolve_local_config_path(), install_state / "config.local.json")

    def test_legacy_app_config_migrates_once_without_overwriting_existing_state(self) -> None:
        import shutil

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("GATEWAY_CONFIG_FILE", "GW_STATE_DIR", "GATEWAY_STATE_DIR")
        }
        with tempfile.TemporaryDirectory() as td:
            install = Path(td) / "GeminiGateway"
            app_dir = install / "app"
            state_dir = install / "state"
            app_dir.mkdir(parents=True)
            state_dir.mkdir(parents=True)

            legacy_cfg = app_dir / "config.local.json"
            state_cfg = state_dir / "config.local.json"
            legacy_payload = {
                "port": 8787,
                "agent_presets": {"demo": {"exe": "demo.exe", "args": ["--v"], "prompt_mode": "stdin"}},
            }
            legacy_cfg.write_text(json.dumps(legacy_payload, ensure_ascii=False), encoding="utf-8")

            env = {**clean_env, "GW_STATE_DIR": str(state_dir)}
            # 1) 首次读取：目标 state/config.local.json 尚不存在，安全迁移并返回旧配置
            with mock.patch.dict(os.environ, env, clear=True):
                loaded = config_mod.load_local_config()
            self.assertEqual(loaded["agent_presets"]["demo"]["exe"], "demo.exe")
            self.assertTrue(state_cfg.is_file())
            self.assertEqual(json.loads(state_cfg.read_text(encoding="utf-8")), legacy_payload)

            # 2) 模拟 setup.ps1 升级替换整个 app 目录：state/config.local.json 仍完整保留
            shutil.rmtree(app_dir)
            app_dir.mkdir()
            with mock.patch.dict(os.environ, env, clear=True):
                reloaded = config_mod.load_local_config()
            self.assertEqual(reloaded["agent_presets"]["demo"]["exe"], "demo.exe")

            # 3) 若 state/config.local.json 已存在且新版 app 里又有旧配置，绝不覆盖 state
            state_cfg.write_text(json.dumps({"port": 9999, "marker": "state-wins"}), encoding="utf-8")
            legacy_cfg.write_text(json.dumps({"port": 8787, "marker": "app-old"}), encoding="utf-8")
            self.assertFalse(config_mod.migrate_legacy_local_config(state_cfg, app_root=app_dir))
            with mock.patch.dict(os.environ, env, clear=True):
                kept = config_mod.load_local_config()
            self.assertEqual(kept.get("marker"), "state-wins")

            # 4) 当目标目录不可写导致迁移落盘失败时，仍无冲突只读回退返回旧版配置
            state_cfg.unlink()
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(config_mod, "_write_new_file_exclusive", side_effect=PermissionError("ro")),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                fallback = config_mod.load_local_config()
            self.assertEqual(fallback.get("marker"), "app-old")
            self.assertFalse(state_cfg.exists())

    def test_admin_cli_presets_save_persists_in_state_and_survives_app_replacement(self) -> None:
        import shutil
        from admin.context import AdminContext

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("GATEWAY_") and k != "GW_STATE_DIR"
        }
        with tempfile.TemporaryDirectory() as td:
            install = Path(td) / "GeminiGateway"
            app_dir = install / "app"
            state_dir = install / "state"
            proj_dir = Path(td) / "workspace"
            app_dir.mkdir(parents=True)
            state_dir.mkdir(parents=True)
            proj_dir.mkdir(parents=True)

            # 旧版 app/config.local.json 含非预设字段，而 state/config.local.json 尚不存在
            legacy_cfg = app_dir / "config.local.json"
            legacy_cfg.write_text(
                json.dumps({"allowed_extension_ids": ["abcdefghijklmnopabcdefghijklmnop"]}),
                encoding="utf-8",
            )
            state_cfg = state_dir / "config.local.json"

            env = {
                **clean_env,
                "GW_STATE_DIR": str(state_dir),
                "GATEWAY_CONFIG_FILE": str(state_cfg),
            }
            argv = [
                "--project-dir", str(proj_dir),
                "--data-dir", str(state_dir / "data"),
                "--data-dir-b", str(state_dir / "data-gpt"),
                "--projects-file", str(state_dir / "projects.json"),
                "--public-base-url", "http://127.0.0.1:8787",
            ]

            with mock.patch.dict(os.environ, env, clear=True):
                # 场景 1：尚未触发迁移前直接通过管理台保存 CLI 预设，保留旧字段并落盘到 state/config.local.json
                bare_cfg = config_mod.GatewayConfig()
                ctx = AdminContext(config=bare_cfg, projects_path=state_dir / "projects.json")
                resolved_path = ctx.resolve_local_config_path()
                self.assertEqual(resolved_path, state_cfg)

                cli_presets.patch_agent_presets_and_reload(
                    resolved_path,
                    lambda cur: {**cur, "codex_cli": {"exe": "codex.exe", "args": ["exec"]}},
                    ctx.collect_all_channel_configs(),
                )
                self.assertTrue(state_cfg.is_file())
                saved = json.loads(state_cfg.read_text(encoding="utf-8"))
                self.assertEqual(saved["allowed_extension_ids"], ["abcdefghijklmnopabcdefghijklmnop"])
                self.assertEqual(saved["agent_presets"]["codex_cli"]["exe"], "codex.exe")
                # 旧版 app/config.local.json 不被改写
                self.assertNotIn("agent_presets", json.loads(legacy_cfg.read_text(encoding="utf-8")))

                # 场景 2：模拟 setup.ps1 升级替换整个 app 目录，重新启动后双通道完整恢复 CLI 预设
                shutil.rmtree(app_dir)
                app_dir.mkdir()
                cfg_a, cfg_b = main_v3.load_v3_configs(argv)

            self.assertEqual(cfg_a.local_config_path, state_cfg)
            self.assertEqual(cfg_b.local_config_path, state_cfg)
            self.assertEqual(cfg_a.agent_presets["codex_cli"]["exe"], "codex.exe")
            self.assertEqual(cfg_b.agent_presets["codex_cli"]["exe"], "codex.exe")
            self.assertEqual(cfg_a.allowed_extension_ids, ["abcdefghijklmnopabcdefghijklmnop"])
            ctx_after = AdminContext(
                config=cfg_a,
                projects_path=state_dir / "projects.json",
                extra_channels={"b": {"config": cfg_b}},
            )
            self.assertEqual(ctx_after.resolve_local_config_path(), state_cfg)

    def test_session_cookie_comment_reflects_dual_port_isolation(self) -> None:
        source = Path(config_mod.__file__).resolve().read_text(encoding="utf-8")
        self.assertNotIn("是为了让 admin 页与登录页共用同一套鉴权", source)
        self.assertIn("gw_admin_session", source)


if __name__ == "__main__":
    unittest.main()
