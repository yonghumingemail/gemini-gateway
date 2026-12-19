# === FILE: tests/test_qodercli_startup_idle.py ===
"""自定义预设 与 AgentStreamMonitor startup_idle_s 分级放宽单测。"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cli_presets
from agent_dispatch import AgentDispatcher, _resolve_startup_idle_s
from config import GatewayConfig
from jobs import JobManager
from v3_state.db import StateDB


def _init_git_repo(repo_dir: Path) -> None:
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True, env=env)
    (repo_dir / "README.md").write_text("# demo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=str(repo_dir), check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo_dir), check=True, env=env)


class TestCustomPresetAndStartupIdle(unittest.TestCase):
    def test_custom_cli_survives_an_unrelated_preset_save(self) -> None:
        import json
        custom = {"exe": "user_cli", "args": ["-p"], "startup_idle_s": 240}
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "config.local.json"
            path.write_text(json.dumps({"agent_presets": {"user_cli": custom}}), encoding="utf-8")
            cli_presets.patch_agent_presets_and_reload(path, lambda old: {**old, "other": {"exe": "other"}}, [])
            persisted = json.loads(path.read_text(encoding="utf-8"))["agent_presets"]["user_cli"]
            for key, value in custom.items():
                self.assertEqual(persisted[key], value)

    def test_validate_preset_config_preserves_startup_idle_s(self) -> None:
        validated = cli_presets.validate_preset_config(
            {"exe": "demo_cli", "args": ["-p"], "startup_idle_s": 240}
        )
        self.assertEqual(validated["startup_idle_s"], 240.0)

        with self.assertRaises(ValueError):
            cli_presets.validate_preset_config({"exe": "demo_cli", "startup_idle_s": 0})
        with self.assertRaises(ValueError):
            cli_presets.validate_preset_config({"exe": "demo_cli", "startup_idle_s": True})

    def test_resolve_startup_idle_streaming_cli_stays_120s(self) -> None:
        argv_split = ["stream_cli.exe", "-p", "run", "--output-format", "stream-json"]
        argv_eq = ["stream_cli.exe", "-p", "run", "--output-format=stream-json"]
        self.assertEqual(_resolve_startup_idle_s(argv_split, {}, 7200), 120.0)
        self.assertEqual(_resolve_startup_idle_s(argv_eq, {}, 7200), 120.0)
        self.assertEqual(_resolve_startup_idle_s(argv_split, {}, 60), 120.0)

    def test_resolve_startup_idle_non_streaming_cli_relaxes_to_min_timeout_1800(self) -> None:
        argv = ["demo_cli", "-p"]
        self.assertEqual(_resolve_startup_idle_s(argv, {}, 7200), 1800.0)
        self.assertEqual(_resolve_startup_idle_s(argv, {}, 2400), 1800.0)
        self.assertEqual(_resolve_startup_idle_s(argv, {}, 900), 900.0)
        self.assertEqual(_resolve_startup_idle_s(argv, {}, 300), 300.0)
        self.assertEqual(_resolve_startup_idle_s(argv, {}, 120), 120.0)
        self.assertEqual(_resolve_startup_idle_s(argv, {}, 60), 60.0)

    def test_resolve_startup_idle_explicit_preset_override_wins(self) -> None:
        stream_argv = ["stream_cli.exe", "--output-format", "stream-json"]
        plain_argv = ["demo_cli", "-p", "--strict-mcp-config"]
        self.assertEqual(
            _resolve_startup_idle_s(stream_argv, {"startup_idle_s": 250}, 7200),
            250.0,
        )
        self.assertEqual(
            _resolve_startup_idle_s(plain_argv, {"startup_idle_s": 45.5}, 7200),
            45.5,
        )

    def test_dispatch_task_wires_startup_idle_s_into_stream_monitor(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            _init_git_repo(repo)
            data_dir = base / "data"
            data_dir.mkdir()

            presets = {
                "plain_cli": {
                    "exe": sys.executable,
                    "args": ["-p"],
                    "prompt_mode": "stdin",
                    "timeout_s": 7200,
                },
                "stream_cli": {
                    "exe": sys.executable,
                    "args": ["-p", "--output-format", "stream-json"],
                    "prompt_mode": "stdin",
                    "timeout_s": 7200,
                },
                "short_plain": {
                    "exe": sys.executable,
                    "args": ["-p"],
                    "prompt_mode": "stdin",
                    "timeout_s": 90,
                },
                "override_cli": {
                    "exe": sys.executable,
                    "args": ["-p", "--output-format", "stream-json"],
                    "prompt_mode": "stdin",
                    "timeout_s": 7200,
                    "startup_idle_s": 180.0,
                },
            }

            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=repo.resolve(),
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
            try:
                captured: dict[str, dict] = {}

                def _fake_start_job(**kwargs):
                    captured[kwargs["profile"]] = {
                        "explicit_argv": list(kwargs["explicit_argv"]),
                        "startup_idle_s": kwargs["stream_monitor"]._startup_idle_s,
                    }
                    return None, {"code": "PROJECT_AGENT_BUSY", "error": "mocked"}

                with mock.patch.object(jm, "start_job", side_effect=_fake_start_job):
                    for preset_name in ("plain_cli", "stream_cli", "short_plain", "override_cli"):
                        dispatcher.dispatch_task(
                            project_root=repo,
                            project_name="repo",
                            preset=preset_name,
                            prompt="check startup_idle_s",
                            idempotency_key=f"idem_{preset_name}",
                        )

                self.assertIn("-p", captured["plain_cli"]["explicit_argv"])
                self.assertEqual(captured["plain_cli"]["startup_idle_s"], 1800.0)
                self.assertEqual(captured["stream_cli"]["startup_idle_s"], 120.0)
                self.assertEqual(captured["short_plain"]["startup_idle_s"], 90.0)
                self.assertEqual(captured["override_cli"]["startup_idle_s"], 180.0)
            finally:
                db.close()

    def test_h1_5_cli_probe_timeout_and_env_allowlist_validation(self) -> None:
        """H1-5: test_cli_connectivity 解除 3s 硬压帽（默认 10s、上限 30s），env_allowlist 移除 [:40] 静默截断。"""
        self.assertEqual(cli_presets._PROBE_TIMEOUT_S, 10.0)
        self.assertEqual(cli_presets._MAX_PROBE_TIMEOUT_S, 30.0)

        captured_timeouts: list[float] = []

        class _FakeProc:
            pid = 12345
            returncode = 0

            def communicate(self, timeout=None):
                captured_timeouts.append(float(timeout))
                return ("v1.0.0\n", "")

        with mock.patch.object(cli_presets.subprocess, "Popen", return_value=_FakeProc()):
            res_default = cli_presets.test_cli_connectivity(sys.executable)
            res_15 = cli_presets.test_cli_connectivity(sys.executable, timeout_s=15.0)
            res_60 = cli_presets.test_cli_connectivity(sys.executable, timeout_s=60.0)

        self.assertTrue(res_default["ok"], res_default)
        self.assertTrue(res_15["ok"], res_15)
        self.assertTrue(res_60["ok"], res_60)
        self.assertEqual(captured_timeouts, [10.0, 15.0, 30.0])

        # env_allowlist 超过 40 项完整保留，超过 200 项显式抛 ValueError
        env_60 = [f"CUSTOM_ENV_{i}" for i in range(60)]
        validated = cli_presets.validate_preset_config(
            {"exe": "demo_cli", "args": ["-p"], "env_allowlist": env_60}
        )
        self.assertEqual(len(validated["env_allowlist"]), 60)
        self.assertEqual(validated["env_allowlist"][-1], "CUSTOM_ENV_59")

        env_201 = [f"CUSTOM_ENV_{i}" for i in range(201)]
        with self.assertRaises(ValueError):
            cli_presets.validate_preset_config(
                {"exe": "demo_cli", "args": ["-p"], "env_allowlist": env_201}
            )

        # timeout_s 移除 86400 上限钳制（0 表示不限时，正数保留下限 10）
        v_large = cli_presets.validate_preset_config(
            {"exe": "demo_cli", "args": ["-p"], "timeout_s": 100000}
        )
        self.assertEqual(v_large["timeout_s"], 100000)
        v_zero = cli_presets.validate_preset_config(
            {"exe": "demo_cli", "args": ["-p"], "timeout_s": 0}
        )
        self.assertEqual(v_zero["timeout_s"], 0)
        v_small = cli_presets.validate_preset_config(
            {"exe": "demo_cli", "args": ["-p"], "timeout_s": 5}
        )
        self.assertEqual(v_small["timeout_s"], 10)


if __name__ == "__main__":
    unittest.main()
