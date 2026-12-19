"""Phase 1A-B 单元测试：Windows 白名单 .exe 去壳快路径与 verify_profiles 结构化 argv 支持。"""
from __future__ import annotations

import asyncio
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

GATEWAY_DIR = Path(__file__).resolve().parent.parent
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import exec_runner
import jobs as jobs_mod
import verify_runner
from jobs import JobManager
from win_job import close_job_handle, spawn_in_job_object


class TestPhase1AParseAndFeatureFlag(unittest.TestCase):
    def test_is_direct_argv_enabled_default_and_toggles(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GW_ENABLE_DIRECT_ARGV", None)
            self.assertTrue(exec_runner.is_direct_argv_enabled())

        for truthy in ("1", "true", "TRUE", "yes", "on"):
            with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": truthy}):
                self.assertTrue(exec_runner.is_direct_argv_enabled(), f"expected True for {truthy!r}")

        for falsy in ("0", "false", "FALSE", "no", "NO", "off", " OFF "):
            with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": falsy}):
                self.assertFalse(exec_runner.is_direct_argv_enabled(), f"expected False for {falsy!r}")

    def test_parse_windows_argv_preserves_backslashes_and_quotes(self) -> None:
        cmd = r'.\.venv\Scripts\python.exe -c "print(1)"'
        parsed = exec_runner.parse_windows_argv(cmd)
        self.assertEqual(parsed, [r".\.venv\Scripts\python.exe", "-c", "print(1)"])

        quoted_exe = r'"C:\example\Program Files\Python\python.exe" -m unittest -v "tests\test_a.py"'
        parsed_quoted = exec_runner.parse_windows_argv(quoted_exe)
        self.assertEqual(
            parsed_quoted,
            [r"C:\example\Program Files\Python\python.exe", "-m", "unittest", "-v", r"tests\test_a.py"],
        )

        self.assertIsNone(exec_runner.parse_windows_argv(""))
        self.assertIsNone(exec_runner.parse_windows_argv("   \t  "))


class TestPhase1ADirectExeFastPath(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gw_p1a_")
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_real_exe_hits_direct_exe_and_matches_pwsh_utf8_and_exit_code(self) -> None:
        py_exe = sys.executable
        self.assertTrue(Path(py_exe).is_file())
        if os.name == "nt":
            self.assertEqual(Path(py_exe).suffix.lower(), ".exe")

        script_file = self.tmp_dir / "emit_utf8.py"
        script_file.write_text(
            "import sys\nprint('中文输出_OK_你好')\nsys.exit(7)\n",
            encoding="utf-8",
        )
        # 避免命令行出现分号等 shell 元字符，同时兼容 pwsh 直接执行无空格路径
        cmd = f"{py_exe} emit_utf8.py"

        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "1"}):
            argv_direct, mode_direct = exec_runner.build_direct_or_shell_argv(
                cmd, cwd=self.tmp_dir
            )
        self.assertEqual(mode_direct, "direct_exe")
        self.assertEqual(
            os.path.normcase(argv_direct[0]),
            os.path.normcase(os.path.abspath(py_exe)),
        )
        self.assertEqual(argv_direct[1:], ["emit_utf8.py"])

        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "1"}):
            argv_d, _ = exec_runner.build_direct_or_shell_argv(cmd, cwd=self.tmp_dir)
            p_direct, h_direct = spawn_in_job_object(
                argv_d, cwd=self.tmp_dir, env=exec_runner.build_exec_env()
            )
            raw_direct = p_direct.stdout.read() if p_direct.stdout is not None else b""
            rc_direct = p_direct.wait(timeout=20)
            p_direct.close()
            close_job_handle(h_direct)

        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "0"}):
            argv_s, _ = exec_runner.build_direct_or_shell_argv(cmd, cwd=self.tmp_dir)
            p_shell, h_shell = spawn_in_job_object(
                argv_s, cwd=self.tmp_dir, env=exec_runner.build_exec_env()
            )
            raw_shell = p_shell.stdout.read() if p_shell.stdout is not None else b""
            rc_shell = p_shell.wait(timeout=20)
            p_shell.close()
            close_job_handle(h_shell)

        out_direct = exec_runner.decode_and_normalize_log(
            raw_direct, is_stream_start=True
        ).strip()
        out_shell = exec_runner.decode_and_normalize_log(
            raw_shell, is_stream_start=True
        ).strip()

        self.assertEqual(rc_direct, 7)
        self.assertEqual(rc_shell, 7)
        self.assertEqual(out_direct, "中文输出_OK_你好")
        self.assertEqual(out_direct, out_shell)

    def test_relative_exe_path_resolved_against_cwd(self) -> None:
        venv_py = GATEWAY_DIR / ".venv" / "Scripts" / "python.exe"
        if not venv_py.is_file():
            self.skipTest("gateway .venv python.exe not present")

        cmd = r'.\.venv\Scripts\python.exe -c "print(42)"'
        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "1"}):
            argv, mode = exec_runner.build_direct_or_shell_argv(cmd, cwd=GATEWAY_DIR)
        self.assertEqual(mode, "direct_exe")
        self.assertEqual(
            os.path.normcase(argv[0]),
            os.path.normcase(os.path.abspath(venv_py)),
        )
        self.assertEqual(argv[1:], ["-c", "print(42)"])

    def test_non_exe_scripts_cmdlets_and_shell_metachars_fallback_to_shell(self) -> None:
        for name in ("run.ps1", "run.bat", "run.cmd", "run.vbs", "run.msc"):
            (self.tmp_dir / name).write_text("echo hi\n", encoding="utf-8")

        py_exe = sys.executable
        fallback_cases = [
            r".\run.ps1 -Flag 1",
            r".\run.bat arg1",
            r".\run.cmd arg1",
            r".\run.vbs",
            r".\run.msc",
            "Get-ChildItem",
            "Get-Content foo.txt",
            f'"{py_exe}" -c "print(1)" | findstr 1',
            f'"{py_exe}" -c "print(1)" && echo ok',
            f'"{py_exe}" -c "print(1)"; echo ok',
            f'"{py_exe}" -c "print(1)" > out.txt',
            f'"{py_exe}" -c "print(1)" < in.txt',
            f'"{py_exe}" -c "print($env:PATH)"',
            f'"{py_exe}" -c "print(%PATH%)"',
            f'"{py_exe}" -c "print(`n)"',
            f'"{py_exe}" -c "print(1)"\necho second',
        ]

        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "1"}):
            for cmd in fallback_cases:
                argv, mode = exec_runner.build_direct_or_shell_argv(
                    cmd, cwd=self.tmp_dir
                )
                self.assertEqual(mode, "shell", f"should fallback to shell for: {cmd!r}")
                self.assertEqual(argv, exec_runner.build_shell_argv(cmd))

            # explicit_argv pointing to .bat / .ps1 must also fallback to shell
            for script_name in (r".\run.bat", r".\run.cmd", r".\run.ps1"):
                argv, mode = exec_runner.build_direct_or_shell_argv(
                    script_name,
                    cwd=self.tmp_dir,
                    explicit_argv=[script_name, "arg1"],
                )
                self.assertEqual(mode, "shell", f"explicit_argv {script_name!r} must fallback")

    def test_single_quote_and_tilde_force_shell_fallback(self) -> None:
        py_exe = sys.executable
        quote_cases = [
            f'"{py_exe}" -c \'print(1)\'',
            "python.exe -c 'print(1)'",
            "rg 'foo bar' README.md",
            f'"{py_exe}" -c "print(1)" ~',
        ]
        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "1"}):
            for cmd in quote_cases:
                argv, mode = exec_runner.build_direct_or_shell_argv(
                    cmd, cwd=self.tmp_dir
                )
                self.assertEqual(mode, "shell", f"should fallback to shell for: {cmd!r}")
                self.assertEqual(argv, exec_runner.build_shell_argv(cmd))

    def test_feature_flag_disabled_forces_shell_even_for_real_exe(self) -> None:
        py_exe = sys.executable
        cmd = f'"{py_exe}" -c "print(1)"'
        explicit = [py_exe, "-c", "print(1)"]
        # T5 修复后 Windows 回退走 PowerShell 单引号字面转义（& '...'），与 _format_fallback_argv 保持一致
        expected_fallback = exec_runner._format_fallback_argv(explicit)

        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "0"}):
            argv1, mode1 = exec_runner.build_direct_or_shell_argv(cmd, cwd=self.tmp_dir)
            self.assertEqual(mode1, "shell")
            self.assertEqual(argv1, exec_runner.build_shell_argv(cmd))

            argv2, mode2 = exec_runner.build_direct_or_shell_argv(
                cmd,
                cwd=self.tmp_dir,
                explicit_argv=explicit,
            )
            self.assertEqual(mode2, "shell")
            self.assertEqual(argv2, exec_runner.build_shell_argv(expected_fallback))

    def test_explicit_argv_fallback_uses_argv_instead_of_display_command(self) -> None:
        py_exe = sys.executable
        script_file = self.tmp_dir / "emit_from_argv.py"
        script_file.write_text("print('FROM_EXPLICIT_ARGV')\n", encoding="utf-8")
        explicit = [py_exe, str(script_file)]
        # T5 修复后 Windows 回退走 PowerShell 单引号字面转义（& '...'），与 _format_fallback_argv 保持一致
        expected_fallback = exec_runner._format_fallback_argv(explicit)

        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "0"}):
            argv, mode = exec_runner.build_direct_or_shell_argv(
                "display only",
                cwd=self.tmp_dir,
                explicit_argv=explicit,
            )
            self.assertEqual(mode, "shell")
            self.assertEqual(argv, exec_runner.build_shell_argv(expected_fallback))
            self.assertNotIn("display only", " ".join(argv))

            # 实际执行验证：确由 explicit_argv 构造的命令运行，而非执行 "display only"
            proc, job_handle = spawn_in_job_object(
                argv, cwd=self.tmp_dir, env=exec_runner.build_exec_env()
            )
            raw_out = proc.stdout.read() if proc.stdout is not None else b""
            rc = proc.wait(timeout=20)
            proc.close()
            close_job_handle(job_handle)
            self.assertEqual(rc, 0)
            out = exec_runner.decode_and_normalize_log(
                raw_out, is_stream_start=True
            ).strip()
            self.assertEqual(out, "FROM_EXPLICIT_ARGV")

        # 非 .exe 脚本经 explicit_argv 回退时也必须使用 explicit_argv 而非展示文案
        bat_file = self.tmp_dir / "run.bat"
        bat_file.write_text("@echo off\r\necho hi\r\n", encoding="utf-8")
        bat_argv = [r".\run.bat", "arg1"]
        expected_bat_fallback = exec_runner._format_fallback_argv(bat_argv)
        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "1"}):
            argv3, mode3 = exec_runner.build_direct_or_shell_argv(
                "display only",
                cwd=self.tmp_dir,
                explicit_argv=bat_argv,
            )
            self.assertEqual(mode3, "shell")
            self.assertEqual(argv3, exec_runner.build_shell_argv(expected_bat_fallback))
            self.assertNotIn("display only", " ".join(argv3))


class TestPhase1AVerifyProfilesStructuredArgv(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gw_p1a_verify_")
        base = Path(self._tmp.name)
        self.data_dir = base / "data"
        self.project_root = base / "proj"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.project_root.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_profiles(self, profiles_for_project: dict) -> None:
        norm_key = os.path.normcase(os.path.realpath(str(self.project_root)))
        path = self.data_dir / "verify_profiles.json"
        path.write_text(
            json.dumps({norm_key: profiles_for_project}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def test_damaged_profiles_are_not_overwritten(self):
        path = self.data_dir / "verify_profiles.json"
        for raw in (b"\xff", b"{", b"[]", b'{"root": 2}', b'{"root":{"bad":{"argv":[]}}}',
                    b'{"root":{"a":"x","a":"y"}}'):
            with self.subTest(raw=raw):
                path.write_bytes(raw)
                self.assertTrue(verify_runner.add_project_profile(self.data_dir, self.project_root, "new", "echo ok"))
                self.assertEqual(path.read_bytes(), raw)
        self._write_profiles({"ok": "echo ok", "bad": 2})
        raw = path.read_bytes()
        self.assertTrue(verify_runner.remove_project_profile(self.data_dir, self.project_root, "ok"))
        self.assertEqual(path.read_bytes(), raw)

    def test_dual_compat_command_and_structured_argv(self) -> None:
        py_exe = sys.executable
        self._write_profiles(
            {
                "legacy_str": f'"{py_exe}" -c "print(1)"',
                "dict_cmd_only": {"command": f'"{py_exe}" -c "print(2)"'},
                "dict_argv_only": {
                    "argv": [py_exe, "-c", "print('结构化ARGV_中文')"],
                },
                "dict_both": {
                    "command": "custom display cmd",
                    "argv": [py_exe, "-c", "print('both_ok')"],
                },
                "bad_empty_argv": {"argv": []},
                "bad_type_argv": {"argv": [py_exe, 123]},
                "blocked_git": {"argv": ["git", "reset", "--hard"]},
            }
        )

        # load_verify_profiles skips invalid entries and parses valid ones
        loaded = verify_runner.load_verify_profiles(self.data_dir, self.project_root)
        self.assertIn("legacy_str", loaded)
        self.assertIsNone(loaded["legacy_str"]["argv"])
        self.assertIn("dict_cmd_only", loaded)
        self.assertIsNone(loaded["dict_cmd_only"]["argv"])
        self.assertIn("dict_argv_only", loaded)
        self.assertEqual(
            loaded["dict_argv_only"]["argv"],
            [py_exe, "-c", "print('结构化ARGV_中文')"],
        )
        self.assertTrue(loaded["dict_argv_only"]["command"])
        self.assertEqual(loaded["dict_both"]["command"], "custom display cmd")
        self.assertEqual(loaded["dict_both"]["argv"], [py_exe, "-c", "print('both_ok')"])
        self.assertNotIn("bad_empty_argv", loaded)
        self.assertNotIn("bad_type_argv", loaded)

        # get_project_profiles remains dict[str, str] for backward compatibility
        display_map = verify_runner.get_project_profiles(self.data_dir, self.project_root)
        self.assertIsInstance(display_map["dict_argv_only"], str)
        self.assertEqual(display_map["dict_both"], "custom display cmd")

        # _resolve_verify_command preserves 4-tuple return signature
        chosen, cmd, root, err = verify_runner._resolve_verify_command(
            self.data_dir, self.project_root, "dict_argv_only"
        )
        self.assertIsNone(err)
        self.assertEqual(chosen, "dict_argv_only")
        self.assertEqual(cmd, loaded["dict_argv_only"]["command"])
        self.assertEqual(root, Path(os.path.realpath(self.project_root)))

        # _resolve_verify_spec returns explicit_argv and validates invalid / guarded entries
        c2, d2, argv2, r2, e2 = verify_runner._resolve_verify_spec(
            self.data_dir, self.project_root, "dict_argv_only"
        )
        self.assertIsNone(e2)
        self.assertEqual(c2, "dict_argv_only")
        self.assertEqual(argv2, [py_exe, "-c", "print('结构化ARGV_中文')"])
        self.assertEqual(r2, Path(os.path.realpath(self.project_root)))

        _, _, _, _, bad_err1 = verify_runner._resolve_verify_spec(
            self.data_dir, self.project_root, "bad_empty_argv"
        )
        self.assertIsNotNone(bad_err1)
        self.assertFalse(bad_err1["ok"])

        _, _, _, _, bad_err2 = verify_runner._resolve_verify_spec(
            self.data_dir, self.project_root, "bad_type_argv"
        )
        self.assertIsNotNone(bad_err2)
        self.assertFalse(bad_err2["ok"])

        # End-to-end run_verify_sync with structured argv executes via direct_exe
        with mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "1"}):
            res = verify_runner.run_verify_sync(
                self.data_dir, self.project_root, "dict_argv_only"
            )
        self.assertTrue(res["ok"], f"run_verify_sync failed: {res}")
        self.assertEqual(res["exit_code"], 0)
        self.assertIn("结构化ARGV_中文", res["output"])

    def test_run_verify_with_jobs_single_parse_structured_explicit_argv(self) -> None:
        py_exe = sys.executable
        self._write_profiles(
            {
                "dict_both": {
                    "command": "display only custom label",
                    "argv": [py_exe, "-c", "print('VERIFY_JOBS_ARGV_OK')"],
                },
            }
        )
        jm = JobManager(self.data_dir)
        orig_resolve_spec = verify_runner._resolve_verify_spec
        orig_build_argv = exec_runner.build_direct_or_shell_argv

        with (
            mock.patch.dict(os.environ, {"GW_ENABLE_DIRECT_ARGV": "1"}),
            mock.patch.object(
                verify_runner,
                "load_verify_profiles",
                side_effect=AssertionError("run_verify_with_jobs must not re-read profiles"),
            ),
            mock.patch.object(
                verify_runner,
                "_resolve_verify_spec",
                wraps=orig_resolve_spec,
            ) as spy_resolve_spec,
            mock.patch.object(
                jobs_mod,
                "build_direct_or_shell_argv",
                wraps=orig_build_argv,
            ) as spy_jobs_build,
            mock.patch.object(
                exec_runner,
                "build_direct_or_shell_argv",
                side_effect=AssertionError("spawn_in_job_object must reuse resolved_argv"),
            ),
        ):
            res = asyncio.run(
                verify_runner.run_verify_with_jobs(
                    jm,
                    self.data_dir,
                    self.project_root,
                    profile="dict_both",
                )
            )

        self.assertTrue(res["ok"], f"run_verify_with_jobs failed: {res}")
        self.assertEqual(res["exit_code"], 0)
        self.assertIn("VERIFY_JOBS_ARGV_OK", res["output"])
        self.assertEqual(spy_resolve_spec.call_count, 1)
        self.assertEqual(spy_jobs_build.call_count, 1)

        meta, _, _ = jm._load_meta(res["job_id"])
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["exec_mode"], "direct_exe")


if __name__ == "__main__":
    unittest.main()
