"""Wave 0 / Wave 1 优化项专项回归测试（W0-1 / W1-2 / W1-4）。

覆盖范围：
1. W1-4：autostart_launcher.py、launch-v3.ps1 的
   projects.json 解析规则完全对齐（Rust Native Host 覆盖见 test_wave3_native_host_rust.py）：
   - active 指向无效目录时回落到首个有效目录；
   - 全部目录均无效时报错退出，不静默返回无效路径；
   - active 指向有效目录时优先选中 active。
2. W1-2：verify_all.py 的 --channel a|b / --no-register / --base 参数解析、
   resolve_endpoints URL 构造、可复用 verify 客户端查找，以及通道 B 离线 mock 流程。
3. W0-1：check.ps1 及启动脚本的 PowerShell 5.1 AST 语法检查与隔离临时目录双 Crate 新鲜度逻辑验证
   （不在真实仓库做 mtime 断言）。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import folder_picker
import verify_all


class TestW14ProjectsJsonAlignment(unittest.TestCase):
    """W1-4：交互和自启入口的 projects.json 解析规则完全对齐。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.tmp_root = Path(self._tmp.name)
        self.valid_dir_1 = self.tmp_root / "valid_proj_1"
        self.valid_dir_2 = self.tmp_root / "valid_proj_2"
        self.valid_dir_1.mkdir()
        self.valid_dir_2.mkdir()
        self.missing_active = self.tmp_root / "missing_active_dir"
        self.missing_first = self.tmp_root / "missing_first_dir"
        self.missing_default = self.tmp_root / "missing_default_dir"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_projects(self, payload: dict) -> Path:
        pj = self.tmp_root / "projects.json"
        pj.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return pj

    def test_invalid_active_falls_back_to_first_valid_project_across_all_entrypoints(self) -> None:
        pj = self._write_projects(
            {
                "default": str(self.missing_default),
                "active": "broken_active",
                "projects": {
                    "broken_first": str(self.missing_first),
                    "broken_active": str(self.missing_active),
                    "good_proj": str(self.valid_dir_1),
                    "good_proj_2": str(self.valid_dir_2),
                },
            }
        )
        expected = str(self.valid_dir_1)

        with (
            mock.patch.dict(os.environ, {"GATEWAY_PROJECT_DIR": ""}, clear=False),
        ):
            auto_dir = str(folder_picker.resolve_project(pj))
        self.assertEqual(auto_dir, expected)

    def test_valid_active_preferred_over_earlier_valid_project(self) -> None:
        pj = self._write_projects(
            {
                "default": str(self.missing_default),
                "active": "second_good",
                "projects": {
                    "first_good": str(self.valid_dir_1),
                    "second_good": str(self.valid_dir_2),
                },
            }
        )
        expected = str(self.valid_dir_2)

        with (
            mock.patch.dict(os.environ, {"GATEWAY_PROJECT_DIR": ""}, clear=False),
        ):
            self.assertEqual(str(folder_picker.resolve_project(pj)), expected)

    def test_all_invalid_projects_fail_cleanly_across_all_entrypoints(self) -> None:
        pj = self._write_projects(
            {
                "default": str(self.missing_default),
                "active": "broken_active",
                "projects": {
                    "broken_first": str(self.missing_first),
                    "broken_active": str(self.missing_active),
                },
            }
        )

        with (
            mock.patch.dict(os.environ, {"GATEWAY_PROJECT_DIR": ""}, clear=False),
        ):
            with self.assertRaises(ValueError):
                folder_picker.resolve_project(pj)

    def test_interactive_and_autostart_share_project_selection(self):
        script = (ROOT / "launch-v3.ps1").read_text("utf-8-sig")
        self.assertIn("autostart_launcher.py", script)
        self.assertIn("--project-dir", script)
        self.assertNotIn("projects.json", script)


class TestW12VerifyAllDualChannel(unittest.TestCase):
    """W1-2：verify_all.py 参数解析、双通道 URL 构造与通道 B mock 流程。"""

    def test_parse_args_defaults_and_flags(self) -> None:
        default_args = verify_all.parse_args([])
        self.assertEqual(default_args.channel, "a")
        self.assertFalse(default_args.no_register)
        self.assertFalse(default_args.with_dispatch)
        self.assertIsNone(default_args.base)

        b_args = verify_all.parse_args(
            ["--channel", "b", "--no-register", "--base", "http://127.0.0.1:8787"]
        )
        self.assertEqual(b_args.channel, "b")
        self.assertTrue(b_args.no_register)
        self.assertEqual(b_args.base, "http://127.0.0.1:8787")

    def test_resolve_endpoints_channel_a_and_b(self) -> None:
        self.assertEqual(
            verify_all.resolve_endpoints("http://127.0.0.1:8787/", "a"),
            ("http://127.0.0.1:8787", "http://127.0.0.1:8787"),
        )
        self.assertEqual(
            verify_all.resolve_endpoints("http://127.0.0.1:8787/", "b"),
            ("http://127.0.0.1:8787", "http://127.0.0.1:8787/gpt"),
        )
        self.assertEqual(
            verify_all.resolve_endpoints("http://127.0.0.1:8787/gpt/", "b"),
            ("http://127.0.0.1:8787", "http://127.0.0.1:8787/gpt"),
        )

    def test_find_reusable_verify_client_from_clients_json(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td)
            (root / "data").mkdir()
            (root / "data" / "clients.json").write_text(
                json.dumps(
                    {
                        "cid-existing-verify": {
                            "client_id": "cid-existing-verify",
                            "client_name": "verify",
                            "redirect_uris": [verify_all.REDIRECT],
                        }
                    }
                ),
                encoding="utf-8",
            )
            found = verify_all._find_reusable_verify_client(root, "b")
            self.assertEqual(found, "cid-existing-verify")

    def test_verify_state_precedence_and_source_fallback(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"LOCALAPPDATA": td}):
            os.environ.pop("GW_STATE_DIR", None)
            self.assertEqual(verify_all.resolve_state_dir(None), verify_all.ROOT)
            installed = Path(td) / "GeminiGateway/state"
            (installed / "data").mkdir(parents=True)
            (installed / "data/credentials.json").write_text("{}")
            self.assertEqual(verify_all.resolve_state_dir(None), installed)
            os.environ["GW_STATE_DIR"] = str(Path(td) / "env")
            self.assertEqual(verify_all.resolve_state_dir(None), Path(td) / "env")
            self.assertEqual(verify_all.resolve_state_dir(Path(td)), Path(td))

    def test_dual_port_no_register_in_process(self):
        from config import GatewayConfig
        from gateway_host import build_v3_host_app
        from starlette.testclient import TestClient

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "project").mkdir()
            (root / "data").mkdir()
            (root / "data/credentials.json").write_text(json.dumps({"login_password": "fixture"}))

            def config(data, suffix):
                return GatewayConfig(project_root=root / "project", data_dir=root / data,
                                     public_base_url="https://demo.example" + suffix,
                                     admin_port=8788, login_password="fixture")

            for channel in ("a", "b"):
                host = build_v3_host_app(config("data", ""), config("data-gpt", "/gpt"),
                                         projects_file=root / "projects.json")
                public = TestClient(host, base_url="https://demo.example", follow_redirects=False)
                admin = TestClient(host.state.admin_app, base_url="http://127.0.0.1:8788",
                                   client=("127.0.0.1", 5050), follow_redirects=False)
                with self.subTest(channel=channel), mock.patch.dict(os.environ, {"GATEWAY_LOGIN_PASSWORD": ""}), \
                        mock.patch.object(verify_all.httpx, "Client", side_effect=[public, admin]), \
                        mock.patch("httpx.HTTPTransport.handle_request", side_effect=AssertionError("network")):
                    rc = verify_all.main(["--channel", channel, "--no-register", "--state-dir", td,
                                          "--base", "https://demo.example"])
                    self.assertEqual(rc, 2)
                    self.assertIn("gw_auth", public.cookies)
                    self.assertNotIn("gw_auth", admin.cookies)
                    self.assertIn("gw_admin_session", admin.cookies)
                    self.assertNotIn("gw_admin_session", public.cookies)


class TestW01CheckPs1SyntaxAndFreshnessLogic(unittest.TestCase):
    """W0-1：check.ps1 语法与隔离目录新鲜度检查行为验证（不触碰真实仓库 mtime）。"""

    def _assert_ps_scripts_parse(self, targets: list[str]) -> None:
        ps_exe = shutil.which("powershell") or shutil.which("pwsh")
        if not ps_exe:
            self.skipTest("未找到 powershell/pwsh 可执行文件")
        for rel in targets:
            path = str(ROOT / rel).replace("'", "''")
            cmd = (
                f"$t=$null; $e=$null; $c=[System.IO.File]::ReadAllText('{path}',[System.Text.Encoding]::UTF8); "
                f"[void][System.Management.Automation.Language.Parser]::ParseInput($c,'{path}',[ref]$t,[ref]$e); "
                "if ($e -and $e.Count -gt 0) { $e | ForEach-Object { [Console]::Error.WriteLine($_.Message) }; exit 1 }"
            )
            proc = subprocess.run(
                [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, f"{rel} PowerShell AST 校验失败: {proc.stderr}")

    def test_public_ps_scripts_parse_cleanly_in_powershell(self) -> None:
        self._assert_ps_scripts_parse(["setup.ps1", "launch-v3.ps1", "autostart.ps1"])

    def test_private_ps_scripts_parse_cleanly_in_powershell(self) -> None:
        targets = ["check.ps1", "switch.ps1"]
        missing_private = [rel for rel in targets if not (ROOT / rel).is_file()]
        if missing_private:
            self.skipTest(f"{', '.join(missing_private)} not included in the public export")
        self._assert_ps_scripts_parse(targets)

    def test_gw_core_freshness_block_in_isolated_temp_dir(self) -> None:
        ps_exe = shutil.which("powershell") or shutil.which("pwsh")
        if not ps_exe:
            self.skipTest("未找到 powershell/pwsh 可执行文件")
        check_path = ROOT / "check.ps1"
        if not check_path.is_file():
            self.skipTest("check.ps1 is not included in the public export")
        check_text = check_path.read_text(encoding="utf-8")
        start = check_text.find('Write-Host "=== [0/4] gw_core Binary Freshness ==="')
        end = check_text.find('Write-Host "=== [1/4] Python Offline Unit Tests ==="')
        self.assertGreaterEqual(start, 0)
        self.assertGreater(end, start)
        block = check_text[start:end]
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            troot = Path(td)
            # Substitute only the interpreter in this temporary harness. The
            # checker is independently exercised against real and stub modules.
            block = block.replace(r'Join-Path $Root ".venv\Scripts\python.exe"',
                                  "'" + sys.executable.replace("'", "''") + "'")
            validator = troot / "native_build.py"
            validator.write_text("raise SystemExit(1)", encoding="utf-8")
            harness = (
                f"$Root = '{str(troot).replace(chr(39), chr(39) * 2)}'\n"
                "$Failures = New-Object System.Collections.Generic.List[string]\n"
                f"{block}\n"
                "Write-Output ('FAIL_COUNT=' + $Failures.Count)\n"
            )
            env_clean = dict(os.environ)
            env_clean.pop("GW_ALLOW_NATIVE_SKIP", None)

            def run_gate(**extra):
                return subprocess.run(
                    [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", harness],
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    env={**env_clean, **extra}, timeout=20, check=True,
                ).stdout

            stale = run_gate(GATEWAY_SKIP_GW_CORE_FRESHNESS="1")
            self.assertIn("FAIL_COUNT=1", stale)
            self.assertIn("build_gw_core.ps1", stale)
            skipped = run_gate(GW_ALLOW_NATIVE_SKIP="1")
            self.assertIn("FAIL_COUNT=1", skipped)
            self.assertIn("NOT RELEASE-READY", skipped)
            validator.write_text("raise SystemExit(0)", encoding="utf-8")
            fresh = run_gate()
            self.assertIn("FAIL_COUNT=0", fresh)
            self.assertIn("[PASS]", fresh)

            # 4) native-host/gw_host.exe 新鲜度检查（对称于 gw_core）
            host_src_dir = troot / "native-host" / "gw_host_rs" / "src"
            host_src_dir.mkdir(parents=True)
            host_rs = host_src_dir / "main.rs"
            host_exe = troot / "native-host" / "gw_host.exe"
            host_rs.write_text("fn main() {}", encoding="utf-8")
            host_exe.write_bytes(b"MZ")
            os.utime(host_exe, (1_700_000_000, 1_700_000_000))
            os.utime(host_rs, (1_700_003_600, 1_700_003_600))
            p_host_stale = subprocess.run(
                [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", harness],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env_clean,
                timeout=20,
            )
            self.assertEqual(p_host_stale.returncode, 0, p_host_stale.stderr)
            self.assertIn("FAIL_COUNT=1", p_host_stale.stdout)
            self.assertIn("rebuild.ps1", p_host_stale.stdout)

            os.utime(host_exe, (1_700_007_200, 1_700_007_200))
            p_host_fresh = subprocess.run(
                [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", harness],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env_clean,
                timeout=20,
            )
            self.assertEqual(p_host_fresh.returncode, 0, p_host_fresh.stderr)
            self.assertIn("FAIL_COUNT=0", p_host_fresh.stdout)
            self.assertIn("native-host/gw_host.exe is up to date", p_host_fresh.stdout)


if __name__ == "__main__":
    unittest.main()
