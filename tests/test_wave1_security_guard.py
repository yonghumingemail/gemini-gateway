# === FILE: tests/test_wave1_security_guard.py ===
"""Wave 1 W1-A 定向单测：沙箱路径保护、脱敏盲区修复与执行安全门禁。"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import exec_guard
import exec_runner
import path_guard
import redact


class TestWave1PathAndExecProtection(unittest.TestCase):
    """[P1-1] 网关敏感路径（runtime / data-* / review_bridge.token / config.local.json）保护。"""

    def test_is_protected_gateway_dir_pure_path_no_realpath(self) -> None:
        gw = path_guard._GATEWAY_ROOT
        with (
            mock.patch.object(path_guard.os.path, "realpath", side_effect=AssertionError("不应调用 realpath")),
            mock.patch.object(Path, "resolve", side_effect=AssertionError("不应调用 resolve")),
        ):
            self.assertTrue(path_guard.is_protected_gateway_dir(gw / "data"))
            self.assertTrue(path_guard.is_protected_gateway_dir(str(gw / "data-custom" / "x")))
            self.assertTrue(path_guard.is_protected_gateway_dir(gw / "runtime" / "review_bridge.token"))
            self.assertTrue(path_guard.is_protected_gateway_dir(str(gw / "runtime")))
            self.assertFalse(path_guard.is_protected_gateway_dir(gw))
            self.assertFalse(path_guard.is_protected_gateway_dir(gw / "data_public" / "x"))
            self.assertFalse(path_guard.is_protected_gateway_dir(gw / "tests" / "a.py"))

    def test_sensitive_read_and_write_blocked_for_runtime_config_and_data_custom(self) -> None:
        gw = path_guard._GATEWAY_ROOT
        # 1) 读/遍历拦截
        with mock.patch.object(path_guard.os.path, "realpath", side_effect=AssertionError("不应调用 realpath")):
            self.assertTrue(path_guard.is_sensitive_walk_path(gw / "runtime" / "review_bridge.token"))
            self.assertTrue(path_guard.is_sensitive_walk_path(gw / "config.local.json"))
            self.assertTrue(path_guard.is_sensitive_walk_path(gw / "data-custom" / "x"))

        self.assertTrue(path_guard.is_sensitive_path(gw, gw / "runtime" / "review_bridge.token"))
        self.assertTrue(path_guard.is_sensitive_path(gw, gw / "config.local.json"))
        self.assertTrue(path_guard.is_sensitive_path(gw, gw / "data-custom" / "x"))

        # 外部项目中的 review_bridge.token 同样受文件名黑名单保护；但外部普通 config.local.json 与 data-custom 不误伤
        with tempfile.TemporaryDirectory() as td:
            ext = Path(td)
            self.assertTrue(path_guard.is_sensitive_path(ext, ext / "review_bridge.token"))
            self.assertFalse(path_guard.is_sensitive_path(ext, ext / "config.local.json"))
            self.assertFalse(path_guard.is_sensitive_path(ext, ext / "data-custom" / "x"))

        # 2) 写路径拦截
        for rel in ("runtime/review_bridge.token", "config.local.json", "data-custom/x"):
            with self.assertRaises(path_guard.PathEscapeError, msg=f"应拦截写入 {rel}"):
                path_guard.resolve_writable_path(gw, rel)

    def test_exec_guard_blocks_protected_gateway_dirs(self) -> None:
        gw = path_guard._GATEWAY_ROOT
        # 即使目录尚未在磁盘存在，is_protected_gateway_dir 也会拦截；用临时网关根验证真实目录场景
        with tempfile.TemporaryDirectory() as td:
            fake_gw = Path(os.path.realpath(td))
            (fake_gw / "runtime").mkdir()
            (fake_gw / "data-custom").mkdir()
            (fake_gw / "safe_dir").mkdir()
            with (
                mock.patch.object(path_guard, "_GATEWAY_ROOT", fake_gw),
                mock.patch.object(
                    path_guard,
                    "_PROTECTED_GATEWAY_DIRS",
                    (fake_gw / "data", fake_gw / "data-gpt", fake_gw / "runtime"),
                ),
            ):
                with self.assertRaises(path_guard.PathEscapeError):
                    exec_guard.resolve_exec_cwd(fake_gw, "runtime")
                with self.assertRaises(path_guard.PathEscapeError):
                    exec_guard.resolve_exec_cwd(fake_gw, "data-custom")
                self.assertEqual(exec_guard.resolve_exec_cwd(fake_gw, "safe_dir"), fake_gw / "safe_dir")
        # 确保旧常量导入未破坏
        self.assertTrue(hasattr(exec_guard, "_PROTECTED_GATEWAY_DIRS"))
        self.assertIn(gw / "runtime", path_guard._PROTECTED_GATEWAY_DIRS)

    def test_check_accident_guard_cmd_clause_length_and_env_comspec(self) -> None:
        long_payload = "x" * 9000
        # $env:ComSpec 分句超 8000 字符被拒
        err_comspec = exec_guard.check_accident_guard(f'$env:ComSpec /c echo "{long_payload}"')
        self.assertIsNotNone(err_comspec)
        self.assertIn("8000", err_comspec or "")

        # 前序非 cmd 分句超 8000（但整串 <= 32000）+ 短 cmd 分句不被误拒
        err_mixed = exec_guard.check_accident_guard(
            f'python -c "{long_payload}"; cmd /c echo ok'
        )
        self.assertIsNone(err_mixed)


class TestWave1RedactionAndEnvSanitization(unittest.TestCase):
    """[P1-4] 脱敏盲区与子进程环境变量剥离。"""

    def test_redact_github_tokens_all_prefixes(self) -> None:
        for prefix in ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"):
            tok = f"{prefix}AbCdEf1234567890"
            out = redact.redact_secrets(f"token is {tok} ok")
            self.assertNotIn(tok, out)
            self.assertIn("[REDACTED]", out)

    def test_redact_json_and_camel_case_secrets(self) -> None:
        sample = (
            '{"api_key": "sk_live_999999", "apiKey": "myCamelSecret123", '
            '"clientSecret":"cs_secret_val", "accessToken": "tok_abcd_1234"}'
        )
        out = redact.redact_secrets(sample)
        for leaked in ("sk_live_999999", "myCamelSecret123", "cs_secret_val", "tok_abcd_1234"):
            self.assertNotIn(leaked, out, f"未脱敏: {leaked} -> {out}")
        self.assertIn('"api_key": "[REDACTED]"', out)
        self.assertIn('"apiKey": "[REDACTED]"', out)
        self.assertIn('"clientSecret":"[REDACTED]"', out)
        self.assertIn('"accessToken": "[REDACTED]"', out)

    def test_redact_orphan_end_private_key(self) -> None:
        text = "tail line\n-----END RSA PRIVATE KEY-----\nnext"
        out = redact.redact_secrets(text)
        self.assertNotIn("END RSA PRIVATE KEY", out)
        self.assertIn("[REDACTED_PRIVATE_KEY]", out)

    def test_redact_basic_auth_without_false_positive(self) -> None:
        auth_line = "Authorization: Basic dXNlcjpwYXNzd29yZA=="
        out = redact.redact_secrets(auth_line)
        self.assertEqual(out, "Authorization: Basic [REDACTED]")

        safe_text = "Basic configuration for server setup"
        self.assertEqual(redact.redact_secrets(safe_text), safe_text)


class TestWave1ExecGuardAndRunnerFixes(unittest.TestCase):
    """[P2-1] & [P2-2] 沙箱 cwd 收口、git 全局参数拦截与命令换行拼接。"""

    def test_resolve_exec_cwd_blocks_unc_and_drive_relative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(os.path.realpath(td))
            for bad in (r"\\server\share\dir", "//server/share/dir", "C:foo", "d:sub\\bar"):
                with self.assertRaises(path_guard.PathEscapeError, msg=f"应拦截 {bad}"):
                    exec_guard.resolve_exec_cwd(proj, bad)

    def test_resolve_exec_cwd_absolute_path_checks_links_before_realpath(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(os.path.realpath(td))
            link_sub = proj / "link_sub"
            link_sub.mkdir()
            checked: list[Path] = []

            def _fake_link(p: Path) -> bool:
                checked.append(p)
                return p.name == "link_sub"

            with mock.patch.object(exec_guard, "_is_link_or_junction", side_effect=_fake_link):
                with self.assertRaises(path_guard.PathEscapeError):
                    exec_guard.resolve_exec_cwd(proj, str(link_sub))
            self.assertTrue(any(p.name == "link_sub" for p in checked))

    def test_accident_guard_git_global_opts_and_anchor(self) -> None:
        blocked = [
            # rd /s /q 高危或空目标仍拦截
            "rd /s /q ..",
            "rd /s /q",
        ]
        for cmd in blocked:
            self.assertIsNotNone(exec_guard.check_accident_guard(cmd), f"应拦截: {cmd}")

        allowed = [
            "git commit -m 'x'",
            "git -C /tmp/repo commit -m x",
            'git commit -m "fix; bug"',
            'echo "git push"',
            'rg "shutdown|reboot"',
            'python -c "import os; print(\'git push\')"',
            'echo "a; git reset --hard"',
            "rd /s /q dist",
            "rmdir /s /q __pycache__",
            "git -C sub status",
            "git --git-dir=.git log -n 5",
        ]
        for cmd in allowed:
            self.assertIsNone(exec_guard.check_accident_guard(cmd), f"不应误伤: {cmd}")

    def test_build_shell_argv_uses_newline_separator_on_windows(self) -> None:
        if os.name == "nt":
            argv = exec_runner.build_shell_argv("echo hi # trailing comment")
            self.assertIn("echo hi # trailing comment\nif ($null -ne $LASTEXITCODE)", argv[-1])

    def test_h1_5_accident_guard_tiered_command_length(self) -> None:
        """H1-5: exec_guard 按执行器分级放宽命令长度（直连/PowerShell 32000，cmd 壳 8000）。"""
        # 5000 字符直连命令放行（不再被旧 4000 字符一刀切拒绝）
        direct_5000 = 'python -c "print(\'' + ("a" * 4980) + '\')"'
        self.assertGreater(len(direct_5000), 4990)
        self.assertIsNone(exec_guard.check_accident_guard(direct_5000))

        # 12000 字符 PowerShell 命令放行
        ps_12000 = 'pwsh -Command "Write-Host \'' + ("b" * 11960) + '\'"'
        self.assertGreater(len(ps_12000), 11980)
        self.assertIsNone(exec_guard.check_accident_guard(ps_12000))

        # cmd 壳命令 <= 8000 放行，> 8000 拒绝
        cmd_5000 = "cmd /c echo " + ("c" * 4988)
        self.assertIsNone(exec_guard.check_accident_guard(cmd_5000))
        cmd_8100 = "cmd /c echo " + ("c" * 8090)
        err_cmd = exec_guard.check_accident_guard(cmd_8100)
        self.assertIsNotNone(err_cmd)
        self.assertIn("8000", err_cmd)

        # 直连命令 > 32000 拒绝
        direct_32100 = 'python -c "' + ("d" * 32090) + '"'
        err_direct = exec_guard.check_accident_guard(direct_32100)
        self.assertIsNotNone(err_direct)
        self.assertIn("32000", err_direct)


class TestWave1BSecurityHardening(unittest.TestCase):
    """Wave 1B: 网关配置防越狱、.pub 放行、系统根目录拦截、脱敏补盲与 /admin/api/oauth/* 审计吊销。"""

    def test_gateway_config_jailbreak_and_pub_allowlist(self) -> None:
        gw_root = path_guard._GATEWAY_ROOT
        for rel in ("config.local.json", "projects.json", "native-host/com.gemini_gateway.host.json", "native-host/com.example.gemini_gateway.json"):
            self.assertTrue(path_guard.is_sensitive_walk_path(gw_root / rel), f"应拦截 {rel}")
        for pub in ("id_rsa.pub", "id_ed25519.pub"):
            self.assertFalse(path_guard.is_sensitive_walk_path(Path(pub)), f"应放行 {pub}")
        for priv in ("id_rsa", "id_ed25519", "tls.pem", "private.key"):
            self.assertTrue(path_guard.is_sensitive_walk_path(Path(priv)), f"应拦截 {priv}")

    def test_validate_project_root_blocks_drive_root_and_system_dirs(self) -> None:
        import admin

        with mock.patch.object(Path, "is_dir", return_value=True), mock.patch.object(
            os.path, "realpath", side_effect=lambda p: p
        ):
            for bad in (
                r"C:\\",
                r"C:\Windows",
                r"c:\windows" + r"\System32",
                r"C:\Program Files",
                r"C:\Program Files (x86)",
                r"C:\ProgramData",
                r"C:\Users",
            ):
                err = admin.validate_project_root_path(bad)
                self.assertIsNotNone(err, f"应拦截系统/根目录：{bad}")

            self.assertIsNone(admin.validate_project_root_path(r"C:\Users" + r"\sample\workspace\demo"))

    def test_redact_object_exact_sensitive_keys_only(self) -> None:
        payload = {
            "login_password": "plain_password_val",
            "client_secret": "plain_secret_val",
            "access_token": "plain_access_val",
            "refresh_token": "plain_refresh_val",
            "api_key": "plain_api_val",
            "aws_secret_access_key": "plain_aws_val",
            "x-api-key": "plain_hdr_val",
            "authorization": "plain_auth_val",
            "primary_key": "id_column_name",
            "keyboard_layout": "qwerty",
        }
        redacted = redact.redact_object(payload)
        assert isinstance(redacted, dict)
        for k in (
            "login_password",
            "client_secret",
            "access_token",
            "refresh_token",
            "api_key",
            "aws_secret_access_key",
            "x-api-key",
            "authorization",
        ):
            self.assertEqual(redacted[k], "[REDACTED]", f"应遮蔽精确敏感键 {k}")
        self.assertEqual(redacted["primary_key"], "id_column_name")
        self.assertEqual(redacted["keyboard_layout"], "qwerty")

    def test_admin_oauth_clients_and_revoke_endpoints(self) -> None:
        from mcp.shared.auth import OAuthClientInformationFull
        from starlette.applications import Starlette
        from starlette.testclient import TestClient

        import admin
        from config import GatewayConfig, session_token
        from v3_state.db import StateDB
        from v3_state.oauth_repo import OAuthRepo

        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            proj_dir = data_dir / "proj"
            proj_dir.mkdir()
            projects_file = data_dir / "projects.json"
            projects_file.write_text("{}", encoding="utf-8")

            db = StateDB(data_dir=data_dir)
            try:
                repo = OAuthRepo(db, channel_id="gemini")
                c1 = OAuthClientInformationFull(
                    client_id="cli-1",
                    client_name="Gemini App",
                    redirect_uris=["https://gemini.google.com/cb"],
                    token_endpoint_auth_method="none",
                )
                c2 = OAuthClientInformationFull(
                    client_id="cli-2",
                    client_name="Test App",
                    redirect_uris=["https://chatgpt.com/cb"],
                    token_endpoint_auth_method="none",
                )
                repo.save_client(c1)
                repo.save_client(c2)
                t1 = repo.issue_token("cli-1", ["gateway"], None)
                t2 = repo.issue_token("cli-2", ["gateway"], None)

                cfg = GatewayConfig(
                    host="127.0.0.1",
                    port=8787,
                    public_base_url="https://demo.ts.net",
                    project_root=proj_dir,
                    data_dir=data_dir,
                    login_password="test-password-123",
                )
                routes = admin.build_admin_routes(
                    cfg,
                    projects_file,
                    v3_runtime={"state_db": db},
                )
                app = Starlette(routes=routes)
                app.state.state_db = db
                app.state.oauth_store = repo

                client = TestClient(
                    app,
                    base_url="http://127.0.0.1:8787",
                    client=("127.0.0.1", 50000),
                )
                client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))

                # 缺少 CSRF 头被拒绝
                r_no_csrf = client.get("/admin/api/oauth/clients")
                self.assertEqual(r_no_csrf.status_code, 403)

                # 正常列出客户端
                r_list = client.get(
                    "/admin/api/oauth/clients",
                    headers={"X-Gateway-CSRF": "1"},
                )
                self.assertEqual(r_list.status_code, 200)
                body = r_list.json()
                self.assertTrue(body["ok"])
                cids = [c["client_id"] for c in body["clients"]]
                self.assertEqual(cids, ["cli-1", "cli-2"])
                self.assertEqual(body["clients"][0]["client_name"], "Gemini App")

                # 单客户端吊销（缺 Origin 被拒）
                r_no_origin = client.post(
                    "/admin/api/oauth/revoke",
                    headers={"X-Gateway-CSRF": "1"},
                    json={"client_id": "cli-1"},
                )
                self.assertEqual(r_no_origin.status_code, 403)

                r_rev1 = client.post(
                    "/admin/api/oauth/revoke",
                    headers={"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"},
                    json={"client_id": "cli-1"},
                )
                self.assertEqual(r_rev1.status_code, 200)
                self.assertGreaterEqual(r_rev1.json()["revoked_tokens"], 1)
                self.assertIsNone(repo.load_access_token(t1.token))
                self.assertIsNotNone(repo.load_access_token(t2.token))

                # 全量吊销
                r_rev_all = client.post(
                    "/admin/api/oauth/revoke",
                    headers={"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"},
                    json={"all": True},
                )
                self.assertEqual(r_rev_all.status_code, 200)
                self.assertTrue(r_rev_all.json()["ok"])
                self.assertIsNone(repo.load_access_token(t2.token))
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
