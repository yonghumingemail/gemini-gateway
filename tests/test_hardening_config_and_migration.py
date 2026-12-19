"""专项回归单测：配置安全、公网 URL 校验、原子写与 v2 迁移 fail-fast 收口。"""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import config as config_mod
import gateway_host
import main_v3
import public_url
from config import (
    GatewayConfig,
    _load_bool_setting,
    _load_or_create_password,
    load_allow_write,
    load_config,
    load_local_config,
)
from public_url import validate_public_base_url


class TestConfigSecurityHardening(unittest.TestCase):
    def test_explicit_password_length_and_bind_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            args = ["--project-dir", tmp, "--data-dir", tmp, "--public-base-url", "https://node.example"]
            with mock.patch.object(config_mod, "load_local_config", return_value={}):
                for password in ("", "short", " " * 20):
                    with self.subTest(password_length=len(password)), mock.patch.object(
                        os, "environ", {"GATEWAY_LOGIN_PASSWORD": password}
                    ), self.assertRaisesRegex(SystemExit, "GATEWAY_LOGIN_PASSWORD"):
                        load_config(args)
                for host in ("127.0.0.1", "::1", "localhost", "0.0.0.0"):
                    env = {"GATEWAY_LOGIN_PASSWORD": "test-fixture-password", "GATEWAY_HOST": host}
                    with self.subTest(host=host), mock.patch.object(os, "environ", env):
                        if host == "0.0.0.0":
                            with self.assertRaisesRegex(SystemExit, "GATEWAY_ALLOW_NON_LOOPBACK"):
                                load_config(args)
                            os.environ["GATEWAY_ALLOW_NON_LOOPBACK"] = "1"
                        self.assertEqual(load_config(args).host, host)

    def test_copying_local_example_preserves_startup_defaults(self) -> None:
        """只为填写公网地址复制模板时，不应顺带注册 CLI 或改变其他启动行为。"""
        template = Path(__file__).resolve().parents[1] / "config.local.example.json"
        example = json.loads(template.read_text(encoding="utf-8"))
        with (
            mock.patch.object(os, "environ", {"GATEWAY_LOGIN_PASSWORD": "fixture-only-password"}),
            mock.patch.object(config_mod, "_read_settings_dict", return_value=config_mod._SETTINGS_MISSING),
            mock.patch.object(config_mod, "_load_native_host_extension_ids", return_value=[]),
            mock.patch.object(public_url, "detect_tailscale_base_url_with_retry", return_value="https://node.example"),
            mock.patch.object(config_mod, "load_local_config", side_effect=[{}, example]),
        ):
            defaults = load_config([])
            self.assertEqual(load_config([]), defaults)

    def test_conflicting_channel_directories_do_not_initialize_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state = root / "state"
            data = state / "data"
            cases = (
                (["--data-dir-b", str(data)], {}),
                (["--data-dir", str(data), "--data-dir-b", str(data / "nested")], {}),
                (["--data-dir", str(data / "nested"), "--data-dir-b", str(data)], {}),
                (["--data-dir", str(state / "data-gpt")], {}),
                ([], {"GATEWAY_DATA_DIR": str(data), "GATEWAY_DATA_DIR_B": str(data / ".." / "data")}),
            )
            if os.name == "nt":
                extended = Path("\\\\?\\" + str(data))
                cases += (
                    (["--data-dir", str(data), "--data-dir-b", str(extended)], {}),
                    (["--data-dir", str(data), "--data-dir-b", str(extended / "nested")], {}),
                    (["--data-dir", str(extended / "nested"), "--data-dir-b", str(data)], {}),
                    (["--data-dir", str(data) + ".", "--data-dir-b", str(data)], {}),
                    (["--data-dir", str(data), "--data-dir-b", str(data) + " "], {}),
                )
            for args, overrides in cases:
                env = {"GW_STATE_DIR": str(state), **overrides}
                with (
                    self.subTest(args=args, overrides=overrides),
                    mock.patch.object(os, "environ", env),
                    mock.patch.object(main_v3, "load_config", wraps=load_config) as load,
                ):
                    with self.assertRaisesRegex(ValueError, "data_dir"):
                        main_v3.load_v3_configs(["--public-base-url", "https://node.example", *args])
                    self.assertEqual(list(root.iterdir()), [])
                    load.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows UNC namespace")
    def test_conflicting_unc_namespaces_fail_before_loading_config(self) -> None:
        # Keep the network out of this test: no UNC filesystem access is needed to
        # compare resolved namespace spellings or verify rejection precedes loading.
        ordinary = r"\\server\share\state"
        extended = r"\\?\UNC\server\share\state"
        with (
            mock.patch.object(os, "environ", {}),
            mock.patch.object(os.path, "realpath", side_effect=os.fspath),
            mock.patch.object(main_v3, "load_config") as load,
        ):
            for a, b in (
                (ordinary, extended),
                (ordinary, extended + r"\nested"),
                (ordinary + r"\nested", extended),
            ):
                with self.subTest(a=a, b=b), self.assertRaisesRegex(ValueError, "data_dir"):
                    main_v3.load_v3_configs(["--data-dir", a, "--data-dir-b", b])
            load.assert_not_called()

    def test_new_install_read_only_and_self_dispatch_requires_boolean_true(self) -> None:
        self.assertIs(GatewayConfig().allow_write, False)
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            os, "environ", {"GATEWAY_LOGIN_PASSWORD": "fixture-only-password"},
        ):
            project = Path(td) / "proj"
            project.mkdir()
            args = ["--project-dir", str(project), "--data-dir", str(Path(td) / "state"),
                    "--public-base-url", "https://node.example"]
            for local in ({}, {"allow_self_dispatch": "true"}, {"allow_self_dispatch": 1},
                          {"allow_self_dispatch": False}, {"allow_self_dispatch": True}):
                with self.subTest(local=local), mock.patch.object(config_mod, "load_local_config", return_value=local):
                    cfg = load_config(args)
                    self.assertIs(cfg.allow_write, False)
                    self.assertIs(cfg.allow_self_dispatch, local.get("allow_self_dispatch") is True)
                    self.assertIn("oauth-redirect.googleusercontent.com", cfg.allowed_redirect_hosts)
                    self.assertNotIn("oauth-redirect-sandbox.googleusercontent.com", cfg.allowed_redirect_hosts)
                    self.assertNotIn("oauth-redirect-test.googleusercontent.com", cfg.allowed_redirect_hosts)

    def test_01_settings_missing_vs_corrupt_fail_closed(self) -> None:
        """P1-04: 新装缺少 settings.json 时默认只读，损坏或非 dict 打印 stderr 并 fail-closed。"""
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)

            # 1) 新装默认只读；通用加载器仍尊重调用方提供的显式默认值。
            err_missing = io.StringIO()
            with contextlib.redirect_stderr(err_missing):
                self.assertFalse(load_allow_write(data_dir))
                self.assertTrue(_load_bool_setting(data_dir, "allow_write", True))
                self.assertFalse(_load_bool_setting(data_dir, "exec_armed", False))
            self.assertEqual(err_missing.getvalue(), "")

            # 第一次只保存其他偏好时也不能悄悄开启写权限。
            config_mod.save_exec_armed(data_dir, False)
            self.assertFalse(load_allow_write(data_dir))

            # 2) JSON 损坏：打印 stderr 告警并 fail-closed 返回 False
            settings_path = data_dir / "settings.json"
            settings_path.write_text("{broken json", encoding="utf-8")
            err_corrupt = io.StringIO()
            with contextlib.redirect_stderr(err_corrupt):
                self.assertFalse(load_allow_write(data_dir))
            self.assertIn("settings.json", err_corrupt.getvalue())
            self.assertIn("fail-closed", err_corrupt.getvalue())

            # 3) 合法 JSON 但根节点非 dict（如数组）：打印 stderr 告警并 fail-closed 返回 False
            settings_path.write_text('["not", "a", "dict"]', encoding="utf-8")
            err_non_dict = io.StringIO()
            with contextlib.redirect_stderr(err_non_dict):
                self.assertFalse(load_allow_write(data_dir))
            self.assertIn("settings.json", err_non_dict.getvalue())
            self.assertIn("fail-closed", err_non_dict.getvalue())

            # 4) 旧安装已有其他设置但未显式保存写开关，保持旧版缺省；显式值始终优先。
            settings_path.write_text('{"exec_armed": false}', encoding="utf-8")
            self.assertTrue(load_allow_write(data_dir))
            settings_path.write_text(json.dumps({"allow_write": True}), encoding="utf-8")
            self.assertTrue(load_allow_write(data_dir))
            settings_path.write_text(json.dumps({"allow_write": False}), encoding="utf-8")
            self.assertFalse(load_allow_write(data_dir))

    def test_02_credentials_atomic_write(self) -> None:
        """P1-05: credentials.json 创建走临时文件 + os.replace 原子替换，无残留 .tmp 且重启稳定。"""
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            replace_calls: list[tuple[Path, Path]] = []
            real_replace = os.replace

            def _spy_replace(src, dst):
                replace_calls.append((Path(src), Path(dst)))
                return real_replace(src, dst)

            with mock.patch("config.os.replace", side_effect=_spy_replace):
                pwd1 = _load_or_create_password(data_dir)

            self.assertEqual(len(replace_calls), 1)
            src_tmp, dst_cred = replace_calls[0]
            self.assertTrue(src_tmp.name.startswith("credentials.json."))
            self.assertTrue(src_tmp.name.endswith(".tmp"))
            self.assertEqual(dst_cred, data_dir / "credentials.json")
            self.assertFalse(src_tmp.exists())

            # 再次读取返回相同口令，不再写入
            pwd2 = _load_or_create_password(data_dir)
            self.assertEqual(pwd1, pwd2)
            self.assertEqual(list(data_dir.glob("*.tmp")), [])

    def test_03_load_local_config_corrupt_warns_stderr(self) -> None:
        """P2-10: config.local.json 存在但损坏或非对象时，向 stderr 打印路径与原因再返回 {}。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config.local.json"
            cfg_path.write_text("{invalid_json", encoding="utf-8")

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                loaded = load_local_config(root)
            self.assertEqual(loaded, {})
            stderr_text = err.getvalue()
            self.assertIn("config.local.json", stderr_text)
            self.assertIn("JSONDecodeError", stderr_text)

            # 根节点非 dict 也应告警并返回 {}
            cfg_path.write_text("[1, 2, 3]", encoding="utf-8")
            err2 = io.StringIO()
            with contextlib.redirect_stderr(err2):
                loaded2 = load_local_config(root)
            self.assertEqual(loaded2, {})
            self.assertIn("config.local.json", err2.getvalue())

    def test_04_validate_public_base_url_and_load_config_enforcement(self) -> None:
        """P2-11: validate_public_base_url 严格校验 URL 格式，load_config 非法格式直接抛 ValueError。"""
        # 合法放行
        self.assertEqual(
            validate_public_base_url("https://node.ts.net/"),
            "https://node.ts.net",
        )
        self.assertEqual(
            validate_public_base_url("https://node.ts.net/gpt/"),
            "https://node.ts.net/gpt",
        )
        self.assertEqual(
            validate_public_base_url("http://127.0.0.1:8787"),
            "http://127.0.0.1:8787",
        )
        self.assertEqual(
            validate_public_base_url("http://localhost:8787/"),
            "http://localhost:8787",
        )
        self.assertEqual(
            validate_public_base_url("http://[::1]:8787"),
            "http://[::1]:8787",
        )

        # 非法拒绝
        invalid_urls = [
            "",
            "node.ts.net",                       # 缺少 scheme
            "ftp://node.ts.net",                 # 非 http/https
            "http://node.ts.net",                # 非回环禁止明文 http
            "https://user:pass@" "node.ts.net",     # 禁止 userinfo
            "https://user@" "node.ts.net",          # 禁止 username
            "https://node.ts.net?foo=1",         # 禁止 query
            "https://node.ts.net#frag",          # 禁止 fragment
            "https://",                          # 缺少 hostname
        ]
        for bad in invalid_urls:
            with self.subTest(bad_url=bad):
                with self.assertRaises(ValueError):
                    validate_public_base_url(bad)

        # load_config 装载非法显式 public_base_url 时直接抛 ValueError
        with tempfile.TemporaryDirectory() as td:
            proj_dir = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj_dir.mkdir()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GATEWAY_PUBLIC_BASE_URL", None)
                with self.assertRaises(ValueError):
                    load_config(
                        [
                            "--project-dir",
                            str(proj_dir),
                            "--data-dir",
                            str(data_dir),
                            "--public-base-url",
                            "node.ts.net",
                        ]
                    )
                with self.assertRaises(ValueError):
                    load_config(
                        [
                            "--project-dir",
                            str(proj_dir),
                            "--data-dir",
                            str(data_dir),
                            "--public-base-url",
                            "http://node.ts.net",
                        ]
                    )


class TestProjectRootOverlap(unittest.TestCase):
    def test_protected_trees_parents_and_siblings(self) -> None:
        from admin.projects_store import validate_project_root_path

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            gateway = base / "app" / "gateway"
            home, state, other = base / "home", base / "state", base / "external"
            for directory in (home / ".ssh" / "keys", state / "data", other / "cache", base / "state-src",
                              gateway / "admin", gateway / "workflows", gateway / ".venv"):
                directory.mkdir(parents=True)
            with (
                mock.patch("admin.projects_store._GATEWAY_ROOT", gateway),
                mock.patch.object(Path, "home", return_value=home),
                mock.patch.object(os, "environ", {"GW_STATE_DIR": str(state)}),
                mock.patch.object(config_mod, "load_local_config", return_value={}),
            ):
                self.assertIsNotNone(validate_project_root_path(str(state / "data")))
                for root in (gateway.parent, gateway, gateway / "admin", gateway / "workflows", gateway / ".venv",
                             home, home / ".ssh", home / ".ssh" / "keys", base, state, state / "data",
                             other, other / "cache"):
                    with self.subTest(root=root):
                        self.assertTrue(root.is_dir())
                        self.assertIsNotNone(validate_project_root_path(str(root), state_dirs=(state, other)))
                self.assertIsNone(validate_project_root_path(str(base / "state-src"), state_dirs=(state, other)))

    def test_resolves_link_or_junction_and_windows_case(self) -> None:
        from admin.projects_store import validate_project_root_path

        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "State"
            state.mkdir()
            link = Path(td) / "alias"
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(str(state), str(link))
                self.assertIsNotNone(validate_project_root_path(str(state).swapcase(), state_dirs=(state,)))
            else:
                link.symlink_to(state, target_is_directory=True)
            self.assertTrue(link.samefile(state))
            self.assertIsNotNone(validate_project_root_path(str(link), state_dirs=(state,)))
            self.assertIsNotNone(validate_project_root_path(str(state), state_dirs=(link,)))


class TestOAuthZeroPlaintextStorage(unittest.TestCase):
    def test_05_oauth_repo_never_writes_legacy_plaintext_json(self) -> None:
        """Wave 4: 彻底退役旧 JSON 明文写透，即使设置旧环境变量也不落盘 tokens.json。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj_dir = root / "proj"
            proj_dir.mkdir()
            data_a = root / "data"
            data_b = root / "data-gpt"
            data_a.mkdir()
            data_b.mkdir()
            projects_file = root / "projects.json"

            cfg_a = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj_dir,
                data_dir=data_a,
                login_password="test-password",
            )
            cfg_b = GatewayConfig(
                public_base_url="http://127.0.0.1:8787/gpt",
                project_root=proj_dir,
                data_dir=data_b,
                login_password="test-password",
            )

            with mock.patch.dict(os.environ, {"GATEWAY_OAUTH_WRITE_THROUGH_LEGACY": "1"}):
                host = gateway_host.build_v3_host_app(
                    cfg_a, cfg_b, projects_file=projects_file
                )
                try:
                    self.assertFalse(hasattr(host.state.oauth_repo_a, "_write_through_legacy"))
                    self.assertFalse(hasattr(host.state.oauth_repo_b, "_write_through_legacy"))
                    host.state.oauth_repo_a.issue_token("cli_a", ["mcp:all"], None)
                    host.state.oauth_repo_b.issue_token("cli_b", ["mcp:all"], None)
                    self.assertFalse((data_a / "tokens.json").exists())
                    self.assertFalse((data_b / "tokens.json").exists())
                finally:
                    host.state.close_v3_resources()


class TestRegisterPs1AstSyntax(unittest.TestCase):
    def test_09_register_ps1_passes_powershell_ast_parse(self) -> None:
        """P2-08: native-host/register.ps1 通过 PowerShell AST 语法校验且包含 allowed_extension_ids 回填逻辑。"""
        import shutil
        import subprocess

        script_path = Path(__file__).resolve().parent.parent / "native-host" / "register.ps1"
        if not script_path.exists():
            self.skipTest("native-host/register.ps1 is not included in the public export")
        content = script_path.read_text(encoding="utf-8")
        self.assertIn("allowed_extension_ids", content)
        self.assertIn("config.local.json", content)

        ps_exe = shutil.which("powershell") or shutil.which("pwsh")
        self.assertIsNotNone(ps_exe, "PowerShell is required to test native-host/register.ps1")
        ps_cmd = (
            "$errs = $null; $tokens = $null; "
            f"[System.Management.Automation.Language.Parser]::ParseFile('{str(script_path)}', [ref]$tokens, [ref]$errs) | Out-Null; "
            "if ($errs -and $errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.ToString() }; exit 1 } "
            "else { Write-Host 'PS_AST_OK' }"
        )
        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, msg=f"PowerShell AST error: {proc.stderr}")
        self.assertIn(b"PS_AST_OK", proc.stdout)


class TestP1ClearanceRegressions(unittest.TestCase):
    def test_10_p1_3_atomic_write_cleanup_utf8_and_non_bool_fail_closed(self) -> None:
        """P1-3: _atomic_write_text 异常清 .tmp、非法 UTF-8 不崩溃、非 bool 字符串 fail-closed。"""
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)

            # 1) _atomic_write_text 在 os.replace 异常时必须清理残留 .tmp
            target = data_dir / "credentials.json"
            with mock.patch("config.os.replace", side_effect=OSError("simulated replace failure")):
                with self.assertRaises(OSError):
                    config_mod._atomic_write_text(target, '{"login_password": "secret"}')
            self.assertEqual(list(data_dir.glob("*.tmp")), [])
            self.assertFalse(target.exists())

            # 2) load_writable_projects 遇非法 UTF-8 不崩溃、打 stderr 告警并返回空集合
            settings_path = data_dir / "settings.json"
            settings_path.write_bytes(b"\xff\xfe\x00invalid-utf8")
            err_utf8 = io.StringIO()
            with contextlib.redirect_stderr(err_utf8):
                self.assertEqual(config_mod.load_writable_projects(data_dir), set())
            self.assertIn("settings.json", err_utf8.getvalue())
            self.assertIn("UnicodeDecodeError", err_utf8.getvalue())

            # M1 P1-3: _update_settings_field 遇非法 UTF-8 settings.json 备份原字节、告警提示并自动重建
            err_rebuild = io.StringIO()
            with contextlib.redirect_stderr(err_rebuild):
                config_mod.save_writable_projects(data_dir, ["projA"])
            backups = list(data_dir.glob("settings.json.corrupt.*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), b"\xff\xfe\x00invalid-utf8")
            self.assertIn("已备份", err_rebuild.getvalue())
            self.assertIn("自动重建", err_rebuild.getvalue())
            self.assertEqual(
                json.loads(settings_path.read_text(encoding="utf-8")),
                {"allow_write": False, "exec_armed": False, "writable_projects": ["projA"]},
            )
            self.assertFalse(load_allow_write(data_dir))

            # 3) _load_bool_setting 对非 bool（如字符串 "false" / "true"）按损坏处理并 fail-closed 返回 False
            for bad_val in ("false", "true", 1, ["true"]):
                settings_path.write_text(
                    json.dumps({"allow_write": bad_val}), encoding="utf-8"
                )
                err_type = io.StringIO()
                with contextlib.redirect_stderr(err_type):
                    self.assertFalse(load_allow_write(data_dir))
                self.assertIn("fail-closed", err_type.getvalue())

    def test_11_p1_4_register_ps1_rejects_invalid_extension_id(self) -> None:
        """P1-4: native-host/register.ps1 规范化并校验 ^[a-p]{32}$，非法 ID 直接失败退出。"""
        import shutil
        import subprocess

        script_path = Path(__file__).resolve().parent.parent / "native-host" / "register.ps1"
        if not script_path.exists():
            self.skipTest("native-host/register.ps1 is not included in the public export")
        content = script_path.read_text(encoding="utf-8")
        self.assertIn("^[a-p]{32}$", content)
        self.assertIn(".Trim().ToLowerInvariant()", content)

        ps_exe = shutil.which("powershell") or shutil.which("pwsh")
        self.assertIsNotNone(ps_exe, "PowerShell is required to test native-host/register.ps1")

        for bad_id in ("short", "z" * 32, "a" * 31 + "1"):
            with self.subTest(bad_id=bad_id):
                proc = subprocess.run(
                    [
                        ps_exe,
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(script_path),
                        "-ExtensionId",
                        bad_id,
                    ],
                    # 不同终端的 PowerShell 错误流编码可能不同，只需核对 ASCII 参数原文。
                    capture_output=True,
                    timeout=15,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(bad_id.encode("ascii"), b"".join(proc.stderr.split()))

    def test_12_p1_7_oauth_repo_concurrent_revoke_blocks_stale_cache_write(self) -> None:
        """P1-7: issue_token 写 DB 期间发生并发吊销时，不得把已吊销 token 写回 _access_cache。"""
        from v3_state.db import StateDB
        from v3_state.oauth_repo import OAuthRepo, hash_token

        with tempfile.TemporaryDirectory() as td:
            db = StateDB(data_dir=Path(td))
            try:
                repo = OAuthRepo(db, channel_id="gemini")
                real_upsert = db.upsert_oauth_token
                triggered = {"done": False}

                def _racy_upsert(*args, **kwargs):
                    res = real_upsert(*args, **kwargs)
                    if not triggered["done"]:
                        triggered["done"] = True
                        repo.revoke_client_tokens("cli_race")
                    return res

                with mock.patch.object(db, "upsert_oauth_token", side_effect=_racy_upsert):
                    with self.assertRaises(ValueError):
                        repo.issue_token("cli_race", ["gateway"], None)

                # 并发吊销已递增 _revoke_gen，拒绝签发并补偿作废，不得污染 _access_cache
                self.assertEqual(len(repo._access_cache), 0)
                self.assertEqual(db.list_active_oauth_tokens("gemini"), [])

                # 无并发吊销时，后续新签发的 token 仍正常进入缓存
                fresh_tok = repo.issue_token("cli_race", ["gateway"], None)
                loaded = repo.load_access_token(fresh_tok.token)
                self.assertIsNotNone(loaded)
                self.assertEqual(loaded.token, fresh_tok.token)
            finally:
                db.close()

    def test_13_p1_8_gateway_allow_write_env_propagates_to_config_b(self) -> None:
        """P1-8: GATEWAY_ALLOW_WRITE=0 同步传导至 config_b，未设置时回落 load_allow_write(data_dir_b)。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj_dir = root / "proj"
            data_a = root / "data"
            data_b = root / "data-gpt"
            proj_dir.mkdir()
            data_a.mkdir()
            data_b.mkdir()
            (data_a / "settings.json").write_text(
                json.dumps({"allow_write": True}), encoding="utf-8"
            )
            (data_b / "settings.json").write_text(
                json.dumps({"allow_write": True}), encoding="utf-8"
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

            for value in ("flase", "invalid"):
                with self.subTest(value=value), mock.patch.dict(os.environ, {"GATEWAY_ALLOW_WRITE": value}), \
                        mock.patch.object(config_mod, "_warn") as warn:
                    self.assertFalse(any(c.allow_write for c in main_v3.load_v3_configs(argv)))
                    self.assertIn("GATEWAY_ALLOW_WRITE", str(warn.call_args_list))
            for other in (data_a, data_a / ".." / "data", data_a / "nested", root):
                with self.subTest(other=other), self.assertRaisesRegex(ValueError, "data_dir"):
                    main_v3.load_v3_configs([*argv, "--data-dir-b", str(other)])
            if os.name == "nt":
                with self.assertRaisesRegex(ValueError, "data_dir"):
                    main_v3.load_v3_configs([*argv, "--data-dir-b", str(data_a).upper()])

            with mock.patch.dict(os.environ, {"GATEWAY_ALLOW_WRITE": "0"}, clear=False):
                cfg_a, cfg_b = main_v3.load_v3_configs(argv)
            self.assertFalse(cfg_a.allow_write)
            self.assertFalse(cfg_b.allow_write)

            # 未设置 GATEWAY_ALLOW_WRITE 时，各自按独立 settings.json 回落
            (data_b / "settings.json").write_text(
                json.dumps({"allow_write": False}), encoding="utf-8"
            )
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GATEWAY_ALLOW_WRITE", None)
                cfg_a2, cfg_b2 = main_v3.load_v3_configs(argv)
            self.assertTrue(cfg_a2.allow_write)
            self.assertFalse(cfg_b2.allow_write)

    def test_14_load_or_create_password_preserves_existing_file_on_errors(self) -> None:
        """P1-6: 已有 credentials.json 遇瞬时 OSError/解码/JSON 损坏/缺字段时不得静默覆盖重置口令。"""
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            cred_path = data_dir / "credentials.json"
            original = json.dumps({"login_password": "stable-password-123"})
            cred_path.write_text(original, encoding="utf-8")

            err = io.StringIO()
            with (
                mock.patch.object(Path, "read_text", side_effect=PermissionError("temporarily locked")),
                contextlib.redirect_stderr(err),
                self.assertRaises(PermissionError),
            ):
                _load_or_create_password(data_dir)
            self.assertEqual(cred_path.read_text(encoding="utf-8"), original)

            err = io.StringIO()
            with (
                mock.patch.object(
                    Path, "read_text",
                    side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
                ),
                contextlib.redirect_stderr(err),
                self.assertRaises(UnicodeDecodeError),
            ):
                _load_or_create_password(data_dir)
            self.assertEqual(cred_path.read_text(encoding="utf-8"), original)

            cred_path.write_text("{corrupt-json", encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(json.JSONDecodeError):
                _load_or_create_password(data_dir)
            self.assertEqual(cred_path.read_text(encoding="utf-8"), "{corrupt-json")

            cred_path.write_text("{}", encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(ValueError):
                _load_or_create_password(data_dir)
            self.assertEqual(cred_path.read_text(encoding="utf-8"), "{}")


if __name__ == "__main__":
    unittest.main()
