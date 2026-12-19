import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import folder_picker
import public_url

ROOT = Path(__file__).resolve().parents[1]


class Lifecycle(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_shutdown_proof_and_config_before_move(self):
        from scripts import upgrade_state_backup as lifecycle
        base = self.root / "GeminiGateway"
        archive = base / "state/backups/upgrade"
        archive.mkdir(parents=True)
        (base / "app").mkdir()
        (base / "app/config.local.json").write_text('{"port": 9001}', encoding="utf-8")
        running = {"origin": lifecycle.LOCAL}
        with patch.dict(os.environ, LOCALAPPDATA=str(self.root)), \
                patch("sys.argv", ["upgrade", "prepare", str(archive)]), \
                patch.object(lifecycle, "current_instance", return_value=running):
            with patch.object(lifecycle, "stop_instance", side_effect=RuntimeError("busy")), \
                    self.assertRaises(RuntimeError):
                lifecycle.main()
            self.assertFalse((archive / "running.json").exists())
            with patch.object(lifecycle, "stop_instance", return_value=running):
                lifecycle.main()
            self.assertEqual(lifecycle.read_record(archive / "running.json"), running)
            self.assertEqual(lifecycle.read_record(base / "state/config.local.json"), {"port": 9001})

    def test_backup_includes_committed_wal_and_recovers_original_data(self):
        from scripts.upgrade_state_backup import backup_state, restore_state
        state, saved = self.root / "state", self.root / "saved"
        data = state / "data"
        data.mkdir(parents=True)
        db = data / "v3_state.db"
        con = sqlite3.connect(db)
        try:
            con.execute("pragma journal_mode=wal")
            con.execute("create table tasks(id integer)")
            con.execute("insert into tasks values(17)")
            con.commit()
            con.execute("insert into tasks values(18)")
            backup_state(state, saved)
        finally:
            con.close()
        self.assertFalse((saved / "data/v3_state.db-wal").exists())
        db.write_bytes(b"broken")
        (state / "projects.json").write_text("{}")
        restore_state(state, saved)
        self.assertFalse((state / "projects.json").exists())
        con = sqlite3.connect(db)
        try:
            self.assertEqual(con.execute("select * from tasks").fetchall(), [(17,)])
        finally:
            con.close()

    def test_both_channels_must_be_idle_and_match_the_recorded_boot(self):
        from scripts.upgrade_state_backup import validate_health, LOCAL
        identity = dict(pid=34, started_at="2026-12-01", boot_py_fingerprint="abc")
        a = dict(identity, public_url=LOCAL, ok=True, v3_single_port=True, native_status="rust_native",
                 admin_port=8788, running_jobs_count=0, mcp_busy=False, mcp_busy_30s=False, update_busy=False)
        b = dict(a, public_url=LOCAL + "/gpt")
        self.assertEqual(validate_health([a, b], LOCAL, idle=True), identity)
        for key, value in dict(pid=47, started_at="", boot_py_fingerprint="xxx", public_url=LOCAL,
                               ok=False, v3_single_port=False, native_status="python", admin_port=8789,
                               running_jobs_count=1, mcp_busy=True, update_busy=True, mcp_busy_30s=True).items():
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                validate_health([a, dict(b, **{key: value})], LOCAL, idle=True)
        with self.assertRaises(RuntimeError):
            validate_health([{k: v for k, v in a.items() if k != "update_busy"}, b], LOCAL, idle=True)

    def test_selection_priority_and_atomic_initialization(self):
        path = self.root / "projects.json"
        dirs = [self.root / name for name in ("explicit", "env", "default", "active", "first")]
        for d in dirs:
            d.mkdir()
        select = folder_picker.resolve_project
        with patch.dict(os.environ, GATEWAY_PROJECT_DIR=str(dirs[1])):
            self.assertEqual(select(path, str(dirs[0])), dirs[0])
            self.assertEqual(select(path), dirs[1])
        self.assertEqual(json.loads(path.read_text("utf8"))["default"], str(dirs[0]))
        data = dict(projects={"one": str(dirs[4]), "two": str(dirs[3])}, active="two", default=str(dirs[2]))
        path.write_text(json.dumps(data))
        with patch.dict(os.environ, GATEWAY_PROJECT_DIR=""):
            for d in dirs[2:]:
                self.assertEqual(select(path), d)
                d.rmdir()
        path.write_text("{")
        with self.assertRaises(ValueError):
            select(path, str(dirs[0]))
        self.assertEqual(path.read_text(), "{")

    def test_env_project_dir_noninteractive_does_not_persist_or_overwrite_default(self):
        path = self.root / "env_projects.json"
        env_dir = self.root / "from_env"
        saved_dir = self.root / "saved_default"
        missing_default = self.root / "missing_default"
        env_dir.mkdir()
        saved_dir.mkdir()
        select = folder_picker.resolve_project

        # 1) 清单不存在时，非交互 GATEWAY_PROJECT_DIR 仅本次生效，不创建 projects.json
        with patch.dict(os.environ, GATEWAY_PROJECT_DIR=str(env_dir)), patch("builtins.print") as output:
            self.assertEqual(select(path, interactive=False), env_dir)
        self.assertFalse(path.exists())
        self.assertIn("未写入默认项目", str(output.call_args_list))

        # 2) 已有默认项（即使暂不可用且 entries 为空）也不得被静默覆盖
        original = json.dumps({"default": str(missing_default), "active": "", "projects": {}})
        path.write_text(original, encoding="utf-8")
        with patch.dict(os.environ, GATEWAY_PROJECT_DIR=str(env_dir)), patch("builtins.print") as output:
            self.assertEqual(select(path, interactive=False), env_dir)
        self.assertEqual(path.read_text("utf-8"), original)
        self.assertIn("未覆盖已保存默认项目", str(output.call_args_list))

        # 3) 已有有效默认项时，新路径仅本次生效且打印告警
        saved = json.dumps({"default": str(saved_dir), "active": "s", "projects": {"s": str(saved_dir)}})
        path.write_text(saved, encoding="utf-8")
        with patch.dict(os.environ, GATEWAY_PROJECT_DIR=str(env_dir)), patch("builtins.print") as output:
            self.assertEqual(select(path, interactive=False), env_dir)
        self.assertEqual(path.read_text("utf-8"), saved)
        self.assertIn("未覆盖已保存默认项目", str(output.call_args_list))

        # 4) 环境变量与已保存默认项相同时不打印覆盖告警
        with patch.dict(os.environ, GATEWAY_PROJECT_DIR=str(saved_dir)), patch("builtins.print") as output:
            self.assertEqual(select(path, interactive=False), saved_dir)
        output.assert_not_called()

    def test_env_project_dir_interactive_and_setup_preselect_do_not_persist(self):
        from scripts import upgrade_state_backup as lifecycle

        env_dir = self.root / "env_only"
        explicit_dir = self.root / "explicit_init"
        env_dir.mkdir()
        explicit_dir.mkdir()
        state = self.root / "GeminiGateway" / "state"
        state.mkdir(parents=True)
        projects_file = state / "projects.json"

        # 1) 全新状态 + GATEWAY_PROJECT_DIR 走交互启动：仅当次生效，绝不创建 projects.json
        with patch.dict(os.environ, GATEWAY_PROJECT_DIR=str(env_dir)), \
                patch.object(folder_picker, "pick_folder", side_effect=AssertionError("should not prompt")), \
                patch("builtins.print") as output:
            selected, source = folder_picker.resolve_project_with_source(projects_file, interactive=True)
        self.assertEqual((selected, source), (env_dir.resolve(), "env"))
        self.assertFalse(projects_file.exists())
        self.assertIn("未写入默认项目", str(output.call_args_list))

        # 2) 走 setup.ps1 预选路径（select-project -> Resolve-InstallProject -> Start-Installed）：
        #    source="env" 必须完整保留并透传 --project-source env，最终仍不持久化 projects.json。
        out_file = self.root / "preselect_env.json"
        with patch.dict(os.environ, GATEWAY_PROJECT_DIR=str(env_dir)):
            rc = lifecycle.select_project(state, interactive=True, output=out_file)
        self.assertEqual(rc, 0)
        payload = json.loads(out_file.read_text("utf-8"))
        self.assertEqual(payload["ok"], True)
        self.assertEqual(payload["project_dir"], str(env_dir.resolve()))
        self.assertEqual(payload["source"], "env")
        self.assertFalse(projects_file.exists())

        wrapper = self.root / "select_env_wrapper.py"
        wrapper.write_text(
            "import sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from scripts import upgrade_state_backup as lifecycle\n"
            "raise SystemExit(lifecycle.main())\n",
            encoding="utf-8",
        )
        captured = self.root / "start_opts.json"
        harness = r"""
        $ErrorActionPreference='Stop'
        $text=[IO.File]::ReadAllText((Resolve-Path 'setup.ps1'))
        $text=$text.Replace('"$Root\.venv\Scripts\python.exe"', '$env:TEST_PYTHON')
        . ([scriptblock]::Create($text.Substring(0,$text.LastIndexOf([char]10 + "Invoke-Setup"))))
        function Test-Package {}
        function Set-DownloadProxy {}
        function New-Runtime {}
        function Copy-Package($source,$destination) {
            [void][IO.Directory]::CreateDirectory("$destination\scripts")
            [IO.File]::Copy("$env:LOCALAPPDATA\select_env_wrapper.py", "$destination\scripts\upgrade_state_backup.py")
        }
        function Invoke-Lifecycle($Root,$Operation,$Archive,$StartState) {
            if ($Operation -eq 'prepare') { return }
            if ($Operation -eq 'verify') { return }
            return 0
        }
        function Set-UninstallEntry($Id,$Remove) {}
        function Start-Installed([string[]]$Options) {
            [IO.File]::WriteAllText($env:TEST_CAPTURED, ($Options | ConvertTo-Json -Compress), $utf8)
        }
        Initialize-State
        Install-Package ('c'*32)
        """
        import sys
        env = dict(
            os.environ,
            LOCALAPPDATA=str(self.root),
            TEST_PYTHON=sys.executable,
            TEST_CAPTURED=str(captured),
            GATEWAY_PROJECT_DIR=str(env_dir),
        )
        proc = subprocess.run(["powershell.exe", "-NoProfile", "-Command", harness], cwd=ROOT,
                              env=env, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, self._decode_ps_output(proc.stderr))
        options = json.loads(captured.read_text("utf-8"))
        self.assertIn("--project-dir", options)
        self.assertIn("--project-source", options)
        self.assertEqual(options[options.index("--project-dir") + 1], str(env_dir.resolve()))
        self.assertEqual(options[options.index("--project-source") + 1], "env")

        # 将 setup.ps1 实际透传的参数喂给 autostart_launcher.launch：仍不写盘
        import autostart_launcher as launcher
        import types
        opts = types.SimpleNamespace(
            project_dir=options[options.index("--project-dir") + 1],
            project_source=options[options.index("--project-source") + 1],
            interactive=True,
            skip_funnel=True,
            installing=True,
            recover_origin=None,
        )
        with (
            patch.dict(os.environ, GATEWAY_PROJECT_DIR=str(env_dir), GW_NO_BROWSER="1"),
            patch.object(launcher.lifecycle, "current_instance", return_value=None),
            patch("public_url.probe_funnel_active", return_value=False),
            patch("public_url.tailscale_exe", return_value=""),
            patch.object(launcher, "start_gateway", return_value=None) as start,
        ):
            launcher.launch(state, opts)
        self.assertEqual(start.call_args.args[1], env_dir.resolve())
        self.assertFalse(projects_file.exists())

        # 3) 用户显式传入参数（source="arg"）仍正常初始化持久化
        self.assertEqual(folder_picker.resolve_project(projects_file, str(explicit_dir), interactive=True),
                         explicit_dir.resolve())
        self.assertTrue(projects_file.exists())
        self.assertEqual(json.loads(projects_file.read_text("utf-8"))["default"], str(explicit_dir.resolve()))

    def test_funnel_only_removes_unchanged_new_mapping(self):
        key = "node.example.ts.net:443"
        mapping = {"TCP": {"443": {"HTTPS": True}}, "AllowFunnel": {key: True},
                   "Web": {key: {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}}}}
        record = self.root / "funnel.json"
        with patch.object(public_url, "serve_config", side_effect=[{}, mapping, mapping, mapping]), \
                patch.object(public_url, "run_tailscale") as run:
            public_url.ensure_funnel(key[:-4], record)
            public_url.ensure_funnel(key[:-4], record)
            public_url.remove_funnel(record)
            self.assertEqual(run.call_count, 2)
            self.assertIn("off", run.call_args.args)
        with patch.object(public_url, "serve_config", return_value=mapping), \
                patch.object(public_url, "run_tailscale") as run:
            public_url.ensure_funnel(key[:-4], record)
            public_url.remove_funnel(record)
            run.assert_not_called()
        with patch.object(public_url, "serve_config", side_effect=[{}, mapping, dict(mapping, changed=True)]), \
                patch.object(public_url, "run_tailscale") as run:
            public_url.ensure_funnel(key[:-4], record)
            public_url.remove_funnel(record)
            self.assertEqual(run.call_count, 1)

    def test_funnel_confirmation_write_failure_rechecks_mapping_before_undo(self):
        from scripts import upgrade_state_backup as lifecycle

        key = "demo.example:443"
        mapping = {"TCP": {"443": {"HTTPS": True}}, "AllowFunnel": {key: True},
                   "Web": {key: {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}}}}
        save = lifecycle.save_json

        def fail_confirmation(path, data):
            if data["status"] == "confirmed":
                raise OSError("disk full")
            save(path, data)

        for changed in (True, False):
            record = self.root / f"{changed}.json"
            current = dict(mapping, external=True) if changed else mapping
            with self.subTest(changed=changed), patch.object(lifecycle, "save_json", side_effect=fail_confirmation), \
                    patch.object(public_url, "serve_config", side_effect=[{}, mapping, current]), \
                    patch.object(public_url, "run_tailscale") as run, patch.object(public_url, "_log"):
                with self.assertRaises(OSError):
                    public_url.ensure_funnel("demo.example", record)
                self.assertEqual(record.exists(), changed)
                self.assertEqual(run.call_count, 1 if changed else 2)
                if not changed:
                    self.assertEqual(run.call_args.args, (*public_url._FUNNEL_ARGS, "off"))

    def test_funnel_invalid_ownership_never_removes_mapping(self):
        record = self.root / "funnel.json"
        for invalid in ("{", "null", "{}"):
            record.write_text(invalid)
            with patch.object(public_url, "run_tailscale") as run, patch.object(public_url, "_log") as log:
                public_url.remove_funnel(record)
                run.assert_not_called()
                self.assertIn("人工核对", str(log.call_args_list))
                self.assertTrue(record.exists())

    def test_funnel_unverified_creation_keeps_intent_for_manual_review(self):
        record = self.root / "funnel.json"

        def create(*args):
            intent = json.loads(record.read_text())
            self.assertEqual(intent["status"], "pending")
            self.assertIn("before_digest", intent)

        with patch.object(public_url, "serve_config", side_effect=[{}, OSError("offline")]), \
                patch.object(public_url, "run_tailscale", side_effect=create) as run, \
                patch.object(public_url, "_log") as log:
            with self.assertRaises((OSError, RuntimeError)):
                public_url.ensure_funnel("node.example", record)
            public_url.remove_funnel(record)
            self.assertTrue(record.exists())
            self.assertEqual(run.call_count, 1)
            self.assertIn("人工核对", str(log.call_args_list))

    def test_split_login_json_never_prints_auth_material(self):
        chunks = ['{\n"AuthURL": "https://login.tail', 'scale.com/a/test", "QR": "secret"}{}']
        self.assertEqual(list(public_url.login_urls(chunks)), ["https://login.tailscale.com/a/test"])

    def test_ticket_consumed_once_and_fixed_launch_contract(self):
        import autostart_launcher as launcher
        from scripts.upgrade_state_backup import LOCAL
        ticket = self.root / "ticket.json"
        args = launcher.gateway_args(self.root, self.root, LOCAL, ticket)
        options = dict(zip(args[::2], args[1::2], strict=True))
        self.assertEqual(options["--admin-port"], "8788")
        self.assertEqual(options["--port"], "8787")
        for name in ("--projects-file", "--data-dir", "--data-dir-b", "--bootstrap-ticket-file"):
            self.assertTrue(Path(options[name]).is_relative_to(self.root))
        with self.assertRaises(ValueError):
            launcher.gateway_args(self.root, self.root, "https://example.org/gpt", ticket)
        for url in ("https://evil.invalid/", "http://127.0.0.1:8788/bootstrap#abc_X-y"):
            ticket.write_text(json.dumps({"url": url}))
            if url.startswith("https"):
                with self.assertRaises(ValueError):
                    launcher.consume_ticket(ticket)
            else:
                self.assertEqual(launcher.consume_ticket(ticket), url)
            self.assertFalse(ticket.exists())
        ticket.write_text(json.dumps({"url": url, "expires_at": 1}))
        self.assertEqual(launcher.consume_ticket(ticket), "http://127.0.0.1:8788/admin")

    def test_public_check_probes_two_issuers_and_anonymous_mcp(self):
        import autostart_launcher as launcher
        origin = "https://public.example"
        calls = []
        def request(host, path):
            calls.append(path)
            if path.endswith("/mcp"):
                return 401, b""
            issuer = origin + ("/gpt" if "/gpt" in path else "")
            return 200, json.dumps({"issuer": issuer}).encode()
        with patch.object(launcher, "public_request", request):
            launcher.check_public(origin)
        self.assertCountEqual(calls, ["/.well-known/oauth-authorization-server",
                                      "/.well-known/oauth-authorization-server/gpt",
                                      "/gpt/.well-known/oauth-authorization-server", "/mcp", "/gpt/mcp"])
        with patch.object(launcher, "public_request", return_value=(200, b'{"issuer":"https://public.example"}')):
            with self.assertRaises(RuntimeError):
                launcher.check_public(origin)

    def test_cmd_encoding_and_windows_powershell_parse(self):
        for name in ("Install.cmd", "Uninstall.cmd"):
            body = (ROOT / name).read_bytes()
            self.assertFalse(body.startswith(b"\xef\xbb\xbf"))
            self.assertIn("chcp 65001", body.decode("utf8"))
        for name in ("setup.ps1", "autostart.ps1", "launch-v3.ps1", "scripts/find_tailscale.ps1"):
            self._assert_powershell_parses(name)

    @unittest.skipUnless(os.name == "nt", "requires Windows PowerShell")
    def test_native_host_migrates_only_matching_manifest_before_registration(self):
        import re

        source = ROOT / "native-host" / "register.ps1"
        self.assertTrue(source.is_file(), "missing Native Host registration script in the complete checkout")
        prelude, registry_marker, rest = source.read_text(encoding="utf-8-sig").partition("# --- 第二步:")
        _, config_marker, config_update = rest.partition("# --- 第三步:")
        self.assertTrue(registry_marker and config_marker, "the harness must exclude registry writes")
        match = re.search(r'^\s*\$LegacyHostName = "([^"]+)"', prelude, re.MULTILINE)
        self.assertIsNotNone(match)

        native = self.root / "native-host"
        native.mkdir()
        script = native / "register.ps1"
        script.write_text(prelude + config_marker + config_update, encoding="utf-8-sig")
        manifest_only = native / "manifest-only.ps1"
        manifest_only.write_text(prelude, encoding="utf-8-sig")
        local_cfg = self.root / "config.local.json"
        host = native / "gw_host.exe"
        host.touch()
        name = "com.gemini_gateway.host"
        manifest = native / f"{name}.json"
        template = ROOT / "native-host" / f"{name}.json.example"
        (native / template.name).write_bytes(template.read_bytes())
        legacy = native / f"{match[1]}.json"
        previous = ["chrome-extension://" + (letter * 32) + "/" for letter in ("a", "b")]
        selected = "c" * 32
        selected_origin = "chrome-extension://" + selected + "/"

        def run(env_ids="", *, finish=True):
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-File", str(script if finish else manifest_only), "-ExtensionId", selected],
                cwd=native, capture_output=True, timeout=15,
                env=dict(os.environ, GATEWAY_ALLOWED_EXTENSION_IDS=env_ids),
            )
            self.assertEqual(result.returncode, 0, self._decode_ps_output(result.stdout + result.stderr))
            config = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(config["name"], name)
            self.assertEqual(Path(config["path"]), host)
            return config["allowed_origins"]

        old_config = {"name": match[1], "type": "stdio", "path": str(host),
                      "allowed_origins": [*previous, previous[0].upper().rstrip("/"),
                                          "chrome-extension://*/", {"origin": previous[0]}]}
        legacy.write_text(json.dumps(old_config), encoding="utf-8")
        before = legacy.read_bytes()
        self.assertEqual(run(), [*previous, selected_origin])
        self.assertEqual(legacy.read_bytes(), before)
        self.assertEqual(json.loads(local_cfg.read_text(encoding="utf-8"))["allowed_extension_ids"],
                         ["a" * 32, "b" * 32, selected])

        # Interrupt after the manifest write, before config/registry work. A retry keeps the
        # effective IDs from the new manifest even if the old file is already gone.
        manifest.unlink()
        local_cfg.unlink()
        self.assertEqual(run(finish=False), [*previous, selected_origin])
        self.assertFalse(local_cfg.exists())
        legacy.unlink()
        self.assertEqual(run(), [*previous, selected_origin])
        self.assertEqual(json.loads(local_cfg.read_text(encoding="utf-8"))["allowed_extension_ids"],
                         ["a" * 32, "b" * 32, selected])
        legacy.write_bytes(before)

        # Re-running has no legacy reimport even after the operator removes one old origin.
        config = json.loads(manifest.read_text(encoding="utf-8"))
        config["allowed_origins"] = [previous[1], selected_origin]
        manifest.write_text(json.dumps(config), encoding="utf-8")
        local_cfg.unlink()
        self.assertEqual(run(), [previous[1], selected_origin])
        self.assertEqual(json.loads(local_cfg.read_text(encoding="utf-8"))["allowed_extension_ids"],
                         ["b" * 32, selected])

        # A new manifest from a different installation is not a config fallback source.
        config["path"] = str(self.root / "another" / "gw_host.exe")
        manifest.write_text(json.dumps(config), encoding="utf-8")
        local_cfg.unlink()
        self.assertEqual(run(), [selected_origin])
        self.assertEqual(json.loads(local_cfg.read_text(encoding="utf-8"))["allowed_extension_ids"], [selected])

        # A pre-existing explicit allowlist remains authoritative over the imported browser origins.
        manifest.unlink()
        local_cfg.write_text(json.dumps({"allowed_extension_ids": ["b" * 32]}), encoding="utf-8")
        self.assertEqual(run(finish=False), [*previous, selected_origin])
        self.assertEqual(run(), [*previous, selected_origin])
        self.assertEqual(json.loads(local_cfg.read_text(encoding="utf-8"))["allowed_extension_ids"],
                         ["b" * 32, selected])

        # A nonempty explicit source didn't fall back, even if a disk value was invalid.
        for saved, env_ids in ((["not-an-id"], ""), ([], "b" * 32)):
            with self.subTest(saved=saved, env_set=bool(env_ids)):
                manifest.unlink()
                local_cfg.write_text(json.dumps({"allowed_extension_ids": saved}), encoding="utf-8")
                self.assertEqual(run(env_ids), [*previous, selected_origin])
                self.assertEqual(json.loads(local_cfg.read_text(encoding="utf-8"))["allowed_extension_ids"], [selected])

        for overrides in ({"path": str(self.root / "another" / "gw_host.exe")},
                          {"name": "com.example.another_host"}, {"type": "other"},
                          {"path": "gw_host.exe"}, {"name": [match[1]]}):
            with self.subTest(legacy_fields=overrides):
                manifest.unlink()
                local_cfg.unlink()
                legacy.write_text(json.dumps({**old_config, **overrides}), encoding="utf-8")
                self.assertEqual(run(), [selected_origin])
                self.assertEqual(json.loads(local_cfg.read_text(encoding="utf-8"))["allowed_extension_ids"],
                                 [selected])


    def test_private_check_ps1_windows_powershell_parse(self):
        self._assert_powershell_parses("check.ps1")

    def _assert_powershell_parses(self, name):
        cmd = ("$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("
               f"(Resolve-Path '{name}').Path,[ref]$null,[ref]$e); if ($e) {{ $e; exit 1 }}")
        result = subprocess.run(["powershell.exe", "-NoProfile", "-Command", cmd], cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout)

    def _activation_failure(self, mode):
        # 保留真实 PS 5.1 生命周期调用、Python restore 分支和目录交换。
        import sys
        (self.root / "fixture.py").write_text("""
import os
import sys
from pathlib import Path
sys.path.insert(0, os.getcwd())
from scripts import upgrade_state_backup as lifecycle

mode, op = os.environ["ROLLBACK_CASE"], sys.argv[1]
base = Path(os.environ["LOCALAPPDATA"])
state = base / "GeminiGateway/state"
if op == "select-project":
    out = Path(sys.argv[sys.argv.index("--output") + 1])
    lifecycle.save_json(out, {"ok": True, "project_dir": str(base / "project")})
    sys.exit(0)
if op == "verify":
    if mode == "prepare_error":
        (base / "verified").touch()
        sys.exit(0)
    if not (base / "verify-attempted").exists():
        (base / "verify-attempted").touch()
        if mode != "lost_record":
            record = dict(pid=22, started_at="test", boot_py_fingerprint="test", origin=lifecycle.LOCAL)
            lifecycle.save_json(state / "instance.json", record)
        sys.exit(1)
    (base / "verified").touch()
    sys.exit(0)
archive = Path(sys.argv[2])
if op == "prepare":
    (archive / "snapshot").mkdir()
    (archive / "snapshot" / "original").touch()
    if mode not in ("offline", "not_attempted"):
        lifecycle.save_json(archive / "running.json", {"origin": lifecycle.LOCAL})
    sys.exit(1 if mode == "prepare_error" else 0)
assert op == "restore"
(archive / "restored").touch()
# 按模式模拟回环监听和 PID 退出状态；不接触真实服务。
lifecycle.listeners = lambda: {8787: 22} if mode == "bind_incomplete" else {}
lifecycle.process_alive = lambda pid: pid == 22 and mode in ("prelisten", "alive", "retry_failed")
if mode == "restore_error":
    (archive / "recovered").mkdir()  # 占用暂存路径，令真实恢复失败。
sys.exit(lifecycle.main())
""", encoding="utf-8")
        harness = r"""
        $ErrorActionPreference='Stop'
        $text=[IO.File]::ReadAllText((Resolve-Path 'setup.ps1'))
        $text=$text.Replace('"$Root\.venv\Scripts\python.exe"', '$env:TEST_PYTHON')
        . ([scriptblock]::Create($text.Substring(0,$text.LastIndexOf([char]10 + "Invoke-Setup"))))
        function Test-Package {}
        function Set-DownloadProxy {}
        function New-Runtime {}
        function Copy-Package($source,$destination) {
            [void][IO.Directory]::CreateDirectory("$destination\scripts")
            [IO.File]::Copy("$env:LOCALAPPDATA\fixture.py", "$destination\scripts\upgrade_state_backup.py")
        }
        $script:starts=0
        function Start-Installed {
            $script:starts++
            if ($script:starts -eq 1) {
                if ($env:ROLLBACK_CASE -in 'prelisten','bind_incomplete','retry_failed') {
                    if ($env:ROLLBACK_CASE -eq 'retry_failed') {
                        [IO.File]::WriteAllText("$state\instance.json",'{"pid":21,"origin":"http://127.0.0.1:8787","started_at":"old","boot_py_fingerprint":"old"}',$utf8)
                    }
                    throw 'fake boot failure'
                }
            } elseif (!(Test-Path "$app\old")) { throw 'wrong program restarted' }
        }
        Initialize-State
        $acl=[IO.Directory]::GetAccessControl($state)
        if (!$acl.AreAccessRulesProtected -or $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]).Count -ne 1) { throw 'ACL' }
        Copy-Package '' $app
        [IO.File]::WriteAllText("$app\old",'old-version')
        if ($env:ROLLBACK_CASE -eq 'not_attempted') { $manifest = $base }
        try { Install-Package ('a'*32); throw 'unexpected success' }
        catch { [IO.File]::WriteAllText("$base\failure",$_.Exception.Message,$utf8) }
        [IO.File]::WriteAllText("$base\starts",[string]$script:starts)
        """
        proc = subprocess.run(["powershell.exe", "-NoProfile", "-Command", harness], cwd=ROOT,
                              env=dict(os.environ, LOCALAPPDATA=str(self.root), TEST_PYTHON=sys.executable,
                                       ROLLBACK_CASE=mode), capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        base = self.root / "GeminiGateway"
        archive, = (base / "state/backups").iterdir()
        if mode == "prepare_error":
            self.assertFalse((archive / "restored").exists())
            self.assertEqual((base / "starts").read_text(), "1")
            self.assertTrue((self.root / "verified").exists())
            self.assertIn("生命周期操作失败：prepare", (base / "failure").read_text("utf-8"))
            return base / "app", archive
        self.assertTrue((archive / "restored").exists())
        self.assertTrue((archive / "snapshot/original").exists())
        failure = (base / "failure").read_text("utf-8")
        if mode in ("prelisten", "bind_incomplete", "retry_failed", "alive", "lost_record"):
            self.assertIn("已中止回滚", failure)
            self.assertIn("人工核对", failure)
        elif mode == "not_attempted":
            self.assertNotEqual(failure, "unexpected success")
        else:
            self.assertEqual(failure, "生命周期操作失败：verify")
        starts = 2 if mode == "running" else (0 if mode == "not_attempted" else 1)
        self.assertEqual((base / "starts").read_text(), str(starts))
        self.assertEqual((self.root / "verified").exists(), mode == "running")
        return base / "app", archive

    def test_prepare_failure_restarts_only_confirmed_old_instance(self):
        app, _ = self._activation_failure("prepare_error")
        self.assertEqual((app / "old").read_text(), "old-version")

    def test_powershell_activation_failure_rolls_back_owned_app(self):
        original_root = self.root
        for mode in ("offline", "not_attempted"):
            with self.subTest(mode=mode):
                self.root = original_root / mode
                self.root.mkdir()
                app, archive = self._activation_failure(mode)
                self.assertEqual((app / "old").read_text(), "old-version")
                self.assertTrue((app.parent / "state/original").exists())

    def test_rollback_stop_failed_keeps_both_programs_in_place(self):
        original_root = self.root
        for mode in ("prelisten", "bind_incomplete", "retry_failed", "alive", "lost_record"):
            with self.subTest(mode=mode):
                self.root = original_root / mode
                self.root.mkdir()
                app, archive = self._activation_failure(mode)
                self.assertTrue((app / ".install-id").exists())
                self.assertEqual((archive / "app/old").read_text(), "old-version")
                self.assertFalse((archive / "failed-app").exists())
                self.assertFalse((app.parent / "state/original").exists())

    def test_rollback_restore_failed_switches_directory_without_restart(self):
        app, archive = self._activation_failure("restore_error")
        self.assertEqual((app / "old").read_text(), "old-version")
        self.assertTrue((archive / "failed-app/.install-id").exists())
        self.assertIn("禁止自动重启", (app.parent / "state/install.log").read_text("utf-8"))

    def test_rollback_restored_running_instance_restarts_and_verifies(self):
        app, archive = self._activation_failure("running")
        self.assertEqual((app / "old").read_text(), "old-version")
        self.assertTrue((app.parent / "state/original").exists())
        self.assertTrue((archive / "failed-app/.install-id").exists())

    def test_empty_or_corrupt_instance_receipt_cannot_prove_shutdown(self):
        from scripts import upgrade_state_backup as lifecycle

        receipt = self.root / "instance.json"
        with patch.object(lifecycle, "listeners", return_value={}), \
                patch.object(lifecycle, "process_alive") as process_alive:
            for value in ({}, None, [], {"pid": 22}):
                with self.subTest(value=value):
                    lifecycle.save_json(receipt, value)
                    with self.assertRaisesRegex(RuntimeError, "实例记录无效"):
                        lifecycle.stop_instance(self.root)
            process_alive.assert_not_called()
            receipt.unlink()
            with self.assertRaisesRegex(RuntimeError, "缺少已交接实例记录"):
                lifecycle.stop_instance(self.root, require_record=True)
            lifecycle.stop_instance(self.root)  # 确认从未启动且回环端口未占用。

    def test_login_json_and_funnel_conflict_fail_closed(self):
        with self.assertRaises(ValueError):
            list(public_url.login_urls(['{"AuthURL": "https://login.tailscale.com/unfinished']))
        with patch.object(public_url, "serve_config", return_value={"TCP": {"443": {"HTTPS": True}}}), \
                patch.object(public_url, "run_tailscale") as cli:
            with self.assertRaises(RuntimeError):
                public_url.ensure_funnel("host.ts.net", self.root / "funnel.json")
            cli.assert_not_called()

    def test_force_refresh_bypasses_funnel_cache(self):
        config = {"AllowFunnel": {"host:443": True},
                  "Web": {"host:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}}}}
        with patch.object(public_url, "_FUNNEL_CACHE", {}), \
                patch.object(public_url, "_query_tailscale_localapi_windows"), \
                patch.object(public_url, "_parse_http_json_response", side_effect=[{}, config]):
            self.assertFalse(public_url.probe_funnel_active())
            self.assertFalse(public_url.probe_funnel_active())
            self.assertTrue(public_url.probe_funnel_active(force_refresh=True))

    def test_uninstall_rechecks_idle_and_uses_only_admin_port(self):
        from scripts import upgrade_state_backup as lifecycle
        record = dict(pid=22, started_at="2026-01-01", boot_py_fingerprint="abcd", origin=lifecycle.LOCAL)
        lifecycle.save_json(self.root / "instance.json", record)
        ports = {8787: 22, 8788: 22}
        identity = {k: record[k] for k in record if k != "origin"}
        # 缺口令时 fail-closed，不发任何停机请求
        with patch.object(lifecycle, "listeners", return_value=ports), \
                patch.object(lifecycle, "health", return_value=identity), \
                patch("http.client.HTTPConnection") as http, patch.dict(os.environ, GATEWAY_LOGIN_PASSWORD=""):
            with self.assertRaisesRegex(RuntimeError, "口令"):
                lifecycle.stop_instance(self.root)
            http.assert_not_called()

        class _Resp:
            def __init__(self, status, body, cookies=None):
                self.status = status
                self._body = body
                self.headers = self
                self._cookies = cookies or []

            def read(self, _n=-1):
                return self._body

            def get_all(self, name):
                return self._cookies if name.lower() == "set-cookie" else []

        login_resp = _Resp(303, b"", ["gw_admin_session=tok123; HttpOnly; SameSite=Strict; Path=/admin"])
        shutdown_resp = _Resp(200, b'{"ok":true,"shutting_down":true}')
        with patch.object(lifecycle, "listeners", return_value=ports), \
                patch.object(lifecycle, "health", return_value=identity), \
                patch("http.client.HTTPConnection") as http, patch.dict(os.environ, GATEWAY_LOGIN_PASSWORD="pw"):
            http.return_value.getresponse.side_effect = [login_resp, _Resp(409, b"{}")]
            with self.assertRaisesRegex(RuntimeError, "任务"):
                lifecycle.stop_instance(self.root)
            self.assertTrue((self.root / "instance.json").exists())
        with patch.object(lifecycle, "listeners", side_effect=[ports, ports, ports, {}]), \
                patch.object(lifecycle, "health", return_value=identity) as health, \
                patch.object(lifecycle, "process_alive", return_value=False), \
                patch("http.client.HTTPConnection") as http, \
                patch.dict(os.environ, GATEWAY_LOGIN_PASSWORD="pw"):
            conn = http.return_value
            conn.getresponse.side_effect = [login_resp, shutdown_resp]
            lifecycle.stop_instance(self.root)
            health.assert_called_once_with(lifecycle.LOCAL, idle=True)
            self.assertEqual([c.args[:2] for c in http.call_args_list], [("127.0.0.1", 8788), ("127.0.0.1", 8788)])
            login_req, shutdown_req = conn.request.call_args_list
            self.assertEqual(login_req.args[:2], ("POST", "/login"))
            self.assertEqual(login_req.args[3]["Origin"], lifecycle.ADMIN)
            self.assertEqual(login_req.args[3]["Sec-Fetch-Site"], "same-origin")
            self.assertEqual(shutdown_req.args[:2], ("POST", "/admin/api/shutdown"))
            self.assertEqual(json.loads(shutdown_req.args[2]), {"if_idle": True})
            self.assertEqual(shutdown_req.args[3]["X-Gateway-CSRF"], "1")
            self.assertEqual(shutdown_req.args[3]["Cookie"], "gw_admin_session=tok123")
            self.assertFalse((self.root / "instance.json").exists())

    def test_admin_listener_on_wildcard_is_rejected(self):
        from scripts import upgrade_state_backup as lifecycle
        with patch("subprocess.run", return_value=subprocess.CompletedProcess(
                [], 0, stdout=b" TCP   0.0.0.0:8788  0.0.0.0:0  LISTENING  123\n")):
            with self.assertRaisesRegex(RuntimeError, "123"):
                lifecycle.listeners()

    def test_temp_archive_is_rejected_before_install(self):
        temp = self.root / "archive"
        temp.mkdir()
        (temp / "Install.cmd").write_bytes((ROOT / "Install.cmd").read_bytes())
        proc = subprocess.run(["cmd.exe", "/d", "/c", "Install.cmd"], input=b"\r\n", capture_output=True,
                              env=dict(os.environ, TEMP=str(self.root), LOCALAPPDATA=str(self.root)),
                              cwd=temp, timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("解压", proc.stdout.decode("utf8", "replace"))
        self.assertFalse((self.root / "GeminiGateway").exists())

    def test_gateway_worker_aborts_only_its_unaccepted_boot(self):
        import sys
        code = """
import sys, time, runpy
from autostart_launcher import worker
runpy.run_path = lambda *a, **kw: time.sleep(10)
worker(sys.argv[1], [])
"""
        pidfile = self.root / "new.pid"
        proc = subprocess.run([sys.executable, "-B", "-c", code, str(pidfile)], cwd=ROOT,
                              input=b"", timeout=5, capture_output=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stderr, b"")

    def test_project_cannot_contain_gateway_secrets(self):
        state = self.root / "gateway/state"
        state.mkdir(parents=True)
        path = state / "projects.json"
        with self.assertRaises(ValueError):
            folder_picker.resolve_project(path, str(self.root), protected_root=state.parent)
        self.assertFalse(path.exists())

    def test_uv_hash_mismatch_fails_before_any_runtime_command(self):
        (self.root / "uv.exe").write_bytes(b"not an executable")
        (self.root / "uv.exe.sha256").write_text("0" * 64)
        harness = r"""
        $ErrorActionPreference='Stop'
        $text=[IO.File]::ReadAllText((Resolve-Path 'setup.ps1'))
        . ([scriptblock]::Create($text.Substring(0,$text.LastIndexOf([char]10 + "Invoke-Setup"))))
        function Invoke-Uv { throw 'unverified command' }
        try { New-Runtime $env:LOCALAPPDATA; throw 'unexpected success' }
        catch { if ($_.Exception.Message -notmatch 'SHA256') { throw }; exit 0 }
        """
        proc = subprocess.run(["powershell.exe", "-NoProfile", "-Command", harness], cwd=ROOT,
                              env=dict(os.environ, LOCALAPPDATA=str(self.root)), capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("gbk", "replace"))

    def test_cmd_wrappers_forward_exit_codes_in_paths_with_spaces(self):
        bundle = self.root / "解压 package"
        bundle.mkdir()
        scratch = self.root / "temp"
        scratch.mkdir()
        (bundle / "setup.ps1").write_text("param([switch]$Uninstall)\nif ($Uninstall) {exit 0}\nexit 7")
        for name, code in (("Install.cmd", 7), ("Uninstall.cmd", 0)):
            (bundle / name).write_bytes((ROOT / name).read_bytes())
            proc = subprocess.run(["cmd.exe", "/d", "/c", name], input=b"\r\n", capture_output=True,
                                  env=dict(os.environ, TEMP=str(scratch), LOCALAPPDATA=str(self.root)),
                                  cwd=bundle, timeout=15)
            self.assertEqual(proc.returncode, code, proc.stderr)
            self.assertFalse(proc.stderr)

    @staticmethod
    def _decode_ps_output(data: bytes) -> str:
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data.decode("gbk", "replace")

    def _run_fresh_install_precheck(self, *, project_dir="", pick_return=("", ""), with_existing_app=False):
        """在真实 PS 5.1 setup.ps1 流程下执行目录预选与校验，仅桩化弹窗交互与环境准备。"""
        import sys
        wrapper = self.root / "select_wrapper.py"
        wrapper.write_text(
            "import json, os, sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "import folder_picker\n"
            "from scripts import upgrade_state_backup as lifecycle\n"
            "picked = json.loads(os.environ['TEST_PICK_RETURN'])\n"
            "folder_picker.pick_folder = lambda title, timeout_s=120: (picked[0], picked[1])\n"
            "raise SystemExit(lifecycle.main())\n",
            encoding="utf-8",
        )
        harness = r"""
        $ErrorActionPreference='Stop'
        $text=[IO.File]::ReadAllText((Resolve-Path 'setup.ps1'))
        $text=$text.Replace('"$Root\.venv\Scripts\python.exe"', '$env:TEST_PYTHON')
        . ([scriptblock]::Create($text.Substring(0,$text.LastIndexOf([char]10 + "Invoke-Setup"))))
        if ($env:TEST_PROJECT_DIR) { $ProjectDir = $env:TEST_PROJECT_DIR }
        function Test-Package {}
        function Set-DownloadProxy {}
        function New-Runtime {}
        function Copy-Package($source,$destination) {
            [void][IO.Directory]::CreateDirectory("$destination\scripts")
            [IO.File]::Copy("$env:LOCALAPPDATA\select_wrapper.py", "$destination\scripts\upgrade_state_backup.py")
        }
        $script:starts=0
        function Start-Installed { $script:starts++; throw 'should not start' }
        Initialize-State
        if ($env:TEST_EXISTING_APP -eq '1') {
            [void][IO.Directory]::CreateDirectory($app)
            [IO.File]::WriteAllText("$app\old",'existing-app',$utf8)
        }
        try { Install-Package ('b'*32); throw 'unexpected success' }
        catch { [IO.File]::WriteAllText("$base\failure",$_.Exception.Message,$utf8) }
        [IO.File]::WriteAllText("$base\starts",[string]$script:starts,$utf8)
        """
        env = dict(
            os.environ,
            LOCALAPPDATA=str(self.root),
            TEST_PYTHON=sys.executable,
            TEST_PROJECT_DIR=project_dir,
            TEST_PICK_RETURN=json.dumps(list(pick_return)),
            TEST_EXISTING_APP="1" if with_existing_app else "0",
            GATEWAY_PROJECT_DIR="",
        )
        proc = subprocess.run(["powershell.exe", "-NoProfile", "-Command", harness], cwd=ROOT,
                              env=env, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, self._decode_ps_output(proc.stderr))
        base = self.root / "GeminiGateway"
        return base, (base / "failure").read_text("utf-8"), (base / "starts").read_text("utf-8")

    def test_fresh_install_cancel_project_selection_leaves_no_partial_install(self):
        from scripts import upgrade_state_backup as lifecycle

        # 验证底层 persist=False 与 select-project 取消语义。
        projects_file = self.root / "standalone_state" / "projects.json"
        projects_file.parent.mkdir(parents=True)
        with patch.dict(os.environ, GATEWAY_PROJECT_DIR=""), \
                patch.object(folder_picker, "pick_folder", return_value=("", "")):
            with self.assertRaises(folder_picker.ProjectSelectionCancelled):
                folder_picker.resolve_project(projects_file, interactive=True,
                                              protected_root=self.root / "standalone_state", persist=False)
            out_file = self.root / "cancel_result.json"
            code = lifecycle.select_project(projects_file.parent, interactive=True, output=out_file)
            self.assertEqual(code, lifecycle.PROJECT_CANCELLED)
            payload = json.loads(out_file.read_text("utf-8"))
            self.assertFalse(payload["ok"])
            self.assertTrue(payload["cancelled"])
            self.assertIn("已取消选择项目", payload["error"])
        self.assertFalse(projects_file.exists())

        # 验证端到端 setup.ps1 首装取消选目录：不切 app、不写 installation.json、不触发 41 中止回滚。
        base, failure, starts = self._run_fresh_install_precheck(pick_return=("", ""))
        self.assertEqual(failure, "已取消选择项目")
        self.assertNotIn("已中止回滚", failure)
        self.assertEqual(starts, "0")
        self.assertFalse((base / "app").exists())
        self.assertFalse((base / "state/installation.json").exists())
        self.assertFalse((base / "state/projects.json").exists())
        self.assertFalse((base / "state/backups").exists())
        self.assertEqual(list(base.glob("stage-*")), [])

    def test_fresh_install_invalid_project_dir_fails_cleanly_before_activation(self):
        not_a_dir = self.root / "plain_file.txt"
        not_a_dir.write_text("x", encoding="utf-8")
        missing_dir = self.root / "does_not_exist"
        original_root = self.root
        cases = [
            ("missing_param", dict(project_dir=str(missing_dir)), "目录不存在"),
            ("protected_overlap", dict(project_dir=str(original_root / "protected_overlap")), "重叠"),
            ("picked_file", dict(pick_return=(str(not_a_dir), "")), "不是有效目录"),
        ]
        for label, kwargs, expected_msg in cases:
            with self.subTest(case=label):
                self.root = original_root / label
                self.root.mkdir()
                base, failure, starts = self._run_fresh_install_precheck(**kwargs)
                self.assertIn(expected_msg, failure)
                self.assertNotIn("已中止回滚", failure)
                self.assertEqual(starts, "0")
                self.assertFalse((base / "app").exists())
                self.assertFalse((base / "state/installation.json").exists())
                self.assertFalse((base / "state/projects.json").exists())
                self.assertFalse((base / "state/backups").exists())
                self.assertEqual(list(base.glob("stage-*")), [])

        # 升级场景传入无效目录时，应保留原程序目录且不触发停机备份。
        self.root = original_root / "upgrade_invalid"
        self.root.mkdir()
        base, failure, starts = self._run_fresh_install_precheck(
            project_dir=str(missing_dir), with_existing_app=True,
        )
        self.assertIn("目录不存在", failure)
        self.assertEqual(starts, "0")
        self.assertEqual((base / "app/old").read_text("utf-8"), "existing-app")
        self.assertFalse((base / "state/backups").exists())

    def test_early_validation_failure_preserves_error_without_state_dir(self):
        # 1) 架构检查在 $state 建立前失败，外层 catch 调用 Write-Stage 不得因目录缺失掩盖原始错误。
        env_x86 = dict(os.environ, LOCALAPPDATA=str(self.root / "arch"), PROCESSOR_ARCHITECTURE="x86")
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "setup.ps1")],
            cwd=ROOT, env=env_x86, capture_output=True, timeout=20,
        )
        combined = self._decode_ps_output(proc.stdout) + self._decode_ps_output(proc.stderr)
        self.assertEqual(proc.returncode, 1, combined)
        self.assertIn("仅支持 Windows x64，请使用 64 位 PowerShell", combined)
        self.assertNotIn("DirectoryNotFoundException", combined)
        self.assertFalse((self.root / "arch/GeminiGateway").exists())

        # 2) -Uninstall 无安装记录在 $state 建立前失败，同样保留原始报错且不凭空创建目录。
        env_uninst = dict(os.environ, LOCALAPPDATA=str(self.root / "uninst"))
        proc2 = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "setup.ps1"), "-Uninstall"],
            cwd=ROOT, env=env_uninst, capture_output=True, timeout=20,
        )
        combined2 = self._decode_ps_output(proc2.stdout) + self._decode_ps_output(proc2.stderr)
        self.assertEqual(proc2.returncode, 1, combined2)
        self.assertIn("无本安装记录", combined2)
        self.assertNotIn("DirectoryNotFoundException", combined2)
        self.assertFalse((self.root / "uninst/GeminiGateway").exists())

        # 3) Write-Stage 在日志父目录不存在时安全降级到控制台输出，不抛异常。
        harness = r"""
        $ErrorActionPreference='Stop'
        $text=[IO.File]::ReadAllText((Resolve-Path 'setup.ps1'))
        . ([scriptblock]::Create($text.Substring(0,$text.LastIndexOf([char]10 + "Invoke-Setup"))))
        Write-Stage '早期日志降级测试'
        """
        proc3 = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", harness],
            cwd=ROOT, env=dict(os.environ, LOCALAPPDATA=str(self.root / "stage_only")),
            capture_output=True, timeout=15,
        )
        out3 = self._decode_ps_output(proc3.stdout) + self._decode_ps_output(proc3.stderr)
        self.assertEqual(proc3.returncode, 0, out3)
        self.assertIn("早期日志降级测试", out3)
        self.assertFalse((self.root / "stage_only/GeminiGateway").exists())

    def test_prepare_keeps_instance_record_when_running_json_write_fails(self):
        from scripts import upgrade_state_backup as lifecycle

        base = self.root / "GeminiGateway"
        state = base / "state"
        archive = state / "backups/upgrade_write_fail"
        (state / "data").mkdir(parents=True)
        archive.mkdir(parents=True)
        record = {
            "pid": 4321,
            "origin": lifecycle.LOCAL,
            "started_at": "2026-01-01T00:00:00Z",
            "boot_py_fingerprint": "fp-test",
        }
        instance_file = state / "instance.json"
        lifecycle.save_json(instance_file, record)
        lifecycle.save_json(state / "data/credentials.json", {"login_password": "secret"})

        # 1) stop_instance(unlink_record=False) 确认停机后仍保留 instance.json
        ports_seq = [{8787: 4321, 8788: 4321}, {8787: 4321, 8788: 4321}, {}]
        with patch.object(lifecycle, "current_instance", return_value=record), \
                patch.object(lifecycle, "listeners", side_effect=ports_seq), \
                patch.object(lifecycle, "admin_login", return_value="sess-tok"), \
                patch.object(lifecycle, "local_json", return_value={"ok": True, "shutting_down": True}), \
                patch.object(lifecycle, "process_alive", return_value=False):
            stopped = lifecycle.stop_instance(state, unlink_record=False)
        self.assertEqual(stopped, record)
        self.assertTrue(instance_file.is_file(), "unlink_record=False 不应提前删除 instance.json")

        # 2) prepare 写 running.json 失败时，instance.json 恢复线索仍保留且不生成 running.json
        with patch.dict(os.environ, LOCALAPPDATA=str(self.root)), \
                patch("sys.argv", ["upgrade", "prepare", str(archive)]), \
                patch.object(lifecycle, "stop_instance", return_value=record) as stop_mock, \
                patch.object(lifecycle, "save_json", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                lifecycle.main()
        stop_mock.assert_called_once_with(state, unlink_record=False)
        self.assertTrue(instance_file.is_file(), "running.json 写入失败时必须保留 instance.json 供恢复核对")
        self.assertFalse((archive / "running.json").exists())

    def test_rollback_failure_preserves_original_install_exception(self):
        import sys

        # 1) restore 停机未确认时，外层错误同时保留原始安装失败原因与回滚中止原因
        self.root = self.root / "stop_failed_combo"
        self.root.mkdir()
        app, _ = self._activation_failure("alive")
        failure_text = (app.parent / "failure").read_text("utf-8")
        self.assertIn("生命周期操作失败：verify", failure_text)
        self.assertIn("已中止回滚", failure_text)

        # 2) 恢复旧服务 Start-Installed 自身抛错时，汇总回滚错误与原始安装失败，绝不吞掉原异常
        combo_root = self.root.parent / "recover_boom"
        combo_root.mkdir()
        (combo_root / "fixture.py").write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, os.getcwd())\n"
            "from scripts import upgrade_state_backup as lifecycle\n"
            "op = sys.argv[1]\n"
            "base = Path(os.environ['LOCALAPPDATA'])\n"
            "state = base / 'GeminiGateway/state'\n"
            "if op == 'select-project':\n"
            "    out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
            "    lifecycle.save_json(out, {'ok': True, 'project_dir': str(base / 'project')})\n"
            "    sys.exit(0)\n"
            "if op == 'prepare':\n"
            "    archive = Path(sys.argv[2])\n"
            "    (archive / 'snapshot').mkdir()\n"
            "    (archive / 'snapshot/original').touch()\n"
            "    lifecycle.save_json(archive / 'running.json', {'origin': lifecycle.LOCAL})\n"
            "    sys.exit(0)\n"
            "if op == 'verify':\n"
            "    lifecycle.save_json(state / 'instance.json', {'pid': 22, 'started_at': 't', 'boot_py_fingerprint': 'f', 'origin': lifecycle.LOCAL})\n"
            "    sys.exit(1)\n"
            "if op == 'restore':\n"
            "    lifecycle.listeners = lambda: {}\n"
            "    lifecycle.process_alive = lambda pid: False\n"
            "    sys.exit(lifecycle.main())\n",
            encoding="utf-8",
        )
        harness = r"""
        $ErrorActionPreference='Stop'
        $text=[IO.File]::ReadAllText((Resolve-Path 'setup.ps1'))
        $text=$text.Replace('"$Root\.venv\Scripts\python.exe"', '$env:TEST_PYTHON')
        . ([scriptblock]::Create($text.Substring(0,$text.LastIndexOf([char]10 + "Invoke-Setup"))))
        function Test-Package {}
        function Set-DownloadProxy {}
        function New-Runtime {}
        function Copy-Package($source,$destination) {
            [void][IO.Directory]::CreateDirectory("$destination\scripts")
            [IO.File]::Copy("$env:LOCALAPPDATA\fixture.py", "$destination\scripts\upgrade_state_backup.py")
        }
        $script:starts=0
        function Start-Installed {
            $script:starts++
            if ($script:starts -eq 2) { throw 'old service restart boom' }
        }
        Initialize-State
        Copy-Package '' $app
        [IO.File]::WriteAllText("$app\old",'old-version')
        try { Install-Package ('b'*32); throw 'unexpected success' }
        catch { [IO.File]::WriteAllText("$base\failure",$_.Exception.Message,$utf8) }
        """
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", harness],
            cwd=ROOT,
            env=dict(os.environ, LOCALAPPDATA=str(combo_root), TEST_PYTHON=sys.executable),
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, self._decode_ps_output(proc.stderr))
        combined_err = (combo_root / "GeminiGateway/failure").read_text("utf-8")
        self.assertIn("生命周期操作失败：verify", combined_err)
        self.assertIn("old service restart boom", combined_err)
