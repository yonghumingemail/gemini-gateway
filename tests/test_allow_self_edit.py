"""开发者自编辑只改变项目根准入；不授予写入、命令或自派发权限。"""

import json
import os
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest import mock

import config
import exec_guard
import main_v3
import path_guard
from admin import projects_store as store


class TestAllowSelfEdit(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.base / "app" / "gateway"
        self.root.mkdir(parents=True)
        self.home = self.base / "home"
        self.state = self.base / "state"
        self.guides = self.base / "user-guides"
        self.env = {
            "GW_STATE_DIR": str(self.state), "GW_USER_WORKFLOWS_DIR": str(self.guides),
            "HOME": str(self.home), "USERPROFILE": str(self.home), "GATEWAY_LOGIN_PASSWORD": "fixture-only-password",
        }
        self.enterContext(mock.patch.object(os, "environ", self.env))
        self.enterContext(mock.patch.object(store, "_GATEWAY_ROOT", self.root))
        # 使用真实 JSON 解析器，但不读取开发机的本地配置或扩展清单。
        local = partial(config.load_local_config, self.root)
        for module in (config, main_v3):
            self.enterContext(mock.patch.object(module, "load_local_config", local))
        self.enterContext(mock.patch.object(config, "_load_native_host_extension_ids", return_value=[]))

    def local(self, **values):
        (self.root / "config.local.json").write_text(json.dumps(values), encoding="utf-8")

    def test_default_and_strict_local_boolean_with_env_precedence(self):
        self.assertIs(config.GatewayConfig().allow_self_edit, False)
        self.assertIsNotNone(store.validate_project_root_path(str(self.root)))
        for value, override, enabled in (
            (True, None, True), (False, None, False), ("true", None, False), (1, None, False),
            (False, "1", True), (True, "0", False), (True, "invalid", False),
        ):
            with self.subTest(value=value, override=override):
                self.local(allow_self_edit=value)
                self.env.pop("GATEWAY_ALLOW_SELF_EDIT", None)
                if override is not None:
                    self.env["GATEWAY_ALLOW_SELF_EDIT"] = override
                cfg = config.load_config(["--project-dir", str(self.root), "--data-dir", str(self.state),
                                          "--public-base-url", "https://node.example"])
                self.assertIs(cfg.allow_self_edit, enabled)
                self.assertIs(cfg.allow_self_dispatch, False)
                self.assertIs(store.validate_project_root_path(str(self.root)) is None, enabled)

    def test_explicit_config_wins_and_self_dispatch_cannot_grant_edit(self):
        for value, expected in ((True, True), (False, False), ("true", False), (1, False)):
            with self.subTest(value=value):
                self.env["GATEWAY_ALLOW_SELF_EDIT"] = "0" if expected else "1"
                cfg = config.GatewayConfig(allow_self_edit=value, allow_self_dispatch=not expected,
                                           data_dir=self.state)
                self.assertIs(store.validate_project_root_path(str(self.root), config=cfg) is None, expected)
                self.assertEqual(store.lookup_project_entry("app", {"App": str(self.root)}, config=cfg)[1],
                                 self.root if expected else None)

    def test_exact_gateway_only_and_protected_roots(self):
        cfg = config.GatewayConfig(allow_self_edit=True, state_dirs=(self.root / "data", self.state))
        self.assertEqual(store.resolve_project_root_path(str(self.root), config=cfg), (self.root, None))
        self.assertIsNotNone(store.validate_project_root_path(self.root.anchor, config=cfg))
        for directory in (self.root.parent, self.home / ".ssh",
                          self.guides, self.state, self.state / "data", self.root / "data",
                          self.root / "data-gpt", self.root / "runtime", self.root / ".venv",
                          self.root / "workflows", self.root / "admin"):
            with self.subTest(directory=directory):
                directory.mkdir(parents=True, exist_ok=True)
                self.assertIsNotNone(store.validate_project_root_path(str(directory), config=cfg))
        sibling = self.root.with_name("gateway-other")
        sibling.mkdir()
        self.assertIsNone(store.validate_project_root_path(str(sibling), config=cfg))

    def test_only_guarded_state_locations_can_overlap_gateway(self):
        cfg = config.GatewayConfig(allow_self_edit=True, projects_file=self.root / "projects.json")
        standard = tuple(self.root / name for name in ("data", "data-gpt", "runtime", "projects.json"))
        self.assertIsNone(store.validate_project_root_path(str(self.root), config=cfg, state_dirs=standard))
        for name in ("custom-state", "bootstrap-ticket.json", "custom-projects.json"):
            with self.subTest(name=name):
                self.assertIsNotNone(store.validate_project_root_path(
                    str(self.root), config=cfg, state_dirs=(*standard, self.root / name),
                ))

    def test_manifest_exception_requires_configured_file_role(self):
        manifest = self.root / "projects.json"
        cfg = config.GatewayConfig(allow_self_edit=True, state_dirs=(manifest,))
        self.assertIsNotNone(store.validate_project_root_path(str(self.root), config=cfg))
        cfg.projects_file = manifest
        self.assertIsNone(store.validate_project_root_path(str(self.root), config=cfg))
        self.assertIsNotNone(store.validate_project_root_path(
            str(self.root), config=cfg, state_dirs=(manifest, manifest),
        ))
        manifest.write_text("{}", encoding="utf-8")
        self.assertIsNone(store.validate_project_root_path(str(self.root), config=cfg))
        with mock.patch.object(Path, "lstat", side_effect=PermissionError("fixture")):
            self.assertIsNotNone(store.validate_project_root_path(str(self.root), config=cfg))

    def test_manifest_exception_never_covers_a_directory(self):
        manifest = self.root / "projects.json"
        manifest.mkdir()
        cfg = config.GatewayConfig(allow_self_edit=True, projects_file=manifest, state_dirs=(manifest,))
        self.assertIsNotNone(store.validate_project_root_path(str(self.root), config=cfg))

    def test_both_channels_on_explicit_and_registered_startup(self):
        self.assertIn("allow_self_edit", config.SHARED_CONFIG_FIELDS)
        config.validate_channel_config_partition()
        self.local(allow_self_edit=True)
        self.state.mkdir()
        manifest = {"projects": {"source": str(self.root)}, "default": "source"}
        (self.state / "projects.json").write_text(json.dumps(manifest), encoding="utf-8")
        for args in (["--project-dir", str(self.root)], []):
            with self.subTest(args=args):
                for channel in main_v3.load_v3_configs(["--public-base-url", "https://node.example", *args]):
                    self.assertEqual(channel.project_root, self.root)
                    self.assertIs(channel.allow_self_edit, True)
                    self.assertIs(channel.allow_self_dispatch, False)
                    self.assertIs(channel.allow_write, False)
                    self.assertIs(channel.is_exec_armed(), False)

    def test_root_permission_does_not_disable_file_or_cwd_guards(self):
        self.env["GATEWAY_ALLOW_SELF_EDIT"] = "1"
        self.assertIsNone(store.validate_project_root_path(str(self.root)))
        with mock.patch.object(path_guard, "_GATEWAY_ROOT", self.root):
            for name in ("data", "data-custom", "runtime"):
                (self.root / name).mkdir()
                with self.assertRaises(path_guard.PathEscapeError):
                    exec_guard.resolve_exec_cwd(self.root, name)
            for rel in ("data/sample", "data-custom/sample", "runtime/sample", ".git/config",
                        "config.local.json", "projects.json", "native-host/com.gemini_gateway.host.json", "native-host/com.example.gemini_gateway.json",
                        "keys/fixture.pem", "nested/tokens.json"):
                with self.subTest(rel=rel):
                    self.assertTrue(path_guard.is_sensitive_path(self.root, self.root / rel))
                    with self.assertRaises(path_guard.PathEscapeError):
                        path_guard.resolve_writable_path(self.root, rel)
            self.assertEqual(path_guard.resolve_writable_path(self.root, "example.py"), self.root / "example.py")
