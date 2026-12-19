"""Wave 2 (W2-C) 定向单测：事件循环、入队竞态、老库唯一索引迁移、契约对齐、通知刷新与 max_days=0 语义。"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from starlette.applications import Starlette
from starlette.testclient import TestClient

import admin
import admin.routes_actions as admin_routes_actions
import config as config_mod
import main_v3
import server as server_mod
from config import GatewayConfig, session_token
from v3_state.db import StateDB
from v3_state.oauth_repo import hash_token


class TestWave2EventLoopAndContracts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(server_mod.flush_diag_logs)
        self.tmp_path = Path(self._tmp.name)
        self.project_dir = self.tmp_path / "proj"
        self.project_dir.mkdir()
        self.data_dir = self.tmp_path / "data"
        self.data_dir.mkdir()

    def _make_config(self, *, allow_write: bool = False) -> GatewayConfig:
        return GatewayConfig(
            host="127.0.0.1",
            port=8787,
            public_base_url="https://demo.example.com",
            project_root=self.project_dir,
            data_dir=self.data_dir,
            login_password="secret-password",
            allow_write=allow_write,
            allowed_extension_ids=["abcdefghijklmnopabcdefghijklmnop"],
        )

    def test_p1_6_health_reads_extension_stamp_off_event_loop(self) -> None:
        cfg = self._make_config(allow_write=False)
        app = server_mod.build_app(cfg)

        stamp_tids: list[int] = []

        def _fake_stamp() -> str:
            stamp_tids.append(threading.get_ident())
            return "stamp-v2"

        with mock.patch.object(server_mod, "_read_extension_stamp", side_effect=_fake_stamp):
            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
            ) as client:
                resp = client.get("/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["extension_stamp"], "stamp-v2")
        self.assertIn("mcp_busy", body)
        self.assertIsInstance(body["mcp_busy"], bool)
        self.assertEqual(body["pid"], os.getpid())
        self.assertTrue(bool(body["started_at"]))
        self.assertNotIn("review_busy", body)
        self.assertNotIn("pending_review_actions", body)
        self.assertEqual(len(stamp_tids), 1)

    def test_p2_3_write_disabled_error_contract(self) -> None:
        cfg = self._make_config(allow_write=False)
        app = server_mod.build_app(cfg)
        tool = app.state.mcp._tool_manager.get_tool("write_file")
        self.assertIsNotNone(tool)

        res = asyncio.run(tool.fn("a.txt", "hello"))
        self.assertFalse(res["ok"])
        self.assertEqual(res.get("error_code"), "WRITE_DISABLED")
        self.assertIs(res.get("retryable"), False)
        self.assertIs(res.get("user_action_required"), True)
        self.assertIn("只读模式", str(res.get("error") or ""))

    def test_p2_3_main_v3_config_b_clones_mutable_containers(self) -> None:
        gw_root = self.tmp_path / "gw_root"
        gw_root.mkdir()
        (gw_root / "config.local.json").write_text(
            json.dumps(
                {
                    "allowed_public_origins": ["https://gemini.google.com"],
                    "allowed_extension_ids": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        data_a = self.tmp_path / "data_a"
        data_b = self.tmp_path / "data_b"
        env_overrides = {
            "GATEWAY_LOGIN_PASSWORD": "test-password-123",
            "GATEWAY_PUBLIC_URL": "https://gw.example.com",
            "GATEWAY_DATA_DIR_B": str(data_b),
        }
        with (
            mock.patch.dict(os.environ, env_overrides, clear=False),
            mock.patch.object(config_mod, "__file__", str(gw_root / "config.py")),
        ):
            cfg_a, cfg_b = main_v3.load_v3_configs(
                ["--project-dir", str(self.project_dir), "--data-dir", str(data_a)]
            )

        self.assertIsNot(cfg_a.allowed_public_origins, cfg_b.allowed_public_origins)
        self.assertIsNot(cfg_a.allowed_extension_ids, cfg_b.allowed_extension_ids)

        cfg_b.allowed_public_origins.append("https://evil.example")
        cfg_b.allowed_extension_ids.append("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

        self.assertEqual(cfg_a.allowed_public_origins, ["https://gemini.google.com"])
        self.assertEqual(cfg_a.allowed_extension_ids, ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"])

    def test_p2_5_admin_restore_notifies_local_write_with_project_root(self) -> None:
        cfg = self._make_config(allow_write=True)
        projects_path = self.tmp_path / "projects.json"
        other_root = self.tmp_path / "other_proj"
        other_root.mkdir()
        (other_root / "foo.py").write_text("x = 1\n", encoding="utf-8")

        events: list[tuple[Path, list[str], list[str]]] = []

        def _on_local_write(root: Path, changed: list[str], *, deleted: list[str] = ()) -> None:
            events.append((Path(root), list(changed), list(deleted)))

        routes = admin.build_admin_routes(
            cfg,
            projects_path,
            on_local_write=_on_local_write,
        )
        app = Starlette(routes=routes)
        cookie_val = session_token(cfg.login_password)
        headers = {"Origin": "http://127.0.0.1:8787"}

        with (
            mock.patch.object(
                admin_routes_actions,
                "restore_backup",
                return_value={
                    "ok": True,
                    "path": "foo.py",
                    "action": "restore_backup",
                    "project_root": str(other_root),
                },
            ),
            mock.patch.object(
                admin_routes_actions,
                "restore_batch",
                return_value={
                    "ok": True,
                    "project_root": str(other_root),
                    "restored": [
                        {"path": "foo.py", "action": "restore_backup"},
                        {"path": "gone.py", "action": "delete_created"},
                    ],
                },
            ),
        ):
            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
            ) as client:
                client.cookies.set(cfg.session_cookie, cookie_val)
                api_headers = {**headers, "X-Gateway-CSRF": "1"}
                r1 = client.post(
                    "/admin/api/action",
                    json={"op": "restore_backup", "backup_id": "b1"},
                    headers=api_headers,
                )
                r2 = client.post(
                    "/admin/restore_batch",
                    data={"batch_id": "batch1"},
                    headers=headers,
                    follow_redirects=False,
                )

        self.assertEqual(r1.status_code, 200)
        self.assertTrue(r1.json().get("ok"))
        self.assertEqual(r2.status_code, 303)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0], (other_root, ["foo.py"], []))
        self.assertEqual(events[1], (other_root, ["foo.py"], ["gone.py"]))


class TestWave2MigrationAndMaxDaysZero(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp_path = Path(self._tmp.name)

    def test_p2_8_upsert_oauth_token_overwrite_false_preserves_existing(self) -> None:
        data_dir = self.tmp_path / "oauth_data"
        data_dir.mkdir()
        db = StateDB(data_dir=data_dir)
        self.addCleanup(db.close)

        th = hash_token("raw-tok-1")
        db.upsert_oauth_token(
            "gemini",
            th,
            "access",
            "client_orig",
            '["read"]',
            "https://orig",
            9999999999,
            revoked_at=1234.0,
            created_at=1000.0,
        )
        # overwrite=False 不覆盖已有记录
        db.upsert_oauth_token(
            "gemini",
            th,
            "access",
            "client_new",
            '["write"]',
            "https://new",
            1111111111,
            revoked_at=None,
            created_at=2000.0,
            overwrite=False,
        )
        row = db.get_oauth_token("gemini", th)
        self.assertIsNotNone(row)
        self.assertEqual(row["client_id"], "client_orig")
        self.assertEqual(row["expires_at"], 9999999999)
        self.assertEqual(row["revoked_at"], 1234.0)

        # 默认 overwrite=True 允许更新
        db.upsert_oauth_token(
            "gemini",
            th,
            "access",
            "client_updated",
            '["read","write"]',
            "https://updated",
            8888888888,
            revoked_at=None,
            created_at=2000.0,
        )
        row2 = db.get_oauth_token("gemini", th)
        self.assertIsNotNone(row2)
        self.assertEqual(row2["client_id"], "client_updated")
        self.assertEqual(row2["expires_at"], 8888888888)


if __name__ == "__main__":
    unittest.main()
