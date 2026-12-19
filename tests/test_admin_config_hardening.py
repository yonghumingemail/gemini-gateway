"""Wave 1B 加固单测：覆盖 M10（项目表严格写前读取）、M11（开关先落盘再投影+并发串行）、M12（严格布尔输入）。"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from httpx import ASGITransport, AsyncClient
from starlette.applications import Starlette
from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import admin
import config as config_mod
from config import (
    GatewayConfig,
    load_allow_write,
    load_auto_kill_anomalies,
    load_exec_armed,
    session_token,
)

_BASE = "http://127.0.0.1:8787"


def _make_client(cfg: GatewayConfig, projects_path: Path, **extra_kwargs) -> TestClient:
    routes = admin.build_admin_routes(cfg, projects_path, **extra_kwargs)
    return TestClient(
        Starlette(routes=routes),
        base_url=_BASE,
        client=("127.0.0.1", 50000),
        headers={"Origin": _BASE, "X-Gateway-CSRF": "1", "X-Requested-With": "fetch"},
        cookies={cfg.session_cookie: session_token(cfg.login_password)},
        follow_redirects=False,
    )


class TestM10ProjectsStrictWriteSource(unittest.TestCase):
    """M10：所有写回 projects.json 的路径一律严格读取，损坏或读错时不覆写原文件。"""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.proj_a = self.base / "proj_a"
        self.proj_b = self.base / "proj_b"
        self.proj_a.mkdir()
        self.proj_b.mkdir()
        self.data_dir = self.base / "data"
        self.data_dir.mkdir()
        self.projects_path = self.base / "projects.json"
        self.cfg = GatewayConfig(
            public_base_url=_BASE,
            project_root=self.proj_a,
            data_dir=self.data_dir,
            login_password="pw",
            writable_projects=frozenset({"proj_a"}),
        )

    def test_update_projects_corrupt_or_unreadable_never_overwrites_disk(self) -> None:
        corrupt_cases = (
            ("corrupt_json", b"{not-json", None),
            ("non_dict_root", b"[]", None),
            ("non_dict_projects", b'{"projects":"bad"}', None),
            ("invalid_utf8", b"\xff\xfe", None),
            ("permission_error", b'{"projects":{"proj_a":"x"}}', PermissionError),
            ("io_error", b'{"projects":{"proj_a":"x"}}', OSError),
        )
        orig_read_text = Path.read_text
        for label, raw, fault in corrupt_cases:
            with self.subTest(case=label):
                self.projects_path.write_bytes(raw)

                def _faulty_read(p, *args, **kwargs):
                    if p == self.projects_path and fault is not None:
                        raise fault("synthetic read failure")
                    return orig_read_text(p, *args, **kwargs)

                with mock.patch.object(Path, "read_text", _faulty_read):
                    with self.assertRaises(fault or ValueError):
                        admin.update_projects(self.projects_path, lambda d: {**d, "default": str(self.proj_b)})
                self.assertEqual(self.projects_path.read_bytes(), raw)

        # 仅当文件确实不存在（FileNotFoundError）时初始化空结构并写入
        self.projects_path.unlink()
        updated = admin.update_projects(
            self.projects_path,
            lambda d: {**d, "projects": {**d["projects"], "proj_b": str(self.proj_b)}},
        )
        self.assertEqual(updated["projects"], {"proj_b": str(self.proj_b)})
        self.assertEqual(json.loads(self.projects_path.read_text(encoding="utf-8"))["projects"], {"proj_b": str(self.proj_b)})

    def test_project_order_only_change_persists_in_both_file_and_cache(self) -> None:
        admin.update_projects(
            self.projects_path,
            lambda d: {**d, "projects": {"proj_a": str(self.proj_a), "proj_b": str(self.proj_b)}},
        )

        def _readd_first(d):
            d["projects"]["proj_a"] = d["projects"].pop("proj_a")

        updated = admin.update_projects(self.projects_path, _readd_first)
        expected = ["proj_b", "proj_a"]
        self.assertEqual(list(updated["projects"]), expected)
        self.assertEqual(list(admin.load_projects(self.projects_path)["projects"]), expected)
        on_disk = json.loads(self.projects_path.read_text(encoding="utf-8"))
        self.assertEqual(list(on_disk["projects"]), expected)

    def test_admin_write_routes_reject_corrupt_projects_file_without_overwriting(self) -> None:
        corrupt_raw = b'{"projects": {"proj_a": "broken"'
        self.projects_path.write_bytes(corrupt_raw)
        client = self.enterContext(_make_client(self.cfg, self.projects_path))

        # 1. /admin/add_project
        r_add = client.post("/admin/add_project", data={"name": "proj_b", "path": str(self.proj_b)})
        self.assertEqual(r_add.status_code, 500)
        self.assertEqual(self.projects_path.read_bytes(), corrupt_raw)

        # 2. /admin/pick_folder (op=default & op=add)
        for op in ("default", "add"):
            with mock.patch("admin.pick_folder", return_value=(str(self.proj_b), "")):
                r_pick = client.post("/admin/pick_folder", data={"op": op})
            self.assertEqual(r_pick.status_code, 500, f"pick_folder:{op} 应返回 500")
            self.assertEqual(self.projects_path.read_bytes(), corrupt_raw)

        # 3. /admin/api/action set_default（传 path 与传 name）
        r_def_path = client.post("/admin/api/action", json={"op": "set_default", "path": str(self.proj_b)})
        self.assertEqual(r_def_path.status_code, 500)
        self.assertEqual(self.projects_path.read_bytes(), corrupt_raw)

        r_def_name = client.post("/admin/api/action", json={"op": "set_default", "name": "proj_a"})
        self.assertEqual(r_def_name.status_code, 500)
        self.assertEqual(self.projects_path.read_bytes(), corrupt_raw)

        # 4. /admin/api/action remove_project（失败时不改动磁盘，也不污染 writable_projects 内存）
        r_rm = client.post("/admin/api/action", json={"op": "remove_project", "name": "proj_a"})
        self.assertEqual(r_rm.status_code, 500)
        self.assertEqual(self.projects_path.read_bytes(), corrupt_raw)
        self.assertIn("proj_a", self.cfg.writable_projects)


class TestM11SwitchPersistenceAndSerialization(unittest.TestCase):
    """M11：写入/执行开关先落盘再投影到运行态，失败不污染内存且收紧失败有明确告警；并发按通道串行。"""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.proj = self.base / "proj"
        self.proj.mkdir()
        self.data_dir = self.base / "data"
        self.data_dir.mkdir()
        self.projects_path = self.base / "projects.json"
        self.projects_path.write_text(
            json.dumps({"projects": {"proj": str(self.proj)}, "active": "proj", "default": str(self.proj), "recent": []}),
            encoding="utf-8",
        )
        self.cfg = GatewayConfig(
            public_base_url=_BASE,
            project_root=self.proj,
            data_dir=self.data_dir,
            login_password="pw",
            allow_write=True,
            exec_armed=False,
        )

    def test_toggle_write_persist_failure_does_not_pollute_runtime_and_warns_on_tighten(self) -> None:
        client = self.enterContext(_make_client(self.cfg, self.projects_path))

        # 收紧权限（True -> False）写盘失败：不改内存、记录告警、返回 500
        with mock.patch("admin.save_allow_write", side_effect=OSError("disk full")), self.assertLogs(
            "gateway.admin", level="WARNING"
        ) as logs:
            r = client.post("/admin/api/action", json={"op": "toggle_write"})
        self.assertEqual(r.status_code, 500)
        body = r.json()
        self.assertFalse(body["ok"])
        self.assertEqual(body["error_code"], "SETTINGS_PERSIST_FAILED")
        self.assertTrue(body["allow_write"])
        self.assertTrue(self.cfg.allow_write)
        self.assertTrue(any("权限收紧未生效" in line for line in logs.output))

        # 放宽权限（False -> True）写盘失败：不改内存、返回 500
        self.cfg.allow_write = False
        with mock.patch("admin.save_allow_write", side_effect=OSError("read only")):
            r2 = client.post("/admin/api/action", json={"op": "toggle_write"})
        self.assertEqual(r2.status_code, 500)
        self.assertFalse(r2.json()["allow_write"])
        self.assertFalse(self.cfg.allow_write)

        # 已开启状态下重发 enabled=True 写盘失败：并非权限收紧，不得误报「权限收紧未生效」
        self.cfg.allow_write = True
        with mock.patch("admin.save_allow_write", side_effect=OSError("disk full")), self.assertLogs(
            "gateway.admin", level="WARNING"
        ) as logs_idemp:
            r3 = client.post("/admin/api/action", json={"op": "toggle_write", "enabled": True})
        self.assertEqual(r3.status_code, 500)
        body3 = r3.json()
        self.assertFalse(body3["ok"])
        self.assertEqual(body3["error_code"], "SETTINGS_PERSIST_FAILED")
        self.assertTrue(body3["allow_write"])
        self.assertTrue(self.cfg.allow_write)
        self.assertNotIn("权限收紧未生效", body3["error"])
        self.assertFalse(any("权限收紧未生效" in line for line in logs_idemp.output))

    def test_exec_switches_persist_failure_does_not_pollute_runtime_and_warns_on_tighten(self) -> None:
        client = self.enterContext(_make_client(self.cfg, self.projects_path))

        # 放宽权限（False -> True）写盘失败
        with mock.patch("admin.routes_actions.save_exec_armed", side_effect=OSError("io fail")):
            r_arm = client.post("/admin/api/action", json={"op": "exec_arm"})
        self.assertEqual(r_arm.status_code, 500)
        self.assertFalse(r_arm.json()["exec_armed"])
        self.assertFalse(self.cfg.is_exec_armed())

        # 收紧权限（True -> False）写盘失败：记录收紧告警、不污染内存
        self.cfg.arm_exec()
        for op in ("toggle_exec", "exec_disarm"):
            with self.subTest(op=op):
                with mock.patch("admin.routes_actions.save_exec_armed", side_effect=OSError("disk full")), self.assertLogs(
                    "gateway.admin", level="WARNING"
                ) as logs:
                    r_disarm = client.post("/admin/api/action", json={"op": op})
                self.assertEqual(r_disarm.status_code, 500)
                body = r_disarm.json()
                self.assertEqual(body["error_code"], "SETTINGS_PERSIST_FAILED")
                self.assertTrue(body["exec_armed"])
                self.assertTrue(self.cfg.is_exec_armed())
                self.assertTrue(any("权限收紧未生效" in line for line in logs.output))

    def test_project_write_requires_cas_before_persistence(self) -> None:
        client = self.enterContext(_make_client(self.cfg, self.projects_path))
        with mock.patch("admin.save_writable_projects") as save:
            r = client.post("/admin/api/action", json={"op": "toggle_project_write", "name": "proj"})
            self.assertEqual(r.status_code, 400)
            save.assert_not_called()
        self.assertNotIn("proj", self.cfg.writable_projects)

    def test_write_target_is_idempotent_and_strict(self) -> None:
        client = self.enterContext(_make_client(self.cfg, self.projects_path))
        for target in (False, False, True, True, "false", 0, None):
            r = client.post("/admin/api/action", json={"op": "toggle_write", "enabled": target})
            self.assertEqual(r.status_code, 200 if type(target) is bool else 400)
            self.assertIs(self.cfg.allow_write, target if type(target) is bool else True)

    def test_concurrent_toggle_write_and_exec_are_serialized_and_match_disk(self) -> None:
        routes = admin.build_admin_routes(self.cfg, self.projects_path)
        app = Starlette(routes=routes)
        headers = {"Origin": _BASE, "X-Gateway-CSRF": "1", "X-Requested-With": "fetch"}
        cookies = {self.cfg.session_cookie: session_token(self.cfg.login_password)}

        active_saves = 0
        max_concurrent_saves = 0
        guard = threading.Lock()
        real_save_write = config_mod.save_allow_write

        def slow_save_write(data_dir: Path, enabled: bool) -> None:
            nonlocal active_saves, max_concurrent_saves
            with guard:
                active_saves += 1
                max_concurrent_saves = max(max_concurrent_saves, active_saves)
            try:
                time.sleep(0.05)
                real_save_write(data_dir, enabled)
            finally:
                with guard:
                    active_saves -= 1

        async def _run() -> None:
            async with AsyncClient(
                transport=ASGITransport(app=app, client=("127.0.0.1", 50001)),
                base_url=_BASE,
                headers=headers,
                cookies=cookies,
            ) as aclient:
                with mock.patch("admin.save_allow_write", side_effect=slow_save_write):
                    r1, r2 = await asyncio.gather(
                        aclient.post("/admin/api/action", json={"op": "toggle_write"}),
                        aclient.post("/admin/api/action", json={"op": "toggle_write"}),
                    )
                self.assertEqual(r1.status_code, 200)
                self.assertEqual(r2.status_code, 200)
                # 两次串行 toggle（True -> False -> True），最终内存与落盘严格一致
                self.assertEqual({r1.json()["allow_write"], r2.json()["allow_write"]}, {False, True})
                self.assertTrue(self.cfg.allow_write)
                self.assertEqual(load_allow_write(self.data_dir), self.cfg.allow_write)

                r_arm, r_disarm = await asyncio.gather(
                    aclient.post("/admin/api/action", json={"op": "exec_arm"}),
                    aclient.post("/admin/api/action", json={"op": "exec_disarm"}),
                )
                self.assertEqual(r_arm.status_code, 200)
                self.assertEqual(r_disarm.status_code, 200)
                self.assertEqual(load_exec_armed(self.data_dir), self.cfg.is_exec_armed())

        asyncio.run(_run())
        self.assertEqual(max_concurrent_saves, 1, "同一通道开关落盘必须严格串行")

    def test_config_commit_helpers_and_strict_bool_validation(self) -> None:
        with self.assertRaises(TypeError):
            config_mod.save_allow_write(self.data_dir, "false")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            config_mod.save_exec_armed(self.data_dir, 1)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            config_mod.save_auto_kill_anomalies(self.data_dir, 0)  # type: ignore[arg-type]

        with self.assertRaises(OSError):
            self.cfg.commit_allow_write(False, saver=mock.Mock(side_effect=OSError("fail")))
        self.assertTrue(self.cfg.allow_write)

        self.cfg.commit_allow_write(False)
        self.assertFalse(self.cfg.allow_write)
        self.assertFalse(load_allow_write(self.data_dir))

        self.cfg.commit_exec_armed(True)
        self.assertTrue(self.cfg.is_exec_armed())
        self.assertTrue(load_exec_armed(self.data_dir))

    def test_web_fs_toggle_channel_project_persist_failure_leaves_memory_unchanged(self) -> None:
        from admin.web_fs_access import WebFsAccess

        self.cfg.writable_projects = {"proj"}
        svc = WebFsAccess("gemini", None, None, self.cfg, self.projects_path)
        with self.assertRaises(OSError):
            svc.toggle_channel_project("proj", mock.Mock(side_effect=OSError("disk full")))
        self.assertEqual(self.cfg.writable_projects, {"proj"})


class TestM12StrictBooleanAdminInputs(unittest.TestCase):
    """M12：有副作用管理接口要求严格 JSON 布尔，拒绝字符串/数字/缺参/矛盾字段且零副作用。"""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.proj = self.base / "proj"
        self.proj.mkdir()
        self.data_dir = self.base / "data"
        self.data_dir.mkdir()
        self.projects_path = self.base / "projects.json"
        self.projects_path.write_text(
            json.dumps({"projects": {"proj": str(self.proj)}, "active": "proj", "default": str(self.proj), "recent": []}),
            encoding="utf-8",
        )
        self.cfg = GatewayConfig(
            public_base_url=_BASE,
            project_root=self.proj,
            data_dir=self.data_dir,
            login_password="pw",
            auto_kill_anomalies=False,
        )

    def test_oauth_revoke_rejects_bad_bool_missing_and_contradictory_payloads(self) -> None:
        from mcp.shared.auth import OAuthClientInformationFull
        from v3_state.db import StateDB
        from v3_state.oauth_repo import OAuthRepo

        db = StateDB(data_dir=self.data_dir)
        self.addCleanup(db.close)
        repo = OAuthRepo(db, channel_id="gemini")

        for cid, name in (("cli-1", "Client 1"), ("cli-2", "Client 2")):
            repo.save_client(
                OAuthClientInformationFull(
                    client_id=cid,
                    client_name=name,
                    redirect_uris=["https://gemini.google.com/callback"],
                    token_endpoint_auth_method="none",
                )
            )
        t1 = repo.issue_token("cli-1", ["gateway"], None)
        t2 = repo.issue_token("cli-2", ["gateway"], None)

        routes = admin.build_admin_routes(
            self.cfg,
            self.projects_path,
            v3_runtime={"state_db": db},
        )
        app = Starlette(routes=routes)
        app.state.state_db = db
        app.state.oauth_store = repo
        client = self.enterContext(
            TestClient(
                app,
                base_url=_BASE,
                client=("127.0.0.1", 50000),
                headers={"Origin": _BASE, "X-Gateway-CSRF": "1", "X-Requested-With": "fetch"},
                cookies={self.cfg.session_cookie: session_token(self.cfg.login_password)},
                follow_redirects=False,
            )
        )

        bad_payloads = (
            {"all": "false"},
            {"all": "false", "client_id": "cli-1"},
            {"all": "true"},
            {"all": 1},
            {"all": 0, "client_id": "cli-1"},
            {"all": None, "client_id": "cli-1"},
            {"all": True, "client_id": "cli-1"},  # 矛盾字段
            {"all": False},  # 缺 client_id
            {},  # 缺参
            {"client_id": 123},  # 非字符串
        )
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                r = client.post("/admin/api/oauth/revoke", json=payload)
                self.assertEqual(r.status_code, 400, f"应返回 400: {payload} -> {r.text}")
                self.assertFalse(r.json()["ok"])
                # 零副作用：两个 token 仍有效
                self.assertIsNotNone(repo.load_access_token(t1.token))
                self.assertIsNotNone(repo.load_access_token(t2.token))

        # 合法显式 all=False + client_id 仅吊销 cli-1
        r_one = client.post("/admin/api/oauth/revoke", json={"client_id": "cli-1", "all": False})
        self.assertEqual(r_one.status_code, 200)
        self.assertIsNone(repo.load_access_token(t1.token))
        self.assertIsNotNone(repo.load_access_token(t2.token))

        # 合法 all=True 吊销剩余 cli-2
        r_all = client.post("/admin/api/oauth/revoke", json={"all": True})
        self.assertEqual(r_all.status_code, 200)
        self.assertIsNone(repo.load_access_token(t2.token))

    def test_auto_kill_anomalies_rejects_bad_bool_missing_and_contradictory_payloads(self) -> None:
        client = self.enterContext(_make_client(self.cfg, self.projects_path))

        bad_payloads = (
            {"op": "set_auto_kill_anomalies"},  # 缺参不能退化为 toggle
            {"op": "set_auto_kill_anomalies", "enabled": "false"},
            {"op": "set_auto_kill_anomalies", "enabled": "true"},
            {"op": "set_auto_kill_anomalies", "enabled": 1},
            {"op": "set_auto_kill_anomalies", "enabled": 0},
            {"op": "set_auto_kill_anomalies", "enabled": None},
            {"op": "toggle_auto_kill_anomalies", "enabled": True},  # 矛盾字段
            {"op": "toggle_auto_kill_anomalies", "enabled": False},
        )
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                r = client.post("/admin/api/action", json=payload)
                self.assertEqual(r.status_code, 400, f"应返回 400: {payload} -> {r.text}")
                self.assertFalse(r.json()["ok"])
                self.assertFalse(self.cfg.auto_kill_anomalies)
                self.assertFalse(load_auto_kill_anomalies(self.data_dir))

        # 合法显式 True / False 与合法无参 toggle
        r_on = client.post("/admin/api/action", json={"op": "set_auto_kill_anomalies", "enabled": True})
        self.assertEqual(r_on.status_code, 200)
        self.assertTrue(r_on.json()["auto_kill_anomalies"])
        self.assertTrue(self.cfg.auto_kill_anomalies)
        self.assertTrue(load_auto_kill_anomalies(self.data_dir))

        r_off = client.post("/admin/api/action", json={"op": "set_auto_kill_anomalies", "enabled": False})
        self.assertEqual(r_off.status_code, 200)
        self.assertFalse(r_off.json()["auto_kill_anomalies"])
        self.assertFalse(self.cfg.auto_kill_anomalies)
        self.assertFalse(load_auto_kill_anomalies(self.data_dir))

        r_toggle = client.post("/admin/api/action", json={"op": "toggle_auto_kill_anomalies"})
        self.assertEqual(r_toggle.status_code, 200)
        self.assertTrue(r_toggle.json()["auto_kill_anomalies"])
        self.assertTrue(self.cfg.auto_kill_anomalies)

    def test_remove_project_rolls_back_earlier_channels_and_projects_json_on_later_channel_failure(self) -> None:
        """Wave 7D (M11): remove_project 在第 2 个通道落盘失败时，必须回滚第 1 个通道写权限与 projects.json。"""
        extra_data = self.base / "extra_data"
        extra_data.mkdir()
        extra_cfg = GatewayConfig(
            public_base_url=_BASE,
            project_root=self.proj,
            data_dir=extra_data,
            login_password="pw",
            writable_projects=frozenset({"proj"}),
        )
        self.cfg.writable_projects = frozenset({"proj"})
        config_mod.save_writable_projects(self.data_dir, self.cfg.writable_projects)
        config_mod.save_writable_projects(extra_data, extra_cfg.writable_projects)

        routes = admin.build_admin_routes(
            self.cfg,
            self.projects_path,
            extra_channels={"chatgpt": {"config": extra_cfg, "job_manager": None}},
        )
        app = Starlette(routes=routes)
        client = self.enterContext(
            TestClient(
                app,
                base_url=_BASE,
                client=("127.0.0.1", 50000),
                headers={"Origin": _BASE, "X-Gateway-CSRF": "1", "X-Requested-With": "fetch"},
                cookies={self.cfg.session_cookie: session_token(self.cfg.login_password)},
                follow_redirects=False,
            )
        )

        # 首项是没有有效默认/活动项目时的启动回退目录，失败回滚不能把它挪到末尾。
        other = self.base / "other"
        other.mkdir()
        before = admin.update_projects(
            self.projects_path, lambda d: {**d, "projects": {**d["projects"], "other": str(other)}}
        )
        orig_save = config_mod.save_writable_projects

        def _fail_second_channel(dd: Path, projects):
            if Path(dd) == extra_data:
                raise OSError("channel 2 disk full")
            return orig_save(dd, projects)

        with mock.patch.object(admin, "save_writable_projects", side_effect=_fail_second_channel):
            resp = client.post("/admin/api/action", json={"op": "remove_project", "name": "proj"})

        self.assertEqual(resp.status_code, 500)
        body = resp.json()
        self.assertEqual(body.get("error_code"), "SETTINGS_PERSIST_FAILED")
        self.assertIs(body.get("rollback_incomplete"), False)
        # 通道 1 内存与磁盘写权限均已完整回滚，projects.json 也已完整还原
        self.assertIn("proj", self.cfg.writable_projects)
        self.assertIn("proj", config_mod.load_writable_projects(self.data_dir))
        self.assertIn("proj", extra_cfg.writable_projects)
        after = json.loads(self.projects_path.read_text(encoding="utf-8"))
        self.assertEqual(after, before)
        self.assertEqual(list(after["projects"]), list(before["projects"]))

        # 前项已被并发移除并重新追加；保留新顺序，不能照搬旧下标或整份旧清单。
        prior = self.base / "prior"
        prior.mkdir()
        admin.update_projects(
            self.projects_path, lambda d: {**d, "projects": {"prior": str(prior), **d["projects"]}}
        )

        def _readd_prior(d):
            entries = d["projects"]
            entries["prior"] = entries.pop("prior")
            d["active"] = "other"

        def _fail_after_reorder(dd: Path, projects):
            if Path(dd) == extra_data:
                admin.update_projects(self.projects_path, _readd_prior)
            return _fail_second_channel(dd, projects)

        with mock.patch.object(admin, "save_writable_projects", side_effect=_fail_after_reorder):
            reordered = client.post("/admin/api/action", json={"op": "remove_project", "name": "proj"})
        self.assertEqual(reordered.status_code, 500)
        self.assertIs(reordered.json().get("rollback_incomplete"), False)
        after = json.loads(self.projects_path.read_text(encoding="utf-8"))
        self.assertEqual(list(after["projects"]), ["proj", "other", "prior"])
        self.assertEqual(after["active"], "other")

        # 原项目已是末项时，换路径的同名注册与同路径重新追加都可能仍处在前项连续段内。
        new_prior = self.base / "new_prior"
        new_prior.mkdir()
        proj_entry = {"proj": str(self.proj)}
        cases = (
            (
                "replace_only_predecessor",
                {"prior": str(prior), **proj_entry},
                {"prior": str(new_prior)},
                ["proj", "prior"],
            ),
            (
                "append_old_first_at_tail",
                {"prior": str(prior), "other": str(other), **proj_entry},
                {"other": str(other), "prior": str(prior)},
                ["other", "proj", "prior"],
            ),
        )
        for label, original, changed, order in cases:
            with self.subTest(case=label):
                admin.update_projects(
                    self.projects_path,
                    lambda d: {**d, "projects": original, "active": "", "default": ""},
                )

                def _fail_after_concurrent_change(dd: Path, projects):
                    if Path(dd) == extra_data:
                        admin.update_projects(self.projects_path, lambda d: {**d, "projects": changed})
                    return _fail_second_channel(dd, projects)

                with mock.patch.object(admin, "save_writable_projects", side_effect=_fail_after_concurrent_change):
                    resp = client.post("/admin/api/action", json={"op": "remove_project", "name": "proj"})
                self.assertEqual(resp.status_code, 500)
                self.assertIs(resp.json().get("rollback_incomplete"), False)
                after = json.loads(self.projects_path.read_text(encoding="utf-8"))
                self.assertEqual(after["projects"], {**changed, **proj_entry})
                self.assertEqual(list(after["projects"]), order)
                self.assertEqual((after["active"], after["default"]), ("", ""))

        # 若第 2 个通道失败前已有并发请求重建同名项目，绝不向新状态盲目恢复旧写权限且显式标 rollback_incomplete=True
        orig_update = admin.update_projects

        def _recreate_before_ch2(p: Path, updater, *args, **kwargs):
            res = orig_update(p, updater, *args, **kwargs)
            return res

        def _fail_ch2_after_concurrent_recreate(dd: Path, projects):
            if Path(dd) == extra_data:
                new_dir = self.base / "new_proj"
                new_dir.mkdir(exist_ok=True)
                orig_update(
                    self.projects_path,
                    lambda d: {**d, "projects": {**d.get("projects", {}), "proj": str(new_dir)}},
                    require_valid_source=True,
                )
                raise OSError("channel 2 disk full")
            return orig_save(dd, projects)

        with mock.patch.object(admin, "save_writable_projects", side_effect=_fail_ch2_after_concurrent_recreate):
            resp2 = client.post("/admin/api/action", json={"op": "remove_project", "name": "proj"})

        self.assertEqual(resp2.status_code, 500)
        body2 = resp2.json()
        self.assertTrue(body2.get("rollback_incomplete"))
        self.assertNotIn("proj", self.cfg.writable_projects)
        self.assertNotIn("proj", config_mod.load_writable_projects(self.data_dir))

    def test_cancelled_toggle_write_never_interleaves_with_followup_toggle(self) -> None:
        """Wave 7D (M11): 请求 1 落盘中被取消时，请求 2 必须等待同一线程锁完成后再反转，磁盘与内存严格收敛。"""
        import asyncio
        import threading
        import httpx

        self.cfg.allow_write = True
        config_mod.save_allow_write(self.data_dir, True)
        app = Starlette(routes=admin.build_admin_routes(self.cfg, self.projects_path))

        entered_first = threading.Event()
        release_first = threading.Event()
        calls = {"n": 0}
        orig_save = config_mod.save_allow_write

        def _slow_first_save(dd: Path, val: bool):
            calls["n"] += 1
            if calls["n"] == 1:
                entered_first.set()
                release_first.wait(timeout=3.0)
            return orig_save(dd, val)

        async def _run() -> None:
            transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50000))
            async with httpx.AsyncClient(
                transport=transport,
                base_url=_BASE,
                headers={"Origin": _BASE, "X-Gateway-CSRF": "1", "X-Requested-With": "fetch"},
                cookies={self.cfg.session_cookie: session_token(self.cfg.login_password)},
            ) as aclient:
                with mock.patch.object(admin, "save_allow_write", side_effect=_slow_first_save):
                    t1 = asyncio.create_task(aclient.post("/admin/api/action", json={"op": "toggle_write"}))
                    self.assertTrue(await asyncio.to_thread(entered_first.wait, 2.0))
                    # 取消请求 1（shield 保护线程继续完成落盘+内存投影），随后立即发起请求 2
                    t1.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await t1
                    t2 = asyncio.create_task(aclient.post("/admin/api/action", json={"op": "toggle_write"}))
                    await asyncio.sleep(0.05)
                    release_first.set()
                    r2 = await t2
                    self.assertEqual(r2.status_code, 200)

        asyncio.run(_run())
        self.assertEqual(calls["n"], 2)
        # 请求 1: True->False，请求 2: False->True，磁盘与内存必须完全一致
        self.assertTrue(self.cfg.allow_write)
        self.assertEqual(load_allow_write(self.data_dir), self.cfg.allow_write)


if __name__ == "__main__":
    unittest.main()
