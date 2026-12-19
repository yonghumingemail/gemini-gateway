"""Phase 2-Backend (B1~B4) 专项验收测试：11 个 v2 管理台 API 契约、权限门禁、脱敏与只读不落盘验证。"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.applications import Starlette
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from admin import StateEventBus, make_admin_routes, session_token  # noqa: E402
from config import GatewayConfig  # noqa: E402

CONTRACTS_PATH = ROOT / "tests" / "fixtures" / "admin_api_contracts.json"


def _load_contracts() -> dict:
    return json.loads(CONTRACTS_PATH.read_text(encoding="utf-8"))


def _make_cfg(
    td: Path,
    *,
    allow_write: bool = False,
    exec_armed: bool = False,
) -> GatewayConfig:
    data_dir = td / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    proj_dir = td / "demo-app"
    proj_dir.mkdir(parents=True, exist_ok=True)
    return GatewayConfig(
        project_root=proj_dir,
        data_dir=data_dir,
        login_password="phase2-secret-password",
        port=8787,
        public_base_url="http://127.0.0.1:8787",
        allow_write=allow_write,
        exec_armed=exec_armed,
    )


def _cockpit_headers(*, with_origin: bool = False) -> dict[str, str]:
    headers = {"X-Gateway-CSRF": "1"}
    if with_origin:
        headers["Origin"] = "http://127.0.0.1:8787"
    return headers


def _assert_error_envelope(tc: unittest.TestCase, resp, expected_status: int, expected_code: str | None = None) -> dict:
    tc.assertEqual(resp.status_code, expected_status)
    body = resp.json()
    tc.assertFalse(body.get("ok"))
    tc.assertTrue(isinstance(body.get("code"), str) and len(body["code"]) > 0)
    tc.assertTrue(isinstance(body.get("error"), str) and len(body["error"]) > 0)
    if expected_code is not None:
        tc.assertEqual(body["code"], expected_code)
    return body


class _FakeJobManager:
    def __init__(self, jobs_dir: Path) -> None:
        self.jobs_dir = jobs_dir
        self._jobs: dict[str, tuple[dict, Path, Path]] = {}

    def add_job(self, job_id: str, state: str, log_content: bytes) -> None:
        jdir = self.jobs_dir / job_id
        jdir.mkdir(parents=True, exist_ok=True)
        meta_path = jdir / "meta.json"
        log_path = jdir / "output.log"
        meta = {"job_id": job_id, "state": state}
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        log_path.write_bytes(log_content)
        self._jobs[job_id] = (meta, meta_path, log_path)

    def _load_meta(self, job_id: str):
        return self._jobs.get(job_id, (None, Path(), Path()))


class _FakeDispatcher:
    def __init__(self, tasks: dict[str, dict]) -> None:
        self._tasks = tasks

    def _load_task(self, task_id: str) -> dict | None:
        return self._tasks.get(task_id)


class _FakeStateDB:
    def __init__(self, clients: list[dict], tokens: list[dict]) -> None:
        self._clients = clients
        self._tokens = tokens
        self.revoked_calls: list[tuple[str, str]] = []

    def list_oauth_clients(self, channel_id: str) -> list[dict]:
        return [c for c in self._clients if c.get("channel_id") == channel_id]

    def list_active_oauth_tokens(self, channel_id: str, *, token_type=None, now_ts=None) -> list[dict]:
        return [t for t in self._tokens if t.get("channel_id") == channel_id]

    def revoke_oauth_client_tokens(self, channel_id: str, client_id: str, wait: bool = True) -> list[str]:
        self.revoked_calls.append((channel_id, client_id))
        return []


def _init_git_repo(repo_dir: Path) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "Tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
    }
    subprocess.run(["git", "init"], cwd=str(repo_dir), env=env, check=True, capture_output=True)
    (repo_dir / "main.py").write_text("print('v1')\n", encoding="utf-8")
    subprocess.run(["git", "add", "main.py"], cwd=str(repo_dir), env=env, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo_dir), env=env, check=True, capture_output=True)
    cp = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), env=env, check=True, capture_output=True, text=True)
    return cp.stdout.strip()


class TestAdminV2Phase2Api(unittest.TestCase):
    def test_action_contract_rejects_missing_or_unknown_op(self):
        spec = _load_contracts()["v2_planned_endpoints"]["POST /admin/api/action"]
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            routes = make_admin_routes(cfg, cfg.data_dir / "projects.json")
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787",
                                client=("127.0.0.1", 51000), headers=_cockpit_headers(with_origin=True))
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
            url = "/admin/api/action"
            for body in ({"action": "kill_job"}, {"op": "unknown_action"}):
                rejected = client.post(url, json=body)
                self.assertEqual(rejected.status_code, 400)
                self.assertFalse(rejected.json()["ok"])
            for op in spec["allowed_ops"]:
                # 缺少业务参数可以拒绝，但必须命中声明的操作分支。
                with self.subTest(op=op):
                    response = client.post(url, json={"op": op})
                    self.assertLess(response.status_code, 500)
                    self.assertNotIn("不支持的操作", response.json().get("error", ""))

    def test_auth_and_origin_gates_on_all_new_routes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td), allow_write=True, exec_armed=True)
            routes = make_admin_routes(cfg, cfg.data_dir / "projects.json")
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))

            # 未登录访问 cockpit_api -> 401
            self.assertEqual(client.get("/admin/api/verify_profiles", headers=_cockpit_headers()).status_code, 401)

            # 登录后，POST/DELETE 缺少 Origin -> 403
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
            self.assertEqual(
                client.post("/admin/api/verify_profiles", json={"name": "a", "command": "b"}, headers=_cockpit_headers(with_origin=False)).status_code,
                403,
            )
            self.assertEqual(
                client.delete("/admin/api/verify_profiles/a", headers=_cockpit_headers(with_origin=False)).status_code,
                403,
            )
            self.assertEqual(
                client.post("/admin/api/backups/undo-last/preview", headers=_cockpit_headers(with_origin=False)).status_code,
                403,
            )
            self.assertEqual(
                client.post("/admin/api/oauth/revoke-all/preview", headers=_cockpit_headers(with_origin=False)).status_code,
                403,
            )

    def test_b2_tasks_diff_contract_redaction_and_sensitive_filter(self) -> None:
        contracts = _load_contracts()["v2_planned_endpoints"]
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg = _make_cfg(td_path)
            base_head = _init_git_repo(cfg.project_root)

            # 工作区改动：普通文件（含秘钥）+ 敏感文件 .env
            secret_tok = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz1234"
            (cfg.project_root / "main.py").write_text(f"print('v2')\nTOKEN = '{secret_tok}'\n", encoding="utf-8")
            (cfg.project_root / ".env").write_text("API_KEY=supersecret\n", encoding="utf-8")

            dispatcher = _FakeDispatcher(
                {
                    "task_demo_001": {
                        "task_id": "task_demo_001",
                        "channel": "gemini",
                        "project": cfg.project_root.name,
                        "project_root": str(cfg.project_root),
                        "review_bundle_json": json.dumps(
                            {
                                "base_head": base_head,
                                "current_head": base_head,
                                "head_changed": False,
                                "changed_files": ["main.py", ".env"],
                                "diff_stat": "",
                            }
                        ),
                    }
                }
            )
            routes = make_admin_routes(cfg, cfg.data_dir / "projects.json", agent_dispatcher=dispatcher)
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))

            r_diff = client.get("/admin/api/tasks/task_demo_001/diff", headers=_cockpit_headers())
            self.assertEqual(r_diff.status_code, 200)
            data = r_diff.json()
            for k in contracts["GET /admin/api/tasks/{task_id}/diff"]["required_keys"]:
                self.assertIn(k, data)
            self.assertIn("main.py", data["changed_files"])
            self.assertNotIn(".env", data["changed_files"])
            self.assertNotIn(secret_tok, data["diff"])
            self.assertIn("print('v2')", data["diff"])

            # max_chars 截断与非法参数
            r_trunc = client.get("/admin/api/tasks/task_demo_001/diff", params={"max_chars": "20"}, headers=_cockpit_headers())
            self.assertEqual(r_trunc.status_code, 200)
            self.assertTrue(r_trunc.json()["truncated"])
            self.assertLessEqual(len(r_trunc.json()["diff"]), 20)

            _assert_error_envelope(self, client.get("/admin/api/tasks/task_demo_001/diff", params={"max_chars": "-5"}, headers=_cockpit_headers()), 400, "INVALID_ARGUMENT")
            _assert_error_envelope(self, client.get("/admin/api/tasks/task_demo_001/diff", params={"rel_path": "../secret"}, headers=_cockpit_headers()), 400, "INVALID_ARGUMENT")
            _assert_error_envelope(self, client.get("/admin/api/tasks/task_demo_001/diff", params={"rel_path": ".env"}, headers=_cockpit_headers()), 403, "SENSITIVE_PATH")
            _assert_error_envelope(self, client.get("/admin/api/tasks/no_such_task/diff", headers=_cockpit_headers()), 404, "NOT_FOUND")

    def test_b3_monitor_process_tail_incremental_and_redacted(self) -> None:
        contracts = _load_contracts()["v2_planned_endpoints"]
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg = _make_cfg(td_path)
            jm = _FakeJobManager(cfg.data_dir / "jobs")
            secret_tok = "sk-" + "1234567890abcdefghijklmnop"
            jm.add_job("task_mon_001", "completed", f"INFO boot ok\nTOKEN={secret_tok}\n".encode("utf-8"))

            routes = make_admin_routes(cfg, cfg.data_dir / "projects.json", job_manager=jm)
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))

            # 首片读取（max_bytes=13）
            r1 = client.get("/admin/api/monitor/processes/task_mon_001/tail", params={"offset": "0", "max_bytes": "13"}, headers=_cockpit_headers())
            self.assertEqual(r1.status_code, 200)
            d1 = r1.json()
            for k in contracts["GET /admin/api/monitor/processes/{job_id}/tail"]["required_keys"]:
                self.assertIn(k, d1)
            self.assertEqual(d1["offset"], 0)
            self.assertEqual(d1["next_offset"], 13)
            self.assertFalse(d1["eof"])

            # 续读到末尾并校验脱敏
            r2 = client.get("/admin/api/monitor/processes/task_mon_001/tail", params={"offset": str(d1["next_offset"])}, headers=_cockpit_headers())
            self.assertEqual(r2.status_code, 200)
            d2 = r2.json()
            self.assertTrue(d2["eof"])
            joined = "\n".join(d2["lines"])
            self.assertNotIn(secret_tok, joined)

            # 负数 offset / 非法 max_bytes / 不存在作业
            _assert_error_envelope(self, client.get("/admin/api/monitor/processes/task_mon_001/tail", params={"offset": "-1"}, headers=_cockpit_headers()), 400, "INVALID_ARGUMENT")
            _assert_error_envelope(self, client.get("/admin/api/monitor/processes/task_mon_001/tail", params={"max_bytes": "abc"}, headers=_cockpit_headers()), 400, "INVALID_ARGUMENT")
            _assert_error_envelope(self, client.get("/admin/api/monitor/processes/missing_job/tail", headers=_cockpit_headers()), 404, "NOT_FOUND")

    def test_b4_verify_profiles_crud_run_and_gates(self) -> None:
        contracts = _load_contracts()["v2_planned_endpoints"]
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # 先测试 allow_write=False, exec_armed=False 门禁
            cfg = _make_cfg(td_path, allow_write=False, exec_armed=False)
            bus = StateEventBus(epoch=202)
            jm = _FakeJobManager(cfg.data_dir / "jobs")
            routes = make_admin_routes(cfg, cfg.data_dir / "projects.json", job_manager=jm, event_bus=bus)
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))

            _assert_error_envelope(
                self,
                client.post("/admin/api/verify_profiles", json={"name": "unit_fast", "command": "python --version"}, headers=_cockpit_headers(with_origin=True)),
                403,
                "WRITE_DISABLED",
            )
            _assert_error_envelope(
                self,
                client.delete("/admin/api/verify_profiles/unit_fast", headers=_cockpit_headers(with_origin=True)),
                403,
                "WRITE_DISABLED",
            )
            _assert_error_envelope(
                self,
                client.post("/admin/api/verify_profiles/unit_fast/run", headers=_cockpit_headers(with_origin=True)),
                403,
                "EXEC_NOT_ARMED",
            )

            # 开启 allow_write 与 exec_armed
            cfg.allow_write = True
            cfg.exec_armed = True

            # POST /admin/api/verify_profiles
            for key in ("cwd", "timeout_s", "description"):
                invalid = client.post(
                    "/admin/api/verify_profiles",
                    json={"name": "unit_fast", "command": "echo ok", key: "unused"},
                    headers=_cockpit_headers(with_origin=True),
                )
                self.assertEqual(invalid.status_code, 400)
            r_create = client.post(
                "/admin/api/verify_profiles",
                json={"name": "unit_fast", "command": "python --version"},
                headers=_cockpit_headers(with_origin=True),
            )
            self.assertEqual(r_create.status_code, 200)
            c_data = r_create.json()
            for k in contracts["POST /admin/api/verify_profiles"]["required_keys"]:
                self.assertIn(k, c_data)
            self.assertEqual(c_data["profile"]["name"], "unit_fast")

            # GET /admin/api/verify_profiles
            r_list = client.get("/admin/api/verify_profiles", headers=_cockpit_headers())
            self.assertEqual(r_list.status_code, 200)
            l_data = r_list.json()
            for k in contracts["GET /admin/api/verify_profiles"]["required_keys"]:
                self.assertIn(k, l_data)
            self.assertEqual(len(l_data["profiles"]), 1)
            for k in contracts["GET /admin/api/verify_profiles"]["profile_item_required_keys"]:
                self.assertIn(k, l_data["profiles"][0])

            # POST /admin/api/verify_profiles/{name}/run
            _assert_error_envelope(
                self,
                client.post("/admin/api/verify_profiles/no_such/run", headers=_cockpit_headers(with_origin=True)),
                404,
                "NOT_FOUND",
            )
            with patch("admin.routes_verify.run_verify_with_jobs") as mock_run:
                async def _fake_run(*_args, **_kwargs):
                    return {"ok": True, "profile": "unit_fast", "job_id": "verify_20261212_001", "state": "running"}

                mock_run.side_effect = _fake_run
                r_run = client.post("/admin/api/verify_profiles/unit_fast/run", headers=_cockpit_headers(with_origin=True))
                self.assertEqual(r_run.status_code, 200)
                run_data = r_run.json()
                for k in contracts["POST /admin/api/verify_profiles/{name}/run"]["required_keys"]:
                    self.assertIn(k, run_data)
                self.assertEqual(run_data["job_id"], "verify_20261212_001")

            # DELETE /admin/api/verify_profiles/{name}
            r_del = client.delete("/admin/api/verify_profiles/unit_fast", headers=_cockpit_headers(with_origin=True))
            self.assertEqual(r_del.status_code, 200)
            del_data = r_del.json()
            for k in contracts["DELETE /admin/api/verify_profiles/{name}"]["required_keys"]:
                self.assertIn(k, del_data)
            self.assertTrue(del_data["deleted"])

            _assert_error_envelope(
                self,
                client.delete("/admin/api/verify_profiles/unit_fast", headers=_cockpit_headers(with_origin=True)),
                404,
                "NOT_FOUND",
            )

    def test_b4_backups_and_oauth_previews_are_strictly_readonly(self) -> None:
        contracts = _load_contracts()["v2_planned_endpoints"]
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg = _make_cfg(td_path)
            target_file = cfg.project_root / "src_main.py"
            target_file.write_text("CURRENT_CONTENT\n", encoding="utf-8")

            fake_sdb = _FakeStateDB(
                clients=[{"channel_id": "gemini", "client_id": "cli_demo_1", "payload_json": json.dumps({"client_name": "Gemini Web"})}],
                tokens=[{"channel_id": "gemini", "token_hash": "h1"}, {"channel_id": "gemini", "token_hash": "h2"}],
            )
            routes = make_admin_routes(
                cfg,
                cfg.data_dir / "projects.json",
                v3_runtime={"state_db": fake_sdb},
            )
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))

            # 无备份返回 404
            with patch("admin.list_backups", return_value=[]):
                _assert_error_envelope(
                    self,
                    client.post("/admin/api/backups/undo-last/preview", headers=_cockpit_headers(with_origin=True)),
                    404,
                    "NOT_FOUND",
                )
                _assert_error_envelope(
                    self,
                    client.post("/admin/api/backups/bak_missing/preview", headers=_cockpit_headers(with_origin=True)),
                    404,
                    "NOT_FOUND",
                )

            from fs_write import batch_edit
            edit = batch_edit(cfg.project_root, [
                {"path": "src_main.py", "old_text": "CURRENT", "new_text": "NEW"},
                {"path": "second.py", "create": True, "content": "test"},
            ], data_dir=cfg.data_dir)
            self.assertTrue(edit["ok"], edit)
            backup = edit["results"][0]["backup"]
            with self.subTest("预览与提交之间发生新写入"):
                r_undo = client.post("/admin/api/backups/undo-last/preview", headers=_cockpit_headers(with_origin=True))
                self.assertEqual(r_undo.status_code, 200)
                u_data = r_undo.json()
                for k in contracts["POST /admin/api/backups/undo-last/preview"]["required_keys"]:
                    self.assertIn(k, u_data)
                self.assertTrue(u_data["exists_on_disk"])
                self.assertEqual(u_data["target_id"], edit["batch_id"])
                self.assertIn("src_main.py", u_data["diff_summary"])
                self.assertIn("second.py", u_data["diff_summary"])

                r_id = client.post(f"/admin/api/backups/{backup}/preview", headers=_cockpit_headers(with_origin=True))
                self.assertEqual(r_id.status_code, 200)
                id_data = r_id.json()
                for k in contracts["POST /admin/api/backups/{id}/preview"]["required_keys"]:
                    self.assertIn(k, id_data)
                self.assertEqual(id_data["backup_id"], backup)

                self.assertEqual(target_file.read_text(encoding="utf-8"), "NEW_CONTENT\n")
                later = batch_edit(cfg.project_root, [
                    {"path": "src_main.py", "old_text": "NEW", "new_text": "LATER"},
                ], data_dir=cfg.data_dir)
                self.assertTrue(later["ok"], later)
                stale = client.post("/admin/api/action", headers=_cockpit_headers(with_origin=True),
                                    json={"op": "undo_last", "expected_target_id": u_data["target_id"]})
                self.assertEqual(stale.status_code, 409)
                self.assertEqual(target_file.read_text(encoding="utf-8"), "LATER_CONTENT\n")

            # OAuth revoke-all preview（只读统计，不执行吊销）
            r_oauth = client.post(
                "/admin/api/oauth/revoke-all/preview",
                json={"channel": "gemini"},
                headers=_cockpit_headers(with_origin=True),
            )
            self.assertEqual(r_oauth.status_code, 200)
            o_data = r_oauth.json()
            for k in contracts["POST /admin/api/oauth/revoke-all/preview"]["required_keys"]:
                self.assertIn(k, o_data)
            self.assertEqual(o_data["client_count"], 1)
            self.assertEqual(o_data["token_count"], 2)
            self.assertEqual(fake_sdb.revoked_calls, [])

    def test_preview_single_pending_backup_returns_409(self) -> None:
        from fs_write import batch_edit
        import fs_backup
        import fs_write

        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            f1 = cfg.project_root / "a.py"
            f2 = cfg.project_root / "b.py"
            f1.write_text("a0\n", encoding="utf-8")
            f2.write_text("b0\n", encoding="utf-8")

            orig_atomic = fs_write._atomic_write_bytes
            calls = {"n": 0}

            def _external_modify_and_fail(path: Path, data: bytes) -> None:
                calls["n"] += 1
                if calls["n"] == 1:
                    orig_atomic(path, data)
                    f1.write_text("user-edit\n", encoding="utf-8")
                    return
                if calls["n"] == 2:
                    raise OSError("disk full")
                orig_atomic(path, data)

            with patch.object(fs_write, "_atomic_write_bytes", side_effect=_external_modify_and_fail):
                res = batch_edit(
                    cfg.project_root,
                    [
                        {"path": "a.py", "old_text": "a0", "new_text": "a1"},
                        {"path": "b.py", "old_text": "b0", "new_text": "b1"},
                    ],
                    data_dir=cfg.data_dir,
                )
            self.assertFalse(res["ok"])
            rows = fs_backup.list_backups(cfg.data_dir)
            pending_entry = next((r for r in rows if r.get("state") == "pending"), None)
            self.assertIsNotNone(pending_entry)

            routes = make_admin_routes(cfg, cfg.data_dir / "projects.json")
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
            resp = client.post(
                f"/admin/api/backups/{pending_entry['id']}/preview",
                headers=_cockpit_headers(with_origin=True),
            )
            _assert_error_envelope(self, resp, 409, "UNDO_CONFLICT")

    def test_undo_last_409_vs_partial_sse_and_index_refresh(self) -> None:
        from admin.context import AdminContext
        from fs_write import batch_edit
        import fs_backup

        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            f_a = cfg.project_root / "a.py"
            f_b = cfg.project_root / "b.py"
            f_a.write_text("a0\n", encoding="utf-8")
            f_b.write_text("b0\n", encoding="utf-8")

            bus = StateEventBus()
            published: list[tuple[str, str, dict]] = []
            orig_publish = bus.publish

            def _spy_publish(topic: str, event: str, data: dict) -> None:
                published.append((topic, event, data))
                orig_publish(topic, event, data)

            local_writes: list[tuple[Path, list[str], list[str]]] = []

            def _on_local_write(root: Path, changed: list[str], *, deleted: list[str] | None = None) -> None:
                local_writes.append((root, list(changed), list(deleted or [])))

            routes = make_admin_routes(
                cfg,
                cfg.data_dir / "projects.json",
                event_bus=bus,
                on_local_write=_on_local_write,
            )
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))

            edit = batch_edit(
                cfg.project_root,
                [
                    {"path": "a.py", "old_text": "a0", "new_text": "a1"},
                    {"path": "b.py", "old_text": "b0", "new_text": "b1"},
                ],
                data_dir=cfg.data_dir,
            )
            self.assertTrue(edit["ok"], edit)

            # ① 非 partial 的 409 失败（如 UNDO_STALE）：不发 SSE 且不调 notify_restore_result
            with (
                patch.object(bus, "publish", side_effect=_spy_publish),
                patch.object(AdminContext, "notify_restore_result", wraps=AdminContext.notify_restore_result) as spy_notify,
            ):
                stale_resp = client.post(
                    "/admin/api/action",
                    headers=_cockpit_headers(with_origin=True),
                    json={"op": "undo_last", "expected_target_id": "batch_wrong_id"},
                )
            _assert_error_envelope(self, stale_resp, 409, "UNDO_STALE")
            self.assertEqual(published, [])
            self.assertEqual(spy_notify.call_count, 0)
            self.assertEqual(local_writes, [])

            # ② partial 一成一败：保持 ok=False / 409，透传明细，刷新 backups 快照且仅刷新已还原文件
            published.clear()
            local_writes.clear()
            orig_restore_backup = fs_backup.restore_backup
            bid_b = next(r["backup"] for r in edit["results"] if r["path"] == "b.py")

            def _fail_b_only(data_dir, backup_id, *args, **kwargs):
                if backup_id == bid_b:
                    return {"ok": False, "error": "模拟 b.py 恢复失败"}
                return orig_restore_backup(data_dir, backup_id, *args, **kwargs)

            with (
                patch.object(bus, "publish", side_effect=_spy_publish),
                patch.object(fs_backup, "restore_backup", side_effect=_fail_b_only),
            ):
                partial_resp = client.post(
                    "/admin/api/action",
                    headers=_cockpit_headers(with_origin=True),
                    json={"op": "undo_last", "expected_target_id": edit["batch_id"]},
                )
            self.assertEqual(partial_resp.status_code, 409)
            body = partial_resp.json()
            self.assertFalse(body["ok"])
            self.assertTrue(body["partial"])
            self.assertEqual([item["path"] for item in body["restored"]], ["a.py"])
            self.assertEqual([item["path"] for item in body["failed"]], ["b.py"])
            self.assertEqual(body["skipped"], [])
            self.assertIn("snapshot", body)
            self.assertEqual({t for t, _, _ in published}, {"core", "backups"})
            self.assertEqual(len(local_writes), 1)
            self.assertEqual(local_writes[0][1], ["a.py"])
            self.assertEqual(local_writes[0][2], [])

            # ③ /admin/restore_batch 表单端点 partial 时同样刷新已还原文件索引
            edit2 = batch_edit(
                cfg.project_root,
                [
                    {"path": "a.py", "old_text": "a0", "new_text": "a2"},
                    {"path": "b.py", "old_text": "b1", "new_text": "b2"},
                ],
                data_dir=cfg.data_dir,
            )
            self.assertTrue(edit2["ok"], edit2)
            local_writes.clear()
            bid_b2 = next(r["backup"] for r in edit2["results"] if r["path"] == "b.py")

            def _fail_b2_only(data_dir, backup_id, *args, **kwargs):
                if backup_id == bid_b2:
                    return {"ok": False, "error": "模拟 b.py 表单恢复失败"}
                return orig_restore_backup(data_dir, backup_id, *args, **kwargs)

            with patch.object(fs_backup, "restore_backup", side_effect=_fail_b2_only):
                form_resp = client.post(
                    "/admin/restore_batch",
                    headers=_cockpit_headers(with_origin=True),
                    data={"batch_id": edit2["batch_id"]},
                )
            self.assertEqual(form_resp.status_code, 400)
            self.assertEqual(len(local_writes), 1)
            self.assertEqual(local_writes[0][1], ["a.py"])
            self.assertEqual(local_writes[0][2], [])


if __name__ == "__main__":
    unittest.main()
