"""本机治理视图：独立会话、合成凭证、合成审计/任务证据和原生 ESM 行为。"""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from mcp.server.auth.provider import AuthorizationCode
from mcp.shared.auth import OAuthClientInformationFull
from starlette.applications import Starlette
from starlette.testclient import TestClient

from admin import build_admin_routes, session_token
from admin.bootstrap import BootstrapState
from config import GatewayConfig
from tests.helpers.node_vm_harness import ADMIN_STATIC_DIR, run_esm_vm
from v3_state import OAuthRepo, StateDB, hash_token

ADMIN = "http://127.0.0.1:8788"
API = "/admin/api/"
REVOKE = API + "oauth/revoke-grant"


class GovernanceViews(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.a = GatewayConfig(project_root=base, data_dir=base / "a", login_password="test-only",
                               public_base_url="https://gw.example.org", port=8787)
        self.b = GatewayConfig(project_root=base, data_dir=base / "b", login_password="test-only",
                               public_base_url="https://gw.example.org/gpt", port=8787)
        self.b.data_dir.mkdir(exist_ok=True)
        self.db = StateDB(data_dir=self.a.data_dir)
        self.addCleanup(self.db.close)
        self.ra = OAuthRepo(self.db, channel_id="gemini")
        self.rb = OAuthRepo(self.db, channel_id="chatgpt")
        self.dispatcher = SimpleNamespace(list_tasks=Mock(return_value=[]), _scope_lock=threading.Lock(),
                                          _task_scopes={})
        self.bootstrap = BootstrapState(8788)
        peer = {"config": self.b, "oauth_repo": self.rb, "job_manager": object()}
        routes = build_admin_routes(
            self.a, base / "projects.json", job_manager=object(), extra_channels={"chatgpt": peer},
            agent_dispatcher=self.dispatcher, v3_runtime={"state_db": self.db, "bootstrap": self.bootstrap},
        )
        app = Starlette(routes=routes)
        app.state.bootstrap = self.bootstrap
        app.state.oauth_store = self.ra
        self.client = self.enterContext(TestClient(
            app, client=("127.0.0.1", 51001), base_url=ADMIN,
            headers={"Origin": ADMIN, "X-Gateway-CSRF": "1", "Sec-Fetch-Site": "same-origin"},
            cookies={self.bootstrap.COOKIE: self.bootstrap.new_session()},
        ))

    @staticmethod
    def issue(repo, code):
        callback = "https://client.example.org/callback"
        repo.save_client(OAuthClientInformationFull(
            client_id="demo", client_name="Demo", redirect_uris=[callback],
            grant_types=["authorization_code", "refresh_token"], response_types=["code"],
            token_endpoint_auth_method="none",
        ))
        repo.save_auth_code(AuthorizationCode(
            code=code, scopes=["gateway"], expires_at=int(time.time()) + 60, client_id="demo",
            code_challenge="test", redirect_uri=callback, redirect_uri_provided_explicitly=True,
            resource="https://gw.example.org/mcp", subject="demo",
        ))
        return repo.exchange_authorization_code(code, "demo")

    def test_owner_only_and_csrf(self):
        for path in ("oauth/diagnostics", "exec-audit", "wave-board", "workflows/check", "workflows"):
            self.assertEqual(self.client.get(API + path, headers={"X-Gateway-CSRF": ""}).status_code, 403)
            self.assertEqual(self.client.get(API + path, headers={"Origin": "chrome-extension://test"}).status_code, 403)
        self.assertEqual(self.client.post(REVOKE, json={}, headers={"Origin": ""}).status_code, 403)
        self.assertEqual(self.client.post(API + "workflows/delete", json={"file": "x.md"}, headers={"Origin": ""}).status_code, 403)
        self.assertEqual(
            self.client.post(API + "workflows/delete", json={"file": "x.md"}, headers={"Origin": "chrome-extension://test"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(API + "workflows/delete", json={"file": "x.md"}, headers={"X-Gateway-CSRF": ""}).status_code,
            403,
        )
        self.client.cookies.clear()
        self.client.cookies.set(self.a.session_cookie, session_token(self.a.login_password))
        self.assertEqual(self.client.get(API + "oauth/diagnostics").status_code, 401)
        self.assertEqual(self.client.get(API + "workflows").status_code, 401)
        self.assertEqual(self.client.post(REVOKE, json={}).status_code, 401)
        self.assertEqual(self.client.post(API + "workflows/delete", json={"file": "x.md"}).status_code, 401)
        self.dispatcher.list_tasks.assert_not_called()

    def test_single_grant_including_refresh_chain_and_client_preview(self):
        token, refresh = self.issue(self.ra, "first")
        other, other_refresh = self.issue(self.ra, "second")
        peer, _ = self.issue(self.rb, "peer")
        later = self.ra.exchange_refresh_token(refresh.token, "demo")
        grant = token.claims["gateway_grant_id"]
        body = {"channel": "gemini", "client_id": "demo", "grant_id": grant}
        response = self.client.get(API + "oauth/diagnostics")
        first, second = response.json()["channels"]
        self.assertEqual([len(x["grants"]) for x in (first, second)], [2, 1])
        self.assertEqual(second["public_entry"], "https://gw.example.org/gpt/mcp")
        self.assertIsNone(first["last_call"])
        self.assertIsNone(first["public_verified"])
        for secret in [token.token, refresh.token, hash_token(token.token), "redirect_sha256", "callback"]:
            self.assertNotIn(secret, response.text)
        preview = API + "oauth/revoke-all/preview"
        self.assertEqual(self.client.post(preview, json=body).json()["token_count"], 3)
        self.assertEqual(self.client.post(preview, json={"client_id": "demo"}).json()["token_count"], 5)
        self.assertEqual(self.client.post(API + "oauth/revoke", json=body).status_code, 400)
        for delta, status in [({"all": True}, 400), ({"grant_id": ""}, 400), ({"channel": ""}, 400),
                              ({"client_id": "other"}, 404), ({"channel": "chatgpt"}, 404)]:
            self.assertEqual(self.client.post(REVOKE, json={**body, **delta}).status_code, status)
        self.assertIsNotNone(self.ra.load_access_token(token.token))
        self.ra.on_tokens_changed = Mock()
        self.assertEqual(self.client.post(REVOKE, json=body).json()["revoked_tokens"], 3)
        self.assertEqual(self.client.post(REVOKE, json=body).status_code, 404)
        self.ra.on_tokens_changed.assert_called_once()
        for repo in (self.ra, OAuthRepo(self.db, channel_id="gemini")):
            self.assertIsNone(repo.load_access_token(token.token))
            self.assertIsNone(repo.load_access_token(later.token))
            self.assertIsNone(repo.load_refresh(refresh.token))
            self.assertIsNotNone(repo.load_access_token(other.token))
            self.assertIsNotNone(repo.load_refresh(other_refresh.token))
        self.assertIsNotNone(self.rb.load_access_token(peer.token))
        with self.assertRaises(ValueError):
            self.ra.exchange_refresh_token(refresh.token, "demo")

    def test_call_history_is_not_a_live_public_probe(self):
        self.db.flush_telemetry_batch([
            {"channel_id": "gemini", "ok": True, "tool_name": "read_file", "ts": 100},
            {"channel_id": "chatgpt", "ok": False, "tool_name": "read_file", "ts": 101},
        ])
        first, second = self.client.get(API + "oauth/diagnostics").json()["channels"]
        self.assertEqual(first["last_call"], {"ok": True, "ts": 100})
        self.assertEqual(second["last_call"], {"ok": False, "ts": 101})
        self.assertIsNone(first["public_verified"])
        self.assertEqual(first["grants"], [])

    def test_audit_from_file_and_v3_database_safe_filtered_export(self):
        path = self.a.data_dir / "exec_audit.log"
        raw = {"event": "started", "job_id": "job_demo", "ts": "2026-01-01T10:00:00Z",
               "project": "Demo #2 (回归)", "command": "hidden-command", "argv": ["secret-value"],
               "source_ip": "hidden-ip", "cwd": "C:/example/private/home"}
        rows = [raw, {**raw, "ts": "2026-01-02T00:00:00Z"}, {**raw, "project": "elsewhere"}]
        path.write_text("bad json\n" + "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        self.db.record_job(job_id="job_peer", channel_id="chatgpt", project_name="example", state="completed")
        self.db.record_audit("exec", "finished", channel_id="chatgpt",
                             detail={"job_id": "job_peer", "command": "hidden-command", "exit_code": 0})
        path_api = API + "exec-audit"
        args = {"since": "2026-01-01T10:00:00Z", "until": "2026-01-01T12:00:00Z",
                "channel": "gemini", "project": "Demo #2 (回归)", "export": "1"}
        result = self.client.get(path_api, params=args)
        self.assertIn("attachment", result.headers["Content-Disposition"])
        self.assertEqual(result.json()["count"], 1)
        self.assertEqual(result.json()["entries"][0]["job_id"], "job_demo")
        self.assertEqual(result.json()["entries"][0]["project"], "Demo #2 (回归)")
        for hidden in ("hidden-command", "secret-value", "hidden-ip", "C:/example/private"):
            self.assertNotIn(hidden, result.text)
        peer = self.client.get(path_api, params={"channel": "chatgpt", "project": "example"})
        self.assertEqual(peer.json()["count"], 1)
        self.assertEqual(peer.json()["entries"][0]["source"], "StateDB")
        self.assertNotIn("hidden-command", peer.text)
        self.assertEqual(self.client.get(path_api + "?since=invalid").status_code, 400)
        self.assertEqual(self.client.get(path_api + "?channel=missing").status_code, 400)

    def test_wave_view_keeps_scope_and_review_distinct(self):
        row = {"wave_id": "W1:review (甲)", "preset": "worker", "project": "Demo (1)", "channel": "gemini",
               "state": "succeeded", "review_status": "pending_review", "prompt": "private prompt"}
        self.dispatcher._task_scopes = {"a": {"wave_id": "W1:review (甲)",
                                               "allowed_write_files": ["lib/src/", "abc.py", "C:/example/private"]}}
        self.dispatcher.list_tasks.return_value = [
            dict(row, task_id="a", review_bundle={"verify_status": "passed", "model": "provider/model",
                                                  "verify_summary": "private log"}),
            dict(row, task_id="b", allowed_write_files=[]),
            dict(row, task_id="c", wave_id="W2"),
            dict(row, task_id="d", wave_id=""),
            dict(row, task_id="e", wave_id=r"C:\example\private"),
        ]
        result = self.client.get(API + "wave-board")
        first, second = result.json()["waves"]
        self.assertEqual(first["wave_id"], "W1:review (甲)")
        a, b = first["tasks"]
        self.assertEqual(a["owner"], "worker")
        self.assertEqual(a["project"], "Demo (1)")
        self.assertEqual(a["model"], "provider/model")
        self.assertEqual(a["write_files"], ["lib/src/", "abc.py"])
        self.assertTrue(a["scope_partial"])
        self.assertEqual(a["review_status"], "pending_review")
        self.assertEqual(a["verify_status"], "passed")
        self.assertEqual(b["scope"], "read_only")
        self.assertEqual(b["verify_status"], "unknown")
        self.assertEqual(second["tasks"][0]["scope"], "unknown")
        self.assertNotIn("private", result.text)
        self.dispatcher.list_tasks.assert_called_once_with(channel=None, limit=101,
                                                            strip_paths=True, include_bundle=True)

    def test_workflow_route_uses_local_checker(self):
        rows = [{"file": "test.md", "source": "user", "effective": False, "error_line": 3}]
        with patch("workflow_guides.check_workflows", return_value=rows):
            response = self.client.get(API + "workflows/check")
        self.assertEqual(response.json()["workflows"], rows)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_workflows_list_and_delete_roundtrip_and_contract(self):
        import workflow_guides as guides
        from tests.helpers.node_vm_harness import load_admin_api_contracts

        contracts = load_admin_api_contracts()["v2_planned_endpoints"]
        list_contract = contracts["GET /admin/api/workflows"]
        delete_contract = contracts["POST /admin/api/workflows/delete"]

        wf_base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        builtin_dir = wf_base / "builtin"
        user_dir = wf_base / "user"
        builtin_dir.mkdir()
        user_dir.mkdir()
        (builtin_dir / "daily.md").write_text(
            "---\nname: daily\nsummary: 主代理拆波 → 本地 CLI 执行 → 验收\n---\n# body\n", encoding="utf-8"
        )
        (builtin_dir / "only-builtin.md").write_text(
            "---\nname: only-builtin\nsummary: 内置只读流程 → 验收\n---\n# body\n", encoding="utf-8"
        )
        secret = "sk-" + "testsecret123456789"
        (user_dir / "daily-override.md").write_text(
            f"---\nname: daily\nsummary: 自定义覆盖 → {secret} → 验收\n---\n# body\n",
            encoding="utf-8",
        )
        (user_dir / "broken.md").write_text("---\nname: BadName\nsummary: ok\n---\n", encoding="utf-8")

        with patch.object(guides, "_BUILTIN_DIR", builtin_dir), \
             patch.object(guides, "user_workflows_dir", return_value=user_dir):
            list_resp = self.client.get(API + "workflows")
            self.assertEqual(list_resp.status_code, 200)
            self.assertEqual(list_resp.headers["Cache-Control"], "no-store")
            payload = list_resp.json()
            self.assertTrue(set(list_contract["required_keys"]).issubset(payload))
            self.assertEqual(len(list_contract["workflow_item_required_keys"]), 9)
            self.assertGreater(len(payload["workflows"]), 0)
            for row in payload["workflows"]:
                self.assertTrue(set(list_contract["workflow_item_required_keys"]).issubset(row))
            self.assertNotIn(wf_base.name, list_resp.text)
            self.assertNotIn(secret, list_resp.text)

            # 既有诊断接口保持原样，不输出 summary/deletable
            check_resp = self.client.get(API + "workflows/check")
            self.assertEqual(check_resp.status_code, 200)
            for row in check_resp.json()["workflows"]:
                self.assertNotIn("summary", row)
                self.assertNotIn("deletable", row)

            # 非法 JSON / 非法文件名返回 400
            bad_json = self.client.post(API + "workflows/delete", content=b"not-json",
                                        headers={"Content-Type": "application/json"})
            self.assertEqual(bad_json.status_code, 400)
            self.assertEqual(bad_json.headers["Cache-Control"], "no-store")
            for bad_body in ({}, {"file": 123}, {"file": "../daily.md"}, {"file": "a/b.md"}, {"file": "daily.txt"}):
                bad_resp = self.client.post(API + "workflows/delete", json=bad_body)
                self.assertEqual(bad_resp.status_code, 400, bad_body)
                self.assertEqual(bad_resp.headers["Cache-Control"], "no-store")
                self.assertEqual(bad_resp.json()["code"], "INVALID_WORKFLOW_FILE")

            # 内置文件或不存在的文件返回 404，绝不触碰内置目录
            not_found = self.client.post(API + "workflows/delete", json={"file": "only-builtin.md"})
            self.assertEqual(not_found.status_code, 404)
            self.assertEqual(not_found.headers["Cache-Control"], "no-store")
            self.assertEqual(not_found.json()["code"], "WORKFLOW_NOT_FOUND")
            self.assertTrue((builtin_dir / "only-builtin.md").is_file())

            # 删除用户覆盖文件返回 200 并附带最新列表，内置版本自动恢复生效
            deleted = self.client.post(API + "workflows/delete", json={"file": "daily-override.md"})
            self.assertEqual(deleted.status_code, 200)
            self.assertEqual(deleted.headers["Cache-Control"], "no-store")
            del_payload = deleted.json()
            self.assertTrue(set(delete_contract["required_keys"]).issubset(del_payload))
            self.assertEqual(len(delete_contract["workflow_item_required_keys"]), 9)
            self.assertGreater(len(del_payload["workflows"]), 0)
            for row in del_payload["workflows"]:
                self.assertTrue(set(delete_contract["workflow_item_required_keys"]).issubset(row))
            self.assertEqual(del_payload["deleted_file"], "daily-override.md")
            self.assertFalse((user_dir / "daily-override.md").exists())
            self.assertTrue((builtin_dir / "daily.md").is_file())
            daily_builtin = next(
                r for r in del_payload["workflows"] if r["source"] == "builtin" and r["file"] == "daily.md"
            )
            self.assertTrue(daily_builtin["effective"])
            self.assertFalse(daily_builtin["overrides"])


class GovernanceESM(unittest.TestCase):
    def test_preview_single_and_client_cancellation(self):
        run_esm_vm(
            """
            import { createBackupsOauthPanel } from "./features/settings/backups_oauth_panel.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const root = env.document.createElement("div");
            env.body.appendChild(root);
            let channel = "gemini";
            const panel = createBackupsOauthPanel({ router: { getState: () => ({ channel }) } });
            panel.mount(root);
            await env.flushMicrotasks(30);
            const grant = "a".repeat(32);
            const click = (id) => env.getByTestId(id).trigger("click");
            const dialog = click("btn-revoke-grant-" + grant);
            await env.flushMicrotasks();
            await click("modal-action");
            assert.ok(env.getByTestId("two-stage-preview").textContent.includes(grant));
            const calls = (url) => env.fetchCalls.filter((c) => c.url === "/admin/api/oauth/" + url);
            assert.strictEqual(calls("revoke-grant").length, 0);
            await click("modal-action");
            await dialog;
            const posted = JSON.parse(calls("revoke-grant")[0].options.body);
            assert.strictEqual(posted.grant_id, grant);
            assert.strictEqual(posted.client_id, "demo");
            const broad = click("btn-revoke-oauth-demo");
            await env.flushMicrotasks();
            await click("modal-action");
            assert.ok(env.getByTestId("two-stage-preview").textContent.includes("整个客户端"));
            // 即使切回原通道，也不能提交跨越面板生命周期的旧预览。
            channel = "chatgpt";
            panel.update();
            await env.flushMicrotasks(30);
            assert.ok(calls("clients?channel=chatgpt").length);
            channel = "gemini";
            panel.update();
            await env.flushMicrotasks(30);
            await click("modal-action");
            assert.ok(env.getByTestId("two-stage-preview").textContent.includes("通道已变化"));
            await click("modal-cancel");
            await broad;
            assert.strictEqual(calls("revoke").length, 0);
            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=ADMIN_STATIC_DIR / "v2", test_as_module=True,
            env_options={"fetchRoutes": {
                API + "oauth/clients": {"status": 200, "body": {"ok": True, "clients": [{"client_id": "demo"}]}},
                API + "oauth/diagnostics": {"status": 200, "body": {"ok": True, "channels": [
                    {"channel": "gemini", "grants": [{"client_id": "demo", "grant_id": "a" * 32}]}]}},
                API + "oauth/revoke-all/preview": {"status": 200, "body": {"ok": True, "token_count": 2}},
                REVOKE: {"status": 200, "body": {"ok": True}},
            }},
        )

    def test_oauth_all_channel_only_reads_diagnostics(self):
        run_esm_vm(
            """
            import { createBackupsOauthPanel } from "./features/settings/backups_oauth_panel.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const root = env.document.createElement("div");
            env.body.appendChild(root);
            const panel = createBackupsOauthPanel({ router: { getState: () => ({ channel: "all" }) } });
            panel.mount(root);
            await env.flushMicrotasks(20);
            const urls = env.fetchCalls.map((c) => c.url);
            assert.strictEqual(urls.length, 3);
            assert.ok(urls.includes("/admin/api/oauth/clients?channel=gemini"));
            assert.ok(urls.includes("/admin/api/oauth/clients?channel=chatgpt"));
            assert.ok(urls.includes("/admin/api/oauth/diagnostics"));
            assert.ok(!urls.some((u) => u.includes("channel=all")));
            assert.ok(env.getByTestId("oauth-card"));
            assert.ok(env.getByTestId("btn-revoke-all-oauth"));
            assert.ok(env.getByTestId("btn-revoke-all-dot-oauth"));
            assert.ok(env.getByTestId("btn-revoke-oauth-demo"));
            assert.ok(env.getByTestId("btn-revoke-oauth-chatgpt-demo"));
            assert.ok(env.getByTestId("oauth-diagnostics").textContent.includes("chatgpt"));
            await env.getByTestId("btn-refresh-oauth").trigger("click");
            await env.flushMicrotasks(20);
            assert.strictEqual(env.fetchCalls.length, 6);
            assert.ok(!env.fetchCalls.some((c) => c.url.includes("clients?channel=all")));
            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=ADMIN_STATIC_DIR / "v2", test_as_module=True,
            env_options={"fetchRoutes": {
                API + "oauth/clients": {"status": 200, "body": {"ok": True, "clients": [{"client_id": "demo"}]}},
                API + "oauth/diagnostics": {"status": 200, "body": {"ok": True, "channels": [
                    {"channel": "gemini", "grants": []}, {"channel": "chatgpt", "grants": []}]}},
            }},
        )

    def test_monitor_manual_read_only_views(self):
        run_esm_vm(
            """
            import { createMonitorView } from "./features/monitor/index.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const root = env.document.createElement("div");
            env.body.appendChild(root);
            const monitor = createMonitorView();
            monitor.mount(root);
            await env.flushMicrotasks(20);
            const pane = () => env.getByTestId("governance-body").textContent;
            for (const [view, label] of [["audit","job_demo"], ["waves","dir/"], ["workflows","第 3 行"]]) {
              await env.getByTestId("governance-" + view).trigger("click");
              await env.flushMicrotasks();
              assert.ok(pane().includes(label), pane());
            }
            assert.ok(env.fetchCalls.every((c) => !c.options.method || c.options.method === "GET"));
            monitor.destroy();
            env.assertNoLeaks();
            """,
            base_dir=ADMIN_STATIC_DIR / "v2", test_as_module=True,
            env_options={"fetchRoutes": {
                API + "monitor/processes": {"status": 200, "body": {"ok": True, "summary": {}, "processes": []}},
                API + "logs": {"status": 200, "body": {"ok": True, "entries": []}},
                API + "exec-audit": {"status": 200, "body": {"ok": True, "entries": [{"job_id": "job_demo"}]}},
                API + "wave-board": {"status": 200, "body": {"ok": True, "waves": [
                    {"wave_id": "W1", "tasks": [{"task_id": "job_demo", "scope": "limited", "write_files": ["dir/"]}]}]}},
                API + "workflows/check": {"status": 200, "body": {"ok": True, "workflows": [
                    {"source": "user", "file": "test.md", "error_line": 3, "error": "格式不正确"}]}},
            }},
        )
