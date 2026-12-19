"""Synthetic endpoint and Settings view tests; never use a real OAuth connection."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

from mcp.server.auth.provider import AuthorizationCode
from mcp.shared.auth import OAuthClientInformationFull
from starlette.applications import Starlette
from starlette.testclient import TestClient

from admin.router import build_admin_routes
from admin.web_fs_access import WebFsAccess
from config import GatewayConfig, session_token
from tests.helpers.node_vm_harness import ADMIN_STATIC_DIR, load_admin_api_contracts, run_esm_vm
from v3_state import OAuthRepo, StateDB

_PATH = "/admin/api/web_fs_access"
_BASE = "http://127.0.0.1:8787"
_EXTENSION = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
_CONTRACTS = load_admin_api_contracts()["v2_planned_endpoints"]
_PREVIEW = _CONTRACTS[f"GET {_PATH}"]["sample"]
_MIGRATE = _CONTRACTS[f"POST {_PATH}/migrate"]["sample_body"]


class TestAdminWebFsRoutes(unittest.TestCase):
    def setUp(self) -> None:
        self.gemini = AsyncMock()
        self.chatgpt = AsyncMock()
        self.gemini.preview.return_value = _PREVIEW
        self.gemini.migrate.return_value = _PREVIEW
        self.chatgpt.preview.return_value = {**_PREVIEW, "channel": "chatgpt", "connections": []}
        # Fake policy and a path not read by these routes; no real SQLite/config access.
        cfg = GatewayConfig(
            project_root=Path("."),
            port=8787,
            login_password="synthetic-local-cockpit-password",
            allowed_extension_ids=[_EXTENSION.split("://")[1]],
        )
        self.cfg = cfg
        self.app = Starlette(routes=build_admin_routes(
            cfg, Path("web-fs-fake-projects.json"), v3_runtime={"web_fs_access": self.gemini},
            extra_channels={"chatgpt": {"web_fs_access": self.chatgpt}},
        ))
        self.client = TestClient(self.app, base_url=_BASE, client=("127.0.0.1", 50000))
        self.addCleanup(self.client.close)
        self.client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
        self.client.headers["X-Gateway-CSRF"] = "1"

    def test_permission_contract_reports_six_booleans_per_project(self) -> None:
        keys = {"read", "write", "git", "command", "verify", "dispatch"}
        self.assertNotIn("read_all", json.dumps(_PREVIEW))
        self.assertTrue(_PREVIEW["projects"])
        for item in (_PREVIEW, *_PREVIEW["projects"]):
            self.assertEqual(set(item["capabilities"]), keys)
            self.assertTrue(all(type(flag) is bool for flag in item["capabilities"].values()))

    def test_preview_and_migration_only_for_selected_channel(self) -> None:
        preview = self.client.get(_PATH + "?channel=A")
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.headers["cache-control"], "no-store")
        self.assertEqual(preview.json(), _PREVIEW)
        self.gemini.preview.assert_awaited_once()
        self.chatgpt.preview.assert_not_called()

        response = self.client.get(_PATH + "?channel=B")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["channel"], "chatgpt")
        self.chatgpt.preview.assert_awaited_once()
        self.assertNotIn(f"POST {_PATH}", _CONTRACTS)
        removed = self.client.post(_PATH + "?channel=B", json={"read_all": True}, headers={"Origin": _BASE})
        self.assertEqual(removed.status_code, 405)
        self.chatgpt.migrate.assert_not_called()

        response = self.client.post(_PATH + "/migrate?channel=gemini", json=_MIGRATE, headers={"Origin": _BASE})
        self.assertEqual(response.status_code, 200)
        self.gemini.migrate.assert_awaited_once_with(
            _MIGRATE["revision"],
        )
        self.chatgpt.migrate.assert_not_called()

    def test_owner_cookie_loopback_origin_and_csrf_required(self) -> None:
        path = _PATH + "?channel=gemini"
        with TestClient(self.app, base_url=_BASE, client=("127.0.0.1", 50100)) as no_cookie:
            response = no_cookie.get(path, headers={"X-Gateway-CSRF": "1", "Authorization": "Bearer synthetic"})
            self.assertEqual(response.status_code, 401)
        with TestClient(self.app, base_url=_BASE, client=("192.0.2.50", 50100)) as remote:
            remote.cookies.update(self.client.cookies)
            response = remote.get(path, headers=self.client.headers)
            self.assertEqual(response.json()["code"], "LOOPBACK_REQUIRED")

        migration = _PATH + "/migrate?channel=gemini"
        self.assertEqual(self.client.post(migration, json=_MIGRATE).json()["code"], "ORIGIN_HEADER_MISSING")
        for origin in (_EXTENSION, "https://example.invalid"):
            self.assertEqual(self.client.get(path, headers={"Origin": origin}).json()["code"], "ORIGIN_NOT_ALLOWED")
            response = self.client.post(migration, json=_MIGRATE, headers={"Origin": origin})
            self.assertEqual(response.json()["code"], "ORIGIN_NOT_ALLOWED")
        response = self.client.post(migration, json=_MIGRATE, headers={"Origin": _BASE, "X-Gateway-CSRF": ""})
        self.assertEqual(response.json()["code"], "CSRF_HEADER_MISSING")
        self.gemini.migrate.assert_not_called()
        self.gemini.preview.assert_not_called()

    def test_bad_body_or_channel_cannot_reach_policy(self) -> None:
        for suffix in ("", "?channel=all", "?channel=gemini&channel=chatgpt"):
            self.assertEqual(self.client.get(_PATH + suffix).status_code, 400)
            self.assertEqual(self.client.post(_PATH + "/migrate" + suffix, json=_MIGRATE,
                                              headers={"Origin": _BASE}).status_code, 400)
        for body in ([], {}, {**_MIGRATE, "revision": 1}, {**_MIGRATE, "name": "A"},
                     {**_MIGRATE, "write_enabled": True}, {**_MIGRATE, "read_all": True}):
            result = self.client.post(_PATH + "/migrate?channel=gemini", json=body, headers={"Origin": _BASE})
            self.assertEqual(result.status_code, 400)
        self.gemini.migrate.assert_not_called()
        result = self.client.post(_PATH + "/migrate?channel=gemini", content=b"{", headers={"Origin": _BASE})
        self.assertEqual(result.status_code, 400)
        self.gemini.preview.assert_not_called()
        self.gemini.migrate.assert_not_called()

    def test_policy_status_codes_and_unexpected_errors(self) -> None:
        for error_code, status in (("WEB_FS_STALE", 409), ("WEB_FS_INVALID", 400), ("WEB_FS_UNAVAILABLE", 503)):
            self.gemini.migrate.return_value = {"ok": False, "error_code": error_code, "error": "synthetic"}
            result = self.client.post(_PATH + "/migrate?channel=gemini", json=_MIGRATE, headers={"Origin": _BASE})
            self.assertEqual((result.status_code, result.json()["code"]), (status, error_code))
        self.gemini.preview.side_effect = ValueError("do-not-expose-an-internal-error")
        with self.assertLogs("gateway.admin", level="ERROR"):
            result = self.client.get(_PATH + "?channel=gemini")
        self.assertEqual((result.status_code, result.json()["code"]), (503, "WEB_FS_UNAVAILABLE"))
        self.assertNotIn("do-not-expose", result.text)


class TestAdminWebFsIntegration(unittest.TestCase):
    def test_real_policy_on_local_admin_with_only_synthetic_oauth(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gateway-admin-web-fs-") as path:
            tmp = Path(path)
            db = StateDB(data_dir=tmp / "state")
            try:
                repo = OAuthRepo(db, channel_id="gemini")
                callback = "https://gemini.google.com/synthetic-callback"
                repo.save_client(OAuthClientInformationFull(
                    client_id="fake_web_client", client_name="Fake web client",
                    redirect_uris=[callback], grant_types=["authorization_code", "refresh_token"],
                    response_types=["code"], token_endpoint_auth_method="none",
                ))
                synthetic_tokens = []
                for code in ("fake_auth_a", "fake_auth_b"):
                    repo.save_auth_code(AuthorizationCode(
                        code=code, scopes=["gateway"], expires_at=int(time.time()) + 60,
                        client_id="fake_web_client", code_challenge="synthetic_challenge",
                        redirect_uri=callback, redirect_uri_provided_explicitly=True,
                        resource="https://example.invalid/mcp", subject="fake_web_client",
                    ))
                    synthetic_tokens.extend(repo.exchange_authorization_code(code, "fake_web_client"))

                root = tmp / "SyntheticProject"
                root.mkdir()
                projects = tmp / "projects.json"
                projects.write_text(json.dumps({"projects": {"Synthetic": str(root)}, "default": "Synthetic"}), encoding="utf-8")
                cfg = GatewayConfig(
                    project_root=root, port=8787, data_dir=tmp / "state", login_password="synthetic-cockpit-password",
                    exec_armed=False, enable_dispatch=False,
                    allow_write=True, writable_projects=frozenset({"*", "Synthetic"}),
                    allowed_redirect_hosts=("gemini.google.com",),
                )
                policy = WebFsAccess("gemini", db, repo, cfg, projects)
                app = Starlette(routes=build_admin_routes(cfg, projects, v3_runtime={"web_fs_access": policy}))
                headers = {"X-Gateway-CSRF": "1", "Origin": _BASE}
                endpoint = _PATH + "?channel=gemini"
                with TestClient(app, base_url=_BASE, client=("127.0.0.1", 50101), headers=headers) as client:
                    client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
                    before_response = client.get(endpoint)
                    self.assertEqual(before_response.status_code, 200)
                    self.assertNotIn(callback, before_response.text)
                    for token in synthetic_tokens:
                        self.assertNotIn(token.token, before_response.text)
                    before = before_response.json()
                    self.assertEqual(set(_CONTRACTS[f"GET {_PATH}"]["required_keys"]), set(before))
                    one, two = before["connections"]
                    self.assertNotEqual(one["connection_id"], two["connection_id"])
                    self.assertTrue(before["legacy_wildcard"])
                    self.assertTrue(all("read_all" not in c for c in (one, two)))
                    self.assertNotIn("read_all", before)
                    expected = dict(read=True, write=True, git=True, command=False, verify=False, dispatch=False)
                    self.assertEqual(before["capabilities"], expected)
                    self.assertEqual(before["projects"][0]["capabilities"], expected)
                    self.assertEqual(before["writable_projects"], ["Synthetic"])
                    self.assertFalse(before["migration_required"])
                    self.assertEqual(before["migration_changes"], [])
                    # The removed method must not mutate any authorization.
                    response = client.post(endpoint, json={"connection_id": one["connection_id"], "read_all": True})
                    self.assertEqual(response.status_code, 405)
                    self.assertEqual(client.get(endpoint).json(), before)
                    cfg.allow_write = False
                    after = client.get(endpoint).json()
                    self.assertEqual(after["writable_projects"], ["Synthetic"])
                    self.assertEqual(after["capabilities"], {**expected, "write": False})
                    self.assertEqual(after["projects"][0]["capabilities"], after["capabilities"])
                    self.assertEqual(cfg.writable_projects, frozenset({"*", "Synthetic"}))
            finally:
                db.close()


class TestAdminWebFsSettings(unittest.TestCase):
    def test_old_bookmark_opens_project_permissions_without_disk_tab(self) -> None:
        run_esm_vm(
            r"""
            import { createSettingsView } from "./features/settings/index.js";
            const env = globalThis.__ESM_ENV__, assert = globalThis.__ESM_ASSERT__;
            const host = env.document.createElement("div");
            env.body.appendChild(host);
            const sample = __PREVIEW__;
            const calls = [];
            globalThis.fetch = async (url, opts = {}) => {
              const preview = url.startsWith("/admin/api/web_fs_access?");
              if (preview) calls.push([url, opts.method]);
              const data = preview ? sample : { ok: true, enabled: false };
              return { ok: true, status: 200, async json() { return data; } };
            };
            const view = createSettingsView();
            view.mount(host, { params: { tab: "web-fs" } });
            await env.flushMicrotasks();
            assert.strictEqual(env.getByTestId("settings-tab-projects").getAttribute("aria-selected"), "true");
            assert.ok(!host.querySelector('[data-testid="settings-tab-web-fs"]'));
            assert.doesNotMatch(host.textContent, /网页代理磁盘权限|全盘读/);
            assert.strictEqual(calls.length, 2);
            assert.deepStrictEqual(calls.map((c) => c[0]).sort(), [
              "/admin/api/web_fs_access?channel=chatgpt",
              "/admin/api/web_fs_access?channel=gemini",
            ]);
            assert.ok(calls.every((c) => c[1] === "GET"));
            assert.ok(env.getByTestId("project-write-target"));
            view.destroy();
            env.assertNoLeaks();
            """.replace("__PREVIEW__", json.dumps(_PREVIEW)),
            base_dir=ADMIN_STATIC_DIR / "v2",
            test_as_module=True,
        )

    def test_old_server_notice_requires_complete_per_connection_write_shape(self) -> None:
        run_esm_vm(
            r"""
            import { createSettingsView } from "./features/settings/index.js";
            const env = globalThis.__ESM_ENV__, assert = globalThis.__ESM_ASSERT__;
            const at = (id) => env.getByTestId(id);
            const current = __PREVIEW__;
            const legacy = JSON.parse(JSON.stringify(current));
            for (const key of ["writable_projects", "inherited_projects", "stale_projects", "project_write_cas",
                              "migration_required", "migration_revision", "migration_changes"]) delete legacy[key];
            for (const c of legacy.connections) Object.assign(c, {
              writable_projects: [], inherited_projects: [], stale_projects: [], write_enabled: false,
            });
            let reply = legacy, writes = 0;
            globalThis.fetch = async (url, opts) => {
              let value = { ok: true, enabled: false };
              if (url.startsWith("/admin/api/web_fs_access?")) {
                if (opts.method !== "GET") writes++;
                if (!reply) throw new Error("offline");
                value = reply;
              } else if (url === "/admin/api/action" && JSON.parse(opts.body || "{}").op === "toggle_project_write") {
                writes++;
              } else if (url.startsWith("/admin/live_state?")) value = { ok: true, projects: ["A"],
                project_paths: { A: "C:/Demo/Parent" }, writable_projects: ["A"] };
              return { ok: true, status: 200, async json() { return value; } };
            };
            const host = env.document.createElement("div");
            env.body.appendChild(host);
            const view = createSettingsView();
            view.mount(host, { params: { tab: "projects" } });
            await env.flushMicrotasks();
            const warning = "网关仍运行旧版；更新并重启后刷新管理台";
            assert.ok(at("project-policy-error").textContent.includes(warning));
            assert.strictEqual(at("btn-toggle-project-write-A").textContent, "关闭写权限");
            assert.strictEqual(at("project-write-badge-A").textContent, "已列入名单", "not a verified web grant");
            assert.ok(at("btn-toggle-project-write-A").disabled);
            await at("btn-toggle-project-write-A").trigger("click");
            assert.ok(!host.querySelector('[data-testid="project-migrate"]'));
            const incomplete = { ...current };
            delete incomplete.migration_required;
            for (reply of [null, incomplete, { ...legacy, connections: [] }, { ...legacy, channel: "chatgpt" }]) {
              await at("project-policy-refresh").trigger("click");
              assert.ok(at("project-policy-error").textContent.includes("未能读取网页代理的写权限状态"));
            }
            reply = { ...current };
            delete reply.project_write_cas;
            await at("project-policy-refresh").trigger("click");
            assert.ok(at("btn-toggle-project-write-A").disabled, "old toggle without atomic guard is never used");
            await at("btn-toggle-project-write-A").trigger("click");
            reply = current;
            await at("project-policy-refresh").trigger("click");
            await env.flushMicrotasks();
            assert.ok(!host.querySelector('[data-testid="project-policy-error"]'));
            assert.ok(!at("btn-toggle-project-write-A").disabled);
            assert.ok(!host.querySelector('[data-testid="channel-capabilities"]'));
            assert.ok(!host.querySelector('[data-testid="project-capabilities-A"]'));
            assert.ok(!host.querySelector('[data-testid="project-write-notice-A"]'));
            reply = {
              ...current,
              projects: current.projects.map((p) => p.name === "A"
                ? { ...p, capabilities: { read: true, write: "true" } } : p),
            };
            await at("project-policy-refresh").trigger("click");
            assert.strictEqual(at("project-write-badge-A").textContent, "已列入名单");
            assert.strictEqual(at("project-write-notice-A").textContent, "写权限待确认");
            assert.strictEqual(at("project-write-notice-A").getAttribute("data-state"), "unknown");
            reply = {
              ...current,
              allow_write: false,
              projects: current.projects.map((p) => ({
                ...p, capabilities: { ...p.capabilities, write: false },
              })),
            };
            await at("project-policy-refresh").trigger("click");
            assert.strictEqual(at("project-write-badge-A").textContent, "已列入名单");
            assert.match(at("project-write-notice-A").textContent, /写入受限.*顶栏写入总开关已关闭/);
            assert.strictEqual(at("project-write-notice-A").getAttribute("data-state"), "restricted");
            assert.ok(!host.querySelector('[data-testid="project-write-notice-C"]'));
            assert.strictEqual(writes, 0);
            view.destroy();
            env.assertNoLeaks();
            """.replace("__PREVIEW__", json.dumps(_PREVIEW)),
            base_dir=ADMIN_STATIC_DIR / "v2",
            test_as_module=True,
        )

    def test_project_page_only_uses_channel_rules_and_explicit_one_time_migration(self) -> None:
        run_esm_vm(
            r"""
            import { createSettingsView } from "./features/settings/index.js";
            import { createAppShell } from "./components/shell.js";
            import { createRouter } from "./core/router.js";
            const env = globalThis.__ESM_ENV__, assert = globalThis.__ESM_ASSERT__;
            const at = (id) => env.getByTestId(id);
            const snapshot = __PREVIEW__;
            snapshot.migration_required = true;
            snapshot.migration_revision = "revision-one";
            const first = snapshot.connections[0];
            first.configured = true;
            snapshot.migration_changes = [{ connection_id: first.connection_id, added_projects: ["B"],
              removed_projects: ["C"], stale_projects: ["Old"] }];
            const operations = [], successes = [], errors = [];
            const toast = { success: (m) => successes.push(m), error: (m) => errors.push(m) };
            let badMigration = true, badToggle = true;
            const ok = (data) => ({ ok: true, status: 200, async json() { return JSON.parse(JSON.stringify(data)); } });
            globalThis.fetch = async (url, opts) => {
              const body = opts.method === "POST" ? JSON.parse(opts.body) : null;
              if (url.startsWith("/admin/live_state?")) return ok({
                projects: snapshot.projects.map((p) => p.name),
                project_paths: Object.fromEntries(snapshot.projects.map((p) => [p.name, p.root])),
                writable_projects: ["*", ...snapshot.writable_projects],
              });
              if (url === "/admin/api/action" && body.op !== "toggle_project_write") return ok({ ok: true, enabled: false });
              if (!body) return ok({ ...snapshot, channel: url.split("=")[1] });
              operations.push({ url, body });
              if (url === "/admin/api/web_fs_access/migrate?channel=gemini") {
                if (badMigration) return ok({ ...snapshot, migration_required: false, migration_changes: [],
                  projects: snapshot.projects.map((p) => ({ ...p, root: "changed" })) });
                snapshot.migration_required = false;
                snapshot.migration_revision = "";
                snapshot.migration_changes = [];
                return ok(snapshot);
              }
              if (url === "/admin/api/action") {
                if (badToggle) return ok({ ok: true, ...body, channel: "chatgpt",
                  writable_projects: [], snapshot: { writable_projects: [] } });
                snapshot.writable_projects = [];
                snapshot.inherited_projects = [];
                snapshot.capabilities = { read: true, write: false, git: true, command: false, verify: false, dispatch: false };
                for (const p of snapshot.projects) p.capabilities = { ...snapshot.capabilities };
                return ok({ ok: true, ...body, writable: true,
                  writable_projects: ["*"], snapshot: { writable_projects: ["*"] } });
              }
              throw new Error("Unexpected operation");
            };
            const root = env.document.createElement("div");
            env.body.appendChild(root);
            const router = createRouter({ initialHash: "#settings?tab=projects" });
            const shell = createAppShell({ router, toast, views: { settings: createSettingsView({ router }) } });
            async function click(id) {
              await at(id).trigger("click");
              await env.flushMicrotasks();
            }
            shell.mount(root);
            await env.flushMicrotasks();
            assert.strictEqual(router.getState().hash, "#settings?tab=projects");
            assert.ok(!root.querySelector('[data-testid="project-toggle-target"]'));
            assert.doesNotMatch(at("panel-projects").textContent, /添加直接授权|指定网页连接|选择网页连接/);
            assert.match(at("project-write-target").textContent, /Gemini.*通道共用规则/);
            assert.match(at("project-migration").textContent, /确认前.*暂时不可写.*C:\/Demo\/Parent.*新增 B.*移除 C.*失效 Old/);
            assert.ok(!at("project-migration").textContent.includes(first.connection_id));
            assert.strictEqual(at("btn-toggle-project-write-A").textContent, "关闭写权限");
            assert.strictEqual(at("btn-toggle-project-write-B").textContent, "开启写权限");
            assert.strictEqual(at("project-write-badge-B").textContent, "继承父项目");
            assert.strictEqual(operations.length, 0);
            await click("project-migrate");
            assert.strictEqual(at("project-policy-error").getAttribute("role"), "alert");
            assert.strictEqual(successes.length, 0);
            badMigration = false;
            await click("project-policy-refresh");
            assert.strictEqual(operations.length, 1, "refresh must not repeat the failed write");
            await click("project-migrate");
            assert.strictEqual(operations.length, 2);
            assert.strictEqual(operations[1].url, "/admin/api/web_fs_access/migrate?channel=gemini");
            assert.strictEqual(JSON.stringify(operations[1].body), '{"revision":"revision-one"}');
            assert.ok(!root.querySelector('[data-testid="project-migration"]'));
            assert.strictEqual(successes.length, 1);
            await click("btn-toggle-project-write-A");
            assert.strictEqual(errors.length, 1, "wrong channel must not confirm a write");
            assert.strictEqual(successes.length, 1);
            assert.ok(at("btn-toggle-project-write-A").disabled);
            badToggle = false;
            await click("project-policy-refresh");
            assert.strictEqual(operations.length, 3);
            await click("btn-toggle-project-write-A");
            assert.strictEqual(operations.length, 4);
            assert.strictEqual(operations[3].url, "/admin/api/action");
            assert.strictEqual(JSON.stringify(operations[3].body), JSON.stringify({
              channel: "gemini", op: "toggle_project_write", name: "A",
              enabled: false, expected_enabled: true, expected_root: "C:/Demo/Parent",
            }));
            assert.strictEqual(at("btn-toggle-project-write-A").textContent, "开启写权限", "wildcard is not an explicit grant");
            assert.strictEqual(at("project-write-badge-B").textContent, "只读");
            assert.ok(!root.querySelector('[data-testid="project-capabilities-B"]'));
            assert.ok(!root.querySelector('[data-testid="project-write-notice-B"]'));
            assert.ok(!root.querySelector('[data-testid="channel-tab-all"]'));
            assert.ok(!root.querySelector('[data-testid="channel-tab-chatgpt"]'));
            assert.ok(at("projects-overview-card") && at("projects-list-card") && at("dot-wakeup-card"));
            assert.strictEqual(operations.length, 4);
            shell.destroy();
            router.destroy();
            env.assertNoLeaks();
            """.replace("__PREVIEW__", json.dumps(_PREVIEW)),
            base_dir=ADMIN_STATIC_DIR / "v2",
            test_as_module=True,
        )

    def test_project_switch_does_not_invert_a_previous_channel_or_expired_root(self) -> None:
        run_esm_vm(
            r"""
            import { createSettingsView } from "./features/settings/index.js";
            import { createAppShell } from "./components/shell.js";
            import { createRouter } from "./core/router.js";
            import { RealtimeStore } from "./store/realtime_store.js";
            const env = globalThis.__ESM_ENV__, assert = globalThis.__ESM_ASSERT__;
            const at = (id) => env.getByTestId(id);
            const snapshot = __PREVIEW__, store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
            const live = { projects: snapshot.projects.map((p) => p.name), current_project: "A",
              project_paths: Object.fromEntries(snapshot.projects.map((p) => [p.name,p.root])),
              writable_projects: ["A"], allow_write: true };
            const emit = (data) => store._applyEnvelope({ channel: "gemini", topic: "live_state", op: "patch", data });
            const action = (channel, writable_projects) => store._handleSseFrame("update", "fake:1", JSON.stringify({
              channel, topic: "core", op: "toggle_project_write",
              data: { channel, op: "toggle_project_write", snapshot: { ...live, writable_projects } },
            }));
            emit(live);
            let reads = 0, writes = 0, delayed, hold = false, staleRequest;
            const ok = (value) => ({ ok: true, status: 200, async json() { return value; } });
            globalThis.fetch = async (url, opts) => {
              if (url.startsWith("/admin/api/web_fs_access?")) {
                const reqChannel = url.split("=")[1];
                if (reqChannel === "gemini") reads++;
                const data = JSON.parse(JSON.stringify({ ...snapshot, channel: reqChannel }));
                for (const p of data.projects) {
                  const write = [...data.writable_projects, ...data.inherited_projects].includes(p.name);
                  p.capabilities = { read: true, write, git: true, command: false, verify: false, dispatch: false };
                }
                data.capabilities = data.projects[0].capabilities;
                const res = ok(data);
                if (hold && reqChannel === "gemini") return new Promise((resolve) => { delayed = () => resolve(res); });
                return res;
              }
              if (url.startsWith("/admin/live_state?")) return ok(live);
              if (JSON.parse(opts.body || "{}").op === "toggle_project_write") {
                writes++;
                staleRequest = JSON.parse(opts.body);
                snapshot.stale_projects = []; // another window already removed the stale entry
                return { ok: false, status: 409, async json() { return { ok: false, code: "WEB_FS_STALE" }; } };
              }
              return ok({ ok: true, enabled: false });
            };
            const host = env.document.createElement("div");
            env.body.appendChild(host);
            const router = createRouter({ initialHash: "#settings?tab=projects" });
            const shell = createAppShell({ store, router, views: { settings: createSettingsView({ store, router }) } });
            const click = async (name) => { await at(name).trigger("click"); await env.flushMicrotasks(); };
            shell.mount(host);
            await env.flushMicrotasks();
            assert.strictEqual(at("project-write-badge-B").textContent, "继承父项目");
            const oldButton = at("btn-toggle-project-write-A");
            const count = reads;
            emit({ running_jobs: 2 });
            await env.flushMicrotasks();
            assert.strictEqual(reads, count, "unrelated events do not fetch permissions");
            Object.assign(snapshot, { writable_projects: [], inherited_projects: [], stale_projects: ["A"] });
            snapshot.projects[0].root = "C:/example/Demo/Other";
            emit({ project_paths: { ...live.project_paths, A: "C:/example/Demo/Other" } });
            assert.ok(at("btn-toggle-project-write-A").disabled);
            await oldButton.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(at("project-write-badge-A").textContent, "原授权已失效");
            assert.strictEqual(at("btn-toggle-project-write-A").textContent, "移出失效项");
            assert.ok(!at("project-write-badge-A").className.includes("pill--ok"));
            assert.strictEqual(writes, 0);
            const readsBeforeConflict = reads;
            await click("btn-toggle-project-write-A");
            assert.strictEqual(writes, 1);
            assert.strictEqual(staleRequest.enabled, false);
            assert.strictEqual(staleRequest.expected_enabled, true);
            assert.strictEqual(staleRequest.expected_root, "C:/example/Demo/Other");
            assert.strictEqual(reads, readsBeforeConflict + 1, "conflict refreshes only the latest policy");
            assert.strictEqual(at("btn-toggle-project-write-A").textContent, "开启写权限");
            Object.assign(snapshot, { writable_projects: ["A"], inherited_projects: ["B"], stale_projects: [] });
            snapshot.projects[0].root = live.project_paths.A;
            emit({ project_paths: live.project_paths });
            await env.flushMicrotasks();
            assert.strictEqual(at("project-write-badge-B").textContent, "继承父项目");
            Object.assign(snapshot, { writable_projects: [], inherited_projects: [] });
            const beforeCore = reads;
            action("chatgpt", []);
            assert.strictEqual(reads, beforeCore, "other channel's core event must not change this channel");
            action("gemini", []);
            await env.flushMicrotasks();
            assert.ok(!at("project-write-badge-B").textContent.includes("继承"));
            Object.assign(snapshot, { writable_projects: ["A"], inherited_projects: ["B"] });
            emit({ writable_projects: ["A"] });
            await env.flushMicrotasks();
            assert.strictEqual(at("btn-toggle-project-write-A").textContent, "关闭写权限");
            await click("settings-tab-verify");
            assert.ok(!host.querySelector('[data-testid="channel-tab-chatgpt"]'));
            Object.assign(snapshot, { writable_projects: [], inherited_projects: [] });
            hold = true;
            await click("settings-tab-projects");
            assert.ok(at("project-write-target").textContent.includes("Gemini"));
            assert.ok(at("btn-toggle-project-write-A").disabled, "do not use cached Gemini state before fresh policy");
            await click("btn-toggle-project-write-A");
            delayed();
            await env.flushMicrotasks();
            assert.strictEqual(at("btn-toggle-project-write-A").textContent, "开启写权限");
            assert.ok(at("dot-wakeup-card"));
            assert.strictEqual(writes, 1, "no second write after conflict or tab switch");
            shell.destroy();
            store.stop();
            router.destroy();
            env.assertNoLeaks();
            """.replace("__PREVIEW__", json.dumps(_PREVIEW)),
            base_dir=ADMIN_STATIC_DIR / "v2",
            test_as_module=True,
        )
