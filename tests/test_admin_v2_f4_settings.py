"""Phase 3-F4 行为测试：统一 Settings 配置中心（项目权限 / Verify / CLI / 备份与 OAuth 两段式确认）。"""
from __future__ import annotations

import json
import unittest

from tests.helpers.node_vm_harness import (
    ADMIN_STATIC_DIR,
    load_admin_api_contracts,
    run_esm_vm,
)

V2_DIR = ADMIN_STATIC_DIR / "v2"
SETTINGS_DIR = V2_DIR / "features" / "settings"


class TestAdminV2F4Settings(unittest.TestCase):
    def test_settings_js_inventory(self) -> None:
        js_files = sorted(SETTINGS_DIR.glob("*.js"))
        self.assertEqual(
            [p.name for p in js_files],
            [
                "backups_oauth_panel.js",
                "cli_presets_panel.js",
                "index.js",
                "projects_panel.js",
                "verify_panel.js",
                "workflows_panel.js",
            ],
        )

    def test_project_draft_survives_sse_and_failed_submit_only(self) -> None:
        run_esm_vm(
            """
            import { createProjectsPanel } from "./features/settings/projects_panel.js";
            import { RealtimeStore } from "./store/realtime_store.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
            store._applyEnvelope({ topic: "live_state", op: "snapshot", data: { current_project: "sample" } });
            const panel = createProjectsPanel({ store });
            const host = env.document.createElement("div");
            env.body.appendChild(host);
            panel.mount(host);
            let success = false;
            globalThis.fetch = async (url, options) => {
              env.fetchCalls.push({ url, options });
              const ok = success || url.includes("/live_state");
              return { ok, status: ok ? 200 : 400, json: async () => ({ ok }) };
            };
            const path = () => env.getByTestId("input-add-project-path");
            const name = () => env.getByTestId("input-add-project-name");
            path().value = "C:/example/demo";
            name().value = "Demo";
            store._applyEnvelope({ topic: "live_state", op: "patch", data: { current_project: "second" } });
            store._applyEnvelope({ topic: "projects", op: "snapshot", data: { projects: {} } });
            assert.strictEqual(path().value, "C:/example/demo");
            assert.strictEqual(name().value, "Demo");
            await env.getByTestId("form-add-project").trigger("submit");
            await env.flushMicrotasks();
            assert.strictEqual(path().value, "C:/example/demo");
            assert.strictEqual(name().value, "Demo");
            success = true;
            await env.getByTestId("form-add-project").trigger("submit");
            await env.flushMicrotasks();
            await env.flushMicrotasks();
            assert.strictEqual(path().value, "");
            assert.strictEqual(name().value, "");
            assert.strictEqual(env.fetchCalls.filter(c => c.url === "/admin/add_project").length, 2);
            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_projects_panel_write_toggle_and_policies(self) -> None:
        """projects_panel.js: 项目切换、设为默认、独立写权限切换、删除与全局策略控制。"""
        contracts = load_admin_api_contracts()
        live_sample = contracts["endpoints"]["/admin/live_state"]["sample"]
        live_json = json.dumps(live_sample)

        run_esm_vm(
            f"""
            import {{ createSettingsView }} from "./features/settings/index.js";
            import {{ createRouter }} from "./core/router.js";
            import {{ ToastManager }} from "./components/toast.js";
            import {{ RealtimeStore }} from "./store/realtime_store.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const liveSample = {live_json};
            const permissions = {json.dumps(contracts["v2_planned_endpoints"]["GET /admin/api/web_fs_access"]["sample"])};
            const capabilities = (write) => ({{
              read: true, write, git: true, command: false, verify: false, dispatch: false,
            }});
            permissions.projects = liveSample.projects.map((name) => ({{
              name, root: liveSample.project_paths[name], capabilities: capabilities(liveSample.writable_projects.includes(name)),
            }}));
            permissions.capabilities = capabilities(true);
            permissions.writable_projects = liveSample.writable_projects;
            permissions.inherited_projects = [];
            permissions.legacy_wildcard = false;

            globalThis.fetch = async (url, options = {{}}) => {{
              if (url.startsWith("/admin/api/web_fs_access?")) return {{
                ok: true, status: 200, async json() {{ return {{ ...permissions, channel: url.split("=")[1] }}; }}
              }};
              if (url.startsWith("/admin/live_state?")) return {{
                ok: true, status: 200, async json() {{ return {{ ok: true, channels: {{ gemini: liveSample, chatgpt: liveSample }} }}; }}
              }};
              const body = JSON.parse(options.body || "{{}}");
              if (body.op === "get_dot_wakeup") return {{
                ok: true, status: 200, async json() {{ return {{ ok: true, enabled: false }}; }}
              }};
              env.fetchCalls.push({{ url: String(url), options }});
              let resp = {{ ok: true }};
              if (body.op === "toggle_project_write") {{
                const writable_projects = ["demo-app", "readonly-lib"];
                permissions.writable_projects = writable_projects;
                permissions.projects.find((p) => p.name === body.name).capabilities.write = true;
                resp = {{ ok: true, ...body, writable: true, writable_projects, snapshot: {{ writable_projects }} }};
              }} else if (body.op === "switch") {{
                resp = {{ ok: true, snapshot: {{ current_project: body.name }} }};
              }} else if (body.op === "set_auto_kill_anomalies") {{
                resp = {{ ok: true, snapshot: {{ auto_kill_anomalies: body.enabled }} }};
              }} else if (body.op === "set_job_timeout") {{
                resp = {{ ok: true, snapshot: {{ job_timeout_max_s: body.job_timeout_max_s }} }};
              }}
              return {{ ok: true, status: 200, async json() {{ return resp; }} }};
            }};

            const router = createRouter({{ initialHash: "#settings" }});
            const toast = new ToastManager();
            const store = new RealtimeStore({{ channel: "gemini", enableLeaderElection: false }});
            store._applyEnvelope({{
              v: 1, channel: "gemini", epoch: 1, seq: 1, ts: 1765000000,
              topic: "live_state", op: "snapshot", data: liveSample,
            }});

            const root = env.document.createElement("div");
            env.body.appendChild(root);

            const view = createSettingsView({{ store, router, toast }});
            view.mount(root, router.getState());
            await env.flushMicrotasks();

            assert.strictEqual(env.getByTestId("settings-current-project").textContent, "demo-app");
            assert.strictEqual(env.getByTestId("project-write-badge-demo-app").textContent, "可写");
            assert.strictEqual(env.getByTestId("project-write-badge-readonly-lib").textContent, "只读");
            assert.ok(!root.querySelector('[data-testid="channel-capabilities"]'));
            assert.ok(!root.querySelector('[data-testid="project-capabilities-readonly-lib"]'));
            assert.ok(!root.querySelector(".gw-cap-list"));
            assert.ok(!root.querySelector('[data-testid="project-write-notice-demo-app"]'));
            assert.ok(!root.querySelector('[data-testid="project-write-notice-readonly-lib"]'));

            // 1. 切换 readonly-lib 的独立写权限
            await env.getByTestId("btn-toggle-project-write-readonly-lib").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(env.getByTestId("project-write-badge-readonly-lib").textContent, "可写");
            assert.ok(!root.querySelector('[data-testid="project-capabilities-readonly-lib"]'));
            assert.ok(!root.querySelector('[data-testid="project-write-notice-readonly-lib"]'));

            // 2. 切换项目至 readonly-lib
            await env.getByTestId("btn-switch-project-readonly-lib").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(env.getByTestId("settings-current-project").textContent, "readonly-lib");
            // Persist the global timeout and automatic cleanup settings.
            await env.getByTestId("btn-toggle-auto-kill").trigger("click");
            await env.flushMicrotasks();

            const timeoutInput = env.getByTestId("input-job-timeout-max");
            timeoutInput.value = "1800";
            await env.getByTestId("btn-save-job-timeout").trigger("click");
            await env.flushMicrotasks();

            const ops = env.fetchCalls.map((c) => JSON.parse(c.options.body).op);
            assert.strictEqual(JSON.stringify(ops), JSON.stringify([
              "toggle_project_write",
              "switch",
              "set_auto_kill_anomalies",
              "set_job_timeout",
            ]));

            view.destroy();
            toast.destroy();
            router.destroy();
            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_verify_panel_crud_exec_not_armed_and_sse_refresh(self) -> None:
        """verify_panel.js: Verify 预设 CRUD、EXEC_NOT_ARMED 403 提示、Run 跳转 Monitor 与 SSE 刷新。"""
        contracts = load_admin_api_contracts()
        v2 = contracts["v2_planned_endpoints"]
        list_sample = json.dumps(v2["GET /admin/api/verify_profiles"]["sample"])
        post_sample = json.dumps(v2["POST /admin/api/verify_profiles"]["sample"])
        del_sample = json.dumps(v2["DELETE /admin/api/verify_profiles/{name}"]["sample"])
        run_sample = json.dumps(v2["POST /admin/api/verify_profiles/{name}/run"]["sample"])

        run_esm_vm(
            f"""
            import {{ createSettingsView }} from "./features/settings/index.js";
            import {{ createRouter }} from "./core/router.js";
            import {{ ToastManager }} from "./components/toast.js";
            import {{ RealtimeStore }} from "./store/realtime_store.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            let runCount = 0;
            globalThis.fetch = async (url, options = {{}}) => {{
              const reqUrl = String(url);
              const method = (options.method || "GET").toUpperCase();
              env.fetchCalls.push({{ url: reqUrl, options }});

              if (method === "GET" && reqUrl.startsWith("/admin/api/verify_profiles")) {{
                return {{ ok: true, status: 200, async json() {{ return {list_sample}; }} }};
              }}
              if (method === "POST" && reqUrl === "/admin/api/verify_profiles") {{
                const body = JSON.parse(options.body || "{{}}");
                if (body.name === "lint_all") {{
                  return {{
                    ok: true,
                    status: 200,
                    async json() {{
                      return {{ ok: true, profile: {{ name: "lint_all", command: body.command }} }};
                    }},
                  }};
                }}
                return {{ ok: true, status: 200, async json() {{ return {post_sample}; }} }};
              }}
              if (method === "DELETE" && reqUrl.startsWith("/admin/api/verify_profiles/unit_fast")) {{
                return {{ ok: true, status: 200, async json() {{ return {del_sample}; }} }};
              }}
              if (method === "POST" && reqUrl === "/admin/api/verify_profiles/unit_fast/run") {{
                runCount += 1;
                if (runCount === 1) {{
                  return {{
                    ok: false,
                    status: 403,
                    async json() {{
                      return {{ ok: false, code: "EXEC_NOT_ARMED", error: "本机通用命令执行处于锁定状态" }};
                    }},
                  }};
                }}
                return {{ ok: true, status: 200, async json() {{ return {run_sample}; }} }};
              }}
              throw new Error(`Unexpected fetch: ${{method}} ${{reqUrl}}`);
            }};

            const router = createRouter({{ initialHash: "#settings?tab=verify" }});
            const toast = new ToastManager();
            const store = new RealtimeStore({{ channel: "gemini", enableLeaderElection: false }});

            const root = env.document.createElement("div");
            env.body.appendChild(root);

            const view = createSettingsView({{ store, router, toast }});
            view.mount(root, router.getState());
            await env.flushMicrotasks();

            assert.ok(env.getByTestId("verify-row-unit_fast"));

            // 1. 新增/更新预设
            env.getByTestId("verify-input-name").value = "lint_all";
            await env.getByTestId("verify-input-name").trigger("input");
            env.getByTestId("verify-input-command").value = "ruff check .";
            await env.getByTestId("verify-input-command").trigger("input");
            await env.getByTestId("verify-save-btn").trigger("click");
            await env.flushMicrotasks();
            assert.ok(env.getByTestId("verify-row-lint_all"));
            const saves = env.fetchCalls.filter(c => c.url === "/admin/api/verify_profiles" && c.options.method === "POST");
            assert.strictEqual(saves.length, 1);
            assert.strictEqual(Object.keys(JSON.parse(saves[0].options.body)).sort().join(), "channel,command,name");

            // 2. 首次 Run 返回 403 EXEC_NOT_ARMED，展示明确提示
            await env.getByTestId("verify-run-unit_fast").trigger("click");
            await env.flushMicrotasks();
            const alertEl = env.getByTestId("verify-alert");
            assert.ok(alertEl);
            assert.ok(alertEl.textContent.includes("EXEC_NOT_ARMED"));

            // 3. 第二次 Run 成功并可跳转 Monitor Tail
            await env.getByTestId("verify-run-unit_fast").trigger("click");
            await env.flushMicrotasks();
            const gotoBtn = env.getByTestId("verify-goto-monitor");
            assert.ok(gotoBtn);
            await gotoBtn.trigger("click");
            assert.strictEqual(router.getState().route, "monitor");
            assert.strictEqual(router.getState().params.job, "verify_20261212_001");

            // 4. 收到 verify_profiles_updated SSE 事件自动刷新
            const beforeGetCount = env.fetchCalls.filter((c) => c.url.includes("/admin/api/verify_profiles?") && (!c.options.method || c.options.method === "GET")).length;
            store._applyEnvelope({{
              v: 1, channel: "gemini", epoch: 1, seq: 9, ts: 1765000010,
              topic: "verify_profiles_updated", op: "upsert", data: {{ name: "unit_fast" }},
            }});
            await env.flushMicrotasks();
            const afterGetCount = env.fetchCalls.filter((c) => c.url.includes("/admin/api/verify_profiles?") && (!c.options.method || c.options.method === "GET")).length;
            assert.strictEqual(afterGetCount, beforeGetCount + 1);

            // 5. 删除预设
            await env.getByTestId("verify-delete-unit_fast").trigger("click");
            await env.flushMicrotasks();
            assert.throws(() => env.getByTestId("verify-row-unit_fast"));

            view.destroy();
            toast.destroy();
            router.destroy();
            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_cli_presets_list_test_models_and_delete(self) -> None:
        """cli_presets_panel.js: 仅展示已登记 CLI 预设与提示文案，无本机探测/编辑表单，支持连通性测试、刷新模型与删除。"""
        contracts = load_admin_api_contracts()
        discover_sample = contracts["endpoints"]["/admin/api/cli_presets/discover"]["sample"]
        models_sample = contracts["endpoints"]["/admin/api/cli_presets/models"]["sample"]

        run_esm_vm(
            """
            import { createSettingsView } from "./features/settings/index.js";
            import { createRouter } from "./core/router.js";
            import { ToastManager } from "./components/toast.js";
            import { RealtimeStore } from "./store/realtime_store.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const router = createRouter({ initialHash: "#settings?tab=cli" });
            const toast = new ToastManager();
            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });

            const root = env.document.createElement("div");
            env.body.appendChild(root);

            const view = createSettingsView({ store, router, toast });
            view.mount(root, router.getState());
            await env.flushMicrotasks();

            // 不应渲染“本机 CLI 探测”和“编辑 / 新增 CLI 预设”卡片或按钮
            assert.strictEqual(env.queryByTestId("cli-discover-card"), null);
            assert.strictEqual(env.queryByTestId("cli-discover-btn"), null);
            assert.strictEqual(env.queryByTestId("cli-editor-card"), null);
            assert.strictEqual(env.queryByTestId("cli-save-btn"), null);
            assert.strictEqual(env.queryByTestId("cli-edit-bridge_round"), null);

            // 保留“已登记 CLI 预设”与提示文案
            assert.ok(env.getByTestId("cli-presets-card"));
            assert.strictEqual(
              env.getByTestId("cli-presets-hint").textContent,
              "可通过agent对话要求其添加或修改指定cli预设，cli预设可设置默认派发模型"
            );
            assert.ok(env.getByTestId("cli-preset-bridge_round"));
            assert.ok(env.getByTestId("cli-default-models-bridge_round").textContent.includes("demo-pro"));
            // 默认模型仅只读展示，面板中不存在任何可编辑 input/select
            assert.strictEqual(env.getByTestId("cli-presets-card").querySelectorAll("input, select, textarea").length, 0);

            // 测试连通性与刷新模型
            await env.getByTestId("cli-test-bridge_round").trigger("click");
            await env.flushMicrotasks();
            assert.ok(env.getByTestId("cli-test-status").textContent.includes("bridge_round"));

            await env.getByTestId("cli-models-btn-bridge_round").trigger("click");
            await env.flushMicrotasks();
            assert.ok(env.getByTestId("cli-models-bridge_round").textContent.includes("Demo Pro"));

            // 删除预设
            await env.getByTestId("cli-delete-bridge_round").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(env.queryByTestId("cli-preset-bridge_round"), null);
            assert.ok(env.getByTestId("cli-presets-empty"));

            view.destroy();
            toast.destroy();
            router.destroy();
            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={
                "fetchRoutes": {
                    "/admin/api/cli_presets/discover": {
                        "status": 200,
                        "body": discover_sample,
                    },
                    "/admin/api/cli_presets/test": {"status": 200, "body": {"ok": True, "version": "1.5.0"}},
                    "/admin/api/cli_presets/models": {"status": 200, "body": models_sample},
                    "/admin/api/cli_presets/delete": {
                        "status": 200,
                        "body": {
                            "ok": True,
                            "deleted": "bridge_round",
                            "presets": {},
                        },
                    },
                }
            },
        )

    def test_backups_and_oauth_two_stage_confirm_cancel_and_execute(self) -> None:
        """backups_oauth_panel.js: 备份撤回/还原与 OAuth 全量吊销的两段式预览→取消（不触发写接口）与预览→确认（触发写接口）。"""
        contracts = load_admin_api_contracts()
        v2 = contracts["v2_planned_endpoints"]
        undo_preview = v2["POST /admin/api/backups/undo-last/preview"]["sample"]
        id_preview = v2["POST /admin/api/backups/{id}/preview"]["sample"]
        oauth_preview = v2["POST /admin/api/oauth/revoke-all/preview"]["sample"]

        run_esm_vm(
            """
            import { createSettingsView } from "./features/settings/index.js";
            import { createRouter } from "./core/router.js";
            import { ToastManager } from "./components/toast.js";
            import { RealtimeStore } from "./store/realtime_store.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const router = createRouter({ initialHash: "#settings?tab=backups" });
            const toast = new ToastManager();
            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
            store._applyEnvelope({
              v: 1, channel: "gemini", epoch: 1, seq: 1, ts: 1765000000,
              topic: "backups", op: "snapshot",
              data: { recent_backups: [{ id: "bak_20261212_001", rel_path: "src/main.py", action: "edit", created_at: "2026-12-12 09:00" }] },
            });

            const root = env.document.createElement("div");
            env.body.appendChild(root);

            const view = createSettingsView({ store, router, toast });
            view.mount(root, router.getState());
            await env.flushMicrotasks();

            // 1. 撤回最近一次修改：预览 -> 取消（绝不触发 /admin/api/action）
            const undoPromise1 = env.getByTestId("btn-undo-last").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-action").trigger("click");
            await env.flushMicrotasks();
            assert.ok(env.getByTestId("two-stage-preview").textContent.includes("bak_20261212_001"));
            await env.getByTestId("modal-cancel").trigger("click");
            await undoPromise1;
            assert.strictEqual(env.fetchCalls.filter((c) => c.url === "/admin/api/action").length, 0);

            // 2. 撤回最近一次修改：预览 -> 确认（触发 /admin/api/action）
            const undoPromise2 = env.getByTestId("btn-undo-last").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-action").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-action").trigger("click");
            await undoPromise2;
            const submitted = env.fetchCalls.find((c) => c.url === "/admin/api/action");
            assert.strictEqual(JSON.parse(submitted.options.body).expected_target_id, "batch_sample");
            assert.strictEqual(env.fetchCalls.filter((c) => c.url === "/admin/api/action").length, 1);

            // 3. 还原指定备份：预览 -> 确认
            const restorePromise = env.getByTestId("btn-restore-backup-bak_20261212_001").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-action").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-action").trigger("click");
            await restorePromise;
            assert.strictEqual(env.fetchCalls.filter((c) => c.url === "/admin/api/action").length, 2);

            // 4. OAuth 全部吊销：预览 -> 取消（绝不触发 /admin/api/oauth/revoke）
            const revokePromise1 = env.getByTestId("btn-revoke-all-oauth").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-action").trigger("click");
            await env.flushMicrotasks();
            assert.ok(env.getByTestId("two-stage-preview").textContent.includes("token_count"));
            await env.getByTestId("modal-cancel").trigger("click");
            await revokePromise1;
            assert.strictEqual(env.fetchCalls.filter((c) => c.url === "/admin/api/oauth/revoke").length, 0);

            // 5. OAuth 全部吊销：预览 -> 确认（触发 /admin/api/oauth/revoke）
            const revokePromise2 = env.getByTestId("btn-revoke-all-oauth").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-action").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-action").trigger("click");
            await revokePromise2;
            const revokeCalls = env.fetchCalls.filter((c) => c.url === "/admin/api/oauth/revoke");
            assert.strictEqual(revokeCalls.length, 1);
            assert.strictEqual(JSON.parse(revokeCalls[0].options.body).all, true);

            view.destroy();
            toast.destroy();
            router.destroy();
            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={
                "fetchRoutes": {
                    "/admin/api/backups/undo-last/preview": {"status": 200, "body": undo_preview},
                    "/admin/api/backups/bak_20261212_001/preview": {"status": 200, "body": id_preview},
                    "/admin/api/action": {"status": 200, "body": {"ok": True, "snapshot": {"recent_backups": [{"id": "bak_20261212_001", "rel_path": "src/main.py", "action": "edit", "created_at": "2026-12-12 09:00"}]}}},
                    "/admin/api/oauth/clients": {
                        "status": 200,
                        "body": {"ok": True, "channel": "gemini", "clients": [{"client_id": "cli_demo_1", "client_name": "Gemini Web", "redirect_uris": []}]},
                    },
                    "/admin/api/oauth/revoke-all/preview": {"status": 200, "body": oauth_preview},
                    "/admin/api/oauth/revoke": {"status": 200, "body": {"ok": True, "revoked_clients": 2, "revoked_tokens": 2}},
                }
            },
        )

    def test_workflows_panel_render_confirm_delete_errors_and_races(self) -> None:
        """workflows_panel.js: 页签挂载、工作链展示、无新建表单、内置只读、用户确认删除、错误/空态与并发竞态守卫。"""
        contracts = load_admin_api_contracts()
        v2 = contracts["v2_planned_endpoints"]
        list_sample = v2["GET /admin/api/workflows"]["sample"]
        self.assertIn("POST /admin/api/workflows/delete", v2)

        run_esm_vm(
            """
            import { createSettingsView } from "./features/settings/index.js";
            import { createRouter } from "./core/router.js";
            import { ToastManager } from "./components/toast.js";
            import { RealtimeStore } from "./store/realtime_store.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const initialList = __WF_LIST__;
            const afterDeleteList = [
              { ...initialList.workflows[0], effective: true, overrides: false },
              initialList.workflows[2],
              initialList.workflows[3],
            ];

            let mode = "normal";
            const calls = [];
            const deferredReads = [];
            globalThis.fetch = async (url, options = {}) => {
              const method = (options.method || "GET").toUpperCase();
              calls.push({ url, method, body: options.body || null });
              if (url === "/admin/api/workflows" && method === "GET") {
                if (mode === "error") {
                  return { ok: false, status: 500, json: async () => ({ ok: false, code: "INTERNAL_ERROR", error: "读取工作流失败" }) };
                }
                if (mode === "empty") {
                  return { ok: true, status: 200, json: async () => ({ ok: true, workflows: [] }) };
                }
                if (mode === "defer") {
                  return new Promise((resolve) => deferredReads.push(resolve));
                }
                return { ok: true, status: 200, json: async () => initialList };
              }
              if (url === "/admin/api/workflows/delete" && method === "POST") {
                if (mode === "delete_fail") {
                  return { ok: false, status: 404, json: async () => ({ ok: false, code: "WORKFLOW_NOT_FOUND", error: "文件已不存在" }) };
                }
                const parsed = JSON.parse(options.body || "{}");
                return {
                  ok: true,
                  status: 200,
                  json: async () => ({ ok: true, deleted_file: parsed.file, workflows: afterDeleteList }),
                };
              }
              if (url === "/admin/api/workflows/open" && method === "POST") {
                if (mode === "open_fail") {
                  return { ok: false, status: 500, json: async () => ({ ok: false, code: "OPEN_WORKFLOW_FAILED", error: "无法打开文件" }) };
                }
                const parsed = JSON.parse(options.body || "{}");
                return {
                  ok: true,
                  status: 200,
                  json: async () => ({ ok: true, source: parsed.source, file: parsed.file }),
                };
              }
              return { ok: true, status: 200, json: async () => ({ ok: true, workflows: [] }) };
            };

            const router = createRouter({ initialHash: "#settings?tab=workflows" });
            const toast = new ToastManager();
            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
            const root = env.document.createElement("div");
            env.body.appendChild(root);

            const view = createSettingsView({ store, router, toast });
            view.mount(root, router.getState());
            await env.flushMicrotasks(20);

            // 1. 页签顺序与激活状态
            const tabs = Array.from(root.querySelectorAll('[role="tab"]'));
            assert.strictEqual(
              JSON.stringify(tabs.map((t) => t.getAttribute("data-testid"))),
              JSON.stringify(["settings-tab-projects", "settings-tab-verify", "settings-tab-cli", "settings-tab-workflows", "settings-tab-backups"])
            );
            const wfTab = env.getByTestId("settings-tab-workflows");
            assert.strictEqual(wfTab.textContent, "团队预设");
            assert.strictEqual(wfTab.getAttribute("aria-selected"), "true");

            // 2. 严禁任何新建/编辑表单控件，页首含引导文案与刷新按钮
            const panelEl = env.getByTestId("panel-workflows");
            assert.strictEqual(panelEl.querySelectorAll("form, input, textarea, select").length, 0);
            assert.ok(panelEl.textContent.includes("Skill"));
            assert.ok(env.getByTestId("workflows-refresh-btn"));

            // 3. 列表渲染：内置只读无删除钮、用户覆盖/普通/损坏项展示正确
            const builtinDual = env.getByTestId("workflow-row-builtin-dual-team.md");
            assert.ok(builtinDual.textContent.includes("内置"));
            assert.ok(builtinDual.textContent.includes("已被覆盖"));
            assert.ok(builtinDual.textContent.includes("多方协作工程团队（不限参与方与数量，由用户指定执行工具）：主规划制定 → 多方受控并行执行（Pure Poller 接力） → 独立只读审查 → 判定循环或最终收口"));
            assert.strictEqual(root.querySelector('[data-testid="workflow-delete-dual-team.md"]'), null);

            const userOverride = env.getByTestId("workflow-row-user-dual-override.md");
            assert.ok(userOverride.textContent.includes("自定义"));
            assert.ok(userOverride.textContent.includes("覆盖内置并生效"));
            assert.ok(userOverride.textContent.includes("dual-override.md"));

            const brokenRow = env.getByTestId("workflow-row-user-broken.md");
            assert.ok(brokenRow.textContent.includes("格式错误"));
            assert.ok(brokenRow.textContent.includes("第 2 行：name 格式无效"));
            assert.ok(env.getByTestId("workflow-delete-broken.md"));

            // 3b. 点击编辑按钮：调用本机默认程序打开内置与自定义文档，并提示结果
            await env.getByTestId("workflow-edit-builtin-dual-team.md").trigger("click");
            await env.flushMicrotasks(20);
            const openCalls = calls.filter((c) => c.url === "/admin/api/workflows/open");
            assert.strictEqual(openCalls.length, 1);
            assert.strictEqual(JSON.parse(openCalls[0].body).source, "builtin");
            assert.strictEqual(JSON.parse(openCalls[0].body).file, "dual-team.md");
            assert.ok(env.getByTestId("workflows-alert").textContent.includes("dual-team.md"));

            mode = "open_fail";
            await env.getByTestId("workflow-edit-user-my-team.md").trigger("click");
            await env.flushMicrotasks(20);
            assert.ok(env.getByTestId("workflows-alert").textContent.includes("无法打开文件"));
            mode = "normal";

            // 4. 普通用户项：点击删除 -> 取消不发 POST；确认中重复点击不重复弹窗
            const cancelFlow = env.getByTestId("workflow-delete-my-team.md").trigger("click");
            await env.flushMicrotasks();
            env.getByTestId("workflow-delete-my-team.md").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(env.body.querySelectorAll("dialog").length, 1);
            assert.ok(env.getByTestId("workflow-delete-confirm-msg").textContent.includes("my-team.md"));
            await env.getByTestId("modal-cancel").trigger("click");
            await cancelFlow;
            assert.strictEqual(calls.filter((c) => c.url === "/admin/api/workflows/delete").length, 0);

            // 5. 覆盖内置用户项：确认文案提示恢复内置 -> 确认删除并实时刷新回退状态
            const overrideFlow = env.getByTestId("workflow-delete-dual-override.md").trigger("click");
            await env.flushMicrotasks();
            const overrideMsg = env.getByTestId("workflow-delete-confirm-msg").textContent;
            assert.ok(overrideMsg.includes("恢复使用内置"));
            assert.ok(overrideMsg.includes("dual-team"));
            await env.getByTestId("modal-confirm").trigger("click");
            await overrideFlow;
            await env.flushMicrotasks(20);
            const deleteCalls = calls.filter((c) => c.url === "/admin/api/workflows/delete");
            assert.strictEqual(deleteCalls.length, 1);
            assert.strictEqual(JSON.parse(deleteCalls[0].body).file, "dual-override.md");
            assert.strictEqual(root.querySelector('[data-testid="workflow-row-user-dual-override.md"]'), null);
            assert.ok(env.getByTestId("workflow-row-builtin-dual-team.md").textContent.includes("已生效"));

            // 6. 删除失败时保留原行并展示错误提示
            mode = "delete_fail";
            const failFlow = env.getByTestId("workflow-delete-my-team.md").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-confirm").trigger("click");
            await failFlow;
            await env.flushMicrotasks(20);
            assert.ok(env.getByTestId("workflow-row-user-my-team.md"));
            assert.ok(env.getByTestId("workflows-alert").textContent.includes("文件已不存在"));

            // 7. 读取失败态与重试恢复 + 空态
            mode = "error";
            await env.getByTestId("workflows-refresh-btn").trigger("click");
            await env.flushMicrotasks(20);
            assert.ok(env.getByTestId("workflows-error").textContent.includes("读取工作流失败"));
            mode = "empty";
            await env.getByTestId("workflows-retry-btn").trigger("click");
            await env.flushMicrotasks(20);
            assert.strictEqual(root.querySelector('[data-testid="workflows-error"]'), null);
            assert.ok(env.getByTestId("workflows-empty"));

            // 8. 竞态守卫：旧慢 GET 晚于新 GET 返回时不得覆盖最新列表
            mode = "defer";
            const slowReq = env.getByTestId("workflows-refresh-btn").trigger("click");
            await env.flushMicrotasks();
            const fastReq = env.getByTestId("workflows-refresh-btn").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(deferredReads.length, 2);
            // 先返回新的（包含 my-team.md），再返回旧的（空列表）
            deferredReads[1]({ ok: true, status: 200, json: async () => initialList });
            await fastReq;
            await env.flushMicrotasks(20);
            assert.ok(env.getByTestId("workflow-row-user-my-team.md"));
            deferredReads[0]({ ok: true, status: 200, json: async () => ({ ok: true, workflows: [] }) });
            await slowReq;
            await env.flushMicrotasks(20);
            assert.ok(env.getByTestId("workflow-row-user-my-team.md"));

            // 9. 切换页签/销毁面板后，旧确认框的确认点击不得触发删除请求
            mode = "normal";
            const deleteBeforeUnmount = calls.filter((c) => c.url === "/admin/api/workflows/delete").length;
            const staleModalFlow = env.getByTestId("workflow-delete-my-team.md").trigger("click");
            await env.flushMicrotasks();
            view.destroy();
            await env.getByTestId("modal-confirm").trigger("click");
            await staleModalFlow;
            await env.flushMicrotasks(20);
            assert.strictEqual(calls.filter((c) => c.url === "/admin/api/workflows/delete").length, deleteBeforeUnmount);

            toast.destroy();
            router.destroy();
            store.stop();
            env.assertNoLeaks();
            """.replace("__WF_LIST__", json.dumps(list_sample, ensure_ascii=False)),
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_workflows_panel_duplicate_user_takeover_and_failure_version_guard(self) -> None:
        """workflows_panel.js: 同名双用户预设接替提示、单用户项恢复内置提示及 delete failure 代次守卫。"""
        run_esm_vm(
            """
            import { createWorkflowsPanel } from "./features/settings/workflows_panel.js";
            import { ToastManager } from "./components/toast.js";
            import { RealtimeStore } from "./store/realtime_store.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const builtinRow = {
              source: "builtin",
              file: "dual-team.md",
              name: "dual-team",
              summary: "内置主链",
              effective: false,
              overrides: false,
              deletable: false,
              error_line: null,
              error: "",
            };
            const userA = {
              source: "user",
              file: "dual-a.md",
              name: "dual-team",
              summary: "用户副本 A",
              effective: false,
              overrides: false,
              deletable: true,
              error_line: null,
              error: "",
            };
            const userB = {
              source: "user",
              file: "dual-b.md",
              name: "dual-team",
              summary: "用户副本 B",
              effective: true,
              overrides: true,
              deletable: true,
              error_line: null,
              error: "",
            };

            let currentList = [builtinRow, userA, userB];
            let deferDelete = null;
            globalThis.fetch = async (url, options = {}) => {
              const method = (options.method || "GET").toUpperCase();
              if (url === "/admin/api/workflows" && method === "GET") {
                return { ok: true, status: 200, json: async () => ({ ok: true, workflows: currentList }) };
              }
              if (url === "/admin/api/workflows/delete" && method === "POST") {
                const parsed = JSON.parse(options.body || "{}");
                if (deferDelete) {
                  return new Promise((resolve) => { deferDelete = resolve; });
                }
                if (parsed.file === "dual-b.md") {
                  currentList = [
                    { ...builtinRow, effective: false, overrides: false },
                    { ...userA, effective: true, overrides: true },
                  ];
                } else if (parsed.file === "dual-a.md") {
                  currentList = [{ ...builtinRow, effective: true, overrides: false }];
                }
                return {
                  ok: true,
                  status: 200,
                  json: async () => ({ ok: true, deleted_file: parsed.file, workflows: currentList }),
                };
              }
              return { ok: true, status: 200, json: async () => ({ ok: true, workflows: [] }) };
            };

            const toast = new ToastManager();
            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
            const root = env.document.createElement("div");
            env.body.appendChild(root);
            const panel = createWorkflowsPanel({ store, toast });
            panel.mount(root);
            await env.flushMicrotasks(20);

            // 1) 两份同名用户预设：删除 dual-b.md 时应提示由 dual-a.md 接替生效，绝不误报恢复内置
            const flow1 = env.getByTestId("workflow-delete-dual-b.md").trigger("click");
            await env.flushMicrotasks();
            const confirm1 = env.getByTestId("workflow-delete-confirm-msg").textContent;
            assert.ok(confirm1.includes("dual-a.md"), confirm1);
            assert.ok(confirm1.includes("接替生效"), confirm1);
            assert.ok(!confirm1.includes("恢复使用内置"), confirm1);
            await env.getByTestId("modal-confirm").trigger("click");
            await flow1;
            await env.flushMicrotasks(20);
            const alert1 = env.getByTestId("workflows-alert").textContent;
            assert.ok(alert1.includes("dual-a.md"), alert1);
            assert.ok(alert1.includes("接替生效"), alert1);
            assert.ok(!alert1.includes("恢复使用内置"), alert1);

            // 2) 仅剩一份用户预设 dual-a.md：删除前/后均准确提示恢复使用内置版本
            const flow2 = env.getByTestId("workflow-delete-dual-a.md").trigger("click");
            await env.flushMicrotasks();
            const confirm2 = env.getByTestId("workflow-delete-confirm-msg").textContent;
            assert.ok(confirm2.includes("恢复使用内置"), confirm2);
            assert.ok(confirm2.includes("dual-team"), confirm2);
            await env.getByTestId("modal-confirm").trigger("click");
            await flow2;
            await env.flushMicrotasks(20);
            const alert2 = env.getByTestId("workflows-alert").textContent;
            assert.ok(alert2.includes("恢复使用内置"), alert2);
            assert.ok(alert2.includes("dual-team"), alert2);

            // 3) delete failure 代次守卫：删除请求挂起期间触发刷新，旧删除失败返回不得覆盖最新状态/渲染旧报错
            currentList = [
              { ...builtinRow, effective: false, overrides: false },
              { ...userA, effective: true, overrides: true },
            ];
            await env.getByTestId("workflows-refresh-btn").trigger("click");
            await env.flushMicrotasks(20);
            deferDelete = true;
            const staleDel = env.getByTestId("workflow-delete-dual-a.md").trigger("click");
            await env.flushMicrotasks();
            await env.getByTestId("modal-confirm").trigger("click");
            await env.flushMicrotasks();
            const finishStaleDelete = deferDelete;
            assert.strictEqual(typeof finishStaleDelete, "function");
            deferDelete = null;
            // 发起新一轮刷新推进 dataVersion
            await env.getByTestId("workflows-refresh-btn").trigger("click");
            await env.flushMicrotasks(20);
            // 旧删除请求迟到并失败返回
            finishStaleDelete({
              ok: false,
              status: 500,
              json: async () => ({ ok: false, error: "过期删除错误" }),
            });
            await staleDel;
            await env.flushMicrotasks(20);
            const staleAlert = root.querySelector('[data-testid="workflows-alert"]');
            assert.strictEqual(staleAlert, null, "过期 delete failure 不得写入 actionAlert");

            panel.destroy();
            toast.destroy();
            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_cli_presets_all_channel_and_loading_states(self) -> None:
        """cli_presets_panel.js: channel=all 规范化为 gemini，以及加载中/失败/刷新/空状态区分。"""
        contracts = load_admin_api_contracts()
        models_sample = contracts["endpoints"]["/admin/api/cli_presets/models"]["sample"]

        models_json = json.dumps(models_sample, ensure_ascii=False)

        run_esm_vm(
            f"""
            import {{ createCliPresetsPanel }} from "./features/settings/cli_presets_panel.js";
            import {{ createRouter }} from "./core/router.js";
            import {{ ToastManager }} from "./components/toast.js";
            import {{ RealtimeStore }} from "./store/realtime_store.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const modelsSample = {models_json};
            let testPayloads = [];
            let modelUrls = [];
            let loadMode = "pending";
            let finishLoad = null;
            let currentPresets = {{
              spaced_cli: {{
                exe: "C:\\\\work\\\\spaced.exe",
                args: ["--dir", "C:\\\\work\\\\Demo Tool", "--msg=hello world"],
                prompt_mode: "file_arg",
                timeout_s: 900,
              }},
            }};

            env.sandbox.fetch = async (url, init = {{}}) => {{
              const s = String(url);
              if (s.includes("/admin/api/cli_presets/discover")) {{
                if (loadMode === "pending") {{
                  return await new Promise((resolve) => {{ finishLoad = resolve; }});
                }}
                if (loadMode === "error") {{
                  return {{
                    ok: false,
                    status: 500,
                    json: async () => ({{ ok: false, error: "probe_crashed" }}),
                  }};
                }}
                if (loadMode === "empty_presets") {{
                  return {{
                    ok: true,
                    status: 200,
                    json: async () => ({{ ok: true, discovered: [], presets: {{}} }}),
                  }};
                }}
                return {{
                  ok: true,
                  status: 200,
                  json: async () => ({{ ok: true, discovered: [], presets: currentPresets }}),
                }};
              }}
              if (s.includes("/admin/api/cli_presets/test")) {{
                testPayloads.push(JSON.parse(init.body || "{{}}"));
                return {{
                  ok: true,
                  status: 200,
                  json: async () => ({{ ok: true, version: "1.0.0" }}),
                }};
              }}
              if (s.includes("/admin/api/cli_presets/models")) {{
                modelUrls.push(s);
                return {{
                  ok: true,
                  status: 200,
                  json: async () => modelsSample,
                }};
              }}
              return {{ ok: true, status: 200, json: async () => ({{ ok: true }}) }};
            }};

            const router = createRouter({{ initialHash: "#settings?tab=cli", defaultChannel: "all" }});
            const toast = new ToastManager();
            const store = new RealtimeStore({{ channel: "all", enableLeaderElection: false }});
            const root = env.document.createElement("div");
            env.body.appendChild(root);

            const panel = createCliPresetsPanel({{ store, router, toast }});
            panel.mount(root);
            await env.flushMicrotasks();

            // 1) 初始加载中应显示加载提示而非空结果提示，同时展示提示文案
            assert.strictEqual(env.getByTestId("cli-presets-loading").textContent, "正在加载已登记 CLI 预设…");
            assert.strictEqual(
              env.getByTestId("cli-presets-hint").textContent,
              "可通过agent对话要求其添加或修改指定cli预设，cli预设可设置默认派发模型"
            );

            // 完成首次加载返回失败，应展示错误态
            finishLoad({{
              ok: false,
              status: 500,
              json: async () => ({{ ok: false, error: "probe_crashed" }}),
            }});
            await env.flushMicrotasks();
            assert.ok(env.getByTestId("cli-presets-error").textContent.includes("probe_crashed"));

            // 再次刷新返回已登记预设
            loadMode = "loaded";
            await env.getByTestId("cli-refresh-btn").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(env.queryByTestId("cli-presets-loading"), null);
            assert.strictEqual(env.queryByTestId("cli-presets-error"), null);
            assert.ok(env.getByTestId("cli-preset-spaced_cli"));

            // 2) 通道为 "all" 时连通性测试与刷新模型均必须规范化为 channel=gemini
            await env.getByTestId("cli-test-spaced_cli").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(testPayloads.length, 1);
            assert.strictEqual(testPayloads[0].channel, "gemini");

            await env.getByTestId("cli-models-btn-spaced_cli").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(modelUrls.length, 1);
            assert.ok(modelUrls[0].includes("channel=gemini"), `expected channel=gemini, got ${{modelUrls[0]}}`);
            assert.ok(!modelUrls[0].includes("channel=all"));

            // 3) 刷新为空列表时应展示空态并保留提示文案
            loadMode = "empty_presets";
            await env.getByTestId("cli-refresh-btn").trigger("click");
            await env.flushMicrotasks();
            assert.ok(env.getByTestId("cli-presets-empty"));
            assert.strictEqual(
              env.getByTestId("cli-presets-hint").textContent,
              "可通过agent对话要求其添加或修改指定cli预设，cli预设可设置默认派发模型"
            );

            panel.destroy();
            toast.destroy();
            router.destroy();
            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )
