"""Phase 3-F1 Tasks Diff 审阅工作台 ESM Node VM 行为测试。"""
from __future__ import annotations

import json
import unittest

from tests.helpers.node_vm_harness import (
    ADMIN_STATIC_DIR,
    load_admin_api_contracts,
    run_esm_vm,
)

V2_DIR = ADMIN_STATIC_DIR / "v2"
TASKS_FEATURE_DIR = V2_DIR / "features" / "tasks"


class TestAdminV2F1Tasks(unittest.TestCase):
    def test_tasks_js_inventory(self) -> None:
        js_files = sorted(TASKS_FEATURE_DIR.glob("*.js"))
        self.assertEqual(
            [p.name for p in js_files],
            ["diff_viewer.js", "dispatch_modal.js", "index.js", "task_list.js", "workflow_panel.js"],
        )

    def test_task_list_pagination_deeplink_filter_and_freeze(self) -> None:
        """任务列表分页（50 条 + 加载更多）、#task=<id> 深链单查、筛选/搜索与 FreezeManager 暂存。"""
        def ok(**payload):
            return {"status": 200, "body": {"ok": True, **payload}}

        tasks = [
            {"task_id": "task_scope_1", "title": "Scope Issue", "state": "scope_violation", "channel": "gemini"},
            *({"task_id": f"task_{i:02d}", "title": f"Task {i}", "state": "succeeded", "channel": "gemini"}
              for i in range(49)),
        ]
        routes = {
            "/admin/api/tasks?channel=gemini&limit=50&include_bundle=0": ok(tasks=tasks),
            "/admin/api/tasks?channel=gemini&limit=100&include_bundle=0": ok(tasks=tasks[:2]),
            "/admin/api/tasks/task_deep_999?channel=all": ok(task={
                "task_id": "task_deep_999", "title": "Deep Link Task", "state": "running", "channel": "chatgpt",
            }),
        }
        for task_id in ("task_deep_999", "task_scope_1"):
            routes[f"/admin/api/tasks/{task_id}/diff"] = ok(
                task_id=task_id, head_changed=False, changed_files=[], diff_stat="", diff="",
            )

        run_esm_vm(
            """
            import { createTasksView } from "./features/tasks/index.js";
            import { FreezeManager } from "./store/freeze_manager.js";
            import { RealtimeStore } from "./store/realtime_store.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
            const freezeManager = new FreezeManager();
            const container = env.document.createElement("div");
            env.body.appendChild(container);

            const view = createTasksView({ store, freezeManager });
            view.mount(container, {
              route: "tasks",
              channel: "gemini",
              params: { task: "task_deep_999" },
            });

            await env.flushMicrotasks();
            await env.flushMicrotasks();

            // 应触发了默认 limit=50 与深链单查 ?channel=all
            const urls = env.fetchCalls.map((c) => c.url);
            assert.ok(urls.some((u) => u.includes("/admin/api/tasks?channel=gemini&limit=50")));
            assert.ok(urls.some((u) => u.includes("/admin/api/tasks/task_deep_999?channel=all")));

            // 深链任务应被自动选中并显示详情标题
            assert.strictEqual(env.getByTestId("tasks-detail-title").textContent, "Deep Link Task");

            // 分页按钮应可见，点击加载更多应请求 limit=100
            const loadMoreBtn = env.getByTestId("tasks-load-more");
            assert.strictEqual(loadMoreBtn.hidden, false);
            await loadMoreBtn.trigger("click");
            await env.flushMicrotasks();
            assert.ok(env.fetchCalls.some((c) => c.url.includes("/admin/api/tasks?channel=gemini&limit=100")));

            // 状态筛选：切到越界
            await env.getByTestId("tasks-filter-scope_violation").trigger("click");
            assert.ok(env.getByTestId("task-item-task_scope_1"));
            assert.strictEqual(env.document.querySelector('[data-testid="task-item-task_00"]'), null);
            await env.getByTestId("tasks-filter-all").trigger("click");

            // FreezeManager 冻结期间，多次推送 A、B 后解冻应应用最新快照 B 而非旧快照 A
            freezeManager.lock("manual");
            store._applyEnvelope({
              v: 1,
              channel: "gemini",
              epoch: 1,
              seq: 1,
              ts: 1765000000,
              topic: "tasks",
              op: "snapshot",
              data: {
                tasks: [
                  { task_id: "task_frozen_a", title: "Frozen Snapshot A", state: "running", channel: "gemini" },
                ],
              },
            });
            store._applyEnvelope({
              v: 1,
              channel: "gemini",
              epoch: 1,
              seq: 2,
              ts: 1765000001,
              topic: "tasks",
              op: "snapshot",
              data: {
                tasks: [
                  { task_id: "task_frozen_b", title: "Frozen Snapshot B", state: "running", channel: "gemini" },
                ],
              },
            });
            assert.strictEqual(env.document.querySelector('[data-testid="task-item-task_frozen_a"]'), null);
            assert.strictEqual(env.document.querySelector('[data-testid="task-item-task_frozen_b"]'), null);
            freezeManager.unlock("manual");
            assert.strictEqual(env.document.querySelector('[data-testid="task-item-task_frozen_a"]'), null);
            assert.ok(env.getByTestId("task-item-task_frozen_b"));

            view.destroy();
            freezeManager.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={"fetchRoutes": routes},
        )

    def test_diff_viewer_parsing_highlight_head_changed_and_truncated(self) -> None:
        """Unified Diff 解析、行级高亮、head_changed/truncated 警示与单文件过滤。"""
        contracts = load_admin_api_contracts()
        diff_sample = dict(contracts["v2_planned_endpoints"]["GET /admin/api/tasks/{task_id}/diff"]["sample"])
        diff_sample["head_changed"] = True
        diff_sample["truncated"] = True
        diff_json = json.dumps(diff_sample)

        run_esm_vm(
            f"""
            import {{ createDiffViewer, parseUnifiedDiff }} from "./features/tasks/diff_viewer.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const sample = {diff_json};

            const parsed = parseUnifiedDiff(sample.diff);
            assert.strictEqual(parsed.length, 1);
            assert.strictEqual(parsed[0].displayPath, "admin_static/common.js");
            assert.strictEqual(parsed[0].additions, 1);
            assert.strictEqual(parsed[0].deletions, 1);

            // hunk 正文内删除 `-- ` SQL 注释与新增 `++ ` 行不得被误判为文件头，hunk 结束后仍能解析下一文件头
            const sqlDiff = [
              "diff --git a/schema.sql b/schema.sql",
              "--- a/schema.sql",
              "+++ b/schema.sql",
              "@@ -1,3 +1,3 @@",
              " SELECT 1;",
              "--- old comment",
              "+++ new comment",
              " SELECT 2;",
              "--- a/next.sql",
              "+++ b/next.sql",
              "@@ -1,1 +1,1 @@",
              "-SELECT 3;",
              "+SELECT 4;",
            ].join("\\n");
            const sqlParsed = parseUnifiedDiff(sqlDiff);
            assert.strictEqual(sqlParsed.length, 1);
            assert.strictEqual(sqlParsed[0].oldPath, "next.sql");
            assert.strictEqual(sqlParsed[0].displayPath, "next.sql");
            assert.strictEqual(sqlParsed[0].hunks.length, 2);
            assert.strictEqual(sqlParsed[0].hunks[0].lines[1].type, "del");
            assert.strictEqual(sqlParsed[0].hunks[0].lines[1].text, "-- old comment");
            assert.strictEqual(sqlParsed[0].hunks[0].lines[2].type, "add");
            assert.strictEqual(sqlParsed[0].hunks[0].lines[2].text, "++ new comment");
            assert.strictEqual(sqlParsed[0].additions, 2);
            assert.strictEqual(sqlParsed[0].deletions, 2);

            const container = env.document.createElement("div");
            env.body.appendChild(container);
            const viewer = createDiffViewer({{ channel: "gemini" }});
            container.appendChild(viewer.el);

            await viewer.load("task_demo_001", {{ channel: "gemini" }});
            assert.ok(env.getByTestId("diff-head-changed-banner"));
            assert.ok(env.getByTestId("diff-truncated-banner"));
            assert.ok(env.getByTestId("diff-stat").textContent.includes("admin_static/common.js"));

            const addLines = env.document.querySelectorAll(".gw-diff-line--add");
            const delLines = env.document.querySelectorAll(".gw-diff-line--del");
            assert.strictEqual(addLines.length, 1);
            assert.strictEqual(delLines.length, 1);

            // 点击单文件过滤 chip 应带 rel_path 重查
            await env.getByTestId("diff-filter-file-admin_static/common.js").trigger("click");
            await env.flushMicrotasks();
            assert.ok(env.fetchCalls.some((c) => c.url.includes("rel_path=admin_static%2Fcommon.js")));

            // 折叠文件卡片
            const toggleBtn = env.getByTestId("diff-file-toggle-admin_static/common.js");
            await toggleBtn.trigger("click");
            assert.strictEqual(toggleBtn.getAttribute("aria-expanded"), "false");

            viewer.destroy();
            env.body.removeChild(container);
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={
                "fetchRoutes": {
                    "/admin/api/tasks/task_demo_001/diff": {
                        "status": 200,
                        "body": diff_sample,
                    }
                }
            },
        )

    def test_workflow_rendering_404_log_fallback_and_cancel(self) -> None:
        """保留 Workflow 异常横幅、任务取消与 404 反向分页日志降级。"""
        contracts = load_admin_api_contracts()
        wf_sample = dict(contracts["endpoints"]["/admin/api/tasks/<id>/workflow"]["sample"])
        wf_sample["error_summary"] = "Tool execution failed"
        wf_sample["scope_violations"] = ["secret.env"]
        wf_sample["redline_hits"] = ["rm -rf"]
        wf_json = json.dumps(wf_sample)

        run_esm_vm(
            f"""
            import {{ createWorkflowPanel }} from "./features/tasks/workflow_panel.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const wfSample = {wf_json};

            const container = env.document.createElement("div");
            env.body.appendChild(container);
            const mutations = [];
            const panel = createWorkflowPanel({{
              channel: "gemini",
              onTaskMutated: (id, kind) => mutations.push(`${{id}}:${{kind}}`),
            }});
            container.appendChild(panel.el);

            // 1) 结构化 Workflow 渲染、异常横幅和取消。
            await panel.load({{ task_id: "task_wf_001", state: "running" }});
            assert.ok(env.getByTestId("workflow-error-banner"));
            assert.ok(env.getByTestId("workflow-scope-banner"));
            assert.ok(env.getByTestId("workflow-redline-banner"));
            assert.ok(env.getByTestId("workflow-step-1"));

            await env.getByTestId("workflow-cancel-btn").trigger("click");
            assert.strictEqual(env.queryByTestId("workflow-ack-btn"), null);
            await env.flushMicrotasks();
            assert.deepStrictEqual(mutations, ["task_wf_001:cancel"]);

            // 2) 404 降级至反向分页日志视图
            await panel.load({{ task_id: "task_legacy_404", state: "succeeded" }});
            assert.ok(env.getByTestId("workflow-log-fallback"));
            assert.strictEqual(env.getByTestId("workflow-log-content").textContent, "TAIL_LINE\\n");

            await env.getByTestId("workflow-log-earlier-btn").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(env.getByTestId("workflow-log-content").textContent, "HEAD_LINE\\nTAIL_LINE\\n");
            assert.strictEqual(env.getByTestId("workflow-log-earlier-btn").hidden, true);

            panel.destroy();
            env.body.removeChild(container);
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={
                "fetchRoutes": {
                    "/admin/api/tasks/task_wf_001/workflow": {"status": 200, "body": wf_sample},
                    "/admin/api/tasks/task_wf_001/cancel": {"status": 200, "body": {"ok": True}},
                    "/admin/api/tasks/task_legacy_404/workflow": {"status": 404, "body": {"ok": False, "code": "NOT_FOUND"}},
                    "/admin/api/tasks/task_legacy_404/log?reverse=1&end_offset=100&max_bytes=65536&channel=gemini": {
                        "status": 200,
                        "body": {
                            "ok": True,
                            "task_id": "task_legacy_404",
                            "state": "succeeded",
                            "start_offset": 0,
                            "end_offset": 100,
                            "has_more_earlier": False,
                            "log": "HEAD_LINE\n",
                        },
                    },
                    "/admin/api/tasks/task_legacy_404/log": {
                        "status": 200,
                        "body": {
                            "ok": True,
                            "task_id": "task_legacy_404",
                            "state": "succeeded",
                            "start_offset": 100,
                            "end_offset": 200,
                            "has_more_earlier": True,
                            "log": "TAIL_LINE\n",
                        },
                    },
                }
            },
        )

    def test_core_terminal_refresh_and_selection_race(self) -> None:
        run_esm_vm(
            """
            import { createTasksView } from "./features/tasks/index.js";
            import { RealtimeStore } from "./store/realtime_store.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
            const view = createTasksView({ store });
            const a = { task_id: "a", client_request_id: "req-a", revision: 1, title: "Alpha", state: "running", channel: "gemini" };
            const b = { task_id: "b", title: "Beta", state: "running", channel: "gemini" };
            const done = { ...a, revision: 2, state: "succeeded", review_status: "pending_review" };
            let terminal = false, delay = false, failList = false, release;
            const response = (data, status = 200) => ({ ok: status === 200, status, json: async () => data });
            const listUrl = "/admin/api/tasks?channel=gemini&limit=50&include_bundle=0";
            const detailUrl = "/admin/api/tasks/a?channel=gemini&include_bundle=0&client_request_id=req-a";
            globalThis.fetch = async (url, options) => {
              env.fetchCalls.push({ url, options });
              if (url === listUrl) return failList ? response({ ok: false }, 503) : response({ ok: true, tasks: [a, b] });
              if (url === detailUrl) {
                if (delay) await new Promise(resolve => { release = resolve; });
                return response({ ok: true, task: done });
              }
              if (url.includes("/diff?")) return response({ ok: true, diff: "", changed_files: [] });
              if (url.includes("/a/workflow?")) return response({ ok: true, state: terminal ? "succeeded" : "running" });
              if (url.includes("/b/workflow?")) return response({ ok: true, state: "running" });
              throw new Error("unexpected URL " + url);
            };
            const flush = async () => { await env.flushMicrotasks(); await env.flushMicrotasks(); };
            const frame = (channel, seq) => store._handleSseFrame("update", "1:" + seq, JSON.stringify({
              v: 1, epoch: 1, seq, channel, topic: "core", op: "agent_task_terminal",
              type: "agent_task_terminal", data: { task_id: "a", channel, state: "succeeded" },
            }));
            const host = env.document.createElement("div");
            env.body.appendChild(host);
            view.mount(host, { route: "tasks", channel: "gemini", params: {} });
            await flush();
            await env.getByTestId("tab-workflow").trigger("click");
            await flush();
            assert.strictEqual(env.getByTestId("tasks-detail-title").textContent, "Alpha");
            assert.strictEqual(env.document.querySelector('[data-testid="workflow-review-btn"]'), null);
            const before = env.fetchCalls.length;
            frame("chatgpt", 1);
            await flush();
            assert.strictEqual(env.fetchCalls.length, before);
            terminal = true;
            frame("gemini", 2);
            await flush();
            assert.strictEqual(env.fetchCalls.filter(c => c.url === listUrl).length, 2);
            assert.strictEqual(env.fetchCalls.filter(c => c.url === detailUrl).length, 1);
            assert.strictEqual(env.getByTestId("workflow-review-btn").textContent, "标记已复审");
            assert.strictEqual(env.queryByTestId("workflow-ack-btn"), null);
            assert.strictEqual(env.queryByTestId("workflow-wakeup-reason"), null);
            assert.ok(env.getByTestId("task-item-a").textContent.includes("待复审"));

            // 后端正常终态快照不再含唤醒字段，连续完整快照不得触发网络补拉。
            for (let i = 0; i < 3; i++) {
              store._applyEnvelope({ topic: "tasks", op: "snapshot", channel: "gemini",
                data: { tasks: [done, b] } });
              await flush();
            }
            assert.strictEqual(env.fetchCalls.filter(c => c.url === listUrl).length, 2);
            assert.strictEqual(env.fetchCalls.filter(c => c.url === detailUrl).length, 1);
            failList = true;
            store._applyEnvelope({ topic: "tasks", op: "snapshot", channel: "gemini",
              data: { tasks: [{ ...a, state: "succeeded" }, b] } });
            await flush();
            assert.strictEqual(env.fetchCalls.filter(c => c.url === detailUrl).length, 2);
            assert.strictEqual(env.getByTestId("workflow-review-btn").textContent, "标记已复审");
            failList = false;
            delay = true;
            frame("gemini", 3);
            await flush();
            await env.getByTestId("task-item-b").trigger("click");
            await flush();
            release();
            await flush();
            assert.strictEqual(env.getByTestId("tasks-detail-title").textContent, "Beta");
            assert.ok(env.getByTestId("task-item-a").textContent.includes("待复审"));
            assert.strictEqual(env.document.querySelector('[data-testid="workflow-review-btn"]'), null);
            view.destroy();
            const after = env.fetchCalls.length;
            frame("gemini", 4);
            assert.strictEqual(env.fetchCalls.length, after);
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_repeated_terminal_snapshots_do_not_reload_details_or_pending_list(self) -> None:
        run_esm_vm(
            """
            import { createTasksView } from "./features/tasks/index.js";
            import { RealtimeStore } from "./store/realtime_store.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
            const view = createTasksView({ store });
            const listUrl = "/admin/api/tasks?channel=gemini&limit=50&include_bundle=0";
            const detailUrl = "/admin/api/tasks/a?channel=gemini&include_bundle=0&client_request_id=req-a";
            let selected = { task_id: "a", client_request_id: "req-a", revision: 1, title: "Alpha",
              model: "original-model", state: "running", review_status: "none", channel: "gemini" };
            let other = { task_id: "b", client_request_id: "req-b", revision: 1, title: "Beta",
              state: "running", review_status: "none", channel: "gemini" };
            let failList = false;
            const reply = (body, status = 200) => ({ ok: status === 200, status, json: async () => body });
            globalThis.fetch = async (url, options) => {
              env.fetchCalls.push({ url, options });
              if (url === listUrl) return reply({ ok: true, tasks: [selected, other] });
              if (url === listUrl + "&review_status=pending_review") {
                return failList ? reply({ ok: false }, 503) :
                  reply({ ok: true, tasks: [selected, other].filter(t => t.review_status === "pending_review") });
              }
              if (url === detailUrl) return reply({ ok: true, task: selected });
              if (url.includes("/diff?")) return reply({ ok: true, diff: "", changed_files: [] });
              if (url.includes("/workflow?")) return reply({ ok: true, state: selected.state });
              throw new Error("unexpected URL " + url);
            };

            const flush = async () => { await env.flushMicrotasks(); await env.flushMicrotasks(); };
            const counts = () => env.fetchCalls.reduce(
              ([list, detail, diff, workflow], { url }) => [
                list + Number(url.startsWith(listUrl)), detail + Number(url === detailUrl),
                diff + Number(url.includes("/diff?")), workflow + Number(url.includes("/workflow?")),
              ], [0, 0, 0, 0],
            );
            const send = async (current = selected) => {
              store._applyEnvelope({ topic: "tasks", op: "snapshot", channel: "gemini",
                data: { tasks: [{ ...current }, { ...other }] } });
              await flush();
            };

            const host = env.document.createElement("div");
            env.body.appendChild(host);
            view.mount(host, { route: "tasks", channel: "gemini", params: {} });
            await flush();
            assert.deepStrictEqual(counts(), [1, 0, 1, 0]);
            selected = { ...selected, revision: 2, state: "succeeded", review_status: "pending_review" };
            await send();
            assert.deepStrictEqual(counts(), [1, 0, 2, 0], "first terminal state must refresh the diff");
            for (let i = 0; i < 3; i++) await send();
            assert.deepStrictEqual(counts(), [1, 0, 2, 0], "duplicate snapshots must not fetch the diff again");

            await env.getByTestId("tab-workflow").trigger("click");
            await flush();
            for (let i = 0; i < 3; i++) await send();
            assert.deepStrictEqual(counts(), [1, 0, 2, 1], "duplicate snapshots must not fetch workflow again");
            selected = { ...selected, model: "changed-model", scope_violations: ["outside.txt"] };
            await send();
            assert.deepStrictEqual(counts(), [1, 0, 2, 2], "same revision does not hide a display change");
            assert.ok(env.getByTestId("task-item-a").textContent.includes("changed-model"));
            assert.ok(env.getByTestId("workflow-scope-banner").textContent.includes("outside.txt"));

            await env.getByTestId("tasks-filter-pending_review").trigger("click");
            await flush();
            assert.deepStrictEqual(counts(), [2, 0, 2, 3]);
            await send();
            for (let i = 0; i < 3; i++) await send();
            assert.deepStrictEqual(counts(), [3, 1, 2, 4], "only the first complete snapshot triggers filtered reads");
            selected = { ...selected, revision: 3 };
            await send();
            assert.deepStrictEqual(counts(), [4, 2, 2, 5], "new revision refreshes filtered rows and panel");

            other = { ...other, revision: 2, state: "succeeded", review_status: "pending_review" };
            await send();
            assert.deepStrictEqual(counts(), [5, 3, 2, 6], "another task joins the server-filtered list");
            assert.ok(env.getByTestId("task-item-b"));

            const partial = { ...selected };
            delete partial.review_status;
            await send(partial);
            assert.deepStrictEqual(counts(), [6, 4, 2, 7], "incomplete terminal state still refreshes");

            failList = true;
            await send();
            assert.deepStrictEqual(counts(), [7, 5, 2, 8]);
            failList = false;
            await send();
            assert.deepStrictEqual(counts(), [8, 6, 2, 9], "duplicate snapshot can retry a failed list read");
            await send();
            assert.deepStrictEqual(counts(), [8, 6, 2, 9]);

            view.destroy();
            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_review_filter_server_round_trip_and_error_action(self) -> None:
        run_esm_vm(
            """
            import { createTaskList } from "./features/tasks/task_list.js";
            import { createWorkflowPanel } from "./features/tasks/workflow_panel.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const list = createTaskList();
            const panel = createWorkflowPanel();
            env.body.appendChild(list.el);
            env.body.appendChild(panel.el);
            await list.load();
            await env.getByTestId("tasks-filter-pending_review").trigger("click");
            await env.flushMicrotasks();
            const pending = list.getSelectedTask();
            assert.strictEqual(pending.task_id, "old");
            await panel.load(pending);
            assert.ok(env.getByTestId("workflow-error"));
            assert.strictEqual(env.getByTestId("workflow-review-btn").disabled, false);
            await env.getByTestId("tasks-filter-all").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(list.getSelectedTask().task_id, "new");
            assert.ok(!env.fetchCalls.at(-1).url.includes("review_status="));
            panel.destroy();
            list.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={"fetchRoutes": {
                "/admin/api/tasks?channel=gemini&limit=50&include_bundle=0": {
                    "status": 200, "body": {"ok": True, "tasks": [{"task_id": "new", "state": "running"}]},
                },
                "/admin/api/tasks?channel=gemini&limit=50&include_bundle=0&review_status=pending_review": {
                    "status": 200, "body": {"ok": True, "tasks": [
                        {"task_id": "old", "client_request_id": "req-old", "revision": 4, "state": "succeeded", "review_status": "pending_review"},
                    ]},
                },
                "/admin/api/tasks/old/workflow": {"status": 503, "body": {"ok": False}},
            }},
        )

    def test_review_filter_badges_and_live_updates(self) -> None:
        run_esm_vm(
            """
            import { createTaskList } from "./features/tasks/task_list.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const task = { task_id: "a", state: "succeeded", review_status: "pending_review" };
            let notify;
            const store = {
              subscribe(topic, fn) { notify = fn; return () => { notify = null; }; },
              getState() { return { data: { tasks: [task, { task_id: "b", state: "failed" }] } }; },
            };
            const list = createTaskList({ store });
            env.body.appendChild(list.el);
            notify();
            const card = () => env.getByTestId("task-item-a");
            assert.ok(card().textContent.includes("待复审"));
            task.review_status = "reviewed";
            notify();
            assert.ok(!card().textContent.includes("待复审"));
            task.review_status = "pending_review";
            notify();
            await env.getByTestId("tasks-filter-pending_review").trigger("click");
            assert.deepStrictEqual(list.getFilteredTasks().map(t => t.task_id), ["a"]);
            assert.strictEqual(env.document.querySelector('[data-testid="task-item-b"]'), null);
            await env.flushMicrotasks();
            assert.ok(env.fetchCalls[0].url.includes("review_status=pending_review"));
            list.destroy();
            assert.strictEqual(notify, null);
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={"fetchRoutes": {
                "/admin/api/tasks?channel=gemini&limit=50&include_bundle=0&review_status=pending_review": {
                    "status": 200, "body": {"ok": True, "tasks": [
                        {"task_id": "a", "state": "succeeded", "review_status": "pending_review"},
                    ]},
                },
            }},
        )

    def test_review_binds_request_and_version_across_same_name_refreshes(self) -> None:
        run_esm_vm(
            """
            import { createTaskList } from "./features/tasks/task_list.js";
            import { createWorkflowPanel } from "./features/tasks/workflow_panel.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const row = { task_id: "a", client_request_id: "old", state: "succeeded",
              revision: 7, baseline_status: "stale", review_status: "pending_review" };
            const newer = { ...row, client_request_id: "new", revision: 11, baseline_status: "ok" };
            let mutations = 0;
            const list = createTaskList();
            const panel = createWorkflowPanel({ onTaskMutated: () => { mutations += 1; } });
            env.body.appendChild(list.el);
            env.body.appendChild(panel.el);
            globalThis.fetch = async (url, options) => {
              env.fetchCalls.push({ url, options });
              const conflict = url.endsWith("/review");
              const payload = conflict ? { ok: false, code: "TASK_REVISION_CONFLICT", error: "refresh" }
                : url.includes("/workflow?") ? { ok: true, state: "succeeded" }
                : { ok: true, tasks: [newer, row] };
              return { ok: !conflict, status: conflict ? 409 : 200, json: async () => payload };
            };
            await list.load();
            await env.document.querySelector('[data-request-id="old"]').trigger("click");
            assert.strictEqual(list.getSelectedTask().client_request_id, "old");
            await list.load();
            assert.strictEqual(list.getSelectedTask().client_request_id, "old");
            assert.ok(env.document.querySelector('[data-request-id="old"]').textContent.includes("工作区已变化"));
            await panel.load(row);
            assert.ok(env.fetchCalls.at(-1).url.includes("client_request_id=old"));
            assert.ok(env.getByTestId("workflow-baseline-banner"));
            const button = env.getByTestId("workflow-review-btn");
            row.revision = 10;
            await button.trigger("click");
            await env.flushMicrotasks();
            const call = env.fetchCalls.at(-1);
            assert.strictEqual(call.url, "/admin/api/tasks/a/review");
            assert.deepStrictEqual({ ...JSON.parse(call.options.body) }, { client_request_id: "old", expected_rev: 7 });
            assert.strictEqual(button.disabled, true);
            assert.ok(button.textContent.includes("刷新"));
            assert.strictEqual(mutations, 0);
            await panel.load({ ...row, revision: undefined });
            assert.strictEqual(env.getByTestId("workflow-review-btn").disabled, true);
            assert.strictEqual(env.fetchCalls.filter(c => c.url.endsWith("/review")).length, 1);
            list.destroy();
            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_review_workflow_action_for_official_task_payload(self) -> None:
        run_esm_vm(
            """
            import { createWorkflowPanel } from "./features/tasks/workflow_panel.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const mutations = [];
            const panel = createWorkflowPanel({ onTaskMutated: (id, kind) => mutations.push([id, kind]) });
            env.body.appendChild(panel.el);
            await panel.load({ task_id: "a", client_request_id: "req-a", revision: 5 });
            const button = env.getByTestId("workflow-review-btn");
            assert.strictEqual(button.textContent, "标记已复审");
            await button.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(button.disabled, true);
            assert.strictEqual(button.textContent, "已复审");
            assert.deepStrictEqual(mutations, [["a", "review"]]);
            assert.strictEqual(env.fetchCalls.length, 2);
            assert.strictEqual(env.fetchCalls[1].url, "/admin/api/tasks/a/review");
            assert.strictEqual(env.fetchCalls[1].options.method, "POST");
            assert.deepStrictEqual({ ...JSON.parse(env.fetchCalls[1].options.body) }, { client_request_id: "req-a", expected_rev: 5 });
            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={"fetchRoutes": {
                "/admin/api/tasks/a/workflow": {"status": 200, "body": {
                    "ok": True, "review_status": "pending_review",
                }},
                "/admin/api/tasks/a/review": {"status": 200, "body": {
                    "ok": True, "task_id": "a", "review_status": "reviewed", "changed": True,
                    "client_request_id": "req-a", "revision": 6, "baseline_status": "ok",
                }},
            }},
        )

    def test_review_log_fallback_and_non_pending_states(self) -> None:
        run_esm_vm(
            """
            import { createWorkflowPanel } from "./features/tasks/workflow_panel.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const panel = createWorkflowPanel();
            env.body.appendChild(panel.el);
            await panel.load({ task_id: "a", client_request_id: "req-a", revision: 2,
              review_status: "pending_review" });
            assert.ok(env.getByTestId("workflow-log-fallback"));
            assert.strictEqual(env.getByTestId("workflow-review-btn").textContent, "标记已复审");
            for (const review of ["none", "reviewed"]) {
              await panel.load({ task_id: "a", review_status: review });
              assert.strictEqual(env.document.querySelector('[data-testid="workflow-review-btn"]'), null);
            }
            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={"fetchRoutes": {
                "/admin/api/tasks/a/workflow": {"status": 404, "body": {"ok": False}},
                "/admin/api/tasks/a/log": {"status": 200, "body": {"ok": True, "log": "tail"}},
            }},
        )

    def test_review_error_restores_button_for_retry(self) -> None:
        run_esm_vm(
            """
            import { createWorkflowPanel } from "./features/tasks/workflow_panel.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const errors = [];
            const mutations = [];
            const panel = createWorkflowPanel({
              toast: { error: message => errors.push(message) },
              onTaskMutated: id => mutations.push(id),
            });
            env.body.appendChild(panel.el);
            await panel.load({ task_id: "a", client_request_id: "req-a", revision: 2, review_status: "pending_review" });
            const button = env.getByTestId("workflow-review-btn");
            await button.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(button.disabled, false);
            assert.strictEqual(button.textContent, "标记已复审");
            assert.deepStrictEqual(errors, ["retry later"]);
            assert.deepStrictEqual(mutations, []);
            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={"fetchRoutes": {
                "/admin/api/tasks/a/workflow": {"status": 200, "body": {"ok": True}},
                "/admin/api/tasks/a/review": {"status": 503, "body": {"ok": False, "error": "retry later"}},
            }},
        )

    def test_dispatch_modal_keyboard_nav_and_shell_destroy_no_leaks(self) -> None:
        """派发弹窗加载 presets/models 并提交 POST /admin/api/tasks；键盘上下切换与 shell 销毁零泄漏。"""
        run_esm_vm(
            """
            import { mountApp } from "./main.js";
            import { createTasksView } from "./features/tasks/index.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const root = env.document.createElement("div");
            root.id = "gw-v2-root";
            env.body.appendChild(root);

            const app = mountApp(root, {
              autoStart: false,
              views: {
                tasks: createTasksView(),
              },
            });
            app.router.navigate("#tasks");

            await env.flushMicrotasks();
            await env.flushMicrotasks();

            // 键盘上下切换任务
            assert.strictEqual(env.getByTestId("tasks-detail-title").textContent, "First Task");
            const workbench = env.getByTestId("tasks-workbench");
            await workbench.trigger("keydown", { key: "ArrowDown" });
            assert.strictEqual(env.getByTestId("tasks-detail-title").textContent, "Second Task");

            // 切换 Tab 到工作流
            await env.getByTestId("tab-workflow").trigger("click");
            await env.flushMicrotasks();
            assert.ok(env.fetchCalls.some((c) => c.url.includes("/admin/api/tasks/task_b/workflow")));

            // 打开派发弹窗并提交
            await env.getByTestId("tasks-dispatch-btn").trigger("click");
            await env.flushMicrotasks();
            await env.flushMicrotasks();

            const promptInput = env.getByTestId("dispatch-prompt-input");
            promptInput.value = "Fix bug #42";
            const allowedInput = env.getByTestId("dispatch-allowed-files-input");
            allowedInput.value = "src/a.py\\nsrc/b.py";

            await env.getByTestId("modal-confirm").trigger("click");
            await env.flushMicrotasks();

            const postCall = env.fetchCalls.find((c) => c.url.includes("/admin/api/tasks?channel=") && c.options.method === "POST");
            assert.ok(postCall);
            const sentBody = JSON.parse(postCall.options.body);
            assert.strictEqual(sentBody.preset, "agy");
            assert.strictEqual(sentBody.model, "gemini-2.5-pro");
            assert.strictEqual(sentBody.project, "demo-app");
            assert.strictEqual(sentBody.prompt, "Fix bug #42");
            assert.strictEqual(JSON.stringify(sentBody.allowed_write_files), JSON.stringify(["src/a.py", "src/b.py"]));

            app.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={
                "fetchRoutes": {
                    "/admin/api/tasks/presets": {
                        "status": 200,
                        "body": {
                            "ok": True,
                            "enable_dispatch": True,
                            "exec_armed": True,
                            "agent_presets": {"agy": {"exe": "agy.cmd"}},
                            "projects": [{"name": "demo-app", "is_primary": True, "writable": True}],
                        },
                    },
                    "/admin/api/cli_presets/models": {
                        "status": 200,
                        "body": {
                            "ok": True,
                            "preset": "agy",
                            "default_model": "gemini-2.5-pro",
                            "models": ["gemini-2.5-pro", "gemini-2.5-flash"],
                        },
                    },
                    "/admin/api/tasks?channel=gemini&limit=50&include_bundle=0": {
                        "status": 200,
                        "body": {
                            "ok": True,
                            "tasks": [
                                {"task_id": "task_a", "title": "First Task", "state": "succeeded", "channel": "gemini"},
                                {"task_id": "task_b", "title": "Second Task", "state": "running", "channel": "gemini"},
                            ],
                        },
                    },
                    "/admin/api/tasks/task_a/diff": {
                        "status": 200,
                        "body": {"ok": True, "head_changed": False, "changed_files": [], "diff_stat": "", "diff": ""},
                    },
                    "/admin/api/tasks/task_b/diff": {
                        "status": 200,
                        "body": {"ok": True, "head_changed": False, "changed_files": [], "diff_stat": "", "diff": ""},
                    },
                    "/admin/api/tasks/task_b/workflow": {
                        "status": 200,
                        "body": {"ok": True, "task_id": "task_b", "state": "running", "title": "Second Task", "metrics": {}, "steps": []},
                    },
                    "/admin/api/tasks?channel=gemini": {
                        "status": 200,
                        "body": {"ok": True, "task_id": "task_new_123"},
                    },
                }
            },
        )

    def test_dispatch_modal_rejects_truncated_json_and_missing_receipt(self) -> None:
        """派发 POST 返回 2xx 截断 JSON 或缺少 task_id/task_ids 时，不得弹绿色成功 toast。"""
        run_esm_vm(
            """
            import { openDispatchModal } from "./features/tasks/dispatch_modal.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const modes = ["truncated", "missing_receipt", "empty_multi"];
            for (const mode of modes) {
              const events = [];
              let dispatched = 0;
              const toast = {
                success: (m) => events.push({ level: "success", msg: m }),
                warn: (m) => events.push({ level: "warn", msg: m }),
                error: (m) => events.push({ level: "error", msg: m }),
              };
              const baseFetch = env.createMockFetch({
                fetchRoutes: {
                  "/admin/api/tasks/presets": {
                    status: 200,
                    body: {
                      ok: true,
                      enable_dispatch: true,
                      exec_armed: true,
                      agent_presets: { agy: { exe: "agy.cmd" } },
                      projects: [{ name: "demo-app", is_primary: true, writable: true }],
                    },
                  },
                  "/admin/api/cli_presets/models": {
                    status: 200,
                    body: { ok: true, preset: "agy", default_model: "m1", models: ["m1"] },
                  },
                },
              });
              globalThis.fetch = async (url, opts) => {
                if (url.includes("/admin/api/tasks?channel=") && opts && opts.method === "POST") {
                  if (mode === "truncated") {
                    return {
                      status: 200,
                      ok: true,
                      async json() { throw new SyntaxError("Unexpected end of JSON input"); },
                    };
                  }
                  if (mode === "empty_multi") {
                    return {
                      status: 200,
                      ok: true,
                      async json() { return { ok: true, multi_model: true, task_ids: [] }; },
                    };
                  }
                  return {
                    status: 200,
                    ok: true,
                    async json() { return { ok: true }; },
                  };
                }
                return baseFetch(url, opts);
              };

              const modalPromise = openDispatchModal({
                channel: "gemini",
                toast,
                onDispatched: () => { dispatched += 1; },
              });
              await env.flushMicrotasks();
              await env.flushMicrotasks();

              env.getByTestId("dispatch-prompt-input").value = "Run check";
              await env.getByTestId("modal-confirm").trigger("click");
              await env.flushMicrotasks();

              const errText = env.getByTestId("dispatch-error-banner").textContent;
              assert.ok(errText.includes("结果未知，请刷新任务列表核实"), `${mode}: ${errText}`);
              assert.strictEqual(dispatched, 0, `${mode}: should not invoke onDispatched`);
              assert.strictEqual(events.filter((e) => e.level === "success").length, 0, `${mode}: no success toast`);
              assert.strictEqual(events.filter((e) => e.level === "warn").length, 1, `${mode}: warn toast shown`);

              await env.getByTestId("modal-cancel").trigger("click");
              await modalPromise;
            }

            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )
