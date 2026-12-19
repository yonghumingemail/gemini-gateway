"""Phase 3-F2 Monitor 工作台 ESM Node VM 行为测试。"""
from __future__ import annotations

import json
import unittest

from tests.helpers.node_vm_harness import (
    ADMIN_STATIC_DIR,
    load_admin_api_contracts,
    run_esm_vm,
)

V2_DIR = ADMIN_STATIC_DIR / "v2"
MONITOR_DIR = V2_DIR / "features" / "monitor"


class TestAdminV2F2Monitor(unittest.TestCase):
    def test_monitor_js_inventory(self) -> None:
        js_files = sorted(MONITOR_DIR.glob("*.js"))
        self.assertEqual(len(js_files), 4)

    def test_process_table_filter_workflow_and_kill_reentry(self) -> None:
        """进程表分类筛选、查看工作流深链跳转、终止防重入与 destroy 零泄漏。"""
        contracts = load_admin_api_contracts()
        proc_sample = contracts["endpoints"]["/admin/api/monitor/processes"]["sample"]
        proc_json = json.dumps(proc_sample)
        action = json.dumps(contracts["v2_planned_endpoints"]["POST /admin/api/action"])

        run_esm_vm(
            f"""
            import {{ createMonitorView }} from "./features/monitor/index.js";
            import {{ createRouter }} from "./core/router.js";
            import {{ FreezeManager }} from "./store/freeze_manager.js";
            import {{ RealtimeStore }} from "./store/realtime_store.js";
            import {{ ToastManager }} from "./components/toast.js";
            import {{ qs }} from "./core/dom.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const baseSample = {proc_json};

            const killDeferred = env.createDeferred();
            let killCalls = 0;
            const procFetchUrls = [];

            const mockFetch = env.createMockFetch({{
              fetchCalls: env.fetchCalls,
              fetchRoutes: {{
                "/admin/api/monitor/processes": (url) => {{
                  procFetchUrls.push(url);
                  if (url.includes("kind=verify")) {{
                    return {{
                      status: 200,
                      body: {{
                        ok: true,
                        channel: "gemini",
                        auto_kill_anomalies: false,
                        summary: {{ running: 0, anomaly: 0, warning: 0, healthy: 0, recent_anomaly_finished: 0, by_category: {{ agent_task: 0, verify: 1, command: 0 }} }},
                        processes: [
                          {{
                            job_id: "verify_001",
                            channel: "gemini",
                            kind: "verify",
                            category: "verify",
                            profile: "unit_fast",
                            project: "demo-app",
                            model: "",
                            command: "unittest",
                            state: "completed",
                            health_status: "healthy",
                            anomalies: [],
                            duration_ms: 500,
                            output_bytes: 128,
                          }},
                        ],
                        has_more: false,
                      }},
                    }};
                  }}
                  return {{ status: 200, body: baseSample }};
                }},
                "/admin/api/logs": () => ({{
                  status: 200,
                  body: {{ ok: true, count: 0, has_more: false, entries: [] }},
                }}),
                "/admin/api/action": () => {{
                  killCalls += 1;
                  return killDeferred.promise;
                }},
              }},
            }});
            globalThis.fetch = mockFetch;

            const router = createRouter({{ initialHash: "#monitor", defaultChannel: "gemini" }});
            const toast = new ToastManager();
            const freezeManager = new FreezeManager();
            freezeManager.bindDomGuards();
            const store = new RealtimeStore({{ channel: "gemini", enableLeaderElection: false }});

            const container = env.document.createElement("div");
            env.body.appendChild(container);

            const view = createMonitorView({{ store, router, toast, freezeManager }});
            view.mount(container, router.getState());
            await env.flushMicrotasks(10);

            assert.strictEqual(qs('[data-testid="kpi-running"]', container).textContent, "1");
            assert.ok(qs('[data-testid="proc-row-task_mon_001"]', container));

            // 分类筛选 verify
            await qs('[data-testid="proc-filter-verify"]', container).trigger("click");
            await env.flushMicrotasks(10);
            assert.ok(procFetchUrls.some((u) => u.includes("kind=verify")));
            assert.ok(qs('[data-testid="proc-row-verify_001"]', container));
            assert.strictEqual(qs('[data-testid="proc-row-task_mon_001"]', container), null);

            // 切回 all 并测试查看工作流深链跳转
            await qs('[data-testid="proc-filter-all"]', container).trigger("click");
            await env.flushMicrotasks(10);
            await qs('[data-testid="proc-workflow-task_mon_001"]', container).trigger("click");
            assert.strictEqual(router.getState().route, "tasks");
            assert.strictEqual(router.getState().params.task, "task_mon_001");

            // 终止进程防重入：连续点击两次仅触发一次 POST /admin/api/action
            const killBtn = qs('[data-testid="proc-kill-task_mon_001"]', container);
            const pKill1 = killBtn.trigger("click");
            await env.flushMicrotasks(4);
            const killBtnAfter = qs('[data-testid="proc-kill-task_mon_001"]', container);
            assert.strictEqual(killBtnAfter.disabled, true);
            assert.strictEqual(killBtnAfter.textContent, "终止中...");
            const pKill2 = killBtnAfter.trigger("click");
            await env.flushMicrotasks(4);
            assert.strictEqual(killCalls, 1);
            const sent = JSON.parse(env.fetchCalls.find(c => c.url === "/admin/api/action").options.body);
            const spec = {action};
            assert.ok(spec.allowed_ops.includes(sent.op));
            for (const [key, value] of Object.entries(spec.sample_request)) assert.strictEqual(sent[key], value);

            killDeferred.resolve({{ status: 200, body: {{ ok: true }} }});
            await pKill1;
            await pKill2;
            await env.flushMicrotasks(10);

            view.destroy();
            toast.destroy();
            freezeManager.destroy();
            router.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_tail_drawer_transient_error_keeps_offset_and_backs_off(self) -> None:
        """瞬时读错时保留 offset、不重复弹 error toast，并按有界退避重试直至恢复或关闭。"""
        run_esm_vm(
            """
            import { createTailDrawer } from "./features/monitor/tail_drawer.js";
            import { qs } from "./core/dom.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const calls = [];
            const errors = [];
            let attempt = 0;

            globalThis.fetch = async (url) => {
              const sp = new URLSearchParams(url.split("?")[1] || "");
              const off = Number(sp.get("offset") || 0);
              calls.push(off);
              attempt += 1;
              if (attempt === 1) {
                return {
                  status: 200,
                  ok: true,
                  async json() {
                    return { ok: true, state: "running", next_offset: 64, total_bytes: 64, eof: false, lines: ["line 1"] };
                  },
                };
              }
              if (attempt === 2 || attempt === 3) {
                const status = attempt === 2 ? 500 : 502;
                return {
                  status,
                  ok: false,
                  async json() { return { ok: false, code: `HTTP_${status}`, error: `boom ${status}` }; },
                };
              }
              return {
                status: 200,
                ok: true,
                async json() {
                  return { ok: true, state: "completed", next_offset: 128, total_bytes: 128, eof: true, lines: ["line recovered"] };
                },
              };
            };

            const container = env.document.createElement("div");
            env.body.appendChild(container);
            const drawer = createTailDrawer({
              toast: { error: (m) => errors.push(m), success: () => {} },
              pollIntervalMs: 30,
            });
            drawer.mount(container);
            drawer.open({ job_id: "job_retry_1", state: "running", channel: "gemini" });
            await env.flushMicrotasks(10);
            assert.deepEqual(calls, [0]);
            assert.strictEqual(drawer.getState().offset, 64);

            // 首次 500：保留 offset=64，仅弹一次错误提示，并按 2x (60ms) 退避
            await env.clock.advance(35);
            await env.flushMicrotasks(10);
            assert.deepEqual(calls, [0, 64]);
            assert.strictEqual(drawer.getState().offset, 64);
            assert.strictEqual(errors.length, 1);

            // 30ms 内不应重拉（60ms 退避生效）
            await env.clock.advance(30);
            await env.flushMicrotasks(10);
            assert.strictEqual(calls.length, 2);

            // 到 65ms 触发第 3 次（502）：保留 offset=64，不重复弹窗，并按 4x (120ms) 退避
            await env.clock.advance(35);
            await env.flushMicrotasks(10);
            assert.deepEqual(calls, [0, 64, 64]);
            assert.strictEqual(drawer.getState().offset, 64);
            assert.strictEqual(errors.length, 1);

            // 90ms 内不应重拉（120ms 退避生效）
            await env.clock.advance(90);
            await env.flushMicrotasks(10);
            assert.strictEqual(calls.length, 3);

            // 到 125ms 触发第 4 次恢复并到达 eof
            await env.clock.advance(35);
            await env.flushMicrotasks(10);
            assert.deepEqual(calls, [0, 64, 64, 64]);
            assert.strictEqual(drawer.getState().offset, 128);
            assert.strictEqual(drawer.getState().eof, true);
            assert.ok(qs('[data-testid="tail-viewport"]', container).textContent.includes("line recovered"));

            // EOF 后停止轮询
            await env.clock.advance(500);
            await env.flushMicrotasks(10);
            assert.strictEqual(calls.length, 4);

            // 验证关闭抽屉会取消退避重试定时器
            attempt = 0;
            calls.length = 0;
            drawer.open({ job_id: "job_retry_2", state: "running", channel: "gemini" });
            await env.flushMicrotasks(10);
            await env.clock.advance(35);
            await env.flushMicrotasks(10);
            assert.deepEqual(calls, [0, 64]);
            drawer.close();
            await env.clock.advance(500);
            await env.flushMicrotasks(10);
            assert.strictEqual(calls.length, 2);

            drawer.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_tail_drawer_incremental_offset_freeze_and_eof(self) -> None:
        """Tail 抽屉增量 offset -> next_offset 拉取、联动 freezeManager 暂停/恢复、清空复制与 eof 停止轮询。"""
        contracts = load_admin_api_contracts()
        proc_sample = contracts["endpoints"]["/admin/api/monitor/processes"]["sample"]
        proc_json = json.dumps(proc_sample)

        run_esm_vm(
            f"""
            import {{ createMonitorView }} from "./features/monitor/index.js";
            import {{ createRouter }} from "./core/router.js";
            import {{ FreezeManager }} from "./store/freeze_manager.js";
            import {{ RealtimeStore }} from "./store/realtime_store.js";
            import {{ ToastManager }} from "./components/toast.js";
            import {{ qs }} from "./core/dom.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const baseSample = {proc_json};
            const tailOffsets = [];

            globalThis.fetch = env.createMockFetch({{
              fetchRoutes: {{
                "/admin/api/monitor/processes/task_mon_001/tail": (url) => {{
                  const sp = new URLSearchParams(url.split("?")[1] || "");
                  const off = Number(sp.get("offset") || 0);
                  tailOffsets.push(off);
                  if (off === 0) {{
                    return {{
                      status: 200,
                      body: {{
                        ok: true,
                        job_id: "task_mon_001",
                        state: "running",
                        offset: 0,
                        next_offset: 128,
                        total_bytes: 128,
                        eof: false,
                        lines: ["INFO boot ok", "INFO step 1"],
                      }},
                    }};
                  }}
                  return {{
                    status: 200,
                    body: {{
                      ok: true,
                      job_id: "task_mon_001",
                      state: "completed",
                      offset: 128,
                      next_offset: 256,
                      total_bytes: 256,
                      eof: true,
                      lines: ["INFO step 2 done"],
                    }},
                  }};
                }},
                "/admin/api/monitor/processes": () => ({{ status: 200, body: baseSample }}),
                "/admin/api/logs": () => ({{ status: 200, body: {{ ok: true, count: 0, has_more: false, entries: [] }} }}),
              }},
            }});

            const router = createRouter({{ initialHash: "#monitor", defaultChannel: "gemini" }});
            const toast = new ToastManager();
            const freezeManager = new FreezeManager();
            freezeManager.bindDomGuards();
            const store = new RealtimeStore({{ channel: "gemini", enableLeaderElection: false }});

            const container = env.document.createElement("div");
            env.body.appendChild(container);

            const view = createMonitorView({{ store, router, toast, freezeManager, tailPollIntervalMs: 30 }});
            view.mount(container, router.getState());
            await env.flushMicrotasks(10);

            // 打开 Tail 抽屉，首次拉取 offset=0
            await qs('[data-testid="proc-tail-task_mon_001"]', container).trigger("click");
            await env.flushMicrotasks(10);

            const drawer = qs('[data-testid="tail-drawer"]', container);
            const viewport = qs('[data-testid="tail-viewport"]', container);
            assert.strictEqual(drawer.hidden, false);
            assert.ok(viewport.textContent.includes("INFO boot ok"));
            assert.strictEqual(tailOffsets[0], 0);

            // 暂停/继续自动滚动联动 freezeManager
            const scrollBtn = qs('[data-testid="tail-scroll-toggle"]', container);
            await scrollBtn.trigger("click");
            assert.strictEqual(freezeManager.isFrozen().frozen, true);
            assert.ok(freezeManager.getReasons().includes("manual"));
            await scrollBtn.trigger("click");
            assert.strictEqual(freezeManager.isFrozen().frozen, false);

            // 复制输出
            await qs('[data-testid="tail-copy-btn"]', container).trigger("click");
            const copied = await navigator.clipboard.readText();
            assert.ok(copied.includes("INFO step 1"));

            // 清空视口后等待下一次增量轮询 (offset=128 -> eof=true)
            await qs('[data-testid="tail-clear-btn"]', container).trigger("click");
            assert.strictEqual(viewport.textContent, "");

            await env.clock.advance(40);
            assert.deepEqual(tailOffsets, [0, 128]);
            assert.ok(viewport.textContent.includes("INFO step 2 done"));

            // EOF 后应停止轮询：再推进 100ms 不应有新请求
            await env.clock.advance(100);
            assert.strictEqual(tailOffsets.length, 2);

            view.destroy();
            toast.destroy();
            freezeManager.destroy();
            router.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_global_logs_out_of_order_abort_and_sse_batch_freeze_focus(self) -> None:
        """全局日志筛选防乱序 (seq + AbortController)、global_logs 250ms 合批追加与冻结期间保护搜索焦点。"""
        run_esm_vm(
            """
            import { createMonitorView } from "./features/monitor/index.js";
            import { createRouter } from "./core/router.js";
            import { FreezeManager } from "./store/freeze_manager.js";
            import { RealtimeStore } from "./store/realtime_store.js";
            import { ToastManager } from "./components/toast.js";
            import { qs } from "./core/dom.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const slowDeferred = env.createDeferred();
            const fastDeferred = env.createDeferred();
            let slowAborted = false;

            globalThis.fetch = env.createMockFetch({
              fetchRoutes: {
                "/admin/api/monitor/processes": () => ({
                  status: 200,
                  body: {
                    ok: true,
                    channel: "gemini",
                    auto_kill_anomalies: false,
                    summary: { running: 0, anomaly: 0, warning: 0, healthy: 0, recent_anomaly_finished: 0, by_category: {} },
                    processes: [],
                    has_more: false,
                  },
                }),
                "/admin/api/logs": (url, opts) => {
                  const sp = new URLSearchParams(url.split("?")[1] || "");
                  const q = sp.get("q") || "";
                  if (q === "slow") {
                    if (opts && opts.signal) {
                      opts.signal.addEventListener("abort", () => { slowAborted = true; });
                    }
                    return slowDeferred.promise;
                  }
                  if (q === "fast") {
                    return fastDeferred.promise;
                  }
                  return {
                    status: 200,
                    body: {
                      ok: true,
                      count: 1,
                      has_more: false,
                      entries: [{ ts: "09:00:00", level: "INFO", logger: "gw", msg: "initial_boot_log" }],
                    },
                  };
                },
              },
            });

            const router = createRouter({ initialHash: "#monitor", defaultChannel: "gemini" });
            const toast = new ToastManager();
            const freezeManager = new FreezeManager();
            freezeManager.bindDomGuards();
            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });

            const container = env.document.createElement("div");
            env.body.appendChild(container);

            const view = createMonitorView({ store, router, toast, freezeManager, logBatchIntervalMs: 30 });
            view.mount(container, router.getState());
            await env.flushMicrotasks(10);

            const logsList = qs('[data-testid="logs-list"]', container);
            const searchInput = qs('[data-testid="logs-search-input"]', container);
            assert.ok(logsList.textContent.includes("initial_boot_log"));

            // 乱序测试：先触发 slow 请求，再触发 fast 请求 -> slow 被 abort，fast 先返回，slow 即使后返回也被 seq 丢弃
            searchInput.value = "slow";
            await searchInput.trigger("input");
            searchInput.value = "fast";
            await searchInput.trigger("input");

            assert.strictEqual(slowAborted, true);
            fastDeferred.resolve({
              status: 200,
              body: {
                ok: true,
                count: 1,
                has_more: false,
                entries: [{ ts: "09:01:00", level: "ERROR", logger: "gw", msg: "fast_hit" }],
              },
            });
            await env.flushMicrotasks(10);
            slowDeferred.resolve({
              status: 200,
              body: {
                ok: true,
                count: 1,
                has_more: false,
                entries: [{ ts: "09:00:30", level: "INFO", logger: "gw", msg: "slow_stale" }],
              },
            });
            await env.flushMicrotasks(10);
            assert.ok(logsList.textContent.includes("fast_hit"));
            assert.strictEqual(logsList.textContent.includes("slow_stale"), false);

            // 清空筛选以便接收后续 SSE
            searchInput.value = "";
            await searchInput.trigger("input");
            await env.flushMicrotasks(10);

            // 聚焦搜索框触发 FreezeManager，推送 SSE global_logs 应暂存且不重建搜索框 DOM
            env.document.activeElement = searchInput;
            await env.document.trigger("focusin");
            assert.strictEqual(freezeManager.isFrozen().frozen, true);

            store._applyEnvelope({
              v: 1,
              channel: "gemini",
              epoch: 1,
              seq: 10,
              ts: 1765000010,
              topic: "global_logs",
              op: "append",
              data: { lines: ["ERROR sse_buffered_line"] },
            });

            await env.clock.advance(50);
            assert.strictEqual(qs('[data-testid="logs-search-input"]', container), searchInput);
            assert.strictEqual(env.document.activeElement, searchInput);
            assert.strictEqual(logsList.textContent.includes("sse_buffered_line"), false);
            assert.ok(freezeManager.getStatus().pendingCount >= 1);

            // 失焦后自动 flush 渲染 SSE 追加日志
            env.document.activeElement = null;
            await env.document.trigger("focusout");
            await env.flushMicrotasks(10);
            assert.ok(logsList.textContent.includes("sse_buffered_line"));

            view.destroy();
            toast.destroy();
            freezeManager.destroy();
            router.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_global_logs_pagination_stops_at_cap(self):
        run_esm_vm(
            """
            import { createGlobalLogsPanel } from "./features/monitor/global_logs.js";
            const env = globalThis.__ESM_ENV__, assert = globalThis.__ESM_ASSERT__;
            let requests = 0;
            globalThis.fetch = env.createMockFetch({
              fetchRoutes: { "/admin/api/logs": () => {
                ++requests;
                return { status: 200, body: { ok: true, has_more: true, entries: Array(500).fill("log") } };
              } },
            });
            const panel = createGlobalLogsPanel({ channel: "gemini" });
            panel.mount(env.body);
            await env.flushMicrotasks(10);
            const more = env.getByTestId("logs-load-more");
            assert.strictEqual(more.hidden, false);
            await more.click();
            assert.strictEqual(panel.getState().count, 1000);
            assert.strictEqual(more.hidden, true);
            await more.click();
            assert.strictEqual(requests, 2);
            panel.destroy();
            env.assertNoLeaks();
            """, base_dir=V2_DIR, test_as_module=True,
        )

    def test_global_logs_sse_incremental_malformed_and_safe_copy(self) -> None:
        """普通日志增量关键词筛选、畸形字段及文本渲染与复制。"""
        run_esm_vm(
            """
            import { createGlobalLogsPanel } from "./features/monitor/global_logs.js";
            import { RealtimeStore } from "./store/realtime_store.js";
            import { qs } from "./core/dom.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            globalThis.fetch = env.createMockFetch({
              fetchRoutes: {
                "/admin/api/logs": () => ({
                  status: 200,
                  body: { ok: true, count: 0, has_more: false, entries: [] },
                }),
              },
            });

            const store = new RealtimeStore({ channel: "all", enableLeaderElection: false });
            const container = env.document.createElement("div");
            env.body.appendChild(container);
            const panel = createGlobalLogsPanel({ store, channel: "all", batchIntervalMs: 20 });
            panel.mount(container);
            await env.flushMicrotasks(10);

            const searchInput = qs('[data-testid="logs-search-input"]', container);
            const logsList = qs('[data-testid="logs-list"]', container);

            searchInput.value = "index_ready";
            await searchInput.trigger("input");
            await env.flushMicrotasks(10);
            store._applyEnvelope({
              v: 1, channel: "all", epoch: 1, seq: 1, ts: 1765000001,
              topic: "global_logs", op: "append",
              data: { lines: [
                { event: "index_ready", logger: "gw.fs", msg: "index built" },
                { event: "index_stale", logger: "gw.fs", msg: "index stale" },
              ] },
            });
            await env.clock.advance(30);
            assert.ok(logsList.textContent.includes("index built"));
            assert.ok(!logsList.textContent.includes("index stale"));

            searchInput.value = "";
            await searchInput.trigger("input");
            await env.flushMicrotasks(10);
            store._applyEnvelope({
              v: 1, channel: "all", epoch: 1, seq: 2, ts: 1765000002,
              topic: "global_logs", op: "append",
              data: { lines: [
                null,
                { event: "fallback_event", level: null, ts: {}, logger: { bad: 1 }, msg: { private: "opaque-field" } },
                { event: "literal_event", level: "WARN", logger: "gw.fs", msg: "<em>literal log</em>" },
              ] },
            });
            await env.clock.advance(30);

            const renderedText = logsList.textContent;
            assert.ok(renderedText.includes("fallback_event"));
            assert.ok(renderedText.includes("<em>literal log</em>"));
            assert.ok(!renderedText.includes("[object Object]"));
            assert.ok(!renderedText.includes("opaque-field"));
            assert.strictEqual(qs("em", container), null);

            await panel.copyLogs();
            const copied = env.clipboard.getText();
            assert.ok(copied.includes("[WARN] gw.fs <em>literal log</em>"));
            assert.ok(!copied.includes("opaque-field"));

            panel.destroy();
            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_shell_lifecycle_integration_and_channel_update(self) -> None:
        """与 createAppShell 视图生命周期兼容：mount -> update -> 切换路由自动 unmount -> destroy 零泄漏。"""
        run_esm_vm(
            """
            import { createMonitorView } from "./features/monitor/index.js";
            import { createAppShell } from "./components/shell.js";
            import { createRouter } from "./core/router.js";
            import { createThemeManager } from "./core/theme.js";
            import { FreezeManager } from "./store/freeze_manager.js";
            import { RealtimeStore } from "./store/realtime_store.js";
            import { ToastManager } from "./components/toast.js";
            import { qs } from "./core/dom.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const requestedChannels = [];

            globalThis.fetch = env.createMockFetch({
              fetchRoutes: {
                "/admin/api/monitor/processes": (url) => {
                  const sp = new URLSearchParams(url.split("?")[1] || "");
                  requestedChannels.push(sp.get("channel"));
                  return {
                    status: 200,
                    body: { ok: true, channel: sp.get("channel") || "gemini", auto_kill_anomalies: false, summary: { running: 0, anomaly: 0, warning: 0, healthy: 0 }, processes: [], has_more: false },
                  };
                },
                "/admin/api/logs": () => ({ status: 200, body: { ok: true, count: 0, has_more: false, entries: [] } }),
              },
            });

            const router = createRouter({ initialHash: "#monitor", defaultChannel: "gemini" });
            const theme = createThemeManager();
            const toast = new ToastManager();
            const freezeManager = new FreezeManager();
            freezeManager.bindDomGuards();
            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });

            const root = env.document.createElement("div");
            env.body.appendChild(root);

            const monitorView = createMonitorView();
            const shell = createAppShell({
              store,
              router,
              theme,
              toast,
              freezeManager,
              views: { monitor: monitorView },
            });
            shell.mount(root);
            await env.flushMicrotasks(10);
            assert.ok(qs('[data-testid="monitor-view"]', root));
            assert.ok(requestedChannels.includes("gemini"));

            // 主工作区只订阅 Gemini，设置页单独管理 Dot。
            assert.strictEqual(qs('[data-testid="channel-tab-chatgpt"]', root), null);
            assert.strictEqual(requestedChannels.includes("chatgpt"), false);

            // 切换到 tasks 触发 monitor 视图 unmount
            await qs('[data-testid="nav-tasks"]', root).trigger("click");
            assert.strictEqual(qs('[data-testid="monitor-view"]', root), null);

            shell.destroy();
            toast.destroy();
            freezeManager.destroy();
            theme.destroy();
            router.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_structured_anomaly_objects_render_chinese_not_object_object(self) -> None:
        """结构化异常对象应渲染 label 而非 [object Object]，去重非零退出徽章并规范操作列结构。"""
        run_esm_vm(
            """
            import { createProcessTable } from "./features/monitor/process_table.js";
            import { qs } from "./core/dom.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const common = {
              channel: "gemini", kind: "command", category: "command", project: "gemini-gateway",
              state: "completed", health_status: "anomaly",
            };
            const exitAnomaly = (type, code) => ({
              type, label: `非零退出 (退出码 ${code})`, severity: "critical",
              detail: `任务以 completed 结束（exit_code=${code}, reason=-）`,
            });
            const processRows = () => [
              { ...common, job_id: "job_bad_001", command: "pytest -q", exit_code: 1, duration_ms: 4200,
                anomalies: [exitAnomaly("completed", 1)] },
              { ...common, job_id: "job_bad_002", command: "pytest -k slow", exit_code: 2, duration_ms: 9100,
                anomalies: [
                  exitAnomaly("non_zero_exit", 2),
                  { type: "silent_hang", label: "输出静默超时", severity: "warning", detail: "超过 300s 无输出" },
                ] },
            ];
            globalThis.fetch = env.createMockFetch({
              fetchRoutes: {
                "/admin/api/monitor/processes": () => ({ status: 200, body: { ok: true, processes: processRows() } }),
              },
            });

            const container = env.document.createElement("div");
            env.body.appendChild(container);
            const table = createProcessTable({ channel: "gemini" });
            table.mount(container);
            await env.flushMicrotasks(10);

            const row = qs('[data-testid="proc-row-job_bad_001"]', container);
            assert.ok(row, "应渲染异常进程行");
            assert.ok(!row.textContent.includes("[object Object]"), "严禁出现 [object Object]");
            assert.ok(row.textContent.includes("退出异常 (1)"), "状态徽章应显示中文退出异常");
            assert.ok(!row.textContent.includes("非零退出 (退出码 1)"), "主胶囊已含退出码时不应重复渲染非零退出徽章");
            assert.strictEqual(qs(".gw-mon-proc-anomalies", row), null, "无其余独立异常时不应渲染空异常容器");
            const killBtn = qs('[data-testid="proc-kill-job_bad_001"]', container);
            assert.strictEqual(killBtn.hidden, true, "已结束进程应隐藏终止按钮");

            const actionsTd = qs("td.gw-mon-proc-cell-actions", row);
            const actionsWrap = qs(".gw-mon-proc-actions", row);
            assert.ok(actionsTd, "操作列 td 应使用 gw-mon-proc-cell-actions");
            assert.ok(actionsWrap && actionsWrap.tagName === "DIV", "gw-mon-proc-actions 应挂在内层 div 而非 td");
            assert.strictEqual(actionsWrap.parentNode, actionsTd, "gw-mon-proc-actions 应位于 td.gw-mon-proc-cell-actions 内部");

            const row2 = qs('[data-testid="proc-row-job_bad_002"]', container);
            assert.ok(row2, "应渲染混合异常进程行");
            assert.ok(!row2.textContent.includes("[object Object]"), "严禁出现 [object Object]");
            assert.ok(row2.textContent.includes("退出异常 (2)"), "状态徽章应显示退出异常 (2)");
            assert.ok(!row2.textContent.includes("非零退出 (退出码 2)"), "应过滤语义重复的非零退出条目");
            assert.ok(row2.textContent.includes("输出静默超时"), "应保留并显示其他独立结构化异常的中文 label");

            table.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_monitor_and_base_css_layout_guards(self) -> None:
        """基础样式与监控表样式应包含 hidden 隐藏与防列挤压护栏。"""
        required = {
            V2_DIR / "styles/base.css": ("[hidden]", "display: none !important;"),
            V2_DIR / "styles/components.css": ("white-space: nowrap;",),
            MONITOR_DIR / "styles.css": (
                ".gw-mon-proc-cell-main", ".gw-mon-proc-cell-status", ".gw-mon-proc-metrics",
                ".gw-mon-proc-cell-actions", "flex-wrap: nowrap;",
            ),
        }
        for path, selectors_and_rules in required.items():
            css = path.read_text(encoding="utf-8")
            for marker in selectors_and_rules:
                with self.subTest(path=path.name, marker=marker):
                    self.assertIn(marker, css)
