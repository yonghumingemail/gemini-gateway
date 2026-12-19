"""Phase 2-Frontend (F0) ESM Node VM 行为测试：覆盖 core / store / components / shell / main。"""
from __future__ import annotations

import json
import unittest

from tests.helpers.node_vm_harness import (
    ADMIN_STATIC_DIR,
    load_admin_api_contracts,
    run_esm_vm,
)

V2_DIR = ADMIN_STATIC_DIR / "v2"


class TestAdminV2Phase2Core(unittest.TestCase):
    def test_v2_module_inventory(self) -> None:
        js_files = sorted(V2_DIR.rglob("*.js"))
        self.assertGreaterEqual(len(js_files), 12)

    def test_dom_builder_and_safety_guards(self) -> None:
        """core/dom.js: 安全构建、事件绑定、dataset/boolean/ref，以及拒绝 innerHTML 与字符串事件。"""
        run_esm_vm(
            """
            import { el, clear, setChildren, qs, qsa } from "./core/dom.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            let clicked = 0;
            let refNode = null;
            const btn = el(
              "button",
              {
                type: "button",
                className: ["gw-btn", "gw-btn--primary"],
                dataset: { action: "save" },
                "aria-label": "Save Item",
                disabled: false,
                ref: (n) => { refNode = n; },
                onClick: () => { clicked += 1; },
              },
              "保存",
              el("span", { className: "badge" }, "1")
            );
            env.body.appendChild(btn);
            assert.strictEqual(refNode, btn);
            assert.strictEqual(btn.dataset.action, "save");
            assert.strictEqual(btn.getAttribute("aria-label"), "Save Item");
            assert.strictEqual(qs("button.gw-btn", env.body), btn);
            assert.strictEqual(qsa("span.badge", env.body).length, 1);

            await btn.trigger("click");
            assert.strictEqual(clicked, 1);
            let submitted = 0;
            const form = env.body.appendChild(el("form", { onSubmit(e) { ++submitted; e.preventDefault(); } }));
            const send = form.appendChild(el("button", { type: "submit" }));
            send.focus();
            await send.click();
            assert.strictEqual(submitted, 1);
            send.disabled = true;
            await send.click();
            assert.strictEqual(submitted, 1);
            env.body.removeChild(form);
            assert.strictEqual(env.document.activeElement, env.body);

            assert.throws(() => el("div", { innerHTML: "<b>x</b>" }), TypeError);
            assert.throws(() => el("div", { onClick: "alert(1)" }), TypeError);

            setChildren(btn, ["已更新"]);
            assert.strictEqual(btn.textContent, "已更新");
            clear(btn);
            assert.strictEqual(btn.children.length, 0);
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_http_csrf_error_envelope_401_and_abort(self) -> None:
        """core/http.js: CSRF 头、结构化 ApiError、401 防重入回调与 AbortSignal。"""
        contracts = load_admin_api_contracts()
        err_sample = contracts["error_envelope"]["sample"]
        err_json = json.dumps(err_sample)
        run_esm_vm(
            f"""
            import {{ apiFetch, ApiError, setAuthExpiredHandler, resetAuthExpiredGuard }} from "./core/http.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const errSample = {err_json};

            let authHits = 0;
            setAuthExpiredHandler(() => {{ authHits += 1; }});

            const okData = await apiFetch("/admin/api/test_ok", {{
              method: "POST",
              body: {{ hello: "world" }},
            }});
            assert.strictEqual(okData.ok, true);
            assert.strictEqual(okData.count, 3);
            assert.strictEqual(env.fetchCalls[0].options.headers["X-Gateway-CSRF"], "1");
            assert.strictEqual(env.fetchCalls[0].options.headers["X-Requested-With"], "fetch");
            assert.strictEqual(env.fetchCalls[0].options.credentials, "same-origin");

            await assert.rejects(
              () => apiFetch("/admin/api/test_err"),
              (err) => err instanceof ApiError && err.code === errSample.code && err.status === 400
            );

            // 连续两次 401 只触发一次登录失效回调
            await assert.rejects(() => apiFetch("/admin/api/test_401"), (e) => e.status === 401);
            await assert.rejects(() => apiFetch("/admin/api/test_401"), (e) => e.status === 401);
            assert.strictEqual(authHits, 1);
            resetAuthExpiredGuard();

            const ac = new AbortController();
            const pending = apiFetch("/admin/api/test_slow", {{ signal: ac.signal, timeoutMs: 0 }});
            ac.abort();
            await assert.rejects(() => pending, (e) => e.name === "AbortError");

            setAuthExpiredHandler(null);
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={
                "fetchRoutes": {
                    "/admin/api/test_ok": {"status": 200, "body": {"ok": True, "count": 3}},
                    "/admin/api/test_err": {"status": 400, "body": err_sample},
                    "/admin/api/test_401": {"status": 401, "body": {"ok": False, "code": "SESSION_EXPIRED", "error": "expired"}},
                    "/admin/api/test_slow": "__PENDING__",
                }
            },
        )

    def test_http_2xx_invalid_json_throws_and_204_returns_null(self) -> None:
        """2xx 非 204 响应 JSON 解析失败时应抛 INVALID_JSON_RESPONSE，204 正常返回 null。"""
        run_esm_vm(
            """
            import { apiFetch, ApiError } from "./core/http.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            let json204Called = false;
            globalThis.fetch = async (url) => {
              if (url === "/admin/api/truncated") {
                return {
                  status: 200,
                  ok: true,
                  async json() { throw new SyntaxError("Unexpected end of JSON input"); },
                };
              }
              if (url === "/admin/api/empty_204") {
                return {
                  status: 204,
                  ok: true,
                  async json() {
                    json204Called = true;
                    throw new SyntaxError("no content");
                  },
                };
              }
              if (url === "/admin/api/bad_500") {
                return {
                  status: 500,
                  ok: false,
                  async json() { throw new SyntaxError("html error page"); },
                };
              }
              throw new Error(`unexpected ${url}`);
            };

            await assert.rejects(
              () => apiFetch("/admin/api/truncated", { method: "POST", body: { x: 1 } }),
              (err) => err instanceof ApiError && err.code === "INVALID_JSON_RESPONSE" && err.status === 200
            );

            const res204 = await apiFetch("/admin/api/empty_204", { method: "DELETE" });
            assert.strictEqual(res204, null);
            assert.strictEqual(json204Called, false);

            await assert.rejects(
              () => apiFetch("/admin/api/bad_500"),
              (err) => err instanceof ApiError && err.code === "HTTP_500" && err.status === 500
            );

            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_realtime_store_sse_resume_resync_and_401_stop(self) -> None:
        """store/realtime_store.js: fetch SSE 解析、Last-Event-ID 续传、resync 补拉、401 停重连与零泄漏。"""
        contracts = load_admin_api_contracts()
        live_sample = contracts["endpoints"]["/admin/live_state"]["sample"]
        live_topic_sample = contracts["sse_topics"]["topics"]["live_state"]["sample"]
        task_topic_sample = contracts["sse_topics"]["topics"]["tasks"]["sample"]

        live_json = json.dumps(live_sample)
        live_ev_json = json.dumps(live_topic_sample)
        task_ev_json = json.dumps(task_topic_sample)

        run_esm_vm(
            f"""
            import {{ RealtimeStore }} from "./store/realtime_store.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const liveSample = {live_json};
            const liveEv = {live_ev_json};
            const taskEv = {task_ev_json};

            const stream1 = env.createSSEStream();
            const stream2 = env.createSSEStream();
            let sseAttempt = 0;
            const sseHeadersSeen = [];

            const mockFetch = async (url, opts) => {{
              if (String(url).startsWith("/admin/events")) {{
                sseAttempt += 1;
                sseHeadersSeen.push({{ ...opts.headers }});
                if (sseAttempt === 1) {{
                  return {{ status: 200, ok: true, body: stream1.stream }};
                }}
                if (sseAttempt === 2) {{
                  return {{ status: 200, ok: true, body: stream2.stream }};
                }}
                return {{ status: 401, ok: false, json: async () => ({{ ok: false, code: "SESSION_EXPIRED" }}) }};
              }}
              return env.sandbox.fetch(url, opts);
            }};

            let authErrors = 0;
            const store = new RealtimeStore({{
              channel: "gemini",
              baseDelayMs: 50,
              maxDelayMs: 100,
              jitterRatio: 0,
              enableLeaderElection: false,
              fetchImpl: mockFetch,
              onAuthError: () => {{ authErrors += 1; }},
            }});

            const receivedTopics = [];
            store.subscribe("*", (_payload, topic) => receivedTopics.push(topic));

            store.start();
            await env.flushMicrotasks();

            stream1.push(`id: 1:1\\ndata: ${{JSON.stringify(liveEv)}}\\n\\n`);
            stream1.push(`id: 1:2\\ndata: ${{JSON.stringify(taskEv)}}\\n\\n`);
            await env.flushMicrotasks();

            assert.strictEqual(store.getState().lastEventId, "1:2");
            assert.strictEqual(store.getState().data.live_state.current_project, "demo-app");
            assert.strictEqual(store.getState().data.tasks.length, 1);

            // 模拟断线后重连并验证 Last-Event-ID 续传
            stream1.close();
            await env.flushMicrotasks();
            await env.clock.advance(60);
            await env.flushMicrotasks();

            assert.strictEqual(sseAttempt, 2);
            assert.strictEqual(sseHeadersSeen[1]["Last-Event-ID"], "1:2");

            // 收到 resync 事件触发 /admin/live_state 补拉
            stream2.push("event: resync\\ndata: {{}}\\n\\n");
            await env.flushMicrotasks();
            assert.ok(receivedTopics.includes("resync"));
            assert.ok(env.fetchCalls.some((c) => String(c.url).includes("/admin/live_state")));

            // 再次断线触发第 3 次连接返回 401 -> 立即停止重连
            stream2.close();
            await env.flushMicrotasks();
            await env.clock.advance(60);
            await env.flushMicrotasks();
            assert.strictEqual(authErrors, 1);
            assert.strictEqual(store.getState().connectionState, "auth_error");

            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={
                "fetchRoutes": {
                    "/admin/live_state?channel=gemini": {"status": 200, "body": live_sample},
                }
            },
        )

    def test_modal_two_stage_confirm_and_escape(self) -> None:
        """components/modal.js: 原生 <dialog> 两段式确认流与 Esc 关闭。"""
        run_esm_vm(
            """
            import { openTwoStageConfirm } from "./components/modal.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            let previewCalls = 0;
            let confirmCalls = 0;
            const promise = openTwoStageConfirm({
              title: "删除测试备份",
              previewFn: async () => {
                previewCalls += 1;
                return { affectedFiles: 3 };
              },
              confirmFn: async (preview) => {
                confirmCalls += 1;
                return { deleted: preview.affectedFiles };
              },
            });

            await env.flushMicrotasks();
            const actionBtn = env.getByTestId("modal-action");
            await actionBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(previewCalls, 1);
            assert.ok(env.getByTestId("two-stage-preview").textContent.includes("affectedFiles"));

            await actionBtn.trigger("click");
            const outcome = await promise;
            assert.strictEqual(confirmCalls, 1);
            assert.strictEqual(outcome.confirmed, true);
            assert.strictEqual(outcome.result.deleted, 3);

            // Esc 取消第二个弹窗
            const cancelPromise = openTwoStageConfirm({ title: "可取消弹窗" });
            await env.flushMicrotasks();
            await env.document.trigger("keydown", { key: "Escape" });
            const canceled = await cancelPromise;
            assert.strictEqual(canceled.confirmed, false);

            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_command_palette_keyboard_flow(self) -> None:
        """components/command_palette.js: Ctrl+K 唤起、模糊过滤、方向键与 Enter 执行。"""
        run_esm_vm(
            """
            import { createCommandPalette } from "./components/command_palette.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const executed = [];
            const palette = createCommandPalette({
              getItems: () => [
                { id: "go-tasks", label: "跳转到 Tasks", category: "导航", action: () => executed.push("tasks") },
                { id: "go-monitor", label: "跳转到 Monitor", category: "导航", action: () => executed.push("monitor") },
                { id: "proj-demo", label: "切换项目: demo-app", category: "项目", action: () => executed.push("demo") },
              ],
            });

            await env.document.trigger("keydown", { key: "k", ctrlKey: true });
            assert.strictEqual(palette.isOpen(), true);

            const input = env.getByTestId("palette-input");
            input.value = "mon";
            await input.trigger("input");
            assert.strictEqual(palette.getFilteredItems().length, 1);

            await input.trigger("keydown", { key: "Enter" });
            assert.strictEqual(palette.isOpen(), false);
            assert.deepStrictEqual(executed, ["monitor"]);

            palette.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_app_shell_and_main_mount_lifecycle(self) -> None:
        """components/shell.js + main.js: 完整挂载、切页、切通道、开关交互与零泄漏销毁。"""
        contracts = load_admin_api_contracts()
        live_sample = contracts["endpoints"]["/admin/live_state"]["sample"]
        live_json = json.dumps(live_sample)
        run_esm_vm(
            f"""
            import {{ mountApp }} from "./main.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const root = env.document.createElement("div");
            root.id = "gw-v2-root";
            env.body.appendChild(root);

            const writeChanges = [];
            const execChanges = [];
            const app = mountApp(root, {{
              autoStart: false,
              api: {{
                setAllowWrite: async (next) => {{ writeChanges.push(next); }},
                setExecArmed: async (next) => {{ execChanges.push(next); }},
              }},
            }});

            // 模拟收到 live_state 信封更新顶部状态栏
            app.store._applyEnvelope({{
              v: 1,
              channel: "gemini",
              epoch: 1,
              seq: 1,
              ts: 1765000000,
              topic: "live_state",
              op: "snapshot",
              data: {live_json},
            }});
            assert.strictEqual(env.getByTestId("current-project-badge").textContent, "demo-app");

            // 切换路由与通道
            await env.getByTestId("nav-monitor").trigger("click");
            assert.strictEqual(app.shell.getActiveRoute(), "monitor");
            assert.ok(env.getByTestId("kpi-running"));

            assert.ok(!env.queryByTestId("channel-tab-chatgpt"));
            assert.ok(!env.queryByTestId("channel-tab-all"));
            assert.strictEqual(app.router.getState().channel, "gemini");
            app.store._applyEnvelope({{
              channel: "gemini", topic: "live_state", op: "snapshot",
              data: {{ allow_write: true, exec_armed: true }},
            }});

            // 切换全局写权限与执行急停开关
            await env.getByTestId("toggle-allow-write").trigger("click");
            await env.getByTestId("toggle-exec-armed").trigger("click");
            await env.flushMicrotasks();
            assert.deepStrictEqual(writeChanges, [false]);
            assert.deepStrictEqual(execChanges, [false]);

            app.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_switch_discards_late_channel_reads_and_frames(self) -> None:
        run_esm_vm(
            """
            import { RealtimeStore } from "./store/realtime_store.js";
            const env = globalThis.__ESM_ENV__, assert = globalThis.__ESM_ASSERT__;
            const store = new RealtimeStore({ enableLeaderElection: false });
            const old = env.createDeferred();
            let signal;
            globalThis.fetch = (_url, opts) => { signal = opts.signal; return old.promise; };
            const read = store.refreshLiveState().catch(() => {});
            store._applyEnvelope({ topic: "tasks", op: "snapshot", data: { tasks: [{ task_id: "old" }] } });
            store.switchChannel("chatgpt");
            assert.strictEqual(signal.aborted, true);
            old.resolve({ ok: true, status: 200, json: async () => ({ current_project: "old" }) });
            await read;
            store._handleSseFrame("snapshot", "2:3", JSON.stringify({ channel: "gemini", current_project: "old" }));
            assert.strictEqual(store.getState().data.tasks.length, 0);
            assert.strictEqual(store.getState().data.live_state, null);
            assert.strictEqual(store.getState().lastEventId, null);
            store.stop();
            env.assertNoLeaks();
            """, base_dir=V2_DIR, test_as_module=True,
        )

    def test_realtime_store_raw_sse_snapshot_hydrates_live_state(self) -> None:
        """SSE 初始 event: snapshot 裸载荷应自动归一化为 live_state 并同步到顶部状态栏。"""
        run_esm_vm(
            """
            import { RealtimeStore } from "./store/realtime_store.js";
            const assert = globalThis.__ESM_ASSERT__;

            const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
            let received = null;
            store.subscribe("live_state", (env) => {
              received = env;
            });

            store._handleSseFrame(
              "snapshot",
              "1720000000000:47",
              JSON.stringify({
                ok: true,
                current_project: "gemini-gateway",
                allow_write: true,
                exec_armed: false,
              })
            );

            assert.strictEqual(store.getState().lastEventId, "1720000000000:47");
            assert.ok(received, "应触发 live_state 订阅");
            assert.strictEqual(received.topic, "live_state");
            assert.strictEqual(store.getState().data.live_state.current_project, "gemini-gateway");
            assert.strictEqual(store.getState().data.live_state.allow_write, true);
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_realtime_store_follower_hydrates_initial_live_state_with_cancel_guard(self) -> None:
        """晚开 Follower 标签页在 Leader 静默时应立即拉取首帧 live_state，且受既有取消/代次守卫保护。"""
        run_esm_vm(
            """
            import { RealtimeStore } from "./store/realtime_store.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const channels = [];
            class MockBroadcastChannel {
              constructor(name) {
                this.name = name;
                this.onmessage = null;
                this.closed = false;
                channels.push(this);
              }
              postMessage(data) {
                for (const ch of channels) {
                  if (ch !== this && !ch.closed && ch.name === this.name && typeof ch.onmessage === "function") {
                    ch.onmessage({ data });
                  }
                }
              }
              close() {
                this.closed = true;
              }
            }
            globalThis.BroadcastChannel = MockBroadcastChannel;
            // 模拟 Leader 锁已被其他标签页长期持有：永不回调授予锁，当前页停留在 follower 态
            globalThis.navigator = {
              locks: {
                request(_name, opts, _cb) {
                  return new Promise((resolve) => {
                    if (opts && opts.signal) {
                      opts.signal.addEventListener("abort", () => resolve(), { once: true });
                    }
                  });
                },
              },
            };

            // 1) Follower 立即拉取首帧 live_state 并通知订阅者
            const seenUrls = [];
            globalThis.fetch = async (url) => {
              seenUrls.push(String(url));
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  ok: true,
                  channel: "gemini",
                  current_project: "follower-proj",
                  allow_write: true,
                  exec_armed: true,
                }),
              };
            };

            const follower = new RealtimeStore({ channel: "gemini", enableLeaderElection: true });
            const received = [];
            follower.subscribe("live_state", (payload) => received.push(payload));
            follower.start();
            await env.flushMicrotasks(20);

            assert.strictEqual(follower.getState().connectionState, "follower");
            assert.strictEqual(follower.getState().isLeader, false);
            assert.ok(seenUrls.some((u) => u.includes("/admin/live_state?channel=gemini")));
            assert.strictEqual(follower.getState().data.live_state.current_project, "follower-proj");
            assert.strictEqual(follower.getState().data.live_state.allow_write, true);
            assert.strictEqual(received.length, 1);
            follower.stop();

            // 2) 取消守卫：首帧拉取在途时若先收到 Leader 广播的新 live_state，旧请求会被中止且不得回写
            const deferred = env.createDeferred();
            let capturedSignal = null;
            globalThis.fetch = (_url, opts) => {
              capturedSignal = opts.signal;
              return deferred.promise;
            };

            const follower2 = new RealtimeStore({ channel: "gemini", enableLeaderElection: true });
            const leaderBc = new MockBroadcastChannel("gw_v2_sse_gemini");
            follower2.start();
            await env.flushMicrotasks();
            assert.ok(capturedSignal && !capturedSignal.aborted);

            leaderBc.postMessage({
              type: "sse_envelope",
              envelope: {
                v: 1,
                channel: "gemini",
                epoch: 2,
                seq: 9,
                topic: "live_state",
                op: "snapshot",
                data: { current_project: "broadcast-winner", allow_write: false, exec_armed: false },
              },
            });
            assert.strictEqual(capturedSignal.aborted, true);

            deferred.resolve({
              ok: true,
              status: 200,
              json: async () => ({ current_project: "stale-follower", allow_write: true }),
            });
            await env.flushMicrotasks(20);
            assert.strictEqual(follower2.getState().data.live_state.current_project, "broadcast-winner");
            assert.strictEqual(follower2.getState().data.live_state.allow_write, false);

            leaderBc.close();
            follower2.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )
