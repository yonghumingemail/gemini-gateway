"""Admin V2 设置页：允许 Gemini 唤起 Dot（官方事件）Node VM 行为测试。

覆盖 DEV_QUALITY_GATE 防线 2 的 5 类前端交互边界：
1. 首次读取、仅官方 MCP 事件的设置请求及通道隔离；
2. 异步竞态与取消（旧请求晚归不覆盖新态、写防重入、切通道/销毁取消）；
3. 错误降级与状态回滚（503/500/403/网络异常/响应不匹配不伪造成功态）；
4. TTL（7200 / 28800 / null）与双通道写权限 SSE 联动、0ms 急停关闭。
"""
from __future__ import annotations

import unittest

from tests.helpers.node_vm_harness import ADMIN_STATIC_DIR, run_esm_vm

V2_DIR = ADMIN_STATIC_DIR / "v2"


class TestAdminDotWakeupUI(unittest.TestCase):
    def test_official_events_config_and_channel_isolation(self) -> None:
        """默认 Gemini 工作区可管理独立的 Dot 配置，读写不带浏览器配置。"""
        run_esm_vm(
            """
            import { createProjectsPanel } from "./features/settings/projects_panel.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;
            const actionCalls = [];
            let channel = "gemini";

            globalThis.fetch = async (url, options = {}) => {
              if (url === "/admin/live_state?channel=all&topics=projects") {
                return {
                  ok: true,
                  status: 200,
                  json: async () => ({
                    ok: true,
                    channels: {
                      gemini: { allow_write: true },
                      chatgpt: { allow_write: true },
                    },
                  }),
                };
              }
              assert.strictEqual(url, "/admin/api/action");
              assert.strictEqual(options.method, "POST");
              assert.strictEqual(options.headers["X-Gateway-CSRF"], "1");
              const body = JSON.parse(options.body);
              actionCalls.push(body);
              if (body.op === "get_dot_wakeup") {
                return {
                  ok: true,
                  status: 200,
                  json: async () => ({
                    ok: true,
                    enabled: false,
                    expires_at: null,
                    allowed_client_id: "",
                    max_turns: 4,
                  }),
                };
              }
              if (body.op === "set_dot_wakeup") {
                return {
                  ok: true,
                  status: 200,
                  json: async () => ({
                    ok: true,
                    enabled: body.enabled,
                    ttl_s: body.ttl_s,
                    expires_at: body.enabled ? Date.now() / 1000 + body.ttl_s : null,
                    allowed_client_id: "gemini-cli",
                    max_turns: 4,
                  }),
                };
              }
              throw new Error("unexpected op: " + body.op);
            };

            const store = { getState: () => ({ channel, data: { live_state: { projects: [], allow_write: true } } }) };
            const host = env.document.createElement("div");
            env.body.appendChild(host);
            const panel = createProjectsPanel({ store });
            panel.mount(host);
            await env.flushMicrotasks();

            // 默认页直接展示 Dot 设置，不需切到网页 ChatGPT 通道。
            assert.ok(!env.queryByTestId("review-card"));
            const card = env.getByTestId("dot-wakeup-card");
            assert.ok(card.textContent.includes("允许 Gemini 唤起 Dot"));
            assert.ok(card.textContent.includes("plan / review"));
            assert.ok(card.textContent.includes("服务端不逐工具拦截"));
            assert.ok(card.textContent.includes("禁止递归派发"));

            const getCalls = actionCalls.filter((c) => c.op === "get_dot_wakeup");
            assert.strictEqual(getCalls.length, 1);
            assert.deepStrictEqual({ ...getCalls[0] }, { op: "get_dot_wakeup", channel: "chatgpt" });

            const statusEl = env.getByTestId("dot-wakeup-status");
            assert.ok(!env.queryByTestId("dot-wakeup-url"));
            assert.ok(!env.queryByTestId("dot-wakeup-delivery-mode"));
            const toggleBtn = env.getByTestId("dot-wakeup-toggle");
            const saveBtn = env.getByTestId("dot-wakeup-save");

            // 开启只提交开关与默认 2 小时有效期。
            assert.strictEqual(statusEl.textContent, "已关闭");
            assert.ok(card.textContent.includes("官方 MCP 事件"));
            assert.strictEqual(toggleBtn.disabled, false);
            assert.strictEqual(saveBtn.disabled, false);
            await toggleBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(statusEl.textContent, "已开启");
            const firstSet = actionCalls.find((c) => c.op === "set_dot_wakeup");
            assert.deepStrictEqual({ ...firstSet }, {
              op: "set_dot_wakeup", channel: "chatgpt", enabled: true, ttl_s: 7200,
            });
            await toggleBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(statusEl.textContent, "已关闭");
            assert.deepStrictEqual({ ...actionCalls.at(-1) }, {
              op: "set_dot_wakeup", channel: "chatgpt", enabled: false, ttl_s: null,
            });

            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_async_race_cancellation_reentrancy_and_unmount(self) -> None:
        """边界 2：异步竞态取消（旧请求晚归不覆盖新态）、写防重入、切通道与销毁中止挂起请求。"""
        run_esm_vm(
            f"""
            import {{ createProjectsPanel }} from "./features/settings/projects_panel.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            function deferred() {{
              let resolve, reject;
              const promise = new Promise((res, rej) => {{ resolve = res; reject = rej; }});
              return {{ promise, resolve, reject }};
            }}

            const pendingGets = [];
            const pendingSets = [];
            let channel = "chatgpt";

            globalThis.fetch = (url, options = {{}}) => {{
              if (url === "/admin/live_state?channel=all&topics=projects") {{
                return Promise.resolve({{
                  ok: true,
                  status: 200,
                  json: async () => ({{
                    ok: true,
                    channels: {{ gemini: {{ allow_write: true }}, chatgpt: {{ allow_write: true }} }},
                  }}),
                }});
              }}
              const body = JSON.parse(options.body || "{{}}");
              if (body.op === "get_dot_wakeup") {{
                const d = deferred();
                pendingGets.push({{ ...d, signal: options.signal, body }});
                return d.promise;
              }}
              if (body.op === "set_dot_wakeup") {{
                const d = deferred();
                pendingSets.push({{ ...d, signal: options.signal, body }});
                return d.promise;
              }}
              throw new Error("unexpected url/op: " + url);
            }};

            const store = {{ getState: () => ({{ channel, data: {{ live_state: {{ projects: [], allow_write: true }} }} }}) }};
            const host = env.document.createElement("div");
            env.body.appendChild(host);
            const panel = createProjectsPanel({{ store }});
            panel.mount(host);
            await env.flushMicrotasks();

            // 1. 首次 get_dot_wakeup (#1) 挂起，点击刷新发起 #2
            assert.strictEqual(pendingGets.length, 1);
            assert.strictEqual(pendingGets[0].signal.aborted, false);
            env.getByTestId("dot-wakeup-refresh").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(pendingGets.length, 2);
            // 旧请求 #1 的 AbortSignal 必须已被中止
            assert.strictEqual(pendingGets[0].signal.aborted, true);
            assert.strictEqual(pendingGets[1].signal.aborted, false);

            // 新请求 #2 先返回已关闭和当前客户端标签。
            pendingGets[1].resolve({{
              ok: true,
              status: 200,
              json: async () => ({{
                ok: true,
                enabled: false,
                expires_at: null,
                allowed_client_id: "client-new",
                max_turns: 6,
              }}),
            }});
            await env.flushMicrotasks();
            assert.strictEqual(env.getByTestId("dot-wakeup-status").textContent, "已关闭");
            assert.ok(env.getByTestId("dot-wakeup-meta").textContent.includes("client-new"));

            // 旧请求 #1 忽略 abort 后晚归，绝不得覆盖 #2 的新态。
            pendingGets[0].resolve({{
              ok: true,
              status: 200,
              json: async () => ({{
                ok: true,
                enabled: true,
                expires_at: 1765009999,
                allowed_client_id: "client-stale",
                max_turns: 99,
              }}),
            }});
            await env.flushMicrotasks();
            assert.strictEqual(env.getByTestId("dot-wakeup-status").textContent, "已关闭");
            assert.ok(env.getByTestId("dot-wakeup-meta").textContent.includes("client-new"));
            assert.strictEqual(env.getByTestId("dot-wakeup-toggle").getAttribute("aria-checked"), "false");

            // 2. 写操作防重入：连点两次「开启」只发 1 次 set_dot_wakeup
            const toggleBtn = env.getByTestId("dot-wakeup-toggle");
            toggleBtn.trigger("click");
            assert.strictEqual(env.getByTestId("dot-wakeup-status").textContent, "保存中…");
            assert.strictEqual(toggleBtn.disabled, true);
            toggleBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(pendingSets.length, 1);

            // 3. 在途写请求未返回前切换通道，必须中止在途请求并丢弃晚归响应
            const inFlightSet = pendingSets[0];
            assert.strictEqual(inFlightSet.signal.aborted, false);
            channel = "gemini";
            panel.update();
            assert.strictEqual(inFlightSet.signal.aborted, true);
            assert.ok(env.getByTestId("dot-wakeup-card"));
            inFlightSet.resolve({{
              ok: true,
              status: 200,
              json: async () => ({{
                ok: true,
                enabled: true,
                expires_at: null,
                allowed_client_id: "",
                max_turns: 6,
              }}),
            }});
            await env.flushMicrotasks();

            // 换页后默认工作区也有 Dot 卡片；模拟中途挂起的请求忽略 abort 并晚归。
            const intermediateGet = pendingGets.at(-1);
            // 4. 切回 chatgpt 触发新拉取后立即 destroy，确认 signal 中止且零泄漏
            channel = "chatgpt";
            panel.update();
            await env.flushMicrotasks();
            const lastGet = pendingGets[pendingGets.length - 1];
            assert.notStrictEqual(intermediateGet, lastGet);
            assert.strictEqual(intermediateGet.signal.aborted, true);
            intermediateGet.resolve({{ ok: true, status: 200, json: async () => ({{ ok: true, enabled: false }}) }});
            panel.destroy();
            assert.strictEqual(lastGet.signal.aborted, true);
            lastGet.resolve({{
              ok: true,
              status: 200,
              json: async () => ({{
                ok: true,
                enabled: true,
                expires_at: null,
                allowed_client_id: "",
                max_turns: 4,
              }}),
            }});
            await env.flushMicrotasks();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_error_degradation_and_state_rollback(self) -> None:
        """边界 3：接口异常/非 200/响应失配/403 拒绝时不伪造成功态，严格回滚 UI 且可恢复重试。"""
        run_esm_vm(
            f"""
            import {{ createProjectsPanel }} from "./features/settings/projects_panel.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            let mode = "init_503";
            let serverEnabled = false;
            let geminiWrite = true;
            let chatgptWrite = true;

            globalThis.fetch = async (url, options = {{}}) => {{
              if (url === "/admin/live_state?channel=all&topics=projects") {{
                return {{
                  ok: true,
                  status: 200,
                  json: async () => ({{
                    ok: true,
                    channels: {{
                      gemini: {{ allow_write: geminiWrite }},
                      chatgpt: {{ allow_write: chatgptWrite }},
                    }},
                  }}),
                }};
              }}
              const body = JSON.parse(options.body || "{{}}");
              if (body.op === "get_dot_wakeup") {{
                if (mode === "init_503") {{
                  return {{
                    ok: false,
                    status: 503,
                    json: async () => ({{ ok: false, error_code: "DOT_SETTING_UNAVAILABLE", error: "raw-db-err" }}),
                  }};
                }}
                if (mode === "bad_payload") {{
                  return {{ ok: true, status: 200, json: async () => ({{ ok: true, enabled: "false" }}) }};
                }}
                return {{
                  ok: true,
                  status: 200,
                  json: async () => ({{
                    ok: true,
                    enabled: serverEnabled,
                    expires_at: null,
                    allowed_client_id: "",
                    max_turns: 5,
                  }}),
                }};
              }}
              if (body.op === "set_dot_wakeup") {{
                if (mode === "set_500") {{
                  return {{
                    ok: false,
                    status: 500,
                    json: async () => ({{ ok: false, error_code: "INTERNAL_ERR", error: "secret-stack-trace" }}),
                  }};
                }}
                if (mode === "set_network") {{
                  throw new Error("socket hang up");
                }}
                if (mode === "set_mismatch") {{
                  return {{
                    ok: true,
                    status: 200,
                    json: async () => ({{
                      ok: true,
                      enabled: !body.enabled,
                      expires_at: null,
                      allowed_client_id: "",
                      max_turns: 5,
                    }}),
                  }};
                }}
                if (mode === "set_invalid_setting") {{
                  return {{
                    ok: false,
                    status: 400,
                    json: async () => ({{ ok: false, error_code: "INVALID_DOT_SETTING", error: "INVALID_DOT_SETTING" }}),
                  }};
                }}
                if (mode === "set_403_write_off") {{
                  geminiWrite = false;
                  return {{
                    ok: false,
                    status: 403,
                    json: async () => ({{ ok: false, error_code: "DOT_DENIED", error: "do-not-echo" }}),
                  }};
                }}
                serverEnabled = body.enabled;
                return {{
                  ok: true,
                  status: 200,
                  json: async () => ({{
                    ok: true,
                    enabled: serverEnabled,
                    expires_at: serverEnabled ? 1765007200 : null,
                    allowed_client_id: "gemini-cli",
                    max_turns: 5,
                  }}),
                }};
              }}
              throw new Error("unexpected op: " + body.op);
            }};

            const store = {{ getState: () => ({{ channel: "chatgpt", data: {{ live_state: {{ projects: [], allow_write: true }} }} }}) }};
            const host = env.document.createElement("div");
            env.body.appendChild(host);
            const panel = createProjectsPanel({{ store }});
            panel.mount(host);
            await env.flushMicrotasks();

            const statusEl = env.getByTestId("dot-wakeup-status");
            const detailEl = env.getByTestId("dot-wakeup-detail");
            const toggleBtn = env.getByTestId("dot-wakeup-toggle");
            const refreshBtn = env.getByTestId("dot-wakeup-refresh");

            // 1. 首次拉取 503：状态未知、禁用开关、展示错误且不泄露原始串、刷新按钮可用
            assert.strictEqual(statusEl.textContent, "状态未知");
            assert.strictEqual(toggleBtn.disabled, true);
            assert.strictEqual(refreshBtn.disabled, false);
            assert.ok(detailEl.textContent.includes("无法读写 Dot 唤醒设置"));
            assert.ok(!detailEl.textContent.includes("raw-db-err"));

            // 2. 畸形响应体同样降级为状态未知
            mode = "bad_payload";
            await refreshBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(statusEl.textContent, "状态未知");
            assert.strictEqual(toggleBtn.disabled, true);

            // 3. 恢复正常读取
            mode = "ok";
            await refreshBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(statusEl.textContent, "已关闭");
            assert.strictEqual(toggleBtn.disabled, false);
            assert.strictEqual(toggleBtn.textContent, "开启");
            assert.strictEqual(detailEl.textContent, "");

            // 4. 开启遭遇 500 / 网络断开 / 响应失配：不伪造开启态、回滚按钮且不永久禁用
            for (const failMode of ["set_500", "set_network", "set_mismatch"]) {{
              mode = failMode;
              await toggleBtn.trigger("click");
              await env.flushMicrotasks();
              assert.strictEqual(statusEl.textContent, "保存失败");
              assert.strictEqual(toggleBtn.getAttribute("aria-checked"), "false");
              assert.strictEqual(toggleBtn.textContent, "开启");
              assert.strictEqual(toggleBtn.disabled, false, "失败回滚后不应永久禁用: " + failMode);
              assert.ok(detailEl.textContent.includes("上次确认：已关闭"));
              assert.ok(!detailEl.textContent.includes("secret-stack-trace"));
            }}

            // 后端仍会拒绝无效 TTL；回显可读解释而非原始接口响应。
            mode = "set_invalid_setting";
            await toggleBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(statusEl.textContent, "保存失败");
            assert.ok(detailEl.textContent.includes("TTL/参数无效"));
            assert.strictEqual(toggleBtn.getAttribute("aria-checked"), "false");

            // 5. 403 拒绝开启：自动诊断双通道写开关关闭，提示具体原因并禁用开启
            mode = "set_403_write_off";
            await toggleBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(statusEl.textContent, "保存失败");
            assert.ok(detailEl.textContent.includes("Gemini 通道的写入总开关已关闭"));
            assert.ok(!detailEl.textContent.includes("do-not-echo"));
            assert.strictEqual(toggleBtn.disabled, true);

            // 6. 写开关恢复后刷新并成功开启
            geminiWrite = true;
            mode = "ok";
            await refreshBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(toggleBtn.disabled, false);
            await toggleBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(statusEl.textContent, "已开启");
            assert.strictEqual(toggleBtn.getAttribute("aria-checked"), "true");

            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_ttl_dual_write_sse_linkage_and_zero_ms_emergency_stop(self) -> None:
        """边界 4 & 5：TTL（7200/28800/null）联动、过期时间展示、双通道写权限守卫与 0ms 急停关闭。"""
        run_esm_vm(
            f"""
            import {{ createProjectsPanel }} from "./features/settings/projects_panel.js";
            import {{ RealtimeStore }} from "./store/realtime_store.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const setPayloads = [];
            let geminiWrite = false;
            let chatgptWrite = true;
            let state = {{
              enabled: false,
              expires_at: null,
              allowed_client_id: "gemini-cli",
              max_turns: 8,
            }};

            globalThis.fetch = async (url, options = {{}}) => {{
              if (url === "/admin/live_state?channel=all&topics=projects") {{
                return {{
                  ok: true,
                  status: 200,
                  json: async () => ({{
                    ok: true,
                    channels: {{
                      gemini: {{ allow_write: geminiWrite }},
                      chatgpt: {{ allow_write: chatgptWrite }},
                    }},
                  }}),
                }};
              }}
              const body = JSON.parse(options.body || "{{}}");
              if (body.op === "get_dot_wakeup") {{
                return {{ ok: true, status: 200, json: async () => ({{ ok: true, ...state }}) }};
              }}
              if (body.op === "set_dot_wakeup") {{
                setPayloads.push(body);
                state = {{
                  ...state,
                  enabled: body.enabled,
                  ttl_s: body.ttl_s,
                  expires_at: body.enabled && body.ttl_s !== null ? 1765000000 + body.ttl_s : null,
                }};
                return {{ ok: true, status: 200, json: async () => ({{ ok: true, ...state }}) }};
              }}
              throw new Error("unexpected fetch: " + url);
            }};

            const store = new RealtimeStore({{ channel: "chatgpt", enableLeaderElection: false }});
            store._applyEnvelope({{
              topic: "live_state",
              op: "snapshot",
              data: {{ projects: ["demo"], allow_write: true }},
            }});

            const host = env.document.createElement("div");
            env.body.appendChild(host);
            const panel = createProjectsPanel({{ store }});
            panel.mount(host);
            await env.flushMicrotasks();

            const toggleBtn = env.getByTestId("dot-wakeup-toggle");
            const saveBtn = env.getByTestId("dot-wakeup-save");
            const ttlSelect = env.getByTestId("dot-wakeup-ttl");
            const guardEl = env.getByTestId("dot-wakeup-write-guard");
            const metaEl = env.getByTestId("dot-wakeup-meta");
            const statusEl = env.getByTestId("dot-wakeup-status");

            // 1. 初始 Gemini 写开关关闭：关闭态必须禁用开启并显示原因
            assert.strictEqual(toggleBtn.disabled, true);
            assert.strictEqual(guardEl.hidden, false);
            assert.ok(guardEl.textContent.includes("Gemini 通道的写入总开关已关闭"));
            await toggleBtn.trigger("click");
            assert.strictEqual(setPayloads.length, 0);

            // 2. 开启 Gemini 写权限并刷新，选择 8 小时 TTL（28800）开启全自动
            geminiWrite = true;
            await env.getByTestId("dot-wakeup-refresh").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(guardEl.hidden, true);
            assert.strictEqual(toggleBtn.disabled, false);

            ttlSelect.value = "28800";
            ttlSelect.trigger("change");
            await toggleBtn.trigger("click");
            await env.flushMicrotasks();

            assert.strictEqual(setPayloads.length, 1);
            assert.deepStrictEqual({{ ...setPayloads[0] }}, {{
              op: "set_dot_wakeup",
              channel: "chatgpt",
              enabled: true,
              ttl_s: 28800,
            }});
            assert.strictEqual(statusEl.textContent, "已开启");
            assert.strictEqual(toggleBtn.textContent, "关闭");
            assert.strictEqual(toggleBtn.getAttribute("aria-checked"), "true");
            assert.ok(metaEl.textContent.includes("有效期至："));
            assert.ok(metaEl.textContent.includes("单次对话上限 8 轮"));
            assert.ok(metaEl.textContent.includes("允许客户端：gemini-cli"));

            // 3. 切换为 null（手动关闭前一直有效）并保存配置
            ttlSelect.value = "";
            ttlSelect.trigger("change");
            await saveBtn.trigger("click");
            await env.flushMicrotasks();

            assert.strictEqual(setPayloads.length, 2);
            assert.strictEqual(setPayloads[1].ttl_s, null);
            assert.strictEqual(setPayloads[1].enabled, true);
            assert.ok(metaEl.textContent.includes("手动关闭前一直有效"));

            // 双写门禁启用后生效，但不能阻止已开启态的 0ms 急停。
            chatgptWrite = false;
            store._applyEnvelope({{
              topic: "live_state",
              op: "patch",
              data: {{ allow_write: false }},
            }});

            assert.strictEqual(guardEl.hidden, false);
            assert.ok(guardEl.textContent.includes("0ms 急停"));
            assert.strictEqual(saveBtn.disabled, true);
            assert.strictEqual(toggleBtn.disabled, false);
            assert.strictEqual(toggleBtn.textContent, "关闭");

            // No await before the assertion: dispatching disable must not wait for a state read.
            const stopping = toggleBtn.trigger("click");
            assert.strictEqual(setPayloads.length, 3);
            assert.deepStrictEqual({{ ...setPayloads[2] }}, {{
              op: "set_dot_wakeup",
              channel: "chatgpt",
              enabled: false,
              ttl_s: null,
            }});
            await stopping;
            await env.flushMicrotasks();
            assert.strictEqual(statusEl.textContent, "已关闭");
            // 关闭后因 ChatGPT 写权限仍关闭，再次开启按钮自动禁用
            assert.strictEqual(toggleBtn.textContent, "开启");
            assert.strictEqual(toggleBtn.disabled, true);

            panel.destroy();
            store.stop();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_save_ttl_while_closed_backfill_and_nonblocking_stop(self) -> None:
        """关闭态保存 TTL、TTL 回填、过期文案及慢 live_state 下的 0ms 急停。"""
        run_esm_vm(
            f"""
            import {{ createProjectsPanel }} from "./features/settings/projects_panel.js";

            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            function deferred() {{
              let resolve, reject;
              const promise = new Promise((res, rej) => {{ resolve = res; reject = rej; }});
              return {{ promise, resolve, reject }};
            }}

            const setPayloads = [];
            const liveStateCalls = [];
            let hangLiveState = false;
            let getResp = {{
              ok: true,
              enabled: false,
              ttl_s: 7200,
              expires_at: null,
              allowed_client_id: "",
              max_turns: 4,
            }};

            globalThis.fetch = (url, options = {{}}) => {{
              if (url === "/admin/live_state?channel=all&topics=projects") {{
                if (hangLiveState) {{
                  const d = deferred();
                  // 在 signal 中止时主动 reject AbortError，便于 assertNoLeaks 验证清理干净
                  if (options.signal) {{
                    options.signal.addEventListener("abort", () => {{
                      const err = new Error("Aborted");
                      err.name = "AbortError";
                      d.reject(err);
                    }}, {{ once: true }});
                  }}
                  liveStateCalls.push({{ ...d, signal: options.signal }});
                  return d.promise;
                }}
                return Promise.resolve({{
                  ok: true,
                  status: 200,
                  json: async () => ({{
                    ok: true,
                    channels: {{ gemini: {{ allow_write: true }}, chatgpt: {{ allow_write: true }} }},
                  }}),
                }});
              }}
              const body = JSON.parse(options.body || "{{}}");
              if (body.op === "get_dot_wakeup") {{
                return Promise.resolve({{ ok: true, status: 200, json: async () => ({{ ...getResp }}) }});
              }}
              if (body.op === "set_dot_wakeup") {{
                setPayloads.push(body);
                getResp = {{
                  ...getResp,
                  enabled: body.enabled,
                  ttl_s: body.ttl_s,
                  expires_at: body.enabled && body.ttl_s !== null ? Math.floor(Date.now() / 1000) + body.ttl_s : null,
                }};
                return Promise.resolve({{ ok: true, status: 200, json: async () => ({{ ...getResp }}) }});
              }}
              throw new Error("unexpected fetch: " + url);
            }};

            const store = {{ getState: () => ({{ channel: "chatgpt", data: {{ live_state: {{ projects: [], allow_write: true }} }} }}) }};
            const host = env.document.createElement("div");
            env.body.appendChild(host);
            const panel = createProjectsPanel({{ store }});
            panel.mount(host);
            await env.flushMicrotasks();

            const ttlSelect = env.getByTestId("dot-wakeup-ttl");
            const saveBtn = env.getByTestId("dot-wakeup-save");
            const toggleBtn = env.getByTestId("dot-wakeup-toggle");
            const refreshBtn = env.getByTestId("dot-wakeup-refresh");
            const statusEl = env.getByTestId("dot-wakeup-status");
            const metaEl = env.getByTestId("dot-wakeup-meta");

            // 关闭态保存 8h TTL，保持 Dot 派发关闭。
            ttlSelect.value = "28800";
            ttlSelect.trigger("change");
            assert.strictEqual(saveBtn.disabled, false);
            await saveBtn.trigger("click");
            await env.flushMicrotasks();

            assert.strictEqual(setPayloads.length, 1);
            assert.deepStrictEqual({{ ...setPayloads[0] }}, {{
              op: "set_dot_wakeup",
              channel: "chatgpt",
              enabled: false,
              ttl_s: 28800,
            }});
            assert.strictEqual(statusEl.textContent, "已关闭");
            assert.strictEqual(toggleBtn.getAttribute("aria-checked"), "false");

            // 2. 服务端已开启 8h（返回 ttl_s: 28800），刷新后下拉回填 "28800"，再次保存不静默缩为 7200
            const future8h = Math.floor(Date.now() / 1000) + 25000;
            getResp = {{
              ok: true,
              enabled: true,
              ttl_s: 28800,
              expires_at: future8h,
              allowed_client_id: "gemini-cli",
              max_turns: 4,
            }};
            ttlSelect.value = "7200";
            await refreshBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(ttlSelect.value, "28800");
            await saveBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(setPayloads[1].ttl_s, 28800);

            // 3. 服务端不返回 ttl_s 但有 >2h 剩余时间的 expires_at：按剩余时间回填 "28800" 不缩为 2h
            getResp = {{
              ok: true,
              enabled: true,
              expires_at: Math.floor(Date.now() / 1000) + 20000,
              allowed_client_id: "gemini-cli",
              max_turns: 4,
            }};
            ttlSelect.value = "7200";
            await refreshBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(ttlSelect.value, "28800");

            // 4. expires_at 已过期时展示「（已过期）」文案
            getResp = {{
              ok: true,
              enabled: true,
              ttl_s: 7200,
              expires_at: Math.floor(Date.now() / 1000) - 60,
              allowed_client_id: "gemini-cli",
              max_turns: 4,
            }};
            await refreshBtn.trigger("click");
            await env.flushMicrotasks();
            assert.ok(metaEl.textContent.includes("（已过期）"), "应展示已过期文案: " + metaEl.textContent);

            // 5. 慢 live_state 挂起时绝不阻塞 get_dot_wakeup 渲染与已开启态 0ms 急停按钮
            hangLiveState = true;
            getResp = {{
              ok: true,
              enabled: true,
              ttl_s: null,
              expires_at: null,
              allowed_client_id: "gemini-cli",
              max_turns: 4,
            }};
            await refreshBtn.trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(liveStateCalls.length, 1);
            assert.strictEqual(liveStateCalls[0].signal.aborted, false);
            // 即使 live_state 尚未返回，主状态与急停关闭按钮已 0ms 就绪
            assert.strictEqual(statusEl.textContent, "已开启");
            assert.strictEqual(ttlSelect.value, "");
            assert.strictEqual(toggleBtn.textContent, "关闭");
            assert.strictEqual(toggleBtn.disabled, false);

            // 点击急停关闭：立即发出 enabled: false 并中止挂起的 live_state
            const stopping = toggleBtn.trigger("click");
            assert.strictEqual(liveStateCalls[0].signal.aborted, true);
            assert.deepStrictEqual({{ ...setPayloads.at(-1) }}, {{
              op: "set_dot_wakeup", channel: "chatgpt", enabled: false, ttl_s: null,
            }});
            await stopping;
            await env.flushMicrotasks();
            assert.strictEqual(statusEl.textContent, "已关闭");

            panel.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
        )

    def test_default_page_dot_write_controls_and_same_named_clients(self):
        run_esm_vm("""
            import {createProjectsPanel} from "./features/settings/projects_panel.js";
            import {createBackupsOauthPanel} from "./features/settings/backups_oauth_panel.js";
            const env = globalThis.__ESM_ENV__, assert = globalThis.__ESM_ASSERT__;
            const req = [], root = env.document.createElement("div");
            env.body.appendChild(root);
            let allow = false, writable = false;
            const project = {name:"demo", root:"/example"};
            const grant = "a".repeat(32);
            globalThis.fetch = async (url, opts = {}) => {
              const body = opts.body && JSON.parse(opts.body);
              req.push({url, body});
              let data;
              if (url.startsWith("/admin/api/web_fs_access?")) {
                data = {ok:true, channel:url.split("=").pop(), allow_write:allow, projects:[project],
                  migration_required:false, migration_revision:"1", migration_changes:[], project_write_cas:true,
                  writable_projects:writable ? ["demo"] : [], inherited_projects:[], stale_projects:[]};
              } else if (url.includes("/admin/live_state?channel=all")) {
                data = {ok:true, channels:{gemini:{allow_write:true},chatgpt:{allow_write:allow}}};
              } else if (url === "/admin/api/action") {
                assert.strictEqual(body.channel, "chatgpt");
                if (body.op === "get_dot_wakeup") data={ok:true, enabled:false};
                else if (body.op === "toggle_write") {
                  allow = body.enabled;
                  data={ok:true, op:body.op, channel:body.channel, allow_write:allow};
                } else {
                  assert.strictEqual(body.op, "toggle_project_write");
                  assert.strictEqual(body.expected_root, project.root);
                  assert.strictEqual(body.expected_enabled, writable);
                  writable = body.enabled;
                  data={ok:true, op:body.op, channel:body.channel, name:body.name, writable_projects:writable?["demo"]:[]};
                }
              } else if (url.startsWith("/admin/api/oauth/clients?channel=")) {
                data={ok:true, channel:url.split("=").pop(), clients:[{client_name:"both",client_id:"same"}]};
              } else if (url === "/admin/api/oauth/diagnostics") {
                data={ok:true,channels:["gemini","chatgpt"].map(channel => ({channel, grants:[{grant_id:grant,client_id:"same"}]}))};
              } else if (url.includes("/admin/api/oauth/revoke")) {
                assert.deepStrictEqual({...body}, {client_id:"same",grant_id:grant,channel:"chatgpt"});
                data={ok:true,channel:body.channel,token_count:1};
              } else throw new Error("unexpected route "+url);
              return {ok:true,status:200,json:async()=>data};
            };
            const ctx={store:{getState:()=>({channel:"gemini",data:{live_state:{projects:[],allow_write:true}}})}};
            const click = id => env.getByTestId(id).trigger("click");
            const panel = createProjectsPanel(ctx);
            panel.mount(root); await env.flushMicrotasks(50);
            assert.strictEqual(env.getByTestId("dot-toggle-write").getAttribute("aria-checked"), "false");
            await click("dot-toggle-write"); await env.flushMicrotasks(50);
            assert.strictEqual(allow,true);
            assert.strictEqual(env.getByTestId("dot-toggle-write").getAttribute("aria-checked"), "true");
            await click("dot-toggle-project-write-demo"); await env.flushMicrotasks(50);
            assert.strictEqual(writable,true);
            assert.strictEqual(env.getByTestId("dot-toggle-project-write-demo").getAttribute("aria-checked"),"true");
            panel.destroy();
            const oauth=createBackupsOauthPanel(ctx); oauth.mount(root);
            await env.flushMicrotasks(50);
            assert.ok(env.getByTestId("oauth-client-same"));
            assert.ok(env.getByTestId("oauth-client-chatgpt-same"));
            const dlg=click("btn-revoke-grant-chatgpt-"+grant); await env.flushMicrotasks();
            await click("modal-action");
            assert.ok(env.getByTestId("two-stage-preview").textContent.includes("chatgpt"));
            assert.strictEqual(req.filter(r=>r.url.endsWith("/revoke-grant")).length,0);
            await click("modal-action"); await dlg;
            assert.strictEqual(req.filter(r=>r.url.endsWith("/revoke-grant")).length,1);
            oauth.destroy(); env.assertNoLeaks();
        """, base_dir=V2_DIR, test_as_module=True)


if __name__ == "__main__":
    unittest.main()
