import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { createMockBrowserEnv } from "./helpers/dom_shim.js";
import { createEsmBrowser } from "./helpers/esm_browser.mjs";

// Real product modules see the same browser globals as the Python ESM worker,
// but only inside their fresh VM context, never on Node's global object.
function browserTest(name, run) {
  test(name, async () => {
    const { env, importModule } = createEsmBrowser({ baseDir: "admin_static/v2" });
    await run(env, importModule);
    await env.flushMicrotasks();
    env.assertNoLeaks();
  });
}

test("the browser VM tracks resources scheduled from a microtask", async () => {
  const hostSetTimeout = globalThis.setTimeout;
  const hostCreateObjectURL = URL.createObjectURL;
  const { env, context } = createEsmBrowser();
  const cancel = await vm.runInContext(`
    (async () => {
      await Promise.resolve();
      const timer = setTimeout(() => {}, 100);
      const interval = setInterval(() => {}, 100);
      const frame = requestAnimationFrame(() => {});
      const onResize = () => {};
      window.addEventListener("resize", onResize);
      return () => {
        clearTimeout(timer);
        clearInterval(interval);
        cancelAnimationFrame(frame);
        window.removeEventListener("resize", onResize);
      };
    })()
  `, context);
  assert.throws(() => env.assertNoLeaks(), (error) => {
    assert.strictEqual(error.name, "LeakAssertionError");
    assert.match(error.message, /Active setTimeout timers: 1/);
    assert.match(error.message, /Active setInterval timers: 1/);
    assert.match(error.message, /Active requestAnimationFrame callbacks: 1/);
    assert.match(error.message, /Orphan window listener "resize": 1/);
    return true;
  });

  cancel();
  env.assertNoLeaks();
  await env.clock.advance(100);
  env.assertNoLeaks();
  assert.strictEqual(globalThis.setTimeout, hostSetTimeout);
  assert.strictEqual(URL.createObjectURL, hostCreateObjectURL);
  assert.strictEqual(vm.runInContext("URL.createObjectURL()", context), "blob:mock-url");
});

browserTest("router navigates deep links and switches channels", async (env, importModule) => {
  const { createRouter, parseHash } = await importModule("./core/router.js");
  const deep = parseHash("#task=task_abc_01");
  assert.strictEqual(deep.route, "tasks");
  assert.strictEqual(deep.params.task, "task_abc_01");

  const router = createRouter({ initialHash: "#monitor?tab=logs", defaultChannel: "gemini" });
  assert.strictEqual(router.getState().route, "monitor");
  assert.strictEqual(router.getState().params.tab, "logs");

  const seen = [];
  const unsub = router.subscribe((st) => seen.push(`${st.route}:${st.channel}:${st.params.task || ""}`));

  router.navigate("#task=task_xyz_99");
  router.setChannel("chatgpt");
  router.navigate("#settings");

  assert.deepStrictEqual(seen, [
    "tasks:gemini:task_xyz_99",
    "tasks:chatgpt:task_xyz_99",
    "settings:chatgpt:",
  ]);

  unsub();
  router.destroy();
});

browserTest("theme follows system changes and persists the chosen mode", async (env, importModule) => {
  const { createThemeManager } = await importModule("./core/theme.js");
  const theme = createThemeManager();
  assert.strictEqual(theme.getTheme().mode, "system");
  assert.strictEqual(theme.getTheme().resolved, "light");
  assert.strictEqual(env.body.getAttribute("data-theme"), "light");

  // 系统切换为暗色时，system 模式自动同步
  env.setMatchMedia("(prefers-color-scheme: dark)", true);
  assert.strictEqual(theme.getTheme().resolved, "dark");
  assert.strictEqual(env.body.getAttribute("data-theme"), "dark");

  // 显式切为 light 并持久化
  theme.setTheme("light");
  assert.strictEqual(env.window.localStorage.getItem("gw_v2_theme"), "light");
  assert.strictEqual(env.body.getAttribute("data-theme"), "light");

  theme.destroy();
});

browserTest("freeze manager queues patches and resumes in order", async (env, importModule) => {
  const { FreezeManager } = await importModule("./store/freeze_manager.js");
  const fm = new FreezeManager();
  fm.bindDomGuards();

  const log = [];
  fm.enqueue(() => log.push("immediate"));
  assert.deepStrictEqual(log, ["immediate"]);

  fm.lock("manual");
  assert.strictEqual(fm.isFrozen().frozen, true);
  fm.enqueue(() => log.push("p1"));
  fm.enqueue(() => log.push("p2"));
  assert.strictEqual(fm.getStatus().pendingCount, 2);
  assert.deepStrictEqual(log, ["immediate"]);

  fm.unlock("manual");
  assert.strictEqual(fm.getStatus().pendingCount, 0);
  assert.deepStrictEqual(log, ["immediate", "p1", "p2"]);

  // 焦点位于可编辑控件时自动冻结
  const input = env.document.createElement("input");
  env.body.appendChild(input);
  env.document.activeElement = input;
  fm.enqueue(() => log.push("while-editing"));
  assert.strictEqual(fm.getStatus().pendingCount, 1);

  env.document.activeElement = null;
  fm.checkAndFlush();
  assert.deepStrictEqual(log, ["immediate", "p1", "p2", "while-editing"]);

  fm.destroy();
});

browserTest("a locked render waits and the DOM helper builds a badge", async (env, importModule) => {
  const { FreezeManager } = await importModule("./store/freeze_manager.js");
  const { el } = await importModule("./core/dom.js");
  const fm = new FreezeManager();
  fm.lock("manual");
  let ran = false;
  fm.enqueue(() => { ran = true; });
  assert.strictEqual(ran, false);
  assert.strictEqual(fm.getStatus().pendingCount, 1);

  fm.unlock("manual");
  assert.strictEqual(ran, true);
  assert.strictEqual(fm.getStatus().pendingCount, 0);

  const node = el("span", { className: "gw-badge" }, "ok");
  assert.strictEqual(node.textContent, "ok");
  fm.destroy();
});

test("DOM events, selectors and accessible queries", async () => {
  const env = createMockBrowserEnv({ preloadCommon: false });
  const doc = env.document;
  const parent = doc.createElement("div");
  parent.id = "panel";
  parent.className = "card active";
  const child = doc.createElement("button");
  child.id = "save-btn";
  child.className = "btn primary";
  child.setAttribute("data-testid", "save-action");
  child.setAttribute("aria-label", "Save Changes");
  child.textContent = "Save";
  parent.appendChild(child);
  env.body.appendChild(parent);

  // 1) 捕获 -> 目标 -> 冒泡顺序 + stopPropagation
  const order = [];
  parent.addEventListener("click", () => order.push("parent-capture"), { capture: true });
  child.addEventListener("click", (e) => {
    order.push("child-target");
    e.preventDefault();
  });
  parent.addEventListener("click", () => order.push("parent-bubble"));

  const ev1 = await child.trigger("click");
  assert.deepStrictEqual(order, ["parent-capture", "child-target", "parent-bubble"]);
  assert.strictEqual(ev1.defaultPrevented, true);

  // stopPropagation 阻止冒泡到 parent
  const order2 = [];
  const stopChild = doc.createElement("span");
  parent.appendChild(stopChild);
  stopChild.addEventListener("click", (e) => {
    order2.push("stop-child");
    e.stopPropagation();
  });
  await stopChild.trigger("click");
  assert.deepStrictEqual(order2, ["stop-child"]);

  // 2) { once: true } 与 { signal } 自动解绑
  let onceCount = 0;
  let sigCount = 0;
  const ac = new env.sandbox.AbortController();
  child.addEventListener("custom", () => { onceCount += 1; }, { once: true });
  child.addEventListener("custom", () => { sigCount += 1; }, { signal: ac.signal });
  await child.trigger("custom");
  ac.abort();
  await child.trigger("custom");
  assert.strictEqual(onceCount, 1);
  assert.strictEqual(sigCount, 1);

  // 3) 增强选择器引擎：复合选择器、:not()、:has()、>、closest()
  assert.strictEqual(
    doc.querySelector('div.card.active > button.btn.primary[data-testid="save-action"]'),
    child
  );
  assert.strictEqual(doc.querySelector("div:has(> button.primary)"), parent);
  assert.strictEqual(doc.querySelector("button:not(.disabled)"), child);
  assert.strictEqual(child.closest(".card"), parent);

  // 4) 语义查询器：getByRole / getByLabelText / getByTestId
  assert.strictEqual(doc.getByRole("button", { name: /Save/ }), child);
  assert.strictEqual(doc.getByTestId("save-action"), child);

  const lbl = doc.createElement("label");
  lbl.setAttribute("for", "token-input");
  lbl.textContent = "API Token";
  const input = doc.createElement("input");
  input.id = "token-input";
  input.setAttribute("type", "text");
  env.body.appendChild(lbl);
  env.body.appendChild(input);
  assert.strictEqual(doc.getByLabelText("API Token"), input);
  assert.strictEqual(doc.getByRole("textbox"), input);
  assert.strictEqual(doc.queryByTestId("missing"), null);
  assert.throws(() => doc.getByTestId("missing"), /Unable to find/);
});

test("dialog cancel, Escape and return value", async () => {
  const env = createMockBrowserEnv({ preloadCommon: false });
  const doc = env.document;
  const dlg = doc.createElement("dialog");
  doc.body.appendChild(dlg);
  assert.strictEqual(dlg.open, false);

  let closeCount = 0;
  let cancelCount = 0;
  let blockCancel = true;
  dlg.addEventListener("close", () => { closeCount += 1; });
  dlg.addEventListener("cancel", (e) => {
    cancelCount += 1;
    if (blockCancel) e.preventDefault();
  });

  dlg.showModal();
  assert.strictEqual(dlg.open, true);
  assert.strictEqual(dlg.getAttribute("open"), "");
  assert.throws(() => dlg.showModal(), /InvalidStateError|already has an 'open'/);

  // Esc 被 cancel.preventDefault() 拦截时应保持打开
  await doc.trigger("keydown", { key: "Escape" });
  assert.strictEqual(cancelCount, 1);
  assert.strictEqual(dlg.open, true);

  // 允许 cancel 后 Esc 应自动 close()
  blockCancel = false;
  await doc.trigger("keydown", { key: "Escape" });
  assert.strictEqual(cancelCount, 2);
  assert.strictEqual(dlg.open, false);
  assert.strictEqual(closeCount, 1);

  // show() + close(returnValue)
  dlg.show();
  assert.strictEqual(dlg.open, true);
  dlg.close("confirmed");
  assert.strictEqual(dlg.open, false);
  assert.strictEqual(dlg.returnValue, "confirmed");
  assert.strictEqual(closeCount, 2);
});

browserTest("router tolerates malformed percent-encoding in #task= hash", async (env, importModule) => {
  const { createRouter, parseHash } = await importModule("./core/router.js");
  const bad = parseHash("#task=%");
  assert.strictEqual(bad.route, "tasks");
  assert.strictEqual(bad.params.task, "%");

  const router = createRouter({ initialHash: "#task=%E0%A4%A" });
  assert.strictEqual(router.getState().route, "tasks");
  assert.strictEqual(router.getState().params.task, "%E0%A4%A");
  router.destroy();
});

browserTest("dom helper blocks case-variant dangerous attrs and unsafe URL schemes", async (env, importModule) => {
  const { el } = await importModule("./core/dom.js");
  assert.throws(() => el("div", { InnerHTML: "<b>x</b>" }), /危险 DOM 属性/);
  assert.throws(() => el("div", { OUTERHTML: "<b>x</b>" }), /危险 DOM 属性/);
  assert.throws(() => el("button", { ONCLICK: "alert(1)" }), /字符串事件属性/);
  assert.throws(() => el("a", { href: "  JavaScript:alert(1)" }), /危险 URL 协议/);
  assert.throws(() => el("img", { SRC: "vbscript:msgbox(1)" }), /危险 URL 协议/);

  let clicked = 0;
  const btn = el("button", { OnClick: () => { clicked += 1; } }, "go");
  await btn.trigger("click");
  assert.strictEqual(clicked, 1);

  const safeLink = el("a", { href: "https://example.com" }, "ok");
  assert.strictEqual(safeLink.getAttribute("href"), "https://example.com");
});

browserTest("workflow log download uses CSRF fetch + blob URL and revokes it", async (env, importModule) => {
  const { createWorkflowPanel } = await importModule("./features/tasks/workflow_panel.js");
  const calls = [];
  let createdBlob = null;
  let revokedUrl = null;
  let clickedHref = null;

  const origCreateEl = env.document.createElement.bind(env.document);
  env.document.createElement = (tag) => {
    const node = origCreateEl(tag);
    if (String(tag).toLowerCase() === "a") {
      node.click = () => { clickedHref = node.getAttribute("href"); };
    }
    return node;
  };
  env.sandbox.URL.createObjectURL = (blob) => {
    createdBlob = blob;
    return "blob:workflow-log-test";
  };
  env.sandbox.URL.revokeObjectURL = (url) => {
    revokedUrl = url;
  };
  env.sandbox.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    if (String(url).includes("/workflow")) {
      return {
        ok: false,
        status: 404,
        json: async () => ({ ok: false, code: "WORKFLOW_NOT_FOUND", error: "not found" }),
      };
    }
    if (String(url).includes("download=1")) {
      return {
        ok: true,
        status: 200,
        blob: async () => ({ kind: "mock-blob", text: "raw log" }),
        text: async () => "raw log",
      };
    }
    return {
      ok: true,
      status: 200,
      json: async () => ({ ok: true, log: "line-a\nline-b\n", start_offset: 0, has_more_earlier: false }),
    };
  };

  const panel = createWorkflowPanel({ channel: "gemini" });
  env.body.appendChild(panel.el);
  await panel.load({ task_id: "task_dl_1", title: "Demo", state: "completed" });
  await env.flushMicrotasks();

  const dlBtn = env.getByTestId("workflow-log-download-btn");
  assert.strictEqual(dlBtn.tagName, "BUTTON");
  await dlBtn.trigger("click");
  await env.flushMicrotasks();

  const dlCall = calls.find((c) => c.url.includes("download=1"));
  assert.ok(dlCall, "应发起带 download=1 的 fetch 请求");
  assert.strictEqual(dlCall.init.credentials, "same-origin");
  assert.strictEqual(dlCall.init.headers["X-Gateway-CSRF"], "1");
  assert.ok(createdBlob, "应调用 URL.createObjectURL");
  assert.strictEqual(clickedHref, "blob:workflow-log-test");
  assert.strictEqual(revokedUrl, "blob:workflow-log-test");

  panel.destroy();
});

browserTest("realtime store releases Web Lock on 401/403 and notifies followers", async (env, importModule) => {
  const { RealtimeStore } = await importModule("./store/realtime_store.js");

  // 最小 BroadcastChannel + Web Locks 沙箱桩，验证 Leader 401 释放锁并广播 auth_error
  const channels = new Map();
  class MockBC {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      if (!channels.has(name)) channels.set(name, new Set());
      channels.get(name).add(this);
    }
    postMessage(data) {
      for (const peer of channels.get(this.name) || []) {
        if (peer !== this && typeof peer.onmessage === "function") {
          peer.onmessage({ data });
        }
      }
    }
    close() {
      channels.get(this.name)?.delete(this);
    }
  }
  env.sandbox.BroadcastChannel = MockBC;

  const lockState = { held: false, waiters: [], releasedCount: 0 };
  env.sandbox.navigator.locks = {
    request(_name, opts, cb) {
      const signal = opts && opts.signal;
      return new Promise((resolve, reject) => {
        const tryAcquire = () => {
          if (signal && signal.aborted) {
            reject(new Error("AbortError"));
            return;
          }
          if (!lockState.held) {
            lockState.held = true;
            Promise.resolve(cb()).finally(() => {
              lockState.held = false;
              lockState.releasedCount += 1;
              while (lockState.waiters.length) {
                const next = lockState.waiters.shift();
                if (!lockState.held) {
                  next();
                  break;
                }
              }
            }).then(resolve, reject);
          } else {
            lockState.waiters.push(tryAcquire);
            if (signal) {
              signal.addEventListener("abort", () => {
                const idx = lockState.waiters.indexOf(tryAcquire);
                if (idx >= 0) lockState.waiters.splice(idx, 1);
                reject(new Error("AbortError"));
              }, { once: true });
            }
          }
        };
        tryAcquire();
      });
    },
  };

  let sseRequests = 0;
  const authStatuses = { leader: null, follower: null };
  const fakeFetch = async (url) => {
    if (String(url).includes("/admin/events")) {
      sseRequests += 1;
      return { ok: false, status: 401, body: null };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };

  const leader = new RealtimeStore({
    channel: "gemini",
    enableLeaderElection: true,
    fetchImpl: fakeFetch,
    onAuthError: (status) => { authStatuses.leader = status; },
  });
  const follower = new RealtimeStore({
    channel: "gemini",
    enableLeaderElection: true,
    fetchImpl: fakeFetch,
    onAuthError: (status) => { authStatuses.follower = status; },
  });

  leader.start();
  follower.start();
  await env.flushMicrotasks(20);

  assert.strictEqual(leader.getState().connectionState, "auth_error");
  assert.strictEqual(follower.getState().connectionState, "auth_error");
  assert.strictEqual(authStatuses.leader, 401);
  assert.strictEqual(authStatuses.follower, 401);
  assert.strictEqual(lockState.held, false, "Leader 遇到 401 后必须释放 Web Lock");
  assert.strictEqual(lockState.releasedCount, 1);
  assert.strictEqual(sseRequests, 1, "Follower 收到 auth_error 后不得再次接管发起 SSE");

  leader.stop();
  follower.stop();
});

browserTest("monitor view opens tailDrawer automatically for #monitor?job= deep link", async (env, importModule) => {
  const { createMonitorView } = await importModule("./features/monitor/index.js");
  const { RealtimeStore } = await importModule("./store/realtime_store.js");
  const tailCalls = [];

  env.sandbox.fetch = async (url) => {
    const s = String(url);
    if (s.includes("/tail")) {
      tailCalls.push(s);
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true, lines: ["step ok"], next_offset: 7, total_bytes: 7, state: "completed", eof: true }),
      };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true, items: [], summary: { running: 0, anomaly: 0 } }) };
  };

  const store = new RealtimeStore({ channel: "gemini", enableLeaderElection: false });
  const root = env.document.createElement("div");
  env.body.appendChild(root);

  const view = createMonitorView({ store });
  view.mount(root, { route: "monitor", channel: "gemini", params: { job: "job_verify_42" } });
  await env.flushMicrotasks();

  assert.strictEqual(env.getByTestId("tail-drawer").hidden, false);
  assert.ok(env.getByTestId("tail-title").textContent.includes("job_verify_42"));
  assert.ok(tailCalls.some((u) => u.includes("job_verify_42") && u.includes("channel=gemini")));

  view.update({ route: "monitor", channel: "chatgpt", params: { job: "job_verify_99" } });
  await env.flushMicrotasks();
  assert.ok(env.getByTestId("tail-title").textContent.includes("job_verify_99"));
  assert.ok(tailCalls.some((u) => u.includes("job_verify_99") && u.includes("channel=chatgpt")));

  view.destroy();
  store.stop();
});

test("esm_browser evicts moduleCache entry when mod.link throws", async () => {
  const { importModule } = createEsmBrowser({
    baseDir: "admin_static/v2",
    moduleSources: {
      "broken.js": "import './does_not_exist.js'; export const ok = 1;",
    },
  });
  await assert.rejects(() => importModule("broken.js"), /ESM module not found/);
  await assert.rejects(() => importModule("broken.js"), /ESM module not found/);
});

browserTest("dom.js rejects control-char obfuscated javascript/vbscript href and src", async (_env, importModule) => {
  const { el } = await importModule("./core/dom.js");
  assert.throws(() => el("a", { href: "java\tscript:alert(1)" }), { name: "TypeError", message: /危险 URL 协议属性/ });
  assert.throws(() => el("a", { href: " \x00java\nscript:alert(1)" }), { name: "TypeError", message: /危险 URL 协议属性/ });
  assert.throws(() => el("img", { src: "vb\tscript:msgbox(1)" }), { name: "TypeError", message: /危险 URL 协议属性/ });
  const safe = el("a", { href: "https://example.com" }, "ok");
  assert.strictEqual(safe.getAttribute("href"), "https://example.com");
});
