# === FILE: tests/test_wave_opt_extension.py ===
"""W2-2：浏览器扩展报错透传、4 种失败态分级诊断、allowNativeFallback 与 30s 缓存行为测试。"""
from __future__ import annotations

import unittest
from pathlib import Path

from tests.helpers.node_vm_harness import run_node_vm

REPO_ROOT = Path(__file__).resolve().parent.parent
BG_JS_PATH = REPO_ROOT / "extension" / "background.js"
CONTENT_JS_PATH = REPO_ROOT / "extension" / "content.js"


class TestWaveOptExtension(unittest.TestCase):
    """W2-2 扩展分级诊断与缓存 Node VM 行为测试。"""

    def test_02_background_status_four_failure_modes(self) -> None:
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const code = fs.readFileSync(bgPath, "utf8");

function createBgEnv(fetchImpl, nativeImpl) {
  let onMessageListener = null;
  let nativeCalls = 0;

  const sandbox = {
    console,
    URL,
    Date,
    setTimeout,
    clearTimeout,
    AbortController,
    fetch: fetchImpl,
    chrome: {
      alarms: {
        create() {},
        onAlarm: { addListener() {} },
      },
      runtime: {
        onMessage: { addListener(fn) { onMessageListener = fn; } },
        onConnect: { addListener() {} },
        onInstalled: { addListener() {} },
        onStartup: { addListener() {} },
        connectNative() {
          const msgListeners = [];
          const discListeners = [];
          return {
            onMessage: { addListener(fn) { msgListeners.push(fn); } },
            onDisconnect: { addListener(fn) { discListeners.push(fn); } },
            postMessage(msg) {
              nativeCalls += 1;
              nativeImpl(msg, {
                reply(resp) {
                  setTimeout(() => msgListeners.forEach((fn) => fn(Object.assign({ req_id: msg.req_id }, resp))), 0);
                },
                disconnect(errMsg) {
                  sandbox.chrome.runtime.lastError = { message: errMsg };
                  setTimeout(() => {
                    discListeners.forEach((fn) => fn());
                    sandbox.chrome.runtime.lastError = null;
                  }, 0);
                },
              });
            },
            disconnect() {},
          };
        },
        sendNativeMessage(_host, msg, cb) {
          nativeCalls += 1;
          nativeImpl(msg, {
            reply(resp) { cb(resp); },
            disconnect(errMsg) {
              sandbox.chrome.runtime.lastError = { message: errMsg };
              cb(undefined);
              sandbox.chrome.runtime.lastError = null;
            },
          });
        },
        lastError: null,
        reload() {},
      },
      storage: {
        local: { get: async () => ({}), set: async () => {} },
        session: { get: async () => ({}), set: async () => {} },
      },
      cookies: { get: async () => null, set: async () => ({}) },
      tabs: {
        create: async () => ({}),
        query: async () => [],
        onUpdated: { addListener() {} },
      },
      scripting: { executeScript: async () => [] },
    },
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;

  vm.runInNewContext(code, sandbox, { filename: "background.js" });
  assert.ok(typeof onMessageListener === "function", "应注册 onMessage 监听");

  return {
    getNativeCalls: () => nativeCalls,
    sendStatus(extra) {
      return new Promise((resolve) => {
        onMessageListener(Object.assign({ type: "status" }, extra || {}), {}, resolve);
      });
    },
  };
}

(async () => {
  // 1) HTTP 401 -> AUTH_REQUIRED，且不触发 native 探测
  {
    const env = createBgEnv(
      async () => ({ ok: false, status: 401, json: async () => ({ error: "unauthorized" }) }),
      () => { throw new Error("不应调用 native"); }
    );
    const r = await env.sendStatus({ allowNativeFallback: true });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.running, false);
    assert.strictEqual(r.error_code, "AUTH_REQUIRED");
    assert.ok(r.error.includes("401") && r.error.includes("鉴权"), "401 文案应明确：" + r.error);
    assert.strictEqual(env.getNativeCalls(), 0);
  }

  // 2) HTTP 403 -> EXT_ID_NOT_REGISTERED，且不触发 native 探测
  {
    const env = createBgEnv(
      async () => ({ ok: false, status: 403, json: async () => ({ error: "forbidden origin" }) }),
      () => { throw new Error("不应调用 native"); }
    );
    const r = await env.sendStatus({ allowNativeFallback: true });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.error_code, "EXT_ID_NOT_REGISTERED");
    assert.ok(r.error.includes("403") && r.error.includes("register.ps1"), "403 文案应明确：" + r.error);
    assert.strictEqual(env.getNativeCalls(), 0);
  }

  // 2b) 网络离线 + native 返回 forbidden -> EXT_ID_NOT_REGISTERED
  {
    const env = createBgEnv(
      async () => { throw new TypeError("Failed to fetch"); },
      (_msg, port) => port.disconnect("Access to the specified native messaging host is forbidden.")
    );
    const r = await env.sendStatus({ allowNativeFallback: true });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.error_code, "EXT_ID_NOT_REGISTERED");
    assert.ok(r.error.includes("403") || r.error.includes("扩展 ID"), "native forbidden 文案：" + r.error);
    assert.strictEqual(env.getNativeCalls(), 1);
  }

  // 3) 网络离线 + native 未安装 -> NATIVE_UNAVAILABLE
  {
    const env = createBgEnv(
      async () => { throw new TypeError("Failed to fetch"); },
      (_msg, port) => port.disconnect("Specified native messaging host not found.")
    );
    const r = await env.sendStatus({ allowNativeFallback: true });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.error_code, "NATIVE_UNAVAILABLE");
    assert.strictEqual(r.native_unavailable, true);
    assert.ok(r.error.includes("Native Host 未注册") && r.error.includes("register.ps1"), "native 未安装文案：" + r.error);
    assert.strictEqual(env.getNativeCalls(), 1);
  }

  // 4) 网络离线 + native 返回口令缺失 -> CREDENTIALS_MISSING
  {
    const env = createBgEnv(
      async () => { throw new TypeError("Failed to fetch"); },
      (_msg, port) => port.reply({ ok: false, running: false, error: "credentials.json 中没有 login_password" })
    );
    const r = await env.sendStatus({ allowNativeFallback: true });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.error_code, "CREDENTIALS_MISSING");
    assert.ok(r.error.includes("口令缺失") && r.error.includes("login_password"), "口令缺失文案：" + r.error);
    assert.strictEqual(env.getNativeCalls(), 1);
  }

  // 4b) HTTP 返回口令缺失 error_code -> CREDENTIALS_MISSING
  {
    const env = createBgEnv(
      async () => ({
        ok: false,
        status: 500,
        json: async () => ({ error_code: "CREDENTIALS_MISSING", error: "credentials.json 不存在" }),
      }),
      () => { throw new Error("不应调用 native"); }
    );
    const r = await env.sendStatus({ allowNativeFallback: true });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.error_code, "CREDENTIALS_MISSING");
    assert.ok(r.error.includes("口令缺失"), "HTTP 口令缺失文案：" + r.error);
    assert.strictEqual(env.getNativeCalls(), 0);
  }

  // 5) 未传 allowNativeFallback 且网络失败 -> ok:false + GATEWAY_OFFLINE，不调 native
  {
    const env = createBgEnv(
      async () => { throw new TypeError("ECONNREFUSED"); },
      () => { throw new Error("不应调用 native"); }
    );
    const r = await env.sendStatus({});
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.running, false);
    assert.strictEqual(r.error_code, "GATEWAY_OFFLINE");
    assert.ok(r.error.includes("ECONNREFUSED"), "应保留 probeErr 信息：" + r.error);
    assert.strictEqual(env.getNativeCalls(), 0);
  }

  // 6) v3 单端口退役 8782：handleStatus 绝不探测 8782，8787 返回 401/403 直接返回致命诊断且不调 native
  for (const [status8787, expCode] of [[401, "AUTH_REQUIRED"], [403, "EXT_ID_NOT_REGISTERED"]]) {
    const probedUrls = [];
    const env = createBgEnv(
      async (url) => {
        probedUrls.push(String(url));
        if (String(url).includes(":8782")) {
          throw new Error("已退役 v2 8782 端口，严禁再探测 8782");
        }
        return { ok: false, status: status8787, json: async () => ({}) };
      },
      () => { throw new Error("命中 8787 致命探活错误时不应调用 native"); }
    );
    const r = await env.sendStatus({ allowNativeFallback: true });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.error_code, expCode, `8787 HTTP ${status8787} 应直接返回 ${expCode}`);
    assert.strictEqual(probedUrls.some((u) => u.includes(":8782")), false, "严禁请求 8782");
    assert.strictEqual(env.getNativeCalls(), 0);
  }

  console.log("OK");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = run_node_vm(js_harness, str(BG_JS_PATH))
        self.assertIn("OK", proc.stdout)

    def test_03_native_fallback_only_on_failure_and_30s_cache(self) -> None:
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const code = fs.readFileSync(bgPath, "utf8");

let onMessageListener = null;
let nativeCalls = 0;
let gatewayOnline = true;
let fakeNow = 1700000000000;

class FakeDate extends Date {
  constructor(...args) {
    if (args.length === 0) {
      super(fakeNow);
    } else {
      super(...args);
    }
  }
  static now() {
    return fakeNow;
  }
}

const sandbox = {
  console,
  URL,
  Date: FakeDate,
  setTimeout,
  clearTimeout,
  AbortController,
  fetch: async (url) => {
    if (gatewayOnline && String(url).includes("/health")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          v3_single_port: true,
          pid: 1234,
          project_root: "C:/example/demo",
        }),
      };
    }
    throw new TypeError("Failed to fetch");
  },
  chrome: {
    alarms: { create() {}, onAlarm: { addListener() {} } },
    runtime: {
      onMessage: { addListener(fn) { onMessageListener = fn; } },
      onConnect: { addListener() {} },
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
      connectNative() {
        const msgListeners = [];
        const discListeners = [];
        return {
          onMessage: { addListener(fn) { msgListeners.push(fn); } },
          onDisconnect: { addListener(fn) { discListeners.push(fn); } },
          postMessage(msg) {
            nativeCalls += 1;
            sandbox.chrome.runtime.lastError = { message: "Specified native messaging host not found." };
            setTimeout(() => {
              discListeners.forEach((fn) => fn());
              sandbox.chrome.runtime.lastError = null;
            }, 0);
          },
          disconnect() {},
        };
      },
      sendNativeMessage(_host, _msg, cb) {
        nativeCalls += 1;
        sandbox.chrome.runtime.lastError = { message: "Specified native messaging host not found." };
        cb(undefined);
        sandbox.chrome.runtime.lastError = null;
      },
      lastError: null,
      reload() {},
    },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session: { get: async () => ({}), set: async () => {} },
    },
    cookies: { get: async () => null, set: async () => ({}) },
    tabs: { create: async () => ({}), query: async () => [], onUpdated: { addListener() {} } },
    scripting: { executeScript: async () => [] },
  },
};
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

vm.runInNewContext(code, sandbox, { filename: "background.js" });
assert.ok(typeof onMessageListener === "function");

function sendStatus(extra) {
  return new Promise((resolve) => {
    onMessageListener(Object.assign({ type: "status" }, extra || {}), {}, resolve);
  });
}

(async () => {
  // 1) 在线时：即使 allowNativeFallback=true，也不触发 native 探测
  gatewayOnline = true;
  const rOnline = await sendStatus({ allowNativeFallback: true });
  assert.strictEqual(rOnline.ok, true);
  assert.strictEqual(rOnline.running, true);
  assert.strictEqual(nativeCalls, 0, "在线时不应对 native host 发请求");

  // 2) 离线时：首次触发 native 探测
  gatewayOnline = false;
  const rOff1 = await sendStatus({ allowNativeFallback: true });
  assert.strictEqual(rOff1.ok, false);
  assert.strictEqual(rOff1.error_code, "NATIVE_UNAVAILABLE");
  assert.strictEqual(nativeCalls, 1, "首次离线应触发 1 次 native 探测");

  // 3) 15s 后（30s 缓存窗口内）：命中缓存，不再调用 native
  fakeNow += 15000;
  const rOff2 = await sendStatus({ allowNativeFallback: true });
  assert.strictEqual(rOff2.ok, false);
  assert.strictEqual(rOff2.error_code, "NATIVE_UNAVAILABLE");
  assert.strictEqual(nativeCalls, 1, "30s 缓存窗口内不应重复调用 native");

  // 4) 再过 16s（累计 31s > 30s）：缓存过期，重新探测 native
  fakeNow += 16000;
  const rOff3 = await sendStatus({ allowNativeFallback: true });
  assert.strictEqual(rOff3.ok, false);
  assert.strictEqual(rOff3.error_code, "NATIVE_UNAVAILABLE");
  assert.strictEqual(nativeCalls, 2, "超过 30s 缓存应重新触发 native 探测");

  // 5) 网关恢复在线后再次离线：在线清缓存，下次离线立即重探
  gatewayOnline = true;
  const rRecovered = await sendStatus({ allowNativeFallback: true });
  assert.strictEqual(rRecovered.ok, true);
  assert.strictEqual(nativeCalls, 2);

  gatewayOnline = false;
  fakeNow += 1000;
  const rOff4 = await sendStatus({ allowNativeFallback: true });
  assert.strictEqual(rOff4.ok, false);
  assert.strictEqual(nativeCalls, 3, "恢复在线后应清除旧缓存，再次离线立即探测");

  console.log("OK");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = run_node_vm(js_harness, str(BG_JS_PATH))
        self.assertIn("OK", proc.stdout)

    def test_04_content_allow_native_fallback_and_err_row_labels(self) -> None:
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const contentPath = process.argv[1];
const rawCode = fs.readFileSync(contentPath, "utf8");

const endMarker = "})();";
const endIdx = rawCode.lastIndexOf(endMarker);
assert.ok(endIdx > 0, "content.js 应为 IIFE 结构");
const instrumented =
  rawCode.slice(0, endIdx) +
  "\n;window.__w22Hooks = { refreshStatus, onAdminClick, setExpanded: (v) => { expanded = Boolean(v); }, getErrRow: () => errRow };\n" +
  rawCode.slice(endIdx);

function makeNode(tag) {
  const node = {
    tagName: String(tag || "DIV").toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    title: "",
    type: "",
    disabled: false,
    value: "",
    style: {
      display: "",
      setProperty() {},
      removeProperty() {},
    },
    children: [],
    parentNode: null,
    appendChild(child) {
      child.parentNode = this;
      this.children.push(child);
      return child;
    },
    removeChild(child) {
      this.children = this.children.filter((c) => c !== child);
      child.parentNode = null;
    },
    remove() {
      if (this.parentNode) this.parentNode.removeChild(this);
    },
    contains(target) {
      if (target === this) return true;
      return this.children.some((c) => c.contains && c.contains(target));
    },
    addEventListener() {},
    removeEventListener() {},
    getBoundingClientRect() {
      return { left: 0, top: 0, width: 220, height: 120 };
    },
    shadowRoot: null,
    attachShadow(init) {
      const root = makeNode("SHADOW-ROOT");
      root.mode = init && init.mode;
      root.activeElement = null;
      this.shadowRoot = root;
      return root;
    },
    setAttribute() {},
  };
  return node;
}

const body = makeNode("BODY");
const doc = {
  body,
  hidden: true,
  activeElement: null,
  getElementById() { return null; },
  createElement(tag) { return makeNode(tag); },
  addEventListener() {},
  removeEventListener() {},
};

const sentMessages = [];
let mockStatusResp = {
  ok: false,
  running: false,
  a: { running: false, channel: "a" },
  b: { running: false, channel: "b" },
  error_code: "AUTH_REQUIRED",
  error: "网关鉴权失败（HTTP 401）",
};

const win = {
  innerWidth: 1280,
  innerHeight: 800,
  location: { hostname: "gemini.google.com", href: "https://gemini.google.com/app" },
  open() {},
  requestAnimationFrame(cb) { return setTimeout(cb, 0); },
  cancelAnimationFrame(id) { clearTimeout(id); },
  addEventListener() {},
  removeEventListener() {},
};

const sandbox = {
  console,
  setTimeout,
  clearTimeout,
  document: doc,
  window: win,
  location: win.location,
  navigator: { clipboard: { writeText: async () => {} } },
  chrome: {
    runtime: {
      id: "test-ext-id",
      lastError: null,
      sendMessage(msg, cb) {
        sentMessages.push(msg);
        if (msg && msg.type === "status") {
          cb(mockStatusResp);
          return;
        }
        if (msg && msg.type === "login") {
          cb({ ok: true, opened_by_bg: true });
          return;
        }
        cb({ ok: true });
      },
      connect() {
        return {
          onMessage: { addListener() {} },
          onDisconnect: { addListener() {} },
          postMessage() {},
          disconnect() {},
        };
      },
      onMessage: { addListener() {} },
    },
    storage: {
      local: { get: (_keys, cb) => cb && cb({}), set: (_obj, cb) => cb && cb() },
    },
  },
};
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

vm.runInNewContext(instrumented, sandbox, { filename: "content.js" });
const hooks = win.__w22Hooks;
assert.ok(hooks && typeof hooks.refreshStatus === "function", "应导出 __w22Hooks");

(async () => {
  hooks.setExpanded(true);
  const cases = [
    ["AUTH_REQUIRED", "网关鉴权失败（HTTP 401）", "【鉴权失败】"],
    ["EXT_ID_NOT_REGISTERED", "扩展 ID 未注册（HTTP 403）", "【扩展未注册】"],
    ["NATIVE_UNAVAILABLE", "Native Host 未注册,请先运行 native-host/register.ps1", "【Native 未就绪】"],
    ["CREDENTIALS_MISSING", "本地登录口令缺失", "【口令缺失】"],
  ];

  for (const [code, msg, expectedPrefix] of cases) {
    sentMessages.length = 0;
    mockStatusResp = {
      ok: false,
      running: false,
      a: { running: false, channel: "a" },
      b: { running: false, channel: "b" },
      error_code: code,
      error: msg,
    };
    await hooks.refreshStatus();
    const statusMsg = sentMessages.find((m) => m && m.type === "status");
    assert.ok(statusMsg, "refreshStatus 应发送 status 消息");
    assert.strictEqual(statusMsg.allowNativeFallback, true, "refreshStatus 必须透传 allowNativeFallback:true");

    const errRow = hooks.getErrRow();
    assert.strictEqual(errRow.style.display, "block", code + " 时 errRow 应可见");
    assert.ok(
      errRow.textContent.startsWith(expectedPrefix),
      `errRow 应带中文标签 ${expectedPrefix}，实际：${errRow.textContent}`
    );
    assert.ok(errRow.textContent.includes(msg), "errRow 应保留原始错误文案");
  }

  // 验证 onAdminClick 后发的 status 请求同样透传 allowNativeFallback:true
  sentMessages.length = 0;
  await hooks.onAdminClick();
  const adminStatusMsg = sentMessages.find((m) => m && m.type === "status");
  assert.ok(adminStatusMsg, "onAdminClick 应发送 status 消息");
  assert.strictEqual(adminStatusMsg.allowNativeFallback, true, "onAdminClick 必须透传 allowNativeFallback:true");

  console.log("OK");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = run_node_vm(js_harness, str(CONTENT_JS_PATH))
        self.assertIn("OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
