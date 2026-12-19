from __future__ import annotations

import json
import re
import subprocess
import unittest
from pathlib import Path

from tests.helpers.node_vm_harness import VM_PRELOAD_PATH, require_node

ROOT_DIR = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT_DIR / "extension"
BG_JS_PATH = EXT_DIR / "background.js"
CONTENT_JS_PATH = EXT_DIR / "content.js"
MANIFEST_PATH = EXT_DIR / "manifest.json"


class TestWave4ExtensionSse(unittest.TestCase):
    """Wave 4-1：Chrome 扩展 connectNative 长连接、Cookie 缓存、SW 单连 SSE 扇出、Shadow DOM diff 与 GPU rAF 拖拽测试。"""

    def _require_node(self) -> str:
        return require_node()

    def test_manifest_no_offscreen_permission(self) -> None:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        perms = list(manifest.get("permissions", [])) + list(manifest.get("optional_permissions", []))
        perms_lower = [str(p).lower() for p in perms]
        for forbidden in ("offscreen", "tabs", "scripting"):
            self.assertNotIn(forbidden, perms_lower, f"严禁新增 {forbidden} 权限")
        host_perms = list(manifest.get("host_permissions", [])) + list(
            manifest.get("optional_host_permissions", [])
        )
        for hp in host_perms:
            hp_s = str(hp).lower()
            for bad_host in ("gemini.google.com", "chatgpt.com", "<all_urls>"):
                self.assertNotIn(bad_host, hp_s, f"严禁在 host_permissions 中声明 {bad_host}")

    def test_background_connect_native_multiplex_and_reconnect(self) -> None:
        """验证 connectNative 长连接按 req_id 并发复用（含乱序响应）与断线自动重置/重连。"""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const code = fs.readFileSync(bgPath, "utf8");

let connectCount = 0;
let activePort = null;
const posted = [];
const noopListener = { addListener() {} };

function createMockPort() {
  connectCount += 1;
  const msgListeners = [];
  const discListeners = [];
  const port = {
    id: connectCount,
    onMessage: { addListener(fn) { msgListeners.push(fn); } },
    onDisconnect: { addListener(fn) { discListeners.push(fn); } },
    postMessage(msg) {
      posted.push({ portId: port.id, msg });
    },
    emitMessage(resp) {
      msgListeners.forEach((fn) => fn(resp));
    },
    emitDisconnect(errMsg) {
      sandbox.chrome.runtime.lastError = errMsg ? { message: errMsg } : null;
      discListeners.forEach((fn) => fn());
      sandbox.chrome.runtime.lastError = null;
    },
    disconnect() {},
  };
  activePort = port;
  return port;
}

const sandbox = {
  console,
  URL,
  AbortController,
  TextDecoder,
  setTimeout,
  clearTimeout,
  Date,
  Math,
  JSON,
  Object,
  Array,
  Boolean,
  String,
  Number,
  Promise,
  Set,
  Map,
  fetch: async () => ({ ok: false, status: 503, json: async () => ({}) }),
  chrome: {
    alarms: { create() {}, onAlarm: noopListener },
    cookies: { get: async () => null, set: async () => ({}) },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session: { get: async () => ({}), set: async () => {} },
    },
    runtime: {
      onMessage: noopListener,
      onConnect: noopListener,
      onInstalled: noopListener,
      onStartup: noopListener,
      connectNative: () => createMockPort(),
      lastError: null,
    },
    tabs: { onUpdated: noopListener, create: async () => ({}), update: async () => {} },
  },
};

vm.createContext(sandbox);
vm.runInContext(
  code + "\n;globalThis.__hooks = { sendNativeMessage };",
  sandbox,
  { filename: bgPath }
);

async function main() {
  // 1) 并发发 2 条请求，复用同 1 条 connectNative 端口，乱序回包按 req_id 精确关联
  const p1 = sandbox.__hooks.sendNativeMessage({ action: "status" });
  const p2 = sandbox.__hooks.sendNativeMessage({ action: "token", channel: "a" });
  assert.strictEqual(connectCount, 1, "并发请求必须复用单条 connectNative 长连接");
  assert.strictEqual(posted.length, 2);
  const req1 = posted[0].msg;
  const req2 = posted[1].msg;
  assert.notStrictEqual(req1.req_id, req2.req_id, "每次请求必须分配唯一递增 req_id");
  assert.ok(req2.req_id > req1.req_id);

  // 先回 req2，再回 req1
  activePort.emitMessage({ ok: true, req_id: req2.req_id, tag: "second" });
  activePort.emitMessage({ ok: true, req_id: req1.req_id, tag: "first" });

  const [r1, r2] = await Promise.all([p1, p2]);
  assert.strictEqual(r1.tag, "first");
  assert.strictEqual(r2.tag, "second");

  // 2) onDisconnect 时拒绝在途请求，且下一次调用自动重连新端口
  const pInFlight = sandbox.__hooks.sendNativeMessage({ action: "status" });
  activePort.emitDisconnect("Native host has exited");
  let rejectedErr = null;
  try {
    await pInFlight;
  } catch (err) {
    rejectedErr = err;
  }
  assert.ok(rejectedErr && rejectedErr.message.includes("Native host has exited"));

  const pReconnect = sandbox.__hooks.sendNativeMessage({ action: "status" });
  assert.strictEqual(connectCount, 2, "断连后的新请求应自动重连 connectNative");
  const reqReconnect = posted[posted.length - 1].msg;
  activePort.emitMessage({ ok: true, req_id: reqReconnect.req_id, reconnected: true });
  const r3 = await pReconnect;
  assert.strictEqual(r3.reconnected, true);

  console.log("CONNECT_NATIVE_OK");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-e", js_harness, str(BG_JS_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("CONNECT_NATIVE_OK", proc.stdout)

    def test_background_login_cookie_cache_skips_token(self) -> None:
        """验证 handleLogin 命中有效 chrome.cookies.get 缓存时跳过 Native token 请求；过期/缺失时正常拉取。"""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const code = fs.readFileSync(bgPath, "utf8");

let cachedCookie = null;
const tokenRequests = [];
const cookiesSet = [];
const tabsCreated = [];
const noopListener = { addListener() {} };

const sandbox = {
  console,
  URL,
  AbortController,
  TextDecoder,
  setTimeout,
  clearTimeout,
  Date,
  Math,
  JSON,
  Object,
  Array,
  Boolean,
  String,
  Number,
  Promise,
  Set,
  Map,
  fetch: async (url) => {
    if (String(url).endsWith("/admin/live_state?channel=all")) return { ok:true, status:200 };
    if (String(url).endsWith("/health")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true, running: true, v3_single_port: true, port: 8787, admin_port: 18888 }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  },
  chrome: {
    alarms: { create() {}, onAlarm: noopListener },
    cookies: {
      get: async () => cachedCookie,
      set: async (details) => {
        cookiesSet.push(details);
        return details;
      },
    },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session: { get: async () => ({}), set: async () => {} },
    },
    runtime: {
      onMessage: noopListener,
      onConnect: noopListener,
      onInstalled: noopListener,
      onStartup: noopListener,
      connectNative: () => {
        const msgListeners = [];
        return {
          onMessage: { addListener(fn) { msgListeners.push(fn); } },
          onDisconnect: noopListener,
          postMessage(msg) {
            if (msg.action === "admin_session") {
              tokenRequests.push(msg);
            }
            const resp = {
              ok: true,
              req_id: msg.req_id,
              cookie_name: "gw_admin_session",
              cookie_value: "fresh-token",
            };
            setTimeout(() => msgListeners.forEach((fn) => fn(resp)), 0);
          },
          disconnect() {},
        };
      },
      lastError: null,
    },
    tabs: {
      onUpdated: noopListener,
      create: async (opts) => {
        tabsCreated.push(opts);
        return opts;
      },
      update: async () => {},
    },
  },
};

vm.createContext(sandbox);
vm.runInContext(code + "\n;globalThis.__hooks = { handleLogin };", sandbox, { filename: bgPath });

async function main() {
  // 1) 存在未过期 cookie -> 跳过 token 请求，直接打开管理页
  cachedCookie = {
    name: "gw_admin_session",
    value: "cached-token",
    expirationDate: Math.floor(Date.now() / 1000) + 3600,
  };
  const r1 = await sandbox.__hooks.handleLogin("a");
  assert.strictEqual(r1.ok, true);
  assert.strictEqual(r1.cookie_cached, true);
  assert.strictEqual(tokenRequests.length, 0, "有效 cookie 缓存必须跳过 Native token 请求");
  assert.strictEqual(cookiesSet.length, 0);
  assert.strictEqual(tabsCreated.length, 1);
  assert.strictEqual(tabsCreated[0].url, "http://127.0.0.1:18888/admin");

  // 2) cookie 已过期 -> 触发 token 请求并写入新 cookie
  cachedCookie = {
    name: "gw_admin_session",
    value: "expired-token",
    expirationDate: Math.floor(Date.now() / 1000) - 10,
  };
  const r2 = await sandbox.__hooks.handleLogin("b");
  assert.strictEqual(tabsCreated[1].url, "http://127.0.0.1:18888/admin?channel=chatgpt");
  assert.strictEqual(r2.ok, true);
  assert.strictEqual(r2.cookie_cached, false);
  assert.strictEqual(tokenRequests.length, 1, "过期 cookie 应触发 Native token 请求");
  assert.strictEqual(cookiesSet.length, 1);

  assert.strictEqual(cookiesSet[0].name, "gw_admin_session");
  assert.strictEqual(cookiesSet[0].path, "/admin");
  assert.strictEqual(cookiesSet[0].httpOnly, true);
  assert.strictEqual(cookiesSet[0].sameSite, "strict");
  console.log("COOKIE_CACHE_OK");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-r", str(VM_PRELOAD_PATH), "-e", js_harness, str(BG_JS_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("COOKIE_CACHE_OK", proc.stdout)

    def test_core_sse_panel_lifecycle_replay_and_eof(self) -> None:
        """Run the service worker offline: no idle stream, reconnect only for a live panel."""
        js = r"""
const fs = require("node:fs"), vm = require("node:vm"), assert = require("node:assert/strict");
const handlers = {}, requests = [], timers = new Map(), alarms = [];
const listener = name => ({ addListener(fn) { handlers[name] = fn; } });
const flush = () => new Promise(done => setImmediate(done));
let nextId = 0;
const ctx = vm.createContext({
  URL, AbortController, TextDecoder,
  setTimeout(fn, ms) { timers.set(++nextId, {fn, ms}); return nextId; },
  clearTimeout(id) { timers.delete(id); },
  self: { addEventListener(name, fn) { handlers[name] = fn; } },
  chrome: {
    runtime: { onMessage: listener("message"), onConnect: listener("connect"),
      onInstalled: listener("install"), onStartup: listener("startup") },
    storage: { local: { get: async () => ({}), set: async () => {} } },
    alarms: { create(name) { alarms.push(name); }, onAlarm: listener("alarm") },
    tabs: { onUpdated: listener("updated"), onRemoved: listener("removed") },
  },
  fetch: async (url, opts) => {
    const req = { url, opts };
    requests.push(req);
    return { ok: true, status: 200, body: { getReader: () => ({
      read: () => new Promise(resolve => {
        req.send = text => resolve(text == null ? {done: true} :
          {done: false, value: new TextEncoder().encode(text)});
        opts.signal.addEventListener("abort", () => resolve({done: true}), {once: true});
      }),
    }) } };
  },
});
vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), ctx, { filename: process.argv[1] });
Object.assign(ctx, {
  handleStatus: async () => ({ok:true}), probeHealth: async () => ({running:true}),
  ensureLoopbackCookie: async () => true, ensurePublicCookie: async () => true,
});
function panel(id, broken = false) {
  const p = { name: "gw-panel", sender: {tab: {id}}, received: [], broken,
    postMessage(msg) { if (p.broken) throw Error("dead port"); p.received.push(msg); },
    onDisconnect: { addListener(fn) { p.close = fn; } },
  };
  handlers.connect(p);
  return p;
}
const reconnects = () => [...timers].filter(([, t]) => t.ms >= 250 && t.ms <= 30000);
(async () => {
  handlers.startup(); handlers.install({reason:"install"});
  handlers.activate({waitUntil() {}});
  handlers.alarm({name:"gw_health_poll"});
  handlers.connect({name:"other"});
  await flush();
  assert.ok(alarms.includes("gw_health_poll"));
  assert.equal(requests.length, 0, "the health alarm alone must not open a stream or send actions");

  const a = panel(1);
  await flush();
  assert.equal(requests.length, 1);
  requests[0].send('event: snapshot\r\ndata: {"channels":{\r\ndata: "gemini":{"v":1},"chatgpt":{"v":2}}}\r\n\r\n');
  await flush();
  requests[0].send('event: update\ndata: {"topic":"core","payload":{"channel":"gemini",');
  await flush();
  assert.equal(a.received.length, 1, "wait for a complete event before fanout");
  requests[0].send('"snapshot":{"v":3}}}\n\n');
  await flush();
  const b = panel(2);
  assert.equal(b.received.length, 1);
  assert.equal(b.received[0].event, "snapshot");
  assert.equal(b.received[0].data.channels.gemini.v, 3);
  assert.equal(b.received[0].data.channels.chatgpt.v, 2);
  const replacement = panel(1);
  a.close(); b.close();
  panel(3, true);
  await flush();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].opts.signal.aborted, false, "an old disconnect cannot remove a replacement port");
  // A slow resync response belongs to this connection, not its successor.
  let releaseResync;
  ctx.handleCockpitState = () => new Promise(done => { releaseResync = done; });
  requests[0].send('event: resync\ndata: {"needs_resync":true}\n\n');
  await flush();
  assert.equal(typeof releaseResync, "function");
  requests[0].send(null);
  await flush();
  assert.equal(reconnects().length, 1, "EOF should schedule just one retry");
  const [[id, timer]] = reconnects();
  timers.delete(id); timer.fn(); await flush();
  assert.equal(requests.length, 2);
  requests[1].send('event: snapshot\ndata: {"channels":{"gemini":{"v":4}}}\n\n');
  await flush();
  releaseResync({ok:true, channels:{gemini:{v:0}}});
  await flush();
  assert.equal(replacement.received.at(-1).data.channels.gemini.v, 4, "discard a late resync from the closed stream");
  replacement.broken = true;
  requests[1].send('event: snapshot\ndata: {"channels":{}}\n\n');
  await flush();
  assert.equal(requests[1].opts.signal.aborted, true, "last dead port closes the stream");
  assert.equal(reconnects().length, 0);

  // A failed initial replay must not strand a stream without listeners.
  panel(4, true);
  handlers.alarm({name:"gw_health_poll"});
  await flush();
  assert.equal(requests.length, 2);
  const last = panel(5);
  await flush();
  assert.equal(requests.length, 3);
  requests[2].send(null); await flush();
  assert.equal(reconnects().length, 1);
  last.close(); await flush();
  assert.equal(reconnects().length, 0, "disconnect cancels pending reconnect");
  for (const {url,opts} of requests) {
    assert.equal(url, "http://127.0.0.1:8788/admin/events?topics=core&channel=all&client=extension");
    assert.equal(opts.method, "GET");
    assert.equal(opts.headers["X-Gateway-CSRF"], "1");
    assert.equal(opts.credentials, "include");
    assert.equal(opts.redirect, "error");
  }
  console.log("CORE_PANEL_LIFECYCLE_OK");
})().catch(err => { console.error(err); process.exit(1); });
"""
        proc = subprocess.run(
            [self._require_node(), "-r", str(VM_PRELOAD_PATH), "-e", js, str(BG_JS_PATH)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("CORE_PANEL_LIFECYCLE_OK", proc.stdout)

    def test_background_sse_single_stream_fanout_and_abort(self) -> None:
        """One authenticated core stream fans out to all panels and stops on last close."""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const code = fs.readFileSync(bgPath, "utf8");

let onConnectListener = null;
const sseRequests = [];
let liveStateCalls = 0;
let delayedLiveState = null;
let currentSignal = null;
const chunkQueue = [];
let pendingReadResolve = null;

function pushSseChunk(str) {
  const bytes = new TextEncoder().encode(str);
  if (pendingReadResolve) {
    const res = pendingReadResolve;
    pendingReadResolve = null;
    res({ value: bytes, done: false });
  } else {
    chunkQueue.push(bytes);
  }
}

const noopListener = { addListener() {} };

const sandbox = {
  console,
  URL,
  AbortController,
  TextDecoder,
  TextEncoder,
  setTimeout,
  clearTimeout,
  Date,
  Math,
  JSON,
  Object,
  Array,
  Boolean,
  String,
  Number,
  Promise,
  Set,
  Map,
  fetch: async (url, opts) => {
    const urlStr = String(url);
    if (urlStr.includes("/admin/events?topics=core&")) {
      sseRequests.push({ url: urlStr, opts });
      currentSignal = opts && opts.signal;
      if (currentSignal) {
        currentSignal.addEventListener("abort", () => {
          if (pendingReadResolve) {
            const res = pendingReadResolve;
            pendingReadResolve = null;
            res({ value: undefined, done: true });
          }
        });
      }
      return {
        ok: true,
        status: 200,
        body: {
          getReader() {
            return {
              read() {
                if (currentSignal && currentSignal.aborted) {
                  return Promise.resolve({ value: undefined, done: true });
                }
                if (chunkQueue.length > 0) {
                  return Promise.resolve({ value: chunkQueue.shift(), done: false });
                }
                return new Promise((resolve) => {
                  pendingReadResolve = resolve;
                });
              },
            };
          },
        },
      };
    }
    if (urlStr.includes("/admin/live_state?channel=all")) {
      liveStateCalls += 1;
      if (delayedLiveState) return delayedLiveState;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          channels: {
            gemini: { ok: true, project_root: "C:/example/resynced-gem", allow_write: true },
            chatgpt: { ok: true, project_root: "C:/example/resynced-gpt", allow_write: false },
          },
        }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  },
  chrome: {
    alarms: { create() {}, onAlarm: noopListener },
    cookies: {
      get: async () => ({ name: "gw_admin_session", value: "valid-cookie" }),
      set: async () => ({}),
    },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session: { get: async () => ({}), set: async () => {} },
    },
    runtime: {
      onMessage: noopListener,
      onConnect: { addListener(fn) { onConnectListener = fn; } },
      onInstalled: noopListener,
      onStartup: noopListener,
      lastError: null,
    },
    tabs: { onUpdated: noopListener, create: async () => ({}), update: async () => {} },
  },
};

vm.createContext(sandbox);
vm.runInContext(code, sandbox, { filename: bgPath });
assert.strictEqual(typeof onConnectListener, "function", "必须注册 chrome.runtime.onConnect");

function makePanelPort(label) {
  const received = [];
  const discListeners = [];
  return {
    name: "gw-panel",
    label,
    received,
    postMessage(msg) {
      received.push(msg);
    },
    onDisconnect: { addListener(fn) { discListeners.push(fn); } },
    triggerDisconnect() {
      discListeners.forEach((fn) => fn());
    },
  };
}

async function flush(ms) {
  await new Promise((r) => setTimeout(r, ms || 25));
}

async function main() {
  const tab1 = makePanelPort("gemini-tab");
  const tab2 = makePanelPort("chatgpt-tab");

  onConnectListener(tab1);
  onConnectListener(tab2);
  await flush(30);

  assert.strictEqual(sseRequests.length, 1, "多标签页连接时 SW 必须只建立 1 条 SSE 流");
  assert.strictEqual(sseRequests[0].url, "http://127.0.0.1:8788/admin/events?topics=core&channel=all&client=extension");
  assert.strictEqual(sseRequests[0].opts.method, "GET");
  assert.strictEqual(sseRequests[0].opts.body, undefined);
  assert.strictEqual(sseRequests[0].opts.credentials, "include");
  assert.strictEqual(sseRequests[0].opts.redirect, "error");
  assert.strictEqual(sseRequests[0].opts.cache, "no-store");

  // 推送 snapshot + update + resync
  pushSseChunk(
    'event: snapshot\ndata: {"ok":true,"channels":{"gemini":{"project_root":"C:/example/a"},"chatgpt":{"project_root":"C:/example/b"}}}\n\n' +
    ': keepalive\n\n' +
    'event: update\ndata: {"topic":"core","payload":{"channel":"gemini","snapshot":{"allow_write":true}}}\n\n'
  );
  await flush(30);

  assert.strictEqual(tab1.received.length, 2, "tab1 应收到 snapshot + update");
  assert.strictEqual(tab2.received.length, 2, "tab2 应收到 snapshot + update");
  assert.strictEqual(tab1.received[0].event, "snapshot");
  assert.strictEqual(tab2.received[1].event, "update");

  // 推送 resync -> 触发 live_state 补齐并扇出最新 snapshot
  pushSseChunk('event: resync\ndata: {"needs_resync":true}\n\n');
  await flush(40);
  assert.strictEqual(liveStateCalls, 1, "收到 resync 应主动补拉一次 live_state");
  assert.ok(
    tab1.received.some((m) => m.event === "snapshot" && m.data && m.data.project_root === "C:/example/resynced-gem"),
    "resync 补拉后的最新快照应扇出到所有标签页"
  );

  // Use the real worker's live_state response adapter. Only the HTTP response is held.
  const settle = () => new Promise(resolve => setImmediate(resolve));
  const channel = (label, rev) => ({ok:true, project_root:"C:/example/" + label + rev});
  const full = (a,b) => ({ok:true, channels:{gemini:channel("a",a), chatgpt:channel("b",b)}});
  async function emit(event, data) {
    pushSseChunk("event: " + event + "\ndata: " + JSON.stringify(data) + "\n\n");
    await settle();
  }
  async function holdResync() {
    const n = liveStateCalls;
    let finish;
    delayedLiveState = new Promise(resolve => { finish = resolve; });
    await emit("resync", {needs_resync:true});
    assert.strictEqual(liveStateCalls, n + 1);
    delayedLiveState = null;
    return async data => {
      finish({ok:true, status:200, json:async () => data});
      await settle();
    };
  }
  function checkLiveAndReplay(a,b) {
    const fresh = makePanelPort("replay");
    onConnectListener(fresh);
    assert.strictEqual(fresh.received.length, 1);
    for (const p of [tab1, tab2, fresh]) {
      const msg = p.received.at(-1);
      assert.strictEqual(msg.event, "snapshot");
      assert.strictEqual(msg.data.channels.gemini.project_root, "C:/example/a" + a, p.label + " Gemini");
      assert.strictEqual(msg.data.channels.chatgpt.project_root, "C:/example/b" + b, p.label + " ChatGPT");
      if ("project_root" in msg.data) {
        assert.strictEqual(msg.data.project_root, msg.data.channels.gemini.project_root, "flat primary view must agree");
      }
    }
    fresh.triggerDisconnect();
  }

  // Keep the newer channel update while recovering the other channel from the delayed response.
  await emit("snapshot", full(1,1));
  const first = await holdResync();
  await emit("update", {topic:"core", payload:{channel:"gemini", snapshot:channel("a",3)}});
  assert.strictEqual(tab1.received.at(-1).event, "update");
  await first(full(2,2));
  checkLiveAndReplay(3,2);
  const second = await holdResync();
  await emit("update", {topic:"core", payload:{channel:"chatgpt", snapshot:channel("b",5)}});
  await second(full(4,4));
  checkLiveAndReplay(4,5);

  // A newer full SSE frame supersedes the entire outstanding pull, including replay.
  const superseded = await holdResync();
  await emit("snapshot", full(7,7));
  const sent = tab1.received.length;
  await superseded(full(6,6));
  assert.strictEqual(tab1.received.length, sent, "never publish the superseded snapshot");
  checkLiveAndReplay(7,7);

  // Rejecting stale data must not disable normal refreshes.
  const next = await holdResync();
  await next(full(8,8));
  checkLiveAndReplay(8,8);
  assert.strictEqual(sseRequests.length, 1, "resync and replay reuse the same core stream");
  // 仅断开 tab1，SSE 流必须继续保持
  tab1.triggerDisconnect();
  await flush(20);
  assert.strictEqual(currentSignal.aborted, false, "仍有活跃标签页时不得中止 SSE 流");

  // 断开最后一个 tab2，SSE 流必须通过 AbortController 中止
  tab2.triggerDisconnect();
  await flush(20);
  assert.strictEqual(currentSignal.aborted, true, "所有标签页断开后必须中止 SSE 流");

  console.log("SSE_FANOUT_OK");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-r", str(VM_PRELOAD_PATH), "-e", js_harness, str(BG_JS_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("SSE_FANOUT_OK", proc.stdout)

    def test_content_shadow_dom_diff_raf_drag_and_no_1000ms_wait(self) -> None:
        """验证 Shadow DOM 挂载、细粒度 diff 不重建 DOM、rAF+translate3d 零回流拖拽、以及启动/停止无 1000ms 空等。"""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const contentPath = process.argv[1];
const rawCode = fs.readFileSync(contentPath, "utf8");

// 导出内部引用以便精确验证 DOM 复用、拖拽与按钮点击行为
const endMarker = "})();";
const endIdx = rawCode.lastIndexOf(endMarker);
assert.ok(endIdx > 0);
const instrumented =
  rawCode.slice(0, endIdx) +
  "\n;window.__w4 = { host, shadowRoot, panel, header, startBtn, stopBtn, restartBtn, adminBtn, errRow, expand: () => {expanded = true;}, " +
  "writeBtn, execBtn, undoBtn, switchBtn, render, refreshStatus, onStartClick, onStopClick, " +
  "markExtensionInvalidated, startPolling, onVisibilityChange };\n" +
  rawCode.slice(endIdx);

let rectReadCount = 0;
let attachShadowCalls = [];
let rafCalls = 0;
const rafQueue = [];
const timeoutDelays = [];
const bgSent = [];

function makeNode(tag) {
  const listeners = {};
  const node = {
    tagName: String(tag || "DIV").toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    title: "",
    type: "",
    disabled: false,
    value: "",
    style: {},
    children: [],
    parentNode: null,
    shadowRoot: null,
    get firstChild() {
      return this.children[0] || null;
    },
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
    addEventListener(type, fn) {
      if (!listeners[type]) listeners[type] = [];
      listeners[type].push(fn);
    },
    removeEventListener() {},
    dispatch(type, evt) {
      (listeners[type] || []).forEach((fn) => fn(evt));
    },
    setPointerCapture() {},
    releasePointerCapture() {},
    attachShadow(init) {
      attachShadowCalls.push(init);
      const root = makeNode("SHADOW-ROOT");
      root.mode = init && init.mode;
      root.activeElement = null;
      this.shadowRoot = root;
      return root;
    },
    getBoundingClientRect() {
      rectReadCount += 1;
      return { left: 100, top: 80, width: 220, height: 48 };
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

const listeners = new Map(), ports = [], storageListeners = new Set();
function emit(name, event) {
  const fns = listeners.get(name);
  assert.strictEqual(fns?.size, 1, name + " should have exactly one handler");
  for (const fn of fns) fn(event);
}
const win = {
  innerWidth: 1280,
  innerHeight: 800,
  requestAnimationFrame(cb) {
    rafCalls += 1;
    rafQueue.push(cb);
    return rafCalls;
  },
  cancelAnimationFrame() {},
  addEventListener(name, fn) {
    if (!listeners.has(name)) listeners.set(name, new Set());
    listeners.get(name).add(fn);
  },
  removeEventListener(name, fn) { listeners.get(name)?.delete(fn); },
};
win.window = win;

let portMessageListener = null;
let mockRunning = false, mockFailure = false;

const sandbox = {
  window: win,
  document: doc,
  location: { hostname: "gemini.google.com", href: "https://gemini.google.com/app", pathname: "/app" },
  console,
  setTimeout(fn, delay) {
    timeoutDelays.push(delay);
    return setTimeout(fn, Math.min(delay || 0, 5));
  },
  clearTimeout,
  Date,
  Math,
  JSON,
  Object,
  Array,
  String,
  Number,
  Boolean,
  Promise,
  Set,
  Map,
  chrome: {
    runtime: {
      connect(info) {
        assert.strictEqual(info.name, "gw-panel");
        const port = {
          onMessage: { addListener(fn) { portMessageListener = fn; } },
          onDisconnect: { addListener() {} },
          postMessage() {},
          disconnect() { port.closed = true; if (port.broken) throw Error("old port"); },
        };
        ports.push(port);
        return port;
      },
      sendMessage(msg, cb) {
        bgSent.push(msg);
        if (msg.type === "start") {
          if (mockFailure) return cb({ ok:false, error:"Failed to fetch", detail:"FATAL: mock early crash" });
          mockRunning = true;
          cb({
            ok: true,
            running: true,
            single_port_v3: true,
            a: { running: true, port: 8787, project_root: "C:/example/proj-a" },
            b: { running: true, port: 8787, project_root: "C:/example/proj-b" },
          });
          return;
        }
        if (msg.type === "stop") {
          mockRunning = false;
          cb({
            ok: true,
            running: false,
            stopped: true,
            a: { running: false },
            b: { running: false },
          });
          return;
        }
        cb({
          ok: true,
          running: mockRunning,
          a: { running: mockRunning, port: 8787, project_root: "C:/example/proj-a" },
          b: { running: mockRunning, port: 8787, project_root: "C:/example/proj-b" },
        });
      },
      lastError: null,
    },
    storage: {
      onChanged: {
        addListener(fn) { storageListeners.add(fn); },
        removeListener(fn) { storageListeners.delete(fn); },
      },
      local: {
        get(_k, cb) { if (typeof cb === "function") cb({}); },
        set() {},
      },
    },
  },
};

vm.createContext(sandbox);
vm.runInContext(instrumented, sandbox, { filename: contentPath });

const w4 = win.__w4;

async function main() {
  await new Promise((r) => setTimeout(r, 20));

  // 1) Shadow DOM open 模式挂载且注入了 <style>
  assert.strictEqual(attachShadowCalls.length, 1);
  assert.strictEqual(attachShadowCalls[0].mode, "open");
  assert.ok(w4.shadowRoot.children.some((c) => c.tagName === "STYLE"), "Shadow DOM 必须注入内部样式");
  assert.strictEqual(w4.panel.parentNode, w4.shadowRoot, "面板骨架必须挂载在 Shadow DOM 内");

  // 2) 细粒度 DOM diff：多次 SSE 推送与 render 后，header/startBtn/stopBtn 节点引用严格不变
  const headerBefore = w4.header;
  const startBtnBefore = w4.startBtn;
  const stopBtnBefore = w4.stopBtn;
  assert.strictEqual(typeof portMessageListener, "function", "应通过 gw-panel Port 监听 SW 扇出");

  portMessageListener({
    type: "sse_event",
    event: "snapshot",
    data: {
      ok: true,
      channels: {
        gemini: { ok: true, project_root: "C:/example/live-gem", projects: ["p1", "p2"], current_project: "p1", allow_write: true },
        chatgpt: { ok: true, project_root: "C:/example/live-gpt" },
      },
    },
  });
  w4.render();
  assert.strictEqual(w4.header, headerBefore, "细粒度 diff 不得重建 header 节点");
  assert.strictEqual(w4.startBtn, startBtnBefore, "细粒度 diff 不得重建按钮节点");
  assert.strictEqual(w4.stopBtn, stopBtnBefore);

  // 3) 零回流 GPU 拖拽：pointerdown 仅读 1 次 getBoundingClientRect，pointermove 0 次读取 + rAF + translate3d
  rectReadCount = 0;
  rafCalls = 0;
  rafQueue.length = 0;
  w4.header.dispatch("pointerdown", {
    button: 0,
    pointerId: 7,
    clientX: 120,
    clientY: 100,
    currentTarget: w4.header,
  });
  assert.strictEqual(rectReadCount, 1, "pointerdown 应只读取 1 次 getBoundingClientRect 并缓存尺寸");

  for (let i = 1; i <= 5; i++) {
    w4.header.dispatch("pointermove", {
      pointerId: 7,
      clientX: 120 + i * 10,
      clientY: 100 + i * 5,
      preventDefault() {},
    });
  }
  assert.strictEqual(rectReadCount, 1, "pointermove 期间严禁读取 getBoundingClientRect 触发 Layout Thrashing");
  assert.strictEqual(rafCalls, 1, "同一帧内多次 pointermove 应合并为 1 次 requestAnimationFrame");
  assert.strictEqual(rafQueue.length, 1);
  rafQueue.shift()();
  assert.ok(
    String(w4.host.style.transform).startsWith("translate3d("),
    "拖拽位置必须使用 GPU 合成属性 transform: translate3d(...)"
  );

  w4.header.dispatch("pointerup", {
    pointerId: 7,
    currentTarget: w4.header,
  });

  // 4) onStartClick / onStopClick 无固定 1000ms setTimeout 空等，直接消费原生状态快照
  timeoutDelays.length = 0;
  await w4.onStartClick();
  await w4.onStopClick();
  assert.strictEqual(
    timeoutDelays.includes(1000),
    false,
    "onStartClick/onStopClick 严禁出现固定 1000ms setTimeout 空等"
  );

  assert.deepStrictEqual(bgSent.filter(m => ["start","stop"].includes(m.type)).map(m => m.type),
                         ["start","stop"], "consume the real start/stop responses exactly once");
  w4.expand();
  mockFailure = true;
  await w4.onStartClick();
  assert.match(w4.errRow.textContent, /FATAL: mock early crash/);
  assert.ok(!w4.errRow.textContent.includes("Failed to fetch"));
  const beforeClicks = bgSent.length;
  for (const button of [w4.writeBtn, w4.execBtn, w4.undoBtn, w4.switchBtn, w4.startBtn,
                        w4.stopBtn, w4.restartBtn, w4.adminBtn]) {
    button.dispatch("click", {isTrusted:false, stopPropagation() {}, preventDefault() {}});
  }
  await new Promise(resolve => setImmediate(resolve));
  assert.strictEqual(bgSent.length, beforeClicks, "synthetic clicks must not send background actions");
  w4.restartBtn.dispatch("click", {isTrusted:true});
  await new Promise(resolve => setImmediate(resolve));
  assert.strictEqual(bgSent[beforeClicks]?.type, "restart", "a trusted click must reach the restart handler");
  assert.strictEqual(bgSent[beforeClicks].force, false);

  // A cached page only suspends its port; it must not unmount or duplicate the panel.
  assert.strictEqual(ports.length, 1);
  assert.strictEqual(storageListeners.size, 1);
  emit("pagehide", {persisted:true});
  assert.strictEqual(ports[0].closed, true);
  assert.strictEqual(listeners.get("pagehide").size, 1);
  assert.ok(w4.host.parentNode);
  emit("pageshow", {persisted:true});
  await new Promise(resolve => setImmediate(resolve));
  assert.strictEqual(ports.length, 2);
  assert.strictEqual(attachShadowCalls.length, 1);
  ports[1].broken = true;
  w4.markExtensionInvalidated();
  assert.strictEqual(ports[1].closed, true);
  doc.hidden = false;
  w4.startPolling(); w4.onVisibilityChange();
  emit("pageshow", {persisted:true});
  assert.strictEqual(ports.length, 2, "stale extension contexts cannot reconnect");
  emit("pagehide");
  assert.strictEqual(storageListeners.size, 0);
  assert.strictEqual(listeners.get("pagehide").size, 0);
  assert.strictEqual(listeners.get("pageshow").size, 0);
  assert.strictEqual(w4.host.parentNode, null);
  console.log("CONTENT_WAVE4_OK");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-e", js_harness, str(CONTENT_JS_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("CONTENT_WAVE4_OK", proc.stdout)

    def test_content_js_g5_security_gate(self) -> None:
        """G-5: scan every extension script without exemptions; no direct content fetch."""
        ext_dir = CONTENT_JS_PATH.parent
        scanned = sorted(ext_dir.glob("*.js"))
        self.assertTrue(scanned, "应至少扫描到 extension/content.js 与 extension/background.js")
        for js_path in scanned:
            raw = js_path.read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"\b(dispatchEvent|execCommand)\s*\(", raw),
                f"{js_path.name} 触发 G-5 门禁：禁止出现 dispatchEvent( 或 execCommand(",
            )
        content_raw = CONTENT_JS_PATH.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"\bfetch\s*\(", content_raw),
            "extension/content.js 不得直接发起 fetch() 调用（含 127.0.0.1 直连）",
        )
        self.assertNotIn(
            "sessionStorage",
            content_raw,
            "extension/content.js 不得读写宿主共享 sessionStorage",
        )
        self.assertNotIn(
            "chrome.storage.session",
            content_raw,
            "extension/content.js 不得访问 MV3 默认无权的 chrome.storage.session",
        )

    def test_content_terminal_pulse_bar_sse_and_dual_copy(self) -> None:
        """Wave 3.2：验证终态脉冲条、snapshot/update/resync、通道过滤、chrome.storage.local 持久化关闭（不写宿主 sessionStorage）、双态复制按钮与 6KB 截断。"""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const contentPath = process.argv[1];
const rawCode = fs.readFileSync(contentPath, "utf8");
const endMarker = "})();";
const endIdx = rawCode.lastIndexOf(endMarker);
assert.ok(endIdx > 0);
const instrumented =
  rawCode.slice(0, endIdx) +
  "\n;window.__w32 = { terminalBar, terminalDot, terminalText, terminalCopySummaryBtn, terminalCopyCmdBtn, terminalDismissBtn, buildTerminalSummaryMarkdown, buildTerminalToolCommand, render };\n" +
  rawCode.slice(endIdx);

function makeNode(tag) {
  const listeners = {};
  return {
    tagName: String(tag || "DIV").toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    title: "",
    type: "",
    disabled: false,
    value: "",
    style: {},
    children: [],
    parentNode: null,
    shadowRoot: null,
    get firstChild() { return this.children[0] || null; },
    appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
    removeChild(child) { this.children = this.children.filter((c) => c !== child); child.parentNode = null; },
    remove() { if (this.parentNode) this.parentNode.removeChild(this); },
    contains(target) { return target === this || this.children.some((c) => c.contains && c.contains(target)); },
    addEventListener(type, fn) { if (!listeners[type]) listeners[type] = []; listeners[type].push(fn); },
    removeEventListener() {},
    triggerClick() {
      (listeners.click || []).forEach((fn) => fn({ stopPropagation() {}, preventDefault() {} }));
    },
    attachShadow(init) {
      const root = makeNode("SHADOW-ROOT");
      root.mode = init && init.mode;
      root.activeElement = null;
      this.shadowRoot = root;
      return root;
    },
    getBoundingClientRect() { return { left: 100, top: 80, width: 220, height: 48 }; },
    setAttribute() {},
  };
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

const win = {
  innerWidth: 1280,
  innerHeight: 800,
  requestAnimationFrame(cb) { return setTimeout(cb, 0); },
  cancelAnimationFrame(id) { clearTimeout(id); },
  addEventListener() {},
  removeEventListener() {},
};
win.window = win;

const sessionMap = new Map();
const mockSessionStorage = {
  getItem(k) { return sessionMap.has(k) ? sessionMap.get(k) : null; },
  setItem(k, v) { sessionMap.set(k, String(v)); },
  removeItem(k) { sessionMap.delete(k); },
};

const clipboardWrites = [];
const mockNavigator = {
  clipboard: {
    async writeText(text) {
      clipboardWrites.push(String(text));
    },
  },
};

let portMessageListener = null;

const sandbox = {
  window: win,
  document: doc,
  navigator: mockNavigator,
  sessionStorage: mockSessionStorage,
  TextEncoder,
  location: { hostname: "gemini.google.com", href: "https://gemini.google.com/app", pathname: "/app" },
  console,
  setTimeout,
  clearTimeout,
  Date,
  Math,
  JSON,
  Object,
  Array,
  String,
  Number,
  Boolean,
  Promise,
  Set,
  Map,
  chrome: {
    runtime: {
      connect() {
        return {
          onMessage: { addListener(fn) { portMessageListener = fn; } },
          onDisconnect: { addListener() {} },
          postMessage() {},
          disconnect() {},
        };
      },
      sendMessage(_msg, cb) {
        cb({ ok: true, running: true, a: { running: true }, b: { running: true } });
      },
      lastError: null,
    },
    storage: {
      local: {
        get(_k, cb) { if (typeof cb === "function") cb({}); },
        set(obj, cb) {
          if (obj && obj.gw_dismissed_terminal_tasks_v1) {
            sandbox.__savedDismissedLocal = obj.gw_dismissed_terminal_tasks_v1;
          }
          if (typeof cb === "function") cb();
        },
      },
    },
  },
};

vm.createContext(sandbox);
vm.runInContext(instrumented, sandbox, { filename: contentPath });

const w = win.__w32;

async function main() {
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(w.terminalBar.style.display, "none", "初始无终态任务时脉冲条应隐藏");

  // 1) snapshot 中不同通道（chatgpt）任务应被过滤
  portMessageListener({
    type: "sse_event",
    event: "snapshot",
    data: {
      ok: true,
      last_terminal_task: {
        task_id: "task_other_ch",
        channel: "chatgpt",
        project: "demo",
        state: "succeeded",
      },
    },
  });
  assert.strictEqual(w.terminalBar.style.display, "none", "非当前通道任务不得展示");

  // 2) snapshot 中当前通道（gemini）last_terminal_task 正常展示（即使面板收起）
  const task1 = {
    task_id: "task_w32_001",
    channel: "gemini",
    project: "gemini-gateway",
    state: "succeeded",
    exit_code: 0,
    verify_status: "passed",
    head_changed: true,
    changed_count: 2,
    changed_files: ["extension/content.js", "extension/content.css"],
    scope_violations: [],
    redline_hits: [],
    diff_stat: " extension/content.js | 40 ++++\n 1 file changed",
    structured_summary: {
      digest: {
        goal_brief: "实现终态脉冲条与双态复制按钮",
        duration_s: 12.5,
        tests: "4 passed",
        review: "all_pass",
      },
    },
    verify_summary: "unittest 4/4 passed",
    log_tail: "",
  };
  portMessageListener({
    type: "sse_event",
    event: "snapshot",
    data: {
      ok: true,
      channels: {
        gemini: { ok: true, project_root: "C:/example/repo", last_terminal_task: task1 },
        chatgpt: { ok: true, project_root: "C:/example/repo" },
      },
    },
  });
  assert.strictEqual(w.terminalBar.style.display, "flex", "当前通道 last_terminal_task 应在收起态展示脉冲条");
  assert.ok(w.terminalText.textContent.includes("gemini-gateway"));

  // 3) 点击主按钮「复制摘要」
  w.terminalCopySummaryBtn.triggerClick();
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(clipboardWrites.length, 1);
  const summaryMd = clipboardWrites[0];
  assert.ok(summaryMd.includes("实现终态脉冲条与双态复制按钮"), "摘要应包含 goal_brief");
  assert.ok(summaryMd.includes("extension/content.js"), "摘要应包含变更文件");
  assert.ok(summaryMd.includes("unittest 4/4 passed"), "摘要应包含 verify_summary");
  assert.ok(summaryMd.includes("all_pass"), "摘要应包含 digest.review");
  assert.ok(
    summaryMd.endsWith('*仅当上述摘要不足以定论时，再调用一次 `get_task_status(task_id="task_w32_001", project="gemini-gateway")`*'),
    "摘要结尾必须包含精确降级提示"
  );
  assert.ok(new TextEncoder().encode(summaryMd).length <= 6144, "摘要字节数必须 <= 6KB");

  // 4) 点击次按钮「工具指令」
  w.terminalCopyCmdBtn.triggerClick();
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(clipboardWrites.length, 2);
  assert.strictEqual(
    clipboardWrites[1],
    '【本地任务完工验收】不要调用 workspace_snapshot / list_files，请直接只调用一次 get_task_status(task_id="task_w32_001", project="gemini-gateway")，基于返回的 review_bundle 给出验收结论与下一步建议。'
  );

  // 5) 点击 × 关闭并写入 chrome.storage.local（不污染宿主 sessionStorage），随后重放 snapshot / resync 不得复弹
  w.terminalDismissBtn.triggerClick();
  assert.strictEqual(w.terminalBar.style.display, "none", "点击关闭后脉冲条应隐藏");
  assert.strictEqual(mockSessionStorage.getItem("gw:dismissedTerminalTaskId:a"), null, "不得写入宿主共享 sessionStorage");
  assert.ok(
    sandbox.__savedDismissedLocal &&
      Array.isArray(sandbox.__savedDismissedLocal.a) &&
      sandbox.__savedDismissedLocal.a.includes("task_w32_001"),
    "应持久化到 chrome.storage.local"
  );

  portMessageListener({
    type: "sse_event",
    event: "snapshot",
    data: { ok: true, last_terminal_task: task1 },
  });
  assert.strictEqual(w.terminalBar.style.display, "none", "已关闭任务在 snapshot 重放时不得复弹");

  portMessageListener({
    type: "sse_event",
    event: "resync",
    data: { type: "agent_task_terminal", task: task1 },
  });
  assert.strictEqual(w.terminalBar.style.display, "none", "已关闭任务在 resync 重放时不得复弹");

  // 6) 新 task_id 的增量 update（含超大失败日志）正常弹出且摘要严格 <= 6144 bytes 并保留结尾
  const task2 = {
    task_id: "task_w32_002",
    channel: "gemini",
    project: "demo-proj",
    state: "failed",
    exit_code: 1,
    verify_status: "failed",
    changed_count: 1,
    changed_files: ["a.py"],
    scope_violations: ["outside.py"],
    redline_hits: ["secret.env"],
    diff_stat: "x".repeat(4000),
    structured_summary: { digest: { goal_brief: "测试超大摘要截断", failure_reason: "AssertionError" } },
    verify_summary: "1 failed",
    log_tail: "中文日志错误行\n".repeat(600),
  };
  portMessageListener({
    type: "sse_event",
    event: "update",
    data: { type: "agent_task_terminal", task: task2 },
  });
  assert.strictEqual(w.terminalBar.style.display, "flex", "新 task_id 的 update 应弹出脉冲条");
  assert.ok(w.terminalDot.className.includes("gw-dot-err"), "失败任务应显示红点");

  const clippedMd = w.buildTerminalSummaryMarkdown(task2);
  assert.ok(new TextEncoder().encode(clippedMd).length <= 6144, "超大摘要截断后 UTF-8 字节数必须 <= 6144");
  assert.ok(
    clippedMd.endsWith('*仅当上述摘要不足以定论时，再调用一次 `get_task_status(task_id="task_w32_002", project="demo-proj")`*'),
    "截断后仍必须完整保留结尾指令"
  );

  console.log("CONTENT_WAVE32_OK");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-e", js_harness, str(CONTENT_JS_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("CONTENT_WAVE32_OK", proc.stdout)

    def test_content_extract_cockpit_snapshot_preserves_version(self) -> None:
        """回归验证 F8：v3 单端口 raw 顶层含 gateway_version/git_sha 时透传至切片，缺省时不注入多余键。"""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const srcRaw = fs.readFileSync(process.argv[1], "utf8");
const patched = srcRaw.replace(
  /\}\)\(\);\s*$/,
  `
  globalThis.__gwVerTest = {
    extractCockpitSnapshot,
    versionFooter,
    reloadBanner,
    staleBackendBanner,
    staleBackendText,
    render,
    setCockpit(c) { cockpit = c; },
    setStatus(s) { status = s; },
    setInvalidated(v) { extensionInvalidated = Boolean(v); },
  };
})();`
);

class MockEl {
  constructor(tag) {
    this.tagName = String(tag || "div").toUpperCase();
    this.children = [];
    this.style = { setProperty() {} };
    this.attrs = {};
    this.textContent = "";
    this.value = "";
    this.className = "";
    this.classList = { add() {}, remove() {}, toggle() {}, contains() { return false; } };
  }
  get firstChild() { return this.children[0] || null; }
  appendChild(c) { this.children.push(c); return c; }
  removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); return c; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] || null; }
  addEventListener() {}
  removeEventListener() {}
  attachShadow() { return new MockEl("shadow-root"); }
  getBoundingClientRect() { return { left: 0, top: 0, width: 200, height: 100 }; }
  contains() { return false; }
}

const doc = new MockEl("document");
doc.documentElement = new MockEl("html");
doc.body = new MockEl("body");
doc.hidden = false;
doc.createElement = (t) => new MockEl(t);
doc.querySelector = () => null;
doc.getElementById = () => null;

const loc = { hostname: "gemini.google.com", href: "https://gemini.google.com/app" };
const sandbox = {
  window: {
    location: loc,
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener() {},
    removeEventListener() {},
    requestAnimationFrame: (cb) => { cb(); return 1; },
    cancelAnimationFrame() {},
  },
  location: loc,
  document: doc,
  navigator: {},
  chrome: {
    runtime: {
      lastError: null,
      getManifest: () => ({ version: "1.5.0" }),
      sendMessage: (_m, cb) => { if (cb) cb({ ok: true }); },
      connect: () => ({
        onMessage: { addListener() {} },
        onDisconnect: { addListener() {} },
        postMessage() {},
        disconnect() {},
      }),
      onMessage: { addListener() {}, removeListener() {} },
    },
    storage: { local: { get: (_k, cb) => cb({}), set() {} } },
  },
  console,
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  Promise,
  Set,
  Map,
  URL,
};
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

vm.runInNewContext(patched, sandbox, { filename: "content.js" });
const exp = sandbox.__gwVerTest;

// 1. 顶层带 gateway_version / git_sha，channels.gemini 不带
const withVer = exp.extractCockpitSnapshot({
  ok: true,
  gateway_version: "2.4.0",
  git_sha: "deadbee",
  channels: {
    gemini: { current_project: "demo", projects: ["demo"], allow_write: false },
  },
});
assert.strictEqual(withVer.gateway_version, "2.4.0");
assert.strictEqual(withVer.git_sha, "deadbee");
exp.setCockpit(withVer);
exp.render();
assert.strictEqual(exp.versionFooter.textContent, "GW v2.4.0 (deadbee) · EXT v1.5.0");

// 2. 顶层与通道均不含版本/过期字段时，不注入多余键
const withoutVer = exp.extractCockpitSnapshot({
  ok: true,
  channels: {
    gemini: { current_project: "demo", projects: ["demo"], allow_write: false },
  },
});
assert.strictEqual("gateway_version" in withoutVer, false);
assert.strictEqual("git_sha" in withoutVer, false);
assert.strictEqual("code_stale" in withoutVer, false);
assert.strictEqual("restart_pending" in withoutVer, false);

// 3. 顶层 code_stale / restart_pending 透传与权威覆盖（false 不被残留 true 粘滞）+ 胶囊横幅区分
const staleSnap = exp.extractCockpitSnapshot({
  ok: true,
  code_stale: true,
  restart_pending: false,
  channels: {
    gemini: { current_project: "demo", projects: ["demo"], allow_write: false, restart_pending: true },
  },
});
assert.strictEqual(staleSnap.code_stale, true);
assert.strictEqual(staleSnap.restart_pending, false);
exp.setStatus({ a: { running: true }, b: { running: false } });
exp.setCockpit(staleSnap);
exp.setInvalidated(false);
exp.render();
assert.strictEqual(exp.staleBackendBanner.style.display, "flex");
assert.strictEqual(exp.reloadBanner.style.display, "none");
assert.ok(exp.staleBackendText.textContent.includes("请重启网关服务"));

// 扩展失效时严格互斥：只显示 reloadBanner，不叠显 staleBackendBanner
exp.setInvalidated(true);
exp.render();
assert.strictEqual(exp.reloadBanner.style.display, "inline-flex");
assert.strictEqual(exp.staleBackendBanner.style.display, "none");

// 后端重启恢复新鲜态后横幅自动隐藏
const freshSnap = exp.extractCockpitSnapshot({
  ok: true,
  code_stale: false,
  restart_pending: false,
  channels: {
    gemini: { current_project: "demo", projects: ["demo"], allow_write: false, code_stale: true },
  },
});
assert.strictEqual(freshSnap.code_stale, false);
exp.setInvalidated(false);
exp.setCockpit(freshSnap);
exp.render();
assert.strictEqual(exp.staleBackendBanner.style.display, "none");

console.log("F8_VERSION_OK");
"""
        proc = subprocess.run(
            [node_bin, "-e", js_harness, str(CONTENT_JS_PATH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("F8_VERSION_OK", proc.stdout)

    def test_content_terminal_persistent_dismiss_fifo_race_and_error_summary(self) -> None:
        """Wave 2：验证终态通知条 chrome.storage.local 持久关闭、首帧竞态消除、多标签同步、100 条 FIFO 裁剪与 error_summary 渲染。"""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const contentPath = process.argv[1];
const contractsPath = process.argv[2];
const rawCode = fs.readFileSync(contentPath, "utf8");
const endMarker = "})();";
const endIdx = rawCode.lastIndexOf(endMarker);
assert.ok(endIdx > 0);
const instrumented =
  rawCode.slice(0, endIdx) +
  "\n;window.__w2 = { terminalBar, terminalDismissBtn, buildTerminalSummaryMarkdown, saveDismissedTerminalTaskId, render };\n" +
  rawCode.slice(endIdx);

function makeNode(tag) {
  const listeners = {};
  return {
    tagName: String(tag || "DIV").toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    title: "",
    type: "",
    disabled: false,
    value: "",
    style: {},
    children: [],
    parentNode: null,
    shadowRoot: null,
    classList: { add() {}, remove() {}, toggle() {} },
    get firstChild() { return this.children[0] || null; },
    appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
    removeChild(child) { this.children = this.children.filter((c) => c !== child); child.parentNode = null; },
    remove() { if (this.parentNode) this.parentNode.removeChild(this); },
    contains(target) { return target === this || this.children.some((c) => c.contains && c.contains(target)); },
    addEventListener(type, fn) { if (!listeners[type]) listeners[type] = []; listeners[type].push(fn); },
    removeEventListener() {},
    triggerClick() {
      (listeners.click || []).forEach((fn) => fn({ stopPropagation() {}, preventDefault() {} }));
    },
    attachShadow(init) {
      const root = makeNode("SHADOW-ROOT");
      root.mode = init && init.mode;
      root.activeElement = null;
      this.shadowRoot = root;
      return root;
    },
    getBoundingClientRect() { return { left: 100, top: 80, width: 220, height: 48 }; },
    setAttribute() {},
  };
}

// 共享持久化 chrome.storage.local mock（支持 stateful get/set/onChanged 与可选延迟）
const sharedLocalStore = {};
const storageChangedListeners = new Set();
let getDelayMs = 0;

function createStorageMock() {
  return {
    local: {
      get(key, cb) {
        const respond = () => {
          const out = {};
          if (typeof key === "string") {
            if (Object.prototype.hasOwnProperty.call(sharedLocalStore, key)) {
              out[key] = JSON.parse(JSON.stringify(sharedLocalStore[key]));
            }
          } else if (Array.isArray(key)) {
            for (const k of key) {
              if (Object.prototype.hasOwnProperty.call(sharedLocalStore, k)) {
                out[k] = JSON.parse(JSON.stringify(sharedLocalStore[k]));
              }
            }
          }
          if (typeof cb === "function") cb(out);
        };
        if (getDelayMs > 0) {
          setTimeout(respond, getDelayMs);
        } else {
          respond();
        }
      },
      set(obj, cb) {
        const changes = {};
        for (const [k, v] of Object.entries(obj || {})) {
          const oldVal = sharedLocalStore[k] !== undefined ? JSON.parse(JSON.stringify(sharedLocalStore[k])) : undefined;
          const newVal = JSON.parse(JSON.stringify(v));
          sharedLocalStore[k] = newVal;
          changes[k] = { oldValue: oldVal, newValue: JSON.parse(JSON.stringify(newVal)) };
        }
        for (const fn of Array.from(storageChangedListeners)) {
          try { fn(changes, "local"); } catch (_e) {}
        }
        if (typeof cb === "function") cb();
      },
    },
    onChanged: {
      addListener(fn) { storageChangedListeners.add(fn); },
      removeListener(fn) { storageChangedListeners.delete(fn); },
    },
  };
}

function mountInstance() {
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
  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    requestAnimationFrame(cb) { return setTimeout(cb, 0); },
    cancelAnimationFrame(id) { clearTimeout(id); },
    addEventListener() {},
    removeEventListener() {},
  };
  win.window = win;
  const sessionMap = new Map();
  let portMsgListener = null;
  const sandbox = {
    window: win,
    document: doc,
    navigator: { clipboard: { async writeText() {} } },
    sessionStorage: {
      getItem(k) { return sessionMap.has(k) ? sessionMap.get(k) : null; },
      setItem(k, v) { sessionMap.set(k, String(v)); },
      removeItem(k) { sessionMap.delete(k); },
    },
    TextEncoder,
    location: { hostname: "gemini.google.com", href: "https://gemini.google.com/app/aaa", pathname: "/app/aaa" },
    console,
    setTimeout,
    clearTimeout,
    Date,
    Math,
    JSON,
    Object,
    Array,
    String,
    Number,
    Boolean,
    Promise,
    Set,
    Map,
    chrome: {
      runtime: {
        connect() {
          return {
            onMessage: { addListener(fn) { portMsgListener = fn; } },
            onDisconnect: { addListener() {} },
            postMessage() {},
            disconnect() {},
          };
        },
        sendMessage(_msg, cb) {
          cb({ ok: true, running: true, a: { running: true }, b: { running: true } });
        },
        onMessage: { addListener() {}, removeListener() {} },
        lastError: null,
      },
      storage: createStorageMock(),
    },
  };
  vm.createContext(sandbox);
  vm.runInContext(instrumented, sandbox, { filename: contentPath });
  return { win, w: win.__w2, pushPort: (m) => portMsgListener && portMsgListener(m) };
}

async function main() {
  // 1) 实例 A 收到 task_p1，点击 × 持久写入 chrome.storage.local
  const tabA = mountInstance();
  await new Promise((r) => setTimeout(r, 15));
  const task1 = { task_id: "task_p1", channel: "gemini", project: "gemini-gateway", state: "succeeded" };
  tabA.pushPort({ type: "sse_event", event: "snapshot", data: { ok: true, last_terminal_task: task1 } });
  assert.strictEqual(tabA.w.terminalBar.style.display, "flex");

  // 同时打开第二个标签页 B（收到同一 task_p1）
  const tabB = mountInstance();
  await new Promise((r) => setTimeout(r, 15));
  tabB.pushPort({ type: "sse_event", event: "snapshot", data: { ok: true, last_terminal_task: task1 } });
  assert.strictEqual(tabB.w.terminalBar.style.display, "flex");

  // 在 tabA 点 ×：tabA 立即隐藏，且通过 storage.onChanged 同步隐藏 tabB
  tabA.w.terminalDismissBtn.triggerClick();
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(tabA.w.terminalBar.style.display, "none");
  assert.strictEqual(tabB.w.terminalBar.style.display, "none", "多标签页应通过 chrome.storage.onChanged 同步关闭");
  assert.deepStrictEqual(sharedLocalStore.gw_dismissed_terminal_tasks_v1.a, ["task_p1"]);

  tabA.win.__gwPanelTeardown();
  tabB.win.__gwPanelTeardown();

  // 2) 模拟重启浏览器（全新 sessionStorage + 延迟 chrome.storage.local.get 竞态）：
  //    首帧 SSE 先推送 task_p1，随后 storage.local.get 回调返回后立即补检并隐藏
  getDelayMs = 25;
  const tabRestart = mountInstance();
  tabRestart.pushPort({ type: "sse_event", event: "snapshot", data: { ok: true, last_terminal_task: task1 } });
  assert.strictEqual(tabRestart.w.terminalBar.style.display, "flex", "异步读取未完成前先展示了首帧");
  await new Promise((r) => setTimeout(r, 45));
  assert.strictEqual(tabRestart.w.terminalBar.style.display, "none", "storage.local 回调返回后必须补检并隐藏已关闭任务");

  // 重连 SSE 重放 task_p1 仍不复弹；新 task_p2 正常弹出
  tabRestart.pushPort({ type: "sse_event", event: "resync", data: { type: "agent_task_terminal", task: task1 } });
  assert.strictEqual(tabRestart.w.terminalBar.style.display, "none", "重启后同 task_id 绝不复弹");
  const task2 = { task_id: "task_p2", channel: "gemini", project: "gemini-gateway", state: "succeeded" };
  tabRestart.pushPort({ type: "sse_event", event: "update", data: { type: "agent_task_terminal", task: task2 } });
  assert.strictEqual(tabRestart.w.terminalBar.style.display, "flex", "新 task_id 必须正常弹出");

  // 3) 超过 100 条 FIFO 裁剪（写入 105 条新 ID，总长度严格 <= 100 且最早的被淘汰）
  getDelayMs = 0;
  for (let i = 1; i <= 105; i++) {
    tabRestart.w.saveDismissedTerminalTaskId("fifo_" + i);
  }
  await new Promise((r) => setTimeout(r, 20));
  const bucketA = sharedLocalStore.gw_dismissed_terminal_tasks_v1.a;
  assert.strictEqual(bucketA.length, 100, "每通道持久关闭列表上限必须为 100");
  assert.strictEqual(bucketA[0], "fifo_6", "最旧条目应按 FIFO 裁剪");
  assert.strictEqual(bucketA[99], "fifo_105", "最新条目应保留在队尾");

  // 4) 加载真实后端契约样例 admin_api_contracts.json 验证 error_summary 渲染（中文分类「静默卡死」+ 步骤对象数组）
  const contracts = JSON.parse(fs.readFileSync(contractsPath, "utf8"));
  const failedWithSummary = Object.assign(
    {},
    contracts.events.agent_task_terminal.sample,
    { log_tail: "SHOULD_NOT_FALLBACK_RAW_LOG_TAIL" }
  );
  const errMd = tabRestart.w.buildTerminalSummaryMarkdown(failedWithSummary);
  assert.ok(errMd.includes("error_code: `IDLE_STALL`"), "metaParts 应包含 error_code");
  assert.ok(errMd.includes("### 异常根因摘要"), "存在 error_summary 时应优先渲染异常根因摘要");
  assert.ok(errMd.includes("静默卡死"), "应映射 idle_stall 中文名「静默卡死」");
  assert.ok(errMd.includes(failedWithSummary.error_summary.headline), "应包含 headline");
  assert.ok(errMd.includes("静默时长**: 300s"), "idle_seconds > 0 时应渲染静默时长");
  assert.ok(errMd.includes("pytest -q tests/"), "应包含 failed_command");
  assert.ok(errMd.includes("#1 [tool] run_command (ACTIVE)"), "应正确渲染 last_steps 对象数组");
  assert.ok(errMd.includes(failedWithSummary.error_summary.stderr_tail), "应包含 stderr_tail");
  assert.ok(!errMd.includes("SHOULD_NOT_FALLBACK_RAW_LOG_TAIL"), "存在 error_summary 时不应重复渲染原始 log_tail");

  // 反例：非静默错误 idle_seconds: 0 不得渲染「静默时长: 0s」
  const nonIdleFailed = {
    task_id: "task_err_zero_idle",
    channel: "gemini",
    project: "gemini-gateway",
    state: "failed",
    exit_code: 1,
    error_code: "REPEAT_TOOL_FAILURE",
    error_summary: {
      category: "repeat_tool_failure",
      code: "REPEAT_TOOL_FAILURE",
      headline: "工具连续重复失败触发熔断",
      idle_seconds: 0,
      failed_command: "pytest -q tests/",
      last_steps: [],
      stderr_tail: "AssertionError: boom",
    },
  };
  const zeroIdleMd = tabRestart.w.buildTerminalSummaryMarkdown(nonIdleFailed);
  assert.ok(zeroIdleMd.includes("重复报错熔断"), "应映射 repeat_tool_failure 中文名");
  assert.ok(!zeroIdleMd.includes("静默时长"), "idle_seconds 为 0 时不得渲染静默时长");

  // 无 error_summary 时优雅回退 log_tail
  const failedFallback = {
    task_id: "task_err_2",
    channel: "gemini",
    project: "gemini-gateway",
    state: "failed",
    exit_code: 1,
    log_tail: "FALLBACK_RAW_LOG_TAIL_LINE",
  };
  const fbMd = tabRestart.w.buildTerminalSummaryMarkdown(failedFallback);
  assert.ok(fbMd.includes("### 失败日志尾段"), "无 error_summary 时应回退失败日志尾段");
  assert.ok(fbMd.includes("FALLBACK_RAW_LOG_TAIL_LINE"));

  tabRestart.win.__gwPanelTeardown();
  console.log("WAVE2_PERSISTENT_DISMISS_AND_ERROR_SUMMARY_OK");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        contracts_path = ROOT_DIR / "tests" / "fixtures" / "admin_api_contracts.json"
        proc = subprocess.run(
            [node_bin, "-e", js_harness, str(CONTENT_JS_PATH), str(contracts_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("WAVE2_PERSISTENT_DISMISS_AND_ERROR_SUMMARY_OK", proc.stdout)

    def test_public_health_fail_ttl_and_funnel_ok_precedence(self) -> None:
        """行为测试：失败短缓存 5s 可重试恢复；Funnel 活跃时本机探针失败不误判为 Funnel 断开。"""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const contentPath = process.argv[2];

async function testBackgroundFailTtl() {
  let fakeNow = 1700000000000;
  let fetchCalls = 0;
  let mode = "fail";
  const FakeDate = class extends Date {
    static now() { return fakeNow; }
  };
  const ctx = {
    console,
    Date: FakeDate,
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    clearInterval: () => {},
    fetch: async () => {
      fetchCalls += 1;
      if (mode === "fail") throw new Error("proxy_refused");
      return { ok: true, status: 200 };
    },
    chrome: {
      runtime: {
        id: "test-ext",
        getManifest: () => ({ version: "1.5.0" }),
        onMessage: { addListener() {} },
        onConnect: { addListener() {} },
        onInstalled: { addListener() {} },
        onStartup: { addListener() {} },
        connectNative: () => ({ onMessage: { addListener() {} }, onDisconnect: { addListener() {} }, postMessage() {} }),
      },
      storage: {
        local: { get: async () => ({}), set: async () => {} },
        session: { get: async () => ({}), set: async () => {} },
      },
      tabs: { onRemoved: { addListener() {} }, onUpdated: { addListener() {} }, query: async () => [] },
      alarms: { create() {}, onAlarm: { addListener() {} } },
      notifications: { onClicked: { addListener() {} }, create() {} },
    },
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(bgPath, "utf8"), ctx, { filename: bgPath });

  const url = "https://node.example.ts.net";
  const r1 = await ctx.probePublicHealth(url);
  assert.strictEqual(fetchCalls, 1);
  assert.strictEqual(r1.reachable, true, "第 1 次失败允许宽容");
  assert.strictEqual(r1.consecutive_failures, 1);

  // 2s 内命中 5s 失败短缓存，不重复 fetch
  fakeNow += 2000;
  await ctx.probePublicHealth(url);
  assert.strictEqual(fetchCalls, 1, "5s 内应命中失败短缓存");

  // 6s 后（远小于 30s）应重新探测，第 2 次失败标 reachable=false
  fakeNow += 4000;
  const r2 = await ctx.probePublicHealth(url);
  assert.strictEqual(fetchCalls, 2, "超过 5s 失败缓存必须重试，不能卡满 30s");
  assert.strictEqual(r2.reachable, false);
  assert.strictEqual(r2.consecutive_failures, 2);

  // 代理恢复后，6s 后重试应立即恢复 reachable=true，并进入 30s 成功缓存
  mode = "ok";
  fakeNow += 6000;
  const r3 = await ctx.probePublicHealth(url);
  assert.strictEqual(fetchCalls, 3);
  assert.strictEqual(r3.reachable, true);
  assert.strictEqual(r3.error, null);
  assert.strictEqual(r3.consecutive_failures, 0);

  // 成功后 15s 内仍命中 30s 缓存
  fakeNow += 15000;
  await ctx.probePublicHealth(url);
  assert.strictEqual(fetchCalls, 3, "成功结果应保持 30s 缓存");

  // force=true 强制绕过缓存
  await ctx.probePublicHealth(url, { force: true });
  assert.strictEqual(fetchCalls, 4, "force=true 应立即重测");
}

function testContentTunnelSemantics() {
  const src = fs.readFileSync(contentPath, "utf8");
  // 验证真实 render 路径：通过最小 DOM 沙箱执行 content.js 并推送不同 status/cockpit 组合
  class FakeEl {
    constructor(tag) {
      this.tagName = String(tag || "div").toUpperCase();
      this.className = "";
      this.textContent = "";
      this.title = "";
      this.hidden = false;
      this.disabled = false;
      this.value = "";
      this.style = {};
      this.dataset = {};
      this.children = [];
      this._attrs = {};
      this._listeners = {};
      this.classList = {
        add: (...c) => { this.className = Array.from(new Set(this.className.split(/\s+/).filter(Boolean).concat(c))).join(" "); },
        remove: (...c) => { this.className = this.className.split(/\s+/).filter(x => x && !c.includes(x)).join(" "); },
        toggle: (c, f) => (f ? this.classList.add(c) : this.classList.remove(c)),
        contains: (c) => this.className.split(/\s+/).includes(c),
      };
    }
    setAttribute(k, v) { this._attrs[k] = String(v); if (k === "class") this.className = String(v); }
    getAttribute(k) { return this._attrs[k] || null; }
    appendChild(ch) { if (ch) { ch.parentNode = this; this.children.push(ch); } return ch; }
    append(...chs) { for (const c of chs) if (c && typeof c === "object") this.appendChild(c); }
    removeChild(ch) { const i = this.children.indexOf(ch); if (i >= 0) this.children.splice(i, 1); }
    remove() { if (this.parentNode) this.parentNode.removeChild(this); }
    addEventListener(t, fn) { (this._listeners[t] = this._listeners[t] || []).push(fn); }
    removeEventListener() {}
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
    querySelectorAll(sel) {
      const out = [];
      const cls = sel.startsWith(".") ? sel.slice(1) : null;
      const walk = (n) => {
        for (const c of n.children || []) {
          if (cls && c.classList && c.classList.contains(cls)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }
    attachShadow() { this.shadowRoot = new FakeEl("shadow"); return this.shadowRoot; }
    getBoundingClientRect() { return { left: 0, top: 0, width: 100, height: 30 }; }
    closest() { return null; }
  }
  const body = new FakeEl("body");
  const doc = {
    body,
    documentElement: new FakeEl("html"),
    visibilityState: "visible",
    hidden: false,
    createElement: (t) => new FakeEl(t),
    createTextNode: (t) => ({ textContent: String(t) }),
    getElementById: () => null,
    addEventListener() {},
    removeEventListener() {},
    querySelector: () => null,
    querySelectorAll: () => [],
  };
  let portListener = null;
  const fakePort = {
    name: "gw-panel:a",
    onMessage: { addListener(fn) { portListener = fn; } },
    onDisconnect: { addListener() {} },
    postMessage() {},
    disconnect() {},
  };
  const win = {
    location: { hostname: "gemini.google.com", href: "https://gemini.google.com/app/abc123", pathname: "/app/abc123" },
    innerWidth: 1440,
    innerHeight: 900,
    addEventListener() {},
    removeEventListener() {},
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    document: doc,
  };
  const ctx = {
    window: win,
    document: doc,
    location: win.location,
    localStorage: win.localStorage,
    sessionStorage: win.sessionStorage,
    navigator: win.navigator,
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    clearInterval: () => {},
    requestAnimationFrame: (fn) => fn(),
    chrome: {
      runtime: {
        id: "test-ext",
        getManifest: () => ({ version: "1.5.0" }),
        connect: () => fakePort,
        sendMessage: (_m, cb) => { if (typeof cb === "function") cb({ ok: true }); },
        onMessage: { addListener() {} },
      },
      storage: {
        local: { get: (_k, cb) => { if (typeof cb === "function") cb({}); }, set: (_o, cb) => { if (typeof cb === "function") cb(); } },
        onChanged: { addListener() {}, removeListener() {} },
      },
    },
  };
  vm.createContext(ctx);
  vm.runInContext(src, ctx, { filename: contentPath });
  assert.ok(portListener, "content.js 应注册 port 消息监听");

  const shadow = body.children.find(c => c.shadowRoot).shadowRoot;
  const headerDot = shadow.querySelector(".gw-dot");
  const findTunnelRow = () => {
    let found = null;
    const walk = (n) => {
      for (const c of n.children || []) {
        if (!found && typeof c.textContent === "string" && c.textContent.includes("公网隧道")) found = c;
        walk(c);
      }
    };
    walk(shadow);
    return found;
  };

  // 展开面板以渲染 tunnelRow
  const header = shadow.querySelector(".gw-header");
  if (header && header._listeners.click) header._listeners.click[0]({ target: header });

  // 场景 1：宿主已确认 funnel_ok=true，但本机浏览器探针失败（系统代理）-> 绿灯，不误报 Funnel 断开
  portListener({
    type: "status_push",
    data: { a: { running: true, port: 8787 }, public_health: { reachable: false, error: "timeout" } },
  });
  portListener({
    type: "sse_event",
    event: "snapshot",
    data: { ok: true, runtime: { funnel_ok: true } },
  });
  assert.ok(headerDot.className.includes("gw-dot-on"), "funnel_ok=true 时应保持绿灯，实际: " + headerDot.className);
  const t1 = findTunnelRow();
  assert.ok(t1 && t1.textContent.includes("Funnel 活跃") && t1.textContent.includes("系统代理"), "应提示受系统代理影响而非 Funnel 断开: " + (t1 && t1.textContent));

  // 场景 2：宿主确认 funnel_ok=false -> 黄灯 + 明确提示 Funnel 已断开
  portListener({
    type: "sse_event",
    event: "snapshot",
    data: { ok: true, runtime: { funnel_ok: false } },
  });
  assert.ok(headerDot.className.includes("gw-dot-warn"), "funnel_ok=false 必须黄灯告警");
  const t2 = findTunnelRow();
  assert.ok(t2 && t2.textContent.includes("Funnel 已断开"), "应提示 Funnel 已断开: " + (t2 && t2.textContent));

  // 场景 3：funnel_ok 未知(null) + 浏览器探针失败 -> 保守黄灯并提示探针不可达
  portListener({
    type: "sse_event",
    event: "snapshot",
    data: { ok: true, runtime: { funnel_ok: null } },
  });
  assert.ok(headerDot.className.includes("gw-dot-warn"), "funnel_ok 未知且探针失败应保守告警");
  const t3 = findTunnelRow();
  assert.ok(t3 && t3.textContent.includes("公网隧道探针不可达"), "应提示探针不可达: " + (t3 && t3.textContent));

  if (typeof win.__gwPanelTeardown === "function") win.__gwPanelTeardown();
}

(async () => {
  await testBackgroundFailTtl();
  testContentTunnelSemantics();
  console.log("PUBLIC_HEALTH_FAIL_TTL_AND_FUNNEL_OK_PRECEDENCE_OK");
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-r", str(VM_PRELOAD_PATH), "-e", js_harness, str(BG_JS_PATH), str(CONTENT_JS_PATH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("PUBLIC_HEALTH_FAIL_TTL_AND_FUNNEL_OK_PRECEDENCE_OK", proc.stdout)

    def test_background_sse_401_inline_retry_and_watchdog(self) -> None:
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgCode = fs.readFileSync(process.argv[1], "utf8");

let nextTimerId = 1;
const timeouts = new Map();
let nowMs = 1_700_000_000_000;
let nativeTokenRequests = 0;
let sseFetchCount = 0;
let liveStateFetchCount = 0;
let actionFetchCount = 0;
const sseReadResolvers = [];
const sseSignals = [];
let connectListener = null;
const postedToPanel = [];
const localStore = {};

class FakeDate extends Date {
  constructor(...args) {
    if (args.length === 0) super(nowMs);
    else super(...args);
  }
  static now() {
    return nowMs;
  }
}

const nativeMsgListeners = [];
const mockNativePort = {
  onMessage: { addListener: (fn) => nativeMsgListeners.push(fn) },
  onDisconnect: { addListener: () => {} },
  postMessage: (req) => {
    if (req && req.action === "admin_session") {
      nativeTokenRequests += 1;
      setImmediate(() => {
        for (const fn of nativeMsgListeners) {
          fn({
            id: req.id,
            ok: true,
            cookie_name: "gw_admin_session",
            cookie_value: "fresh_tok_" + nativeTokenRequests,
          });
        }
      });
    }
  },
  disconnect: () => {},
};

const ctx = {
  console,
  URL,
  Promise,
  Map,
  Set,
  Array,
  Object,
  RegExp,
  Math,
  Number,
  String,
  Boolean,
  Error,
  Date: FakeDate,
  TextDecoder,
  TextEncoder,
  AbortController,
  setTimeout: (fn, ms) => {
    const id = nextTimerId++;
    timeouts.set(id, { fn, ms: Number(ms) || 0 });
    return id;
  },
  clearTimeout: (id) => {
    timeouts.delete(id);
  },
  setInterval: (fn, ms) => {
    const id = nextTimerId++;
    timeouts.set(id, { fn, ms: Number(ms) || 0, interval: true });
    return id;
  },
  clearInterval: (id) => {
    timeouts.delete(id);
  },
  fetch: async (url, opts) => {
    const u = String(url);
    if (u.includes("/admin/events")) {
      sseFetchCount += 1;
      const sig = opts && opts.signal;
      sseSignals.push(sig);
      // 1st call returns 401 -> must force refresh cookie & inline retry once
      if (sseFetchCount === 1) {
        return { ok: false, status: 401 };
      }
      const enc = new TextEncoder();
      return {
        ok: true,
        status: 200,
        body: {
          getReader() {
            return {
              read() {
                return new Promise((resolve, reject) => {
                  if (sig && sig.aborted) {
                    const e = new Error("Aborted");
                    e.name = "AbortError";
                    reject(e);
                    return;
                  }
                  if (sig) {
                    sig.addEventListener("abort", () => {
                      const e = new Error("Aborted");
                      e.name = "AbortError";
                      reject(e);
                    });
                  }
                  sseReadResolvers.push((txt) => resolve({ value: enc.encode(txt), done: false }));
                });
              },
            };
          },
        },
      };
    }
    if (u.includes("/admin/live_state")) {
      liveStateFetchCount += 1;
      if (liveStateFetchCount === 1) {
        return { ok: false, status: 401, json: async () => ({ ok: false, error: "unauthorized" }) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          channels: { gemini: { ok: true, project: "demo" } },
        }),
      };
    }
    if (u.includes("/admin/api/action")) {
      actionFetchCount += 1;
      if (actionFetchCount === 1) {
        return { ok: false, status: 401, json: async () => ({ ok: false, error: "unauthorized" }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true, done: true }) };
    }
    return { ok: false, status: 404, json: async () => ({ ok: false }) };
  },
  chrome: {
    runtime: {
      onMessage: { addListener: () => {} },
      onConnect: { addListener: (fn) => { connectListener = fn; } },
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      connectNative: () => mockNativePort,
      reload: () => {},
    },
    tabs: {
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
    },
    alarms: {
      create: () => {},
      onAlarm: { addListener: () => {} },
    },
    storage: {
      local: {
        get: async (k) => ({ [k]: localStore[k] }),
        set: async (obj) => { Object.assign(localStore, obj); },
      },
    },
    cookies: {
      get: async () => ({ value: "stale_cached_cookie", expirationDate: Math.floor(nowMs / 1000) + 86400 * 20 }),
      set: async () => ({}),
    },
  },
};

vm.createContext(ctx);
vm.runInContext(bgCode, ctx, { filename: "background.js" });

async function flush(n = 15) {
  for (let i = 0; i < n; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

(async () => {
  // 1) Connect panel -> triggers startSseStream -> 401 -> force ensureLoopbackCookie -> inline retry 1x -> 200 stream
  const fakePort = {
    name: "gw-panel",
    sender: { tab: { id: 101 } },
    postMessage: (m) => postedToPanel.push(m),
    onDisconnect: { addListener: () => {} },
  };
  connectListener(fakePort);
  await flush(20);
  assert.strictEqual(nativeTokenRequests, 1, "401 must trigger force native token refresh");
  assert.strictEqual(sseFetchCount, 2, "startSseStream must inline retry once after 401 refresh");

  // 2) Verify 45s watchdog timer armed, keepalive resets it, firing it aborts & schedules jittered reconnect
  const findWatchdog = () =>
    Array.from(timeouts.entries()).find(([, v]) => v.ms === 45000 && !v.interval);
  const wd1 = findWatchdog();
  assert.ok(wd1, "startSseStream must arm 45000ms watchdog timer");
  assert.strictEqual(sseReadResolvers.length, 1);
  sseReadResolvers.shift()(": keepalive\n\n");
  await flush(10);
  assert.strictEqual(timeouts.has(wd1[0]), false, "keepalive must clear previous watchdog");
  const wd2 = findWatchdog();
  assert.ok(wd2 && wd2[0] !== wd1[0], "keepalive must re-arm a fresh 45000ms watchdog");

  // Fire watchdog timeout -> aborts stream and schedules jittered reconnect
  wd2[1].fn();
  await flush(15);
  assert.strictEqual(sseSignals[1].aborted, true, "watchdog timeout must abort SSE controller");
  const reconnectTimer = Array.from(timeouts.values()).find((v) => !v.interval && v.ms >= 750 && v.ms <= 1500);
  assert.ok(reconnectTimer, "watchdog timeout must schedule jittered reconnect in [750, 1500]ms");

  // 3) Advance time > 30s cooldown, verify handleCockpitState & handleCockpitAction 401 inline retry
  nowMs += 31_000;
  const stRes = await ctx.handleCockpitState("a");
  assert.strictEqual(stRes.ok, true, "handleCockpitState must succeed after 401 force refresh");
  assert.strictEqual(liveStateFetchCount, 2);
  assert.strictEqual(nativeTokenRequests, 2);

  nowMs += 31_000;
  const actRes = await ctx.handleCockpitAction("a", { op: "ping" });
  assert.strictEqual(actRes.ok, true, "handleCockpitAction must succeed after 401 force refresh");
  assert.strictEqual(actionFetchCount, 2);
  assert.strictEqual(nativeTokenRequests, 3);

  console.log("BG_W4_4C_VM_OK");
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-r", str(VM_PRELOAD_PATH), "-e", js_harness, str(BG_JS_PATH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("BG_W4_4C_VM_OK", proc.stdout)

    def test_handle_status_swr_nonblocking_dedup_race_and_degrade(self) -> None:
        """行为测试（W1-5 SWR）：冷态不阻塞返回、并发重入去重、缓存过期后台刷新广播、网络失败降级与旧 URL 竞态丢弃。"""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(n = 8) {
  for (let i = 0; i < n; i += 1) {
    await Promise.resolve();
  }
}

(async () => {
  let fakeNow = 1700000000000;
  let currentPublicUrl = "https://node-a.example.ts.net";
  let localOnline = true;
  let pubFetchCalls = [];
  let pendingPubByUrl = new Map();
  let pubMode = "manual"; // manual | ok | fail
  const broadcasts = [];
  let onConnectListener = null;
  let nativeMsgListener = null;

  const FakeDate = class extends Date {
    static now() { return fakeNow; }
  };

  const ctx = {
    console,
    Date: FakeDate,
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    clearInterval: () => {},
    fetch: async (rawUrl) => {
      const url = String(rawUrl || "");
      if (url.startsWith("http://127.0.0.1:8787/health")) {
        if (!localOnline) {
          throw new Error("ECONNREFUSED");
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            running: true,
            port: 8787,
            pid: 4321,
            started_at: "2026-12-07T00:00:00Z",
            single_port_v3: true,
            public_url: currentPublicUrl,
          }),
        };
      }
      if (url.includes("/admin/live_state")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ ok: true, channels: { gemini: {}, chatgpt: {} } }),
        };
      }
      if (url.startsWith("https://")) {
        pubFetchCalls.push(url);
        if (pubMode === "ok") {
          return { ok: true, status: 200 };
        }
        if (pubMode === "fail") {
          throw new Error("net_down");
        }
        const d = deferred();
        const list = pendingPubByUrl.get(url) || [];
        list.push(d);
        pendingPubByUrl.set(url, list);
        return d.promise;
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
    chrome: {
      runtime: {
        id: "test-ext",
        getManifest: () => ({ version: "1.5.0" }),
        onMessage: { addListener() {} },
        onConnect: { addListener(fn) { onConnectListener = fn; } },
        onInstalled: { addListener() {} },
        onStartup: { addListener() {} },
        connectNative: () => ({
          onMessage: { addListener(fn) { nativeMsgListener = fn; } },
          onDisconnect: { addListener() {} },
          postMessage(msg) {
            if (msg && msg.action === "stop") {
              localOnline = false;
              Promise.resolve().then(() => {
                if (nativeMsgListener) {
                  nativeMsgListener({ req_id: msg.req_id, ok: true, stopped: true });
                }
              });
            }
          },
        }),
      },
      storage: {
        local: { get: async () => ({}), set: async () => {} },
        session: { get: async () => ({}), set: async () => {} },
      },
      tabs: { onRemoved: { addListener() {} }, onUpdated: { addListener() {} }, query: async () => [] },
      alarms: { create() {}, onAlarm: { addListener() {} }, clear: async () => true },
      notifications: { onClicked: { addListener() {} }, create() {} },
    },
  };

  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(bgPath, "utf8"), ctx, { filename: bgPath });

  // 注册一个面板 port 以捕获 broadcastToPanels 增量推送
  assert.ok(typeof onConnectListener === "function", "background.js 应注册 onConnect 监听");
  const panelPortName = vm.runInContext("PANEL_PORT_NAME", ctx);
  const fakePort = {
    name: panelPortName,
    sender: { tab: { id: 101 } },
    onMessage: { addListener() {} },
    onDisconnect: { addListener() {} },
    postMessage(msg) { broadcasts.push(msg); },
    disconnect() {},
  };
  onConnectListener(fakePort);
  broadcasts.length = 0;

  // 1) 冷态首次 handleStatus：公网 fetch 挂起时必须立即返回 null（不阻塞），且只触发 1 次后台 fetch
  const s1 = await ctx.handleStatus();
  assert.strictEqual(s1.ok, true);
  assert.strictEqual(s1.running, true);
  assert.strictEqual(s1.public_health, null, "冷态首次返回不得阻塞等待公网探活，应立即返回 null");
  assert.strictEqual(pubFetchCalls.length, 1, "冷态应已在后台发起 1 次公网探活");
  assert.strictEqual(broadcasts.filter((m) => m.type === "status_push").length, 0);

  // 2) 并发重入去重（dedup）：前一次公网探活仍在途时再次 handleStatus，不得重复发起 fetch
  const s2 = await ctx.handleStatus();
  assert.strictEqual(s2.public_health, null);
  assert.strictEqual(pubFetchCalls.length, 1, "在途探测未结束时必须去重，不得重复 fetch");

  // 3) 后台探测完成 -> 通过 broadcastToPanels 增量推送 status_push，且后续 TTL 内命中缓存不发请求
  const urlA = "https://node-a.example.ts.net/health";
  pendingPubByUrl.get(urlA).shift().resolve({ ok: true, status: 200 });
  await flushMicrotasks();

  const pushes1 = broadcasts.filter((m) => m.type === "status_push");
  assert.strictEqual(pushes1.length, 1, "冷态探测完成后应增量推送 1 次 status_push");
  assert.strictEqual(pushes1[0].data.public_health.reachable, true);
  assert.strictEqual(pushes1[0].data.public_health.error, null);

  fakeNow += 5000;
  const s3 = await ctx.handleStatus();
  assert.strictEqual(s3.public_health.reachable, true, "TTL 内应直接命中缓存返回");
  assert.strictEqual(pubFetchCalls.length, 1, "TTL 内命中缓存不应触发新 fetch");

  // 4) 缓存过期（>30s）后后台刷新 + 网络失败降级：
  // 4a) 首次失败：handleStatus 立即返回旧缓存（reachable=true），后台失败后推送 consecutive_failures=1
  pubMode = "fail";
  fakeNow += 26000; // 累计 31s > 30s
  broadcasts.length = 0;
  const s4 = await ctx.handleStatus();
  assert.strictEqual(s4.public_health.reachable, true, "缓存过期应立即返回 stale 缓存值不阻塞");
  assert.strictEqual(s4.public_health.error, null);
  await flushMicrotasks();

  const pushesFail1 = broadcasts.filter((m) => m.type === "status_push");
  assert.strictEqual(pushesFail1.length, 1, "后台探测失败导致状态变化应广播 status_push");
  assert.strictEqual(pushesFail1[0].data.public_health.error, "net_down");
  assert.strictEqual(pushesFail1[0].data.public_health.consecutive_failures, 1);
  assert.strictEqual(pushesFail1[0].data.public_health.reachable, true, "第 1 次失败允许宽容");

  // 4b) 失败短缓存 5s 过期后再次失败 -> 降级为 reachable=false 并广播
  fakeNow += 6000;
  broadcasts.length = 0;
  const s5 = await ctx.handleStatus();
  assert.strictEqual(s5.public_health.consecutive_failures, 1, "应先立即返回上次失败缓存值");
  await flushMicrotasks();

  const pushesFail2 = broadcasts.filter((m) => m.type === "status_push");
  assert.strictEqual(pushesFail2.length, 1, "第 2 次失败降级为不可达必须广播");
  assert.strictEqual(pushesFail2[0].data.public_health.reachable, false);
  assert.strictEqual(pushesFail2[0].data.public_health.consecutive_failures, 2);

  // 5) 旧 URL 竞态丢弃：urlA 探测挂起期间切换到 urlB，urlB 先成功，旧 urlA 后返回错误不得覆盖或广播
  pubMode = "manual";
  fakeNow += 6000;
  broadcasts.length = 0;
  await ctx.handleStatus(); // 触发 urlA 后台探测（挂起）
  assert.strictEqual((pendingPubByUrl.get(urlA) || []).length, 1);

  currentPublicUrl = "https://node-b.example.ts.net";
  const urlB = "https://node-b.example.ts.net/health";
  const s6 = await ctx.handleStatus();
  assert.strictEqual(s6.public_health, null, "切换到新 URL 冷态应立即返回 null");
  assert.strictEqual((pendingPubByUrl.get(urlB) || []).length, 1);

  // 先让 urlB 成功
  pendingPubByUrl.get(urlB).shift().resolve({ ok: true, status: 200 });
  await flushMicrotasks();
  const pushesB = broadcasts.filter((m) => m.type === "status_push");
  assert.strictEqual(pushesB.length, 1);
  assert.strictEqual(pushesB[0].data.public_health.reachable, true);

  // 再让旧 urlA 返回 500 错误 -> 必须被彻底丢弃，不得广播也不得污染 urlB 缓存
  broadcasts.length = 0;
  pendingPubByUrl.get(urlA).shift().resolve({ ok: false, status: 500 });
  await flushMicrotasks();
  assert.strictEqual(broadcasts.filter((m) => m.type === "status_push").length, 0, "旧 URL 竞态返回必须丢弃不得广播");

  const s7 = await ctx.handleStatus();
  assert.strictEqual(s7.public_health.reachable, true, "新 URL 缓存不得被旧 URL 竞态污染");
  assert.strictEqual(s7.public_health.error, null);

  // 6) 停服/离线竞态丢弃（P2-2）：公网探活仍在途时触发 handleStop()，探活晚归不得广播陈旧在线快照
  currentPublicUrl = "https://node-c.example.ts.net";
  const urlC = "https://node-c.example.ts.net/health";
  pubMode = "manual";
  broadcasts.length = 0;
  const s8 = await ctx.handleStatus();
  assert.strictEqual(s8.running, true);
  assert.strictEqual(s8.public_health, null);
  assert.strictEqual((pendingPubByUrl.get(urlC) || []).length, 1, "应存在 1 个在途公网探活");

  const stopRes = await ctx.handleStop();
  assert.strictEqual(stopRes.ok, true);
  assert.strictEqual(stopRes.running, false);
  const stopPushes = broadcasts.filter((m) => m.type === "status_push");
  assert.strictEqual(stopPushes.length, 1, "handleStop 应广播停服快照");
  assert.strictEqual(stopPushes[0].data.running, false);

  broadcasts.length = 0;
  pendingPubByUrl.get(urlC).shift().resolve({ ok: true, status: 200 });
  await flushMicrotasks();
  assert.strictEqual(
    broadcasts.filter((m) => m.type === "status_push").length,
    0,
    "停服后在途公网探活晚归必须被丢弃，不得回推陈旧在线快照"
  );

  // 7) 纯离线切换竞态丢弃：不经 handleStop，本地 /health 失联触发 handleStatus 离线分支后，在途探活晚归同样被丢弃
  localOnline = true;
  currentPublicUrl = "https://node-d.example.ts.net";
  const urlD = "https://node-d.example.ts.net/health";
  const s9 = await ctx.handleStatus();
  assert.strictEqual(s9.running, true);
  assert.strictEqual((pendingPubByUrl.get(urlD) || []).length, 1);

  localOnline = false;
  broadcasts.length = 0;
  const sOffline = await ctx.handleStatus();
  assert.strictEqual(sOffline.running, false);

  pendingPubByUrl.get(urlD).shift().resolve({ ok: true, status: 200 });
  await flushMicrotasks();
  assert.strictEqual(
    broadcasts.filter((m) => m.type === "status_push").length,
    0,
    "切离线后在途公网探活晚归必须被丢弃"
  );

  console.log("SWR_PUBLIC_HEALTH_VM_OK");
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-r", str(VM_PRELOAD_PATH), "-e", js_harness, str(BG_JS_PATH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("SWR_PUBLIC_HEALTH_VM_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
