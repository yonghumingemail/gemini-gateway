"""扩展 P2 修复回归测试：background.js 手动重试更新与 content.js SSE 实例换代重置 B 健康态。"""
from __future__ import annotations

import unittest

from tests.helpers.node_vm_harness import DOM_SHIM_PATH, REPO_ROOT, run_node_vm

_EXT_DIR = REPO_ROOT / "extension"
_BG = _EXT_DIR / "background.js"
_CONTENT = _EXT_DIR / "content.js"

_BG_HARNESS = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const extDir = path.dirname(process.argv[1]);
const settle = () => new Promise((resolve) => setImmediate(resolve));

function createWorker(initialStatus) {
  const candidate = {
    running: true,
    pid: 123,
    started_at: "old-boot",
    idle_shutdown_v1: true,
    update_busy: false,
    update_id: "123456789abcdef0",
    update_pending_fp: "a".repeat(16),
    extension_stamp: "next",
  };
  const state = {
    now: 100000,
    health: { ...candidate },
    local: { gw_extension_stamp: "old" },
    calls: [],
    onMessage: null,
  };
  const noopListener = { addListener() {} };
  const ctx = vm.createContext({
    URL,
    AbortController,
    TextDecoder,
    Date: class extends Date {
      static now() {
        return state.now;
      }
    },
    setInterval() { return 1; },
    clearInterval() {},
    setTimeout() { return 1; },
    clearTimeout() {},
    chrome: {
      runtime: {
        onInstalled: noopListener,
        onStartup: noopListener,
        onConnect: noopListener,
        onMessage: { addListener(fn) { state.onMessage = fn; } },
        reload() {},
      },
      alarms: { create() {}, onAlarm: noopListener },
      tabs: { onUpdated: noopListener, onRemoved: noopListener },
      storage: {
        local: {
          async get(k) { return { [k]: state.local[k] }; },
          async set(obj) { Object.assign(state.local, obj); },
        },
      },
    },
  });
  ctx.importScripts = (file) =>
    vm.runInContext(fs.readFileSync(path.join(extDir, file), "utf8"), ctx, { filename: file });
  ctx.importScripts("background.js");
  Object.assign(ctx, {
    probeHealth: async () => state.health,
    ensureLoopbackCookie: async () => true,
    ensurePublicCookie: async () => {},
    sendNativeMessage: async () => ({ ok: false }),
    fetchWithTimeout: async (url, opts) => {
      state.calls.push({ url, body: JSON.parse(opts.body) });
      return { status: 200, json: async () => ({ ok: true, shutting_down: true }) };
    },
  });
  vm.runInContext(
    `autoRestartState = {
      status: ${JSON.stringify(initialStatus)},
      updateId: ${JSON.stringify(candidate.update_id)},
      fp: ${JSON.stringify(candidate.update_pending_fp)},
      targetPid: ${candidate.pid},
      targetStartedAt: ${JSON.stringify(candidate.started_at)},
      remainingS: 0,
      error: "previous failure",
    };`,
    ctx,
  );
  state.ctx = ctx;
  state.sendMessage = (message) =>
    new Promise((resolve) => {
      state.onMessage(message, {}, resolve);
    });
  return state;
}
"""

_CONTENT_HARNESS = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { MockEl } = require(process.argv[2]);

function makeNode(tag) {
  const node = new MockEl(tag);
  node.attachShadow = () => (node.shadowRoot = makeNode("shadow-root"));
  node.getBoundingClientRect = () => ({ left: 0, top: 0, width: 120, height: 32 });
  Object.defineProperty(node, "innerHTML", { set() { throw new Error("Unsafe HTML write"); } });
  return node;
}

let timerId = 0;
const defer = () => ++timerId;
const cancel = () => {};
const statusMessages = [];
const body = makeNode("body");
const window = {
  innerWidth: 1280,
  innerHeight: 800,
  requestAnimationFrame: defer,
  cancelAnimationFrame: cancel,
  addEventListener() {},
  removeEventListener() {},
};
const document = {
  body,
  documentElement: body,
  hidden: false,
  activeElement: null,
  createElement: makeNode,
  getElementById() { return null; },
  addEventListener() {},
  removeEventListener() {},
};
const chrome = {
  runtime: {
    id: "offline-hardening-test",
    lastError: null,
    connect() {
      return {
        onMessage: { addListener() {} },
        onDisconnect: { addListener() {} },
        postMessage() {},
        disconnect() {},
      };
    },
    sendMessage(msg, cb) {
      if (msg && msg.type === "status") {
        statusMessages.push(msg);
        // 不立即回调，便于观察换代瞬间的 status.b.running 重置值
        return;
      }
      if (cb) cb({ ok: true });
    },
  },
  storage: {
    local: { get(_keys, cb) { if (cb) cb({}); }, set(_value, cb) { if (cb) cb(); } },
    onChanged: { addListener() {}, removeListener() {} },
  },
};
const ctx = {
  window,
  document,
  chrome,
  setTimeout: defer,
  clearTimeout: cancel,
  Date,
  Math,
  TextEncoder,
  location: { hostname: "gemini.google.com", href: "https://gemini.google.com/app", pathname: "/app" },
  sessionStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
};
const source = fs.readFileSync(process.argv[1], "utf8");
const end = source.lastIndexOf("})();");
assert.ok(end > 0);
"""


class ExtensionHardeningTest(unittest.TestCase):
    def test_manual_retry_allows_failed_and_error_states_while_auto_skips(self) -> None:
        run_node_vm(
            _BG_HARNESS
            + r"""
(async () => {
  for (const initialStatus of ["failed", "error"]) {
    // 自动调用必须继续跳过，维持响应丢失/被拒后不得自动重发的安全契约
    const auto = createWorker(initialStatus);
    assert.equal(vm.runInContext("autoRestartState.status", auto.ctx), initialStatus);
    const autoRes = await auto.ctx.executeAutoRestart();
    // Node vm 跨 realm 对象原型不同，按字段断言而非 deepStrictEqual
    assert.equal(autoRes.ok, false, initialStatus + " auto ok");
    assert.equal(autoRes.skipped, true, initialStatus + " auto skipped");
    assert.equal(auto.calls.length, 0, initialStatus + " auto must not POST");

    // 用户点击“重试”触发 trigger_auto_restart_now，应允许发起空闲停机授权
    const manual = createWorker(initialStatus);
    const manualRes = await manual.sendMessage({ type: "trigger_auto_restart_now" });
    await settle();
    assert.equal(manualRes.ok, true, initialStatus + " manual ok");
    assert.equal(manualRes.accepted, true, initialStatus + " manual accepted");
    assert.equal(manual.calls.length, 1, initialStatus + " manual POST count");
    assert.equal(manual.calls[0].body.op, "shutdown_if_idle");
    assert.equal(manual.ctx.getAutoRestartSnapshot().status, "restarting");
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
""",
            str(_BG),
        )

    def test_apply_sse_push_resets_b_health_and_reprobes_on_instance_rollover(self) -> None:
        run_node_vm(
            _CONTENT_HARNESS
            + r"""
vm.runInNewContext(
  source.slice(0, end) +
    "\nwindow.panelTest = { applySsePush, getStatus: () => status, setStatus: (s) => { status = s; }, resetProbeState: () => { statusProbesInFlight = 0; lastStatusProbeAt = Date.now(); lastBReprobeAt = Date.now(); } };\n" +
    source.slice(end),
  ctx,
  { filename: "content.js" },
);
const panel = window.panelTest;
try {
  const seedStatus = () => {
    panel.resetProbeState();
    panel.setStatus({
      ok: true,
      running: true,
      single_port_v3: true,
      pid: 100,
      a: { running: true, channel: "a", port: 8787, project_root: "/workspace/A", single_port_v3: true },
      b: { running: true, channel: "b", port: 8787, project_root: "/workspace/A", single_port_v3: true },
    });
    statusMessages.length = 0;
  };

  // 1) 未换代：沿用已验证的 B 通道 true，不触发多余复查
  seedStatus();
  panel.applySsePush({
    type: "sse_event",
    event: "snapshot",
    data: {
      runtime: { pid: 100, started_at: "t1" },
      channels: { gemini: { project_root: "/workspace/A" }, chatgpt: { project_root: "/workspace/A" } },
    },
  });
  assert.equal(panel.getStatus().b.running, true);
  assert.equal(statusMessages.length, 0);

  // 2) PID 换代：重置 B 通道健康态为 null（不得沿用旧实例 true），并立即触发复查
  seedStatus();
  panel.applySsePush({
    type: "sse_event",
    event: "snapshot",
    data: {
      runtime: { pid: 200, started_at: "t2" },
      channels: { gemini: { project_root: "/workspace/A" }, chatgpt: { project_root: "/workspace/A" } },
    },
  });
  assert.equal(panel.getStatus().pid, 200);
  assert.equal(panel.getStatus().b.running, null);
  assert.equal(statusMessages.length, 1);

  // 3) 项目根换代：重置 B 通道健康态为 null，并立即触发复查
  seedStatus();
  panel.applySsePush({
    type: "sse_event",
    event: "snapshot",
    data: {
      runtime: { pid: 100, started_at: "t1" },
      channels: { gemini: { project_root: "/workspace/A" }, chatgpt: { project_root: "/workspace/B" } },
    },
  });
  assert.equal(panel.getStatus().b.project_root, "/workspace/B");
  assert.equal(panel.getStatus().b.running, null);
  assert.equal(statusMessages.length, 1);
} finally {
  window.__gwPanelTeardown();
}
""",
            str(_CONTENT),
            str(DOM_SHIM_PATH),
        )


if __name__ == "__main__":
    unittest.main()
