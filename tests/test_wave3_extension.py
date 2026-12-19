from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

from tests.helpers.node_vm_harness import VM_PRELOAD_PATH, require_node

ROOT_DIR = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT_DIR / "extension"
BG_JS_PATH = EXT_DIR / "background.js"
CONTENT_JS_PATH = EXT_DIR / "content.js"


class TestWave3Extension(unittest.TestCase):
    """Chrome 扩展 alarm probeHealth 异常捕获与面板表单焦点保护回归测试。"""

    def _require_node(self) -> str:
        return require_node()

    def test_background_alarm_probe_catch(self) -> None:
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const code = fs.readFileSync(bgPath, "utf8");

let unhandledErrors = [];
process.on("unhandledRejection", (err) => {
  unhandledErrors.push(err);
});

const storageState = {};
let onAlarmListener = null;
const noopListener = { addListener() {} };

const sandbox = {
  console,
  URL,
  AbortController,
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
  fetch: async () => {
    throw new Error("network down");
  },
  chrome: {
    alarms: {
      create() {},
      onAlarm: {
        addListener(fn) {
          onAlarmListener = fn;
        },
      },
    },
    cookies: { get: async () => null, set: async () => ({}) },
    storage: {
      session: {
        get: async (key) => ({ [key]: storageState[key] }),
        set: async (obj) => {
          Object.assign(storageState, obj);
        },
      },
      local: {
        get: async () => ({}),
        set: async () => {},
      },
    },
    runtime: {
      id: "test-ext-id",
      onMessage: noopListener,
      onConnect: noopListener,
      onInstalled: noopListener,
      onStartup: noopListener,
      lastError: null,
    },
    tabs: {
      onUpdated: noopListener,
      get: async () => null,
      update: async () => {},
    },
  },
};

vm.createContext(sandbox);
vm.runInContext(
  code +
    "\n;globalThis.__bgHooks = {" +
    " getAlarmName: () => HEALTH_ALARM_NAME," +
    " overrideProbeHealth: (fn) => { probeHealth = fn; }" +
    "};",
  sandbox,
  { filename: bgPath }
);

const hooks = sandbox.__bgHooks;

async function main() {
  // alarm 回调中 probeHealth("a") reject 不产生 unhandledRejection
  assert.strictEqual(typeof onAlarmListener, "function", "必须注册 chrome.alarms.onAlarm 监听");
  hooks.overrideProbeHealth(() => Promise.reject(new Error("simulated probe failure")));
  onAlarmListener({ name: hooks.getAlarmName() });
  await new Promise((r) => setTimeout(r, 30));
  assert.strictEqual(unhandledErrors.length, 0, "alarm 回调中 probeHealth('a') 异常必须被 catch");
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

    def test_content_focus_protection_for_form_controls(self) -> None:
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const contentPath = process.argv[1];
const rawCode = fs.readFileSync(contentPath, "utf8");

// 替换 render 函数体前埋点计数，并导出 refreshStatus / panel / renderCount
const renderMarker = "function render() {";
assert.ok(rawCode.includes(renderMarker), "content.js 应包含 function render()");
let instrumented = rawCode.replace(
  renderMarker,
  "let __renderCalls = 0;\n  function render() {\n    __renderCalls += 1;"
);
const endMarker = "})();";
const endIdx = instrumented.lastIndexOf(endMarker);
assert.ok(endIdx > 0, "content.js 应为 IIFE 结构");
instrumented =
  instrumented.slice(0, endIdx) +
  "\n;window.__contentHooks = {" +
  " refreshStatus," +
  " getPanel: () => panel," +
  " getRenderCalls: () => __renderCalls," +
  " resetRenderCalls: () => { __renderCalls = 0; }" +
  "};\n" +
  instrumented.slice(endIdx);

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
      return { left: 0, top: 0, width: 200, height: 100 };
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
  getElementById() {
    return null;
  },
  createElement(tag) {
    return makeNode(tag);
  },
  addEventListener() {},
  removeEventListener() {},
};

const win = {
  innerWidth: 1280,
  innerHeight: 800,
  requestAnimationFrame(cb) {
    return setTimeout(cb, 0);
  },
  cancelAnimationFrame(id) {
    clearTimeout(id);
  },
  addEventListener() {},
  removeEventListener() {},
};
win.window = win;

const sandbox = {
  window: win,
  document: doc,
  location: { hostname: "gemini.google.com", href: "https://gemini.google.com/app", pathname: "/app" },
  console,
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
  Date,
  Math,
  JSON,
  Object,
  Array,
  String,
  Number,
  Boolean,
  Promise,
  chrome: {
    runtime: {
      connect() {
        return {
          onMessage: { addListener() {} },
          onDisconnect: { addListener() {} },
          postMessage() {},
          disconnect() {},
        };
      },
      sendMessage(_msg, cb) {
        if (typeof cb === "function") {
          cb({ ok: true, a: { running: false }, b: { running: false } });
        }
      },
      lastError: null,
    },
    storage: {
      local: {
        get(_k, cb) {
          if (typeof cb === "function") cb({});
        },
        set() {},
      },
    },
  },
};

vm.createContext(sandbox);
vm.runInContext(instrumented, sandbox, { filename: contentPath });

const hooks = win.__contentHooks;
assert.ok(hooks, "content.js 测试钩子注入失败");

async function main() {
  // 等待初始 refreshStatus 完成
  await new Promise((r) => setTimeout(r, 20));
  const panel = hooks.getPanel();

  for (const tag of ["SELECT", "INPUT", "TEXTAREA"]) {
    const ctrl = makeNode(tag);
    panel.appendChild(ctrl);
    doc.activeElement = ctrl;
    hooks.resetRenderCalls();
    await hooks.refreshStatus();
    assert.strictEqual(
      hooks.getRenderCalls(),
      0,
      "焦点在面板内 " + tag + " 上时 refreshStatus 必须跳过 render()"
    );
  }

  // 焦点在面板内普通 DIV 时允许 render()
  const divEl = makeNode("DIV");
  panel.appendChild(divEl);
  doc.activeElement = divEl;
  hooks.resetRenderCalls();
  await hooks.refreshStatus();
  assert.strictEqual(hooks.getRenderCalls(), 1, "焦点在面板内普通 DIV 时应正常 render()");

  // 焦点在面板外部 INPUT 时允许 render()
  const outsideInput = makeNode("INPUT");
  body.appendChild(outsideInput);
  doc.activeElement = outsideInput;
  hooks.resetRenderCalls();
  await hooks.refreshStatus();
  assert.strictEqual(hooks.getRenderCalls(), 1, "焦点在面板外 INPUT 时应正常 render()");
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

    def test_background_restart_mcp_busy_guard_and_force_flow(self) -> None:
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const code = fs.readFileSync(bgPath, "utf8");

let onMessageListener = null;
const nativeCalls = [];
let healthBusy = true;

const sandbox = {
  console,
  URL,
  setTimeout,
  clearTimeout,
  AbortController,
  fetch: async (url) => {
    if (String(url).includes("/health")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          v3_single_port: true,
          mcp_busy: healthBusy,
          project_root: "C:/example/demo",
        }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  },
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
        return {
          onMessage: { addListener(fn) { msgListeners.push(fn); } },
          onDisconnect: { addListener() {} },
          postMessage(msg) {
            nativeCalls.push(msg.action);
            const resp = { ok: true, req_id: msg.req_id };
            setTimeout(() => msgListeners.forEach((fn) => fn(resp)), 0);
          },
          disconnect() {},
        };
      },
      sendNativeMessage(_host, msg, cb) {
        nativeCalls.push(msg.action);
        cb({ ok: true });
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

function sendMsg(msg) {
  return new Promise((resolve) => {
    onMessageListener(msg, {}, (resp) => resolve(resp));
  });
}

(async () => {
  // 1) mcp_busy=true 且 force=false：拦截重启，不调 native stop/start
  healthBusy = true;
  const rBusy = await sendMsg({ type: "restart", force: false });
  assert.strictEqual(rBusy.ok, false);
  assert.strictEqual(rBusy.busy, true);
  assert.deepStrictEqual(nativeCalls, []);

  // 2) mcp_busy=true 且 force=true：依次 stop -> start -> status 就绪
  const rForce = await sendMsg({ type: "restart", force: true });
  assert.strictEqual(rForce.ok, true);
  assert.strictEqual(rForce.running, true);
  assert.deepStrictEqual(nativeCalls, ["stop", "start"]);

  // 3) mcp_busy=false 且 force=false：直接 stop -> start -> status 就绪
  nativeCalls.length = 0;
  healthBusy = false;
  const rIdle = await sendMsg({ type: "restart", force: false });
  assert.strictEqual(rIdle.ok, true);
  assert.strictEqual(rIdle.running, true);
  assert.deepStrictEqual(nativeCalls, ["stop", "start"]);

  console.log("OK");
})().catch((err) => {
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

    def test_content_projects_render_shadow_styles_and_collapse_init(self) -> None:
        """F1/F2/F9: render project permissions and the hint menu; preserve user collapse state."""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const srcRaw = fs.readFileSync(process.argv[1], "utf8");
assert.ok(srcRaw.trimEnd().endsWith("})();"), "content.js 需以 IIFE 结尾");

function runScenario(storageMode) {
  let delayedStorageCb = null;

  class MockClassList {
    constructor(el) {
      this._el = el;
      this._set = new Set();
    }
    _syncFromString(str) {
      this._set = new Set(String(str || "").split(/\s+/).filter(Boolean));
    }
    _syncToEl() {
      this._el._className = Array.from(this._set).join(" ");
    }
    add(...cls) { cls.forEach((c) => this._set.add(c)); this._syncToEl(); }
    remove(...cls) { cls.forEach((c) => this._set.delete(c)); this._syncToEl(); }
    contains(c) { return this._set.has(c); }
    toggle(c, force) {
      const next = force === undefined ? !this._set.has(c) : Boolean(force);
      if (next) this._set.add(c); else this._set.delete(c);
      this._syncToEl();
      return next;
    }
  }

  class MockEl {
    constructor(tag) {
      this.tagName = String(tag || "div").toUpperCase();
      this.children = [];
      this.parentNode = null;
      this.style = { setProperty() {} };
      this.attrs = {};
      this.listeners = {};
      this.textContent = "";
      this.value = "";
      this.disabled = false;
      this.title = "";
      this.type = "";
      this._className = "";
      this.classList = new MockClassList(this);
      this.shadowRoot = null;
    }
    get className() { return this._className; }
    set className(v) { this._className = String(v || ""); this.classList._syncFromString(this._className); }
    get firstChild() { return this.children[0] || null; }
    appendChild(child) {
      child.parentNode = this;
      this.children.push(child);
      if (this.tagName === "SELECT" && child.tagName === "OPTION" && !this.value) {
        this.value = child.value;
      }
      return child;
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) this.children.splice(idx, 1);
      child.parentNode = null;
      return child;
    }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
    removeEventListener(ev, fn) {
      const arr = this.listeners[ev];
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx >= 0) arr.splice(idx, 1);
    }
    dispatchClick() {
      for (const fn of (this.listeners.click || [])) {
        fn({ stopPropagation() {}, preventDefault() {}, target: this });
      }
    }
    attachShadow() {
      this.shadowRoot = new MockEl("shadow-root");
      return this.shadowRoot;
    }
    getBoundingClientRect() { return { left: 0, top: 0, width: 280, height: 220 }; }
    contains() { return false; }
  }

  const rootDoc = new MockEl("document");
  rootDoc.documentElement = new MockEl("html");
  rootDoc.body = new MockEl("body");
  rootDoc.hidden = false;
  rootDoc.createElement = (tag) => new MockEl(tag);
  rootDoc.querySelector = () => null;
  rootDoc.getElementById = () => null;

  let exposed = null;
  const patched = srcRaw.replace(
    /\}\)\(\);\s*$/,
    `
    globalThis.__gwTestExports = {
      permSec,
      permHdr,
      permTitle,
      chipList,
      chatProjectRow, chatProjectSelect, hintCopy,
      SHADOW_STYLES,
      render,
      setCockpit(c) { cockpit = c; },
      setStatus(s) { status = s; },
      setExpanded(v) { expanded = Boolean(v); },
      getCollapsed() { return projWriteCollapsed; },
    };
  })();`
  );

  const storageSetCalls = [];
  const win = {
    location: { hostname: "gemini.google.com", href: "https://gemini.google.com/app" },
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener() {},
    removeEventListener() {},
    requestAnimationFrame: (cb) => { cb(); return 1; },
    cancelAnimationFrame() {},
    confirm: () => true,
  };

  const sandbox = {
    window: win,
    location: win.location,
    document: rootDoc,
    navigator: { clipboard: { writeText: async () => {} } },
    chrome: {
      runtime: {
        lastError: null,
        getManifest: () => ({ version: "1.5.0" }),
        sendMessage: (_msg, cb) => { if (cb) cb({ ok: true }); },
        connect: () => ({
          onMessage: { addListener() {} },
          onDisconnect: { addListener() {} },
          postMessage() {},
          disconnect() {},
        }),
        onMessage: { addListener() {}, removeListener() {} },
      },
      storage: {
        local: {
          get: (_key, cb) => {
            if (storageMode === "sync_collapsed") {
              cb({ gw_ext_proj_write_collapsed: true });
            } else if (storageMode === "async_collapsed") {
              delayedStorageCb = () => cb({ gw_ext_proj_write_collapsed: true });
            } else {
              cb({});
            }
          },
          set: (obj) => { storageSetCalls.push(obj); },
        },
      },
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
  exposed = sandbox.__gwTestExports;
  return { exposed, fireDelayedStorage: () => delayedStorageCb && delayedStorageCb(), storageSetCalls };
}

// 1. 同步 storage 返回折叠态：不触发 TDZ ReferenceError，且非空 projects 正常渲染
const s1 = runScenario("sync_collapsed");
assert.strictEqual(s1.exposed.getCollapsed(), true);
assert.strictEqual(s1.exposed.permSec.classList.contains("is-collapsed"), true);
assert.strictEqual(s1.exposed.permHdr.getAttribute("aria-expanded"), "false");

// F2: SHADOW_STYLES 必须包含折叠与版本号样式
assert.ok(s1.exposed.SHADOW_STYLES.includes(".gw-proj-write-hdr--toggle"), "SHADOW_STYLES 缺少 .gw-proj-write-hdr--toggle");
assert.ok(s1.exposed.SHADOW_STYLES.includes(".gw-proj-write.is-collapsed .gw-proj-write-list"), "SHADOW_STYLES 缺少折叠规则");
assert.ok(s1.exposed.SHADOW_STYLES.includes(".gw-version-footer"), "SHADOW_STYLES 缺少 .gw-version-footer");

// F1: project chips and the local hint menu share the same project snapshot.
s1.exposed.setExpanded(true);
s1.exposed.setStatus({ ok: true, a: { running: true }, b: { running: false } });
s1.exposed.setCockpit({
  ok: true,
  projects: ["alpha", "beta"],
  project_paths: { alpha: "C:/example/alpha", beta: "C:/example/beta" },
  current_project: "alpha",
  writable_projects: ["alpha"],
  allow_write: true,
  running_jobs: [],
});
s1.exposed.render();
assert.ok(s1.exposed.permTitle.textContent.includes("(2)"), "项目写权限标题应包含项目数 (2)");
assert.strictEqual(s1.exposed.chipList.children.length, 2, "应渲染 2 个项目写权限芯片");
assert.strictEqual(s1.exposed.chatProjectRow.style.display, "flex");
assert.deepStrictEqual(s1.exposed.chatProjectSelect.children.map(item => item.value), ["", "alpha", "beta"]);
assert.strictEqual(s1.exposed.hintCopy.disabled, true, "do not preselect the channel's main project");
s1.exposed.setCockpit({ ok: true, projects: ["alpha"], current_project: "alpha" });
s1.exposed.render();
assert.strictEqual(s1.exposed.chatProjectRow.style.display, "none", "no mapped paths, no local hint");

// 2. 异步 storage 慢回调：用户已手动点击后再到达，不得覆写用户点击状态
const s2 = runScenario("async_collapsed");
assert.strictEqual(s2.exposed.getCollapsed(), false);
s2.exposed.permHdr.dispatchClick(); // -> true
assert.strictEqual(s2.exposed.getCollapsed(), true);
s2.exposed.permHdr.dispatchClick(); // -> false
assert.strictEqual(s2.exposed.getCollapsed(), false);
s2.fireDelayedStorage();
assert.strictEqual(s2.exposed.getCollapsed(), false, "慢 storage 回调不得覆写用户手动点击状态");
assert.strictEqual(s2.exposed.permSec.classList.contains("is-collapsed"), false);

console.log("F1_F2_F9_OK");
"""
        proc = subprocess.run(
            [node_bin, "-e", js_harness, str(CONTENT_JS_PATH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("F1_F2_F9_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
