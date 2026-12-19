"""Phase 3-E1: Chrome 扩展主题系统与安全 /admin/v2 深链行为测试（Node VM）。"""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTENT_JS_PATH = REPO_ROOT / "extension" / "content.js"
MANIFEST_PATH = REPO_ROOT / "extension" / "manifest.json"


class TestExtensionE1V2(unittest.TestCase):
    def _require_node(self) -> str:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node is required for Node VM behavioral tests")
        return node_bin

    def test_content_deep_links_and_shadow_theme_persistence(self) -> None:
        """验证 content.js 安全回环深链校验、Shadow DOM 语义主题变量与 system/dark/light 持久化切换。"""
        node_bin = self._require_node()
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const contentPath = process.argv[1];
const rawCode = fs.readFileSync(contentPath, "utf8");
const endMarker = "})();";
const endIdx = rawCode.lastIndexOf(endMarker);
assert.ok(endIdx > 0, "content.js 应以 IIFE 结尾");

const instrumented =
  rawCode.slice(0, endIdx) +
  "\n;window.__e1 = { SHADOW_STYLES, host, panel, shadowRoot, isSafeLoopbackBaseUrl, buildSafeAdminV2Url, openSafeAdminV2, applyThemeToHost, setThemeMode, cycleThemeMode, themeToggleBtn, v2HomeBtn, v2TasksBtn, v2MonitorBtn, terminalDiffBtn, setTerminalTask: (t) => { terminalTask = t; }, setStatus: (s) => { status = s; }, render };\n" +
  rawCode.slice(endIdx);

function makeNode(tag) {
  const listeners = {};
  const attrs = {};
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
    classList: {
      add() {},
      remove() {},
      contains() { return false; },
    },
    get firstChild() { return this.children[0] || null; },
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
    setAttribute(k, v) { attrs[String(k)] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    setPointerCapture() {},
    releasePointerCapture() {},
    attachShadow(init) {
      const root = makeNode("SHADOW-ROOT");
      root.mode = init && init.mode;
      root.activeElement = null;
      this.shadowRoot = root;
      return root;
    },
    getBoundingClientRect() { return { left: 100, top: 80, width: 220, height: 48 }; },
  };
  return node;
}

const storageData = { gw_ext_theme_mode_v1: "dark" };
const storageListeners = [];
const openedUrls = [];
let mediaMatches = false;
const mediaListeners = [];

const body = makeNode("BODY");
const doc = {
  body,
  hidden: false,
  activeElement: null,
  createElement: (tag) => makeNode(tag),
  getElementById: () => null,
  addEventListener() {},
  removeEventListener() {},
};

const win = {
  innerWidth: 1280,
  innerHeight: 800,
  location: { hostname: "gemini.google.com", reload() {} },
  addEventListener() {},
  removeEventListener() {},
  requestAnimationFrame: (cb) => setTimeout(cb, 0),
  cancelAnimationFrame: (id) => clearTimeout(id),
  open(url) { openedUrls.push(String(url)); return {}; },
  matchMedia(query) {
    assert.ok(query.includes("prefers-color-scheme: dark"));
    return {
      get matches() { return mediaMatches; },
      addEventListener(type, fn) { if (type === "change") mediaListeners.push(fn); },
      removeEventListener(type, fn) {
        const idx = mediaListeners.indexOf(fn);
        if (idx >= 0) mediaListeners.splice(idx, 1);
      },
    };
  },
};
win.window = win;

const chromeMock = {
  runtime: {
    lastError: null,
    getManifest: () => ({ version: "1.5.0" }),
    sendMessage: (_msg, cb) => { if (cb) cb({ ok: true, channels: { a: { running: true, port: 8787 }, b: { running: true, port: 8787 } } }); },
    connect: () => ({
      onMessage: { addListener() {} },
      onDisconnect: { addListener() {} },
      disconnect() {},
    }),
    onMessage: { addListener() {}, removeListener() {} },
  },
  storage: {
    local: {
      get(key, cb) {
        const out = {};
        if (typeof key === "string") out[key] = storageData[key];
        if (cb) cb(out);
      },
      set(obj, cb) {
        Object.assign(storageData, obj);
        if (cb) cb();
      },
    },
    onChanged: {
      addListener(fn) { storageListeners.push(fn); },
      removeListener() {},
    },
  },
};

const context = {
  window: win,
  document: doc,
  location: win.location,
  chrome: chromeMock,
  URL,
  setTimeout,
  clearTimeout,
  console,
};
vm.runInNewContext(instrumented, context);

const e1 = win.__e1;
assert.ok(e1, "应导出 __e1 测试句柄");

// 1. Shadow DOM 语义化主题变量与媒体查询
assert.ok(e1.SHADOW_STYLES.includes("--gw-bg-surface"), "SHADOW_STYLES 应包含语义化背景变量");
assert.ok(e1.SHADOW_STYLES.includes("--gw-accent-primary"), "SHADOW_STYLES 应包含语义化强调色变量");
assert.ok(e1.SHADOW_STYLES.includes("@media (prefers-color-scheme: dark)"), "SHADOW_STYLES 应支持系统深色模式");
assert.ok(e1.SHADOW_STYLES.includes(':host([data-theme="dark"])'), "SHADOW_STYLES 应支持显式暗色主题");

// 2. 启动读取持久化主题并零 FOUC 应用到 host/panel
assert.strictEqual(e1.host.getAttribute("data-theme"), "dark");
assert.strictEqual(e1.panel.getAttribute("data-theme"), "dark");
assert.strictEqual(e1.host.getAttribute("data-theme-mode"), "dark");

// 3. 切换为 system 并响应系统暗/亮变化
e1.setThemeMode("system");
assert.strictEqual(storageData.gw_ext_theme_mode_v1, "system");
assert.strictEqual(e1.host.getAttribute("data-theme"), "light");
mediaMatches = true;
mediaListeners.forEach((fn) => fn({ matches: true }));
assert.strictEqual(e1.host.getAttribute("data-theme"), "dark");

// 4. 循环切换与 storage.onChanged 同步
e1.setThemeMode("light");
assert.strictEqual(e1.host.getAttribute("data-theme"), "light");
e1.cycleThemeMode(); // light -> system
assert.strictEqual(storageData.gw_ext_theme_mode_v1, "system");
storageListeners.forEach((fn) => fn({ gw_ext_theme_mode_v1: { newValue: "dark" } }, "local"));
assert.strictEqual(e1.host.getAttribute("data-theme"), "dark");

// 5. 安全深链校验：仅允许回环 http://127.0.0.1:<port> / http://localhost:<port>
assert.strictEqual(e1.isSafeLoopbackBaseUrl("http://127.0.0.1:8787"), true);
assert.strictEqual(e1.isSafeLoopbackBaseUrl("http://localhost:8787/gpt/"), true);
assert.strictEqual(e1.isSafeLoopbackBaseUrl("javascript:alert(1)"), false);
assert.strictEqual(e1.isSafeLoopbackBaseUrl("https://evil.com:8787"), false);
assert.strictEqual(e1.isSafeLoopbackBaseUrl("http://user:pass@127.0.0.1:8787"), false);
assert.strictEqual(e1.isSafeLoopbackBaseUrl("http://127.0.0.1"), false);
assert.strictEqual(e1.isSafeLoopbackBaseUrl("file:///etc/passwd"), false);

assert.strictEqual(e1.buildSafeAdminV2Url("http://127.0.0.1:8787", ""), "http://127.0.0.1:8787/admin/v2");
assert.strictEqual(e1.buildSafeAdminV2Url("http://localhost:8787", "tasks"), "http://localhost:8787/admin/v2#tasks");
assert.strictEqual(e1.buildSafeAdminV2Url("javascript:alert(1)", "tasks"), "");
assert.strictEqual(e1.buildSafeAdminV2Url("https://attacker.example:8787", "monitor"), "");

// 6. 按钮与终态 Diff 审阅深链行为
e1.setStatus({ base_url: "http://127.0.0.1:8787", channels: { a: { running: true, port: 8787 }, b: { running: true, port: 8787 } } });
e1.v2HomeBtn.dispatch("click", { isTrusted: true });
e1.v2TasksBtn.dispatch("click", { isTrusted: true });
e1.v2MonitorBtn.dispatch("click", { isTrusted: true });
e1.setTerminalTask({ task_id: "job_123/abc", state: "done", channel: "gemini" });
e1.terminalDiffBtn.dispatch("click", { isTrusted: true, stopPropagation() {} });

assert.deepStrictEqual(openedUrls, [
  "http://127.0.0.1:8788/admin/v2",
  "http://127.0.0.1:8788/admin/v2#tasks",
  "http://127.0.0.1:8788/admin/v2#monitor",
  "http://127.0.0.1:8788/admin/v2#task=job_123%2Fabc",
]);

if (typeof win.__gwPanelTeardown === "function") {
  win.__gwPanelTeardown();
}
console.log("CONTENT_E1_V2_OK");
process.exit(0);
"""
        proc = subprocess.run(
            [node_bin, "-e", js_harness, str(CONTENT_JS_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("CONTENT_E1_V2_OK", proc.stdout)

    def test_manifest_uses_the_panel_without_a_popup(self) -> None:
        """只在 Gemini 网页加载悬浮面板，不再依赖单独的工具栏弹窗。"""
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertNotIn("default_popup", manifest.get("action", {}))
        self.assertEqual(manifest["background"]["service_worker"], "background.js")
        self.assertCountEqual(manifest["permissions"], ["nativeMessaging", "storage", "cookies", "alarms"])
        sites = set()
        for entry in manifest["content_scripts"]:
            self.assertEqual(entry["js"], ["content.js"])
            self.assertIn("content.css", entry["css"])
            sites.update(entry["matches"])
        self.assertEqual(sites, {"https://gemini.google.com/*"})


if __name__ == "__main__":
    unittest.main()
