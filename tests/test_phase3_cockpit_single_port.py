"""Phase 3-B 回归测试：Chrome 扩展与网关单端口 v3 兼容收口（含 v2 无感回退）。

注：Native Host 黑盒协议与安全测试已统一收口至 tests/test_wave3_native_host_rust.py（Rust gw_host.exe）。
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers.node_vm_harness import run_node_vm

ROOT = Path(__file__).resolve().parent.parent
BG_JS_PATH = ROOT / "extension" / "background.js"
CONTENT_JS_PATH = ROOT / "extension" / "content.js"


class Phase3CockpitSinglePortTests(unittest.TestCase):
    def test_04_extension_single_port_cockpit_and_channel_slicing(self) -> None:
        """Node VM 行为测试：验证 background.js 纯 v3 单端口驾驶舱切片（不触碰 8782），以及 content.js 通道切片与 loop_lag 渲染。"""
        js_bg_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgSrc = fs.readFileSync(process.argv[1], "utf8");
const patchedBg = bgSrc + "\nglobalThis.__gwBgExports = { handleCockpitState };\n";

function makeJsonResp(obj, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() { return obj; },
    async text() { return JSON.stringify(obj); },
  };
}

function createBgSandbox(fetchHandler) {
  const sessionStore = {};
  const fetchCalls = [];
  const sandbox = {
    console,
    URL,
    Date,
    setTimeout: () => 1,
    clearTimeout: () => {},
    AbortController,
    fetch: async (url, opts) => {
      fetchCalls.push(String(url));
      return await fetchHandler(String(url), opts || {});
    },
    chrome: {
      alarms: { create() {}, onAlarm: { addListener() {} } },
      runtime: {
        onMessage: { addListener() {} },
        onConnect: { addListener() {} },
        onInstalled: { addListener() {} },
        onStartup: { addListener() {} },
        lastError: null,
        reload() {},
      },
      storage: {
        local: { get: async () => ({}), set: async () => {} },
        session: {
          get: async (keys) => {
            if (typeof keys === "string") {
              return keys in sessionStore ? { [keys]: sessionStore[keys] } : {};
            }
            return Object.assign({}, sessionStore);
          },
          set: async (obj) => { Object.assign(sessionStore, obj); },
        },
      },
      cookies: {
        get: async (details) => ({
          name: details.name,
          value: "tok-valid",
          expirationDate: Math.floor(Date.now() / 1000) + 86400 * 30,
        }),
        set: async () => ({}),
      },
      tabs: { create: async () => ({}), query: async () => [], onUpdated: { addListener() {} } },
      scripting: { executeScript: async () => [] },
    },
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  vm.runInNewContext(patchedBg, sandbox, { filename: "background.js" });
  return { exports: sandbox.__gwBgExports, sessionStore, fetchCalls };
}

(async () => {
  const env1 = createBgSandbox(async (url) => {
    if (url === "http://127.0.0.1:8788/admin/live_state?channel=all") {
      return makeJsonResp({
        ok: true,
        loop_lag: { latest_ms: 1.2, p95_ms: 3.4, max_ms: 8.5 },
        channels: {
          gemini: { ok: true, project_root: "C:/example/proj-a" },
          chatgpt: { ok: true, project_root: "C:/example/proj-b" },
        },
      });
    }
    return makeJsonResp({ ok: false }, 404);
  });

  // 1) handleCockpitState("a") 返回 gemini 切片并保留 single_port_v3 与 loop_lag
  const snapA = await env1.exports.handleCockpitState("a");
  assert.strictEqual(snapA.single_port_v3, true);
  assert.strictEqual(snapA.channel, "gemini");
  assert.strictEqual(snapA.project_root, "C:/example/proj-a");
  assert.strictEqual(snapA.loop_lag.p95_ms, 3.4);

  // 2) handleCockpitState("b") 在纯 v3 下同样走 8788/admin/live_state?channel=all 并返回 chatgpt 切片
  const snapB = await env1.exports.handleCockpitState("b");
  assert.strictEqual(snapB.single_port_v3, true);
  assert.strictEqual(snapB.channel, "chatgpt");
  assert.strictEqual(snapB.project_root, "C:/example/proj-b");
  assert.strictEqual(snapB.loop_lag.p95_ms, 3.4);
  assert.ok(env1.fetchCalls.every((u) => !u.includes(":8782")), "纯 v3 模式不应访问旧 8782 端口");

  console.log("BG_SINGLE_PORT_VM_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
        proc_bg = run_node_vm(js_bg_harness, str(BG_JS_PATH))
        self.assertIn("BG_SINGLE_PORT_VM_OK", proc_bg.stdout)

        js_ct_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const ctSrc = fs.readFileSync(process.argv[1], "utf8");
const patchedCt = ctSrc.replace(
  /\}\)\(\);\s*$/,
  `
  globalThis.__gwCtExports = {
    extractCockpitSnapshot,
    formatLoopLagSummary,
    pathRow,
    lagRow,
    render,
    setCockpit(c) { cockpit = c; },
    setStatus(s) { status = s; },
    setExpanded(v) { expanded = Boolean(v); },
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

function loadContentForHost(hostname) {
  const doc = new MockEl("document");
  doc.documentElement = new MockEl("html");
  doc.body = new MockEl("body");
  doc.hidden = false;
  doc.createElement = (t) => new MockEl(t);
  doc.querySelector = () => null;
  doc.getElementById = () => null;
  const loc = { hostname, href: "https://" + hostname + "/app" };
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
        sendMessage: () => {},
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
  vm.runInNewContext(patchedCt, sandbox, { filename: "content.js" });
  return sandbox.__gwCtExports;
}

const rawV3 = {
  ok: true,
  loop_lag: { latest_ms: 1.5, p95_ms: 4.2, max_ms: 12.0 },
  channels: {
    gemini: { ok: true, project_root: "C:/example/ws/gemini-proj", allow_write: true },
    chatgpt: { ok: true, project_root: "C:/example/ws/chatgpt-proj", allow_write: false },
  },
};

// 1) Gemini 页面切片 + pathRow 优先 cockpit.project_root + lagRow 展示 loop_lag 摘要
const gem = loadContentForHost("gemini.google.com");
const gemSnap = gem.extractCockpitSnapshot(rawV3);
assert.strictEqual(gemSnap.channel, "gemini");
assert.strictEqual(gemSnap.single_port_v3, true);
assert.strictEqual(gemSnap.project_root, "C:/example/ws/gemini-proj");
assert.strictEqual(gemSnap.loop_lag.p95_ms, 4.2);

assert.strictEqual(
  gem.formatLoopLagSummary(rawV3.loop_lag),
  "Loop Lag: latest 1.5ms · p95 4.2ms · max 12.0ms"
);
assert.strictEqual(gem.formatLoopLagSummary(null), "");

gem.setStatus({
  a: { running: true, pid: 1001, port: 8787, project_root: "C:/example/stale-status-root" },
  b: { running: true, pid: 1001, port: 8787, project_root: "C:/example/stale-status-b" },
});
gem.setCockpit(gemSnap);
gem.setExpanded(true);
gem.render();
assert.strictEqual(gem.pathRow.textContent, "C:/example/ws/gemini-proj", "pathRow 应优先展示 cockpit.project_root");
assert.strictEqual(gem.lagRow.textContent, "Loop Lag: latest 1.5ms · p95 4.2ms · max 12.0ms");
assert.strictEqual(gem.lagRow.style.display, "block");

// 2) v2 无 channels 时仍原样回落
const rawV2 = { ok: true, project_root: "C:/example/v2-legacy", port: 8782 };
assert.strictEqual(gem.extractCockpitSnapshot(rawV2), rawV2, "无 channels 时应原样返回 v2 快照");

console.log("CT_SINGLE_PORT_VM_OK");
"""
        proc_ct = run_node_vm(js_ct_harness, str(CONTENT_JS_PATH))
        self.assertIn("CT_SINGLE_PORT_VM_OK", proc_ct.stdout)

    def test_06_single_port_api_action_routes_to_target_channel_isolated(self) -> None:
        """The dedicated admin listener must only change the selected channel."""
        import tempfile
        from starlette.testclient import TestClient
        from config import GatewayConfig
        from gateway_host import build_v3_host_app

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj_a = base / "proj_a"
            proj_b = base / "proj_b"
            proj_a.mkdir()
            proj_b.mkdir()
            data_a = base / "data"
            data_b = base / "data-gpt"
            projects_file = base / "projects.json"

            cfg_a = GatewayConfig(
                host="127.0.0.1",
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj_a,
                data_dir=data_a,
                login_password="secret-v3-password",
                session_cookie="gw_auth",
                allow_write=True,
            )
            cfg_b = GatewayConfig(
                host="127.0.0.1",
                port=8787,
                public_base_url="https://example.ts.net/gpt",
                project_root=proj_b,
                data_dir=data_b,
                login_password="secret-v3-password",
                session_cookie="gw_auth",
                allow_write=True,
            )
            app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            admin_origin = f"http://127.0.0.1:{cfg_a.admin_port}"
            same_origin = {"Origin": admin_origin, "Sec-Fetch-Site": "same-origin"}
            headers = {**same_origin, "X-Gateway-CSRF": "1"}
            with TestClient(app), TestClient(
                app.state.admin_app, base_url=admin_origin, client=("127.0.0.1", 50000),
            ) as client:
                login = client.post(
                    "/login", data={"password": cfg_a.login_password}, headers=same_origin,
                    follow_redirects=False,
                )
                self.assertEqual(login.status_code, 303)
                self.assertIn("gw_admin_session", login.cookies)
                self.assertNotIn("gw_auth", login.cookies)
                # 1. 操作 chatgpt 通道关闭写权限：通道 B 变 False，通道 A 保持 True
                r1 = client.post(
                    "/admin/api/action",
                    json={"channel": "chatgpt", "op": "toggle_write"},
                    headers=headers,
                )
                self.assertEqual(r1.status_code, 200)
                self.assertFalse(r1.json()["allow_write"])
                self.assertEqual(r1.json()["channel"], "chatgpt")
                self.assertFalse(cfg_b.allow_write)
                self.assertTrue(cfg_a.allow_write)

                # 2. 操作 chatgpt 通道开启 exec_arm：仅通道 B 开启，通道 A 仍关闭
                r2 = client.post(
                    "/admin/api/action",
                    json={"channel": "chatgpt", "op": "exec_arm", "minutes": 30},
                    headers=headers,
                )
                self.assertEqual(r2.status_code, 200)
                self.assertTrue(cfg_b.is_exec_armed())
                self.assertFalse(cfg_a.is_exec_armed())

                # 3. 未知通道返回 400
                r3 = client.post(
                    "/admin/api/action",
                    json={"channel": "unknown_ch", "op": "toggle_write"},
                    headers=headers,
                )
                self.assertEqual(r3.status_code, 400)

    def test_08_single_port_api_action_full_isolation_and_csrf(self) -> None:
        """覆盖 switch / toggle_project_write / kill_job / undo_last 跨通道隔离、live_state?channel=a 与缺 CSRF 403。"""
        from starlette.testclient import TestClient
        from config import GatewayConfig
        from fs_tools import edit_file
        from gateway_host import build_v3_host_app

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj_a = base / "proj_a"
            proj_b = base / "proj_b"
            proj_c = base / "proj_c"
            for p in (proj_a, proj_b, proj_c):
                p.mkdir()
            (proj_a / "a.txt").write_text("alpha-v1\n", encoding="utf-8")
            (proj_b / "b.txt").write_text("beta-v1\n", encoding="utf-8")

            data_a = base / "data"
            data_b = base / "data-gpt"
            projects_file = base / "projects.json"
            projects_file.write_text(
                json.dumps(
                    {
                        "projects": {
                            "proj_a": str(proj_a),
                            "proj_b": str(proj_b),
                            "proj_c": str(proj_c),
                        },
                        "active": "proj_a",
                        "recent": [],
                        "default": str(proj_a),
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )

            cfg_a = GatewayConfig(
                host="127.0.0.1",
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj_a,
                data_dir=data_a,
                login_password="secret-v3-password",
                session_cookie="gw_auth",
                allow_write=True,
            )
            cfg_b = GatewayConfig(
                host="127.0.0.1",
                port=8787,
                public_base_url="https://example.ts.net/gpt",
                project_root=proj_b,
                data_dir=data_b,
                login_password="secret-v3-password",
                session_cookie="gw_auth",
                allow_write=True,
            )
            app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            admin_origin = f"http://127.0.0.1:{cfg_a.admin_port}"
            same_origin = {"Origin": admin_origin, "Sec-Fetch-Site": "same-origin"}
            headers = {**same_origin, "X-Gateway-CSRF": "1"}
            with TestClient(app), TestClient(
                app.state.admin_app, base_url=admin_origin, client=("127.0.0.1", 50000),
            ) as client:
                login = client.post(
                    "/login", data={"password": cfg_a.login_password}, headers=same_origin,
                    follow_redirects=False,
                )
                self.assertEqual(login.status_code, 303)
                self.assertIn("gw_admin_session", login.cookies)
                self.assertNotIn("gw_auth", login.cookies)

                # 1. live_state 统一接受 channel=a 别名
                r_ls = client.get("/admin/live_state?channel=a", headers=headers)
                self.assertEqual(r_ls.status_code, 200)
                self.assertTrue(r_ls.json()["ok"])

                # 2. 缺 X-Gateway-CSRF 返回 403
                r_nocsrf = client.post(
                    "/admin/api/action",
                    json={"channel": "chatgpt", "op": "toggle_write"},
                    headers=same_origin,
                )
                self.assertEqual(r_nocsrf.status_code, 403)

                # 3. switch：channel=chatgpt 不改 projects.json 的 active 与通道 A project_root
                r_sw = client.post(
                    "/admin/api/action",
                    json={"channel": "chatgpt", "op": "switch", "name": "proj_c"},
                    headers=headers,
                )
                self.assertEqual(r_sw.status_code, 200)
                self.assertEqual(r_sw.json()["channel"], "chatgpt")
                self.assertEqual(os.path.realpath(str(cfg_b.project_root)), os.path.realpath(str(proj_c)))
                self.assertEqual(os.path.realpath(str(cfg_a.project_root)), os.path.realpath(str(proj_a)))
                saved_projects = json.loads(projects_file.read_text(encoding="utf-8"))
                self.assertEqual(saved_projects["active"], "proj_a")

                # 切回 proj_b 供后续 undo_last 测试
                r_sw_back = client.post(
                    "/admin/api/action",
                    json={"channel": "chatgpt", "op": "switch", "name": "proj_b"},
                    headers=headers,
                )
                self.assertEqual(r_sw_back.status_code, 200)

                # 4. toggle_project_write：通道 B 独立写权限不污染通道 A
                r_tpw = client.post(
                    "/admin/api/action",
                    json={"channel": "chatgpt", "op": "toggle_project_write", "name": "proj_c",
                          "expected_enabled": False, "enabled": True, "expected_root": str(proj_c.resolve())},
                    headers=headers,
                )
                self.assertEqual(r_tpw.status_code, 200)
                self.assertTrue(r_tpw.json()["writable"])
                self.assertEqual(r_tpw.json()["channel"], "chatgpt")
                self.assertIn("proj_c", cfg_b.writable_projects)
                self.assertNotIn("proj_c", cfg_a.writable_projects)

                # 5. kill_job 跨通道防误杀：通道 A 的作业传 channel=chatgpt 无法杀掉
                jm_a = app.state.app_a.state.job_manager
                jm_b = app.state.app_b.state.job_manager
                with mock.patch.object(jm_a, "kill_job", return_value={"ok": True, "job_id": "job-a-1"}) as kill_a, \
                     mock.patch.object(jm_b, "kill_job", return_value={"ok": False, "error": "作业不存在: job-a-1"}) as kill_b:
                    r_kj = client.post(
                        "/admin/api/action",
                        json={"channel": "chatgpt", "op": "kill_job", "job_id": "job-a-1"},
                        headers=headers,
                    )
                self.assertEqual(r_kj.status_code, 200)
                self.assertFalse(r_kj.json()["ok"])
                self.assertEqual(r_kj.json()["channel"], "chatgpt")
                kill_a.assert_not_called()
                kill_b.assert_called_once_with("job-a-1")

                # 6. undo_last 跨通道隔离：通道 A 修改文件生成备份，channel=chatgpt 执行 undo_last 不会误撤回通道 A
                edit_res_a = edit_file(
                    proj_a, "a.txt", "alpha-v1", "alpha-v2", data_dir=data_a
                )
                self.assertTrue(edit_res_a.get("ok"))
                self.assertEqual((proj_a / "a.txt").read_text(encoding="utf-8"), "alpha-v2\n")

                r_undo_b_empty = client.post(
                    "/admin/api/action",
                    json={"channel": "chatgpt", "op": "undo_last"},
                    headers=headers,
                )
                self.assertEqual(r_undo_b_empty.status_code, 409)
                self.assertFalse(r_undo_b_empty.json().get("ok"))
                # 通道 A 文件未被误撤回
                self.assertEqual((proj_a / "a.txt").read_text(encoding="utf-8"), "alpha-v2\n")

                # 通道 B 自身修改并 undo_last 成功，通道 A 仍保持 alpha-v2
                edit_res_b = edit_file(
                    proj_b, "b.txt", "beta-v1", "beta-v2", data_dir=data_b
                )
                self.assertTrue(edit_res_b.get("ok"))
                preview = client.post("/admin/api/backups/undo-last/preview",
                                      json={"channel": "chatgpt"}, headers=headers)
                self.assertEqual(preview.status_code, 200)
                r_undo_b = client.post(
                    "/admin/api/action",
                    json={"channel": "chatgpt", "op": "undo_last", "expected_target_id": preview.json()["target_id"]},
                    headers=headers,
                )
                self.assertEqual(r_undo_b.status_code, 200)
                self.assertTrue(r_undo_b.json().get("ok"))
                self.assertEqual(r_undo_b.json().get("channel"), "chatgpt")
                self.assertEqual((proj_b / "b.txt").read_text(encoding="utf-8"), "beta-v1\n")
                self.assertEqual((proj_a / "a.txt").read_text(encoding="utf-8"), "alpha-v2\n")


if __name__ == "__main__":
    unittest.main()
