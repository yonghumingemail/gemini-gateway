import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import server
from tests.helpers.node_vm_harness import run_node_vm


class TestDeferredAutoRestart(unittest.TestCase):
    def test_backend_cli_tracks_admin_and_ignores_generated_files(self):
        script = Path(__file__).resolve().parents[1] / "backend_fingerprint.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            main = root / "server.py"
            main.write_bytes(b"boot")
            os.utime(main, (1_700_000_000, 1_700_000_000))
            # Known vector for the original relpath:sha256; marker format.
            self.assertEqual(server._compute_backend_py_fingerprint(root), "565451da003a63b9")
            route = root / "admin" / "routes_web_fs.py"
            route.parent.mkdir()
            route.write_bytes(b"v1")
            before = server._compute_backend_py_fingerprint(root)
            route.write_bytes(b"v2")
            after = server._compute_backend_py_fingerprint(root)
            self.assertNotEqual(before, after)

            for name in (
                "verify_all.py", "autostart_launcher.py", "admin/__pycache__/routes.pyc",
                "admin/routes_web_fs.py.tmp", "admin/.edit.py", "admin_static/v2/main.js",
                "tests/fixture.py", "runtime/temp.py",
            ):
                noise = root / name
                noise.parent.mkdir(parents=True, exist_ok=True)
                noise.write_bytes(b"ignored")
            self.assertEqual(server._compute_backend_py_fingerprint(root), after)
            result = subprocess.run(
                [sys.executable, "-I", "-B", str(script), tmp],
                capture_output=True, text=True, timeout=20, check=True,
            )
            self.assertEqual(json.loads(result.stdout), {
                "latest_rel": "admin/routes_web_fs.py", "fingerprint": after,
            })

    def test_admin_first_probe_compares_with_process_start(self):
        self.assertRegex(server._BOOT_PY_FP, r"^[0-9a-f]{16}$")
        with (
            mock.patch.object(server, "_STALE_CHECK_CACHE", (-10.0, False)),
            mock.patch.object(server, "_compute_backend_py_fingerprint", return_value="f" * 16),
        ):
            self.assertTrue(server.is_backend_code_stale())

    def test_read_restart_pending_validation_and_stale_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "restart_pending.json"
            fp = server._compute_backend_py_fingerprint()
            with mock.patch.dict(os.environ, {"GATEWAY_RESTART_PENDING_PATH": str(marker)}):
                self.assertIsNone(server._read_restart_pending())

                # 1. Valid marker
                marker.write_text(
                    json.dumps(
                        {
                            "target_pid": os.getpid(),
                            "target_started_at": server._SERVER_STARTED_AT,
                            "py_fingerprint": fp,
                            "created_at": "2026-12-04T12:00:00+08:00",
                        }
                    ),
                    encoding="utf-8",
                )
                res = server._read_restart_pending()
                self.assertIsNotNone(res)
                self.assertTrue(res["pending"])
                self.assertEqual(res["py_fingerprint"], fp)

                # 2. Drifted fingerprint (TOCTOU guard)
                marker.write_text(
                    json.dumps(
                        {
                            "target_pid": os.getpid(),
                            "target_started_at": server._SERVER_STARTED_AT,
                            "py_fingerprint": "0000000000000000",
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertIsNone(server._read_restart_pending())

                # 3. Wrong started_at
                marker.write_text(
                    json.dumps(
                        {
                            "target_pid": os.getpid(),
                            "target_started_at": "2020-01-01T00:00:00+08:00",
                            "py_fingerprint": fp,
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertIsNone(server._read_restart_pending())

                # 4. Wrong PID + cleanup removes stale file
                marker.write_text(
                    json.dumps(
                        {
                            "target_pid": os.getpid() + 99999,
                            "target_started_at": server._SERVER_STARTED_AT,
                            "py_fingerprint": fp,
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertIsNone(server._read_restart_pending())
                server._cleanup_stale_restart_pending()
                self.assertFalse(marker.exists())

    def test_background_js_auto_restart_state_machine(self):
        root = Path(__file__).resolve().parent.parent
        bg_path = root / "extension" / "background.js"
        node_script = f"""
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync({json.dumps(str(bg_path))}, 'utf8');
const broadcasted = [];
const ctx = {{
  console,
  URL,
  setTimeout: (fn) => {{ return {{ fn }}; }},
  clearTimeout: () => {{}},
  setInterval: (fn) => {{ return {{ fn }}; }},
  clearInterval: () => {{}},
  Date,
  AbortController,
  fetch: async () => ({{ ok: false, status: 500, json: async () => ({{}}) }}),
  chrome: {{
    runtime: {{
      onMessage: {{ addListener: () => {{}} }},
      onConnect: {{ addListener: () => {{}} }},
      onInstalled: {{ addListener: () => {{}} }},
      onStartup: {{ addListener: () => {{}} }},
      connectNative: () => ({{ onMessage: {{ addListener: () => {{}} }}, onDisconnect: {{ addListener: () => {{}} }}, postMessage: () => {{}} }}),
      reload: () => {{}},
    }},
    tabs: {{ onUpdated: {{ addListener: () => {{}} }} }},
    alarms: {{ create: () => {{}}, onAlarm: {{ addListener: () => {{}} }} }},
    storage: {{
      local: {{ get: async () => ({{}}), set: async () => {{}} }},
      session: {{ get: async () => ({{}}), set: async () => {{}} }},
    }},
    cookies: {{ get: async () => null, set: async () => ({{}}) }},
  }},
}};
vm.createContext(ctx);
vm.runInContext(code, ctx, {{ filename: "background.js" }});
ctx.broadcastToPanels = (msg) => broadcasted.push(msg);

// 1. Busy -> waiting_idle
ctx.evaluateAutoRestart({{ running: true, restart_pending: true, restart_pending_fp: 'abcd1234abcd1234', mcp_busy: false, mcp_busy_30s: true, running_jobs_count: 0, pid: 123 }});
let snap = ctx.getAutoRestartSnapshot();
if (!snap || snap.status !== 'waiting_idle') throw new Error('expected waiting_idle, got ' + JSON.stringify(snap));

// 2. Idle -> countdown (10s)
ctx.evaluateAutoRestart({{ running: true, restart_pending: true, restart_pending_fp: 'abcd1234abcd1234', mcp_busy: false, mcp_busy_30s: false, running_jobs_count: 0, pid: 123 }});
snap = ctx.getAutoRestartSnapshot();
if (!snap || snap.status !== 'countdown' || snap.remaining_s !== 10) throw new Error('expected countdown 10s, got ' + JSON.stringify(snap));

// 3. New MCP activity during countdown -> aborts back to waiting_idle
ctx.evaluateAutoRestart({{ running: true, restart_pending: true, restart_pending_fp: 'abcd1234abcd1234', mcp_busy: true, mcp_busy_30s: true, running_jobs_count: 0, pid: 123 }});
snap = ctx.getAutoRestartSnapshot();
if (!snap || snap.status !== 'waiting_idle') throw new Error('expected abort to waiting_idle, got ' + JSON.stringify(snap));

// 4. Cancel suppresses same fingerprint
ctx.cancelAutoRestart();
ctx.evaluateAutoRestart({{ running: true, restart_pending: true, restart_pending_fp: 'abcd1234abcd1234', mcp_busy: false, mcp_busy_30s: false, running_jobs_count: 0, pid: 123 }});
snap = ctx.getAutoRestartSnapshot();
if (!snap || snap.status !== 'cancelled') throw new Error('expected cancelled, got ' + JSON.stringify(snap));

// 5. Cleared when restart_pending=false
ctx.evaluateAutoRestart({{ running: true, restart_pending: false, restart_pending_fp: '', mcp_busy: false, mcp_busy_30s: false, running_jobs_count: 0, pid: 124 }});
snap = ctx.getAutoRestartSnapshot();
if (snap !== null) throw new Error('expected null snap, got ' + JSON.stringify(snap));

console.log('AUTO_RESTART_VM_OK');
"""
        proc = run_node_vm(node_script, timeout_s=20)
        self.assertIn("AUTO_RESTART_VM_OK", proc.stdout)

    def test_background_js_auto_restart_cancelled_fp_persists_in_session_storage(self):
        root = Path(__file__).resolve().parent.parent
        bg_path = root / "extension" / "background.js"
        node_script = f"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const code = fs.readFileSync({json.dumps(str(bg_path))}, 'utf8');
const sessionStore = {{}};

function bootVm() {{
  let alarmListener = null;
  const ctx = {{
    console,
    URL,
    Promise,
    setTimeout: (fn) => ({{ fn }}),
    clearTimeout: () => {{}},
    setInterval: (fn) => ({{ fn }}),
    clearInterval: () => {{}},
    Date,
    Math,
    AbortController,
    fetch: async () => ({{
      ok: true,
      status: 200,
      json: async () => ({{
        ok: true,
        running: true,
        restart_pending: true,
        restart_pending_fp: 'fp_persist_9999',
        mcp_busy: false,
        mcp_busy_30s: false,
        running_jobs_count: 0,
        pid: 456,
      }}),
    }}),
    chrome: {{
      runtime: {{
        onMessage: {{ addListener: () => {{}} }},
        onConnect: {{ addListener: () => {{}} }},
        onInstalled: {{ addListener: () => {{}} }},
        onStartup: {{ addListener: () => {{}} }},
        connectNative: () => ({{
          onMessage: {{ addListener: () => {{}} }},
          onDisconnect: {{ addListener: () => {{}} }},
          postMessage: () => {{}},
        }}),
        reload: () => {{}},
      }},
      tabs: {{ onUpdated: {{ addListener: () => {{}} }} }},
      alarms: {{
        create: () => {{}},
        clear: () => {{}},
        onAlarm: {{ addListener: (fn) => {{ alarmListener = fn; }} }},
      }},
      storage: {{
        local: {{ get: async () => ({{}}), set: async () => {{}} }},
        session: {{
          get: async (key) => ({{ [key]: sessionStore[key] }}),
          set: async (obj) => {{ Object.assign(sessionStore, obj); }},
        }},
      }},
      cookies: {{ get: async () => null, set: async () => ({{}}) }},
    }},
  }};
  vm.createContext(ctx);
  vm.runInContext(code, ctx, {{ filename: "background.js" }});
  return {{ ctx, getAlarmListener: () => alarmListener }};
}}

(async () => {{
  // VM #1: start countdown then cancel -> persists fp in chrome.storage.session
  const vm1 = bootVm();
  vm1.ctx.evaluateAutoRestart({{
    running: true,
    restart_pending: true,
    restart_pending_fp: 'fp_persist_9999',
    mcp_busy: false,
    mcp_busy_30s: false,
    running_jobs_count: 0,
    pid: 456,
  }});
  assert.strictEqual(vm1.ctx.getAutoRestartSnapshot().status, 'countdown');
  vm1.ctx.cancelAutoRestart();
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(sessionStore.gw_auto_restart_cancelled_fp, 'fp_persist_9999');

  // VM #2: fresh Service Worker boot -> alarm wakeup reads cancelled fp and suppresses countdown
  const vm2 = bootVm();
  const onAlarm = vm2.getAlarmListener();
  assert.strictEqual(typeof onAlarm, 'function');
  onAlarm({{ name: 'gw_health_poll' }});
  for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
  assert.strictEqual(vm2.ctx.getAutoRestartSnapshot(), null, 'persisted cancelled fp must suppress countdown after SW restart');

  console.log('AUTO_RESTART_SESSION_PERSIST_OK');
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"""
        proc = run_node_vm(node_script, timeout_s=20)
        self.assertIn("AUTO_RESTART_SESSION_PERSIST_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
