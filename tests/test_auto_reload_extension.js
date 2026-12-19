// Offline VM: actual service worker, fake browser storage, timers and loopback.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");
const settle = () => new Promise(done => setImmediate(done));
const candidate = {
  running: true, pid: 123, started_at: "old", idle_shutdown_v1: true, update_busy: false,
  update_id: "123456789abcdef0", update_pending_fp: "a".repeat(16), extension_stamp: "next",
};

function worker() {
  const s = { now: 100000, health: { ...candidate }, local: { gw_extension_stamp: "old" },
    calls: [], native: [], reloads: 0, status: 200, reply: { ok: true, shutting_down: true } };
  const listener = { addListener() {} };
  const ctx = vm.createContext({
    URL, AbortController, TextDecoder, Date: class extends Date { static now() { return s.now; } },
    setInterval(fn) { return s.tick = fn; }, clearInterval() { s.tick = null; },
    setTimeout(fn) { return s.poll = fn; }, clearTimeout() { s.poll = null; },
    chrome: {
      runtime: {
        onInstalled: { addListener(fn) { s.install = fn; } }, onStartup: listener, onMessage: listener,
        onConnect: { addListener(fn) { s.connect = fn; } },
        reload() { s.reloads++; if (s.throwReload) throw new Error("test reload"); },
      },
      alarms: { create() {}, onAlarm: { addListener(fn) { s.alarm = fn; } } },
      tabs: { onUpdated: listener, onRemoved: listener },
      storage: {
        local: {
          async get(k) { if (s.badLocal) throw Error("read"); return { [k]: s.local[k] }; },
          async set(obj) { Object.assign(s.local, obj); if (s.onWrite) await s.onWrite(obj); },
        },
      },
    },
  });
  ctx.importScripts = f => vm.runInContext(readFileSync(join(__dirname, "../extension", f), "utf8"), ctx, { filename: f });
  ctx.importScripts("background.js");
  Object.assign(ctx, {
    probeHealth: async () => s.health, ensureLoopbackCookie: async () => !s.noAuth,
    ensurePublicCookie: async () => {},
    sendNativeMessage: async req => { s.native.push(req.action); return { ok: false }; },
    fetchWithTimeout: async (url, opts) => {
      s.calls.push({ url, ...opts, body: JSON.parse(opts.body) });
      if (s.lost) throw Error("response lost");
      return { status: s.status, json: async () => s.reply };
    },
  });
  s.ctx = ctx;
  s.alarmTick = async () => { s.alarm({ name: "gw_health_poll" }); await settle(); };
  s.elapse = async () => { for (let i=0; i<10; ++i) s.tick(); await settle(); };
  s.go = () => ctx.maybeAutoReloadExtension(s.health);
  return s;
}

test("first observation is a baseline, not a reload; busy or unreadable state keeps old stamp", async () => {
  const s = worker();
  s.health = { running: true, extension_stamp: "next" };
  delete s.local.gw_extension_stamp;
  await s.go();
  assert.deepEqual([s.reloads, s.local.gw_extension_stamp], [0, "next"]);
  for (const key of ["mcp_busy", "mcp_busy_30s", "running_jobs_count", "update_busy", "restart_pending"]) {
    const p = worker();
    p.health = { ...s.health, [key]: true };
    await p.go();
    assert.deepEqual([p.reloads, p.local.gw_extension_stamp], [0, "old"], key);
  }
  const idle = worker();
  idle.health = s.health;
  await idle.alarmTick();
  assert.deepEqual([idle.reloads, idle.local.gw_extension_stamp], [1, "next"]);
  const unreadable = worker();
  unreadable.badLocal = true;
  unreadable.health = s.health;
  await unreadable.go();
  assert.deepEqual([unreadable.reloads, unreadable.local.gw_extension_stamp], [0, "old"]);
});

test("new work during storage yield and reload throw never consume the version", async () => {
  const s = worker();
  s.health = { running: true, extension_stamp: "next" };
  s.onWrite = async obj => {
    if ("gw_extension_reload_at" in obj) await s.ctx.evaluateAutoRestart(candidate);
  };
  await s.go();
  assert.equal(s.ctx.getAutoRestartSnapshot().status, "countdown");
  assert.deepEqual([s.reloads, s.local.gw_extension_stamp], [0, "old"]);
  s.onWrite = null;
  s.ctx.cancelAutoRestart();
  await s.go();
  assert.equal(s.reloads, 0, "the cooldown still applies after cancelling a pending restart");
  s.now += 5001; s.throwReload = true;
  await s.go();
  assert.deepEqual([s.reloads, s.local.gw_extension_stamp], [1, "old"]);
  s.now += 5001; s.throwReload = false;
  await Promise.all([s.go(), s.go()]);
  await s.go();
  assert.deepEqual([s.reloads, s.local.gw_extension_stamp], [2, "next"]);
});

test("onInstalled update takes over without looping, resetting saved preferences or touching pages", async () => {
  const s = worker();
  s.local.gw_ext_proj_write_collapsed = true;
  s.health = { running: true, extension_stamp: "next" };
  s.install({ reason: "update" });
  await settle();
  assert.equal(s.local.gw_ext_proj_write_collapsed, true);
  assert.deepEqual([s.reloads, s.local.gw_extension_stamp, s.native], [0, "next", []]);
});

test("alarm, busy jobs, countdown, server busy, then a single accepted handoff; no native stop/start", async () => {
  const s = worker();
  const state = () => s.ctx.getAutoRestartSnapshot()?.status;
  s.health.running_jobs_count = 1;
  await s.alarmTick();
  assert.equal(state(), "waiting_idle");
  s.health.running_jobs_count = 0;
  s.poll(); await settle();
  assert.equal(state(), "countdown");
  s.health.update_busy = true;
  await s.elapse();
  assert.deepEqual([state(), s.calls.length], ["waiting_idle", 0]);
  s.health.update_busy = false;
  s.poll(); await settle();
  s.status = 409; s.reply = { ok: false, code: "UPDATE_BUSY" };
  await s.elapse();
  assert.deepEqual([state(), s.calls.length], ["waiting_idle", 1]);
  s.status = 200; s.reply = { ok: true, shutting_down: true };
  s.poll(); await settle();
  await Promise.all([s.ctx.executeAutoRestart(), s.ctx.executeAutoRestart()]);
  await s.alarmTick();
  assert.deepEqual([state(), s.calls.length, s.reloads, s.native], ["restarting", 2, 0, []]);
  const req = s.calls[1];
  assert.equal(req.url, "http://127.0.0.1:8788/admin/api/action");
  assert.deepEqual([req.method, req.redirect, req.credentials, req.headers["X-Gateway-CSRF"]], ["POST","error","include","1"]);
  assert.deepEqual(req.body, { op: "shutdown_if_idle", target_pid: 123, target_started_at: "old",
    py_fingerprint: candidate.update_pending_fp, update_id: candidate.update_id });
  s.health = { running: true, pid: 456, started_at: "new", boot_py_fingerprint: candidate.update_pending_fp, extension_stamp: "next" };
  await s.alarmTick();
  assert.deepEqual([state(), s.reloads, s.local.gw_extension_stamp, s.native], [undefined, 1, "next", []]);
});

test("candidate drift, cancellation, missing capability or lost local authorization never fall through to stop", async () => {
  for (const changes of [{ pid: 124 }, { started_at: "later" }, { update_id: "b".repeat(16) },
                         { update_pending_fp: "b".repeat(16) }, { idle_shutdown_v1: false }, { update_busy: true }]) {
    const s = worker();
    await s.alarmTick(); Object.assign(s.health, changes);
    await s.ctx.executeAutoRestart();
    assert.deepEqual([s.calls, s.native, s.reloads], [[], [], 0]);
  }
  const s = worker();
  await s.alarmTick(); s.ctx.cancelAutoRestart();
  await s.alarmTick(); await s.ctx.executeAutoRestart();
  assert.equal(s.ctx.getAutoRestartSnapshot().status, "cancelled");
  s.health.update_id = "b".repeat(16); s.noAuth = true;
  await s.alarmTick(); await s.ctx.executeAutoRestart();
  assert.deepEqual([s.calls, s.native, s.reloads], [[], [], 0]);
});

test("lost or rejected response is not permission to retry, stop or consume extension stamp", async () => {
  for (const status of [0, 401, 409, 503]) {
    const s = worker();
    s.lost = !status; s.status = status; s.reply = { ok: false, code: "UPDATE_STALE" };
    await s.alarmTick(); await s.elapse();
    s.now += 60000; await s.alarmTick();
    await s.ctx.executeAutoRestart();
    assert.deepEqual([s.calls.length, s.native, s.reloads, s.local.gw_extension_stamp], [1, [], 0, "old"]);
  }
});

test("cancellation while waiting for a local cookie wins over an in-flight idle shutdown", async () => {
  const s = worker();
  await s.alarmTick();
  let release;
  s.ctx.ensureLoopbackCookie = () => new Promise(done => { release = done; });
  const pending = s.ctx.executeAutoRestart();
  await settle();
  assert.equal(typeof release, "function");
  s.ctx.cancelAutoRestart();
  release(true);
  await pending;
  assert.equal(s.ctx.getAutoRestartSnapshot().status, "cancelled");
  assert.deepEqual([s.calls, s.native, s.reloads, s.local.gw_extension_stamp], [[], [], 0, "old"]);
});

test("a terminal notification never starts an action or stalls an idle update", async () => {
  for (const mixed of [false, true]) {
    const s = worker();
    if (mixed) await s.alarmTick(); else s.health = { running: true, extension_stamp: "next" };
    const task = { task_id: "fake_task", state: "succeeded", channel: "gemini", project: "fixture" };
    const event = { topic: "core", type: "agent_task_terminal", task };
    const panel = [], requests = [];
    let disconnect;
    s.ctx.fetch = async (url, {method, signal}) => {
      requests.push([method, url]);
      const body = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("event: update\ndata: " + JSON.stringify(event) + "\n\n"));
          signal.addEventListener("abort", () => controller.close(), {once:true});
        },
      });
      return {ok:true, status:200, body};
    };
    s.connect({name:"gw-panel", postMessage(msg) { panel.push(msg); },
      onDisconnect:{addListener(fn) { disconnect = fn; }}});
    await settle();
    assert.deepEqual(requests, [["GET", "http://127.0.0.1:8788/admin/events?topics=core&channel=all&client=extension"]]);
    assert.equal(panel.length, 1);
    assert.equal(panel[0].event, "update");
    assert.equal(panel[0].data.task.task_id, task.task_id);
    assert.deepEqual([s.calls, s.native, s.reloads, s.local.gw_extension_stamp], [[], [], 0, "old"]);
    if (mixed) await s.ctx.executeAutoRestart(); else await s.go();
    assert.deepEqual([s.reloads, s.calls.length], mixed ? [0, 1] : [1, 0]);
    disconnect();
    await settle();
  }
});

test("start detail survives an offline health poll and clears on recovery", async () => {
  const s = worker();
  s.ctx.sendNativeMessage = async () => ({ok:false, error:"exit=2", detail:"ValueError: invalid project"});
  s.ctx.probeHealth = async () => {throw Error("Failed to fetch");};
  assert.match((await s.ctx.handleStart()).error, /invalid project/);
  assert.match((await s.ctx.handleStatus()).error, /invalid project/);
  s.ctx.probeHealth = async () => ({running:true});
  assert.equal((await s.ctx.handleStatus()).error, undefined);
  s.ctx.probeHealth = async () => {throw Error("Failed to fetch");};
  assert.match((await s.ctx.handleStatus()).error, /Failed to fetch/);
});

test("a shared process does not prove ChatGPT health or its project", async () => {
  const s = worker();
  let online = false;
  s.ctx.probeHealth = async key => {
    if (key === "a") return { running: true, pid: 111, project_root: "alpha" };
    if (!online) throw Error("offline");
    return { running: true, pid: 111, project_root: "beta" };
  };
  const down = await s.ctx.handleStatus();
  assert.equal(down.running, true);
  assert.equal(down.b.running, false);
  assert.equal(down.b.project_root, null);
  online = true;
  const up = await s.ctx.handleStatus();
  assert.equal(up.b.running, true);
  assert.equal(up.b.project_root, "beta");
});

test("single-channel startup, SSE launch and auto-restart succeed when ChatGPT channel is offline", async () => {
  const s = worker();
  const sseUrls = [];
  const pushed = [];
  let disconnect;
  let probeA = 0;
  s.ctx.sendNativeMessage = async req => {
    s.native.push(req.action);
    return { ok: true };
  };
  s.ctx.probeHealth = async key => {
    if (key === "a") {
      probeA += 1;
      return { running: true, pid: 333, started_at: "s1", restart_pending: true, restart_pending_fp: "fp1" };
    }
    throw Error("chatgpt offline");
  };
  s.ctx.fetch = async (url, { signal }) => {
    sseUrls.push(String(url));
    const body = new ReadableStream({
      start(controller) {
        signal.addEventListener("abort", () => controller.close(), { once: true });
      },
    });
    return { ok: true, status: 200, body };
  };

  s.connect({
    name: "gw-panel",
    postMessage(msg) { pushed.push(msg); },
    onDisconnect: { addListener(fn) { disconnect = fn; } },
  });
  await settle();
  sseUrls.length = 0;

  // 断开一次以便验证 handleStart 在单通道就绪时主动拉起 SSE（且不空等 30s）
  disconnect();
  await settle();
  s.connect({
    name: "gw-panel",
    postMessage(msg) { pushed.push(msg); },
    onDisconnect: { addListener(fn) { disconnect = fn; } },
  });
  // handleStart 阶段：仅 A 在线、B 离线应立即返回就绪，不再空等 30s 超时
  const beforeStartProbes = probeA;
  const started = await s.ctx.handleStart();
  assert.equal(started.ok, true);
  assert.equal(started.running, true);
  assert.equal(started.a.running, true);
  assert.equal(started.b.running, false);
  assert.equal(probeA - beforeStartProbes, 1, "单通道就绪应一次探活即返回，不进入轮询等待");
  assert.ok(sseUrls.length >= 1, "单通道就绪后应正常启动 SSE");
  assert.ok(pushed.some(m => m.type === "status_push" && m.data?.a?.running === true && m.data?.b?.running === false));

  // 自动重启（旧路径走 handleRestart）在仅 A 在线时应成功归位 idle，绝不误标 failed
  const restarted = await s.ctx.executeAutoRestart();
  assert.notEqual(restarted.ok, false);
  assert.equal(restarted.a.running, true);
  assert.equal(restarted.b.running, false);
  assert.equal(s.ctx.getAutoRestartSnapshot(), null);

  disconnect();
  await settle();
});
