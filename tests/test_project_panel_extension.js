// Run the real clipboard-only panel with synthetic aliases and an in-memory DOM.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { join } = require("node:path");
const { createMockBrowserEnv } = require("./helpers/dom_shim");

const CHAT = "https://gemini.google.com/u/1/app/fixture123";
const ALIAS = '测试 "UI"';

async function panel(url = CHAT, transform) {
  const env = createMockBrowserEnv({ preloadCommon: false, clipboardText: "original" });
  const { document, window, sandbox, body, flushMicrotasks } = env;
  window.location = sandbox.location = new URL(url);
  const messages = [];
  const state = { projects: ["main", ALIAS], current_project: "main",
    project_paths: { main: "C:/example/private/main", [ALIAS]: "C:/example/private/fixture" },
    allow_write: true, writable_projects: [] };
  let pending, push, pause = false;
  const respond = cb => cb({ ok: true, channels: {
    gemini: structuredClone(state), chatgpt: structuredClone(state),
  } });
  sandbox.chrome = { runtime: {
    getManifest: () => ({ version: "test" }),
    connect: () => ({ onMessage: { addListener(fn) { push = fn; } } }),
    sendMessage(msg, cb) {
      messages.push(msg);
      if (msg.type === "undo_preview") return cb({ok:true, target_id:"batch:1", target_path:"demo.js", diff_summary:"undo"});
      if (msg.type === "status") return cb({ ok: true, a: { running: true }, b: { running: true } });
      if (msg.type === "cockpit_state") {
        if (pause) { pending = cb; return; }
        return respond(cb);
      }
      cb({ ok: true });
    }
  } };
  const rich = body.appendChild(document.createElement("rich-textarea"));
  const editor = rich.appendChild(document.createElement("div"));
  editor.className = "ql-editor";
  editor.isConnected = true;
  editor.setAttribute("contenteditable", "true");
  env.loadScript(join(__dirname, "../extension/content.js"), transform);
  const fire = (node, type = "click", trusted = true) => {
    const e = new env.MockEvent(type);
    e.isTrusted = trusted;
    node.dispatchEvent(e);
  };
  fire(body.querySelector(".gw-header"));
  await flushMicrotasks();
  const select = body.querySelector('select[aria-label="本对话的项目提示"]');
  const button = label => select.parentNode.querySelectorAll("button").find(b => b.textContent === label);
  const choose = (name = ALIAS) => { select.value = name; fire(select, "change"); };
  const click = (name, trusted) => fire(button(name), "click", trusted);
  messages.length = 0;
  return { select, choose, click, fire, button, state, messages, editor, push, ...env,
    snapshot() { respond(data => push({ type: "sse_event", event: "snapshot", data })); },
    pause() { pause = true; }, resume() { pause = false; respond(pending); } };
}

test("hint preserves exact permitted alias and quotes it as an explicit argument", async () => {
  // Expose the private helper only in this VM; the other cases use the unmodified panel.
  const { sandbox } = await panel(CHAT, src => src.replace(/\}\)\(\);\s*$/, "globalThis.hint = buildProjectHint; })();"));
  const hint = sandbox.hint;
  assert.equal(hint('测试 "例子" 😀'),
    '本对话使用已授权的项目。调用 Gemini Gateway 的项目相关工具时，请显式传入 project="测试 \\"例子\\" 😀"。');
  assert.match(hint("名".repeat(40)), /project=/);
  assert.match(hint("😀".repeat(40)), /project=/);
  assert.match(hint("a & é"), /project="a & é"/);
  for (const bad of [null, {}, "", " \t", "a\nb", "a\x7fb", "名".repeat(41), "a/b", "a\\b", "a:b"]) {
    assert.equal(hint(bad), "");
  }
});

test("two tabs keep separate choices, only the selected alias reaches each clipboard", async () => {
  const a = await panel(), b = await panel(CHAT + "two");
  assert.equal(a.select.value, "");
  a.choose();
  b.choose("main");
  assert.equal(a.editor.textContent, "");
  assert.equal(a.clipboard.getText(), "original");
  assert.equal(a.button("填入"), undefined);
  a.click("复制");
  b.click("复制");
  await Promise.all([a.flushMicrotasks(), b.flushMicrotasks()]);
  assert.equal(a.editor.textContent, "");
  assert.match(a.clipboard.getText(), /project="测试 \\"UI\\""/);
  assert.doesNotMatch(a.clipboard.getText(), /private|main/);
  assert.match(b.clipboard.getText(), /project="main"/);
  assert.doesNotMatch(b.clipboard.getText(), /private|测试/);
  a.click("解除");
  assert.equal(a.select.value, "");
  assert.equal(b.select.value, "main");
  assert.equal(a.editor.textContent, "");
  for (const page of [a, b]) {
    assert.deepEqual(page.messages.map(m => m.type), ["cockpit_state"]);
    assert.equal(page.state.current_project, "main");
    assert.equal(page.fetchCalls.length, 0);
  }
});

test("unanchored Gemini page only offers explicit copy; synthetic clicks do nothing", async () => {
  const page = await panel("https://gemini.google.com/u/1/app");
  page.choose();
  assert.equal(page.button("填入"), undefined);
  page.click("复制", false);
  await page.flushMicrotasks();
  assert.equal(page.clipboard.getText(), "original");
  page.click("复制");
  await page.flushMicrotasks();
  assert.match(page.clipboard.getText(), /project=/);
  assert.equal(page.messages.length, 1);
  assert.equal(page.messages[0].channel, "a");
  assert.equal(page.editor.textContent, "");
});

test("explicit copy leaves a draft untouched and the next chat starts unselected", async () => {
  const page = await panel();
  page.editor.textContent = "local draft";
  page.choose();
  assert.equal(page.clipboard.getText(), "original");
  page.click("复制");
  await page.flushMicrotasks();
  assert.equal(page.editor.textContent, "local draft");
  assert.match(page.clipboard.getText(), /project=/);
  page.window.location.href += "next";
  page.window.dispatchEvent({ type: "popstate" });
  assert.equal(page.select.value, "");
  assert.equal(page.button("复制").disabled, true);
});

test("a focused menu never adopts a different folder behind the same displayed alias", async () => {
  const p = await panel();
  const option = () => p.select.querySelectorAll("option").find(opt => opt.value === ALIAS);
  const original = option();
  assert.ok(original);
  p.document.activeElement = p.select;
  p.state.project_paths[ALIAS] = "C:/example/private/replaced";
  p.snapshot();
  assert.equal(option(), original); // focused menu has not been redrawn
  p.choose();
  p.click("复制");
  await p.flushMicrotasks();
  assert.equal(p.clipboard.getText(), "original");
  assert.equal(p.select.value, "");
  assert.equal(p.button("复制").disabled, true);
  assert.notEqual(option(), original);
  assert.match(p.select.firstChild.textContent, /重选/);
  assert.doesNotMatch([option().value, option().textContent, option().title, p.select.title].join(" "), /private/);
  p.choose(); // explicit new choice on the rebuilt menu
  p.click("复制");
  await p.flushMicrotasks();
  assert.match(p.clipboard.getText(), /project=/);
  assert.doesNotMatch(p.clipboard.getText(), /private/);
  p.document.activeElement = null;
  const updated = option();
  p.state.project_paths[ALIAS] = "C:/example/private/next";
  p.snapshot();
  assert.notEqual(option(), updated);
  assert.equal(p.select.value, "");
  p.choose(); // no false rejection after an actual redraw
  const prior = p.messages.length;
  p.click("复制");
  await p.flushMicrotasks();
  assert.equal(p.messages.length, prior + 1);
  assert.match(p.clipboard.getText(), /project=/);
});

test("in-flight read cannot bind a new root, a different account or an obsolete selection", async () => {
  for (const change of ["root", "removed", "account", "clear", "replace", "teardown"]) {
    const p = await panel();
    p.choose();
    p.pause();
    p.click("复制");
    if (change === "root") p.state.project_paths[ALIAS] = "C:/example/private/replaced";
    if (change === "removed") p.state.projects = ["main"];
    if (change === "account") p.window.location.href = CHAT.replace("/u/1/", "/u/0/");
    if (change === "clear") p.click("解除");
    if (change === "replace") p.choose("main");
    if (change === "teardown") p.window.__gwPanelTeardown();
    p.resume();
    await p.flushMicrotasks();
    assert.equal(p.editor.textContent, "", change);
    assert.equal(p.clipboard.getText(), "original");
    if (change !== "teardown") assert.equal(p.select.value, change === "replace" ? "main" : "", change);
  }
});

test("Gemini actions target channel A and immutable project grant", async () => {
  const p = await panel();
  const byText = t => p.body.querySelectorAll("button").find(b => b.textContent === t);
  p.fire(byText("写:开"));
  await p.flushMicrotasks();
  p.fire(byText("Exec:关"));
  await p.flushMicrotasks();
  p.fire(p.body.querySelectorAll(".gw-proj-chip")[1]);
  const calls = p.messages.filter(m => m.type === "cockpit_action");
  assert.ok(calls.every(m => m.channel === "a"));
  assert.deepEqual(calls.map(m => ({ ...m.payload })), [
    { op: "toggle_write", enabled: false }, { op: "exec_arm" },
    { op: "toggle_project_write", name: ALIAS, enabled: true,
      expected_enabled: false, expected_root: p.state.project_paths[ALIAS] },
  ]);
});

test("Gemini links open each route without a channel override", async () => {
  const p = await panel(CHAT,
    src => src.replace(/\}\)\(\);\s*$/, "globalThis.link = buildSafeAdminV2Url; })();"));
  for (const route of ["", "tasks", "monitor", "task=job_123"]) {
    assert.equal(p.sandbox.link("http://127.0.0.1:8788", route),
      "http://127.0.0.1:8788/admin/v2" + (route ? "#" + route : ""));
  }
});

test("undo only commits the previewed target on the current channel", async () => {
  const p = await panel();
  const undo = p.body.querySelectorAll("button").find(b => b.textContent === "Undo");
  p.window.confirm = () => false;
  p.fire(undo);
  await p.flushMicrotasks();
  assert.equal(p.messages.length, 1);
  assert.equal(p.messages[0].type, "undo_preview");
  p.window.confirm = text => text.includes("demo.js");
  p.fire(undo);
  await p.flushMicrotasks();
  assert.equal(p.messages[1].channel, "a");
  assert.equal(p.messages[2].channel, "a");
  assert.deepEqual({...p.messages[2].payload}, {op: "undo_last", expected_target_id: "batch:1"});
});

test("push supersedes two probes without blocking future B discovery", async () => {
  const p = await panel(CHAT, src => src.replace(/\}\)\(\);\s*$/, "globalThis.poll = refreshStatus; })();"));
  const rt = p.sandbox.chrome.runtime;
  const send = rt.sendMessage.bind(rt), held = [];
  rt.sendMessage = (msg, cb) => msg.type === "status" ? held.push(cb) : send(msg, cb);
  const older = p.sandbox.poll(), newer = p.sandbox.poll();
  const offlineB = { ok: true, a: { running: true }, b: { running: false } };
  assert.equal(held.length, 2);
  p.push({ type: "status_push", data: offlineB });
  held.pop()(offlineB);
  await newer;
  p.state.project_root = "C:/example/during";
  p.snapshot();
  assert.equal(held.length, 1, "the older probe is genuinely still running");
  held.pop()(offlineB);
  await older;
  p.state.project_root = "C:/example/after";
  p.snapshot();
  assert.equal(held.length, 1, "the next context change starts a new probe");
  held.pop()({ ...offlineB, b: { running: true } });
  await p.flushMicrotasks();
});

test("an offline transition or a new lifecycle action supersedes a cockpit conflict", async () => {
  for (const transition of ["push", "poll", "start", "stop", "restart", "login"]) {
    const p = await panel(CHAT, src => src.replace(/\}\)\(\);\s*$/,
      "Object.assign(globalThis, {refreshStatus, runCockpitOp, onStartClick, onStopClick, onRestartClick, onAdminClick}); })();"));
    const rt = p.sandbox.chrome.runtime, send = rt.sendMessage.bind(rt);
    const channels = { a: { running: true }, b: { running: true } };
    const failure = { ok: false, a: { running: false }, b: { running: false }, error: "CURRENT_OFFLINE" };
    let offline = false;
    rt.sendMessage = (msg, cb) => {
      if (msg.type === "cockpit_action") return cb({ ok: false, status: 409, error: "OLD_CONFLICT" });
      if (msg.type === transition && !["push", "poll"].includes(transition)) {
        return cb({ ok: false, ...channels, error: "CURRENT_ACTION" });
      }
      if (msg.type === "status" && offline) return cb(failure);
      return send(msg, cb);
    };
    await p.sandbox.runCockpitOp({ op: "exec_arm" });
    const error = p.body.querySelector(".gw-error");
    assert.match(error.textContent, /OLD_CONFLICT/);
    if (transition === "push") p.push({ type: "status_push", data: failure });
    else if (transition === "poll") { offline = true; await p.sandbox.refreshStatus(); }
    else {
      const handler = { start: "onStartClick", stop: "onStopClick", restart: "onRestartClick", login: "onAdminClick" };
      await p.sandbox[handler[transition]]({ isTrusted: true });
    }
    assert.match(error.textContent, /CURRENT_/, transition);
    assert.doesNotMatch(error.textContent, /OLD_CONFLICT/, transition);
  }
});

test("a late poll cannot replace a newer SSE or status push", async () => {
  const p = await panel(CHAT, src => src.replace(/\}\)\(\);\s*$/, "globalThis.poll = refreshStatus; })();"));
  const write = label => p.body.querySelectorAll("button").find(b => b.textContent === label);
  p.pause();
  const poll = p.sandbox.poll();
  await p.flushMicrotasks();
  p.state.allow_write = false;
  p.snapshot();
  p.state.allow_write = true;
  p.resume();
  await poll;
  assert.ok(write("写:关"));
  const second = p.sandbox.poll();
  p.push({ type: "status_push", data: { a: { running: false } } });
  await second;
  assert.ok(write("写:关"));
});

test("SSE snapshot with chatgpt does not spoof B health or swallow initial probe, and B recovery unlocks false", async () => {
  const env = createMockBrowserEnv({ preloadCommon: false, clipboardText: "original" });
  const { document, window, sandbox, body, flushMicrotasks } = env;
  window.location = sandbox.location = new URL(CHAT);
  let push = null;
  let statusCalls = 0;
  let holdStatus = true;
  const pendingStatuses = [];
  let bHealthy = false;
  let bRoot = null;
  sandbox.chrome = {
    runtime: {
      getManifest: () => ({ version: "test" }),
      connect: () => ({ onMessage: { addListener(fn) { push = fn; } } }),
      sendMessage(msg, cb) {
        if (msg.type === "status") {
          statusCalls += 1;
          if (holdStatus) {
            pendingStatuses.push(cb);
            return;
          }
          return cb({
            ok: true,
            running: true,
            a: { running: true, channel: "a", port: 8787, project_root: "C:/example/a" },
            b: { running: bHealthy, channel: "b", port: 8787, project_root: bRoot },
          });
        }
        if (msg.type === "cockpit_state") {
          return cb({
            ok: true,
            channels: {
              gemini: { projects: ["main"], current_project: "main", allow_write: true, writable_projects: [] },
              chatgpt: { projects: ["main"], current_project: "main", allow_write: true, writable_projects: [] },
            },
          });
        }
        cb({ ok: true });
      },
    },
  };
  env.loadScript(join(__dirname, "../extension/content.js"));
  const fire = (node, type = "click") => {
    const e = new env.MockEvent(type);
    e.isTrusted = true;
    node.dispatchEvent(e);
  };
  const bState = () => body.querySelectorAll(".gw-chan-state")[1].textContent;
  const bRow = body.querySelectorAll(".gw-chan")[1];
  fire(body.querySelector(".gw-header"));
  await flushMicrotasks();

  // 1) 首次 status 探活仍在途时，先收到含 chatgpt 配置的 SSE snapshot：B 不得误报“运行中”
  assert.ok(pendingStatuses.length >= 1);
  push({
    type: "sse_event",
    event: "snapshot",
    data: {
      ok: true,
      channels: {
        gemini: { project_root: "C:/example/a", projects: ["main"], current_project: "main" },
        chatgpt: { project_root: "C:/example/gpt-cfg", projects: ["main"], current_project: "main" },
      },
    },
  });
  await flushMicrotasks();
  assert.equal(bState(), "未知");
  assert.match(bRow.querySelector(".gw-chan-name").textContent, /^Dot \/ GPT /);
  assert.equal(bRow.querySelectorAll("button").length, 0);

  // 2) 首次 status 探活返回 B 失败：不得被 SSE 吞掉，应显示真实“未运行”
  holdStatus = false;
  while (pendingStatuses.length > 0) {
    pendingStatuses.shift()({
      ok: true,
      running: true,
      a: { running: true, channel: "a", port: 8787, project_root: "C:/example/a" },
      b: { running: false, channel: "b", port: 8787, project_root: null },
    });
  }
  await flushMicrotasks();
  assert.equal(bState(), "未运行");

  // 3) B 恢复后收到反映状态变化的新 SSE snapshot：触发真实探活，不再锁死 false
  bHealthy = true;
  bRoot = "C:/example/gpt-recovered";
  const beforeRecoveryCalls = statusCalls;
  push({
    type: "sse_event",
    event: "snapshot",
    data: {
      ok: true,
      channels: {
        gemini: { project_root: "C:/example/a", projects: ["main"], current_project: "main" },
        chatgpt: { project_root: "C:/example/gpt-recovered", projects: ["main"], current_project: "main" },
      },
    },
  });
  await flushMicrotasks();
  assert.ok(statusCalls > beforeRecoveryCalls, "B 恢复快照应触发真实 status 探活");
  assert.equal(bState(), "运行中");
});

test("cockpit 409 action error survives trailing refreshStatus and clears on next successful action", async () => {
  const env = createMockBrowserEnv({ preloadCommon: false, clipboardText: "original" });
  const { document, window, sandbox, body, flushMicrotasks } = env;
  window.location = sandbox.location = new URL(CHAT);
  let failAction = true;
  let statusCalls = 0;
  const state = {
    projects: ["main"],
    current_project: "main",
    project_paths: { main: "C:/example/main" },
    allow_write: true,
    writable_projects: [],
  };
  sandbox.chrome = {
    runtime: {
      getManifest: () => ({ version: "test" }),
      connect: () => ({ onMessage: { addListener() {} } }),
      sendMessage(msg, cb) {
        if (msg.type === "status") {
          statusCalls += 1;
          return cb({ ok: true, running: true, a: { running: true }, b: { running: true } });
        }
        if (msg.type === "cockpit_state") {
          return cb({ ok: true, channels: { gemini: structuredClone(state), chatgpt: structuredClone(state) } });
        }
        if (msg.type === "cockpit_action") {
          if (failAction) {
            return cb({ ok: false, status: 409, code: "WEB_FS_STALE", error: "WEB_FS_STALE: 权限已被其他会话修改" });
          }
          state.allow_write = false;
          return cb({ ok: true, snapshot: structuredClone(state) });
        }
        cb({ ok: true });
      },
    },
  };
  env.loadScript(
    join(__dirname, "../extension/content.js"),
    src => src.replace(/\}\)\(\);\s*$/, "globalThis.poll = refreshStatus; })();")
  );
  const fire = (node, type = "click") => {
    const e = new env.MockEvent(type);
    e.isTrusted = true;
    node.dispatchEvent(e);
  };
  fire(body.querySelector(".gw-header"));
  await flushMicrotasks();

  const writeBtn = () => body.querySelectorAll("button").find(b => b.textContent === "写:开" || b.textContent === "写:关");
  const errRow = body.querySelector(".gw-error");
  const before = statusCalls;

  // 触发 409 冲突：runCockpitOp 随后会执行 refreshStatus() 返回正常 status，但冲突原因必须保留
  fire(writeBtn());
  await flushMicrotasks();
  assert.ok(statusCalls > before, "409 冲突后应执行 refreshStatus 同步最新状态");
  assert.notEqual(errRow.style.display, "none");
  assert.match(errRow.textContent, /WEB_FS_STALE/);

  // 紧接着再执行一次正常 refreshStatus()，actionError 仍保留
  await sandbox.poll();
  await flushMicrotasks();
  assert.notEqual(errRow.style.display, "none");
  assert.match(errRow.textContent, /WEB_FS_STALE/);

  // 下一次动作成功后清除 actionError（错误行隐藏）
  failAction = false;
  fire(writeBtn());
  await flushMicrotasks();
  assert.equal(errRow.style.display, "none");
});
