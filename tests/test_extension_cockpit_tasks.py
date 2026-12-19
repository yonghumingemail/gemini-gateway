"""保留轻量扩展的作业徽章、终态消息与摘要预算回归。"""
from __future__ import annotations

import unittest

from tests.helpers.node_vm_harness import DOM_SHIM_PATH, REPO_ROOT, run_node_vm

_CONTENT = REPO_ROOT / "extension" / "content.js"
_HARNESS = r"""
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
// UI handlers are exercised directly; keep the unrelated idle polling clock virtual.
let timerId = 0;
const defer = () => ++timerId;
const cancel = () => {};
const body = makeNode("body");
const window = {
  innerWidth: 1280, innerHeight: 800,
  requestAnimationFrame: defer,
  cancelAnimationFrame: cancel,
  addEventListener() {}, removeEventListener() {},
};
const document = {
  body, documentElement: body, hidden: false, activeElement: null,
  createElement: makeNode, getElementById() { return null; },
  addEventListener() {}, removeEventListener() {},
};
const chrome = {
  runtime: {
    id: "offline-panel-test", lastError: null,
    connect() { return { onMessage: { addListener() {} },
      onDisconnect: { addListener() {} }, postMessage() {}, disconnect() {} }; },
    sendMessage(_msg, cb) { if (cb) cb({ ok: true }); },
  },
  storage: {
    local: { get(_keys, cb) { if (cb) cb({}); }, set(_value, cb) { if (cb) cb(); } },
    onChanged: { addListener() {}, removeListener() {} },
  },
};
const ctx = {
  window, document, chrome, setTimeout: defer, clearTimeout: cancel, Date, Math, TextEncoder,
  location: { hostname: "gemini.google.com", href: "https://gemini.google.com/app", pathname: "/app" },
  sessionStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
};
const source = fs.readFileSync(process.argv[1], "utf8");
const end = source.lastIndexOf("})();");
assert.ok(end > 0);
vm.runInNewContext(source.slice(0, end) +
  "\nwindow.panelTest = { jobsWrap, syncRunningJobs, applySsePush, terminalText, terminalDot, buildTerminalSummaryMarkdown };\n" +
  source.slice(end), ctx, { filename: "content.js" });
const panel = window.panelTest;
"""


class ExtensionCockpitTasksTest(unittest.TestCase):
    def _run(self, scenario: str) -> None:
        run_node_vm(
            _HARNESS + "\ntry {\n" + scenario + "\n} finally { window.__gwPanelTeardown(); }\n",
            str(_CONTENT),
            str(DOM_SHIM_PATH),
        )

    def test_agent_job_first_and_badges_survive_update_without_duplicates(self) -> None:
        self._run(r"""
const command = { job_id: "cmd", kind: "cmd", command: "npm test" };
const verify = { job_id: "verify", category: "verify", project: "engine", preset: "unit", task_title: "Core suite" };
const agent = { job_id: "agent", category: "agent_task", project: "gateway", preset: "codex", task_title: "Fixture updates" };
panel.syncRunningJobs([command, verify, agent]);
const rows = panel.jobsWrap.children;
assert.deepEqual(rows.map((row) => row.children[0].textContent), ["Agent", "\u547d\u4ee4", "\u9a8c\u6536"]);
for (const [index, badge] of ["agent", "cmd", "verify"].entries()) {
  assert.ok(rows[index].children[0].className.includes("gw-job-badge-" + badge));
}
assert.equal(rows[0].children[1].textContent, "[gateway] codex \u00b7 Fixture updates");
assert.equal(rows[1].children[1].textContent, "cmd: npm test");
assert.equal(rows[2].children[1].textContent, "[engine] unit \u00b7 Core suite");
const previousAgent = rows[0];
panel.syncRunningJobs([verify, { ...agent, task_title: "Final gate" }]);
assert.equal(panel.jobsWrap.children.length, 2);
assert.equal(panel.jobsWrap.children[0], previousAgent);
assert.equal(previousAgent.children[1].textContent, "[gateway] codex \u00b7 Final gate");
""")

    def test_terminal_pulse_updates_for_its_channel_and_preserves_summary_priority(self) -> None:
        self._run(r"""
const here = { task_id: "initial", channel: "gemini", project: "Engine", state: "succeeded" };
const away = { task_id: "wrong", channel: "chatgpt", project: "Other", state: "failed" };
panel.applySsePush({ type: "sse_event", event: "snapshot",
  data: { channels: { gemini: { last_terminal_task: here }, chatgpt: { last_terminal_task: away } } } });
assert.match(panel.terminalText.textContent, /Engine.*initial/);
assert.match(panel.terminalDot.className, /gw-dot-on/);
const update = (task) => panel.applySsePush({ type: "sse_event", event: "update",
  data: { type: "agent_task_terminal", task } });
update(away);
assert.match(panel.terminalText.textContent, /Engine.*initial/);
update({ ...here, task_id: "finished", project: "Gateway", state: "failed" });
assert.match(panel.terminalText.textContent, /Gateway.*finished/);
assert.match(panel.terminalDot.className, /gw-dot-err/);

const files = Array.from({length: 55}, (_, i) => "src/module_" + i + "/very_long_component_filename_" + i + ".py");
// Force the full diff alone beyond the 6 KiB production budget.
const diff = Array.from({length: 220}, (_, i) => " src/file_" + i + ".py | 120 ++++++++------").join("\n");
const md = panel.buildTerminalSummaryMarkdown({
  task_id: "summary-priority", project: "Gateway", state: "verify_failed", exit_code: 1,
  changed_files: files, changed_count: files.length, diff_stat: diff,
  verify_status: "failed", verify_summary: "decisive verification result",
  error_summary: { category: "verify_failed", code: "E_ASSERT", headline: "underlying failure cause" },
});
assert.ok(Buffer.byteLength(md, "utf8") <= 4096);
assert.match(md, /summary-priority/);
assert.match(md, /decisive verification result/);
assert.match(md, /underlying failure cause/);
assert.match(md, /\u5df2\u6298\u53e0/);
assert.match(md, /\u7701\u7565 \d+ \u4e2a\u6587\u4ef6/);
""")


if __name__ == "__main__":
    unittest.main()
