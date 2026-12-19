# === FILE: tests/test_dom_shim_v2.py ===
"""Phase 0B 测试：常驻 ESM Node Worker 与模块化 dom_shim v2 内核验证。"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.helpers.node_vm_harness import (
    DOM_SHIM_PATH,
    ESM_WORKER_PATH,
    REPO_ROOT,
    check_js_syntax,
    get_esm_worker,
    run_esm_vm,
)


class TestDomShimV2(unittest.TestCase):
    def test_all_dom_shim_and_worker_syntax(self) -> None:
        """所有新增/重构的 .js 与 .mjs 文件均应通过 node --check 语法检查。"""
        targets = [
            DOM_SHIM_PATH,
            DOM_SHIM_PATH.parent / "dom_shim" / "dom_core.js",
            DOM_SHIM_PATH.parent / "dom_shim" / "html_dialog.js",
            DOM_SHIM_PATH.parent / "dom_shim" / "sse_and_network.js",
            DOM_SHIM_PATH.parent / "dom_shim" / "env_apis.js",
            DOM_SHIM_PATH.parent / "dom_shim" / "virtual_clock.js",
            ESM_WORKER_PATH,
            ESM_WORKER_PATH.with_name("esm_browser.mjs"),
        ]
        for path in targets:
            with self.subTest(file=path.name):
                check_js_syntax(path)

    def test_persistent_esm_worker_reuse_and_relative_imports(self) -> None:
        """常驻 ESM Worker 应跨用例复用同一进程，并支持相对 import/export 与命名空间直接暴露。"""
        worker = get_esm_worker()
        p1 = worker.ping()
        p2 = worker.ping()
        self.assertEqual(p1["pid"], p2["pid"], "同一测试会话应复用常驻 ESM Worker 进程")

        # 1) 虚拟多模块相对 import + 命名空间直接暴露（无需 __GW_TEST__）
        res = run_esm_vm(
            """
            assert.strictEqual(ns.greet("World"), "Hello, World! [v2]");
            assert.strictEqual(ns.version, 2);
            const btn = env.document.createElement("button");
            btn.setAttribute("data-testid", "esm-btn");
            btn.textContent = "Run";
            env.body.appendChild(btn);
            assert.strictEqual(env.getByTestId("esm-btn").textContent, "Run");
            return { pid: true, keys: Object.keys(ns) };
            """,
            entry_path="entry.js",
            module_sources={
                "shared/format.js": 'export const TAG = "[v2]"; export function wrap(s) { return `${s} ${TAG}`; }',
                "entry.js": 'import { wrap } from "./shared/format.js"; export const version = 2; export function greet(name) { return wrap(`Hello, ${name}!`); }',
            },
        )
        self.assertIn("greet", res["exportedKeys"])
        self.assertIn("version", res["exportedKeys"])

        # 2) 从磁盘真实目录实时读取相对 import 的 ES 模块，并支持 test_as_module=True
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / "tests") as tmp_dir:
            tmp_path = Path(tmp_dir)
            (tmp_path / "math_dep.js").write_text(
                "export function add(a, b) { return a + b; }\n",
                encoding="utf-8",
            )
            (tmp_path / "app_mod.js").write_text(
                'import { add } from "./math_dep.js";\n'
                "export function calcTotal(x, y) { return add(x, y) * 10; }\n",
                encoding="utf-8",
            )
            disk_res = run_esm_vm(
                """
                import { calcTotal } from "./app_mod.js";
                const assert = globalThis.__ESM_ASSERT__;
                assert.strictEqual(calcTotal(2, 3), 50);
                export default { total: calcTotal(2, 3) };
                """,
                base_dir=tmp_path,
                test_as_module=True,
            )
            self.assertEqual(disk_res["result"]["total"], 50)

    def test_sse_and_network_event_source_and_fetch_streams(self) -> None:
        """sse_and_network.js: MockEventSource 状态机/命名事件/lastEventId 与 MockFetch AbortSignal/ReadableStream/乱序 Promise。"""
        run_esm_vm(
            """
            // 1) MockEventSource
            const ES = env.MockEventSource;
            const es = new ES("/admin/events");
            assert.strictEqual(es.readyState, ES.CONNECTING);
            const events = [];
            es.addEventListener("open", () => events.push("open"));
            es.addEventListener("task_update", (ev) => {
              events.push({ type: ev.type, data: JSON.parse(ev.data), id: ev.lastEventId });
            });
            let errCount = 0;
            es.onerror = () => { errCount += 1; };

            es.emit("task_update", { status: "running" }, { id: "evt-42" });
            assert.strictEqual(es.readyState, ES.OPEN);
            assert.strictEqual(es.lastEventId, "evt-42");
            assert.strictEqual(events[0], "open");
            assert.deepEqual(events[1], { type: "task_update", data: { status: "running" }, id: "evt-42" });
            es.triggerError();
            assert.strictEqual(errCount, 1);
            es.close();
            assert.strictEqual(es.readyState, ES.CLOSED);
            """,
        )

        # 2) MockFetch: AbortSignal + ReadableStream SSE 分块 + 乱序 Promise
        run_esm_vm(
            """
            const d1 = env.createDeferred();
            const d2 = env.createDeferred();
            const sse = env.createSSEStream();

            const mockFetch = env.createMockFetch({
              fetchRoutes: {
                "/api/req1": () => d1.promise,
                "/api/req2": () => d2.promise,
                "/api/sse": () => ({ status: 200, streamBody: sse.stream }),
              },
            });

            // 乱序 Promise 返回：req2 先于 req1 完成
            const order = [];
            const p1 = mockFetch("/api/req1").then(async (r) => order.push(await r.json()));
            const p2 = mockFetch("/api/req2").then(async (r) => order.push(await r.json()));
            d2.resolve({ seq: 2 });
            await p2;
            d1.resolve({ seq: 1 });
            await p1;
            assert.deepEqual(order, [{ seq: 2 }, { seq: 1 }]);

            // AbortSignal 中断在途 fetch
            const ac = new env.sandbox.AbortController();
            const dAbort = env.createDeferred();
            const abortFetch = env.createMockFetch({ fetchRoutes: { "/api/hang": () => dAbort.promise } });
            const pHang = abortFetch("/api/hang", { signal: ac.signal });
            ac.abort();
            await assert.rejects(pHang, (err) => err && err.name === "AbortError");

            // ReadableStream SSE 分块推送
            const streamRes = await mockFetch("/api/sse");
            const reader = streamRes.body.getReader();
            const decoder = new TextDecoder();
            sse.push("event: ping\\ndata: 1\\n\\n");
            const chunk1 = await reader.read();
            assert.strictEqual(chunk1.done, false);
            assert.strictEqual(decoder.decode(chunk1.value), "event: ping\\ndata: 1\\n\\n");
            sse.close();
            const chunkEnd = await reader.read();
            assert.strictEqual(chunkEnd.done, true);
            """,
        )

    def test_env_apis_match_media_clipboard_observers_and_channel_storage(self) -> None:
        """env_apis.js: matchMedia 动态切换、clipboard 读写与权限拒绝、Observers、按 channel 隔离 Storage。"""
        run_esm_vm(
            """
            // 1) matchMedia 动态切换并派发 change 事件
            const mql = env.window.matchMedia("(prefers-color-scheme: dark)");
            assert.strictEqual(mql.matches, false);
            const changes = [];
            mql.addEventListener("change", (ev) => changes.push(ev.matches));
            env.setMatchMedia("(prefers-color-scheme: dark)", true);
            assert.strictEqual(mql.matches, true);
            assert.deepStrictEqual(changes, [true]);

            // 2) navigator.clipboard 读写 + 权限拒绝注入
            await env.window.navigator.clipboard.writeText("copied-secret");
            assert.strictEqual(await env.window.navigator.clipboard.readText(), "copied-secret");
            env.clipboard.setPermissionDenied(true);
            await assert.rejects(
              env.window.navigator.clipboard.writeText("fail"),
              (err) => err && err.name === "NotAllowedError"
            );

            // 3) ResizeObserver & IntersectionObserver 桩
            const target = env.document.createElement("div");
            const resized = [];
            const ro = new env.window.ResizeObserver((entries) => resized.push(entries[0].contentRect.width));
            ro.observe(target);
            ro.trigger(target, { width: 1024, height: 768 });
            assert.deepStrictEqual(resized, [1024]);
            ro.disconnect();

            const intersected = [];
            const io = new env.window.IntersectionObserver((entries) => intersected.push(entries[0].isIntersecting));
            io.observe(target);
            io.trigger(target, true);
            assert.deepStrictEqual(intersected, [true]);
            io.disconnect();

            // 4) 按 channel 隔离 Storage
            const shared = new Map();
            const gem = env.createChannelStorage("gemini", {}, shared);
            const gpt = env.createChannelStorage("chatgpt", {}, shared);
            gem.localStorage.setItem("theme", "dark");
            gpt.localStorage.setItem("theme", "light");
            assert.strictEqual(gem.localStorage.getItem("theme"), "dark");
            assert.strictEqual(gpt.localStorage.getItem("theme"), "light");
            """
        )

    def test_virtual_clock_and_leak_detection(self) -> None:
        """virtual_clock.js: advance(ms) 驱动定时器/rAF/Date.now，且 assertNoLeaks 精准拦截三类泄漏。"""
        run_esm_vm(
            """
            const log = [];
            const t0 = env.sandbox.Date.now();
            env.sandbox.setTimeout(() => log.push(["timeout", env.sandbox.Date.now() - t0]), 100);
            const ivId = env.sandbox.setInterval(() => log.push(["interval", env.sandbox.Date.now() - t0]), 50);
            env.window.requestAnimationFrame(() => log.push(["raf", env.sandbox.Date.now() - t0]));

            await env.clock.advance(120);
            env.sandbox.clearInterval(ivId);
            assert.deepStrictEqual(log, [
              ["raf", 16],
              ["interval", 50],
              ["timeout", 100],
              ["interval", 100],
            ]);
            assert.strictEqual(env.sandbox.Date.now() - t0, 120);

            // 全部清理后 assertNoLeaks 应通过
            env.assertNoLeaks();

            // 1) 未关闭 EventSource 应触发泄漏拦截
            const es = new env.MockEventSource("/admin/events");
            es.open();
            assert.throws(() => env.assertNoLeaks(), /Unclosed EventSource/);
            es.close();

            // 2) 未清理定时器应触发泄漏拦截
            const leakTimer = env.sandbox.setTimeout(() => {}, 500);
            assert.throws(() => env.assertNoLeaks(), /Active setTimeout timers/);
            env.sandbox.clearTimeout(leakTimer);

            // 3) 孤儿全局监听器应触发泄漏拦截
            const onResize = () => {};
            env.window.addEventListener("resize", onResize);
            assert.throws(() => env.assertNoLeaks(), /Orphan window listener "resize"/);
            env.window.removeEventListener("resize", onResize);

            // 清理完再次断言应通过
            env.assertNoLeaks();
            """
        )


if __name__ == "__main__":
    unittest.main()
