"""Phase 4 端到端切流验收测试：/admin 正式切流至 v2 与全量工作台装配。"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from starlette.applications import Starlette
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from admin import (  # noqa: E402
    ADMIN_HTML_HEADERS,
    StateEventBus,
    make_admin_routes,
    session_token,
)
from config import GatewayConfig  # noqa: E402
from tests.helpers.node_vm_harness import (  # noqa: E402
    ADMIN_STATIC_DIR,
    load_admin_api_contracts,
    run_esm_vm,
)

V2_DIR = ADMIN_STATIC_DIR / "v2"


def _make_cfg(td: Path) -> GatewayConfig:
    data_dir = td / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    proj_dir = td / "proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    return GatewayConfig(
        project_root=proj_dir,
        data_dir=data_dir,
        login_password="phase4-secret-password",
        port=8787,
        public_base_url="http://127.0.0.1:8787",
    )


class TestAdminV2Phase4Cutover(unittest.TestCase):
    def test_admin_root_cutover_to_v2_with_security_guards(self) -> None:
        """GET /admin 返回 v2 SPA（200 + gw-v2-root + v2/main.js + ADMIN_HTML_HEADERS），未登录/非回环严格拦截。"""
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            routes = make_admin_routes(cfg, cfg.data_dir / "projects.json", event_bus=StateEventBus(epoch=401))
            app = Starlette(routes=routes)

            loop_client = TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
            remote_client = TestClient(app, base_url="http://127.0.0.1:8787", client=("203.0.113.5", 51000))

            # 未登录访问 /admin 跳转登录页
            r_unauth = loop_client.get("/admin", follow_redirects=False)
            self.assertEqual(r_unauth.status_code, 303)

            # 非回环客户端访问 /admin 返回 403
            remote_client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
            r_remote = remote_client.get("/admin", follow_redirects=False)
            self.assertEqual(r_remote.status_code, 403)

            # 已登录访问 /admin 返回 v2 SPA 入口、3 个 feature 样式与安全响应头
            loop_client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
            r_ok = loop_client.get("/admin")
            self.assertEqual(r_ok.status_code, 200)
            for hk, hv in ADMIN_HTML_HEADERS.items():
                self.assertEqual(r_ok.headers.get(hk), hv)
            self.assertIn('id="gw-v2-root"', r_ok.text)
            self.assertIn('/admin/static/v2/main.js', r_ok.text)
            for feat in ("tasks", "monitor", "settings"):
                self.assertIn(f'/admin/static/v2/features/{feat}/styles.css', r_ok.text)

            # GET /admin/v2 同源保留
            r_v2 = loop_client.get("/admin/v2")
            self.assertEqual(r_v2.status_code, 200)
            self.assertEqual(r_v2.text, r_ok.text)

            # 非法 ?channel= 参数仍返回 400
            r_bad_ch = loop_client.get("/admin?channel=invalid_channel_xyz")
            self.assertEqual(r_bad_ch.status_code, 400)

    def test_v2_full_assembly_three_views_real_actions_and_zero_leaks(self) -> None:
        """ESM Node VM: mountApp 默认装配 3 大工作台、顶栏与 Palette 调用真实 /admin/api/action、destroy 零泄漏。"""
        contracts = load_admin_api_contracts()
        live_sample = contracts["endpoints"]["/admin/live_state"]["sample"]
        live_json = json.dumps(live_sample)

        run_esm_vm(
            f"""
            import {{ mountApp }} from "./main.js";
            const env = globalThis.__ESM_ENV__;
            const assert = globalThis.__ESM_ASSERT__;

            const root = env.document.createElement("div");
            root.id = "gw-v2-root";
            env.body.appendChild(root);

            const app = mountApp(root, {{ autoStart: false }});
            await env.flushMicrotasks();

            // 1. 初始默认视图应为总览与设置工作台（直接展示项目与权限）
            assert.strictEqual(app.shell.getActiveRoute(), "settings");
            assert.strictEqual(env.queryByTestId("placeholder-view-settings"), null);
            assert.ok(env.getByTestId("settings-tab-projects"));

            // 2. 依次切换到 Tasks / Monitor / Settings，并验证真实工作台元素渲染（无目录浏览入口）
            assert.strictEqual(env.queryByTestId("nav-browse"), null);
            await env.getByTestId("nav-tasks").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(app.shell.getActiveRoute(), "tasks");
            assert.strictEqual(env.queryByTestId("placeholder-view-tasks"), null);

            await env.getByTestId("nav-monitor").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(app.shell.getActiveRoute(), "monitor");
            assert.ok(env.getByTestId("kpi-running"));

            await env.getByTestId("nav-settings").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(app.shell.getActiveRoute(), "settings");
            assert.ok(env.getByTestId("settings-tab-projects"));

            // 3. 切回 Tasks 验证可重复挂载
            await env.getByTestId("nav-tasks").trigger("click");
            await env.flushMicrotasks();
            assert.strictEqual(app.shell.getActiveRoute(), "tasks");

            // 4. 注入 live_state 并验证顶栏开关调用真实 /admin/api/action
            app.store._applyEnvelope({{
              v: 1,
              channel: "gemini",
              epoch: 1,
              seq: 1,
              ts: 1765000000,
              topic: "live_state",
              op: "snapshot",
              data: {live_json},
            }});

            await env.getByTestId("toggle-allow-write").trigger("click");
            await env.getByTestId("toggle-exec-armed").trigger("click");
            await env.flushMicrotasks();

            const actionCalls = env.fetchCalls.filter((c) => String(c.url) === "/admin/api/action");
            const actionBodies = actionCalls.map((c) => JSON.parse(c.options.body));
            const allowed = {json.dumps(contracts["v2_planned_endpoints"]["POST /admin/api/action"]["allowed_ops"])};
            assert.ok(actionBodies.every(b => allowed.includes(b.op)));
            assert.ok(actionBodies.some((b) => b.op === "toggle_write" && b.enabled === false && b.channel === "gemini"));
            assert.ok(actionBodies.some((b) => b.op === "exec_disarm" && b.channel === "gemini"));

            // 5. Command Palette 切换项目调用真实 /admin/api/action (op: switch)
            await env.document.trigger("keydown", {{ key: "k", ctrlKey: true }});
            const paletteInput = env.getByTestId("palette-input");
            paletteInput.value = "demo-app";
            await paletteInput.trigger("input");
            await paletteInput.trigger("keydown", {{ key: "Enter" }});
            await env.flushMicrotasks();

            const switchBodies = env.fetchCalls
              .filter((c) => String(c.url) === "/admin/api/action")
              .map((c) => JSON.parse(c.options.body));
            assert.ok(switchBodies.some((b) => b.op === "switch" && b.name === "demo-app"));

            app.destroy();
            env.assertNoLeaks();
            """,
            base_dir=V2_DIR,
            test_as_module=True,
            env_options={
                "fetchRoutes": {
                    "/admin/api/tasks": {"status": 200, "body": {"ok": True, "tasks": [], "has_more": False}},
                    "/admin/api/tasks/presets": {"status": 200, "body": {"ok": True, "agent_presets": {}, "projects": [], "verify_profiles": {}}},
                    "/admin/api/monitor/processes": {"status": 200, "body": {"ok": True, "processes": [], "summary": {"running": 0, "anomaly": 0}, "has_more": False}},
                    "/admin/api/logs": {"status": 200, "body": {"ok": True, "lines": [], "next_cursor": 0}},
                    "/admin/api/verify_profiles": {"status": 200, "body": {"ok": True, "profiles": {}}},
                    "/admin/api/cli_presets/models": {"status": 200, "body": {"ok": True, "models": []}},
                    "/admin/api/oauth/clients": {"status": 200, "body": {"ok": True, "clients": []}},
                    "/admin/api/action": {"status": 200, "body": {"ok": True, "allow_write": False, "exec_armed": False, "snapshot": live_sample}},
                }
            },
        )


if __name__ == "__main__":
    unittest.main()
