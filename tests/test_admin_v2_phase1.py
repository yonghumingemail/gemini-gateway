"""Phase 1 专项验收测试：模块化 admin/ 包、ESM 静态托管、SSE 增量总线与 /admin/v2 骨架。"""
from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

from starlette.applications import Starlette
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import admin  # noqa: E402
from admin import (  # noqa: E402
    ADMIN_HTML_HEADERS,
    ADMIN_ROUTE_POLICIES,
    StateEventBus,
    build_admin_routes,
    make_admin_routes,
    session_token,
    validate_admin_route_policies,
)
from config import GatewayConfig  # noqa: E402


def _make_cfg(td: Path) -> GatewayConfig:
    data_dir = td / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    proj_dir = td / "proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    return GatewayConfig(
        project_root=proj_dir,
        data_dir=data_dir,
        login_password="phase1-secret-password",
        port=8787,
        public_base_url="http://127.0.0.1:8787",
    )


def _make_client(td: Path, *, bus: StateEventBus | None = None) -> tuple[TestClient, GatewayConfig, StateEventBus]:
    cfg = _make_cfg(td)
    ev_bus = bus if bus is not None else StateEventBus(epoch=101)
    routes = make_admin_routes(cfg, cfg.data_dir / "projects.json", event_bus=ev_bus)
    app = Starlette(routes=routes)
    client = TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
    return client, cfg, ev_bus


class TestAdminV2Phase1(unittest.TestCase):
    def test_backward_compatible_exports_and_route_policies(self) -> None:
        self.assertIs(make_admin_routes, build_admin_routes)
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            routes = make_admin_routes(cfg, cfg.data_dir / "projects.json")
            validate_admin_route_policies(routes)
            self.assertIn(("GET", "/admin/v2"), ADMIN_ROUTE_POLICIES)
            self.assertIn(("GET", "/admin/static/{filepath:path}"), ADMIN_ROUTE_POLICIES)
            self.assertTrue((ROOT / "admin" / "__init__.py").is_file())
            self.assertFalse((ROOT / "admin.py").exists(), "原单体 admin.py 应已删除")

    def test_v2_page_auth_and_headers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            client, cfg, _ = _make_client(Path(td))

            # 未登录重定向到 /login
            r_unauth = client.get("/admin/v2", follow_redirects=False)
            self.assertEqual(r_unauth.status_code, 303)

            # 非回环请求被拒绝
            non_loop_client = TestClient(
                client.app,
                base_url="http://127.0.0.1:8787",
                client=("8.8.8.8", 51000),
            )
            r_remote = non_loop_client.get("/admin/v2", follow_redirects=False)
            self.assertEqual(r_remote.status_code, 403)

            # 已登录返回 200 且携带安全响应头与 ESM 入口脚本
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
            r_ok = client.get("/admin/v2")
            self.assertEqual(r_ok.status_code, 200)
            for hk, hv in ADMIN_HTML_HEADERS.items():
                self.assertEqual(r_ok.headers.get(hk), hv)
            self.assertIn('/admin/static/v2/main.js', r_ok.text)
            self.assertIn('type="module"', r_ok.text)

    def test_static_esm_nested_mime_etag_304_and_traversal_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            client, cfg, _ = _make_client(Path(td))
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))

            # 1) 嵌套 ESM 模块返回 text/javascript; charset=utf-8、ETag 与 Cache-Control: no-cache
            r_js = client.get("/admin/static/v2/main.js")
            self.assertEqual(r_js.status_code, 200)
            self.assertEqual(r_js.headers.get("content-type"), "text/javascript; charset=utf-8")
            self.assertEqual(r_js.headers.get("cache-control"), "no-cache")
            self.assertEqual(r_js.headers.get("x-content-type-options"), "nosniff")
            etag = r_js.headers.get("etag")
            self.assertTrue(etag and etag.startswith('"') and etag.endswith('"'))

            # 2) If-None-Match 命中返回 304
            r_304 = client.get("/admin/static/v2/main.js", headers={"If-None-Match": etag})
            self.assertEqual(r_304.status_code, 304)

            # 3) 验证 v2 CSS 与嵌套模块静态资源
            r_css = client.get("/admin/static/v2/styles/tokens.css")
            self.assertEqual(r_css.status_code, 200)
            self.assertEqual(r_css.headers.get("content-type"), "text/css; charset=utf-8")

            # 4) 5 层路径穿越与非法后缀/隐藏文件拦截
            for bad_path in (
                "/admin/static/../server.py",
                "/admin/static/%2e%2e/server.py",
                "/admin/static/v2/../../admin/__init__.py",
                "/admin/static/v2/index.html",
                "/admin/static/.env",
                "/admin/static/v2/.hidden.js",
                "/admin/static/v2\\main.js",
                "/admin/static/v2/main.js%00.png",
                "/admin/static/C:/Windows/win.ini",
            ):
                r_bad = client.get(bad_path)
                self.assertIn(r_bad.status_code, (400, 403, 404), f"路径 {bad_path} 应被拒绝")

    def test_event_bus_epoch_seq_ring_replay_and_resync(self) -> None:
        bus = StateEventBus(epoch=77, ring_capacity=512)
        for i in range(1, 5):
            bus.publish(
                "tasks",
                "upsert",
                {"task_id": f"t_{i}", "state": "running"},
                channel="gemini",
                op="upsert",
            )
        self.assertEqual(bus.current_seq, 4)

        # 缺口在 512 环形缓冲内：精准补推 seq 3, 4
        needs_resync, missed = bus.replay_since("77:2", topics=["tasks"])
        self.assertFalse(needs_resync)
        self.assertEqual([ev["seq"] for ev in missed], [3, 4])
        self.assertEqual(missed[0]["id"], "77:3")
        self.assertEqual(missed[0]["v"], 1)
        self.assertEqual(missed[0]["topic"], "tasks")
        self.assertEqual(missed[0]["op"], "upsert")
        self.assertEqual(missed[0]["data"]["task_id"], "t_3")

        # 跨 epoch 触发 resync
        needs_resync_epoch, missed_epoch = bus.replay_since("76:2")
        self.assertTrue(needs_resync_epoch)
        self.assertEqual(missed_epoch, [])

        # 溢出 512 环形缓冲触发 resync
        for i in range(5, 520):
            bus.publish("projects", "snapshot", {"projects": [], "current_project": f"p_{i}"}, op="snapshot")
        needs_resync_overflow, _ = bus.replay_since("77:2")
        self.assertTrue(needs_resync_overflow)

        # 仍保留最近 512 条
        needs_resync_recent, missed_recent = bus.replay_since("77:517")
        self.assertFalse(needs_resync_recent)
        self.assertEqual([ev["seq"] for ev in missed_recent], [518, 519])

    def test_event_bus_global_logs_250ms_batcher(self) -> None:
        bus = StateEventBus(epoch=88, log_batch_interval_s=0.08)
        sub = bus.subscribe(topics=["global_logs"])
        try:
            bus.publish_global_log(["line 1", "line 2"], channel="gemini")
            bus.publish_global_log(["line 3"], channel="gemini")
            time.sleep(0.18)
            self.assertFalse(sub.queue.empty(), "合批定时器到期后应推送 1 条合并事件")
            ev = sub.queue.get_nowait()
            self.assertEqual(ev["topic"], "global_logs")
            self.assertEqual(ev["op"], "append")
            self.assertEqual(ev["data"]["lines"], ["line 1", "line 2", "line 3"])
            self.assertTrue(sub.queue.empty(), "多行日志应合批为单条事件")
        finally:
            bus.unsubscribe(sub)
            bus.close()

    def test_sse_endpoint_last_event_id_replay_and_resync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bus = StateEventBus(epoch=500, ring_capacity=512)
            bus.publish("tasks", "upsert", {"task_id": "t_1", "state": "running"}, op="upsert")
            bus.publish("tasks", "upsert", {"task_id": "t_2", "state": "succeeded"}, op="upsert")
            client, cfg, _ = _make_client(Path(td), bus=bus)
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
            headers = {"X-Gateway-CSRF": "1"}

            # 携带同 epoch Last-Event-ID=500:1，断线重连精准补推 500:2 后关闭总线结束流
            bus.publish("tasks", "upsert", {"task_id": "t_3", "state": "running"}, op="upsert")
            bus.close()
            r_replay = client.get(
                "/admin/events?topics=tasks",
                headers={**headers, "Last-Event-ID": "500:1"},
            )
            self.assertEqual(r_replay.status_code, 200)
            self.assertIn("id: 500:2", r_replay.text)
            self.assertIn("id: 500:3", r_replay.text)
            self.assertNotIn("event: resync", r_replay.text)

            # 跨 epoch 重连触发 resync + snapshot
            bus2 = StateEventBus(epoch=501, ring_capacity=512)
            client2, cfg2, _ = _make_client(Path(td), bus=bus2)
            client2.cookies.set(cfg2.session_cookie, session_token(cfg2.login_password))
            bus2.close()
            r_resync = client2.get(
                "/admin/events?topics=tasks",
                headers={**headers, "Last-Event-ID": "500:1"},
            )
            self.assertEqual(r_resync.status_code, 200)
            self.assertIn("event: resync", r_resync.text)
            self.assertIn("event: snapshot", r_resync.text)
            # 确认 resync data 是合法 JSON
            for line in r_resync.text.splitlines():
                if line.startswith("data: "):
                    parsed = json.loads(line[6:])
                    self.assertIsInstance(parsed, dict)
                    break


if __name__ == "__main__":
    unittest.main()
