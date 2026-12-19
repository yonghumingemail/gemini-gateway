"""Track 1: admin.py 声明式路由安全策略表与 Fail-Closed 外层门禁回归测试。"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

import admin
from config import GatewayConfig


def _make_test_app(tmp_dir: Path) -> tuple[Starlette, list[Route], GatewayConfig]:
    cfg = GatewayConfig(
        project_root=tmp_dir,
        port=8787,
    )
    projects_path = tmp_dir / "projects.json"
    projects_path.write_text('{"projects": {}, "default": ""}', encoding="utf-8")
    routes = admin.build_admin_routes(cfg, projects_path)
    return Starlette(routes=routes), routes, cfg


class TestAdminRouteGuards(unittest.TestCase):
    def test_all_registered_routes_classified_and_bidirectional(self):
        with tempfile.TemporaryDirectory() as td:
            _, routes, _ = _make_test_app(Path(td))
            admin.validate_admin_route_policies(routes)
            self.assertEqual(len(routes), len(admin.ADMIN_ROUTE_POLICIES))
            path = "/admin/api/web_fs_access"
            self.assertNotIn(("POST", path), admin.ADMIN_ROUTE_POLICIES)
            preview = admin.resolve_admin_route_policy("GET", path)
            self.assertEqual((preview.auth, preview.category), ("cockpit_api", "read_only"))
            self.assertFalse(preview.allow_extension)
            migration = admin.resolve_admin_route_policy("POST", path + "/migrate")
            self.assertEqual(migration.auth, "cockpit_api")
            self.assertTrue(migration.require_origin)
            self.assertFalse(migration.allow_extension)
            # 写方法不得为 public，并且都要求同源。
            write_methods = ("POST", "PUT", "PATCH", "DELETE")
            for (method, path), policy in admin.ADMIN_ROUTE_POLICIES.items():
                self.assertIn(policy.auth, ("public", "admin_html", "cockpit_api"))
                self.assertIn(
                    policy.category,
                    ("public", "read_only", "state_control", "write_disk", "exec_gated", "lifecycle"),
                )
                if method in write_methods:
                    self.assertNotEqual(policy.auth, "public", f"{method} {path} must not be public")
                if method in write_methods or policy.category not in ("public", "read_only"):
                    self.assertTrue(
                        policy.require_origin,
                        f"{method} {path} ({policy.category}) must require Origin / same-origin",
                    )

    def test_fail_closed_on_unclassified_invalid_auth_multi_method_and_stale(self):
        with self.assertRaises(RuntimeError) as ctx:
            admin.resolve_admin_route_policy("POST", "/admin/api/unregistered_new_route")
        self.assertIn("Unclassified admin route", str(ctx.exception))

        bad_policies = {("POST", "/admin/api/bad"): admin.AdminRoutePolicy("typo_auth", True, "write_disk")}
        with self.assertRaises(RuntimeError) as bad_auth_ctx:
            admin.resolve_admin_route_policy("POST", "/admin/api/bad", policies=bad_policies)
        self.assertIn("Invalid admin route auth policy", str(bad_auth_ctx.exception))

        with self.assertRaises(RuntimeError) as multi_ctx:
            admin.validate_admin_route_methods("/admin/api/dual", ["GET", "POST"])
        self.assertIn("exactly one HTTP method", str(multi_ctx.exception))

        async def _dummy(_req):
            return PlainTextResponse("ok")

        extra_route = Route("/admin/api/rogue", _dummy, methods=["POST"])
        with tempfile.TemporaryDirectory() as td:
            _, routes, _ = _make_test_app(Path(td))
            with self.assertRaises(RuntimeError) as missing_ctx:
                admin.validate_admin_route_policies([*routes, extra_route])
            self.assertIn("Unclassified admin routes", str(missing_ctx.exception))

            with self.assertRaises(RuntimeError) as stale_ctx:
                admin.validate_admin_route_policies(routes[:-1])
            self.assertIn("Stale admin route policies", str(stale_ctx.exception))

    def test_review_status_filter_applies_before_limit_across_channels(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.object(admin, "is_authorized", return_value=True):
            from agent_dispatch import AgentDispatcher

            root = Path(td)
            _, _, cfg = _make_test_app(root)
            dispatcher = AgentDispatcher(cfg)
            for i in range(505):
                dispatcher._mem_by_task_id[str(i)] = {
                    "task_id": str(i), "created_at": i, "state": "succeeded",
                    "channel": "chatgpt" if i == 1 else "gemini",
                    "review_status": "pending_review" if i < 2 else "reviewed",
                    "review_bundle_json": '{"large":true}',
                }
            routes = admin.build_admin_routes(cfg, root / "projects.json", agent_dispatcher=dispatcher)
            with TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787",
                            client=("127.0.0.1", 50000), headers={"X-Gateway-CSRF": "1"}) as client:
                url = "/admin/api/tasks?include_bundle=0&limit=50"
                bad = client.get(url + "&review_status=nope")
                self.assertEqual((bad.status_code, bad.json()["code"]), (400, "INVALID_ARGUMENT"))
                for channel, expected in [("all", ["1", "0"]), ("gemini", ["0"])]:
                    result = client.get(url + f"&channel={channel}&review_status=pending_review")
                    self.assertEqual(result.status_code, 200)
                    self.assertEqual([t["task_id"] for t in result.json()["tasks"]], expected)
                detail = client.get("/admin/api/tasks/0?channel=gemini&include_bundle=0").json()["task"]
                self.assertEqual(detail["review_status"], "pending_review")
                self.assertFalse(detail.get("review_bundle"))
                self.assertEqual(dispatcher._mem_by_task_id["0"]["review_bundle_json"], '{"large":true}')

    def test_review_route_requires_origin_and_handles_cas_outcomes(self):
        policy = admin.resolve_admin_route_policy("POST", "/admin/api/tasks/{task_id:str}/review")
        self.assertEqual((policy.auth, policy.require_origin), ("cockpit_api", True))
        with tempfile.TemporaryDirectory() as td, mock.patch.object(admin, "is_authorized", return_value=True):
            root = Path(td)
            app, _, cfg = _make_test_app(root)
            base = "http://127.0.0.1:8787"
            headers = {"X-Gateway-CSRF": "1", "Origin": base}
            url = "/admin/api/tasks/task_a/review"
            with TestClient(app, base_url=base, client=("127.0.0.1", 50000)) as client:
                self.assertEqual(client.post(url, headers={"X-Gateway-CSRF": "1"}).status_code, 403)
                self.assertEqual(client.post(url, headers=headers).status_code, 503)

            dispatcher = mock.Mock(spec=["transition_task_review", "get_task_by_request_id", "_load_task"])
            routes = admin.build_admin_routes(cfg, root / "projects.json", agent_dispatcher=dispatcher)
            body = {"client_request_id": "original", "expected_rev": 7}
            row = {"client_request_id": "original", "task_id": "task_a", "revision": 7,
                   "review_status": "pending_review", "baseline_status": "ok"}
            reviewed = {**row, "revision": 8, "review_status": "reviewed", "baseline_status": "stale"}
            dispatcher._load_task.return_value = {**row, "client_request_id": "newer"}
            with TestClient(Starlette(routes=routes), base_url=base, client=("127.0.0.1", 50000)) as client:
                bad = client.post("/admin/api/tasks/bad..id/review", headers=headers, json=body)
                self.assertEqual((bad.status_code, bad.json()["code"]), (400, "INVALID_ARGUMENT"))
                self.assertEqual(client.post(url, headers=headers).status_code, 400)
                for invalid in [{}, [], {**body, "expected_rev": True}, {**body, "expected_rev": 0},
                                {**body, "client_request_id": ""}]:
                    self.assertEqual(client.post(url, headers=headers, json=invalid).status_code, 400)
                for current, status, code in [
                    (None, 404, "TASK_NOT_FOUND"),
                    ({**row, "task_id": "other"}, 404, "TASK_NOT_FOUND"),
                    ({**row, "revision": 8}, 409, "TASK_REVISION_CONFLICT"),
                    ({**row, "review_status": "none"}, 400, "INVALID_REVIEW_STATE"),
                ]:
                    with self.subTest(current=current):
                        dispatcher.get_task_by_request_id.return_value = current
                        response = client.post(url, headers=headers, json=body)
                        self.assertEqual((response.status_code, response.json()["code"]), (status, code))
                dispatcher.transition_task_review.assert_not_called()
                dispatcher.transition_task_review.return_value = True
                dispatcher.get_task_by_request_id.side_effect = [row, reviewed]
                response = client.post(url, headers=headers, json=body)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json(), {
                    "ok": True, "task_id": "task_a", "review_status": "reviewed", "changed": True,
                    "client_request_id": "original", "revision": 8, "baseline_status": "stale",
                })
                dispatcher.transition_task_review.assert_called_once_with(
                    "task_a", "reviewed", expected_status="pending_review",
                    client_request_id="original", expected_rev=7,
                )
                dispatcher._load_task.assert_not_called()
                dispatcher.get_task_by_request_id.side_effect = None
                dispatcher.get_task_by_request_id.return_value = reviewed
                self.assertEqual(client.post(url, headers=headers, json=body).status_code, 409)
                no_change = client.post(url, headers=headers, json={**body, "expected_rev": 8})
                self.assertFalse(no_change.json()["changed"])
                dispatcher.transition_task_review.return_value = False
                for latest, status in [(reviewed, 409), (row, 503)]:
                    dispatcher.get_task_by_request_id.side_effect = [row, latest]
                    self.assertEqual(client.post(url, headers=headers, json=body).status_code, status)
                for endpoint in ("workflow", "log"):
                    wrong = client.get(f"/admin/api/tasks/task_a/{endpoint}?client_request_id=original", headers=headers)
                    self.assertEqual((wrong.status_code, wrong.json()["code"]), (409, "TASK_IDENTITY_CONFLICT"))
                # A matching identity reaches the old dispatcher's normal workflow-unavailable fallback.
                valid = client.get("/admin/api/tasks/task_a/workflow?client_request_id=newer", headers=headers)
                self.assertEqual(valid.status_code, 501)
                dispatcher.get_task_by_request_id.side_effect = None
                dispatcher.get_task_by_request_id.return_value = {**row, "task_id": "other"}
                mismatch = client.get("/admin/api/tasks/task_a/diff?client_request_id=original", headers=headers)
                self.assertEqual(mismatch.status_code, 404)
                dispatcher._load_task.return_value = None
                missing = client.get("/admin/api/tasks/task_a/diff", headers=headers)
                self.assertEqual(missing.status_code, 404)

    def test_dispatch_conflicts_are_http_409(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.object(admin, "is_authorized", return_value=True):
            root = Path(td)
            cfg = GatewayConfig(project_root=root, port=8787, enable_dispatch=True, allow_write=True)
            projects = root / "projects.json"
            projects.write_text('{"projects": {}, "default": ""}', encoding="utf-8")
            dispatcher = mock.Mock(spec=["dispatch_task"])
            routes = admin.build_admin_routes(cfg, projects, agent_dispatcher=dispatcher)
            base = "http://127.0.0.1:8787"
            with TestClient(Starlette(routes=routes), base_url=base, client=("127.0.0.1", 50000)) as client, \
                    mock.patch.object(GatewayConfig, "is_exec_armed", return_value=True):
                for code in ("IDEMPOTENCY_CONFLICT", "TASK_REVISION_CONFLICT"):
                    dispatcher.dispatch_task.return_value = {"ok": False, "code": code, "http_status": 409}
                    result = client.post("/admin/api/tasks", json={"project": root.name},
                                         headers={"X-Gateway-CSRF": "1", "Origin": base})
                    self.assertEqual((result.status_code, result.json()["code"]), (409, code))

    def test_declarative_outer_guards_block_unauthenticated_and_enforce_origin(self):
        with tempfile.TemporaryDirectory() as td:
            app, _, _ = _make_test_app(Path(td))
            client = TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))

            # public 路由：/favicon.ico 直接放行
            r_fav = client.get("/favicon.ico")
            self.assertEqual(r_fav.status_code, 200)

            # admin_html 路由：未登录重定向到 /login（不跟随重定向）
            r_html = client.get("/admin", follow_redirects=False)
            self.assertEqual(r_html.status_code, 303)

            # cockpit_api 路由：未登录返回 401 SESSION_EXPIRED
            r_api = client.get("/admin/live_state")
            self.assertEqual(r_api.status_code, 401)
            self.assertEqual(r_api.json().get("code"), "SESSION_EXPIRED")

            # 已鉴权请求：require_origin=True 路由拒绝缺失/非法 Origin
            with mock.patch.object(admin, "is_authorized", return_value=True):
                r_no_origin = client.post(
                    "/admin/api/action",
                    headers={"X-Gateway-CSRF": "1"},
                    json={"op": "noop"},
                )
                self.assertEqual(r_no_origin.status_code, 403)
                self.assertEqual(r_no_origin.json().get("code"), "ORIGIN_HEADER_MISSING")

                r_bad_origin = client.post(
                    "/admin/api/action",
                    headers={"X-Gateway-CSRF": "1", "Origin": "https://evil.example"},
                    json={"op": "noop"},
                )
                self.assertEqual(r_bad_origin.status_code, 403)
                self.assertEqual(r_bad_origin.json().get("code"), "ORIGIN_NOT_ALLOWED")


if __name__ == "__main__":
    unittest.main()
