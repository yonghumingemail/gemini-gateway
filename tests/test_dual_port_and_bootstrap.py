"""v1.3 双入口、首次交接及管理员会话契约。只使用临时状态和进程内 ASGI。"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from starlette.applications import Starlette
from starlette.testclient import TestClient

import config
import main_v3
from admin.bootstrap import BootstrapState
from admin.policies import ADMIN_ROUTE_POLICIES
from gateway_host import AUTH_MAX_BODY_BYTES, build_v3_host_app


class TestDualPortConfig(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = self.base / "state"
        self.project = self.base / "proj"
        self.project.mkdir()
        self.enterContext(mock.patch.object(os, "environ", {
            "GW_STATE_DIR": str(self.state), "GATEWAY_LOGIN_PASSWORD": "fixture-only-password",
            "HOME": str(self.base / "home"), "USERPROFILE": str(self.base / "home"),
        }))
        self.enterContext(mock.patch.object(config, "load_local_config", return_value={}))
        self.enterContext(mock.patch.object(main_v3, "load_local_config", return_value={}))

    def load(self, *args, origin="https://node.example"):
        return main_v3.load_v3_configs([
            "--project-dir", str(self.project), "--public-base-url", origin, *args,
        ])

    def test_new_install_state_layout_and_permissions(self):
        a, b = self.load(origin="https://node.example/")
        self.assertEqual((a.public_base_url, b.public_base_url), ("https://node.example", "https://node.example/gpt"))
        self.assertEqual((a.data_dir, b.data_dir), (self.state / "data", self.state / "data-gpt"))
        for cfg in (a, b):
            self.assertEqual((cfg.port, cfg.admin_port), (8787, 8788))
            self.assertEqual(cfg.projects_file, self.state / "projects.json")
            self.assertIsNone(cfg.bootstrap_ticket_file)
            self.assertIs(cfg.allow_write, False)
            self.assertIs(cfg.allow_self_dispatch, False)

    def test_explicit_paths_and_ports_are_honored_without_issuing_ticket_on_parse(self):
        data_a, data_b = self.base / "a", self.base / "b"
        projects, ticket = self.state / "custom.json", self.state / "ticket.json"
        a, b = self.load("--port", "19001", "--admin-port", "19002",
                         "--data-dir", str(data_a), "--data-dir-b", str(data_b),
                         "--projects-file", str(projects), "--bootstrap-ticket-file", str(ticket))
        self.assertEqual((a.data_dir, b.data_dir), (data_a, data_b))
        self.assertEqual(a.bootstrap_ticket_file, ticket)
        self.assertFalse(ticket.exists())
        for cfg in (a, b):
            self.assertEqual((cfg.port, cfg.admin_port), (19001, 19002))
            self.assertEqual(cfg.projects_file, projects)

    def test_root_origin_and_distinct_ports_required(self):
        for origin in ("https://node.example/gpt", "https://node.example/other"):
            with self.subTest(origin=origin), self.assertRaises((SystemExit, ValueError)):
                self.load(origin=origin)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.load("--port", "8788", "--admin-port", "8788")

    def test_no_project_uses_only_safe_roots_and_preserves_manifest(self):
        args = ["--public-base-url", "https://node.example"]
        with mock.patch("admin.projects_store._GATEWAY_ROOT", Path.cwd()):
            for cfg in main_v3.load_v3_configs(args):
                self.assertIsNone(cfg.project_root)
            path = self.state / "projects.json"
            manifest = {"projects": {"old": str(self.state)}, "default": "old", "active": "old"}
            path.write_text(json.dumps(manifest), encoding="utf-8")
            for cfg in main_v3.load_v3_configs(args):
                self.assertIsNone(cfg.project_root)
            manifest["projects"]["valid"] = str(self.project)
            manifest["default"] = str(self.project)
            path.write_text(json.dumps(manifest), encoding="utf-8")
            for cfg in main_v3.load_v3_configs(args):
                self.assertEqual(cfg.project_root, self.project)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), manifest)

    def test_invalid_default_warns_and_uses_registration_order_or_no_project(self):
        self.state.mkdir()
        later = self.base / "later"
        later.mkdir()
        path = self.state / "projects.json"
        args = ["--public-base-url", "https://node.example"]
        for invalid in (self.state, self.base / "gone"):
            data = {"default": str(invalid), "active": "last",
                    "projects": {"bad": str(self.state), "first": str(self.project), "last": str(later)}}
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertLogs("main_v3", level="WARNING") as log:
                a, b = main_v3.load_v3_configs(args)
            self.assertEqual((a.project_root, b.project_root), (self.project, self.project))
            self.assertIn("default", str(log.output))
            self.assertEqual(json.loads(path.read_text()), data)
        path.write_text(json.dumps({"default": str(self.state), "projects": {"bad": str(self.state)}}))
        with self.assertLogs("main_v3", level="WARNING") as log:
            for cfg in main_v3.load_v3_configs(args):
                self.assertIsNone(cfg.project_root)
        self.assertIn("/admin", str(log.output))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main_v3.load_v3_configs(args + ["--project-dir", str(self.state)])

    def test_project_root_cannot_contain_external_manifest_or_ticket(self):
        for option in ("--projects-file", "--bootstrap-ticket-file"):
            with self.subTest(option=option), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(option, str(self.project / "private.json"))
            a, b = self.load(option, str(self.base / "private.json"))
            self.assertEqual((a.project_root, b.project_root), (self.project, self.project))

    def test_explicit_project_must_not_cover_gateway_or_state(self):
        self.state.mkdir()
        gateway = self.base / "gateway"
        (gateway / ".venv").mkdir(parents=True)
        with mock.patch("admin.projects_store._GATEWAY_ROOT", gateway):
            for path in (self.state, self.base, gateway, gateway / ".venv"):
                with self.subTest(path=path), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    self.project = path
                    self.load()


class TestProjectHistory(unittest.IsolatedAsyncioTestCase):
    async def test_direct_verification_uses_registered_alias_not_request_casing(self):
        from admin.web_fs_access import WebFsAccess, WebFsGrant

        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        parent = base / "sample"
        child = parent / "child"
        child.mkdir(parents=True)
        projects = base / "projects.json"
        projects.write_text(json.dumps({"projects": {"Sample": str(parent), "Sub": str(child)}}),
                            encoding="utf-8")
        cfg = config.GatewayConfig(project_root=None, data_dir=base / "state", allow_write=True,
                                   writable_projects=frozenset({"Sample"}))
        db = SimpleNamespace(get_meta=lambda key: None, claim_meta_once=mock.Mock())
        policy = WebFsAccess("gemini", db, None, cfg, projects)
        grant = WebFsGrant("gemini", "fixture", "", (parent,))
        with mock.patch.object(policy, "_current", return_value=grant):
            self.assertTrue(await policy.can_write(grant, "sAmPlE", parent, direct_only=True))
            self.assertTrue(await policy.can_write(grant, "sub", child))
            self.assertFalse(await policy.can_write(grant, "sub", child, direct_only=True))

    async def test_stale_protected_aliases_are_not_project_grants(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        safe, state = base / "sample", base / "state"
        safe.mkdir()
        for name in ("a", "b"):
            (state / name).mkdir(parents=True)
        (safe / "sample.txt").write_text("fixture", encoding="utf-8")
        path = base / "projects.json"
        manifest = {"projects": {"Safe": str(safe), "Blocked": str(state / "b"), "Parent": str(base)}}
        path.write_text(json.dumps(manifest), encoding="utf-8")

        def channel(name, suffix):
            return config.GatewayConfig(
                public_base_url="https://node.example" + suffix, project_root=None,
                data_dir=state / name, login_password="fixture", allow_write=True,
                writable_projects=frozenset(manifest["projects"]),
            )

        host = build_v3_host_app(channel("a", ""), channel("b", "/gpt"), projects_file=path)
        self.addCleanup(host.state.close_v3_resources)
        for app in (host.state.app_a, host.state.app_b):
            async def call(name, **values):
                result = await app.state.mcp.call_tool(name, values)
                return result[1] if isinstance(result, tuple) else json.loads(result[0].text)

            listed = await call("list_projects")
            self.assertEqual(listed["current_root"], "")
            self.assertEqual([item["name"] for item in listed["projects"]], ["Safe"])
            self.assertTrue((await call("read_file", project="safe", rel_path="sample.txt"))["ok"])
            with mock.patch("server.fs_tools.read_file") as read, mock.patch("server.fs_tools.write_file") as write:
                for project in ("", "Blocked", "parent"):
                    self.assertFalse((await call("read_file", project=project, rel_path="sample.txt"))["ok"])
                    self.assertFalse((await call("write_file", project=project, rel_path="out.txt", content="test"))["ok"])
                read.assert_not_called()
                write.assert_not_called()
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), manifest)


class TestGatewayReady(unittest.TestCase):
    def test_startup_keeps_native_gate_before_listener_creation(self):
        with (
            mock.patch.object(main_v3, "startup_native_status", side_effect=RuntimeError("native unavailable")),
            mock.patch.object(main_v3, "build_v3_host_app") as build,
        ):
            with self.assertRaisesRegex(RuntimeError, "native unavailable"):
                main_v3.main([])
            build.assert_not_called()

    def test_ticket_only_after_both_listeners_and_only_when_requested(self):
        for requested, busy in ((True, False), (False, False), (True, True)):
            with self.subTest(requested=requested, busy=busy), tempfile.TemporaryDirectory() as td:
                path = Path(td) / "ticket.json"
                cfg = config.GatewayConfig(admin_port=19002, data_dir=Path(td), bootstrap_ticket_file=path if requested else None)
                host = Starlette()
                admin = host.state.admin_app = Starlette()
                admin.state.bootstrap = BootstrapState(cfg.admin_port)
                server = mock.Mock(servers=[], should_exit=False)
                listener = object()

                async def ready():
                    self.assertFalse(path.exists())
                    loop = asyncio.get_running_loop()
                    with mock.patch.object(loop, "create_server", return_value=listener) as bind:
                        if busy:
                            bind.side_effect = OSError("admin port busy")
                        await server.config.callback_notify()
                        self.assertEqual(bind.await_args.kwargs["host"], "127.0.0.1")
                        self.assertEqual(bind.await_args.kwargs["port"], cfg.admin_port)
                        if not requested:
                            # 已经由 CLI 拉起的同一个实例也要允许受保护目录内的本机交接。
                            native = cfg.data_dir / "native-admin.ticket"
                            self.assertFalse(native.exists())
                            native.with_suffix(".request").touch()
                            await server.config.callback_notify()
                            payload = json.loads(native.read_text())
                            self.assertTrue(admin.state.bootstrap.redeem(payload["ticket"]))
                            self.assertIsNone(admin.state.bootstrap.redeem(payload["ticket"]))

                server.run.side_effect = lambda: asyncio.run(ready())
                with mock.patch.object(main_v3.uvicorn, "Config", wraps=main_v3.uvicorn.Config) as make_config:
                    if busy:
                        with self.assertRaisesRegex(OSError, "admin port busy"):
                            main_v3._run_gateway(server, host, cfg)
                        self.assertTrue(server.should_exit)
                        self.assertFalse(server.servers)
                    else:
                        main_v3._run_gateway(server, host, cfg)
                        self.assertEqual(server.servers, [listener])
                    self.assertIs(make_config.call_args.args[0], admin)
                    self.assertIs(make_config.call_args.kwargs["proxy_headers"], False)
                self.assertEqual(path.exists(), requested and not busy)


class TestOneTimeTicket(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "ticket.json"
        self.state = BootstrapState(19002)

    def issue(self):
        self.state.issue_ticket_file(self.path)
        return json.loads(self.path.read_text(encoding="utf-8"))

    def test_atomic_handoff_and_single_winner(self):
        with mock.patch("os.replace", wraps=os.replace) as replace:
            payload = self.issue()
        replace.assert_called_once()
        self.assertEqual(Path(replace.call_args.args[1]), self.path)
        self.assertEqual(set(payload), {"ticket", "expires_at", "url"})
        ticket = payload["ticket"]
        self.assertEqual(len(base64.urlsafe_b64decode(ticket + "==")), 32)
        self.assertEqual(payload["url"], f"http://127.0.0.1:19002/bootstrap#{ticket}")
        barrier = threading.Barrier(8, timeout=5)

        def exchange(_):
            barrier.wait()
            return self.state.redeem(ticket)

        with ThreadPoolExecutor(max_workers=8) as workers:
            results = list(workers.map(exchange, range(8)))
        winners = [session for session in results if session is not None]
        self.assertEqual(len(winners), 1)
        self.assertTrue(self.state.is_valid_session(winners[0]))
        self.assertIsNone(self.state.redeem(ticket))

    def test_monotonic_expiry_and_boot_generation(self):
        with mock.patch("admin.bootstrap.time") as clock:
            clock.time.return_value = 1_000_000
            clock.monotonic.return_value = 10.0
            payload = self.issue()
            self.assertEqual(payload["expires_at"], 1_000_180)
            clock.time.return_value = 0
            clock.monotonic.return_value = 190.0
            self.assertIsNone(self.state.redeem(payload["ticket"]))
            fresh = self.issue()["ticket"]
            clock.time.return_value = 2_000_000
            clock.monotonic.return_value += 179.99
            session = self.state.redeem(fresh)
            self.assertTrue(self.state.is_valid_session(session))
            # 管理会话随进程存活，不因时间推移自动过期，仅在重启（boot_generation 变更）后失效
            clock.monotonic.return_value += 86_400
            self.assertTrue(self.state.is_valid_session(session))
            old_ticket = self.issue()["ticket"]
            self.state.boot_generation = "new-generation"
            self.assertIsNone(self.state.redeem(old_ticket))
            self.assertFalse(self.state.is_valid_session(session))

    def test_sessions_persist_across_restart_hashed_and_invalidate_on_password_change(self):
        store = Path(self.enterContext(tempfile.TemporaryDirectory())) / "admin_sessions.json"
        fp1 = config.session_token("password-one")
        fp2 = config.session_token("password-two")
        first = BootstrapState(19002, store_path=store, password_fingerprint=fp1)
        session = first.new_session()
        self.assertTrue(first.is_valid_session(session))
        raw_disk = store.read_text(encoding="utf-8")
        # 磁盘只落盘会话哈希，不得包含原始 session token 明文
        self.assertNotIn(session, raw_disk)

        # 模拟网关重启（新 BootstrapState / 新 boot_generation，同一口令指纹）
        restarted = BootstrapState(19002, store_path=store, password_fingerprint=fp1)
        self.assertNotEqual(restarted.boot_generation, first.boot_generation)
        self.assertTrue(restarted.is_valid_session(session))

        # 修改登录口令后重启，旧管理会话必须立即失效
        changed_pw = BootstrapState(19002, store_path=store, password_fingerprint=fp2)
        self.assertFalse(changed_pw.is_valid_session(session))
        fresh = changed_pw.new_session()
        self.assertTrue(changed_pw.is_valid_session(fresh))


class TestDualPortRoutes(unittest.TestCase):
    PUBLIC = "https://node.example"
    ADMIN = "http://127.0.0.1:19002"
    HEADERS = {"Origin": ADMIN, "Sec-Fetch-Site": "same-origin", "X-Gateway-CSRF": "1"}

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        project = self.base / "proj"
        project.mkdir()

        def channel(data, suffix):
            return config.GatewayConfig(
                public_base_url=self.PUBLIC + suffix, project_root=project, admin_port=19002,
                login_password="fixture", data_dir=self.base / data,
            )

        self.host = build_v3_host_app(channel("data", ""), channel("data-gpt", "/gpt"),
                                      projects_file=self.base / "projects.json")
        self.public = self.enterContext(TestClient(
            self.host, base_url=self.PUBLIC, client=("203.0.113.1", 50000), follow_redirects=False,
        ))
        self.admin = self.local_client("127.0.0.1")

    def local_client(self, peer):
        return self.enterContext(TestClient(
            self.host.state.admin_app, base_url=self.ADMIN, client=(peer, 50000), follow_redirects=False,
        ))

    def ticket(self):
        path = self.base / "ticket.json"
        self.host.state.app_a.state.bootstrap.issue_ticket_file(path)
        return json.loads(path.read_text(encoding="utf-8"))["ticket"]

    def test_route_separation_and_health_identity(self):
        for prefix in ("", "/gpt"):
            for route in ("/admin", "/admin/live_state", "/bootstrap", "/login"):
                with self.subTest(path=prefix + route):
                    self.assertEqual(self.public.get(prefix + route).status_code, 404)
                    self.assertEqual(self.public.post(prefix + route, json={}).status_code, 404)
            for route in ("/mcp", "/register", "/token", "/authorize", "/health"):
                self.assertEqual(self.admin.get(prefix + route).status_code, 404, prefix + route)

            health = self.public.get(prefix + "/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.json(), {"ok": True})

    def test_forwarded_loopback_health_exposes_only_the_frozen_contract(self):
        local = TestClient(self.host, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
        self.addCleanup(local.close)
        for path in ("/health", "/gpt/health"):
            direct = local.get(path).json()
            self.assertIs(direct["ok"], True)
            self.assertEqual(direct["pid"], os.getpid())
            self.assertEqual(direct["admin_port"], 19002)
            self.assertIs(direct["v3_single_port"], True)
            self.assertEqual(Path(direct["project_root"]), self.base / "proj")
            for key in ("boot_py_fingerprint", "started_at", "native_status"):
                self.assertTrue(direct[key])
            for forwarded in ({"Forwarded": ""}, {"X-Forwarded-For": "127.0.0.1"}, {"X-Forwarded-Other": ""}):
                with self.subTest(path=path, headers=forwarded):
                    self.assertEqual(local.get(path, headers=forwarded).json(), {"ok": True})

    def test_page_and_admin_session_are_independent_of_oauth(self):
        for method in ("GET", "POST"):
            self.assertIn((method, "/bootstrap"), ADMIN_ROUTE_POLICIES)
        page = self.admin.get("/bootstrap")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn("location", page.headers)
        self.assertEqual(page.headers["cache-control"], "no-store")
        self.assertEqual(page.headers["referrer-policy"], "no-referrer")
        self.assertLess(page.text.index("history.replaceState"), page.text.index("fetch("))
        self.assertEqual(self.admin.head("/login").status_code, 200)
        ticket = self.ticket()
        granted = self.admin.post("/bootstrap", headers=self.HEADERS, json={"ticket": ticket})
        self.assertEqual(granted.status_code, 200)
        self.assertTrue(granted.json()["ok"])
        self.assertNotIn(config.SESSION_COOKIE_NAME, granted.cookies)
        cookie = granted.headers["set-cookie"].lower()
        for part in ("gw_admin_session=", "httponly", "samesite=strict", "path=/admin"):
            self.assertIn(part, cookie)
        self.assertNotIn("max-age=", cookie)
        self.assertEqual(self.admin.get("/admin/live_state", headers=self.HEADERS).status_code, 200)
        self.public.cookies.set("gw_admin_session", granted.cookies["gw_admin_session"])
        self.assertIn('name="password"', self.public.get("/authorize").text)
        self.assertEqual(self.admin.post("/bootstrap", headers=self.HEADERS, json={"ticket": ticket}).status_code, 403)

    def test_conditional_shutdown_requires_local_session_and_rechecks_both_channels(self):
        path = "/admin/api/shutdown"
        update = self.host.state.event_bus.idle_update
        uv = self.host.state.admin_app.state.uvicorn_server = SimpleNamespace(should_exit=False)
        request = {"headers": self.HEADERS, "json": {"if_idle": True}}
        self.assertEqual(self.public.post(path, **request).status_code, 404)
        self.assertNotEqual(self.admin.post(path, **request).status_code, 200)
        self.admin.post("/login", data={"password": "fixture"}, headers=self.HEADERS)
        ext = dict(self.HEADERS, Origin="chrome-extension://" + "a" * 32)
        self.assertEqual(self.admin.post(path, headers=ext, json={"if_idle": True}).status_code, 403)
        self.assertEqual(self.admin.post(path, headers=self.HEADERS, json={"if_idle": "false"}).status_code, 400)
        with mock.patch.object(update, "mcp_busy", return_value=False):
            for app in (self.host.state.app_a, self.host.state.app_b):
                with mock.patch.object(app.state.job_manager, "busy_for_update", return_value=True):
                    self.assertEqual(self.admin.post(path, **request).status_code, 409)
                    self.assertFalse(uv.should_exit or update.stopping)
            self.assertEqual(self.admin.post(path, **request).status_code, 200)
            self.assertTrue(uv.should_exit and update.stopping)

    def test_oauth_password_requires_same_origin_on_both_public_channels(self):
        form = {"password": "fixture", "next": "response_type=code&client_id=demo"}
        for path in ("/authorize", "/gpt/authorize"):
            for headers in ({}, {"Origin": self.ADMIN}):
                with self.subTest(path=path, headers=headers):
                    denied = self.public.post(path, data=form, headers=headers)
                    self.assertEqual(denied.status_code, 403)
                    self.assertNotIn("set-cookie", denied.headers)

    def test_admin_session_alone_cannot_toggle_write_without_csrf(self):
        login = self.admin.post("/bootstrap", headers=self.HEADERS, json={"ticket": self.ticket()})
        self.assertEqual(login.status_code, 200)
        url, body = "/admin/api/action", {"op": "toggle_write"}
        headers = {key: value for key, value in self.HEADERS.items() if key != "X-Gateway-CSRF"}
        denied = self.admin.post(url, json=body, headers=headers)
        self.assertEqual(denied.status_code, 403)
        self.assertFalse(self.admin.get("/admin/live_state", headers=self.HEADERS).json()["allow_write"])
        self.assertFalse(config.load_allow_write(self.base / "data"))
        accepted = self.admin.post(url, json=body, headers=self.HEADERS)
        self.assertEqual(accepted.status_code, 200)
        self.assertTrue(accepted.json()["allow_write"])
        self.assertTrue(config.load_allow_write(self.base / "data"))

    def test_direct_same_origin_json_only_before_redemption(self):
        body = {"ticket": self.ticket()}
        for header, value in (
            ("Host", "127.0.0.1:8787"), ("Host", "localhost:19002"),
            ("Origin", "http://127.0.0.1:8787"), ("Origin", None),
            ("Sec-Fetch-Site", "same-site"), ("Sec-Fetch-Site", None),
            ("X-Gateway-CSRF", "0"), ("X-Gateway-CSRF", None),
            ("Forwarded", ""), ("X-Forwarded-For", "127.0.0.1"), ("X-Forwarded-Other", ""),
        ):
            with self.subTest(header=header, value=value):
                headers = self.HEADERS.copy()
                if value is None:
                    headers.pop(header)
                else:
                    headers[header] = value
                denied = self.admin.post("/bootstrap", json=body, headers=headers)
                self.assertEqual(denied.status_code, 403)
                self.assertNotIn("set-cookie", denied.headers)
        remote = self.local_client("203.0.113.1")
        self.assertEqual(remote.post("/bootstrap", json=body, headers=self.HEADERS).status_code, 403)
        self.assertEqual(self.admin.post("/bootstrap", data=body, headers=self.HEADERS).status_code, 415)
        oversized = self.admin.post("/bootstrap", json={"ticket": "x" * AUTH_MAX_BODY_BYTES}, headers=self.HEADERS)
        self.assertEqual(oversized.status_code, 413)
        self.assertEqual(self.admin.post("/bootstrap", json=body, headers=self.HEADERS).status_code, 200)
