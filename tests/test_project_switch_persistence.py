"""Project switching must not expose the new root until the project update succeeds."""
import asyncio
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from httpx import ASGITransport, AsyncClient
from starlette.applications import Starlette
from starlette.testclient import TestClient

import admin
from config import GatewayConfig, session_token

_BASE = "http://127.0.0.1:8787"
_ROUTES = ("switch", "pick_folder:switch")


class ProjectSwitchPersistenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.old, self.new = base / "old", base / "new"
        self.old.mkdir()
        self.new.mkdir()
        self.path = base / "projects.json"
        self.initial = {
            "projects": {"old": str(self.old), "new": str(self.new)},
            "active": "old",
            "default": str(self.old),
            "recent": [{"path": str(self.old)}, {"path": str(self.new)}],
        }
        self.a, self.b = (
            GatewayConfig(project_root=self.old, data_dir=base / channel, port=8787,
                          login_password="synthetic", writable_projects=frozenset({name}))
            for channel, name in (("a", "old"), ("b", "new"))
        )
        extras = {"chatgpt": {"config": self.b}}
        bus = admin.StateEventBus()
        sub = bus.subscribe(["core"])
        self.addCleanup(bus.unsubscribe, sub)
        self.events = sub.queue
        routes = admin.build_admin_routes(self.a, self.path, extra_channels=extras, event_bus=bus)
        self.client = self.enterContext(TestClient(
            Starlette(routes=routes), base_url=_BASE, client=("127.0.0.1", 50000),
            headers={"Origin": _BASE, "X-Gateway-CSRF": "1", "X-Requested-With": "fetch"},
            cookies={self.a.session_cookie: session_token(self.a.login_password)},
            follow_redirects=False,
        ))

    def switch(self, route, channel):
        if route == "switch":
            return self.client.post("/admin/api/action", json={"op": "switch", "name": "new", "channel": channel})
        with patch("admin.pick_folder", return_value=(str(self.new), "")):
            return self.client.post("/admin/pick_folder", data={"op": "switch", "channel": channel})

    def test_unreadable_or_invalid_source_never_becomes_an_empty_project_list(self):
        original = json.dumps(self.initial).encode()
        cases = (
            ("denied", original, PermissionError),
            ("io", original, OSError),
            ("json", b"{", None),
            ("root", b"[]", None),
            ("projects", b'{"projects":"invalid"}', None),
            ("encoding", b"\xff", None),
        )
        read_text = Path.read_text
        for label, source, fault in cases:
            for route in _ROUTES:
                with self.subTest(source=label, route=route):
                    self.a.project_root = self.old
                    prior_events = self.events.qsize()
                    self.path.write_bytes(source)

                    def read(path, *args, **kwargs):
                        if path == self.path and fault:
                            raise fault("synthetic read failure")
                        return read_text(path, *args, **kwargs)

                    with patch.object(Path, "read_text", read):
                        with self.assertRaises(fault or ValueError):
                            self.switch(route, "gemini")
                    self.assertEqual(self.path.read_bytes(), source)
                    self.assertEqual((self.a.project_root, self.b.project_root), (self.old, self.old))
                    self.assertEqual(self.events.qsize(), prior_events)

    def test_absent_empty_and_legacy_sources_still_support_path_switches(self):
        for source in (None, {}, {"projects": self.initial["projects"]},
                       {"projects": {"old": str(self.old)}, "recent": 3}):
            with self.subTest(source=source):
                self.a.project_root = self.old
                if source is None:
                    self.assertFalse(self.path.exists())
                else:
                    self.path.write_text(json.dumps(source), encoding="utf-8")
                self.assertEqual(self.switch("pick_folder:switch", "gemini").status_code, 200)
                saved = json.loads(self.path.read_text(encoding="utf-8"))
                entries = (source or {}).get("projects", {})
                self.assertEqual(saved["projects"], entries)
                self.assertEqual(saved["active"], "new" if "new" in entries else "")
                self.assertEqual(saved["recent"][0]["path"], str(self.new))
                self.assertEqual(self.a.project_root, self.new)

    def test_failed_save_keeps_old_root_and_disk_without_broadcast(self):
        for route in _ROUTES:
            with self.subTest(route=route):
                admin.save_projects(self.path, self.initial)
                with patch("win_platform.atomic_write_text", side_effect=OSError("synthetic disk full")):
                    with self.assertRaisesRegex(OSError, "synthetic disk full"):
                        self.switch(route, "gemini")
                self.assertEqual(json.loads(self.path.read_text(encoding="utf-8")), self.initial)
                self.assertTrue(self.events.empty())
                self.assertEqual((self.a.project_root, self.b.project_root), (self.old, self.old))

    def test_cancelled_or_late_api_switch_cannot_split_disk_and_memory(self):
        async def run(case):
            paused, resume = threading.Event(), threading.Event()
            real_update = admin.update_projects
            delayed_once = False

            def pause():
                paused.set()
                self.assertTrue(resume.wait(5))

            def delayed_update(path, mutate, **kwargs):
                nonlocal delayed_once
                if delayed_once:
                    return real_update(path, mutate, **kwargs)
                delayed_once = True

                def apply(data):
                    result = mutate(data)
                    if case == "cancel_before_save":
                        pause()
                    return result

                result = real_update(path, apply, **kwargs)
                if case != "cancel_before_save":
                    pause()  # 清单锁已释放，故意推迟第一次请求的协程返回。
                return result

            async with AsyncClient(
                transport=ASGITransport(app=self.client.app, client=("127.0.0.1", 50001)),
                base_url=_BASE, headers=dict(self.client.headers), cookies=dict(self.client.cookies),
            ) as client:
                with patch("admin.update_projects", delayed_update):
                    first = asyncio.create_task(
                        client.post("/admin/api/action", json={"op": "switch", "name": "new"})
                    )
                    try:
                        if not await asyncio.to_thread(paused.wait, 5):
                            self.fail(f"API switch did not reach save: {await first}")
                        if case == "later_api_switch":
                            second = await client.post("/admin/api/action", json={"op": "switch", "name": "old"})
                            self.assertEqual(second.status_code, 200)
                        else:
                            if case == "cancel_before_save":
                                self.assertEqual(self.a.project_root, self.old)
                            first.cancel()
                    finally:
                        resume.set()
                    if case == "later_api_switch":
                        self.assertEqual((await first).status_code, 200)
                    else:
                        with self.assertRaises(asyncio.CancelledError):
                            await first

        for case in ("cancel_before_save", "cancel_after_save", "later_api_switch"):
            with self.subTest(case=case):
                self.a.project_root = self.old
                admin.save_projects(self.path, self.initial)
                asyncio.run(run(case))  # 等待已开始的后台文件写入结束。
                expected = self.old if case == "later_api_switch" else self.new
                self.assertEqual(json.loads(self.path.read_text(encoding="utf-8"))["active"], expected.name)
                self.assertEqual(self.a.project_root, expected)
                if case != "later_api_switch":
                    self.assertTrue(self.events.empty())

    def test_unknown_or_missing_registered_directory_does_not_switch(self):
        for value in (None, str(self.new / "missing")):
            with self.subTest(path=value):
                entries = {"old": str(self.old)}
                if value is not None:
                    entries["new"] = value
                before = {**self.initial, "projects": entries}
                admin.save_projects(self.path, before)
                response = self.switch("switch", "gemini")
                self.assertEqual(response.status_code, 400)
                self.assertFalse(response.json()["ok"])
                self.assertEqual(json.loads(self.path.read_text(encoding="utf-8")), before)
                self.assertEqual(self.a.project_root, self.old)
                self.assertTrue(self.events.empty())

    def test_success_preserves_channel_defaults_recent_and_broadcast(self):
        for channel in ("gemini", "chatgpt"):
            for route in _ROUTES:
                with self.subTest(channel=channel, route=route):
                    self.a.project_root = self.b.project_root = self.old
                    admin.save_projects(self.path, self.initial)
                    response = self.switch(route, channel)
                    self.assertEqual(response.status_code, 200)
                    main = channel == "gemini"
                    roots = (self.new, self.old) if main else (self.old, self.new)
                    self.assertEqual((self.a.project_root, self.b.project_root), roots)
                    self.assertEqual((self.a.writable_projects, self.b.writable_projects), ({"old"}, {"new"}))
                    saved = json.loads(self.path.read_text(encoding="utf-8"))
                    self.assertEqual(saved["active"], "new" if main else "old")
                    self.assertEqual(saved["default"], str(self.old))
                    self.assertEqual(saved["projects"], self.initial["projects"])
                    recent = [entry["path"] for entry in saved["recent"]]
                    expected = (self.old, self.new) if route == "switch" else (self.new, self.old)
                    self.assertEqual(recent, list(map(str, expected)))
                    event = self.events.get_nowait()
                    self.assertEqual(event["type"], "action:" + route)
                    self.assertEqual(event["payload"]["channel"], channel)
                    self.assertEqual(event["payload"]["snapshot"]["project_root"], str(self.new))
                    self.assertTrue(self.events.empty())
