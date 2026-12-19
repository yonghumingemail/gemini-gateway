"""Offline v3 update handoff: local ASGI, synthetic marker and no real process control."""
import httpx
import ctypes
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import server
from admin import idle_update
from admin.event_bus import StateEventBus
from tests.helpers.gateway_test_env import EXT_ID, EXT_ORIGIN, _base_headers, _client, _make_config


class TestPersonalGatewayUpdate(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp)
        self.marker = self.root / "restart_pending.json"
        self.stamp = self.root / "ext_stamp"
        self.stamp.write_text("a" * 16, encoding="utf-8")
        self.enterContext(patch.dict(os.environ, {"GATEWAY_RESTART_PENDING_PATH": str(self.marker),
                                                "GATEWAY_EXT_STAMP_PATH": str(self.stamp)}))
        self.enterContext(patch.object(Path, "home", return_value=self.root))
        self.enterContext(patch.object(server, "_BOOT_PY_FP", "1" * 16))
        self.enterContext(patch.object(idle_update, "os", SimpleNamespace(name="nt", getpid=os.getpid)))
        self.mcp_busy = self.enterContext(patch.object(server, "is_mcp_busy", return_value=False))
        self.source = self.enterContext(patch.object(idle_update, "backend_snapshot",
                                                     return_value={"fingerprint": "2" * 16}))
        self.slot = self.enterContext(patch.object(idle_update, "_publisher", return_value=True))
        self.bus = StateEventBus()
        self.addCleanup(self.bus.close)
        self.other = SimpleNamespace(_running_count=lambda: 0)
        cfg = _make_config(self.root, allowed_ids=[EXT_ID])
        other = _make_config(self.root / "other")
        projects = self.root / "projects.json"
        projects.write_text('{"projects":{}}', encoding="utf-8")
        self.app = server.build_app(cfg, projects_file=projects, channel_id="gemini",
                                    shared_event_bus=self.bus, extra_channels={
                                        "chatgpt": {"config": other, "job_manager": self.other}})
        self.uv = self.app.state.uvicorn_server = SimpleNamespace(should_exit=False)
        self.client = await self.enterAsyncContext(_client(self.app))
        state = self.app.state.bootstrap
        self.admin = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app.state.admin_app),
            base_url=f"http://127.0.0.1:{state.admin_port}",
            cookies={state.COOKIE: state.new_session()},
        ))
        self.row = dict(target_pid=os.getpid(), target_started_at=server._SERVER_STARTED_AT,
                        py_fingerprint="2" * 16, extension_stamp="b" * 16,
                        publisher_event=uuid.uuid4().hex, created_at=server._SERVER_STARTED_AT)
        self.write()
        health = await self.health()
        self.assertTrue(health["idle_shutdown_v1"])
        self.assertFalse(health["restart_pending"])
        self.assertFalse(health["update_busy"])
        self.assertNotIn(self.row["publisher_event"], json.dumps(health))
        self.assertEqual(health["boot_py_fingerprint"], "1" * 16)
        self.assertEqual(health["update_pending_fp"], "2" * 16)
        self.assertRegex(health["update_id"], "^[a-f0-9]{16}$")
        self.body = dict(op="shutdown_if_idle", target_pid=health["pid"], target_started_at=health["started_at"],
                         py_fingerprint=health["update_pending_fp"], update_id=health["update_id"])

    def write(self):
        self.marker.write_text(json.dumps({"idle_shutdown_v1": self.row}), encoding="utf-8")

    async def health(self):
        return (await self.client.get("/health")).json()

    async def request(self, *, body=None, origin=EXT_ORIGIN):
        return await self.admin.post("/admin/api/action", json=body or self.body, headers=_base_headers(origin))

    async def test_only_trusted_extension_can_gracefully_accept_once(self):
        self.assertEqual((await self.request(origin="http://127.0.0.1:8788")).status_code, 403)
        self.assertFalse(self.uv.should_exit)
        self.assertEqual((await self.request()).json(), {"ok": True, "shutting_down": True})
        self.assertTrue(self.uv.should_exit)
        self.assertTrue(self.bus._closed)
        self.assertEqual((await self.request()).status_code, 503)
        self.assertEqual(sum(c.kwargs["claim"] for c in self.slot.call_args_list), 1)
        self.assertEqual(self.stamp.read_text(encoding="utf-8"), "a" * 16)

    async def test_installer_final_idle_check(self):
        async def stop(origin="http://127.0.0.1:8788"):
            return await self.admin.post("/admin/api/shutdown", json={"if_idle": True},
                                          headers=_base_headers(origin))
        self.assertEqual((await stop(EXT_ORIGIN)).status_code, 403)
        self.mcp_busy.return_value = True
        self.assertEqual((await stop()).status_code, 409)
        self.mcp_busy.return_value = False
        with patch.object(self.other, "_running_count", return_value=1):
            self.assertEqual((await stop()).json()["code"], "GATEWAY_BUSY")
        self.assertFalse(self.uv.should_exit or self.bus._closed)
        self.assertEqual((await stop()).status_code, 200)
        self.assertTrue(self.uv.should_exit and self.bus._closed and self.bus.idle_update.stopping)

    async def test_busy_never_claims_or_exits_later(self):
        ctx = self.bus.idle_update.ctx
        self.mcp_busy.return_value = True
        self.assertEqual((await self.request()).json()["code"], "UPDATE_BUSY")
        self.mcp_busy.return_value = False
        with patch.object(self.other, "_running_count", return_value=1):
            self.assertTrue((await self.health())["update_busy"])
            self.assertEqual((await self.request()).json()["code"], "UPDATE_BUSY")
        with patch.dict(ctx.v3_runtime, {"review_events": SimpleNamespace(_jobs={"synthetic"})}):
            self.assertTrue((await self.health())["update_busy"])
            self.assertEqual((await self.request()).json()["code"], "UPDATE_BUSY")
        self.assertFalse((await self.health())["update_busy"])
        self.assertFalse(self.uv.should_exit or self.bus._closed)
        self.assertFalse(any(c.kwargs["claim"] for c in self.slot.call_args_list))

    async def test_terminal_callbacks_stay_busy_across_slot_release_on_either_channel(self):
        import asyncio
        import threading
        from jobs import JobManager

        update = self.bus.idle_update
        other = JobManager(self.root / "synthetic-b", channel_id="chatgpt", mark_orphaned=False)
        self.addCleanup(other.close)
        with patch.dict(update.ctx.extra_channels["chatgpt"], job_manager=other), \
                patch("jobs.spawn_in_job_object", side_effect=OSError("synthetic")):
            for manager in (update.ctx.job_manager, other):
                with self.subTest(channel=manager._channel_id):
                    entered, finish = threading.Event(), threading.Event()
                    seen = []
                    release = manager._release_slot

                    def observe_release(**kwargs):
                        remaining = release(**kwargs)
                        seen.append((remaining, update.busy()))
                        return remaining

                    def on_terminal(meta):
                        entered.set()
                        finish.wait(5)

                    with patch.object(manager, "_release_slot", side_effect=observe_release):
                        task = asyncio.create_task(asyncio.to_thread(
                            manager.start_job, kind="agent_task", command="synthetic", env_override={},
                            project_root=self.root, cwd=self.root, explicit_argv=["synthetic"], on_terminal=on_terminal))
                        try:
                            self.assertTrue(await asyncio.to_thread(entered.wait, 3))
                            self.assertEqual((manager._running_count(), manager._active_hooks), (0, 1))
                            self.assertEqual(seen, [(0, True)])  # No gap even before the callback enters.
                            self.assertEqual((await self.request()).json().get("code"), "UPDATE_BUSY")
                            self.assertFalse(manager.is_closing or self.uv.should_exit)
                        finally:
                            finish.set()
                            await task
                    self.assertFalse(update.busy() or manager.is_closing or self.uv.should_exit)

    async def test_request_rechecks_original_process_live_source_and_publisher(self):
        for values in ({"target_pid": 0}, {"target_started_at": "old"}, {"py_fingerprint": "0" * 16},
                       {"update_id": "stale"}, {"force": True}):
            self.assertEqual((await self.request(body=dict(self.body, **values))).status_code, 409)
        self.source.return_value = {"fingerprint": "3" * 16}
        self.assertEqual((await self.request()).json()["code"], "UPDATE_STALE")
        self.source.return_value = {"fingerprint": "2" * 16}
        self.row["publisher_event"] = uuid.uuid4().hex
        self.write()
        self.assertEqual((await self.request()).json()["code"], "UPDATE_STALE")
        self.body["update_id"] = (await self.health())["update_id"]
        self.slot.side_effect = lambda event, *, claim: not claim  # publisher won the cancellation race
        self.assertEqual((await self.request()).json()["code"], "UPDATE_STALE")
        self.slot.side_effect = lambda event, *, claim: False
        self.assertEqual((await self.health())["update_pending_fp"], "")
        self.assertEqual((await self.request()).status_code, 409)
        self.assertFalse(self.uv.should_exit or self.bus._closed)

    async def test_no_legacy_fallback_or_implicit_manual_stop(self):
        self.assertIsNone(server._read_restart_pending())
        server._cleanup_stale_restart_pending()
        self.assertTrue(self.marker.exists())
        for raw in ("broken", "{}", '{"idle_shutdown_v1":null}', json.dumps(self.row)):
            self.marker.write_text(raw, encoding="utf-8")
            self.assertFalse((await self.health())["update_id"])
            self.assertEqual((await self.request()).status_code, 409)
        self.assertFalse(self.uv.should_exit or self.bus._closed)
        ext_response = await self.admin.post("/admin/api/shutdown", json={}, headers=_base_headers(EXT_ORIGIN))
        self.assertEqual(ext_response.status_code, 403)
        self.assertFalse(self.uv.should_exit)
        response = await self.admin.post("/admin/api/shutdown", json={}, headers=_base_headers("http://127.0.0.1:8788"))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.uv.should_exit)


@unittest.skipUnless(os.name == "nt", "Windows-only release handshake")
class TestPublisherPermit(unittest.TestCase):
    def test_live_withdrawn_and_closed_owner(self):
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateSemaphoreW.argtypes = (ctypes.c_void_p, wintypes.LONG, wintypes.LONG, wintypes.LPCWSTR)
        kernel.CreateSemaphoreW.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        event = uuid.uuid4().hex
        handle = kernel.CreateSemaphoreW(None, 1, 1, "Local\\GatewayIdleUpdate_" + event)
        self.assertTrue(handle)
        try:
            self.assertTrue(idle_update._publisher(event, claim=False))
            self.assertTrue(idle_update._publisher(event, claim=True))
            self.assertFalse(idle_update._publisher(event, claim=True))
        finally:
            kernel.CloseHandle(handle)
        self.assertFalse(idle_update._publisher(event, claim=False))
