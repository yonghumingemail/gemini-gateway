"""Offline Streamable HTTP contract and restart tests; no callback leaves the process."""
import asyncio
import base64
import copy
import json
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP

from admin import mcp_events as events, mcp_event_delivery as delivery
from tests.helpers.mcp_event_env import (
    FakeDot, _ATTEMPT, _B_GRANT, _CALLBACK, _CLAIMS, _KEY, _PARAMS, _PROJECT, _SECRET,
)


class SyntheticVerifier:
    async def verify_token(self, token):
        if token == "fixture":
            return AccessToken(token=token, client_id="test-app", scopes=["gateway"],
                               claims=dict(_CLAIMS), resource="https://example.invalid/mcp")


def mcp_session(test):
    async def run(self):
        async with self.app.router.lifespan_context(self.app):
            await test(self)
    return run


class EventsTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dot = FakeDot()
        self.mcp = FastMCP("test", log_level="ERROR", stateless_http=True, token_verifier=SyntheticVerifier(),
                           auth=AuthSettings(validate_token_resource=True, issuer_url="https://example.invalid",
                                             resource_server_url="https://example.invalid/mcp",
                                             required_scopes=["gateway"]))
        app = self.mcp.streamable_http_app()
        events.bind_review_events(self.dot.ctx, {"review_mcp": self.mcp})
        self.sink = self.dot.ctx.v3_runtime["review_events"]
        self.addAsyncCleanup(self.sink.close)
        # Deterministic in-memory substitute for Windows protection in restricted CI.
        self.enterContext(patch.object(events, "_dpapi", lambda data, protect: data[::-1]))
        self.enterContext(patch.object(delivery, "_resolve_proxy_url", return_value=None))
        self.real_verify = delivery.verify_callback
        self.challenge = self.enterContext(patch.object(delivery, "verify_callback", AsyncMock(return_value=True)))
        self.send = self.enterContext(patch.object(delivery, "send_event", AsyncMock(return_value=204)))
        self.app = app
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000",
            headers={"Accept": "application/json, text/event-stream"}))

    async def rpc(self, method, params=None, auth=True):
        body = {"jsonrpc": "2.0", "id": 42, "method": method, "params": params or {}}
        response = await self.client.post("/mcp", json=body, headers={"Authorization": "Bearer fixture"} if auth else {})
        if not auth:
            self.assertEqual(response.status_code, 401)
            return
        self.assertEqual(response.status_code, 200)
        data = next(s[6:] for s in response.text.splitlines() if s.startswith("data: "))
        msg = json.loads(data)
        self.assertEqual(msg["id"], 42)
        return msg

    async def drain(self):
        while self.sink._jobs:
            await asyncio.gather(*tuple(self.sink._jobs.values()), return_exceptions=True)

    @mcp_session
    async def test_subscription_dns_rejection_reports_only_address_kind(self):
        from tests.test_mcp_event_delivery import records

        self.challenge.side_effect = self.real_verify
        dns = self.enterContext(patch.object(asyncio.get_running_loop(), "getaddrinfo", AsyncMock()))
        connect = self.enterContext(patch("httpcore.AnyIOBackend.connect_tcp",
                                          side_effect=AssertionError("unexpected network")))
        doh = self.enterContext(patch.object(delivery, "_cloudflare_addresses", AsyncMock(return_value=[])))
        for kind, ips in (("empty", ()), ("cloudflare", ("198.18.0.2", "::ffff:198.19.0.1")),
                          ("nonpublic", ("127.0.0.1", "fc00::1")), ("mixed", ("1.1.1.1", "198.18.0.3"))):
            dns.return_value = records(*ips)
            with self.assertLogs(events._LOG, level="INFO") as log:
                reply = await self.rpc("events/subscribe", _PARAMS)
            self.assertEqual(reply["error"]["data"]["reason"], "invalid_url")
            self.assertEqual(len(log.records), 1)
            self.assertRegex(log.records[0].getMessage(),
                             rf"^stage=dns_{kind} outcome=invalid_url http=0 elapsed_ms=[0-9]+$")
        doh.assert_awaited_once_with("hooks.chatgpt.com")
        connect.assert_not_called()
        self.assertFalse(self.sink._read())

    @mcp_session
    async def test_subscription_diagnostics_have_only_phase_and_outcome(self):
        from tests.test_mcp_event_delivery import _Wire, records

        self.challenge.side_effect = self.real_verify
        self.enterContext(patch("anyio.connect_tcp", side_effect=AssertionError("unexpected network")))
        self.enterContext(patch.object(asyncio.get_running_loop(), "getaddrinfo",
                                       AsyncMock(return_value=records("1.1.1.1"))))
        private = _CALLBACK + _SECRET + _KEY
        bad_tls = _Wire()
        bad_tls.start_tls = AsyncMock(side_effect=TimeoutError(private))
        self.enterContext(patch("httpcore.AnyIOBackend.connect_tcp", new=AsyncMock(side_effect=[
            TimeoutError(private), bad_tls, _Wire(403), _Wire(200, b"{}"), _Wire()])))
        for stage, outcome, http in (("connect", "timeout", 0), ("tls", "timeout", 0),
                                    ("response", "challenge_failed", 403),
                                    ("echo", "challenge_failed", 200), ("registered", "ok", 200)):
            with self.assertLogs(events._LOG, level="INFO") as log:
                reply = await self.rpc("events/subscribe", _PARAMS)
            self.assertEqual(len(log.records), 1)
            detail = r" dns_ms=[0-9]+ candidates=1 tried=1" if outcome == "timeout" else ""
            self.assertRegex(log.records[0].getMessage(),
                             rf"^stage={stage} outcome={outcome} http={http} elapsed_ms=[0-9]+{detail}$")
            self.assertEqual("result" in reply, outcome == "ok")
            self.assertEqual(bool(self.sink._read()), outcome == "ok")
        await self.drain()

    @mcp_session
    async def test_streamable_http_and_single_delivery(self):
        await self.rpc("events/subscribe", _PARAMS, auth=False)
        self.challenge.assert_not_awaited()
        result = await self.rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                               "clientInfo": {"name": "offline", "version": "1"}})
        self.assertEqual(result["result"]["capabilities"]["events"], {})
        self.assertIn("tools", (await self.rpc("tools/list"))["result"])
        available = (await self.rpc("events/list"))["result"]["events"]
        self.assertEqual([event["name"] for event in available], ["dot.review.requested"])
        self.assertIn("project and attempt_id", available[0]["description"])
        sub = (await self.rpc("events/subscribe", _PARAMS))["result"]
        await self.drain()
        self.assertIn("refreshBefore", sub)
        self.challenge.assert_awaited_once()
        self.send.assert_not_awaited()
        for secret in (_CALLBACK, _SECRET, _KEY, _B_GRANT):
            self.assertNotIn(secret, self.dot.db.meta[events._STATE])
        for change in ({"grant_hash": "wrong"}, {"grant_epoch": "wrong"}):
            self.assertEqual(await self.dot.register(self.sink, **change), "DOT_EVENT_NOT_REGISTERED")
        for n, change in enumerate(({"root": "wrong"}, {"project": "other"}), 2):
            attempt = f"dot_{n:032x}"
            self.assertIsNone(await self.dot.register(self.sink, attempt_id=attempt, **change))
            await self.drain()
            self.assertEqual(self.sink._read()[sub["id"]]["outcomes"][attempt]["reason"], "request_inactive")
        self.send.assert_not_awaited()
        registrations = await asyncio.gather(*(self.dot.register(self.sink) for _ in range(3)))
        self.assertCountEqual(registrations, [None, "DOT_EVENT_NOT_REGISTERED", "DOT_EVENT_NOT_REGISTERED"])
        await self.drain()
        self.send.assert_awaited_once()
        event = self.send.await_args.args[3]
        self.assertEqual(event["name"], "dot.review.requested")
        self.assertEqual(event["data"], {"project": _PROJECT, "attempt_id": _ATTEMPT})
        self.assertNotIn(_KEY, json.dumps(event))
        self.assertEqual(self.send.await_args.args[2], sub["id"])

    @mcp_session
    async def test_legacy_subscription_is_neither_advertised_nor_recovered(self):
        old = dict(_PARAMS, name="review.completed",
                   arguments={"project": _PROJECT, "idempotency_key": _KEY})
        for params in (old, dict(old, arguments={})):
            with self.subTest(arguments=params["arguments"]):
                reply = await self.rpc("events/subscribe", params)
                self.assertEqual(reply["error"]["code"], -32602)
        self.challenge.assert_not_awaited()
        current = (await self.rpc("events/subscribe", _PARAMS))["result"]["id"]
        await self.drain()
        records = self.sink._read()
        # v1 completion subscriptions lacked a name. Never open their protected data.
        records["legacy"] = {"first": "review_" + "0" * 32, "protected": "not-a-sealed-blob"}
        self.dot.db.set_meta_json(events._STATE, records)
        with patch.object(events, "_open", wraps=events._open) as unseal:
            await self.sink.start()
            await self.drain()
            self.assertEqual(set(self.sink._read()), {current})
            self.assertNotIn(("not-a-sealed-blob",), [call.args for call in unseal.call_args_list])
            self.send.assert_not_awaited()
            self.assertIsNone(await self.dot.register(self.sink))
            await self.drain()
            self.send.assert_awaited_once()
            self.assertEqual(self.send.await_args.args[2], current)

    @mcp_session
    async def test_rejection_and_unsubscribe(self):
        self.challenge.side_effect = delivery.CallbackError("timeout")
        failure = (await self.rpc("events/subscribe", _PARAMS))["error"]
        self.assertEqual(failure["code"], -32015)
        self.assertEqual(failure["data"]["reason"], "timeout")
        self.assertNotIn(events._STATE, self.dot.db.meta)
        self.challenge.side_effect = None
        bad = copy.deepcopy(_PARAMS)
        bad["arguments"]["project"] = "other"
        self.assertIn("error", await self.rpc("events/subscribe", bad))
        self.assertIn("error", await self.rpc("events/subscribe", {**_PARAMS, "ttlMs": False}))
        self.challenge.assert_awaited_once()
        await self.rpc("events/subscribe", _PARAMS)
        await self.drain()
        stop = copy.deepcopy(_PARAMS)
        del stop["delivery"]["secret"]
        for _ in range(2):
            self.assertEqual((await self.rpc("events/unsubscribe", stop))["result"], {})
        self.assertEqual(await self.dot.register(self.sink), "DOT_EVENT_SUBSCRIPTION_INACTIVE")
        await self.drain()
        self.send.assert_not_awaited()

    @mcp_session
    async def test_unsubscribe_invalidates_inflight_challenge(self):
        entered, resume = asyncio.Event(), asyncio.Event()

        async def delayed(*_, **kwargs):
            entered.set()
            await resume.wait()
            return True

        self.challenge.side_effect = delayed
        pending = asyncio.create_task(self.rpc("events/subscribe", _PARAMS))
        try:
            await asyncio.wait_for(entered.wait(), 3)
            stop = copy.deepcopy(_PARAMS)
            del stop["delivery"]["secret"]
            self.assertEqual((await self.rpc("events/unsubscribe", stop))["result"], {})
        finally:
            resume.set()
        stale = await asyncio.wait_for(pending, 3)
        self.assertEqual(stale.get("error", {}).get("code"), -32001)
        self.assertFalse(self.sink._read())
        self.assertEqual(await self.dot.register(self.sink), "DOT_EVENT_SUBSCRIPTION_INACTIVE")
        await self.drain()
        self.send.assert_not_awaited()
        self.assertFalse(self.sink._opening)
        # A fresh explicit subscription after cancellation must still work.
        self.assertIn("result", await self.rpc("events/subscribe", _PARAMS))
        await self.drain()
        self.assertIsNone(await self.dot.register(self.sink))
        await self.drain()
        self.send.assert_awaited_once()

    @mcp_session
    async def test_restart_refresh_rotation_and_revoke(self):
        before = (await self.rpc("events/subscribe", _PARAMS))["result"]
        await self.drain()
        changed = copy.deepcopy(_PARAMS)
        changed["delivery"]["secret"] = "whsec_" + base64.b64encode(b"y" * 32).decode()
        changed["ttlMs"] = None
        after = (await self.rpc("events/subscribe", changed))["result"]
        self.assertEqual(before["id"], after["id"])
        self.assertIsNotNone(after["refreshBefore"])
        await self.drain()
        await self.sink.close()
        self.sink = events.ReviewEvents(self.dot.ctx)
        self.addAsyncCleanup(self.sink.close)
        await self.sink.start()
        await self.drain()
        self.assertIsNone(await self.dot.register(self.sink))
        await self.drain()
        self.send.assert_awaited_once()
        self.assertEqual(self.send.await_args.args[1], changed["delivery"]["secret"])
        self.assertEqual(self.send.await_args.kwargs["previous_secret"], _SECRET)
        self.dot.db.revoked = True
        blocked = await self.dot.register(self.sink, attempt_id="dot_" + "2" * 32)
        self.assertEqual(blocked, "DOT_EVENT_SUBSCRIPTION_INACTIVE")
        await self.sink.start()  # Recovery discards revoked recipients.
        await self.drain()
        self.send.assert_awaited_once()
        self.assertFalse(self.sink.enabled)

    @mcp_session
    async def test_get_attempt_delivery_state_reports_queued_received_and_failed(self):
        await self.rpc("events/subscribe", _PARAMS)
        await self.drain()
        self.assertIsNone(self.sink.get_attempt_delivery_state("dot_" + "0" * 32))

        with patch.object(self.sink, "_schedule"):
            self.assertIsNone(await self.dot.register(self.sink, attempt_id=_ATTEMPT))
        self.assertEqual(
            self.sink.get_attempt_delivery_state(_ATTEMPT),
            {"event_delivery": "queued", "event_http_status": None, "event_attempts": 0},
        )
        await self.sink.start()
        await self.drain()
        self.assertEqual(
            self.sink.get_attempt_delivery_state(_ATTEMPT),
            {"event_delivery": "received", "event_http_status": 204, "event_attempts": 1},
        )

        failed_attempt = "dot_" + "9" * 32
        self.send.return_value = 413
        self.assertIsNone(await self.dot.register(self.sink, attempt_id=failed_attempt))
        await self.drain()
        self.assertEqual(
            self.sink.get_attempt_delivery_state(failed_attempt),
            {"event_delivery": "failed", "event_http_status": 413, "event_attempts": 1},
        )
