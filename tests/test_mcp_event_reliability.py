"""Offline MCP-event contract. Real scheduler/signing, in-memory grants, no network."""
import asyncio
import base64
import copy
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import threading
import unittest
from unittest.mock import AsyncMock, patch

from admin import mcp_event_delivery as transport, mcp_events as events
from tests.helpers import mcp_event_env as fixture


class TestEventReliability(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dot = fixture.FakeDot()
        self.clock = 1790000000
        self.calls = []
        self.outcomes = []
        self.actor = SimpleNamespace(client_id="test-app", scopes=["gateway"], claims=dict(fixture._CLAIMS))
        self.enterContext(patch.object(events, "get_access_token", return_value=self.actor))
        for module in (events, transport):
            self.enterContext(patch.object(module, "time", SimpleNamespace(time=lambda: self.clock)))
        # Advance only the worker's timer, never unittest's own asyncio scheduler.
        self.enterContext(patch.object(events, "asyncio", SimpleNamespace(**dict(vars(asyncio), sleep=self.sleep))))
        self.enterContext(patch.object(events, "_dpapi", lambda data, protect: data[::-1]))
        self.enterContext(patch.object(transport, "verify_callback", AsyncMock(return_value=True)))
        self.enterContext(patch.object(transport, "_post", self.post))
        self.sink = events.ReviewEvents(self.dot.ctx)
        self.addAsyncCleanup(self.sink.close)
        self.attempt = fixture._ATTEMPT
        self.sid = await self.subscribe()

    async def subscribe(self):
        result = await self.sink.request("events/subscribe", copy.deepcopy(fixture._PARAMS))
        await self.drain()
        return result["id"]

    async def sleep(self, delay):
        self.clock += delay
        await asyncio.sleep(0)

    async def drain(self):
        while self.sink._jobs:
            await asyncio.gather(*tuple(self.sink._jobs.values()), return_exceptions=True)

    async def restart(self):
        await self.sink.close()
        self.sink = events.ReviewEvents(self.dot.ctx)
        self.addAsyncCleanup(self.sink.close)
        await self.sink.start()
        await self.drain()

    def record(self):
        return self.sink._read()[self.sid]

    async def post(self, endpoint, headers, body, verify, diag=None):
        # Stop at the transport boundary after construction of the real signed body.
        attempt = json.loads(body)["data"]["attempt_id"]
        budget = self.record().get("retry", {}).get(attempt, {})
        self.calls.append((self.clock, headers, body, budget.get("attempts")))
        result = self.outcomes.pop(0)
        if isinstance(result, BaseException):
            raise result
        if callable(result):
            result = result()
        return result, b""

    async def notify(self):
        await self.dot.register(self.sink)
        await self.drain()

    def check_outcome(self, state, status, reason, attempts):
        rec = self.record()
        self.assertNotIn(self.attempt, rec["pending"])
        self.assertNotIn(self.attempt, rec.get("retry", {}))
        self.assertEqual(rec.get("outcomes", {}).get(self.attempt), {
            "state": state, "status": status, "reason": reason, "attempts": attempts,
        })
        self.assertEqual(len(self.calls), attempts)
        self.assertEqual([n for _, _, _, n in self.calls], list(range(1, attempts + 1)))

    async def test_receipt_only_and_duplicate_notifications(self):
        self.outcomes = [204]
        await asyncio.gather(self.notify(), self.notify())
        await self.restart()
        await self.notify()
        self.check_outcome("received", 204, "http", 1)
        body = json.loads(self.calls[0][2])
        self.assertEqual(body["name"], "dot.review.requested")
        self.assertEqual(body["data"], {"project": fixture._PROJECT, "attempt_id": self.attempt})
        self.assertEqual(set(body), {"eventId", "name", "timestamp", "cursor", "data"})

    async def test_permanent_failure_is_not_success_or_replayed_on_refresh(self):
        self.outcomes = [413]
        await self.notify()
        self.assertEqual(await self.subscribe(), self.sid)
        await self.restart()
        await self.notify()
        self.check_outcome("permanent_failure", 413, "http", 1)

    async def test_destination_block_is_not_a_synthetic_http_receipt(self):
        self.outcomes = [transport.DeliveryError("invalid_url")]
        await self.notify()
        self.check_outcome("permanent_failure", 0, "invalid_url", 1)

    async def test_429_exhaustion(self):
        self.outcomes = [429] * 8
        await self.notify()
        await self.restart()
        await self.notify()
        self.check_outcome("exhausted", 429, "http", 8)

    async def test_503_exhaustion(self):
        self.outcomes = [503] * 8
        await self.notify()
        self.check_outcome("exhausted", 503, "http", 8)

    async def test_timeout_exhaustion(self):
        self.outcomes = [TimeoutError("fixture")] * 8
        await self.notify()
        self.check_outcome("exhausted", 0, "timeout", 8)

    async def test_restart_resumes_remaining_budget_and_resigns_the_same_event(self):
        start = self.clock
        self.outcomes = [503, asyncio.CancelledError(), 429, 202, 503, 503]
        await self.notify()
        self.assertEqual(len(self.calls), 2)
        await self.restart()
        self.assertEqual([t - start for t, *_ in self.calls], [0, 1, 3, 7])
        self.check_outcome("received", 202, "http", 4)
        body = self.calls[0][2]
        event_id = json.loads(body)["eventId"]
        key = base64.b64decode(fixture._SECRET.removeprefix("whsec_"))
        for timestamp, headers, payload, _ in self.calls:
            self.assertEqual(payload, body)
            self.assertEqual(headers["webhook-id"], event_id)
            self.assertEqual(headers["webhook-timestamp"], str(int(timestamp)))
            signed = f"{event_id}.{int(timestamp)}.".encode() + payload
            digest = hmac.new(key, signed, hashlib.sha256).digest()
            self.assertEqual(headers["webhook-signature"], "v1," + base64.b64encode(digest).decode())

    async def test_interrupted_final_attempt_cannot_buy_a_ninth(self):
        self.outcomes = [408, 503, 429, 503, 429, 503, 429, asyncio.CancelledError(), 204]
        await self.notify()
        await self.restart()
        await self.notify()
        self.assertEqual(len(self.calls), 8)
        self.check_outcome("exhausted", 0, "interrupted", 8)

    async def test_legacy_done_is_neither_replayed_nor_relabelled_as_success(self):
        rec = self.record()
        rec["done"] = [self.attempt]
        rec.pop("retry", None)
        rec.pop("outcomes", None)
        await self.sink._store({self.sid: rec})
        await self.restart()
        await self.subscribe()
        await self.notify()
        self.assertEqual(len(self.calls), 0)
        self.assertNotIn(self.attempt, self.record().get("outcomes", {}))

    async def test_gone_stops_subscription(self):
        self.outcomes = [410]
        await self.notify()
        await self.restart()
        await self.notify()
        self.assertNotIn(self.sid, self.sink._read())
        self.assertEqual(len(self.calls), 1)

    async def test_revoked_between_attempts_blocks_retry(self):
        def revoke():
            self.dot.db.revoked = True
            return 429

        self.outcomes = [revoke, 204]
        await self.notify()
        self.assertNotIn(self.sid, self.sink._read())
        self.assertEqual(len(self.calls), 1)

    async def test_denied_before_attempt_never_posts(self):
        with patch.object(self.sink, "_schedule"):
            self.assertIsNone(await self.dot.register(self.sink))
        self.dot.allow = False
        await self.restart()
        self.assertNotIn(self.sid, self.sink._read())
        self.assertEqual(len(self.calls), 0)

    async def test_refresh_preserves_reserved_attempts(self):
        self.outcomes = [503, asyncio.CancelledError(), 503, 503, 503, 503, 503, 503, 204]
        await self.notify()
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(await self.subscribe(), self.sid)
        await self.restart()
        self.check_outcome("exhausted", 503, "http", 8)

    async def test_failed_budget_commit_does_not_send(self):
        self.outcomes = [204]
        save = self.dot.db.set_meta_json

        def fail_reservation(key, records):
            if key == events._STATE and records[self.sid].get("retry", {}).get(self.attempt, {}).get("attempts"):
                raise OSError("fixture")
            return save(key, records)

        with patch.object(self.dot.db, "set_meta_json", side_effect=fail_reservation):
            await self.notify()
        self.assertEqual(len(self.calls), 0)
        self.assertIn(self.attempt, self.record()["pending"])
        await self.restart()
        self.check_outcome("received", 204, "http", 1)

    async def test_two_turns_retain_independent_outcomes(self):
        self.outcomes = [413, 204]
        await self.notify()
        first = self.record().get("outcomes", {}).get(self.attempt)
        second = "dot_" + "b" * 32
        self.assertIsNone(await self.dot.register(self.sink, attempt_id=second))
        await self.drain()
        await self.restart()
        await self.notify()
        statuses = self.record().get("outcomes", {})
        self.assertEqual(set(statuses), {self.attempt, second})
        self.assertEqual(statuses[self.attempt], first)
        self.assertEqual((first["state"], first["status"]), ("permanent_failure", 413))
        self.assertEqual((statuses[second]["state"], statuses[second]["status"]), ("received", 204))
        self.assertEqual(len(self.calls), 2)
        self.assertNotEqual(self.calls[0][1]["webhook-id"], self.calls[1][1]["webhook-id"])

    async def abandon_prepublication(self, root, *, attempt_id=fixture._ATTEMPT):
        store = self.sink._store

        async def interrupted(records, **kw):
            await store(records, **kw)
            raise OSError("fixture interruption after pre-publication commit")

        with patch.object(self.sink, "_store", side_effect=interrupted):
            with self.assertRaisesRegex(OSError, "pre-publication commit"):
                await self.dot.register(self.sink, root=str(root), attempt_id=attempt_id)
        self.assertNotIn((str(root), attempt_id), self.dot.tasks)
        self.assertIsNone(self.dot.db.get_meta(events._DOT_RECORD + attempt_id))
        self.assertIn(attempt_id, self.record()["pending"])
        self.assertNotIn(attempt_id, self.record().get("retry", {}))

    async def test_unpublished_reservation_is_reusable_after_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with patch.object(self.dot, "resolve_project", return_value=(fixture._PROJECT, str(root))):
                await self.abandon_prepublication(root)
                # Renewal must retain the evidence used on cold recovery.
                with patch.object(self.sink, "_schedule"):
                    await self.subscribe()
                self.clock += 600
                await self.restart()
                self.assertNotIn(self.attempt, self.record()["pending"])
                self.assertNotIn(self.attempt, self.record()["done"])
                self.assertEqual(self.calls, [])
                self.outcomes = [204]
                self.assertIsNone(await self.dot.register(self.sink, root=str(root)))
                await self.drain()
                self.check_outcome("received", 204, "http", 1)

    async def test_unpublished_reservation_is_reusable_before_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with patch.object(self.dot, "resolve_project", return_value=(fixture._PROJECT, str(root))):
                await self.abandon_prepublication(root)
                self.outcomes = [204]
                self.assertIsNone(await self.dot.register(self.sink, root=str(root)))
                await self.drain()
                self.check_outcome("received", 204, "http", 1)

    async def test_unproven_or_partially_published_reservations_are_not_reopened(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with patch.object(self.dot, "resolve_project", return_value=(fixture._PROJECT, str(root))):
                cases = ("unknown", "charged", "task.json", "result.json", "receipt")
                for idx, case in enumerate(cases):
                    attempt = "dot_" + str(idx + 2) * 32
                    await self.abandon_prepublication(root, attempt_id=attempt)
                    rec = self.record()
                    if case == "unknown":
                        rec["preparing"].pop(attempt)
                    elif case == "charged":
                        rec.setdefault("retry", {})[attempt] = {"attempts": 1, "next_at": 0}
                    elif case == "receipt":
                        self.dot.db.set_meta_json(events._DOT_RECORD + attempt, {"delivery": "failed"})
                    else:
                        path = root / ".agent_workspace" / "web_handoff" / attempt / case
                        path.parent.mkdir(parents=True)
                        path.write_text("already published", encoding="utf-8")
                    await self.sink._store({self.sid: rec})
                await self.restart()
                for idx, case in enumerate(cases):
                    with self.subTest(case=case):
                        attempt = "dot_" + str(idx + 2) * 32
                        self.assertIn(attempt, self.record()["done"])
                        self.assertEqual(await self.dot.register(self.sink, root=str(root), attempt_id=attempt),
                                         "DOT_EVENT_NOT_REGISTERED")
                self.assertEqual(self.calls, [])

    async def test_legacy_pending_preserves_original_event_id_and_timestamp(self):
        with patch.object(self.sink, "_schedule"):
            await self.notify()
        rec = self.record()
        original = rec["pending"][self.attempt]
        rec.pop("retry", None)
        rec.pop("outcomes", None)
        await self.sink._store({self.sid: rec})
        self.clock += 600
        self.outcomes = [204]
        await self.restart()
        await self.notify()
        self.check_outcome("received", 204, "http", 1)
        self.assertEqual(json.loads(self.calls[0][2]), original)
        self.assertEqual(self.calls[0][1]["webhook-id"], original["eventId"])

    async def test_revoked_during_reservation_does_not_send(self):
        save = self.dot.db.set_meta_json

        def revoke_on_reservation(key, records):
            save(key, records)
            if records.get(self.sid, {}).get("retry", {}).get(self.attempt, {}).get("attempts"):
                self.dot.db.revoked = True

        self.outcomes = [204]
        with patch.object(self.dot.db, "set_meta_json", side_effect=revoke_on_reservation):
            await self.notify()
        self.assertTrue(self.dot.db.revoked)
        self.assertEqual(len(self.calls), 0)
        self.assertNotIn(self.sid, self.sink._read())

    async def close_after_response(self, status):
        # The worker has the response, but another writer owns the snapshot lock.
        entered, release, returned = asyncio.Event(), asyncio.Event(), asyncio.Event()
        self.outcomes = [status, 204]

        async def blocked_post(*args, **kwargs):
            response = await self.post(*args, **kwargs)
            entered.set()
            await release.wait()
            returned.set()
            return response

        with patch.object(transport, "_post", blocked_post):
            await self.dot.register(self.sink)
            await asyncio.wait_for(entered.wait(), 3)
            async with self.sink._lock:
                release.set()
                await asyncio.wait_for(returned.wait(), 3)
                closing = asyncio.create_task(self.sink.close())
                await asyncio.sleep(0)  # Run close before unlocking the terminal write.
            await asyncio.wait_for(closing, 3)
        await self.restart()
        await self.notify()
        self.assertEqual(len(self.calls), 1)

    async def test_close_during_gone_commit_stops_subscription_before_restart(self):
        await self.close_after_response(410)
        self.assertNotIn(self.sid, self.sink._read())

    async def test_close_during_receipt_commit_cannot_duplicate_delivery(self):
        await self.close_after_response(204)
        self.check_outcome("received", 204, "http", 1)

    async def test_close_during_permanent_failure_commit_cannot_relabel_as_received(self):
        await self.close_after_response(413)
        self.check_outcome("permanent_failure", 413, "http", 1)

    async def cancel_after_commit(self, operation):
        saved, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        save = self.dot.db.set_meta_json

        def hold_first_write(key, records):
            save(key, records)
            if not release.is_set():
                loop.call_soon_threadsafe(saved.set)
                if not release.wait(5):
                    raise TimeoutError("fixture write was not released")

        with patch.object(self.dot.db, "set_meta_json", side_effect=hold_first_write):
            caller = asyncio.create_task(operation)
            try:
                await asyncio.wait_for(saved.wait(), 3)
                snapshot = self.sink._read()
                caller.cancel()
                await asyncio.sleep(0)
            finally:
                release.set()
            with self.assertRaises(asyncio.CancelledError):
                await caller
        await self.drain()  # No restart, refresh or second notification required.
        return snapshot

    async def test_cancelled_subscribe_still_recovers_only_its_committed_subscription(self):
        params = copy.deepcopy(fixture._PARAMS)
        params["delivery"]["url"] += "/replacement"
        with patch.object(self.sink, "_recover", wraps=self.sink._recover) as recover:
            snapshot = await self.cancel_after_commit(self.sink.request("events/subscribe", params))
            added, = snapshot
            self.assertNotEqual(added, self.sid)
            self.assertEqual(snapshot[added]["name"], "dot.review.requested")
            self.assertEqual(self.sink._read(), snapshot)
            recover.assert_awaited_once_with(added)
        self.assertFalse(self.calls)

    async def test_cancelled_notify_still_dispatches_committed_pending(self):
        self.outcomes = [204]
        snapshot = await self.cancel_after_commit(self.dot.register(self.sink))
        pending = snapshot[self.sid]["pending"][self.attempt]
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(json.loads(self.calls[0][2]), pending)
        self.check_outcome("received", 204, "http", 1)
        await self.notify()  # Duplicate notice after cancellation must remain suppressed.
        self.assertEqual(len(self.calls), 1)

    async def test_resubscribe_while_cancelled_post_is_cleaning_up(self):
        entered, cleaning, retire = asyncio.Event(), asyncio.Event(), asyncio.Event()
        sending, finish = asyncio.Event(), asyncio.Event()
        key = self.sid, self.attempt
        starts = []
        self.outcomes = [204]

        async def posts(*args, **kwargs):
            starts.append("new" if starts and old.done() else "old")
            if len(starts) == 1:
                entered.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    cleaning.set()
                    await retire.wait()
                    raise
            sending.set()
            await finish.wait()
            return await self.post(*args, **kwargs)

        with patch.object(transport, "_post", posts):
            try:
                await self.dot.register(self.sink)
                await asyncio.wait_for(entered.wait(), 3)
                old = self.sink._jobs[key]
                old_timestamp = self.record()["pending"][self.attempt]["timestamp"]
                await self.sink.request("events/unsubscribe", copy.deepcopy(fixture._PARAMS))
                await asyncio.wait_for(cleaning.wait(), 3)
                self.assertNotIn(self.sid, self.sink._read())
                # Same authorized subscription and attempt, but a fresh durable event.
                self.clock += 10
                sub = await self.sink.request("events/subscribe", copy.deepcopy(fixture._PARAMS))
                self.assertEqual(sub["id"], self.sid)
                self.assertIsNone(await self.dot.register(self.sink))
                pending = self.record()["pending"][self.attempt]
                self.assertNotEqual(pending["timestamp"], old_timestamp)
                self.assertEqual(pending["data"], {"project": fixture._PROJECT, "attempt_id": self.attempt})
                self.assertEqual(starts, ["old"])
                self.assertFalse(old.done())
                retire.set()
                await asyncio.wait_for(asyncio.gather(old, return_exceptions=True), 3)
                await asyncio.wait_for(sending.wait(), 3)
                self.assertIn(key, self.sink._jobs)
                self.assertIsNot(self.sink._jobs[key], old)
                self.assertEqual(await self.dot.register(self.sink), "DOT_EVENT_NOT_REGISTERED")
            finally:
                retire.set()
                finish.set()
            await self.drain()
            await self.notify()
        self.assertEqual(starts, ["old", "new"])
        self.check_outcome("received", 204, "http", 1)
        self.assertEqual(json.loads(self.calls[0][2]), pending)

    async def settle_gone_with_blocked_sibling(self, *, fail_delete):
        sibling, release = asyncio.Event(), asyncio.Event()
        cancelled, deletions = [], []
        gone = "dot_" + "d" * 32
        self.outcomes = [410, 204]
        save = self.dot.db.set_meta_json

        def commit(key, records):
            if key == events._STATE and self.sid not in records:
                deletions.append(True)
                if fail_delete:
                    raise OSError("fixture deletion failure")
            save(key, records)

        async def posts(endpoint, headers, body, *args, **kwargs):
            if json.loads(body)["data"]["attempt_id"] == self.attempt:
                sibling.set()
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    cancelled.append(self.sid not in self.sink._read())
                    raise
            return await self.post(endpoint, headers, body, *args, **kwargs)

        with patch.object(transport, "_post", posts), patch.object(
                self.dot.db, "set_meta_json", side_effect=commit):
            try:
                await self.dot.register(self.sink)
                await asyncio.wait_for(sibling.wait(), 3)
                self.assertIsNone(await self.dot.register(self.sink, attempt_id=gone))
                await asyncio.wait_for(self.sink._jobs[self.sid, gone], 3)
                self.assertEqual(deletions, [True])
            finally:
                release.set()
            await self.drain()
        return cancelled

    async def test_failed_410_delete_does_not_cancel_sibling(self):
        cancelled = await self.settle_gone_with_blocked_sibling(fail_delete=True)
        self.assertEqual(cancelled, [])
        outcome = self.record()["outcomes"][self.attempt]
        self.assertEqual((outcome["state"], outcome["status"], outcome["attempts"]), ("received", 204, 1))
        self.assertEqual(len(self.calls), 2)

    async def test_committed_410_stops_sibling_only_after_deletion(self):
        cancelled = await self.settle_gone_with_blocked_sibling(fail_delete=False)
        self.assertEqual(cancelled, [True])
        self.assertNotIn(self.sid, self.sink._read())
        self.assertEqual(len(self.calls), 1)

    async def test_transient_retry_logs_sanitized_intermediate_attempts_and_final_receipt(self):
        self.outcomes = [
            503,
            TimeoutError(f"sensitive {fixture._CALLBACK} {fixture._SECRET} {self.attempt}"),
            204,
        ]
        with self.assertLogs(events._LOG, level="INFO") as log:
            await self.notify()
        self.check_outcome("received", 204, "http", 3)
        delivery_records = [r for r in log.records if getattr(r, "event", None) == "mcp_event_delivery"]
        self.assertEqual(
            [r.getMessage() for r in delivery_records],
            [
                "outcome=retry http=503 reason=http attempts=1 next_retry_s=1",
                "outcome=retry http=0 reason=timeout attempts=2 next_retry_s=2",
                "outcome=received http=204 reason=http attempts=3",
            ],
        )
        for record in delivery_records:
            self.assertEqual(getattr(record, "_gw_channel", None), "chatgpt")
            msg = record.getMessage()
            for forbidden in (
                fixture._CALLBACK,
                "hooks.chatgpt.com",
                fixture._SECRET,
                self.attempt,
                fixture._PROJECT,
                "dot.review.requested",
                "sensitive",
            ):
                self.assertNotIn(forbidden, msg)

    async def test_exhaustion_logs_seven_retries_then_terminal_exhausted(self):
        self.outcomes = [503] * 8
        with self.assertLogs(events._LOG, level="INFO") as log:
            await self.notify()
        self.check_outcome("exhausted", 503, "http", 8)
        delivery_records = [r for r in log.records if getattr(r, "event", None) == "mcp_event_delivery"]
        expected = [
            f"outcome=retry http=503 reason=http attempts={idx} next_retry_s={delay}"
            for idx, delay in enumerate(events._BACKOFF[1:], start=1)
        ] + ["outcome=exhausted http=503 reason=http attempts=8"]
        self.assertEqual([r.getMessage() for r in delivery_records], expected)

    async def test_receipt_write_failure_reconciles_on_restart_without_resend(self):
        self.outcomes = [413]
        with patch.object(self.dot, "record_event_delivery_failure", side_effect=OSError("fixture receipt fail")):
            await self.notify()
        self.check_outcome("permanent_failure", 413, "http", 1)
        self.assertNotIn(self.attempt, self.dot.failures)
        self.assertIn(self.attempt, self.sink._read_terminal_sync())

        await self.restart()
        self.assertEqual(self.dot.failures, {self.attempt: ("DOT_EVENT_DELIVERY_FAILED", 413)})
        self.assertEqual(self.sink._read_terminal_sync(), {})
        self.assertEqual(len(self.calls), 1)

    async def test_410_receipt_write_failure_reconciles_on_restart_without_resend(self):
        self.outcomes = [410]
        with patch.object(self.dot, "record_event_delivery_failure", side_effect=OSError("fixture receipt fail")):
            await self.notify()
        self.assertNotIn(self.sid, self.sink._read())
        self.assertNotIn(self.attempt, self.dot.failures)
        self.assertIn(self.attempt, self.sink._read_terminal_sync())

        await self.restart()
        self.assertEqual(self.dot.failures, {self.attempt: ("DOT_EVENT_SUBSCRIPTION_GONE", 410)})
        self.assertEqual(self.sink._read_terminal_sync(), {})
        self.assertEqual(len(self.calls), 1)

    async def test_delivery_state_tracks_retrying_received_and_exhausted(self):
        observed_during_backoff = []
        original_sleep = self.sleep

        async def spy_sleep(delay):
            observed_during_backoff.append(self.sink.get_attempt_delivery_state(self.attempt))
            await original_sleep(delay)

        self.outcomes = [503, 204]
        with patch.object(events.asyncio, "sleep", spy_sleep):
            await self.notify()
        self.assertEqual(
            observed_during_backoff,
            [{"event_delivery": "retrying", "event_http_status": 503, "event_attempts": 1}],
        )
        self.assertEqual(
            self.sink.get_attempt_delivery_state(self.attempt),
            {"event_delivery": "received", "event_http_status": 204, "event_attempts": 2},
        )

        # 8 次网络超时耗尽后，event_delivery 为 failed 且不伪造 HTTP 状态码。
        timeout_attempt = "dot_" + "b" * 32
        self.outcomes = [TimeoutError("boom")] * 8
        await self.dot.register(self.sink, attempt_id=timeout_attempt)
        await self.drain()
        self.assertEqual(
            self.sink.get_attempt_delivery_state(timeout_attempt),
            {"event_delivery": "failed", "event_http_status": None, "event_attempts": 8},
        )

        # 8 次 HTTP 503 耗尽后，保留真实终态状态码 503 与尝试次数 8。
        exhausted_attempt = "dot_" + "c" * 32
        self.outcomes = [503] * 8
        await self.dot.register(self.sink, attempt_id=exhausted_attempt)
        await self.drain()
        self.assertEqual(
            self.sink.get_attempt_delivery_state(exhausted_attempt),
            {"event_delivery": "failed", "event_http_status": 503, "event_attempts": 8},
        )
