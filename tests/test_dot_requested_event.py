"""Real wake/status tools and subscription lifecycle; all callbacks, grants and roots are synthetic."""
import asyncio
import json
import time
import unittest
from unittest.mock import AsyncMock, patch

from admin import mcp_event_delivery as transport, mcp_events as events
from tests.helpers import dot_test_env as fx
from tests.helpers.mcp_event_env import _PARAMS
from v3_state.oauth_repo import GRANT_ID_CLAIM, GRANT_REDIRECT_CLAIM, grant_redirect_digest


class DotRequestedEventTest(fx.DotTestEnv, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.sink = self.runtime["review_events"]
        self.addAsyncCleanup(self.sink.close)
        self.assertEqual((await self.enable_dot())["max_turns"], 12)
        self.actor_b.claims = {GRANT_REDIRECT_CLAIM: grant_redirect_digest(
            "chatgpt", fx.CLIENT_B, self.clients_b[fx.CLIENT_B].redirect_uris[0]
        )}
        for actor, channel, n in ((self.actor_a, "gemini", 2), (self.actor_b, "chatgpt", 3),
                                  (self.actor_b, "chatgpt", 4)):
            actor.claims[GRANT_ID_CLAIM] = fx._key(n)
            self.db.upsert_oauth_tokens_batch([dict(
                channel_id=channel, client_id=actor.client_id, grant_id=fx._key(n),
                grant_redirect_sha256=actor.claims[GRANT_REDIRECT_CLAIM], token_hash=f"{n:064x}",
                token_type="access", scopes_json='["gateway"]', expires_at=int(time.time()) + 90 * 86400,
            )])
        self.enterContext(patch.object(events, "get_access_token", return_value=self.actor_b))
        self.enterContext(patch.object(events, "_dpapi", lambda data, protect: data[::-1]))
        self.challenge = self.enterContext(patch.object(transport, "verify_callback", AsyncMock(return_value=True)))
        self.send = self.enterContext(patch.object(transport, "send_event", AsyncMock(return_value=204)))
        self.assertFalse(hasattr(self.dot_access, "dispatch"))
        self.params = dict(_PARAMS)

    async def drain(self):
        while self.sink._jobs:
            await asyncio.gather(*tuple(self.sink._jobs.values()))

    async def subscribe(self, **overrides):
        result = await self.sink.request("events/subscribe", {**self.params, **overrides})
        await self.drain()
        return result

    def write(self, receipt, **updates):
        task = json.loads((self.root / receipt["task_rel_path"]).read_text("utf-8"))
        obj = dict(attempt_id=task["attempt_id"], review_code=task["review_code"],
                   status="done", answer="完成", blocker=None)
        obj.update(updates)
        (self.root / receipt["result_rel_path"]).write_text(json.dumps(obj), encoding="utf-8")
        return obj

    async def inactive(self, key=1):
        reply = await self.wake_dot(idempotency_key=fx._key(key))
        self.assertEqual((reply["status_code"], reply["error_code"]),
                         (409, "DOT_EVENT_SUBSCRIPTION_INACTIVE"))

    def boot_dot(self, *, deferred=False):
        from admin.context import AdminContext
        from admin.router import _bootstrap_dot_events
        from mcp.server.fastmcp import FastMCP

        mcp_a, mcp_b = FastMCP("boot-a"), FastMCP("boot-b")
        oauth_a = self.dot_access.oauth_repo_a
        peer = {
            "config": self.b, "review_mcp": mcp_b, "projects_path": self.projects,
            "oauth_repo": self.dot_access.peer["oauth_repo"],
        }
        if not deferred:
            peer.update(dot_mcp=mcp_a, dot_oauth_repo=oauth_a)
        runtime = dict(channel_id="gemini", state_db=self.db)
        ctx = AdminContext.create(
            self.a, self.projects, event_bus=self.bus,
            extra_channels={"chatgpt": peer}, v3_runtime=runtime,
        )
        _bootstrap_dot_events(ctx)
        binder = peer.get("_bind_dot_access")
        _bootstrap_dot_events(ctx)
        if deferred:
            self.assertIs(peer.pop("_bind_dot_access"), binder)
            self.assertIs(binder(mcp_a, oauth_a), runtime["dot_access"])
        self.runtime = runtime
        self.mcp_a = mcp_a
        self.dot_access = runtime["dot_access"]
        self.sink = runtime["review_events"]
        self.addAsyncCleanup(self.sink.close)

    async def test_official_event_boot_ignores_legacy_settings(self):
        from admin.dot_access import _CONFIG

        self.boot_dot()
        self.db.set_meta_json(_CONFIG, {"delivery_mode": "browser", "dot_start_url": "https://example.invalid/"})
        state = self.dot_access._read_state_sync()
        self.assertNotIn("delivery_mode", state)
        self.assertNotIn("dot_start_url", state)
        await self.subscribe()
        receipt = await self.wake_dot()
        self.assertEqual(receipt["delivery"], "event_registered")
        self.assertTrue((self.root / receipt["task_rel_path"]).is_file())
        await self.drain()
        self.send.assert_awaited_once()

    async def test_repeated_boot_preserves_late_binding_and_single_registration(self):
        self.boot_dot(deferred=True)
        await self.subscribe()
        first = await self.wake_dot()
        self.assertEqual(first["delivery"], "event_registered")
        await self.drain()
        self.send.assert_awaited_once()
        self.assertEqual(len(self.dot_access.receipts), 1)
        self.assertEqual(len(list(self.root.glob(".agent_workspace/web_handoff/*/task.json"))), 1)

    async def test_no_subscription_no_task_and_no_fallback(self):
        await self.inactive()
        self.runtime.pop("review_events")
        await self.inactive()
        self.assertFalse((self.root / ".agent_workspace").exists())
        self.assertFalse(self.dot_access.receipts)
        self.send.assert_not_awaited()

    async def test_connection_scope_renewal_and_expiry(self):
        schema = await self.sink.request("events/list", {})
        event = next(e for e in schema["events"] if e["name"] == self.params["name"])
        self.assertEqual(event["inputSchema"]["properties"], {})
        self.assertEqual(event["payloadSchema"]["required"], ["project", "attempt_id"])
        now = int(time.time())
        with patch.object(events.time, "time", return_value=now):
            first = await self.subscribe(ttlMs=None)
            self.assertEqual(first["refreshBefore"], events._iso(now + 30 * 86400))
            self.send.assert_not_awaited()
            receipt = await self.wake_dot()
            self.assertEqual(receipt["delivery"], "event_registered")
            self.assertTrue((self.root / receipt["task_rel_path"]).is_file())
            await self.drain()
            self.assertTrue((await self.wake_dot())["duplicate"])
            self.send.assert_awaited_once()
            self.assertEqual(self.send.await_args.args[3]["data"],
                             {"project": fx.PROJECT, "attempt_id": receipt["attempt_id"]})
        with patch.object(events.time, "time", return_value=now + 29 * 86400):
            renewed = await self.subscribe(ttlMs=60 * 86400_000)
            self.assertEqual(renewed["id"], first["id"])
            self.assertEqual(renewed["refreshBefore"], events._iso(now + 59 * 86400))
            self.send.assert_awaited_once()
        with patch.object(events.time, "time", return_value=now + 31 * 86400):
            second = await self.wake_dot(idempotency_key=fx._key(2))
            self.assertEqual(second["delivery"], "event_registered")
            await self.drain()
            self.assertEqual(self.send.await_count, 2)
            self.assertEqual(self.send.await_args.args[2], first["id"])
        with patch.object(events.time, "time", return_value=now + 59 * 86400):
            await self.inactive(3)

    async def test_empty_object_and_omitted_arguments_have_one_identity(self):
        from datetime import datetime, timezone

        params = {k: v for k, v in self.params.items() if k != "arguments"}
        now = int(time.time())
        with patch.object(events.time, "time", return_value=now):
            first = await self.sink.request("events/subscribe", params)
            second = await self.subscribe(arguments={})
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(datetime.fromisoformat(second["refreshBefore"]),
                         datetime.fromtimestamp(now + 30 * 86400, timezone.utc))
        self.assertEqual(len(self.sink._read()), 1)
        diag = {}
        with self.assertRaises(events._RpcError) as exc:
            await self.sink.request("events/subscribe", dict(params, arguments=None), diag)
        self.assertEqual((diag["stage"], exc.exception.error.code), ("arguments", -32602))
        self.challenge.assert_awaited_once()

    async def test_new_result_boundaries_and_legacy_receipt_after_reload(self):
        await self.subscribe()
        first = await self.wake_dot()
        await self.drain()
        answer = "字" * 40000
        evidence = {"code": "error", "raw_error": "错" * 1000}
        file = self.root / first["result_rel_path"]
        obj = self.write(first, answer=answer)
        self.assertEqual((await self.dot_status())["answer"], answer)
        for invalid in (
            {k: v for k, v in obj.items() if k != "status"},
            {**obj, "extra": "unexpected"},
            {**obj, "status": "blocked", "blocker": evidence, "extra": "unexpected"},
            {**obj, "answer": answer + " "}, {**obj, "status": "unknown"},
            {**obj, "attempt_id": "different"}, {**obj, "review_code": "not-the-code"},
            {**obj, "blocker": evidence}, {**obj, "status": "blocked",
                                           "blocker": {**evidence, "raw_error": "a" * 1001}},
        ):
            file.write_text(json.dumps(invalid), encoding="utf-8")
            checked = await self.dot_status()
            self.assertEqual(checked["result_state"], "invalid")
            self.assertEqual(checked["consecutive_blocked"], 0)
            self.assertFalse(checked["result_ready"])
            self.assertIsNotNone(checked["result_error_code"])
        file.write_text('{"status":"done",' + json.dumps(obj)[1:], encoding="utf-8")
        self.assertEqual((await self.dot_status())["result_state"], "invalid")
        for blocker in (None, {}, {"code": "", "raw_error": "x"},
                        {"code": "denied"}, {"code": "x", "raw_error": "  "}):
            self.write(first, status="blocked", blocker=blocker)
            status = await self.dot_status()
            self.assertEqual(status["result_error_code"], "RESULT_BLOCKER_MISSING_EVIDENCE")
            self.assertEqual(status["consecutive_blocked"], 0)
        self.write(first, status="blocked", blocker=evidence)
        result = await self.dot_status()
        self.assertEqual(result["blocker"], evidence)
        self.assertEqual(result["result_status"], "blocked")
        self.assertEqual(result["consecutive_blocked"], 1)
        self.assertIsNone(result["result_error_code"])
        legacy = {k: obj[k] for k in ("attempt_id", "review_code", "answer")}
        file.write_text(json.dumps(legacy), encoding="utf-8")
        self.dot_access.receipts.clear()
        self.assertFalse((await self.dot_status())["result_ready"])
        key = events._DOT_RECORD + first["attempt_id"]
        old = self.db.get_meta_json(key)
        del old["contract_version"]
        old["delivery"] = "sent"
        self.db.set_meta_json(key, old)
        legacy["answer"] = "x" * 4100
        file.write_text(json.dumps(legacy), encoding="utf-8")
        status = await self.dot_status()
        self.assertEqual((status["result_status"], status["answer"]), ("done", legacy["answer"]))

    async def test_blocked_chain_is_durable_and_counted_once_per_turn(self):
        await self.subscribe()
        error = {"code": "E_ACCESS", "raw_error": "denied"}
        first = await self.wake_dot()
        self.write(first, status="blocked", blocker=error)
        continuation = dict(idempotency_key=fx._key(2), continue_from_key=fx._key(1))
        second = await self.wake_dot(**continuation)
        self.assertEqual(second["chain_id"], first["chain_id"])
        self.assertEqual(second["turn_no"], 2)
        self.write(second, status="blocked", blocker=None)
        invalid = await self.dot_status(idempotency_key=fx._key(2))
        self.assertEqual((invalid["result_state"], invalid["consecutive_blocked"]), ("invalid", 1))
        self.write(second, status="blocked", blocker=error)
        self.dot_access.receipts.clear()
        for _ in range(2):
            self.assertEqual((await self.dot_status(idempotency_key=fx._key(2)))["consecutive_blocked"], 2)
            self.assertTrue((await self.wake_dot(**continuation))["duplicate"])
        third = await self.wake_dot(idempotency_key=fx._key(3), continue_from_key=fx._key(2))
        self.assertEqual((third["status_code"], third["error_code"], third["user_action_required"]),
                         (409, "DOT_CHAIN_CIRCUIT_OPEN", True))
        await self.drain()
        self.assertEqual(self.send.await_count, 2)
        self.assertEqual(len(list(self.root.rglob("task.json"))), 2)
        unrelated = await self.wake_dot(idempotency_key=fx._key(4))
        self.assertNotEqual(unrelated["chain_id"], first["chain_id"])
        self.write(unrelated)
        self.assertEqual((await self.dot_status(idempotency_key=fx._key(4)))["consecutive_blocked"], 0)
        await self.drain()

    async def test_done_resets_count_and_default_limit_rejects_turn_thirteen(self):
        await self.subscribe()
        for n in range(1, 13):
            prior = fx._key(n - 1) if n > 1 else None
            receipt = await self.wake_dot(idempotency_key=fx._key(n), continue_from_key=prior)
            self.assertEqual(receipt["turn_no"], n)
            if n % 2:
                self.write(receipt, status="blocked", blocker={"code": "x", "raw_error": "fixture failure"})
            else:
                self.write(receipt)
            self.assertEqual((await self.dot_status(idempotency_key=fx._key(n)))["consecutive_blocked"], n % 2)
        last = await self.wake_dot(idempotency_key=fx._key(13), continue_from_key=fx._key(12))
        self.assertEqual(last["error_code"], "MAX_TURNS_EXCEEDED")
        await self.drain()
        self.assertEqual(self.send.await_count, 12)

    async def test_transport_not_selectable_in_tool_or_admin(self):
        tools = {tool.name: tool for tool in await self.mcp_a.list_tools()}
        wake = tools["wake_dot_review"]
        self.assertNotIn("delivery_mode", wake.inputSchema["properties"])
        self.assertIn("official MCP Events", wake.description)
        self.assertIn("subagent_count", wake.inputSchema["properties"])
        self.assertIn("wait_s=35", wake.description)
        self.assertIn("native background", tools["get_dot_review_status"].description)
        for settings in ({"delivery_mode": "browser"}, {"dot_start_url": "https://example.invalid/"}):
            res = await self.cockpit_action({"op": "set_dot_wakeup", **settings})
            self.assertEqual((res.status_code, res.json()["error_code"]), (400, "INVALID_DOT_SETTING"))
        self.assertFalse((self.root / ".agent_workspace").exists())
        self.send.assert_not_awaited()

    async def test_wait_s_cap_35_and_event_delivery_permanent_failure_terminates_status(self):
        # 1. wait_s=36 拒绝，wait_s=35 放行
        await self.subscribe()
        self.send.return_value = 410
        first = await self.wake_dot(idempotency_key=fx._key(31))
        self.assertEqual(first["delivery"], "event_registered")
        await self.drain()

        bad_wait = await self.dot_status(idempotency_key=fx._key(31), wait_s=36)
        self.assertEqual((bad_wait["status_code"], bad_wait["error_code"]), (400, "INVALID_DOT_QUERY"))

        # 2. 410 订阅失效后，wait_s=35 不应空等，直接返回终态 failed
        t0 = time.monotonic()
        gone = await self.dot_status(idempotency_key=fx._key(31), wait_s=35)
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertTrue(gone["terminal"])
        self.assertFalse(gone["result_ready"])
        self.assertEqual(gone["delivery"], "failed")
        self.assertEqual(gone["result_state"], "failed")
        self.assertEqual(gone["error_code"], "DOT_EVENT_SUBSCRIPTION_GONE")
        self.assertEqual(gone["status_code"], 410)

        # 3. 400 永久失败同步终态；但若合法 result.json 已落盘，仍优先返回 result_ready=True
        await self.subscribe()
        self.send.return_value = 400
        second = await self.wake_dot(idempotency_key=fx._key(32))
        await self.drain()
        failed = await self.dot_status(idempotency_key=fx._key(32), wait_s=35)
        self.assertTrue(failed["terminal"])
        self.assertEqual((failed["delivery"], failed["result_state"], failed["error_code"]),
                         ("failed", "failed", "DOT_EVENT_DELIVERY_FAILED"))

        self.write(second, answer="先到先得的有效结果")
        ready = await self.dot_status(idempotency_key=fx._key(32), wait_s=0)
        self.assertTrue(ready["result_ready"])
        self.assertEqual((ready["result_state"], ready["result_status"], ready["answer"]),
                         ("ready", "done", "先到先得的有效结果"))

    async def test_remote_unsubscribe_before_first_send_closes_as_failed_and_accepts_late_result(self):
        await self.subscribe()
        with patch.object(self.sink, "_schedule"):
            first = await self.wake_dot(idempotency_key=fx._key(41))
        self.assertEqual(first["delivery"], "event_registered")
        await self.sink.request("events/unsubscribe", dict(self.params))
        await self.drain()

        t0 = time.monotonic()
        status = await self.dot_status(idempotency_key=fx._key(41), wait_s=35)
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertTrue(status["terminal"])
        self.assertFalse(status["result_ready"])
        self.assertEqual(
            (status["delivery"], status["result_state"], status["error_code"], status["status_code"]),
            ("failed", "failed", "DOT_EVENT_SUBSCRIPTION_INACTIVE", 409),
        )
        replay = await self.wake_dot(idempotency_key=fx._key(41))
        self.assertTrue(replay["duplicate"])
        self.assertEqual(replay["delivery"], "failed")
        self.send.assert_not_awaited()

        self.write(first, answer="撤订后迟到的有效结果")
        ready = await self.dot_status(idempotency_key=fx._key(41), wait_s=0)
        self.assertTrue(ready["result_ready"])
        self.assertEqual((ready["result_state"], ready["result_status"], ready["answer"]),
                         ("ready", "done", "撤订后迟到的有效结果"))

    async def test_remote_unsubscribe_during_backoff_marks_uncertain_without_resend(self):
        await self.subscribe()
        self.send.return_value = 503
        entered, release = asyncio.Event(), asyncio.Event()
        real_sleep = asyncio.sleep

        async def paused_sleep(delay):
            entered.set()
            await release.wait()
            await real_sleep(0)

        with patch.object(events.asyncio, "sleep", side_effect=paused_sleep):
            try:
                first = await self.wake_dot(idempotency_key=fx._key(42))
                await asyncio.wait_for(entered.wait(), 3)
                await self.sink.request("events/unsubscribe", dict(self.params))
            finally:
                release.set()
            await self.drain()

        self.assertEqual(self.send.await_count, 1)
        t0 = time.monotonic()
        status = await self.dot_status(idempotency_key=fx._key(42), wait_s=35)
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertTrue(status["terminal"])
        self.assertFalse(status["result_ready"])
        self.assertEqual(
            (status["delivery"], status["result_state"], status["error_code"], status["status_code"]),
            ("uncertain", "uncertain", "DOT_EVENT_DELIVERY_UNCERTAIN", 409),
        )
        replay = await self.wake_dot(idempotency_key=fx._key(42))
        self.assertTrue(replay["duplicate"])
        self.assertEqual(replay["delivery"], "uncertain")
        self.assertEqual(self.send.await_count, 1)

        self.write(first, answer="退避撤订后迟到的有效结果")
        ready = await self.dot_status(idempotency_key=fx._key(42), wait_s=0)
        self.assertTrue(ready["result_ready"])
        self.assertEqual((ready["result_state"], ready["result_status"], ready["answer"]),
                         ("ready", "done", "退避撤订后迟到的有效结果"))

    async def test_remote_subscription_replacement_closes_unsent_preserves_received_and_never_resends(self):
        await self.subscribe()
        received = await self.wake_dot(idempotency_key=fx._key(43))
        await self.drain()
        self.assertEqual(self.send.await_count, 1)

        with patch.object(self.sink, "_schedule"):
            unsent = await self.wake_dot(idempotency_key=fx._key(44))

        replacement_delivery = {**self.params["delivery"], "url": self.params["delivery"]["url"] + "/replacement"}
        await self.subscribe(delivery=replacement_delivery)
        self.assertEqual(self.send.await_count, 1)

        still_waiting = await self.dot_status(idempotency_key=fx._key(43), wait_s=0)
        self.assertEqual((still_waiting["delivery"], still_waiting["result_state"], still_waiting["terminal"]),
                         ("event_registered", "waiting", False))
        self.write(received, answer="换订前已接收的结果")
        done = await self.dot_status(idempotency_key=fx._key(43), wait_s=0)
        self.assertTrue(done["result_ready"])
        self.assertEqual(done["answer"], "换订前已接收的结果")

        t0 = time.monotonic()
        closed = await self.dot_status(idempotency_key=fx._key(44), wait_s=35)
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertTrue(closed["terminal"])
        self.assertEqual(
            (closed["delivery"], closed["result_state"], closed["error_code"], closed["status_code"]),
            ("failed", "failed", "DOT_EVENT_SUBSCRIPTION_INACTIVE", 409),
        )
        self.write(unsent, answer="换订后仍可采信的结果")
        late = await self.dot_status(idempotency_key=fx._key(44), wait_s=0)
        self.assertTrue(late["result_ready"])
        self.assertEqual(late["answer"], "换订后仍可采信的结果")
        self.assertEqual(self.send.await_count, 1)

    async def test_receipt_write_failure_reconciles_on_status_query_and_restart_without_resend(self):
        await self.subscribe()
        self.send.return_value = 413
        with patch.object(self.dot_access, "record_event_delivery_failure", side_effect=OSError("receipt db fail")):
            first = await self.wake_dot(idempotency_key=fx._key(45))
            await self.drain()
        self.assertEqual(self.send.await_count, 1)
        self.assertIn(first["attempt_id"], self.sink._read_terminal_sync())

        # 查询路径自动按终态账本补齐收据，即使尚未重启也不应永久 waiting
        self.dot_access.receipts.clear()
        status = await self.dot_status(idempotency_key=fx._key(45), wait_s=35)
        self.assertTrue(status["terminal"])
        self.assertEqual(
            (status["delivery"], status["result_state"], status["error_code"], status["status_code"]),
            ("failed", "failed", "DOT_EVENT_DELIVERY_FAILED", 413),
        )
        # 重启恢复清理对账账本且严禁重发
        await self.sink.close()
        self.sink = events.ReviewEvents(self.dot_access.ctx)
        self.runtime["review_events"] = self.sink
        self.addAsyncCleanup(self.sink.close)
        await self.sink.start()
        await self.drain()
        self.assertEqual(self.sink._read_terminal_sync(), {})
        self.assertEqual(self.send.await_count, 1)

    async def test_same_subscription_cross_generation_reregister_closes_old_pending_without_resend(self):
        await self.subscribe()
        with patch.object(self.sink, "_schedule"):
            old_req = await self.wake_dot(idempotency_key=fx._key(46))

        # 模拟授权代次轮换（如关闭后重新开启）且旧订阅尚未被后台清理，同 ID 跨代重登
        self.sink.db.set_meta(events._DOT_EPOCH, "rotated_epoch_next")
        await self.subscribe()
        self.assertEqual(self.send.await_count, 0)

        t0 = time.monotonic()
        closed = await self.dot_status(idempotency_key=fx._key(46), wait_s=35)
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertTrue(closed["terminal"])
        self.assertEqual(
            (closed["delivery"], closed["result_state"], closed["error_code"], closed["status_code"]),
            ("failed", "failed", "DOT_EVENT_SUBSCRIPTION_INACTIVE", 409),
        )
        # 迟到的有效结果仍具权威性且零补发
        self.write(old_req, answer="跨代重登后迟到结果仍可采信")
        late = await self.dot_status(idempotency_key=fx._key(46), wait_s=0)
        self.assertTrue(late["result_ready"])
        self.assertEqual(late["answer"], "跨代重登后迟到结果仍可采信")
        self.assertEqual(self.send.await_count, 0)

    async def test_finish_store_committed_before_cancel_preserves_terminal_sync_ledger(self):
        await self.subscribe()
        with patch.object(self.sink, "_schedule"):
            req = await self.wake_dot(idempotency_key=fx._key(47))

        records = self.sink._read()
        sid = next(iter(records))
        attempt_id = req["attempt_id"]
        records[sid].setdefault("retry", {})[attempt_id] = {"attempts": 1, "next_at": 0}
        real_store = self.sink._store

        async def _store_then_cancel(recs, *args, **kwargs):
            await real_store(recs, *args, **kwargs)
            raise asyncio.CancelledError("simulated shutdown cancel after commit")

        with patch.object(self.sink, "_store", side_effect=_store_then_cancel):
            with self.assertRaises(asyncio.CancelledError):
                await self.sink._finish(records, sid, attempt_id, "exhausted", 0, "interrupted")

        # 快照已移除 pending，即使发生取消也不得误删终态对账账本
        self.assertIn(attempt_id, self.sink._read_terminal_sync())

        # 重启后自动按对账账本补齐收据且零补发
        await self.sink.close()
        self.sink = events.ReviewEvents(self.dot_access.ctx)
        self.runtime["review_events"] = self.sink
        self.addAsyncCleanup(self.sink.close)
        await self.sink.start()
        await self.drain()
        self.assertEqual(self.sink._read_terminal_sync(), {})
        self.assertEqual(self.send.await_count, 0)
        self.dot_access.receipts.clear()
        status = await self.dot_status(idempotency_key=fx._key(47), wait_s=0)
        self.assertTrue(status["terminal"])
        self.assertEqual(
            (status["delivery"], status["result_state"], status["error_code"]),
            ("failed", "failed", "DOT_EVENT_DELIVERY_EXHAUSTED"),
        )
