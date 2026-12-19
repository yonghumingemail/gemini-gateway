"""Wave 3B 回归测试：M14（日志页片跨界脱敏）与 Minor 3（管理台 SSE/快照/重放通道筛选一致性）。"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from starlette.applications import Starlette
from starlette.testclient import TestClient

_GATEWAY_ROOT = Path(__file__).resolve().parents[1]
if str(_GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(_GATEWAY_ROOT))

from admin import session_token
from admin.context import AdminContext
from admin.event_bus import (
    StateEventBus,
    event_channel_matches,
    normalize_event_channel,
    normalize_filter_channel,
)
from admin.routes_live import build_routes as build_live_routes
from admin.routes_monitor import build_routes as build_monitor_routes
from admin.routes_tasks import _iter_redacted_log, _reverse_log
from config import GatewayConfig
from jobs import JobManager, read_redacted_log_slice, redact_text_slice_with_context
from redact import redact_secrets


def _build_synthetic_secret_log() -> tuple[str, list[str]]:
    """构造含人工占位敏感串与跨行 PEM 私钥块的合成日志及明文禁现列表。"""
    pem_line_1 = "MIIE_FAKE_PLACEHOLDER_KEY_BODY_LINE_0001_ABCDEF0123456789"
    pem_line_2 = "MIIE_FAKE_PLACEHOLDER_KEY_BODY_LINE_0002_ZYXWVU9876543210"
    api_secret = "DUMMY_PLACEHOLDER_API_SECRET_9876543210"
    bearer_secret = "DUMMY_BEARER_TOKEN_1234567890ABCDEF"
    url_secret = "DUMMY_URL_PASS_998877"
    gh_token = "ghp_" + "DUMMYPLACEHOLDERTOKEN1234567890"

    # 刻意安排长度使 500 字节分页切点命中敏感串内部与 PEM 块内部
    pad_a = "A" * 470
    pad_b = "B" * 440
    pad_c = "C" * 420
    text = (
        f"header-line-0\n"
        f"{pad_a}\n"
        f"API_KEY={api_secret}\n"
        f"{pad_b}\n"
        f"Authorization: Bearer {bearer_secret}\n"
        f"endpoint=https://demo_user:{url_secret}@example.invalid/v1\n"
        f"token={gh_token}\n"
        f"{pad_c}\n"
        f"before-pem\n"
        f"{'-----BEGIN ' + 'RSA PRIVATE KEY-----'}\n"
        f"{pem_line_1}\n"
        f"{pem_line_2}\n"
        f"-----END RSA PRIVATE KEY-----\n"
        f"after-pem-tail\n"
    )
    forbidden = [
        api_secret,
        "API_SECRET_9876543210",
        bearer_secret,
        "1234567890ABCDEF",
        url_secret,
        gh_token,
        "PLACEHOLDERTOKEN1234567890",
        pem_line_1,
        pem_line_2,
    ]
    return text, forbidden


def _create_fake_job(jm: JobManager, job_id: str, log_bytes: bytes, state: str = "completed") -> Path:
    jdir = jm.jobs_dir / job_id
    jdir.mkdir(parents=True, exist_ok=True)
    log_path = jdir / "output.log"
    log_path.write_bytes(log_bytes)
    meta = {
        "job_id": job_id,
        "kind": "command",
        "profile": "",
        "command": "echo test",
        "state": state,
        "exit_code": 0 if state == "completed" else None,
        "duration_ms": 10,
        "idle_seconds": 0.0,
        "created_at": 1700000000.0,
        "finished_at": 1700000001.0 if state == "completed" else None,
    }
    (jdir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return log_path


class TestLogCrossBoundaryRedaction(unittest.TestCase):
    """M14：日志页片跨界脱敏一致性与字节游标稳定性验证。"""

    def test_job_output_paginated_matches_full_redaction(self) -> None:
        raw_text, forbidden = _build_synthetic_secret_log()
        raw_bytes = raw_text.encode("utf-8")
        expected_full = redact_secrets(raw_text)

        with tempfile.TemporaryDirectory() as td:
            jm = JobManager(Path(td) / "data", channel_id="gemini", mark_orphaned=False)
            _create_fake_job(jm, "job_m14_pages", raw_bytes)

            async def _collect_pages() -> tuple[list[str], list[tuple[int, int]]]:
                pages: list[str] = []
                spans: list[tuple[int, int]] = []
                offset = 0
                while offset < len(raw_bytes):
                    res = await jm.get_job_output(
                        "job_m14_pages", offset=offset, wait_s=0, max_chars=500,
                    )
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["offset"], offset)
                    self.assertEqual(res["total_bytes"], len(raw_bytes))
                    nxt = res["next_offset"]
                    self.assertGreater(nxt, offset)
                    for secret in forbidden:
                        self.assertNotIn(secret, res["output"])
                    pages.append(res["output"])
                    spans.append((offset, nxt))
                    offset = nxt
                    if offset >= len(raw_bytes):
                        self.assertTrue(res["eof"])
                return pages, spans

            pages, spans = asyncio.run(_collect_pages())
            self.assertGreaterEqual(len(pages), 3)
            self.assertEqual(spans[0][0], 0)
            self.assertEqual(spans[-1][1], len(raw_bytes))
            self.assertEqual("".join(pages), expected_full)

    def test_read_redacted_log_slice_exact_secret_midpoint_splits(self) -> None:
        raw_text, forbidden = _build_synthetic_secret_log()
        raw_bytes = raw_text.encode("utf-8")
        expected_full = redact_secrets(raw_text)

        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "output.log"
            log_path.write_bytes(raw_bytes)

            # 刻意将切点落在 API_KEY、Bearer、ghp_、PEM 内部
            cut_points = [
                0,
                raw_bytes.index(b"API_SECRET_9876543210"),
                raw_bytes.index(b"1234567890ABCDEF"),
                raw_bytes.index(b"PLACEHOLDERTOKEN1234567890"),
                raw_bytes.index(b"KEY_BODY_LINE_0001"),
                raw_bytes.index(b"KEY_BODY_LINE_0002"),
                len(raw_bytes),
            ]
            chunks: list[str] = []
            for a, b in zip(cut_points, cut_points[1:]):
                text, aligned_start, stop, total = read_redacted_log_slice(log_path, a, b - a)
                self.assertEqual(aligned_start, a)
                self.assertEqual(stop, b)
                self.assertEqual(total, len(raw_bytes))
                for secret in forbidden:
                    self.assertNotIn(secret, text)
                chunks.append(text)
            self.assertEqual("".join(chunks), expected_full)

    def test_monitor_process_tail_route_redacts_across_page_boundaries(self) -> None:
        raw_text, forbidden = _build_synthetic_secret_log()
        raw_bytes = raw_text.encode("utf-8")
        expected_full = redact_secrets(raw_text)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = GatewayConfig(
                project_root=root,
                data_dir=root / "data",
                login_password="test-m14-password",
                port=8787,
                public_base_url="http://127.0.0.1:8787",
                allow_write=False,
            )
            jm = JobManager(cfg.data_dir, channel_id="gemini", mark_orphaned=False)
            _create_fake_job(jm, "job_tail_m14", raw_bytes)

            ctx = AdminContext(
                config=cfg,
                job_manager=jm,
                projects_path=root / "projects.json",
                event_bus=StateEventBus(epoch=100),
            )
            app = Starlette(routes=build_monitor_routes(ctx))
            client = TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
            client.cookies.set(cfg.session_cookie, session_token(cfg.login_password))
            csrf = {"X-Gateway-CSRF": "1"}

            # 使用精确切在敏感串中间的 max_bytes 逐页拉取
            split_at = raw_bytes.index(b"API_SECRET_9876543210")
            r1 = client.get(
                f"/admin/api/monitor/processes/job_tail_m14/tail?offset=0&max_bytes={split_at}",
                headers=csrf,
            )
            self.assertEqual(r1.status_code, 200)
            b1 = r1.json()
            self.assertEqual(b1["offset"], 0)
            self.assertEqual(b1["next_offset"], split_at)
            self.assertEqual(b1["total_bytes"], len(raw_bytes))
            self.assertFalse(b1["eof"])

            r2 = client.get(
                f"/admin/api/monitor/processes/job_tail_m14/tail?offset={split_at}&max_bytes={len(raw_bytes)}",
                headers=csrf,
            )
            self.assertEqual(r2.status_code, 200)
            b2 = r2.json()
            self.assertEqual(b2["offset"], split_at)
            self.assertEqual(b2["next_offset"], len(raw_bytes))
            self.assertTrue(b2["eof"])

            joined = "\n".join(b1["lines"] + b2["lines"])
            for secret in forbidden:
                self.assertNotIn(secret, joined)
            self.assertIn("[REDACTED]", joined)
            self.assertIn("[REDACTED_PRIVATE_KEY]", joined)
            # 第 2 页从被脱敏行尾的 "\n" 开始，splitlines() 首位为空行；过滤该空行后与全量脱敏行完全一致
            merged_lines = b1["lines"] + (b2["lines"][1:] if b2["lines"] and b2["lines"][0] == "" else b2["lines"])
            self.assertEqual(merged_lines, expected_full.splitlines())

    def test_tasks_reverse_log_and_iter_redacted_log(self) -> None:
        raw_text, forbidden = _build_synthetic_secret_log()
        raw_bytes = raw_text.encode("utf-8")
        expected_full = redact_secrets(raw_text)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jm = JobManager(root / "data", channel_id="gemini", mark_orphaned=False)
            log_path = _create_fake_job(jm, "task_rev_m14", raw_bytes)

            dispatcher = SimpleNamespace(
                _default_channel="gemini",
                _load_task=lambda tid: {"task_id": tid, "channel": "gemini", "state": "succeeded"},
                _get_job_manager=lambda _ch: jm,
            )

            # 逆向分页：每次读 400 字节直到回到 0，拼接结果应与全量脱敏一致
            end = len(raw_bytes)
            rev_chunks: list[str] = []
            while end > 0:
                status, body = _reverse_log(dispatcher, "task_rev_m14", "gemini", 400, None, end)
                self.assertEqual(status, 200)
                self.assertEqual(body["end_offset"], end)
                self.assertEqual(body["total_bytes"], len(raw_bytes))
                for secret in forbidden:
                    self.assertNotIn(secret, body["log"])
                rev_chunks.append(body["log"])
                self.assertLess(body["start_offset"], end)
                end = body["start_offset"]
            rev_chunks.reverse()
            self.assertEqual("".join(rev_chunks), expected_full)

            # 验证 _iter_redacted_log 对跨 64KB chunk 的 PEM 与超长无换行敏感串不重复占位、不泄明文
            huge_unbroken_path = root / "huge_unbroken.log"
            pem_block = (
                "-----BEGIN " + "RSA PRIVATE KEY-----\n"
                + ("MIIE_HUGE_PEM_LINE_SECRET_0123456789\n" * 2200)
                + "-----END RSA PRIVATE KEY-----\n"
            )
            unbroken_secret = "DUMMY_UNBROKEN_LINE_SECRET_999988887777"
            # 构造 >256KB 无换行行，使强制切分点落在 API_KEY=... 附近
            unbroken_line = ("x" * (256 * 1024 - 4100)) + f" API_KEY={unbroken_secret} " + ("y" * 5000)
            huge_content = pem_block + unbroken_line
            huge_unbroken_path.write_text(huge_content, encoding="utf-8")

            streamed = b"".join(_iter_redacted_log(huge_unbroken_path)).decode("utf-8")
            self.assertEqual(streamed.count("[REDACTED_PRIVATE_KEY]"), 1)
            self.assertNotIn("MIIE_HUGE_PEM_LINE_SECRET", streamed)
            self.assertNotIn(unbroken_secret, streamed)
            self.assertIn("API_KEY=[REDACTED]", streamed)

    def test_redact_text_slice_with_context_preserves_literal_marker(self) -> None:
        text = "prefix [REDACTED] middle API_KEY=DUMMY_SECRET_123456 end"
        cut = text.index("SECRET_123456")
        p1 = redact_text_slice_with_context("", text[:cut], text[cut:])
        p2 = redact_text_slice_with_context(text[:cut], text[cut:], "")
        self.assertEqual(p1 + p2, redact_secrets(text))


class TestAdminLiveChannelFilter(unittest.TestCase):
    """Minor 3：管理台初始快照、replay 重放与实时 SSE 推送通道筛选一致性验证。"""

    def test_event_bus_channel_normalization_and_matching(self) -> None:
        self.assertEqual(normalize_filter_channel(None), "all")
        self.assertEqual(normalize_filter_channel(""), "all")
        self.assertEqual(normalize_filter_channel("all"), "all")
        self.assertEqual(normalize_filter_channel("a"), "gemini")
        self.assertEqual(normalize_filter_channel("b"), "chatgpt")

        self.assertEqual(normalize_event_channel(None), "gemini")
        self.assertEqual(normalize_event_channel(""), "gemini")
        self.assertEqual(normalize_event_channel("a"), "gemini")
        self.assertEqual(normalize_event_channel("b"), "chatgpt")
        self.assertEqual(normalize_event_channel("all"), "all")
        self.assertEqual(normalize_event_channel("global"), "all")

        self.assertTrue(event_channel_matches("gemini", "gemini"))
        self.assertTrue(event_channel_matches("gemini", "all"))
        self.assertFalse(event_channel_matches("gemini", "chatgpt"))
        self.assertTrue(event_channel_matches("chatgpt", "b"))
        self.assertFalse(event_channel_matches("chatgpt", "gemini"))
        self.assertTrue(event_channel_matches("all", "gemini"))
        self.assertTrue(event_channel_matches("all", "chatgpt"))
        self.assertTrue(event_channel_matches("all", "all"))

    def test_event_bus_subscribe_and_replay_isolate_channels(self) -> None:
        async def _run() -> None:
            bus = StateEventBus(epoch=77)
            sub_gem = bus.subscribe(topics=["core", "global_logs"], channel="gemini")
            sub_gpt = bus.subscribe(topics=["core", "global_logs"], channel="b")
            sub_all = bus.subscribe(topics=["core", "global_logs"], channel="all")

            base_id = f"{bus.epoch}:0"
            bus.publish("core", "gem_ev", {"id_tag": "g1"}, channel="gemini")
            bus.publish("core", "gpt_ev", {"id_tag": "c1"}, channel="chatgpt")
            bus.publish("global_logs", "global_logs:append", {"lines": ["shared"]}, channel="all")

            def _drain(sub) -> list[str]:
                out: list[str] = []
                while not sub.queue.empty():
                    ev = sub.queue.get_nowait()
                    out.append(str(ev.get("type")))
                return out

            self.assertEqual(_drain(sub_gem), ["gem_ev", "global_logs:append"])
            self.assertEqual(_drain(sub_gpt), ["gpt_ev", "global_logs:append"])
            self.assertEqual(_drain(sub_all), ["gem_ev", "gpt_ev", "global_logs:append"])

            resync_g, missed_g = bus.replay_since(base_id, topics=["core", "global_logs"], channel="gemini")
            resync_c, missed_c = bus.replay_since(base_id, topics=["core", "global_logs"], channel="chatgpt")
            resync_a, missed_a = bus.replay_since(base_id, topics=["core", "global_logs"], channel="all")
            self.assertFalse(resync_g)
            self.assertFalse(resync_c)
            self.assertFalse(resync_a)
            self.assertEqual([e["type"] for e in missed_g], ["gem_ev", "global_logs:append"])
            self.assertEqual([e["type"] for e in missed_c], ["gpt_ev", "global_logs:append"])
            self.assertEqual([e["type"] for e in missed_a], ["gem_ev", "gpt_ev", "global_logs:append"])

        asyncio.run(_run())

    def test_sse_route_snapshot_replay_and_live_filter_consistency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "proj"
            proj.mkdir()
            (root / "projects.json").write_text(
                json.dumps({"default": "proj", "projects": {"proj": str(proj)}}),
                encoding="utf-8",
            )
            cfg_gem = GatewayConfig(
                project_root=proj,
                data_dir=root / "data_gem",
                login_password="test-sse-password",
                port=8787,
                public_base_url="http://127.0.0.1:8787",
                allow_write=False,
            )
            cfg_gpt = GatewayConfig(
                project_root=proj,
                data_dir=root / "data_gpt",
                login_password="test-sse-password",
                port=8787,
                public_base_url="http://127.0.0.1:8787",
                allow_write=False,
            )
            auth_cookie = f"{cfg_gem.session_cookie}={session_token(cfg_gem.login_password)}"
            jm_gem = JobManager(cfg_gem.data_dir, channel_id="gemini", mark_orphaned=False)
            jm_gpt = JobManager(cfg_gpt.data_dir, channel_id="chatgpt", mark_orphaned=False)
            bus = StateEventBus(epoch=500)

            ctx = AdminContext(
                config=cfg_gem,
                job_manager=jm_gem,
                projects_path=root / "projects.json",
                extra_channels={"chatgpt": {"config": cfg_gpt, "job_manager": jm_gpt}},
                event_bus=bus,
            )
            app = Starlette(routes=build_live_routes(ctx))

            async def _collect_sse(
                cur_bus: StateEventBus,
                path: str,
                headers: dict[str, str] | None = None,
                *,
                publish_after_snapshot=None,
                expect_updates: int = 0,
            ):
                ctx.event_bus = cur_bus
                events: list[tuple[str, dict]] = []
                sent_request = False
                done_ev = asyncio.Event()
                published = False
                buf = ""
                status_code = 0

                def _parse_current() -> list[tuple[str, dict]]:
                    parsed: list[tuple[str, dict]] = []
                    for block in buf.split("\n\n"):
                        ev_name = ""
                        ev_data = ""
                        for line in block.splitlines():
                            if line.startswith("event: "):
                                ev_name = line[7:].strip()
                            elif line.startswith("data: "):
                                ev_data = line[6:].strip()
                        if ev_name and ev_data:
                            parsed.append((ev_name, json.loads(ev_data)))
                    return parsed

                async def receive():
                    nonlocal sent_request
                    if not sent_request:
                        sent_request = True
                        return {"type": "http.request", "body": b"", "more_body": False}
                    await done_ev.wait()
                    return {"type": "http.disconnect"}

                async def send(msg):
                    nonlocal buf, status_code, published
                    if msg["type"] == "http.response.start":
                        status_code = int(msg["status"])
                    elif msg["type"] == "http.response.body":
                        buf += msg.get("body", b"").decode("utf-8")
                        parsed = _parse_current()
                        if publish_after_snapshot is not None and not published:
                            if any(n == "snapshot" for n, _ in parsed):
                                published = True
                                publish_after_snapshot()
                        update_cnt = sum(1 for n, _ in parsed if n == "update")
                        if update_cnt >= expect_updates and (publish_after_snapshot is None or published):
                            cur_bus.close()
                            done_ev.set()

                merged_headers = {
                    "host": "127.0.0.1:8787",
                    "cookie": auth_cookie,
                    "x-gateway-csrf": "1",
                    "sec-fetch-site": "same-origin",
                }
                merged_headers.update({k.lower(): v for k, v in (headers or {}).items()})
                raw_headers = [(k.encode("ascii"), v.encode("ascii")) for k, v in merged_headers.items()]
                q = path.split("?", 1)[1] if "?" in path else ""
                p = path.split("?", 1)[0]
                scope = {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": "GET",
                    "scheme": "http",
                    "path": p,
                    "raw_path": p.encode("ascii"),
                    "query_string": q.encode("ascii"),
                    "headers": raw_headers,
                    "client": ("127.0.0.1", 12345),
                    "server": ("127.0.0.1", 8000),
                }

                async def _watchdog():
                    await asyncio.sleep(2.0)
                    cur_bus.close()
                    done_ev.set()

                wd = asyncio.create_task(_watchdog())
                try:
                    await app(scope, receive, send)
                finally:
                    wd.cancel()
                    try:
                        await wd
                    except asyncio.CancelledError:
                        pass
                events = _parse_current()
                return status_code, events

            async def _run_all_cases():
                # 1) 初始快照 + 实时 SSE（channel=gemini）：不应混入 chatgpt 事件，但保留 global(all) 事件
                def _pub_live():
                    bus.publish("core", "gem_live", {"k": 1}, channel="gemini")
                    bus.publish("core", "gpt_live", {"k": 2}, channel="chatgpt")
                    bus.publish("global_logs", "global_logs:append", {"lines": ["g"]}, channel="all")

                st, evs = await _collect_sse(
                    bus,
                    "/admin/events?channel=gemini&topics=core,global_logs",
                    publish_after_snapshot=_pub_live,
                    expect_updates=2,
                )
                self.assertEqual(st, 200)
                snap = [d for n, d in evs if n == "snapshot"]
                self.assertEqual(len(snap), 1)
                self.assertNotIn("channels", snap[0])
                self.assertNotEqual(snap[0].get("channel"), "chatgpt")
                live_types = [d.get("type") for n, d in evs if n == "update"]
                self.assertEqual(live_types, ["gem_live", "global_logs:append"])

                # 2) replay 断线补推（channel=b -> chatgpt）：只补推 chatgpt 与 global(all)，绝不补推 gemini
                bus2 = StateEventBus(epoch=600)
                bus2.publish("core", "gem_hist", {"k": 1}, channel="gemini")
                bus2.publish("core", "gpt_hist", {"k": 2}, channel="chatgpt")
                bus2.publish("global_logs", "global_logs:append", {"lines": ["g2"]}, channel="all")
                st_gpt, evs_gpt = await _collect_sse(
                    bus2,
                    "/admin/events?channel=b&topics=core,global_logs",
                    headers={"Last-Event-ID": "600:0"},
                    expect_updates=2,
                )
                self.assertEqual(st_gpt, 200)
                self.assertEqual(
                    [d.get("type") for n, d in evs_gpt if n == "update"],
                    ["gpt_hist", "global_logs:append"],
                )

                # 3) all 视图初始快照含双通道 + replay 保留全部通道事件
                bus3 = StateEventBus(epoch=700)
                st_all_snap, evs_all_snap = await _collect_sse(
                    bus3,
                    "/admin/events?channel=all&topics=core,global_logs",
                    expect_updates=0,
                )
                self.assertEqual(st_all_snap, 200)
                all_snaps = [d for n, d in evs_all_snap if n == "snapshot"]
                self.assertEqual(len(all_snaps), 1)
                self.assertIn("gemini", all_snaps[0].get("channels", {}))
                self.assertIn("chatgpt", all_snaps[0].get("channels", {}))

                bus4 = StateEventBus(epoch=800)
                bus4.publish("core", "gem_all", {}, channel="gemini")
                bus4.publish("core", "gpt_all", {}, channel="chatgpt")
                bus4.publish("global_logs", "global_logs:append", {"lines": ["g3"]}, channel="all")
                st_all, evs_all = await _collect_sse(
                    bus4,
                    "/admin/events?channel=all&topics=core,global_logs",
                    headers={"Last-Event-ID": "800:0"},
                    expect_updates=3,
                )
                self.assertEqual(st_all, 200)
                self.assertEqual(
                    [d.get("type") for n, d in evs_all if n == "update"],
                    ["gem_all", "gpt_all", "global_logs:append"],
                )

            asyncio.run(_run_all_cases())

            # 4) 未知通道直接 400
            client = TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000))
            client.cookies.set(cfg_gem.session_cookie, session_token(cfg_gem.login_password))
            r_bad = client.get("/admin/events?channel=nonexistent", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_bad.status_code, 400)

    def test_redact_object_composite_cookie_redacts_all_pairs(self) -> None:
        import redact

        out = redact.redact_object(
            {"Cookie": "gw_auth=gw_tok_123; sessionid=sess_secret_999; sid=other_tok"}
        )
        assert isinstance(out, dict)
        cookie_val = str(out["Cookie"])
        self.assertIn("gw_auth=[REDACTED]", cookie_val)
        self.assertIn("sessionid=[REDACTED]", cookie_val)
        self.assertIn("sid=[REDACTED]", cookie_val)
        self.assertNotIn("gw_tok_123", cookie_val)
        self.assertNotIn("sess_secret_999", cookie_val)
        self.assertNotIn("other_tok", cookie_val)

        # 非标准/畸形 Cookie 值（包含非 key=value 段或非法键名）必须整值脱敏，不得透出原文
        for bad_cookie in (
            "gw_auth=ok; raw_bearer_secret_token_xyz",
            "gw_auth=ok; bad key=secret_part_123",
            "gw_auth=ok; =empty_key_secret_456",
        ):
            malformed = redact.redact_object({"Cookie": bad_cookie})
            assert isinstance(malformed, dict)
            self.assertEqual(malformed["Cookie"], "[REDACTED]")
            self.assertNotIn("secret", str(malformed["Cookie"]))

    def test_gw_admin_session_cookie_redaction_and_log_slice(self) -> None:
        import redact

        # 1) 结构化对象：裸键、混合 Cookie 头、畸形 Cookie 与 Set-Cookie 响应头
        bare_obj = redact.redact_object({"gw_admin_session": "admin_sess_raw_987654"})
        assert isinstance(bare_obj, dict)
        self.assertEqual(bare_obj["gw_admin_session"], "[REDACTED]")

        bare_sub_obj = redact.redact_object(
            {"x_gw_admin_session": "admin_sess_raw_987654"},
            match_sensitive_key_substrings=True,
        )
        assert isinstance(bare_sub_obj, dict)
        self.assertEqual(bare_sub_obj["x_gw_admin_session"], "[REDACTED]")

        mixed_cookie_obj = redact.redact_object(
            {
                "Cookie": "gw_auth=gw_tok_1234; gw_admin_session=admin_tok_5678; sessionid=sess_secret_999",
                "Set-Cookie": "gw_admin_session=admin_tok_5678; HttpOnly; SameSite=Strict; Path=/admin",
            }
        )
        assert isinstance(mixed_cookie_obj, dict)
        cookie_val = str(mixed_cookie_obj["Cookie"])
        self.assertIn("gw_auth=[REDACTED]", cookie_val)
        self.assertIn("gw_admin_session=[REDACTED]", cookie_val)
        self.assertIn("sessionid=[REDACTED]", cookie_val)
        self.assertNotIn("gw_tok_1234", cookie_val)
        self.assertNotIn("admin_tok_5678", cookie_val)
        self.assertNotIn("sess_secret_999", cookie_val)
        self.assertEqual(mixed_cookie_obj["Set-Cookie"], "[REDACTED]")

        malformed_admin = redact.redact_object(
            {"Cookie": "gw_admin_session=ok; raw_bearer_secret_token_xyz"}
        )
        assert isinstance(malformed_admin, dict)
        self.assertEqual(malformed_admin["Cookie"], "[REDACTED]")

        # 2) 日志文本（常规模式、严格模式与跨页片中点切分）：覆盖裸键值、混合 Cookie 与 Set-Cookie
        admin_secret = "DUMMY_ADMIN_SESSION_SECRET_9876543210"
        oauth_secret = "DUMMY_OAUTH_COOKIE_SECRET_1234567890"
        raw_log = (
            f"bare gw_admin_session={admin_secret}\n"
            f"Cookie: gw_auth={oauth_secret}; gw_admin_session={admin_secret}; theme=dark\n"
            f"Set-Cookie: gw_admin_session={admin_secret}; HttpOnly; SameSite=Strict; Path=/admin\n"
        )
        expected_log = (
            "bare gw_admin_session=[REDACTED]\n"
            "Cookie: gw_auth=[REDACTED]; gw_admin_session=[REDACTED]; [REDACTED]\n"
            "Set-Cookie: gw_admin_session=[REDACTED]; [REDACTED]; [REDACTED]; [REDACTED]\n"
        )
        with mock.patch.object(redact, "_gw_core", None):
            self.assertEqual(redact.redact_secrets(raw_log), expected_log)
            self.assertEqual(redact.redact_source_secrets(raw_log), expected_log)

            with tempfile.TemporaryDirectory() as td:
                log_path = Path(td) / "admin_cookie.log"
                raw_bytes = raw_log.encode("utf-8")
                log_path.write_bytes(raw_bytes)
                cut_a = raw_bytes.index(b"ADMIN_SESSION_SECRET")
                cut_b = raw_bytes.rindex(b"ADMIN_SESSION_SECRET")
                cut_points = [0, cut_a, cut_b, len(raw_bytes)]
                chunks: list[str] = []
                for a, b in zip(cut_points, cut_points[1:]):
                    text, aligned_start, stop, total = read_redacted_log_slice(log_path, a, b - a)
                    self.assertEqual(aligned_start, a)
                    self.assertEqual(stop, b)
                    self.assertEqual(total, len(raw_bytes))
                    self.assertNotIn(admin_secret, text)
                    self.assertNotIn("ADMIN_SESSION_SECRET", text)
                    self.assertNotIn(oauth_secret, text)
                    chunks.append(text)
                self.assertEqual("".join(chunks), expected_log)


if __name__ == "__main__":
    unittest.main()
