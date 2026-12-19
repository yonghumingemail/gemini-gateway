"""Offline MCP Events contract tests. All DNS, TCP and TLS are fakes."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import socket
import ssl
import unittest
from unittest.mock import AsyncMock, patch

import httpcore

from admin import mcp_event_delivery as delivery

URL = "https://callback.example.org:444/opaque/cb?ref=abc%2Fxyz"
KEY = bytes(range(32))
OLD_KEY = bytes(range(32, 64))
SUB = "sub_example"
EVENT = {"eventId": "evt_example", "name": "dot.review.requested",
         "timestamp": "2026-10-01T12:05:00Z", "cursor": None,
         "data": {"project": "测试", "attempt_id": "dot_" + "1" * 32}}


def secret(key=KEY):
    return "whsec_" + base64.b64encode(key).decode()


def records(*ips):
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM,
             socket.IPPROTO_TCP, "", (ip, 444)) for ip in ips]


class _Wire:
    """Capture the actual HTTP/1.1 request after URL, TLS and header handling."""
    def __init__(self, status=200, reply=None):
        self.status = status
        self.reply = reply
        self.wire = b""
        self.closed = False
        self.sent = False

    def get_extra_info(self, name):
        return None

    async def start_tls(self, ssl_context, server_hostname=None, **kwargs):
        self.hostname = server_hostname
        self.context = ssl_context
        return self

    async def write(self, buffer, **kwargs):
        self.wire += buffer

    async def read(self, max_bytes, **kwargs):
        if self.sent:
            return b""
        self.sent = True
        head, self.body = self.wire.split(b"\r\n\r\n", 1)
        self.path, *headers = head.decode("ascii").split("\r\n")
        self.headers = {k.lower(): v for k, v in (h.split(": ", 1) for h in headers)}
        self.payload = json.loads(self.body) if self.body else {}
        data = self.reply
        if data is None:
            data = json.dumps({"challenge": self.payload.get("challenge")}).encode()
        location = "Location: https://ignored.example.org/\r\n" if 300 <= self.status < 400 else ""
        return (f"HTTP/1.1 {self.status} Reply\r\n{location}"
                f"Connection: close\r\nContent-Length: {len(data)}\r\n\r\n").encode() + data

    async def aclose(self):
        self.closed = True


class _ProxyWire(_Wire):
    """Fake HTTP CONNECT tunnel stream for testing real AsyncHTTPTransport(proxy=...)."""

    def __init__(self, status=200, reply=None):
        super().__init__(status=status, reply=reply)
        self.connect_request = b""
        self.tunnel_established = False

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None, **kwargs):
        return await super().start_tls(ssl_context, server_hostname=server_hostname, **kwargs)

    async def write(self, buffer, **kwargs):
        if not self.tunnel_established:
            self.connect_request += buffer
            return
        await super().write(buffer, **kwargs)

    async def read(self, max_bytes, **kwargs):
        if not self.tunnel_established:
            self.tunnel_established = True
            return b"HTTP/1.1 200 Connection Established\r\n\r\n"
        return await super().read(max_bytes, **kwargs)


class TestMCPEventDelivery(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dns = AsyncMock(return_value=records("1.1.1.1"))
        self.enterContext(patch.object(asyncio.get_running_loop(), "getaddrinfo", self.dns))
        self.enterContext(patch("anyio.connect_tcp", side_effect=AssertionError("unexpected network")))
        self.wire = _Wire()
        self.connect = self.enterContext(patch("httpcore.AnyIOBackend.connect_tcp",
                                               new=AsyncMock(return_value=self.wire)))
        self.env_proxies = self.enterContext(patch.object(delivery, "getproxies_environment",
                                                          return_value={}))
        self.sys_proxies = self.enterContext(patch.object(delivery.urllib.request, "getproxies_registry",
                                                          return_value={}, create=True))
        self.env_bypass = self.enterContext(patch.object(delivery, "proxy_bypass_environment",
                                                         return_value=False))
        self.sys_bypass = self.enterContext(patch.object(delivery.urllib.request, "proxy_bypass_registry",
                                                         return_value=False, create=True))

    def check_signatures(self, wire, *keys):
        headers = wire.headers
        self.assertEqual(headers["x-mcp-subscription-id"], SUB)
        self.assertEqual(headers["content-type"], "application/json")
        msg_id = headers["webhook-id"]
        timestamp = headers["webhook-timestamp"]
        self.assertTrue(timestamp.isdecimal())
        data = f"{msg_id}.{timestamp}.".encode() + wire.body
        expected = ["v1," + base64.b64encode(hmac.new(key, data, hashlib.sha256).digest()).decode()
                    for key in keys]
        self.assertEqual(headers["webhook-signature"], " ".join(expected))
        self.assertNotIn(secret().encode(), wire.wire)

    def test_preflight_and_secret_boundaries(self):
        for n in (24, 32, 64):
            self.assertTrue(delivery.validate_delivery(URL, secret(bytes(n))))
        for bad in (secret(bytes(23)), secret(bytes(65)), "whsec_!", "badprefix", None):
            with self.assertRaises(ValueError):
                delivery.validate_delivery(URL, bad)
        for bad in ("http://hooks.example.org/", "https://u:p@hooks.example.org/",
                    URL + "#fragment", "https://127.0.0.1", "https://localhost",
                    "https://[::1]/", "https://[::ffff:192.168.0.1]/",
                    "https://[fe80::1%25x]/", "https://224.0.0.1/", "https://x:65536/"):
            with self.subTest(url=bad), self.assertRaises(ValueError):
                delivery.validate_delivery(bad, secret())
        self.dns.assert_not_called()
        self.connect.assert_not_called()

    @staticmethod
    def dns_reply(kind, *ips):
        return _Wire(reply=json.dumps({
            "Status": 0, "TC": False,
            "Question": [{"name": "callback.example.org.", "type": kind}],
            "Answer": [{"type": kind, "data": ip} for ip in ips],
        }).encode())

    async def test_fake_ip_verification_and_delivery_re_resolve_without_leaking_webhook(self):
        self.dns.return_value = records("198.18.0.2", "::ffff:198.19.0.1")
        for verify in (True, False):
            self.connect.reset_mock()
            a, aaaa, callback = self.dns_reply(1, "8.8.8.8"), self.dns_reply(28), _Wire()
            self.connect.side_effect = [a, aaaa, callback]
            if verify:
                self.assertTrue(await delivery.verify_callback(URL, secret(), SUB))
            else:
                self.assertEqual(await delivery.send_event(URL, secret(), SUB, EVENT), 200)
            self.assertEqual([c.args[0] for c in self.connect.await_args_list],
                             ["1.1.1.1", "1.1.1.1", "8.8.8.8"])
            for wire, typ in ((a, 1), (aaaa, 28)):
                self.assertEqual(wire.path, f"GET /dns-query?name=callback.example.org&type={typ} HTTP/1.1")
                self.assertEqual(wire.headers, {"host": "cloudflare-dns.com", "accept": "application/dns-json"})
                self.assertEqual(wire.body, b"")
                self.assertEqual(wire.hostname, "cloudflare-dns.com")
                self.assertTrue(wire.context.check_hostname)
                self.assertEqual(wire.context.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual(callback.hostname, "callback.example.org")
            self.assertEqual(callback.headers["host"], "callback.example.org:444")
            self.assertEqual(callback.path, "POST /opaque/cb?ref=abc%2Fxyz HTTP/1.1")
            self.check_signatures(callback, KEY)
        self.assertEqual(self.dns.await_count, 2)

    async def test_doh_never_uses_partial_or_unsafe_results(self):
        self.dns.return_value = records("198.18.0.2")
        for responses in ([_Wire(302, b"")], [_Wire(200, b"{broken")],
                          [self.dns_reply(1), self.dns_reply(28)],
                          [self.dns_reply(1, "198.18.1.1"), self.dns_reply(28)],
                          [self.dns_reply(1, "8.8.8.8"), self.dns_reply(28, "::1")],
                          [self.dns_reply(1, "8.8.8.8"), _Wire(503, b"")]):
            self.connect.reset_mock()
            self.connect.side_effect = responses
            with self.assertRaises(delivery.CallbackError):
                await delivery.verify_callback(URL, secret(), SUB)
            self.assertTrue(all(c.args[0] == "1.1.1.1" for c in self.connect.await_args_list))

    async def test_fresh_signed_challenge_and_pinned_connection(self):
        first, second = self.wire, _Wire()
        self.connect.side_effect = [first, second]
        for wire in (first, second):
            self.assertTrue(await delivery.verify_callback(URL, secret(), SUB))
            self.assertEqual(set(wire.payload), {"type", "challenge"})
            self.assertEqual(wire.payload["type"], "verification")
            self.assertEqual(wire.path, "POST /opaque/cb?ref=abc%2Fxyz HTTP/1.1")
            self.assertEqual(wire.headers["host"], "callback.example.org:444")
            self.assertEqual(wire.hostname, "callback.example.org")
            self.assertTrue(wire.context.check_hostname)
            self.assertEqual(wire.context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(wire.closed)
            self.check_signatures(wire, KEY)
        self.assertNotEqual(first.payload["challenge"], second.payload["challenge"])
        self.assertNotEqual(first.headers["webhook-id"], second.headers["webhook-id"])
        self.assertEqual(self.dns.await_count, 2)
        self.assertEqual(self.connect.await_args.args[0], "1.1.1.1")

    async def test_challenge_requires_successful_exact_echo(self):
        for status, data in [(301, None), (503, None), (200, b'{"challenge":"not-the-nonce"}'),
                             (200, b"[]"), (200, b"x"), (200, b"x" * (256 * 1024 + 1))]:
            self.connect.return_value = _Wire(status, data)
            with self.assertRaises(delivery.CallbackError) as cm:
                await delivery.verify_callback(URL, secret(), SUB)
            self.assertEqual(cm.exception.reason, "challenge_failed")
        self.assertEqual(self.connect.await_count, 6)

    async def test_exact_body_signature_rotation_and_retry(self):
        first, second = _Wire(503), _Wire(202)
        self.connect.side_effect = [first, second]
        with patch.object(delivery, "time") as clock:
            clock.time.side_effect = [1790000010, 1790000015]
            for wire in (first, second):
                status = await delivery.send_event(URL, secret(), SUB, EVENT,
                                                   previous_secret=secret(OLD_KEY))
                self.assertEqual(status, wire.status)
                self.assertEqual(wire.payload, EVENT)
                self.assertEqual(wire.headers["webhook-id"], EVENT["eventId"])
                self.check_signatures(wire, KEY, OLD_KEY)
        self.assertEqual(first.body, second.body)
        self.assertNotEqual(first.headers["webhook-signature"], second.headers["webhook-signature"])

    async def test_no_redirect_or_hidden_retry(self):
        for status in (302, 410, 413, 429):
            self.connect.return_value = _Wire(status)
            self.assertEqual(await delivery.send_event(URL, secret(), SUB, EVENT), status)
        self.assertEqual(self.connect.await_count, 4)

    async def test_every_dns_answer_checked_for_every_delivery(self):
        await delivery.verify_callback(URL, secret(), SUB)
        for ip in ("127.0.0.1", "fc00::2", "169.254.169.254", "100.64.0.1", "::ffff:10.0.0.1"):
            self.dns.return_value = records("1.1.1.1", ip)
            with self.assertRaises(delivery.DeliveryError) as cm:
                await delivery.send_event(URL, secret(), SUB, EVENT)
            self.assertEqual(cm.exception.reason, "invalid_url")
        self.connect.assert_awaited_once()

    async def test_connection_failure_can_use_next_validated_ip(self):
        self.dns.return_value = records("2606:4700:4700::1111", "1.1.1.1")
        self.connect.side_effect = [httpcore.ConnectError("unavailable"), self.wire]
        self.assertEqual(await delivery.send_event(URL, secret(), SUB, EVENT), 200)
        self.dns.assert_awaited_once()
        self.assertEqual([c.args[0] for c in self.connect.await_args_list],
                         ["2606:4700:4700::1111", "1.1.1.1"])
        self.assertEqual(self.wire.hostname, "callback.example.org")

    async def test_stalled_address_leaves_time_to_verify_without_replaying_post(self):
        self.dns.return_value = records("2606:4700:4700::1111", "1.1.1.1")
        budgets = []

        async def dial(host, port, timeout=None, **kwargs):
            budgets.append(timeout)
            if len(budgets) == 1:
                self.assertIsNotNone(timeout)
                self.assertGreater(timeout, 0)
                self.assertLessEqual(timeout, delivery._TIMEOUT_S / 2)
                raise httpcore.ConnectTimeout("stalled")
            return self.wire

        self.connect.side_effect = dial
        diag = {}
        self.assertTrue(await delivery.verify_callback(URL, secret(), SUB, diag=diag))
        self.assertEqual(self.connect.await_count, 2)
        self.assertEqual((diag["candidates"], diag["tried"]), (2, 2))
        self.assertEqual(self.wire.wire.count(b"POST "), 1)
        self.assertEqual(self.wire.hostname, "callback.example.org")
        self.check_signatures(self.wire, KEY)

    async def test_slow_only_reachable_address_first_or_last_in_long_list(self):
        ips = [f"8.8.8.{n}" for n in range(1, 17)]
        self.dns.return_value = records(*ips)
        # Slower than the first address's shared budget, faster than the full one.
        latency = delivery._TIMEOUT_S / len(ips)
        for reachable in (ips[0], ips[-1]):
            with self.subTest(reachable=reachable):
                wire = _Wire()

                async def dial(host, port, timeout=None, **kwargs):
                    if host != reachable:
                        raise httpcore.ConnectError("unreachable")
                    if timeout is not None and timeout < latency:
                        raise httpcore.ConnectTimeout("shared budget too short")
                    return wire

                self.connect.reset_mock()
                self.connect.side_effect = dial
                diag = {}
                self.assertTrue(await delivery.verify_callback(URL, secret(), SUB, diag=diag))
                attempts = [c.args[0] for c in self.connect.await_args_list]
                self.assertEqual(attempts, ips + ([reachable] if reachable == ips[0] else []))
                self.assertEqual((diag["candidates"], diag["tried"]), (16, len(attempts)))
                self.assertEqual(wire.wire.count(b"POST "), 1)

    async def test_all_connect_timeouts_and_no_retry_after_send(self):
        self.dns.return_value = records("1.1.1.1", "8.8.8.8")
        self.connect.side_effect = httpcore.ConnectTimeout("stalled")
        with self.assertRaisesRegex(delivery.CallbackError, "timeout"):
            await delivery.verify_callback(URL, secret(), SUB)
        # Only the first address received less than the entire remaining budget.
        self.assertEqual([c.args[0] for c in self.connect.await_args_list],
                         ["1.1.1.1", "8.8.8.8", "1.1.1.1"])
        self.connect.side_effect = None
        for stage, failure in (("read", httpcore.ReadTimeout), ("write", httpcore.WriteTimeout)):
            self.connect.reset_mock()
            wire = self.connect.return_value = _Wire()
            setattr(wire, stage, AsyncMock(side_effect=failure("stalled")))
            with self.assertRaisesRegex(delivery.DeliveryError, "timeout"):
                await delivery.send_event(URL, secret(), SUB, EVENT)
            self.assertEqual(self.connect.await_count, 1)

    async def test_bad_data_never_reaches_transport(self):
        for event in ({}, {**EVENT, "eventId": "x\r\ny"}, {**EVENT, "data": float("nan")},
                      {**EVENT, "data": "验" * 90000}):
            with self.assertRaises(delivery.DeliveryError):
                await delivery.send_event(URL, secret(), SUB, event)
        self.dns.assert_not_called()
        self.connect.assert_not_called()

    async def test_network_failure_redacted_and_cancellation_preserved(self):
        for exc, reason in ((OSError(URL + secret()), "connection_failed"),
                            (TimeoutError(URL), "timeout")):
            self.dns.side_effect = exc
            with self.assertRaises(delivery.CallbackError) as cm:
                await delivery.verify_callback(URL, secret(), SUB)
            self.assertEqual(str(cm.exception), reason)
        self.dns.side_effect = asyncio.CancelledError
        with self.assertRaises(asyncio.CancelledError):
            await delivery.send_event(URL, secret(), SUB, EVENT)

    @staticmethod
    def _fake_proxy_transport(captured, status=200, reply=None, error=None):
        class _FakeResponse:
            def __init__(self, body):
                self.status_code = status
                self.is_success = 200 <= status < 300
                self._body = body

            async def aiter_raw(self):
                data = reply
                if data is None:
                    payload = json.loads(self._body) if self._body else {}
                    data = json.dumps({"challenge": payload.get("challenge")}).encode()
                if data:
                    yield data

            async def aclose(self):
                captured["closed"] = True

        class _FakeTransport:
            def __init__(self, **kwargs):
                captured["transport_kwargs"] = kwargs

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def handle_async_request(self, request):
                if error is not None:
                    raise error
                captured["request"] = (
                    request.method,
                    str(request.url),
                    dict(request.headers),
                    request.content,
                    dict(request.extensions),
                )
                return _FakeResponse(request.content)

        return _FakeTransport

    async def test_env_proxy_routes_via_explicit_httpx_proxy(self):
        self.env_proxies.return_value = {"https": "http://127.0.0.1:8080"}
        captured = {}
        diag = {}
        with patch.object(delivery.httpx, "AsyncClient",
                          side_effect=AssertionError("must use AsyncHTTPTransport, not AsyncClient")), \
             patch.object(delivery.httpx, "AsyncHTTPTransport",
                          side_effect=self._fake_proxy_transport(captured, status=200)):
            self.assertTrue(await delivery.verify_callback(URL, secret(), SUB, diag=diag))
        kwargs = captured["transport_kwargs"]
        self.assertTrue(kwargs["verify"])
        self.assertFalse(kwargs["trust_env"])
        self.assertEqual(kwargs["proxy"], "http://127.0.0.1:8080")
        self.assertTrue(captured["closed"])
        self.assertIn("timeout", captured["request"][4])
        self.assertEqual(diag["http"], 200)
        self.assertNotIn("127.0.0.1", json.dumps(diag))
        self.sys_proxies.assert_not_called()
        self.dns.assert_awaited_once()
        self.connect.assert_not_called()

    async def test_proxy_transport_emits_no_httpx_info_logs_and_preserves_semantics(self):
        self.env_proxies.return_value = {"https": "http://127.0.0.1:8080"}
        records_seen = []

        class _LogCapture(logging.Handler):
            def emit(self, record):
                records_seen.append((record.name, record.levelno, record.getMessage()))

        root_logger = logging.getLogger()
        httpx_logger = logging.getLogger("httpx")
        old_root_level = root_logger.level
        old_httpx_level = httpx_logger.level
        handler = _LogCapture(logging.INFO)
        root_logger.setLevel(logging.INFO)
        httpx_logger.setLevel(logging.INFO)
        root_logger.addHandler(handler)
        try:
            with patch.object(delivery.httpx, "AsyncClient",
                              side_effect=AssertionError("must use AsyncHTTPTransport, not AsyncClient")):
                wire = _ProxyWire(200)
                self.connect.return_value = wire
                self.assertTrue(await delivery.verify_callback(URL, secret(), SUB))
                self.assertEqual(self.connect.await_args.args[:2], ("127.0.0.1", 8080))
                self.assertEqual(wire.hostname, "callback.example.org")
                self.assertTrue(wire.context.check_hostname)
                self.assertEqual(wire.context.verify_mode, ssl.CERT_REQUIRED)
                self.assertTrue(wire.closed)
                self.assertEqual(wire.path, "POST /opaque/cb?ref=abc%2Fxyz HTTP/1.1")
                self.check_signatures(wire, KEY)

                for status in (200, 302, 410, 503):
                    self.connect.reset_mock()
                    w = _ProxyWire(status)
                    self.connect.return_value = w
                    self.assertEqual(await delivery.send_event(URL, secret(), SUB, EVENT), status)
                    self.assertEqual(self.connect.await_count, 1)
                    self.assertTrue(w.closed)

                oversized = _ProxyWire(200, b"x" * (256 * 1024 + 1))
                self.connect.return_value = oversized
                with self.assertRaises(delivery.CallbackError) as cm:
                    await delivery.verify_callback(URL, secret(), SUB)
                self.assertEqual(cm.exception.reason, "challenge_failed")
                self.assertTrue(oversized.closed)
        finally:
            root_logger.removeHandler(handler)
            root_logger.setLevel(old_root_level)
            httpx_logger.setLevel(old_httpx_level)

        self.dns.assert_awaited()
        for logger_name, levelno, message in records_seen:
            if levelno >= logging.INFO:
                for forbidden in (URL, "callback.example.org", "/opaque/cb", "ref=abc", "abc%2Fxyz"):
                    self.assertNotIn(
                        forbidden,
                        message,
                        f"logger {logger_name} leaked {forbidden!r} in INFO+ log",
                    )

    async def test_windows_system_proxy_fallback_passes_explicit_proxy(self):
        self.env_proxies.return_value = {}
        self.sys_proxies.return_value = {"https": "http://127.0.0.1:7890"}
        captured = {}
        with patch.object(delivery.httpx, "AsyncHTTPTransport",
                          side_effect=self._fake_proxy_transport(captured, status=202)):
            status = await delivery.send_event(URL, secret(), SUB, EVENT)
        self.assertEqual(status, 202)
        kwargs = captured["transport_kwargs"]
        self.assertTrue(kwargs["verify"])
        self.assertFalse(kwargs["trust_env"])
        self.assertEqual(kwargs["proxy"], "http://127.0.0.1:7890")
        self.assertTrue(captured["closed"])
        self.assertTrue(delivery._has_env_proxy())
        self.dns.assert_awaited_once()
        self.connect.assert_not_called()

    async def test_proxy_bypass_skips_proxy_and_uses_direct_path(self):
        cases = (
            ("env_bypass", {"https": "http://127.0.0.1:8080"}, {}, True, False),
            ("sys_bypass", {}, {"https": "http://127.0.0.1:7890"}, False, True),
        )
        for name, env_p, sys_p, env_b, sys_b in cases:
            with self.subTest(case=name):
                self.dns.reset_mock()
                self.connect.reset_mock()
                self.connect.return_value = _Wire(200)
                self.env_proxies.return_value = env_p
                self.sys_proxies.return_value = sys_p
                self.env_bypass.return_value = env_b
                self.sys_bypass.return_value = sys_b
                with patch.object(delivery, "_post_via_proxy",
                                  side_effect=AssertionError("proxy must be bypassed")):
                    status = await delivery.send_event(URL, secret(), SUB, EVENT)
                self.assertEqual(status, 200)
                self.dns.assert_awaited_once()
                self.connect.assert_awaited_once()

    async def test_no_proxy_port_and_ipv6_matching_with_real_proxy_bypass_environment(self):
        self.env_bypass.side_effect = delivery.urllib.request.proxy_bypass_environment

        # Exact host:port match -> bypassed (direct path).
        self.env_proxies.return_value = {
            "https": "http://127.0.0.1:8080",
            "no": "callback.example.org:444",
        }
        self.connect.return_value = _Wire(200)
        with patch.object(delivery, "_post_via_proxy",
                          side_effect=AssertionError("matching port must bypass proxy")):
            self.assertEqual(await delivery.send_event(URL, secret(), SUB, EVENT), 200)
        self.dns.assert_awaited_once()

        # Different port in NO_PROXY -> NOT bypassed (uses proxy).
        self.dns.reset_mock()
        self.connect.reset_mock()
        self.env_proxies.return_value = {
            "https": "http://127.0.0.1:8080",
            "no": "callback.example.org:443",
        }
        captured = {}
        with patch.object(delivery.httpx, "AsyncHTTPTransport",
                          side_effect=self._fake_proxy_transport(captured, status=200)):
            self.assertEqual(await delivery.send_event(URL, secret(), SUB, EVENT), 200)
        self.assertEqual(captured["transport_kwargs"]["proxy"], "http://127.0.0.1:8080")
        self.dns.assert_awaited_once()

        # Pure host, suffix+port, and IPv6 with/without port.
        self.env_proxies.return_value = {
            "https": "http://127.0.0.1:8080",
            "no": "plain.example.org,.suffix.example:444,[2001:db8::1]:444,2001:db8::2",
        }
        self.assertIsNone(delivery._resolve_proxy_url("plain.example.org", port=444))
        self.assertIsNone(delivery._resolve_proxy_url("plain.example.org"))
        self.assertIsNone(delivery._resolve_proxy_url("api.suffix.example", port=444))
        self.assertEqual(delivery._resolve_proxy_url("api.suffix.example", port=443),
                         "http://127.0.0.1:8080")
        self.assertIsNone(delivery._resolve_proxy_url("2001:db8::1", port=444))
        self.assertEqual(delivery._resolve_proxy_url("2001:db8::1", port=443),
                         "http://127.0.0.1:8080")
        self.assertIsNone(delivery._resolve_proxy_url("2001:db8::2", port=444))
        self.assertIsNone(delivery._resolve_proxy_url("2001:db8::2"))

    async def test_schemeless_system_proxy_normalized_and_invalid_rejected(self):
        self.assertEqual(delivery._normalize_proxy_url("127.0.0.1:7890"), "http://127.0.0.1:7890")
        self.assertEqual(delivery._normalize_proxy_url("  [::1]:7890  "), "http://[::1]:7890")
        self.assertEqual(delivery._normalize_proxy_url("HTTP://127.0.0.1:8080"),
                         "http://127.0.0.1:8080")
        self.assertEqual(delivery._normalize_proxy_url("Https://127.0.0.1:8443"),
                         "https://127.0.0.1:8443")
        with patch.object(delivery.importlib.util, "find_spec", return_value=object()):
            self.assertEqual(delivery._normalize_proxy_url("socks5h://127.0.0.1:1080"),
                             "socks5h://127.0.0.1:1080")
            self.assertEqual(delivery._normalize_proxy_url("SOCKS5H://127.0.0.1:1080"),
                             "socks5h://127.0.0.1:1080")
        for bad in (None, "", "   ", "ftp://127.0.0.1:2121", "socks4://127.0.0.1:1080",
                    "http://", "http://:7890", "http://127.0.0.1:7890#frag",
                    "http://127.0.0.1:7890\\x", "http://127.0.0.1:99999", "bad proxy"):
            with self.subTest(bad=bad):
                self.assertIsNone(delivery._normalize_proxy_url(bad))

        self.env_proxies.return_value = {}
        self.sys_proxies.return_value = {"http": "127.0.0.1:7890"}
        captured = {}
        with patch.object(delivery.httpx, "AsyncHTTPTransport",
                          side_effect=self._fake_proxy_transport(captured, status=200)):
            status = await delivery.send_event(URL, secret(), SUB, EVENT)
        self.assertEqual(status, 200)
        self.assertEqual(captured["transport_kwargs"]["proxy"], "http://127.0.0.1:7890")

    async def test_no_proxy_env_still_falls_back_to_windows_registry_proxy(self):
        self.env_proxies.return_value = {"no": "internal.local", "ftp": "http://127.0.0.1:2121"}
        self.sys_proxies.return_value = {"https": "127.0.0.1:7890"}
        self.env_bypass.side_effect = delivery.urllib.request.proxy_bypass_environment
        self.assertEqual(delivery._resolve_proxy_url("callback.example.org"), "http://127.0.0.1:7890")
        self.assertIsNone(delivery._resolve_proxy_url("internal.local"))
        captured = {}
        with patch.object(delivery.httpx, "AsyncHTTPTransport",
                          side_effect=self._fake_proxy_transport(captured, status=200)):
            status = await delivery.send_event(URL, secret(), SUB, EVENT)
        self.assertEqual(status, 200)
        self.assertEqual(captured["transport_kwargs"]["proxy"], "http://127.0.0.1:7890")
        self.sys_proxies.assert_called()

    async def test_uppercase_registry_proxy_keys_are_recognized(self):
        self.env_proxies.return_value = {}
        self.sys_proxies.return_value = {"HTTPS": "127.0.0.1:7890"}
        self.assertEqual(delivery._resolve_proxy_url("callback.example.org"), "http://127.0.0.1:7890")
        captured = {}
        with patch.object(delivery.httpx, "AsyncHTTPTransport",
                          side_effect=self._fake_proxy_transport(captured, status=200)):
            status = await delivery.send_event(URL, secret(), SUB, EVENT)
        self.assertEqual(status, 200)
        self.assertEqual(captured["transport_kwargs"]["proxy"], "http://127.0.0.1:7890")

    async def test_missing_socksio_rejects_socks5_and_maps_import_error_safely(self):
        with patch.object(delivery.importlib.util, "find_spec", return_value=None):
            self.assertIsNone(delivery._normalize_proxy_url("socks5://127.0.0.1:1080"))
            self.assertIsNone(delivery._normalize_proxy_url("socks5h://127.0.0.1:1080"))
            self.sys_proxies.return_value = {"https": "socks5://127.0.0.1:1080"}
            self.assertIsNone(delivery._resolve_proxy_url("callback.example.org"))
            with patch.object(delivery, "_post_via_proxy",
                              side_effect=AssertionError("socks5 without socksio must not open proxy transport")):
                self.assertEqual(await delivery.send_event(URL, secret(), SUB, EVENT), 200)

        self.sys_proxies.return_value = {"https": "http://127.0.0.1:7890"}
        with patch.object(
            delivery.httpx,
            "AsyncHTTPTransport",
            side_effect=ImportError("Using SOCKS proxy, but the 'socksio' package is not installed."),
        ):
            with self.assertRaises(delivery.DeliveryError) as cm:
                await delivery.send_event(URL, secret(), SUB, EVENT)
        self.assertEqual(str(cm.exception), "connection_failed")

    async def test_no_proxy_uses_direct_path_and_proxy_errors_redacted(self):
        self.assertIsNone(delivery._resolve_proxy_url("callback.example.org"))
        self.assertFalse(delivery._has_env_proxy())
        with patch.object(delivery, "_post_via_proxy",
                          side_effect=AssertionError("unexpected proxy transport")):
            self.assertEqual(await delivery.send_event(URL, secret(), SUB, EVENT), 200)
        self.dns.assert_awaited_once()
        self.connect.assert_awaited_once()

        self.sys_proxies.return_value = {"https": "127.0.0.1:7890"}
        captured = {}
        leak = delivery.httpx.ConnectError(f"proxy http://127.0.0.1:7890 failed for {URL}")
        with patch.object(delivery.httpx, "AsyncHTTPTransport",
                          side_effect=self._fake_proxy_transport(captured, error=leak)):
            with self.assertRaises(delivery.DeliveryError) as cm:
                await delivery.send_event(URL, secret(), SUB, EVENT)
        self.assertEqual(str(cm.exception), "connection_failed")
        self.assertNotIn("7890", str(cm.exception))
        self.assertNotIn("callback.example.org", str(cm.exception))
