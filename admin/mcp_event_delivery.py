"""Signed outbound MCP Events callbacks. No redirects, implicit trust_env proxy, or URL logging.

Direct connections resolve once per delivery, check every IP and connect by literal IP.
When an explicit environment or Windows registry proxy applies (respecting NO_PROXY / bypass
rules), delivery uses an explicit AsyncHTTPTransport(proxy=..., verify=True, trust_env=False).

See https://developers.openai.com/plugins/build/mcp-events . Subscription ownership,
persistence, retries and event selection belong to the caller.
"""
from __future__ import annotations

import asyncio
import base64
import hmac
import importlib.util
import ipaddress
import json
import secrets
import socket
import time
import urllib.request
from collections import deque
from urllib.request import (
    getproxies_environment,
    proxy_bypass_environment,
)

import httpx

from win_platform import const_time_equals

_MAX_BYTES = 256 * 1024
_TIMEOUT_S = 25


class DeliveryError(Exception):
    """Only a fixed reason may cross into logs or JSON-RPC errors."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


class CallbackError(DeliveryError):
    """Callback verification failed before activating a subscription."""


def _key(secret: str) -> bytes:
    if isinstance(secret, str) and secret.startswith("whsec_"):
        try:
            key = base64.b64decode(secret[6:], validate=True)
        except ValueError:
            pass
        else:
            if 24 <= len(key) <= 64:
                return key
    raise ValueError("invalid_secret")


def _public(ip):
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and not getattr(ip, "is_site_local", False))


def _endpoint(url: str) -> httpx.URL:
    if not isinstance(url, str) or any(c.isspace() or c in "#\\" for c in url):
        raise ValueError("invalid_url")
    try:
        endpoint = httpx.URL(url)
    except (ValueError, httpx.InvalidURL):
        raise ValueError("invalid_url") from None
    host = endpoint.raw_host.decode("ascii").lower().rstrip(".")
    if (endpoint.scheme != "https" or not host or endpoint.userinfo or "%" in host
            or host == "localhost" or host.endswith(".localhost")
            or (endpoint.port is not None and not 1 <= endpoint.port <= 65535)):
        raise ValueError("invalid_url")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass  # DNS names are checked at connection time, not just on registration.
    else:
        if not _public(ip):
            raise ValueError("invalid_url")
    return endpoint


def validate_delivery(url: str, secret: str) -> bool:
    _endpoint(url)
    _key(secret)
    return True


_BENCHMARK = ipaddress.ip_network("198.18.0.0/15")


def _benchmark(ip):
    return (getattr(ip, "ipv4_mapped", None) or ip) in _BENCHMARK


async def _cloudflare_addresses(host):
    """Only the hostname crosses this boundary, never callback or webhook data.

    Use Cloudflare's public resolver IP directly to avoid recursively relying
    on Fake-IP DNS. Both TLS authentication and HTTP routing use its real name.
    """
    resolver = "cloudflare-dns.com"
    addresses = []
    async with httpx.AsyncHTTPTransport(verify=True, trust_env=False) as transport:
        for qtype, version in ((1, 4), (28, 6)):
            request = httpx.Request(
                "GET", "https://1.1.1.1/dns-query", params={"name": host, "type": qtype},
                headers={"Host": resolver, "Accept": "application/dns-json"},
                extensions={"sni_hostname": resolver})
            response = await transport.handle_async_request(request)
            try:
                if response.status_code != 200:
                    raise DeliveryError("connection_failed")
                raw = bytearray()
                async for chunk in response.aiter_raw():
                    if len(raw) + len(chunk) > _MAX_BYTES:
                        raise DeliveryError("invalid_url")
                    raw.extend(chunk)
            finally:
                await response.aclose()
            try:
                data = json.loads(raw)
                question, = data["Question"]
                if (data["Status"] != 0 or data.get("TC") or question["type"] != qtype
                        or question["name"].lower().rstrip(".") != host.lower().rstrip(".")):
                    raise DeliveryError("invalid_url")
                for record in data.get("Answer", []):
                    if record["type"] == 5:  # CNAME; do not re-resolve an alias with system DNS.
                        continue
                    if record["type"] != qtype or not isinstance(record["data"], str):
                        raise DeliveryError("invalid_url")
                    ip = ipaddress.ip_address(record["data"])
                    if ip.version != version:
                        raise DeliveryError("invalid_url")
                    addresses.append(ip)
            except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
                raise DeliveryError("invalid_url") from None
    return list(dict.fromkeys(addresses))


_HTTP_PROXY_SCHEMES = frozenset({"http", "https"})
_SOCKS_PROXY_SCHEMES = frozenset({"socks5", "socks5h"})
_PROXY_KEYS = ("https", "all", "http")


def _allowed_proxy_schemes() -> frozenset[str]:
    if importlib.util.find_spec("socksio") is not None:
        return _HTTP_PROXY_SCHEMES | _SOCKS_PROXY_SCHEMES
    return _HTTP_PROXY_SCHEMES


def _normalize_proxy_url(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate or any(c.isspace() or ord(c) < 0x20 or c in "#\\" for c in candidate):
        return None
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    try:
        parsed = httpx.URL(candidate)
    except (ValueError, httpx.InvalidURL):
        return None
    if (parsed.scheme not in _allowed_proxy_schemes()
            or not parsed.host
            or (parsed.port is not None and not 1 <= parsed.port <= 65535)):
        return None
    return str(parsed)


def _pick_proxy_url(proxies: dict | None) -> str | None:
    if not isinstance(proxies, dict):
        return None
    lowered = {}
    for key, value in proxies.items():
        if not isinstance(key, str):
            continue
        lower_key = key.lower()
        if lower_key not in lowered or not lowered[lower_key]:
            lowered[lower_key] = value
    for key in _PROXY_KEYS:
        normalized = _normalize_proxy_url(lowered.get(key))
        if normalized is not None:
            return normalized
    return None


def _get_registry_proxies() -> dict:
    getter = getattr(urllib.request, "getproxies_registry", None)
    return (getter() or {}) if callable(getter) else {}


def _is_registry_proxy_bypassed(host: str) -> bool:
    checker = getattr(urllib.request, "proxy_bypass_registry", None)
    return bool(checker(host)) if callable(checker) else False


def _normalize_bypass_host(host: str) -> str:
    return host.strip().lower().rstrip(".").strip("[]")


def _is_ipv6_literal(host: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address)
    except ValueError:
        return False


def _is_env_proxy_bypassed(host: str, port: int | None, env_proxies: dict) -> bool:
    bare_host = _normalize_bypass_host(host)
    if not bare_host:
        return False
    is_ipv6 = _is_ipv6_literal(bare_host)
    if port is not None:
        if is_ipv6:
            return (
                proxy_bypass_environment(f"[{bare_host}]:{port}", env_proxies)
                or proxy_bypass_environment(bare_host, env_proxies)
            )
        return proxy_bypass_environment(f"{bare_host}:{port}", env_proxies)
    if is_ipv6:
        return (
            proxy_bypass_environment(bare_host, env_proxies)
            or proxy_bypass_environment(f"[{bare_host}]", env_proxies)
        )
    return proxy_bypass_environment(bare_host, env_proxies)


def _resolve_proxy_url(host: str, port: int | None = None) -> str | None:
    bare_host = _normalize_bypass_host(host)
    env_proxies = getproxies_environment() or {}
    env_proxy = _pick_proxy_url(env_proxies)
    if env_proxy is not None:
        if bare_host and _is_env_proxy_bypassed(bare_host, port, env_proxies):
            return None
        return env_proxy
    sys_proxies = _get_registry_proxies()
    sys_proxy = _pick_proxy_url(sys_proxies)
    if sys_proxy is not None:
        if bare_host and (
            _is_registry_proxy_bypassed(bare_host)
            or (env_proxies and _is_env_proxy_bypassed(bare_host, port, env_proxies))
        ):
            return None
        return sys_proxy
    return None


def _has_env_proxy(host: str = "", port: int | None = None) -> bool:
    return _resolve_proxy_url(host, port=port) is not None


async def _post_via_proxy(endpoint, headers, body, verify, diag=None, *, proxy_url: str):
    """Deliver via an explicit proxy using AsyncHTTPTransport (not AsyncClient).

    Preserves TLS verification (`verify=True`), disables implicit env reading (`trust_env=False`),
    never follows redirects, and emits no httpx INFO request-URL logs.
    """
    if diag is not None:
        diag["stage"] = "connect"
    timeout = httpx.Timeout(_TIMEOUT_S, connect=_TIMEOUT_S / 2).as_dict()
    request = httpx.Request(
        "POST",
        endpoint,
        headers=headers,
        content=body,
        extensions={"timeout": timeout},
    )
    async with httpx.AsyncHTTPTransport(
        verify=True,
        trust_env=False,
        proxy=proxy_url,
    ) as transport:
        response = await transport.handle_async_request(request)
        try:
            if diag is not None:
                diag.update(stage="response", http=response.status_code)
            reply = bytearray()
            if verify and response.is_success:
                async for chunk in response.aiter_raw():
                    if len(reply) + len(chunk) > _MAX_BYTES:
                        raise CallbackError("challenge_failed")
                    reply.extend(chunk)
            return response.status_code, reply
        finally:
            await response.aclose()


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]").rstrip("."))
    except ValueError:
        return False
    return True


async def _resolve_public_addresses(host: str, port: int, diag=None) -> tuple[list, float]:
    """解析主机名（含 Fake-IP DoH 回退）并校验全部地址为公网 IP，防止 SSRF。"""
    loop = asyncio.get_running_loop()
    started = loop.time()
    if diag is not None:
        diag["stage"] = "dns"
    records = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(ipaddress.ip_address(r[4][0]) for r in records))
    if addresses and all(_benchmark(ip) for ip in addresses):
        if diag is not None:
            diag["stage"] = "dns_cloudflare"
        addresses = await _cloudflare_addresses(host)
    # Apply the same all-address check regardless of the resolver; never dial a fake IP.
    if not addresses or not all(_public(ip) for ip in addresses):
        if diag is not None and diag["stage"] == "dns":
            kinds = {"benchmark" if _benchmark(ip) else "public" if _public(ip) else "nonpublic"
                     for ip in addresses}
            diag["stage"] = "dns_mixed" if len(kinds) > 1 else "dns_" + next(iter(kinds), "empty")
        raise DeliveryError("invalid_url")
    if diag is not None:
        diag.update(dns_ms=int((loop.time() - started) * 1000), candidates=len(addresses))
    return addresses, started


async def _post(endpoint, headers, body, verify, diag=None):
    """Deliver via explicit proxy when configured, otherwise resolve and connect by literal IP.

    - Explicit proxy path: runs the same DNS/DoH public IP precheck for non-IP hostnames, then
      delegates to `_post_via_proxy` using `AsyncHTTPTransport(proxy=...)` with `verify=True`
      and `trust_env=False`, avoiding redirects and `AsyncClient` URL logging.
    - Direct path: resolves once per delivery, checks every answer is public, and connects by
      literal IP while keeping the original authority for TLS verification and HTTP routing.
    """
    host = endpoint.raw_host.decode("ascii")
    port = endpoint.port or 443
    proxy_url = _resolve_proxy_url(host, port=port)
    if proxy_url is not None:
        # 显式代理同样可能代为访问内网，非 IP 字面量主机名必须先通过 DNS/DoH 公网 IP 预检
        if not _is_ip_literal(host):
            await _resolve_public_addresses(host, port, diag)
        return await _post_via_proxy(
            endpoint, headers, body, verify, diag, proxy_url=proxy_url
        )
    addresses, started = await _resolve_public_addresses(host, port, diag)
    loop = asyncio.get_running_loop()

    async def trace(name, _info):
        # Map only constant event names. The details can include addresses and headers.
        phase = {"connection.connect_tcp.started": "connect",
                 "connection.start_tls.started": "tls",
                 "http11.send_request_headers.started": "send",
                 "http11.receive_response_headers.started": "response"}.get(name)
        if phase:
            diag["stage"] = phase

    async with httpx.AsyncHTTPTransport(verify=True, trust_env=False) as transport:
        pending, deferred = deque(addresses), deque()
        tried = 0
        while pending:
            ip = pending.popleft()
            # Direct transport has no client timeout. Share the remaining budget
            # across validated addresses; httpcore clocks TCP and TLS separately.
            remaining = _TIMEOUT_S - (loop.time() - started)
            if remaining <= 0:
                raise DeliveryError("timeout")
            connect = remaining / (2 * len(pending) + 1)
            request = httpx.Request(
                "POST", endpoint.copy_with(host=str(ip)), content=body,
                headers={**headers, "Host": endpoint.netloc.decode("ascii")},
                extensions={"sni_hostname": host, "timeout": {"connect": connect}})
            tried += 1
            if diag is not None:
                diag.update(stage="connect", tried=tried)
                request.extensions["trace"] = trace
            try:
                response = await transport.handle_async_request(request)
                break
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                # Before any HTTP write, give only addresses cut short by a
                # shared first-pass timeout one more chance with unused time.
                if tried < len(addresses) and isinstance(exc, httpx.ConnectTimeout):
                    deferred.append(ip)
                if not pending:
                    if not deferred:
                        raise
                    pending, deferred = deferred, deque()
        try:
            if diag is not None:
                diag.update(stage="response", http=response.status_code)
            reply = bytearray()
            if verify and response.is_success:
                async for chunk in response.aiter_raw():
                    if len(reply) + len(chunk) > _MAX_BYTES:
                        raise CallbackError("challenge_failed")
                    reply.extend(chunk)
            return response.status_code, reply
        finally:
            await response.aclose()


async def _deliver(url, secret, subscription_id, event_id, payload, *, previous_secret=None,
                   verify=False, diag=None):
    if not all(isinstance(v, str) and v and v.isascii() and v.isprintable()
               for v in (subscription_id, event_id)):
        raise DeliveryError("invalid_id")
    try:
        endpoint = _endpoint(url)
        keys = [_key(secret)]
        if previous_secret is not None and previous_secret != secret:
            keys.append(_key(previous_secret))
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")
        if len(body) > _MAX_BYTES:
            raise DeliveryError("payload_too_large")
        timestamp = str(int(time.time()))
        signed = f"{event_id}.{timestamp}.".encode("ascii") + body
        signatures = ["v1," + base64.b64encode(hmac.digest(k, signed, "sha256")).decode("ascii")
                      for k in keys]
        headers = {"Content-Type": "application/json", "webhook-id": event_id,
                   "webhook-timestamp": timestamp, "webhook-signature": " ".join(signatures),
                   "X-MCP-Subscription-Id": subscription_id}
        async with asyncio.timeout(_TIMEOUT_S):
            return await _post(endpoint, headers, body, verify, diag)
    except (TimeoutError, httpx.TimeoutException):
        raise DeliveryError("timeout") from None
    except (OSError, httpx.HTTPError, ImportError):
        raise DeliveryError("connection_failed") from None
    except (ValueError, TypeError, RecursionError, httpx.InvalidURL):
        raise DeliveryError("invalid_request") from None


async def verify_callback(url: str, secret: str, subscription_id: str, *, diag=None) -> bool:
    """Send a fresh signed challenge; never send application data on this path."""
    challenge = secrets.token_urlsafe(32)
    try:
        status, body = await _deliver(
            url, secret, subscription_id, "msg_verification_" + secrets.token_hex(16),
            {"type": "verification", "challenge": challenge}, verify=True, diag=diag)
        if 200 <= status < 300:
            if diag is not None:
                diag["stage"] = "echo"
            reply = json.loads(body)
            echo = reply.get("challenge") if isinstance(reply, dict) else None
            if isinstance(echo, str) and echo.isascii() and const_time_equals(echo, challenge):
                return True
    except DeliveryError as exc:
        raise CallbackError(exc.reason) from None
    except (ValueError, RecursionError):
        pass
    raise CallbackError("challenge_failed")


async def send_event(url: str, secret: str, subscription_id: str, event: dict, *,
                     previous_secret: str | None = None) -> int:
    """Return the HTTP status only. A 2xx confirms receipt, not execution."""
    if not isinstance(event, dict):
        raise DeliveryError("invalid_request")
    status, _ = await _deliver(url, secret, subscription_id, event.get("eventId"), event,
                               previous_secret=previous_secret)
    return status
