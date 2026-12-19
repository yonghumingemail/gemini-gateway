"""Wave 2A-1 单元测试：纯 ASGI 流式响应压缩层与 gateway_host 集成验证。"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient
import zstandard as zstd

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from admin import save_projects
from asgi_compression import AsgiCompressionMiddleware, HAS_ZSTD, negotiate_encoding
from config import GatewayConfig, SESSION_COOKIE_NAME
from gateway_host import build_v3_host_app


async def _run_asgi(
    app: Any,
    scope: dict[str, Any],
    *,
    body: bytes = b"",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """直接驱动 ASGI 应用并返回 (start_message, body_messages)。"""
    sent_body = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    start_msg: dict[str, Any] = {}
    body_msgs: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal start_msg
        if message.get("type") == "http.response.start":
            start_msg = message
        elif message.get("type") == "http.response.body":
            body_msgs.append(message)

    await app(scope, receive, send)
    return start_msg, body_msgs


def _headers_dict(start_msg: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k, v in start_msg.get("headers") or ():
        out.setdefault(k.decode("latin-1").lower(), []).append(v.decode("latin-1"))
    return out


def _make_http_scope(
    method: str = "GET",
    path: str = "/data",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "headers": list(headers or []),
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }


def _static_app(
    payload: bytes,
    *,
    status: int = 200,
    headers: list[tuple[bytes, bytes]] | None = None,
) -> Any:
    resp_headers = list(headers or [(b"content-type", b"application/json")])
    if not any(k.lower() == b"content-length" for k, _ in resp_headers) and status not in (204, 304) and status >= 200:
        resp_headers.append((b"content-length", str(len(payload)).encode("ascii")))

    async def _app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": status, "headers": list(resp_headers)})
        await send({"type": "http.response.body", "body": payload, "more_body": False})

    return _app


class Wave2ACompressionTests(unittest.TestCase):
    def test_abort_returns_zstd_to_pool(self):
        from unittest.mock import patch
        import asgi_compression

        async def interrupted(scope, receive, send):
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"text/event-stream")]})
            await send({"type": "http.response.body", "body": b"test", "more_body": True})
            raise asyncio.CancelledError()

        scope = _make_http_scope(headers=[(b"accept-encoding", b"zstd")])
        with patch.object(asgi_compression, "_release_zstd_compressor",
                          wraps=asgi_compression._release_zstd_compressor) as release:
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(_run_asgi(AsgiCompressionMiddleware(interrupted), scope))
            release.assert_called_once()

    def test_negotiate_encoding_priority_and_q0(self) -> None:
        self.assertTrue(HAS_ZSTD, "测试环境应安装 zstandard")
        self.assertEqual(negotiate_encoding("zstd"), "zstd")
        self.assertEqual(negotiate_encoding("gzip"), "gzip")
        # 同等 q 值时优先 zstd
        self.assertEqual(negotiate_encoding("gzip, zstd"), "zstd")
        self.assertEqual(negotiate_encoding("gzip, deflate, br, zstd"), "zstd")
        # q=0 显式拒绝
        self.assertEqual(negotiate_encoding("zstd;q=0, gzip"), "gzip")
        self.assertIsNone(negotiate_encoding("zstd;q=0, gzip;q=0"))
        self.assertEqual(negotiate_encoding("zstd;q=0, *"), "gzip")
        self.assertIsNone(negotiate_encoding("*;q=0"))
        # 显式更高的 q 值优先
        self.assertEqual(negotiate_encoding("gzip;q=1.0, zstd;q=0.5"), "gzip")
        # 无 Accept-Encoding 或不支持编码直通
        self.assertIsNone(negotiate_encoding(""))
        self.assertIsNone(negotiate_encoding("br, deflate"))
        # 关闭 zstd 时自动降级 gzip
        self.assertEqual(negotiate_encoding("gzip, zstd", allow_zstd=False), "gzip")

    def test_no_accept_encoding_passthrough_and_headers_immutable(self) -> None:
        payload = b"x" * 4096
        mw = AsgiCompressionMiddleware(_static_app(payload))
        orig_headers = [(b"x-test", b"1")]
        scope = _make_http_scope("GET", "/big", headers=orig_headers)
        headers_ref = scope["headers"]

        start, bodies = asyncio.run(_run_asgi(mw, scope))
        hdrs = _headers_dict(start)
        self.assertNotIn("content-encoding", hdrs)
        self.assertEqual(b"".join(m["body"] for m in bodies), payload)
        # 确认未原地修改 scope["headers"]
        self.assertIs(scope["headers"], headers_ref)
        self.assertEqual(scope["headers"], orig_headers)

    def test_below_minimum_size_skipped_and_above_compressed_zstd_and_gzip(self) -> None:
        small_payload = b"a" * 1023
        mw_small = AsgiCompressionMiddleware(_static_app(small_payload))
        start_s, bodies_s = asyncio.run(
            _run_asgi(mw_small, _make_http_scope("GET", "/small", [(b"accept-encoding", b"gzip, zstd")]))
        )
        hdrs_s = _headers_dict(start_s)
        self.assertNotIn("content-encoding", hdrs_s)
        self.assertEqual(hdrs_s.get("content-length"), ["1023"])
        self.assertEqual(b"".join(m["body"] for m in bodies_s), small_payload)

        big_payload = (json.dumps({"items": [f"line-{i}" for i in range(200)]})).encode("utf-8")
        self.assertGreaterEqual(len(big_payload), 1024)

        # zstd 压缩与解压 + Content-Length + Vary
        mw_big = AsgiCompressionMiddleware(_static_app(big_payload))
        start_z, bodies_z = asyncio.run(
            _run_asgi(mw_big, _make_http_scope("GET", "/big", [(b"accept-encoding", b"gzip, zstd")]))
        )
        hdrs_z = _headers_dict(start_z)
        compressed_z = b"".join(m["body"] for m in bodies_z)
        self.assertEqual(hdrs_z.get("content-encoding"), ["zstd"])
        self.assertEqual(hdrs_z.get("content-length"), [str(len(compressed_z))])
        self.assertLess(len(compressed_z), len(big_payload))
        self.assertEqual(hdrs_z.get("vary"), ["Accept-Encoding"])
        self.assertEqual(zstd.ZstdDecompressor().decompress(compressed_z), big_payload)

        # gzip 压缩与解压 + Content-Length + Vary
        start_g, bodies_g = asyncio.run(
            _run_asgi(mw_big, _make_http_scope("GET", "/big", [(b"accept-encoding", b"zstd;q=0, gzip")]))
        )
        hdrs_g = _headers_dict(start_g)
        compressed_g = b"".join(m["body"] for m in bodies_g)
        self.assertEqual(hdrs_g.get("content-encoding"), ["gzip"])
        self.assertEqual(hdrs_g.get("content-length"), [str(len(compressed_g))])
        self.assertLess(len(compressed_g), len(big_payload))
        self.assertEqual(hdrs_g.get("vary"), ["Accept-Encoding"])
        self.assertEqual(zlib.decompress(compressed_g, 16 + zlib.MAX_WBITS), big_payload)

    def test_vary_header_merged_without_duplication(self) -> None:
        payload = b"hello-world-" * 200
        # 已有 Vary: Origin -> 合并
        mw1 = AsgiCompressionMiddleware(
            _static_app(payload, headers=[(b"content-type", b"text/plain"), (b"vary", b"Origin")])
        )
        start1, _ = asyncio.run(
            _run_asgi(mw1, _make_http_scope("GET", "/v1", [(b"accept-encoding", b"gzip")]))
        )
        self.assertEqual(_headers_dict(start1).get("vary"), ["Origin, Accept-Encoding"])

        # 已有 Vary: Accept-Encoding -> 不重复
        mw2 = AsgiCompressionMiddleware(
            _static_app(
                payload,
                headers=[(b"content-type", b"text/plain"), (b"vary", b"Origin, Accept-Encoding")],
            )
        )
        start2, _ = asyncio.run(
            _run_asgi(mw2, _make_http_scope("GET", "/v2", [(b"accept-encoding", b"gzip")]))
        )
        vary_vals = _headers_dict(start2).get("vary")
        self.assertEqual(vary_vals, ["Origin, Accept-Encoding"])

    def test_streaming_normal_response_strips_content_length(self) -> None:
        chunks = [b"chunk-one-" * 60, b"chunk-two-" * 60, b"chunk-three-" * 60]

        async def _streaming_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"text/plain"),
                        (b"content-length", str(sum(len(c) for c in chunks)).encode("ascii")),
                    ],
                }
            )
            for idx, c in enumerate(chunks):
                await send(
                    {
                        "type": "http.response.body",
                        "body": c,
                        "more_body": idx < len(chunks) - 1,
                    }
                )

        mw = AsgiCompressionMiddleware(_streaming_app)
        start, bodies = asyncio.run(
            _run_asgi(mw, _make_http_scope("GET", "/stream", [(b"accept-encoding", b"zstd")]))
        )
        hdrs = _headers_dict(start)
        self.assertEqual(hdrs.get("content-encoding"), ["zstd"])
        self.assertNotIn("content-length", hdrs)
        self.assertEqual(hdrs.get("vary"), ["Accept-Encoding"])
        raw_compressed = b"".join(m["body"] for m in bodies)
        self.assertEqual(
            zstd.ZstdDecompressor().decompressobj().decompress(raw_compressed),
            b"".join(chunks),
        )

    def test_skip_head_204_304_existing_encoding_no_transform_and_non_http(self) -> None:
        big = b"z" * 4096
        ae = [(b"accept-encoding", b"zstd, gzip")]

        # HEAD
        mw_head = AsgiCompressionMiddleware(_static_app(b"", status=200))
        start_h, _ = asyncio.run(_run_asgi(mw_head, _make_http_scope("HEAD", "/big", ae)))
        self.assertNotIn("content-encoding", _headers_dict(start_h))

        # 204 & 304
        for code in (204, 304):
            mw_code = AsgiCompressionMiddleware(_static_app(b"", status=code))
            start_c, _ = asyncio.run(_run_asgi(mw_code, _make_http_scope("GET", "/empty", ae)))
            self.assertEqual(start_c["status"], code)
            self.assertNotIn("content-encoding", _headers_dict(start_c))

        # 已有 Content-Encoding
        mw_enc = AsgiCompressionMiddleware(
            _static_app(big, headers=[(b"content-type", b"text/plain"), (b"content-encoding", b"br")])
        )
        start_e, bodies_e = asyncio.run(_run_asgi(mw_enc, _make_http_scope("GET", "/pre", ae)))
        self.assertEqual(_headers_dict(start_e).get("content-encoding"), ["br"])
        self.assertEqual(b"".join(m["body"] for m in bodies_e), big)

        # Cache-Control: no-transform
        mw_nt = AsgiCompressionMiddleware(
            _static_app(
                big,
                headers=[
                    (b"content-type", b"text/plain"),
                    (b"cache-control", b"public, no-transform"),
                ],
            )
        )
        start_nt, bodies_nt = asyncio.run(_run_asgi(mw_nt, _make_http_scope("GET", "/nt", ae)))
        self.assertNotIn("content-encoding", _headers_dict(start_nt))
        self.assertEqual(b"".join(m["body"] for m in bodies_nt), big)

        # 非 http scope（lifespan）直接透传
        called: list[str] = []

        async def _lifespan_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            called.append(scope["type"])

        mw_ls = AsgiCompressionMiddleware(_lifespan_app)
        asyncio.run(mw_ls({"type": "lifespan"}, None, None))
        self.assertEqual(called, ["lifespan"])

    def test_get_mcp_and_admin_events_skipped_zero_buffering(self) -> None:
        async def _verify_zero_buffer(path: str) -> None:
            chunk1_seen = asyncio.Event()
            release_chunk2 = asyncio.Event()
            received_chunks: list[bytes] = []
            start_msg: dict[str, Any] = {}

            async def _sse_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                await send(
                    {
                        "type": "http.response.start",
                        "status": 200,
                        "headers": [(b"content-type", b"text/event-stream")],
                    }
                )
                await send(
                    {
                        "type": "http.response.body",
                        "body": b"event: ping\ndata: 1\n\n",
                        "more_body": True,
                    }
                )
                await release_chunk2.wait()
                await send(
                    {
                        "type": "http.response.body",
                        "body": b"event: ping\ndata: 2\n\n",
                        "more_body": False,
                    }
                )

            async def _send(message: dict[str, Any]) -> None:
                nonlocal start_msg
                if message["type"] == "http.response.start":
                    start_msg = message
                elif message["type"] == "http.response.body":
                    received_chunks.append(message["body"])
                    chunk1_seen.set()

            mw = AsgiCompressionMiddleware(_sse_app)
            scope = _make_http_scope("GET", path, [(b"accept-encoding", b"zstd, gzip")])
            task = asyncio.create_task(mw(scope, None, _send))
            # 第一个 chunk 必须在不释放第二个 chunk 的情况下立即到达
            await asyncio.wait_for(chunk1_seen.wait(), timeout=2.0)
            self.assertNotIn("content-encoding", _headers_dict(start_msg))
            self.assertEqual(received_chunks, [b"event: ping\ndata: 1\n\n"])
            release_chunk2.set()
            await asyncio.wait_for(task, timeout=2.0)
            self.assertEqual(
                b"".join(received_chunks),
                b"event: ping\ndata: 1\n\nevent: ping\ndata: 2\n\n",
            )

        for path in ("/mcp", "/gpt/mcp", "/admin/events", "/gpt/admin/events"):
            with self.subTest(path=path):
                asyncio.run(_verify_zero_buffer(path))

    def test_post_mcp_sse_incremental_flush_zstd_and_gzip(self) -> None:
        async def _verify_sse_flush(path: str, encoding: str, accept_header: bytes) -> None:
            first_chunk_arrived = asyncio.Event()
            allow_second_chunk = asyncio.Event()
            received_chunks: list[bytes] = []
            start_msg: dict[str, Any] = {}

            event1 = b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
            event2 = b'event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"done":true}}\n\n'

            async def _post_sse_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                await send(
                    {
                        "type": "http.response.start",
                        "status": 200,
                        "headers": [
                            (b"content-type", b"text/event-stream; charset=utf-8"),
                            (b"content-length", b"9999"),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": event1, "more_body": True})
                await allow_second_chunk.wait()
                await send({"type": "http.response.body", "body": event2, "more_body": False})

            async def _send(message: dict[str, Any]) -> None:
                nonlocal start_msg
                if message["type"] == "http.response.start":
                    start_msg = message
                elif message["type"] == "http.response.body":
                    received_chunks.append(message["body"])
                    if message["body"]:
                        first_chunk_arrived.set()

            mw = AsgiCompressionMiddleware(_post_sse_app)
            scope = _make_http_scope("POST", path, [(b"accept-encoding", accept_header)])
            task = asyncio.create_task(mw(scope, None, _send))

            # 不释放第二个 chunk，必须立即收到第一块并能增量解压出完整 event1
            await asyncio.wait_for(first_chunk_arrived.wait(), timeout=2.0)
            hdrs = _headers_dict(start_msg)
            self.assertEqual(hdrs.get("content-encoding"), [encoding])
            self.assertNotIn("content-length", hdrs)
            self.assertEqual(hdrs.get("vary"), ["Accept-Encoding"])
            self.assertEqual(hdrs.get("x-accel-buffering"), ["no"])

            first_wire = b"".join(received_chunks)
            self.assertGreater(len(first_wire), 0)

            if encoding == "zstd":
                decomp = zstd.ZstdDecompressor().decompressobj()
            else:
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)

            dec1 = decomp.decompress(first_wire)
            self.assertEqual(dec1, event1)

            # 放行第二块并结束流，增量解压剩余数据应精确还原 event2
            idx_before = len(received_chunks)
            allow_second_chunk.set()
            await asyncio.wait_for(task, timeout=2.0)
            rest_wire = b"".join(received_chunks[idx_before:])
            dec2 = decomp.decompress(rest_wire)
            self.assertEqual(dec2, event2)

        for path in ("/mcp", "/gpt/mcp"):
            for encoding, ae in (("zstd", b"zstd, gzip"), ("gzip", b"gzip")):
                with self.subTest(path=path, encoding=encoding):
                    asyncio.run(_verify_sse_flush(path, encoding, ae))

    def test_v3_host_app_end_to_end_compression_and_gpt_login_compat(self) -> None:
        public_host = "desktop-wave2a.test.ts.net"
        base_a = f"https://{public_host}"
        base_b = f"https://{public_host}/gpt"

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_a = base / "data"
            data_b = base / "data-gpt"
            projects_file = base / "projects.json"
            proj.mkdir(parents=True, exist_ok=True)
            data_a.mkdir(parents=True, exist_ok=True)
            data_b.mkdir(parents=True, exist_ok=True)
            (proj / "demo.txt").write_text("hello wave2a\n", encoding="utf-8")
            save_projects(
                projects_file,
                {
                    "projects": {"proj": str(proj.resolve())},
                    "active": "proj",
                    "recent": [],
                    "default": str(proj.resolve()),
                },
            )
            cfg_a = GatewayConfig(
                public_base_url=base_a,
                project_root=proj.resolve(),
                data_dir=data_a,
                login_password="wave2a-password",
                session_cookie=SESSION_COOKIE_NAME,
                allow_write=True,
                exec_armed=True,
            )
            cfg_b = GatewayConfig(
                public_base_url=base_b,
                project_root=proj.resolve(),
                data_dir=data_b,
                login_password="wave2a-password",
                session_cookie=SESSION_COOKIE_NAME,
                allow_write=True,
                exec_armed=True,
            )

            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            token_a = host_app.state.oauth_repo_a.issue_token("gemini-cli", ["gateway"], base_a).token
            token_b = host_app.state.oauth_repo_b.issue_token("chatgpt-cli", ["gateway"], base_b).token

            with TestClient(
                host_app,
                base_url=base_a,
                client=("198.51.100.33", 45000),
            ) as client:
                # 1) POST /mcp tools/list（响应 > 1KB）走 zstd 压缩且客户端自动解压正常
                r_mcp_z = client.post(
                    "/mcp",
                    headers={
                        "Host": public_host,
                        "Authorization": f"Bearer {token_a}",
                        "Accept": "application/json, text/event-stream",
                        "Accept-Encoding": "zstd, gzip",
                        "Content-Type": "application/json",
                    },
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                )
                self.assertEqual(r_mcp_z.status_code, 200, r_mcp_z.text)
                self.assertEqual(r_mcp_z.headers.get("content-encoding"), "zstd")
                self.assertEqual(r_mcp_z.headers.get("x-accel-buffering"), "no")
                self.assertIn("accept-encoding", (r_mcp_z.headers.get("vary") or "").lower())
                # 兼容 Starlette TestClient（部分 httpx/httpx2 版本不自动解压 zstd，保留原始帧字节）
                if r_mcp_z.content.startswith(b"\x28\xb5\x2f\xfd"):
                    decompressed = zstd.ZstdDecompressor().decompressobj().decompress(
                        r_mcp_z.content
                    )
                    self.assertLess(len(r_mcp_z.content), len(decompressed))
                    mcp_z_text = decompressed.decode("utf-8")
                else:
                    mcp_z_text = r_mcp_z.text
                self.assertIn("list_projects", mcp_z_text)

                # 2) POST /gpt/mcp tools/list 走 gzip 压缩正常
                r_gpt_g = client.post(
                    "/gpt/mcp",
                    headers={
                        "Host": public_host,
                        "Authorization": f"Bearer {token_b}",
                        "Accept": "application/json, text/event-stream",
                        "Accept-Encoding": "gzip",
                        "Content-Type": "application/json",
                    },
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                self.assertEqual(r_gpt_g.status_code, 200, r_gpt_g.text)
                self.assertEqual(r_gpt_g.headers.get("content-encoding"), "gzip")
                self.assertIn("accept-encoding", (r_gpt_g.headers.get("vary") or "").lower())
                self.assertIn("list_projects", r_gpt_g.text)

                # The B-channel password form stays on the public OAuth endpoint.
                self.assertEqual(client.get("/gpt/login", follow_redirects=False).status_code, 404)
                r_login = client.get(
                    "/gpt/authorize?response_type=code&client_id=wave2a",
                    headers={
                        "Host": public_host,
                        "Accept-Encoding": "zstd, gzip",
                    },
                )
                self.assertEqual(r_login.status_code, 200, r_login.text)
                self.assertIn('action="/gpt/authorize"', r_login.text)
                self.assertNotIn("/login", r_login.text)
                self.assertIn("client_id=wave2a", r_login.text)


if __name__ == "__main__":
    unittest.main()
