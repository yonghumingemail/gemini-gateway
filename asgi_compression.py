# === FILE: asgi_compression.py ===
"""纯 ASGI 流式响应压缩中间件（Wave 2A-1）。

设计目标：
- 纯 ASGI 协议实现（零 Starlette BaseHTTPMiddleware 缓冲开销，绝不原地修改 scope["headers"]）；
- 按 RFC 9110 Accept-Encoding 协商压缩算法（支持 q 值与 q=0 显式拒绝），同等优先级下
  优先 zstd（依赖 zstandard）→ gzip（标准库 zlib），不支持则零包装直通；
- 严格跳过 HEAD / <200 / 204 / 304 / 已有 Content-Encoding / Cache-Control: no-transform，
  以及 GET /mcp、GET /gpt/mcp、GET /admin/events、GET /gpt/admin/events 长连接 SSE 零缓冲透传；
- 普通响应（非 text/event-stream）仅在总大小 >= minimum_size（默认 1024B）或流式分块时压缩，
  单包压缩重算精确 Content-Length，流式压缩剥离 Content-Length，均保证 Vary: Accept-Encoding 不重复；
- POST /mcp（含 POST /gpt/mcp）的 text/event-stream 流式响应严禁整包缓冲：收到响应头即放行，
  每个非空 chunk 压缩后立即执行 ZSTD_e_flush（COMPRESSOBJ_FLUSH_BLOCK）或 Z_SYNC_FLUSH 落盘下发，
  并保留/补齐 X-Accel-Buffering: no，防止反代缓冲导致 MCP SSE 首包卡顿。
"""
from __future__ import annotations

import asyncio
from collections import deque
import threading
from typing import Any, Callable, Iterable
import zlib

try:
    import zstandard as _zstd
except ImportError:  # pragma: no cover - 无 zstandard 环境自动降级至 gzip
    _zstd = None


HAS_ZSTD: bool = _zstd is not None

DEFAULT_MINIMUM_SIZE: int = 1024
DEFAULT_ZSTD_LEVEL: int = 3
DEFAULT_GZIP_LEVEL: int = 5
_ASYNC_COMPRESS_THRESHOLD_BYTES: int = 65536

# 长连接 GET SSE 路由默认零缓冲直通，避免空闲保活心跳与长连接状态流被压缩层包裹
DEFAULT_SKIP_GET_PATHS: frozenset[str] = frozenset({
    "/mcp", "/gpt/mcp", "/admin/events", "/gpt/admin/events",
})

# FastMCP / sse-starlette 默认会在 POST /mcp SSE 响应中附加 `Cache-Control: no-cache, no-transform`
# 以阻止中间代理私自缓冲或改写流；本中间件作为源站自身流式压缩层（带逐块 flush 与 X-Accel-Buffering: no），
# 对这些显式放行的 POST SSE 路由豁免 no-transform 跳过判定，确保 MCP 工具大响应可正常走 zstd/gzip 流式压缩。
DEFAULT_COMPRESS_POST_SSE_PATHS: frozenset[str] = frozenset({"/mcp", "/gpt/mcp"})


def _parse_qvalue(params: list[str]) -> float | None:
    """解析 Accept-Encoding 条目参数中的 q 值；非法值返回 None。"""
    for param in params:
        k, sep, v = param.partition("=")
        if not sep or k.strip().lower() != "q":
            continue
        try:
            q = float(v.strip())
        except ValueError:
            return None
        if q < 0.0 or q > 1.0:
            return None
        return q
    return 1.0


def negotiate_encoding(
    accept_encoding: str,
    *,
    allow_zstd: bool = True,
) -> str | None:
    """根据 Accept-Encoding 请求头协商最佳压缩算法（zstd 优先于 gzip）。

    严格遵守 q=0 显式拒绝语义：即使同时携带 `*`，被显式设为 q=0 的编码也不会被选中。
    """
    explicit = {}
    wildcard_q = 0.0
    for part in (accept_encoding or "").split(","):
        name, *params = part.split(";")
        coding = name.strip().lower()
        q = _parse_qvalue(params)
        if q is None:
            continue
        if coding == "*":
            wildcard_q = q
        elif coding in ("zstd", "gzip"):
            # Explicit q=0 takes precedence even if a wildcard or another declaration permits it.
            old = explicit.get(coding, q)
            explicit[coding] = min(old, q) if 0.0 in (old, q) else max(old, q)

    zstd_q = explicit.get("zstd", wildcard_q) if allow_zstd and _zstd is not None else 0.0
    gzip_q = explicit.get("gzip", wildcard_q)

    if zstd_q <= 0.0 and gzip_q <= 0.0:
        return None
    # q 值更高者胜出；同等 q 值（例如 `gzip, zstd`）优先选择压缩率与速度更优的 zstd
    if zstd_q >= gzip_q and zstd_q > 0.0:
        return "zstd"
    return "gzip"


Headers = list[tuple[bytes, bytes]]


def _values(headers, name: bytes):
    for key, value in headers:
        if key.lower() == name:
            yield value.decode("latin-1")


def _tokens(headers, name):
    return (token.strip().lower() for value in _values(headers, name)
            for token in value.split(",") if token.strip())


def _extract_accept_encoding(headers: Iterable[tuple[bytes, bytes]]) -> str:
    """Merge request headers without altering the request or losing q values."""
    return ", ".join(v.strip() for v in _values(headers, b"accept-encoding") if v.strip())


def _has_existing_content_encoding(headers: Headers) -> bool:
    return any(t != "identity" for t in _tokens(headers, b"content-encoding"))


def _has_no_transform(headers: Headers) -> bool:
    return "no-transform" in _tokens(headers, b"cache-control")


def _extract_media_type(headers: Headers) -> str:
    return next(_values(headers, b"content-type"), "").split(";", 1)[0].strip().lower()


def _ensure_vary_accept_encoding(headers: Headers) -> Headers:
    if any(t in ("*", "accept-encoding") for t in _tokens(headers, b"vary")):
        return headers
    result = list(headers)
    for index, (key, value) in enumerate(headers):
        if key.lower() == b"vary":
            prefix = value.strip() + b", " if value.strip() else b""
            result[index] = (key, prefix + b"Accept-Encoding")
            return result
    result.append((b"vary", b"Accept-Encoding"))
    return result


def _ensure_no_accel_buffering(headers: Headers) -> Headers:
    """Preserve existing SSE header spelling and force proxy buffering off."""
    name = b"x-accel-buffering"
    if not any(k.lower() == name for k, _ in headers):
        return [*headers, (name, b"no")]
    return [(k, b"no" if k.lower() == name and v.strip().lower() != b"no" else v) for k, v in headers]


def entity_headers(headers, length: int | None, *, encoding: str | None = None) -> Headers:
    """Replace stale entity metadata without changing unrelated or duplicate headers."""
    remove = b"content-encoding" if encoding else b"transfer-encoding"
    result = [(k, v) for k, v in headers if k.lower() not in (b"content-length", remove)]
    if encoding:
        result.append((b"content-encoding", encoding.encode("ascii")))
    if length is not None:
        result.append((b"content-length", str(length).encode("ascii")))
    return result


def response_body(data: bytes, more=False) -> dict:
    return {"type": "http.response.body", "body": data, "more_body": more}


def _build_compressed_headers(raw_headers: Headers, encoding: str, *,
                              content_length: int | None, is_sse: bool) -> Headers:
    headers = entity_headers(raw_headers, content_length, encoding=encoding)
    headers = _ensure_vary_accept_encoding(headers)
    return _ensure_no_accel_buffering(headers) if is_sse else headers


_ZSTD_POOL_LOCK = threading.Lock()
_ZSTD_POOL_MAX_PER_LEVEL = 8
_ZSTD_POOLS: dict[int, deque[Any]] = {}


def _acquire_zstd_compressor(level: int):
    """从池中独占借出一个 ZstdCompressor（严禁跨并发流共享同一 ZSTD_CCtx）。"""
    with _ZSTD_POOL_LOCK:
        pool = _ZSTD_POOLS.get(level)
        if pool:
            return pool.pop()
    return _zstd.ZstdCompressor(level=level)


def _release_zstd_compressor(level: int, comp: Any) -> None:
    if comp is None:
        return
    with _ZSTD_POOL_LOCK:
        pool = _ZSTD_POOLS.setdefault(level, deque())
        if len(pool) < _ZSTD_POOL_MAX_PER_LEVEL:
            pool.append(comp)


def _gzip_compressor(level):
    # 16 + MAX_WBITS selects standard gzip framing, including CRC32 and ISIZE.
    return zlib.compressobj(level=level, method=zlib.DEFLATED, wbits=16 + zlib.MAX_WBITS)


class _StreamCompressor:
    """统一封装 zstd / gzip 的增量流式压缩与即时 flush 接口。"""

    def __init__(self, encoding: str, *, zstd_level: int, gzip_level: int) -> None:
        self.encoding = encoding
        self._zstd_level = zstd_level
        self._zstd_cctx = None
        if encoding == "zstd":
            if _zstd is None:  # pragma: no cover
                raise RuntimeError("zstandard is not available")
            self._zstd_cctx = _acquire_zstd_compressor(zstd_level)
            self._stream = self._zstd_cctx.compressobj()
            self._flush = _zstd.COMPRESSOBJ_FLUSH_BLOCK
            self._finish = _zstd.COMPRESSOBJ_FLUSH_FINISH
        elif encoding == "gzip":
            self._stream = _gzip_compressor(gzip_level)
            self._flush, self._finish = zlib.Z_SYNC_FLUSH, zlib.Z_FINISH
        else:  # pragma: no cover
            raise ValueError(f"unsupported encoding: {encoding}")

    def compress(self, data: bytes) -> bytes:
        return self._stream.compress(data) if data else b""

    def compress_and_flush(self, data: bytes) -> bytes:
        """SSE must flush a decompressible block for each nonempty chunk."""
        return self.compress(data) + self._stream.flush(self._flush)

    def finish(self, data: bytes = b"") -> bytes:
        try:
            return self.compress(data) + self._stream.flush(self._finish)
        finally:
            self.close()

    def close(self):
        if self._zstd_cctx is not None:
            self._stream = None
            ctx, self._zstd_cctx = self._zstd_cctx, None
            _release_zstd_compressor(self._zstd_level, ctx)


def _compress_once(
    data: bytes,
    encoding: str,
    *,
    zstd_level: int,
    gzip_level: int,
) -> bytes:
    """单包一次性压缩（zstd 写入帧内容长度，gzip 走标准 zlib gzip 帧）。"""
    if encoding == "zstd":
        if _zstd is None:  # pragma: no cover
            raise RuntimeError("zstandard is not available")
        comp = _acquire_zstd_compressor(zstd_level)
        try:
            return comp.compress(data)
        finally:
            _release_zstd_compressor(zstd_level, comp)
    if encoding == "gzip":
        comp = _gzip_compressor(gzip_level)
        return comp.compress(data) + comp.flush(zlib.Z_FINISH)
    raise ValueError(f"unsupported encoding: {encoding}")  # pragma: no cover


class AsgiCompressionMiddleware:
    """纯 ASGI 流式响应压缩中间件。"""

    def __init__(
        self,
        app: Callable[..., Any],
        *,
        minimum_size: int = DEFAULT_MINIMUM_SIZE,
        zstd_level: int = DEFAULT_ZSTD_LEVEL,
        gzip_level: int = DEFAULT_GZIP_LEVEL,
        enable_zstd: bool = True,
        skip_get_paths: Iterable[str] | None = None,
        compress_post_sse_paths: Iterable[str] | None = None,
    ) -> None:
        self.app = app
        self.minimum_size = max(0, int(minimum_size))
        self.zstd_level = int(zstd_level)
        self.gzip_level = int(gzip_level)
        self.enable_zstd = bool(enable_zstd)
        def paths(values, default):
            return default if values is None else frozenset(p.rstrip("/") or "/" for p in values)

        self.skip_get_paths = paths(skip_get_paths, DEFAULT_SKIP_GET_PATHS)
        self.compress_post_sse_paths = paths(compress_post_sse_paths, DEFAULT_COMPRESS_POST_SSE_PATHS)

    def _should_skip_scope(self, scope: dict[str, Any]) -> bool:
        if scope.get("type") != "http":
            return True
        method = str(scope.get("method") or "").upper()
        path = str(scope.get("path") or "/").rstrip("/") or "/"
        return method == "HEAD" or (method == "GET" and path in self.skip_get_paths)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if self._should_skip_scope(scope):
            return await self.app(scope, receive, send)
        accept = _extract_accept_encoding(scope.get("headers") or ())
        encoding = negotiate_encoding(accept, allow_zstd=self.enable_zstd)
        if encoding is None:
            return await self.app(scope, receive, send)

        path = str(scope.get("path") or "/").rstrip("/") or "/"
        post = str(scope.get("method") or "").upper() == "POST"
        allow_post_sse = post and path in self.compress_post_sse_paths
        levels = {"zstd_level": self.zstd_level, "gzip_level": self.gzip_level}
        pending = compressor = None
        is_sse = False
        headers = []

        async def start_compressed(length=None):
            nonlocal pending, compressor
            if length is None:
                compressor = _StreamCompressor(encoding, **levels)
            rewritten = _build_compressed_headers(
                headers, encoding, content_length=length, is_sse=is_sse,
            )
            message, pending = dict(pending, headers=rewritten), None
            await send(message)

        async def start_response(message):
            nonlocal pending, compressor, is_sse, headers
            status = int(message.get("status", 200))
            headers = list(message.get("headers") or ())
            is_sse = _extract_media_type(headers) == "text/event-stream"
            pending = compressor = None
            # Only explicit MCP POST SSE routes may override the upstream no-transform.
            if (status < 200 or status in (204, 206, 304)
                    or _has_existing_content_encoding(headers)
                    or (_has_no_transform(headers) and not (is_sse and allow_post_sse))):
                return await send(message)
            pending = dict(message)
            if is_sse:
                # Send immediately. Ordinary responses defer headers until the first body.
                await start_compressed()

        async def send_wrapper(message):
            nonlocal pending
            kind = message.get("type")
            if kind == "http.response.start":
                return await start_response(message)
            if kind != "http.response.body" or (pending is None and compressor is None):
                return await send(message)

            chunk = bytes(message.get("body") or b"")
            more = bool(message.get("more_body", False))
            if pending is not None and not more:
                if len(chunk) < self.minimum_size:
                    start, pending = pending, None
                    await send(start)
                    return await send(message)
                if len(chunk) >= _ASYNC_COMPRESS_THRESHOLD_BYTES:
                    data = await asyncio.to_thread(_compress_once, chunk, encoding, **levels)
                else:
                    data = _compress_once(chunk, encoding, **levels)
                await start_compressed(len(data))
                return await send(response_body(data))

            if pending is not None:
                await start_compressed()
            if not more:
                return await send(response_body(compressor.finish(chunk)))
            if chunk:
                out = compressor.compress_and_flush(chunk) if is_sse else compressor.compress(chunk)
                if out:
                    await send(response_body(out, more=True))

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            if compressor is not None:
                compressor.close()
