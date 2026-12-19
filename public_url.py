# -*- coding: utf-8 -*-
"""公网基址（OAuth issuer）的解析：显式参数 > 环境变量 > Tailscale 自动探测 > 空串。

为什么要自动探测
----------------
``public_base_url`` 同时承担两个角色：OAuth 的 issuer，以及用户在 Gemini / ChatGPT
侧填写的 MCP 服务器地址。它等于本机 Tailscale 的 MagicDNS 名（Funnel 的对外域名）。

写死域名后，只要发生下面任一变化，网关就会继续对外声明一个已经不通的地址：

* 更换 Tailscale 账号或 tailnet 后，域名后缀可能变化
* 改了主机名（``node.example.ts.net`` → ``workstation.example.ts.net``）

2026-12-01 就是这样挂的：进程正常、端口在听、Funnel 也在转发，但连接器里存的还是旧域名，
表现为「服务不可达 / 连接被拒绝」；如果旧域名还能解析，则会变成「连上了但一直鉴权失败」
（因为 issuer 不匹配）。所以这里统一从本机 Tailscale 身份现取，不再维护常量。
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
from urllib.parse import urlsplit

# 提前在模块顶层导入 wintypes，避免 autostart_launcher 后台线程探测时与主线程 import main_v3 争抢导入锁
if os.name == "nt":
    from ctypes import wintypes
else:
    wintypes = None  # type: ignore[assignment]

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# 固定安装目录优先，避免从当前解压目录误取同名程序。
_TAILSCALE_CANDIDATES = tuple(
    os.path.join(os.environ[key], "Tailscale", "tailscale.exe")
    for key in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)") if os.environ.get(key)
)

# Windows 下 tailscaled 暴露的 LocalAPI Named Pipe，直连可省去每次拉起 tailscale.exe 的冷启动开销。
_TAILSCALE_NAMED_PIPE = r"\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled"
_LOCALAPI_HEADERS = b" HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n"
_LOCALAPI_STATUS_REQUEST = b"GET /localapi/v0/status?peers=false" + _LOCALAPI_HEADERS
_LOCALAPI_SERVE_CONFIG_REQUEST = b"GET /localapi/v0/serve-config" + _LOCALAPI_HEADERS
LOCALAPI_TIMEOUT_S = 1.5
_MAX_LOCALAPI_RESPONSE_BYTES = 16 * 1024 * 1024
_FUNNEL_CACHE_LOCK = __import__("threading").Lock()
_FUNNEL_CACHE: dict[int, tuple[float, bool | None]] = {}

PROBE_TIMEOUT_S = 8.0
# 首次探测为空时的重试间隔：开机/网络切换瞬间 tailscaled 可能短暂不是 Running，
# 等一下通常就好；再失败就说明环境真有问题，交给调用方 fail loud。
RETRY_DELAY_S = 2.0


def _log(msg: str) -> None:
    """探测失败必须留痕：失败的后果是公网 Host 不进白名单（全部 421），
    不记日志就无法回溯是超时、CLI 缺失还是 tailscaled 未运行。
    autostart_launcher 会在探测前把 stderr 重定向到 data*/autostart.log。"""
    stream = sys.stderr
    if stream is None:  # pythonw 且尚未重定向时无处可写，只能放弃
        return
    try:
        print("[public_url] {} {}".format(time.strftime("%Y-%m-%d %H:%M:%S"), msg),
              file=stream, flush=True)
    except Exception:
        pass


def tailscale_exe() -> str:
    """返回 tailscale 可执行文件路径，找不到返回空串。"""
    for candidate in _TAILSCALE_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return shutil.which("tailscale.exe" if os.name == "nt" else "tailscale") or ""


def _extract_dns_name_from_status(data: object, source: str) -> str:
    """从 Tailscale status JSON 中提取本机 MagicDNS 名（不带结尾的点）。

    Named Pipe LocalAPI 与 `tailscale status --json` 返回同一套结构，
    共用解析逻辑以保证两种路径的 BackendState / Self.DNSName / CertDomains 语义一致。
    """
    if not isinstance(data, dict):
        _log("探测失败（{}）：status JSON 根节点不是对象".format(source))
        return ""
    state = str(data.get("BackendState") or "")
    if state != "Running":
        _log("探测失败（{}）：BackendState={!r}（需要 Running，未登录请先 tailscale up）".format(
            source, state))
        return ""
    self_info = data.get("Self")
    certs = data.get("CertDomains")
    candidates = [self_info.get("DNSName")] if isinstance(self_info, dict) else []
    if isinstance(certs, list):
        candidates.extend(certs)
    names = (str(item or "").strip().rstrip(".") for item in candidates)
    dns_name = next((name for name in names if name), "")
    if not dns_name:
        _log("探测失败（{}）：BackendState=Running 但 Self.DNSName 与 CertDomains 均为空（MagicDNS 未启用？）".format(
            source))
    return dns_name


def _decode_chunked_body(body: bytes) -> bytes:
    """解码 HTTP/1.1 Transfer-Encoding: chunked 响应体。"""
    out = bytearray()
    pos = 0
    total = len(body)
    while True:
        line_end = body.find(b"\r\n", pos)
        if line_end == -1:
            raise ValueError("chunked 响应不完整：缺少块大小行尾")
        size_line = body[pos:line_end].split(b";", 1)[0].strip()
        if not size_line:
            raise ValueError("chunked 响应块大小为空")
        try:
            chunk_size = int(size_line, 16)
        except ValueError as exc:
            raise ValueError(f"chunked 块大小非法：{size_line!r}") from exc
        if chunk_size < 0:
            raise ValueError(f"chunked 块大小为负：{chunk_size}")
        pos = line_end + 2
        if chunk_size == 0:
            break
        end_pos = pos + chunk_size
        if end_pos + 2 > total:
            raise ValueError("chunked 响应体截断")
        if body[end_pos:end_pos + 2] != b"\r\n":
            raise ValueError("chunked 块数据末尾缺少 CRLF")
        out.extend(body[pos:end_pos])
        pos = end_pos + 2
    return bytes(out)


def _parse_http_json_response(raw: bytes) -> object:
    """解析 LocalAPI 返回的原生 HTTP/1.1 响应并反序列化 JSON 体。

    支持 Transfer-Encoding: chunked、Content-Length 以及 Connection: close EOF 模式，
    任何协议畸形或非 200 状态都抛 ValueError，交由上层无缝回退到 CLI。
    """
    header_bytes, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        raise ValueError("HTTP 响应缺少头部结束分隔符")
    status, *header_lines = header_bytes.decode("iso-8859-1").split("\r\n")
    status_parts = status.split(" ", 2)
    if len(status_parts) < 2 or not status_parts[0].upper().startswith("HTTP/"):
        raise ValueError(f"HTTP 状态行非法：{status!r}")
    try:
        status_code = int(status_parts[1])
    except ValueError as exc:
        raise ValueError(f"HTTP 状态码非法：{status_parts[1]!r}") from exc
    if status_code != 200:
        raise ValueError(f"LocalAPI 返回非 200 状态码：{status_code}")

    headers: dict[str, str] = {}
    for line in header_lines:
        name, colon, value = line.partition(":")
        if colon:
            key = name.strip().lower()
            headers[key] = f"{headers[key]}, {value.strip()}" if key in headers else value.strip()

    transfer_encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in transfer_encoding:
        payload = _decode_chunked_body(body)
    elif "content-length" in headers:
        try:
            expected_len = int(headers["content-length"].strip())
        except ValueError as exc:
            raise ValueError(f"Content-Length 非法：{headers['content-length']!r}") from exc
        if expected_len < 0 or len(body) < expected_len:
            raise ValueError(
                f"HTTP 响应体不完整：期望 {expected_len} 字节，实际 {len(body)} 字节"
            )
        payload = body[:expected_len]
    else:
        payload = body

    return json.loads(payload.decode("utf-8"))


def _query_tailscale_localapi_windows(
    pipe_path: str = _TAILSCALE_NAMED_PIPE,
    timeout_s: float = LOCALAPI_TIMEOUT_S,
    request_bytes: bytes = _LOCALAPI_STATUS_REQUEST,
) -> bytes:
    """通过 Win32 Overlapped Named Pipe 向 tailscaled LocalAPI 发送一次 HTTP/1.1 请求。

    之所以不用阻塞式 open()/ReadFile，是因为 tailscaled 卡死或半开时同步管道读会永久挂住；
    使用 FILE_FLAG_OVERLAPPED + WaitForSingleObject + CancelIoEx 可严格在 timeout_s 内返回。
    """
    if os.name != "nt":
        raise OSError("Named Pipe LocalAPI 仅在 Windows 可用")
    if timeout_s <= 0:
        raise TimeoutError(f"Tailscale LocalAPI 超时（{timeout_s}s）")

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    FILE_FLAG_OVERLAPPED = 0x40000000
    # tailscaled 服务端会调用 ImpersonateNamedPipeClient 校验调用方权限，
    # 必须显式传入 SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION，否则会返回 401。
    SECURITY_SQOS_PRESENT = 0x00100000
    SECURITY_IMPERSONATION = 0x00020000
    PIPE_FLAGS = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION
    ERROR_HANDLE_EOF = 38
    ERROR_BROKEN_PIPE = 109
    ERROR_PIPE_BUSY = 231
    ERROR_MORE_DATA = 234
    ERROR_IO_PENDING = 997
    WAIT_OBJECT_0 = 0
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    # 使用独立 WinDLL 实例绑定签名，避免污染全局 ctypes.windll.kernel32
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle_t, dword, flag = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL
    count_ptr, overlapped_ptr = ctypes.POINTER(dword), ctypes.POINTER(_OVERLAPPED)
    string, pointer = wintypes.LPCWSTR, wintypes.LPVOID
    signatures = {
        "CreateFileW": (handle_t, string, dword, dword, pointer, dword, dword, handle_t),
        "WaitNamedPipeW": (flag, string, dword),
        "CreateEventW": (handle_t, pointer, flag, flag, string),
        "ResetEvent": (flag, handle_t),
        "WriteFile": (flag, handle_t, wintypes.LPCVOID, dword, count_ptr, overlapped_ptr),
        "ReadFile": (flag, handle_t, pointer, dword, count_ptr, overlapped_ptr),
        "WaitForSingleObject": (dword, handle_t, dword),
        "GetOverlappedResult": (flag, handle_t, overlapped_ptr, count_ptr, flag),
        "CancelIoEx": (flag, handle_t, overlapped_ptr),
        "CloseHandle": (flag, handle_t),
    }
    for name, (result, *args) in signatures.items():
        func = getattr(kernel32, name)
        func.argtypes, func.restype = args, result

    deadline = time.monotonic() + float(timeout_s)

    def _remaining_ms() -> int:
        rem = deadline - time.monotonic()
        return max(1, int(rem * 1000)) if rem > 0 else 0

    def transfer(buffer, *, reading):
        """Keep buffer and OVERLAPPED alive until completion or confirmed cancellation."""
        kernel32.ResetEvent(event)
        ov = _OVERLAPPED()
        ov.hEvent = event
        count = wintypes.DWORD(0)
        operation = kernel32.ReadFile if reading else kernel32.WriteFile
        if operation(handle, buffer, len(buffer), ctypes.byref(count), ctypes.byref(ov)):
            return count.value

        err = ctypes.get_last_error()
        if err == ERROR_IO_PENDING:
            remaining = _remaining_ms()
            if not remaining or kernel32.WaitForSingleObject(event, remaining) != WAIT_OBJECT_0:
                if kernel32.CancelIoEx(handle, ctypes.byref(ov)):
                    kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(count), True)
                action = "读取" if reading else "写入"
                raise TimeoutError(f"{action} Tailscale Named Pipe 超时（{timeout_s:.2f}s）")
            if kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(count), False):
                return count.value
            err = ctypes.get_last_error()
        if reading and err in (ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF):
            return 0
        if reading and err == ERROR_MORE_DATA:
            return count.value
        raise ctypes.WinError(err)

    handle = event = None
    try:
        while True:
            handle = kernel32.CreateFileW(
                pipe_path, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, PIPE_FLAGS, None,
            )
            if handle and handle != INVALID_HANDLE_VALUE:
                break
            err = ctypes.get_last_error()
            if err != ERROR_PIPE_BUSY:
                raise ctypes.WinError(err)
            remaining = _remaining_ms()
            if not remaining:
                raise TimeoutError(f"等待 Tailscale Named Pipe 超时（{timeout_s:.2f}s）")
            if not kernel32.WaitNamedPipeW(pipe_path, remaining):
                raise ctypes.WinError(ctypes.get_last_error())

        event = kernel32.CreateEventW(None, True, False, None)
        if not event:
            raise ctypes.WinError(ctypes.get_last_error())

        sent = 0
        while sent < len(request_bytes):
            written = transfer(bytes(request_bytes[sent:]), reading=False)
            if not written:
                raise OSError("写入 Tailscale Named Pipe 返回 0 字节")
            sent += written

        # Read until the peer closes (Connection: close), on the same deadline.
        buf = ctypes.create_string_buffer(16384)
        response = bytearray()
        while count := transfer(buf, reading=True):
            response.extend(buf.raw[:count])
            if len(response) > _MAX_LOCALAPI_RESPONSE_BYTES:
                raise ValueError("Tailscale LocalAPI 响应体超过安全上限")
        return bytes(response)
    finally:
        if event:
            kernel32.CloseHandle(event)
        if handle and handle != INVALID_HANDLE_VALUE:
            kernel32.CloseHandle(handle)


def _detect_tailscale_dns_name_via_pipe(timeout_s: float = LOCALAPI_TIMEOUT_S) -> str:
    """优先通过 Windows Named Pipe 直连 Tailscale LocalAPI 获取 MagicDNS 名。"""
    if os.name != "nt":
        return ""
    try:
        raw = _query_tailscale_localapi_windows(_TAILSCALE_NAMED_PIPE, timeout_s=timeout_s)
        data = _parse_http_json_response(raw)
    except (OSError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        _log("LocalAPI Named Pipe 探测不可用，将回退到 tailscale CLI：{}: {}".format(
            type(exc).__name__, exc))
        return ""
    return _extract_dns_name_from_status(data, source="localapi")


def _detect_tailscale_dns_name_via_cli(timeout_s: float = PROBE_TIMEOUT_S) -> str:
    """通过调用 tailscale.exe status --json 获取本机 MagicDNS 名（兜底路径）。"""
    exe = tailscale_exe()
    if not exe:
        _log("探测失败：找不到 tailscale 可执行文件（候选路径与 PATH 均无）")
        return ""
    try:
        proc = subprocess.run(
            [exe, "status", "--json"], capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout_s,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        _log("探测失败：执行 `{} status --json` 异常（超时 {}s）：{}: {}".format(
            exe, timeout_s, type(exc).__name__, exc))
        return ""
    if proc.returncode != 0 or not proc.stdout.strip():
        _log(f"探测失败：tailscale status 返回码 {proc.returncode}")
        return ""
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        _log("探测失败：tailscale status 输出不是合法 JSON：{}".format(exc))
        return ""
    return _extract_dns_name_from_status(data, source="cli")


def detect_tailscale_dns_name(timeout_s: float = PROBE_TIMEOUT_S) -> str:
    """读取本机 Tailscale 的 MagicDNS 名（不带结尾的点）；不可用时返回空串。

    Windows 下优先直连 tailscaled Named Pipe LocalAPI（单次上限 1.5s），
    管道缺失、权限不足、超时或解析失败时自动无缝回退到 `tailscale.exe status --json`。
    每个失败分支都会先记一条日志再返回空串；是否因此拒绝启动由调用方决定
    （见 :func:`detect_tailscale_base_url_with_retry`）。
    """
    if os.name == "nt":
        dns_name = _detect_tailscale_dns_name_via_pipe(
            timeout_s=min(timeout_s, LOCALAPI_TIMEOUT_S)
        )
        if dns_name:
            return dns_name
    return _detect_tailscale_dns_name_via_cli(timeout_s=timeout_s)


def detect_tailscale_base_url() -> str:
    """返回 ``https://<MagicDNS 名>``；拿不到返回空串。"""
    name = detect_tailscale_dns_name()
    return "https://{}".format(name) if name else ""


def serve_config_matches_funnel(data: object, port: int) -> bool:
    """解析 Tailscale ipn.ServeConfig JSON，确认存在启用的 Funnel 且代理指向本机 port。"""
    def mapping(value):
        return value if isinstance(value, dict) else {}

    def is_target(handler):
        proxy = str(mapping(handler).get("Proxy") or "").strip()
        if not proxy:
            return False
        try:
            target = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
            return target.port == port and (target.hostname or "").lower() in _LOOPBACK_HOSTS
        except ValueError:
            return False

    config = mapping(data)
    web = mapping(config.get("Web"))
    for key, enabled in mapping(config.get("AllowFunnel")).items():
        if enabled is True:
            handlers = mapping(mapping(web.get(key)).get("Handlers"))
            if any(is_target(handler) for handler in handlers.values()):
                return True
    return False


def probe_funnel_active(port: int = 8787, ttl_s: float = 30.0, *, force_refresh: bool = False) -> bool | None:
    """通过 Windows Named Pipe 只读查询 /localapi/v0/serve-config 判断 Funnel 映射是否活跃。

    仅使用 Named Pipe（绝不回退拉起 tailscale.exe CLI），含 None 失败结果均做 TTL 缓存。
    """
    if os.name != "nt":
        return None
    now = time.monotonic()
    with _FUNNEL_CACHE_LOCK:
        cached = _FUNNEL_CACHE.get(port)
        if not force_refresh and cached is not None and (now - cached[0]) < ttl_s:
            return cached[1]
    result: bool | None
    try:
        raw = _query_tailscale_localapi_windows(
            _TAILSCALE_NAMED_PIPE,
            timeout_s=LOCALAPI_TIMEOUT_S,
            request_bytes=_LOCALAPI_SERVE_CONFIG_REQUEST,
        )
        data = _parse_http_json_response(raw)
        result = serve_config_matches_funnel(data, port)
    except Exception:
        result = None
    with _FUNNEL_CACHE_LOCK:
        _FUNNEL_CACHE[port] = (time.monotonic(), result)
    return result


def detect_tailscale_base_url_with_retry(retries: int = 1,
                                        delay_s: float = RETRY_DELAY_S) -> str:
    """探测为空时间隔 ``delay_s`` 退避重试 ``retries`` 次；仍为空返回空串。"""
    url = detect_tailscale_base_url()
    for attempt in range(retries):
        if url:
            break
        wait_s = delay_s * (2 ** attempt)
        _log("第 {} 次重试探测（{}s 后）".format(attempt + 1, wait_s))
        time.sleep(wait_s)
        url = detect_tailscale_base_url()
    return url


# 探测彻底失败时给调用方的统一报错。不允许退化成 http://127.0.0.1:port：
# 那样服务「启动成功、端口在听」，但公网域名不在 MCP 的 Host 白名单里，
# 云端客户端全部 421，且看不出原因。
FAIL_MESSAGE = (
    "无法确定公网基址（public_base_url），拒绝启动。"
    "Tailscale 探测失败（原因见上方 [public_url] 日志）。"
    "处理：确认 `tailscale status` 为 Running；或在 config.local.json 写 public_base_url"
    "（如 https://<MagicDNS 名>），或设置环境变量 GATEWAY_PUBLIC_BASE_URL；"
    "仅本机联调可显式传 --public-base-url http://127.0.0.1:<port>。"
)


def validate_public_base_url(url: str) -> str:
    """校验公网基址格式合法性，返回规整后的 URL；非法时抛出 ValueError。

    规则：
    - 必须包含有效 scheme（http/https）与 hostname；
    - 禁止包含 userinfo（用户名/密码）、query 或 fragment；
    - 非回环主机（非 127.0.0.1 / localhost / ::1）强制要求 https。
    """
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("public_base_url 不能为空")
    parts = urlsplit(cleaned)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"public_base_url 必须包含有效协议 http:// 或 https://，实际值：{url!r}"
        )
    hostname = (parts.hostname or "").lower()
    if not hostname:
        raise ValueError(f"public_base_url 缺少有效主机名，实际值：{url!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError(
            f"public_base_url 禁止包含 userinfo（用户名/密码），实际值：{url!r}"
        )
    if parts.query or parts.fragment or "?" in cleaned or "#" in cleaned:
        raise ValueError(
            f"public_base_url 禁止包含 query 或 fragment，实际值：{url!r}"
        )
    _ = parts.port
    if hostname not in _LOOPBACK_HOSTS and scheme != "https":
        raise ValueError(
            f"public_base_url 非回环主机（{hostname}）必须使用 https://，实际值：{url!r}"
        )
    return cleaned


def resolve_public_base_url(explicit: str = "", local_value: str = "") -> str:
    """按优先级解析公网基址：显式参数 > 环境变量 > config.local.json > 探测（带一次重试）。

    已去掉结尾斜杠；全部失败时返回空串，由调用方 fail loud。
    """
    for candidate in (explicit, os.environ.get("GATEWAY_PUBLIC_BASE_URL", ""), local_value):
        if candidate and candidate.strip():
            return candidate.strip().rstrip("/")
    return detect_tailscale_base_url_with_retry()


def login_urls(chunks):
    """up 会在授权完成前持续输出，按完整 JSON 对象消费，不能按行切分。"""
    decoder = json.JSONDecoder()
    pending = ""
    for chunk in chunks:
        pending += chunk
        if len(pending) > 1024 * 1024:
            raise ValueError("登录响应过大")
        while pending := pending.lstrip():
            try:
                obj, end = decoder.raw_decode(pending)
            except json.JSONDecodeError:
                break
            pending = pending[end:]
            url = obj.get("AuthURL") if isinstance(obj, dict) else None
            if isinstance(url, str) and url.startswith("https://login.tailscale.com/"):
                yield url
    if pending.strip():
        raise ValueError("登录响应不完整")


def login_tailscale():
    import codecs
    import threading

    with subprocess.Popen([tailscale_exe(), "up", "--json", "--timeout=180s"],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        timer = threading.Timer(195, proc.kill)
        timer.start()
        try:
            blocks = iter(lambda: proc.stdout.read1(4096), b"")
            for url in login_urls(codecs.iterdecode(blocks, "utf8")):
                os.startfile(url)
            if proc.wait(timeout=5):
                raise RuntimeError("Tailscale 登录未完成")
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()


def run_tailscale(*args):
    result = subprocess.run([tailscale_exe(), *args], capture_output=True, timeout=35,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise RuntimeError("Tailscale 命令失败，请确认已登录并允许 Funnel")
    return result.stdout


def serve_config():
    config = json.loads(run_tailscale("serve", "status", "--json"))
    if not isinstance(config, dict) or any(not isinstance(config.get(k, {}), dict)
                                           for k in ("TCP", "Web", "AllowFunnel")):
        raise ValueError("无法确认 Serve 配置")
    return config


_FUNNEL_ARGS = ("funnel", "--bg", "--https=443", "http://127.0.0.1:8787")


def _root_mapping(config, host):
    key = host + ":443"
    web = config.get("Web", {}).get(key, {})
    handlers = web.get("Handlers", {}) if isinstance(web, dict) else {}
    if not isinstance(handlers, dict) or not isinstance(handlers.get("/"), dict):
        return False
    return (config.get("AllowFunnel", {}).get(key) is True
            and handlers.get("/", {}).get("Proxy") in ("http://127.0.0.1:8787", "http://localhost:8787")
            and len(handlers) == 1)


def ensure_funnel(host, record):
    before = serve_config()
    if _root_mapping(before, host):
        return
    if (before.get("Foreground") or "443" in before.get("TCP", {})
            or any(key.endswith(":443") for field in ("Web", "AllowFunnel") for key in before.get(field, {}))):
        raise RuntimeError("已有 Serve/Funnel 映射占用 443，已保留原配置")
    # 旧意图可能对应尚未核清的映射，不能覆盖其证据。
    from scripts.upgrade_state_backup import save_json
    if record.exists():
        _log("已有 Funnel 归属记录，请人工核对 443 转发及 funnel.json")
        raise RuntimeError("不能覆盖既有 Funnel 记录")
    intent = {"host": host, "before_digest": _config_digest(before), "status": "pending"}
    save_json(record, intent)
    try:
        run_tailscale(*_FUNNEL_ARGS)
        after = serve_config()
        if not _root_mapping(after, host):
            raise RuntimeError("未能确认新建 Funnel")
        digest = _config_digest(after)
        try:
            save_json(record, dict(intent, status="confirmed", digest=digest))
        except OSError:
            # 写回失败时仍有本次命令的成功回执和读回摘要。再次比对后才可精确撤销。
            if _config_digest(serve_config()) == digest:
                run_tailscale(*_FUNNEL_ARGS, "off")
                record.unlink()
            raise
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        _log("Funnel 配置或归属确认失败，请人工核对 Tailscale 443 转发及 funnel.json")
        raise


def _config_digest(config):
    import hashlib
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()


def remove_funnel(record):
    if not record.exists():
        return
    try:
        owned = json.loads(record.read_text("utf8"))
    except (OSError, ValueError):
        owned = None
    if (not isinstance(owned, dict) or owned.get("status", "confirmed") != "confirmed"
            or not isinstance(owned.get("host"), str) or not owned["host"]
            or not isinstance(owned.get("digest"), str)):
        _log("Funnel 归属未确认，已保留记录，请人工核对 Tailscale 443 转发")
        return
    try:
        config = serve_config()
        if _root_mapping(config, owned["host"]) and _config_digest(config) == owned["digest"]:
            run_tailscale(*_FUNNEL_ARGS, "off")
            record.unlink()
        else:
            _log("Funnel 已变化，保留当前配置和记录，请人工核对 443 转发")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        _log("无法核实或撤销 Funnel，请人工核对 443 转发及 funnel.json")
        raise


if __name__ == "__main__":  # 手动排查用：python public_url.py
    name = detect_tailscale_dns_name()
    print("tailscale dns name : {}".format(name or "(未取到)"))
    print("public base url    : {}".format(detect_tailscale_base_url() or "(未取到)"))
