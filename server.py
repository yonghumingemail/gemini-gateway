# === FILE: server.py ===
"""
Gemini 网关 MCP 服务：挂载 FastMCP 的 streamable_http_app，
并在其上附加一个极简口令登录页，用于 OAuth 授权前的身份校验。

注意公网基址配置：
- public_base_url：对外的公网基址，用于 OAuth issuer 与 MCP Host 白名单；
- 本地 Agent 派发由独立内聚模块 agent_dispatch.py 驱动，零外部 8765 依赖。
"""
from __future__ import annotations

import asyncio
import atexit
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, nullcontext, suppress
from itertools import islice
from contextvars import ContextVar
import functools
import hmac
import html
import importlib.metadata
import json
import logging
import os
import re
import secrets
import threading
import time
import weakref
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import gw_logging
from backend_fingerprint import backend_snapshot
from redact import redact_secrets
from win_platform import const_time_equals

try:
    _MCP_VERSION = importlib.metadata.version("mcp")
except Exception:
    _MCP_VERSION = "0.0.0"

_MCP_DIAG_LOGGER = logging.getLogger("gemini_gateway.mcp_diag")
_CURRENT_CLIENT_IP: ContextVar[str] = ContextVar("gw_client_ip", default="unknown")
_TOOL_LOG_ROTATE_BYTES = 5 * 1024 * 1024
_DIAG_LOG_LOCK = threading.Lock()
_DEFAULT_EXT_STAMP_PATH = Path(__file__).resolve().parent / "runtime" / "ext_stamp"
_DEFAULT_RESTART_PENDING_PATH = Path(__file__).resolve().parent / "runtime" / "restart_pending.json"

# 进程级 MCP 活跃统计（v3 单进程双通道 /mcp 与 /gpt/mcp 共享，纯内存零 I/O）
_MCP_BUSY_LOCK = threading.Lock()
_MCP_IN_FLIGHT_COUNT = 0
_MCP_LAST_ACTIVITY_MONO = 0.0
_SERVER_STARTED_AT = datetime.now().astimezone().isoformat(timespec="seconds")
_SERVER_STARTED_MONO = time.monotonic()


def _mcp_activity_enter() -> None:
    global _MCP_IN_FLIGHT_COUNT, _MCP_LAST_ACTIVITY_MONO
    with _MCP_BUSY_LOCK:
        _MCP_IN_FLIGHT_COUNT += 1
        _MCP_LAST_ACTIVITY_MONO = time.monotonic()


def _mcp_activity_exit() -> None:
    global _MCP_IN_FLIGHT_COUNT, _MCP_LAST_ACTIVITY_MONO
    with _MCP_BUSY_LOCK:
        _MCP_IN_FLIGHT_COUNT = max(0, _MCP_IN_FLIGHT_COUNT - 1)
        _MCP_LAST_ACTIVITY_MONO = time.monotonic()


def is_mcp_busy(cooldown_s: float = 15.0) -> bool:
    """判断当前是否存在在途 MCP 请求或处于冷却期内，用于 check.ps1 防误杀门禁。"""
    with _MCP_BUSY_LOCK:
        in_flight = _MCP_IN_FLIGHT_COUNT
        last_mono = _MCP_LAST_ACTIVITY_MONO
    if in_flight > 0:
        return True
    if last_mono > 0.0 and cooldown_s > 0.0:
        return (time.monotonic() - last_mono) <= cooldown_s
    return False


# /health 扩展印记按 (规范化路径, mtime_ns, size) 缓存，文件未变时跳过磁盘读取
_EXT_STAMP_CACHE_LOCK = threading.Lock()
_EXT_STAMP_CACHE: dict[str, tuple[tuple[int, int], str]] = {}


def _read_extension_stamp() -> str:
    """读取经 check.ps1 验收门禁原子写入的单行扩展版本印记（按 mtime_ns/size 缓存）；缺失或异常返回空串。"""
    raw_override = (os.environ.get("GATEWAY_EXT_STAMP_PATH") or "").strip()
    stamp_path = Path(raw_override) if raw_override else _DEFAULT_EXT_STAMP_PATH
    cache_key = os.path.normcase(os.path.abspath(str(stamp_path)))
    try:
        st = stamp_path.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        with _EXT_STAMP_CACHE_LOCK:
            _EXT_STAMP_CACHE.pop(cache_key, None)
        return ""
    with _EXT_STAMP_CACHE_LOCK:
        cached = _EXT_STAMP_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            return cached[1]
    try:
        text = stamp_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        with _EXT_STAMP_CACHE_LOCK:
            _EXT_STAMP_CACHE.pop(cache_key, None)
        return ""
    stamp = ""
    for line in text.splitlines():
        cleaned = line.strip()
        if cleaned:
            stamp = cleaned[:64]
            break
    with _EXT_STAMP_CACHE_LOCK:
        _EXT_STAMP_CACHE[cache_key] = (sig, stamp)
    return stamp


def _compute_backend_py_fingerprint(root: Path | None = None) -> str:
    try:
        return backend_snapshot(root)["fingerprint"]
    except OSError:
        # A partial snapshot cannot validate a pending restart.
        return ""


_RESTART_PENDING_CACHE_LOCK = threading.Lock()
_RESTART_PENDING_CACHE: dict[str, tuple[tuple[int, int], dict[str, Any] | None]] = {}
_BOOT_PY_FP_LOCK = threading.Lock()
# 在进程加载时留基线，否则首次打开 /admin 前的源码变更会被当作启动版本。
_BOOT_PY_FP = _compute_backend_py_fingerprint()
_STALE_CHECK_CACHE: tuple[float, bool] = (0.0, False)
_STALE_CHECK_TTL_S = 5.0


def is_backend_code_stale() -> bool:
    """带 5s TTL 节流的后端 .py 指纹漂移检测，用于 /admin 提醒旧进程重启。"""
    global _BOOT_PY_FP, _STALE_CHECK_CACHE
    now = time.monotonic()
    with _BOOT_PY_FP_LOCK:
        if not _BOOT_PY_FP:
            _BOOT_PY_FP = _compute_backend_py_fingerprint()
            _STALE_CHECK_CACHE = (now, False)
            return False
        ts, cached_val = _STALE_CHECK_CACHE
        if now - ts < _STALE_CHECK_TTL_S:
            return cached_val
        boot_fp = _BOOT_PY_FP
    cur_fp = _compute_backend_py_fingerprint()
    stale = bool(boot_fp and cur_fp and cur_fp != boot_fp)
    with _BOOT_PY_FP_LOCK:
        _STALE_CHECK_CACHE = (time.monotonic(), stale)
    return stale


def _restart_pending_path() -> Path:
    raw_override = (os.environ.get("GATEWAY_RESTART_PENDING_PATH") or "").strip()
    return Path(raw_override) if raw_override else _DEFAULT_RESTART_PENDING_PATH


def _read_restart_pending() -> dict[str, Any] | None:
    """读取并校验 check.ps1 写入的延迟重启标记；PID/启动时间/后端指纹任一不匹配均视为无效。"""
    marker_path = _restart_pending_path()
    cache_key = os.path.normcase(os.path.abspath(str(marker_path)))
    try:
        st = marker_path.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        with _RESTART_PENDING_CACHE_LOCK:
            _RESTART_PENDING_CACHE.pop(cache_key, None)
        return None
    data: dict[str, Any] | None = None
    with _RESTART_PENDING_CACHE_LOCK:
        cached = _RESTART_PENDING_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            data = cached[1]
    if data is None:
        try:
            parsed = json.loads(marker_path.read_text(encoding="utf-8"))
            data = parsed if isinstance(parsed, dict) else None
        except (OSError, ValueError):
            data = None
        with _RESTART_PENDING_CACHE_LOCK:
            _RESTART_PENDING_CACHE[cache_key] = (sig, data)
    if not data or "idle_shutdown_v1" in data:
        return None
    try:
        target_pid = int(data.get("target_pid") or 0)
    except (TypeError, ValueError):
        return None
    if target_pid != os.getpid():
        return None
    target_started_at = str(data.get("target_started_at") or "").strip()
    if target_started_at and target_started_at != _SERVER_STARTED_AT:
        return None
    expected_fp = str(data.get("py_fingerprint") or "").strip().lower()
    if not expected_fp:
        return None
    actual_fp = _compute_backend_py_fingerprint()
    if actual_fp != expected_fp:
        return None
    return {
        "pending": True,
        "target_pid": target_pid,
        "py_fingerprint": expected_fp,
        "created_at": str(data.get("created_at") or ""),
    }


def _cleanup_stale_restart_pending() -> None:
    """新进程启动时清理指向旧 PID 的过期 restart_pending.json。"""
    marker_path = _restart_pending_path()
    try:
        if not marker_path.is_file():
            return
        parsed = json.loads(marker_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict) and "idle_shutdown_v1" in parsed:
            return  # The publishing script alone owns this one-shot marker.
        target_pid = int(parsed.get("target_pid") or 0) if isinstance(parsed, dict) else 0
        if target_pid != os.getpid():
            marker_path.unlink(missing_ok=True)
    except Exception:
        pass


def _append_rotating_log(
    log_path: Path,
    line: str,
    *,
    max_bytes: int = _TOOL_LOG_ROTATE_BYTES,
    lock: threading.Lock | None = None,
) -> None:
    """带大小轮转（默认 5MB 留 .1）的线程安全日志追加写助手；写失败静默忽略。"""
    guard = lock or _DIAG_LOG_LOCK
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with guard:
            if log_path.is_file() and log_path.stat().st_size >= max_bytes:
                backup = log_path.with_name(log_path.name + ".1")
                try:
                    os.replace(log_path, backup)
                except OSError:
                    pass
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(line)
    except Exception:
        pass


# 快慢车道并发配置（Wave 2A-2）：
# - 快车道：内存索引 list_files/list_projects、小文件 read_file/read_files/outline_file/git_status，
#   默认并发 24，独立信号量，避免被重型搜索/Git/快照阻塞；
# - 重车道：search_files/git_inspect/git_diff/git_history/workspace_snapshot，
#   默认并发 4，使用独立有界线程池（gw-heavy）+ 独立信号量，防止占满默认线程池拖慢快车道与心跳。
_DEFAULT_FAST_LANE_CONCURRENCY = 24
_DEFAULT_HEAVY_LANE_CONCURRENCY = 4

_FAST_LANE_SEMAPHORES: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, tuple[int, asyncio.Semaphore]
] = weakref.WeakKeyDictionary()
_FAST_LANE_SEMAPHORE_LOCK = threading.Lock()

_HEAVY_LANE_SEMAPHORES: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, tuple[int, asyncio.Semaphore]
] = weakref.WeakKeyDictionary()
_HEAVY_LANE_SEMAPHORE_LOCK = threading.Lock()


def _parse_positive_int_env(*env_names: str, default: int) -> int:
    for name in env_names:
        raw = (os.environ.get(name) or "").strip()
        if raw:
            try:
                val = int(raw)
                if val >= 1:
                    return val
            except ValueError:
                pass
    return default


def _fast_lane_concurrency_limit() -> int:
    """快车道并发上限：优先读取 GATEWAY_FAST_LANE_CONCURRENCY，兼容旧变量 GW_MAX_CONCURRENT_READS。"""
    return _parse_positive_int_env(
        "GATEWAY_FAST_LANE_CONCURRENCY",
        "GW_MAX_CONCURRENT_READS",
        default=_DEFAULT_FAST_LANE_CONCURRENCY,
    )


def _heavy_lane_concurrency_limit() -> int:
    """重车道并发上限：读取 GATEWAY_HEAVY_LANE_CONCURRENCY，默认 4。"""
    return _parse_positive_int_env(
        "GATEWAY_HEAVY_LANE_CONCURRENCY",
        default=_DEFAULT_HEAVY_LANE_CONCURRENCY,
    )


def _get_fast_lane_semaphore() -> asyncio.Semaphore:
    """按当前事件循环懒创建快车道并发信号量，支持环境变量动态重建。"""
    loop = asyncio.get_running_loop()
    limit = _fast_lane_concurrency_limit()
    with _FAST_LANE_SEMAPHORE_LOCK:
        entry = _FAST_LANE_SEMAPHORES.get(loop)
        if entry is not None and entry[0] == limit:
            return entry[1]
        sem = asyncio.Semaphore(limit)
        _FAST_LANE_SEMAPHORES[loop] = (limit, sem)
        return sem


def _get_heavy_lane_semaphore() -> asyncio.Semaphore:
    """按当前事件循环懒创建重车道并发信号量，支持环境变量动态重建。"""
    loop = asyncio.get_running_loop()
    limit = _heavy_lane_concurrency_limit()
    with _HEAVY_LANE_SEMAPHORE_LOCK:
        entry = _HEAVY_LANE_SEMAPHORES.get(loop)
        if entry is not None and entry[0] == limit:
            return entry[1]
        sem = asyncio.Semaphore(limit)
        _HEAVY_LANE_SEMAPHORES[loop] = (limit, sem)
        return sem


_HEAVY_LANE_EXECUTOR_LOCK = threading.Lock()
_HEAVY_LANE_EXECUTOR: ThreadPoolExecutor | None = None
_HEAVY_LANE_EXECUTOR_WORKERS = 0
_HEAVY_LANE_ATEXIT_REGISTERED = False


def _shutdown_heavy_lane_executor() -> None:
    global _HEAVY_LANE_EXECUTOR, _HEAVY_LANE_EXECUTOR_WORKERS
    with _HEAVY_LANE_EXECUTOR_LOCK:
        ex = _HEAVY_LANE_EXECUTOR
        _HEAVY_LANE_EXECUTOR = None
        _HEAVY_LANE_EXECUTOR_WORKERS = 0
    if ex is not None:
        try:
            ex.shutdown(wait=False, cancel_futures=False)
        except Exception:
            pass


def _get_heavy_lane_executor() -> ThreadPoolExecutor:
    """进程级重车道有界线程池（gw-heavy），与 asyncio 默认线程池物理隔离。"""
    global _HEAVY_LANE_EXECUTOR, _HEAVY_LANE_EXECUTOR_WORKERS, _HEAVY_LANE_ATEXIT_REGISTERED
    workers = _heavy_lane_concurrency_limit()
    stale: ThreadPoolExecutor | None = None
    with _HEAVY_LANE_EXECUTOR_LOCK:
        if _HEAVY_LANE_EXECUTOR is None or _HEAVY_LANE_EXECUTOR_WORKERS != workers:
            stale = _HEAVY_LANE_EXECUTOR
            _HEAVY_LANE_EXECUTOR = ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="gw-heavy"
            )
            _HEAVY_LANE_EXECUTOR_WORKERS = workers
            if not _HEAVY_LANE_ATEXIT_REGISTERED:
                atexit.register(_shutdown_heavy_lane_executor)
                _HEAVY_LANE_ATEXIT_REGISTERED = True
        ex = _HEAVY_LANE_EXECUTOR
    if stale is not None:
        try:
            stale.shutdown(wait=False)
        except Exception:
            pass
    return ex


async def _run_file_worker(span, run, tool, /, *args, **kwargs):
    # Pass the span explicitly: run_in_executor does not copy ContextVars.
    def worker():
        span.mark("worker_start")
        try:
            return tool(*args, **kwargs)
        finally:
            span.mark("worker_end")

    span.mark("pool_submit")
    try:
        return await run(worker)
    finally:
        # Cancellation can resume us before the worker finishes (or starts).
        span.mark("await_resume")


async def _run_in_heavy_lane(func: Any, /, *args: Any, **kwargs: Any) -> Any:
    """在重车道独立有界线程池中执行阻塞任务，避免占满默认线程池阻塞快车道与心跳。"""
    loop = asyncio.get_running_loop()
    ex = _get_heavy_lane_executor()
    span = stage1.active_span.get()
    if span is not None and span.detailed:
        return await _run_file_worker(span, functools.partial(loop.run_in_executor, ex), func, *args, **kwargs)
    if kwargs:
        return await loop.run_in_executor(ex, functools.partial(func, *args, **kwargs))
    return await loop.run_in_executor(ex, func, *args)


_DIAG_LOG_EXECUTOR_LOCK = threading.Lock()
_DIAG_LOG_EXECUTOR: ThreadPoolExecutor | None = None
_DIAG_LOG_ATEXIT_REGISTERED = False


def _shutdown_diag_log_executor() -> None:
    global _DIAG_LOG_EXECUTOR
    with _DIAG_LOG_EXECUTOR_LOCK:
        ex = _DIAG_LOG_EXECUTOR
        _DIAG_LOG_EXECUTOR = None
    if ex is not None:
        try:
            ex.shutdown(wait=True)
        except Exception:
            pass


def _get_diag_log_executor() -> ThreadPoolExecutor:
    """进程级单线程诊断日志写入池；仅在 atexit 回收，避免多 TestClient/双通道重复启停报错。"""
    global _DIAG_LOG_EXECUTOR, _DIAG_LOG_ATEXIT_REGISTERED
    with _DIAG_LOG_EXECUTOR_LOCK:
        if _DIAG_LOG_EXECUTOR is None:
            _DIAG_LOG_EXECUTOR = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="gw-diag-log"
            )
            if not _DIAG_LOG_ATEXIT_REGISTERED:
                atexit.register(_shutdown_diag_log_executor)
                _DIAG_LOG_ATEXIT_REGISTERED = True
        return _DIAG_LOG_EXECUTOR


def flush_diag_logs(timeout_s: float = 2.0) -> None:
    """等待独立诊断日志写入池与 gw_logging 异步队列中所有前置写盘任务完成（供测试与停服收尾使用）。"""
    with _DIAG_LOG_EXECUTOR_LOCK:
        ex = _DIAG_LOG_EXECUTOR
    if ex is not None:
        try:
            fut = ex.submit(lambda: None)
            fut.result(timeout=max(0.05, float(timeout_s)))
        except Exception:
            pass
    try:
        gw_logging.flush_logging(timeout_s=max(0.05, float(timeout_s)))
    except Exception:
        pass


def _schedule_rotating_log(log_path: Path, line: str) -> None:
    """投递到独立单线程诊断日志池写盘，不占用默认线程池；池不可用时回退同步写盘。"""
    try:
        _get_diag_log_executor().submit(_append_rotating_log, log_path, line)
    except RuntimeError:
        _append_rotating_log(log_path, line)

from pydantic import BeforeValidator, Field, WithJsonSchema


def _coerce_json_list(v: Any) -> Any:
    """容错：若客户端把 list 参数序列化为 JSON 字符串，自动解析为 list；否则原样交由 Pydantic 校验。"""
    if isinstance(v, str):
        s = v.strip()
        if s.startswith("["):
            try:
                parsed = json.loads(s)
            except (ValueError, TypeError):
                return v
            if isinstance(parsed, list):
                return parsed
    return v

# 必须定义在模块级：顶部启用了 from __future__ import annotations，
# FastMCP/Pydantic 解析工具函数注解时只在模块全局命名空间查找符号。
_ProjectParam = Annotated[
    str,
    Field(
        default="",
        description="项目别名，留空默认当前主项目",
    ),
]


def _property(kind, description, **constraints):
    return {"type": kind, **constraints, "description": description}


def _line_range():
    return {
        "start_line": _property("integer", "可选起始行号（1-based inclusive）"),
        "end_line": _property("integer", "可选结束行号（1-based inclusive）"),
    }


def _edit_fields(old_description, new_description="替换后新文本"):
    return {
        "old_text": _property("string", old_description),
        "new_text": _property("string", new_description),
        **_line_range(),
    }


def _object_array(properties, required, **constraints):
    items = {"type": "object", "properties": properties, "required": required}
    return {"type": "array", **constraints, "items": items}


def _optional_array(array, description):
    return WithJsonSchema({"anyOf": [array, {"type": "null"}], "default": None, "description": description})


_ReadFilesParam = Annotated[
    list[dict[str, Any]],
    WithJsonSchema(_object_array(
        {
            "path": _property("string", "相对项目根的文件路径"),
            **_line_range(),
            "with_line_numbers": _property("boolean", "是否返回行号前缀，默认 true"),
            "symbol": _property("string", "可选：按符号名直读（与 start_line/end_line 互斥）"),
            "outline_only": _property("boolean", "可选：仅返回该文件符号大纲而不读取正文，默认 false"),
        },
        ["path"], description="待读取文件列表（正文最多 32 个，outline_only=True 大纲最多 64 个；混合模式正文不超过 32 个且总数不超过 64 个），行号为 1-based inclusive。",
    )),
]

_EditHunksParam = Annotated[
    list[dict[str, Any]] | None,
    _optional_array(
        _object_array(_edit_fields("待替换原文（不含行号前缀）"), ["old_text", "new_text"]),
        "可选多块原子替换列表；行号为 1-based inclusive。",
    ),
]

_BatchEditFilesParam = Annotated[
    list[dict[str, Any]],
    WithJsonSchema(_object_array(
        {
            "path": _property("string", "相对项目根的文件路径"),
            **_edit_fields("单块替换原文（与 edits 二选一）", "单块替换新文本"),
            "create": _property("boolean", "可选：设为 true 时新建文件（需配合 content，目标不得已存在）"),
            "content": _property("string", "当 create=true 时的新建文件内容"),
            "edits": _object_array(
                _edit_fields("待替换原文"), ["old_text", "new_text"], description="同文件多块原子替换列表",
            ),
        },
        ["path"], description="待编辑文件列表（最多 100 个），行号为 1-based inclusive。",
    )),
]

_GitInspectSectionsParam = Annotated[
    list[str] | None,
    _optional_array(
        {"type": "array", "items": {"type": "string"}},
        "可选：要采集的只读分节列表（status/diff_stat/diff/log/commit），留空默认 ['status', 'diff_stat', 'log']。",
    ),
]

_SearchQueriesParam = Annotated[
    list[dict[str, Any]] | None,
    BeforeValidator(_coerce_json_list),
    _optional_array(
        _object_array({
            "pattern": _property("string", "必填：搜索词/正则（kind='content'）或文件名 glob（kind='glob'）"),
            "kind": _property("string", "可选：查询类型，'content'（默认）或 'glob'", enum=["content", "glob"]),
            "is_regex": _property("boolean", "可选：是否按正则匹配，默认 false"),
            "glob": _property("string", "可选：限定文件 glob（仅 content 生效）"),
            "subpath": _property("string", "可选：限定子目录或单个文件（content 模式支持单文件）"),
            "case_sensitive": _property("boolean", "可选：是否区分大小写，默认 false"),
            "output_mode": _property("string", "可选：输出模式，默认 'content'", enum=["content", "files_only", "count"]),
            "context_lines": _property("integer", "可选：上下文行数（0-20）"),
            "max_results": _property("integer", "可选：单条最大返回数"),
        }, ["pattern"], maxItems=16),
        "可选：批量并发查询列表（最多 16 条，与 pattern 二选一）；支持 kind='content'|'glob'。",
    ),
]

from mcp.server.transport_security import TransportSecuritySettings

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from starlette.routing import Route

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolRequest, ToolAnnotations
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from admin import (
    build_admin_routes,
    get_projects_snapshot_if_fresh,
    is_loopback,
    is_loopback_host,
    load_projects,
    load_projects_snapshot,
)
from admin.projects_store import (
    lookup_project_entry,
    project_write_target_enabled,
    resolve_project_root_path,
)
from admin.web_fs_access import WebFsAccess, execution_blocked
_ADMIN_LOAD_PROJECTS = load_projects
from config import (
    DEFAULT_JOB_TIMEOUT_MAX_S,
    GatewayConfig,
    JOB_TIMEOUT_MAX_S,
    JOB_TIMEOUT_MIN_S,
    UVICORN_GRACEFUL_SHUTDOWN_S,
    UVICORN_KEEP_ALIVE_S,
    session_token,
)
from login_throttle import LoginThrottle
from oauth_provider import GatewayOAuthProvider
import fs_tools
import workflow_guides
import verify_runner
import exec_guard
from jobs import JobManager
from path_guard import PathEscapeError
from v3_index import IndexDaemon, SymbolIndex, git_inspect as v3_git_inspect
from v3_state import CURRENT_RPC_CONTEXT, LoopLagProbe, OAuthRepo, StateDB, TelemetryBuffer
from v3_state import stage1


_CONSENT_TTL_S = 300.0
_CONSENT_MAX_ENTRIES = 512
_CONSENT_MAX_BODY_BYTES = 64 * 1024
_CONSENT_SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Cache-Control": "no-store",
}


class ConsentTokenStore:
    """一次性 OAuth Consent CSRF 令牌存储（内存态，带 TTL 与容量上限）。"""

    def __init__(
        self,
        *,
        ttl_s: float = _CONSENT_TTL_S,
        max_entries: int = _CONSENT_MAX_ENTRIES,
    ) -> None:
        self._ttl_s = float(ttl_s)
        self._max_entries = max(16, int(max_entries))
        self._lock = threading.Lock()
        self._tokens: dict[str, dict[str, Any]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [
            k for k, v in self._tokens.items() if now - float(v.get("created_at", 0.0)) > self._ttl_s
        ]
        for k in expired:
            self._tokens.pop(k, None)
        while len(self._tokens) >= self._max_entries:
            oldest_key = next(iter(self._tokens), None)
            if oldest_key is None:
                break
            self._tokens.pop(oldest_key, None)

    def issue(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        params: list[tuple[str, str]],
    ) -> str:
        now = time.monotonic()
        token = secrets.token_urlsafe(24)
        with self._lock:
            self._prune_locked(now)
            self._tokens[token] = {
                "created_at": now,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "params": list(params),
            }
        return token

    def consume(self, token: str) -> dict[str, Any] | None:
        tok = (token or "").strip()
        if not tok:
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._tokens.pop(tok, None)
        if entry is None:
            return None
        if now - float(entry.get("created_at", 0.0)) > self._ttl_s:
            return None
        return entry


_CONSENT_PAGE = """<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><title>确认授权</title></head>
<body>
  <h3>确认 OAuth 授权请求</h3>
  <p>应用名称：<strong>{client_name}</strong></p>
  <p>客户端 ID：<code>{client_id}</code></p>
  <p>回调地址：<code>{redirect_uri}</code></p>
  <p>申请权限：<code>{scope}</code></p>
  <form method="post" action="/authorize/approve">
    <input type="hidden" name="csrf_token" value="{csrf_token}">
    {hidden_inputs}
    <button type="submit">允许授权</button>
  </form>
</body></html>"""


def _render_consent_page(
    *,
    client_name: str,
    client_id: str,
    redirect_uri: str,
    scope: str,
    csrf_token: str,
    params: list[tuple[str, str]],
) -> str:
    hidden_parts: list[str] = []
    for k, v in params:
        if k == "csrf_token":
            continue
        hidden_parts.append(
            f'<input type="hidden" name="{html.escape(k, quote=True)}" '
            f'value="{html.escape(v, quote=True)}">'
        )
    return _CONSENT_PAGE.format(
        client_name=html.escape(client_name or client_id),
        client_id=html.escape(client_id),
        redirect_uri=html.escape(redirect_uri),
        scope=html.escape(scope or "gateway"),
        csrf_token=html.escape(csrf_token, quote=True),
        hidden_inputs="\n    ".join(hidden_parts),
    )


def _normalize_redirect_for_exact_match(raw_uri: str) -> str:
    """与 FastMCP/Pydantic AnyUrl 保持一致的规范化结果（仅用于和已注册列表精确比对）。"""
    try:
        from pydantic import AnyUrl

        return str(AnyUrl(raw_uri))
    except Exception:
        return raw_uri


class LoginGate:
    """纯 ASGI 中间件：拦住所有对 /authorize 与 /authorize/approve 的 HTTP 请求。

    1) 未登录时，双端口宿主直接在 /authorize 验证 OAuth 口令；只有历史单通道才跳 /login。
    2) 已携带有效登录 Cookie 访问 GET/POST /authorize：不直接放行签发 code，先校验
       client_id 与 redirect_uri 合法性并渲染显式 Consent 确认页（防 0-Click OAuth 劫持）；
    3) 用户点击「允许授权」提交 POST /authorize/approve：校验登录 Cookie + 同源
       Origin/Referer + 一次性 CSRF token，通过后转交 FastMCP /authorize 签发 code 并 302 跳转。

    为什么不用 BaseHTTPMiddleware：BaseHTTPMiddleware 会为所有请求（含 /mcp 的 SSE 长连接）
    套一层 anyio task group，在 Windows ProactorEventLoop 下易放大断连异常；
    纯 ASGI 对非 /authorize 请求零开销直通。
    """

    def __init__(self, app, expected_token: str, cookie_name: str, *, provider: Any = None,
                 consent_store: ConsentTokenStore | None = None, authorize_login=None) -> None:
        self.app = app
        self._expected = expected_token
        self._cookie_name = cookie_name
        self._provider = provider
        self._consent_store = consent_store or ConsentTokenStore()
        self._authorize_login = authorize_login

    def _has_valid_cookie(self, scope: dict[str, Any]) -> bool:
        cookie_val = ""
        for k, v in scope.get("headers") or ():
            if k.lower() == b"cookie":
                raw = v.decode("latin-1", "replace")
                for part in raw.split(";"):
                    name, sep, val = part.strip().partition("=")
                    if sep and name.strip() == self._cookie_name:
                        cookie_val = val.strip()
                        break
                if cookie_val:
                    break
        return const_time_equals(cookie_val, self._expected)

    @staticmethod
    def _is_same_origin_post(scope: dict[str, Any]) -> bool:
        headers = {k.decode("latin-1").lower(): v.decode("latin-1").strip()
                   for k, v in scope.get("headers") or ()}
        host = headers.get("host", "").lower()
        # An explicit Origin: null is not an absent Origin. Never trust Referer in its place.
        source = headers.get("origin") or headers.get("referer")
        if not host or not source or source.lower() == "null":
            return False
        try:
            parsed = urlsplit(source)
        except ValueError:
            return False
        forwarded = headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
        expected = forwarded or str(scope.get("scheme") or "http").lower()
        return (parsed.scheme.lower() in ("http", "https") and parsed.netloc.lower() == host
                and (expected != "https" or parsed.scheme.lower() == "https"))

    @staticmethod
    async def _read_bounded_body(receive, max_bytes: int = _CONSENT_MAX_BODY_BYTES) -> tuple[bytes | None, bool]:
        body = bytearray()
        while True:
            msg = await receive()
            if msg.get("type") == "http.disconnect":
                break
            if msg.get("type") != "http.request":
                continue
            chunk = msg.get("body") or b""
            if len(body) + len(chunk) > max_bytes:
                return None, True
            body.extend(chunk)
            if not msg.get("more_body", False):
                break
        return bytes(body), False

    @staticmethod
    def _reject(message, status=400):
        return PlainTextResponse(message, status_code=status, headers=_CONSENT_SECURITY_HEADERS)

    async def _consent_page(self, query, form):
        # Dedupe consistently: the parameters displayed are exactly those forwarded after consent.
        values = dict(parse_qsl(query, keep_blank_values=True))
        values.update(form)
        params = list(values.items())
        client_id = (values.get("client_id") or "").strip()
        redirect_uri = (values.get("redirect_uri") or "").strip()
        if not client_id or not redirect_uri:
            return self._reject("Bad Request: missing client_id or redirect_uri")
        client = await self._provider.get_client(client_id)
        if client is None:
            return self._reject("Bad Request: unknown client_id")

        # Require both the host allowlist and exact registration for this client.
        allowed, err = self._provider.is_allowed_redirect_uri(redirect_uri)
        registered = [str(u) for u in client.redirect_uris or []]
        normalized = _normalize_redirect_for_exact_match(redirect_uri)
        if not allowed or (redirect_uri not in registered and normalized not in registered):
            return self._reject(f"Bad Request: invalid redirect_uri ({err or 'not registered'})")
        token = self._consent_store.issue(client_id=client_id, redirect_uri=redirect_uri, params=params)
        page = _render_consent_page(
            client_name=str(getattr(client, "client_name", None) or client_id),
            client_id=client_id, redirect_uri=redirect_uri, scope=values.get("scope") or "gateway",
            csrf_token=token, params=params,
        )
        return HTMLResponse(page, status_code=200, headers=_CONSENT_SECURITY_HEADERS)

    def _approve(self, form):
        entry = self._consent_store.consume((form.get("csrf_token") or "").strip())
        if entry is None:
            return self._reject("Forbidden: invalid or expired csrf_token", 403)
        for key in ("client_id", "redirect_uri"):
            supplied = (form.get(key) or "").strip()
            if supplied and supplied != entry[key]:
                return self._reject("Bad Request: consent parameters mismatch")

        async def empty_receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def forward(scope, receive, send):
            approved = dict(scope, method="GET", path="/authorize", raw_path=b"/authorize",
                            query_string=urlencode(entry["params"]).encode("ascii"))
            await self.app(approved, empty_receive, send)

        return forward

    async def _route(self, scope, receive, approval):
        method = str(scope.get("method") or "GET").upper()
        if approval and method != "POST":
            return PlainTextResponse("Method Not Allowed", status_code=405)
        query = (scope.get("query_string") or b"").decode("latin-1")
        logged_in = self._has_valid_cookie(scope)
        if not logged_in:
            if method == "GET":
                if self._authorize_login is not None:
                    return HTMLResponse(_render_login(query, action="/authorize"), headers=_CONSENT_SECURITY_HEADERS)
                return RedirectResponse(f"/login?{query}" if query else "/login", status_code=303)
            if approval or method != "POST" or self._authorize_login is None:
                return self._reject("Forbidden: login required", 403)
        if approval:
            if not self._is_same_origin_post(scope):
                return self._reject("Forbidden: cross-origin consent approval rejected", 403)
        elif self._provider is None and logged_in:
            return self.app
        elif method not in ("GET", "POST"):
            return PlainTextResponse("Method Not Allowed", status_code=405)

        form = {}
        if method == "POST":
            body, too_large = await self._read_bounded_body(receive)
            if too_large:
                return PlainTextResponse("Payload Too Large", status_code=413)
            if body:
                form = dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
        # The public OAuth prompt posts back to the same endpoint, never to the
        # loopback admin port. Never pass credentials through to consent or MCP.
        if not approval and self._authorize_login is not None and "password" in form:
            if not self._is_same_origin_post(scope):
                return self._reject("Forbidden: cross-origin login rejected", 403)
            return self._authorize_login(Request(scope), form, oauth=True)
        if not logged_in:
            return self._reject("Forbidden: login required", 403)
        if approval:
            return self._approve(form)
        return await self._consent_page(query, form)

    async def __call__(self, scope, receive, send):
        path = (scope.get("path") or "").rstrip("/") if scope.get("type") == "http" else ""
        target = self.app
        if path in ("/authorize", "/authorize/approve"):
            target = await self._route(scope, receive, path == "/authorize/approve")
        await target(scope, receive, send)


class OAuthRateLimitMiddleware:
    """纯 ASGI 滑动窗口 IP 限流中间件：保护公网 POST /register 与 POST /token。"""

    def __init__(
        self,
        app,
        *,
        register_max: int = 10,
        register_window_s: float = 3600.0,
        token_max: int = 60,
        token_window_s: float = 60.0,
    ) -> None:
        self.app = app
        self._register_limiter = LoginThrottle(
            max_failures=register_max, window_s=register_window_s
        )
        self._token_limiter = LoginThrottle(
            max_failures=token_max, window_s=token_window_s
        )

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or str(scope.get("method") or "").upper() != "POST":
            return await self.app(scope, receive, send)
        path = (scope.get("path") or "").rstrip("/")
        if path not in ("/register", "/token"):
            return await self.app(scope, receive, send)

        # A local reverse proxy can be the immediate peer of a public request.
        # Loopback and unknown peers must use a bucket, not bypass the limit.
        client_ip = (scope.get("client") or ("", 0))[0] or ""
        register = path == "/register"
        wait = (self._register_limiter.check_and_record(client_ip) if register
                else self._token_limiter.blocked_for(client_ip))
        if wait > 0:
            retry_after = str(int(wait) + 1)
            response = JSONResponse(
                {"error": "too_many_requests",
                 "error_description": f"请求过于频繁，请 {retry_after} 秒后再试"},
                status_code=429, headers={"Retry-After": retry_after},
            )
            return await response(scope, receive, send)
        if register:
            return await self.app(scope, receive, send)

        async def send_token(message):
            if message.get("type") == "http.response.start" and message.get("status", 0) >= 400:
                self._token_limiter.record_failure(client_ip)
            await send(message)

        await self.app(scope, receive, send_token)


_LOGIN_PAGE = """<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><title>登录</title></head>
<body>
  <h3>请输入访问口令</h3>
  <form method="post" action="{action}">
    <input type="hidden" name="next" value="{next}">
    <input type="password" name="password" placeholder="口令" required>
    <button type="submit">登录</button>
  </form>
  {error}
</body></html>"""


def _render_login(next_qs: str, error: str = "", wait_s: int = 0, *, action: str = "/login") -> str:
    # 用字符串常量而非模板引擎：登录页逻辑极简，没必要引入额外依赖。
    if error == "too_many":
        err_html = f"<p style='color:red'>尝试过于频繁，请 {wait_s} 秒后再试</p>"
    elif error:
        err_html = "<p style='color:red'>口令错误</p>"
    else:
        err_html = ""
    return _LOGIN_PAGE.format(next=html.escape(next_qs), error=err_html, action=action)


class TokenErrorLogger:
    """纯 ASGI 中间件：只对 /token 的 4xx/5xx 记录状态码与响应体。

    为什么用裸 ASGI 而不是 BaseHTTPMiddleware：要拿到响应体必须截获
    `http.response.body` 消息，BaseHTTPMiddleware 的 call_next 只给 StreamingResponse，
    再读 body 会把流消费掉。这里只在 send 上挂一层，不改写任何内容。

    用途是排障，不是审计：OAuth 换票失败的原文（"Client secret is required" /
    "has expired" / PKCE 错误）只有这里能看到，uvicorn 访问日志只有状态码。
    """

    def __init__(self, app, log_path):
        self.app = app
        self.log_path = log_path

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("path", "").rstrip("/") != "/token":
            await self.app(scope, receive, send)
            return

        status = {"code": 0}
        chunks: list[bytes] = []

        async def _send(message):
            if message["type"] == "http.response.start":
                status["code"] = int(message.get("status", 0))
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
            await send(message)

        await self.app(scope, receive, _send)

        if status["code"] >= 400:
            body = redact_secrets(b"".join(chunks).decode("utf-8", "replace")[:500])
            client_ip = (scope.get("client") or ("", 0))[0]
            line = (
                f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
                f"{status['code']} {client_ip} {body}\n"
            )
            _schedule_rotating_log(self.log_path, line)


_RPC_METHOD_RE = re.compile(rb'"method"\s*:\s*"([^"]{1,80})"')


def _mcp_diag_stdout_enabled() -> bool:
    """是否将 McpSessionLogger 诊断行同步打印到 stdout（默认关闭，避免阻塞事件循环）。"""
    return os.environ.get("GATEWAY_MCP_DIAG_STDOUT", "0").strip().lower() in ("1", "true", "yes", "on")


def _elapsed_ms(start):
    return round(max(0.0, (time.perf_counter() - start) * 1000.0), 3)


def _enqueue_tool_records(runtime, ctx):
    buffer = runtime.get("telemetry_buffer")
    records = ctx.get("tool_records") or []
    if buffer is None or not records:
        return
    elapsed = _elapsed_ms(ctx["t_start"])
    ttfb = ctx.get("ttfb_ms")
    probe, lag = runtime.get("loop_lag_probe"), None
    if probe is not None:
        with suppress(Exception):
            latest = getattr(probe, "latest_ms", None)
            lag = float(latest if latest is not None else probe.snapshot().get("latest_ms", 0.0))
    tools_ms = sum(float(rec.get("tool_ms") or 0.0) for rec in records)
    req, resp = int(ctx.get("req_bytes") or 0), int(ctx.get("resp_bytes") or 0)
    # ASGI byte counts populate both the new columns and the legacy *_chars columns.
    metrics = {
        "request_id": ctx["request_id"], "channel_id": ctx["channel_id"],
        "e2e_ms": elapsed, "ttfb_ms": elapsed if ttfb is None else ttfb,
        "overhead_ms": round(max(0.0, elapsed - tools_ms), 3), "loop_lag_ms": lag,
        "req_bytes": req, "resp_bytes": resp, "req_chars": req, "resp_chars": resp,
    }
    for rec in records:
        with suppress(Exception):
            buffer.enqueue(dict(rec, **metrics))


def _session_state(manager, sid, instances):
    if getattr(manager, "stateless", False):
        return "stateless(with-sid)" if sid else "stateless(no-sid)"
    if not sid:
        return "new(no-sid)"
    if isinstance(instances, dict):
        return "known(hit)" if sid in instances else "stale(miss)"
    return "unknown"


class _Stage1Ingress:
    """Observe raw ASGI traffic without buffering or replaying it."""

    def __init__(self, trace, receive, send, *, clock=None):
        self.trace = trace
        self._receive = receive
        self._send = send
        self._clock = trace.recorder.clock_ns if clock is None else clock
        self._recv_started = False
        self._recv_inflight = 0
        self._recv_invalid = False
        self._recv_total_ns = 0
        self._body_done = False
        self._response_done = False
        self._first_nonempty = False
        self._disconnected = False
        self._denied = False
        self._status = None

    async def receive(self):
        if self._body_done:
            message = await self._receive()
        else:
            trace = self.trace
            first = not self._recv_started
            self._recv_started = True
            self._recv_inflight += 1
            if self._recv_inflight > 1:
                self._recv_invalid = True
            start_ns = self._clock()
            try:
                message = await self._receive()
                end_ns = self._clock()
            except BaseException:
                self._recv_invalid = True
                raise
            finally:
                self._recv_inflight -= 1
            if first and trace.detailed:
                trace.mark("recv_begin", at_ns=start_ns)
            if not self._body_done and message.get("type") == "http.request":
                if trace.body_chunks == 0 and trace.detailed:
                    trace.mark("body_first", at_ns=end_ns)
                trace.body_chunks += 1
                trace.req_bytes += len(message.get("body") or b"")
                if not self._recv_invalid:
                    self._recv_total_ns += end_ns - start_ns
                if not message.get("more_body", False):
                    self._body_done = True
                    if not self._recv_invalid:
                        trace.recv_wait_ns = self._recv_total_ns
                    if trace.detailed:
                        trace.mark("body_end", at_ns=end_ns)
        if message.get("type") == "http.disconnect":
            if not self._body_done:
                self._recv_invalid = True
            if not self._response_done:
                self._disconnected = True
        return message

    async def send(self, message):
        trace = self.trace
        kind = message.get("type")
        if kind == "http.response.start" and self._status is None:
            self._status = int(message.get("status", 0))
            self._denied = self._status in (401, 403) and any(
                k.lower() == b"www-authenticate" for k, _ in message.get("headers", ())
            )
            if trace.detailed:
                trace.mark("response_start", at_ns=self._clock())
        body = kind == "http.response.body"
        if body:
            count = len(message.get("body") or b"")
            first = count > 0 and not self._first_nonempty
            first_ns = self._clock() if first and trace.detailed else None
        try:
            result = await self._send(message)
        except (BrokenPipeError, ConnectionResetError):
            if not self._response_done:
                self._disconnected = True
            raise
        if not body:
            return result
        trace.resp_bytes += count
        if first:
            self._first_nonempty = True
            if first_ns is not None:
                trace.mark("first_nonempty", at_ns=first_ns)
        if not self._response_done and not message.get("more_body", False):
            self._response_done = True
            if trace.detailed:
                trace.mark("last_send_done", at_ns=self._clock())

    def outcome(self, *, close_reason="completed", abort=""):
        if self._disconnected:
            return "disconnected"
        if close_reason == "cancelled":
            return "cancelled"
        if abort or not self._response_done or self._status is None:
            return "failed"
        if self._denied:
            return "denied"
        if not 200 <= self._status < 300:
            return "failed"
        outcome = self.trace.choose_outcome()
        # An empty SSE terminator does not carry the successful tool result.
        if outcome == "success" and self.trace.resp_bytes == 0:
            return "failed"
        return outcome


class McpSessionLogger:
    """纯 ASGI 中间件：记录 /mcp 入口的 Mcp-Session-Id 与命中状态，区分新会话与失效旧会话。

    为什么在 http.response.start 阶段落盘且用裸 ASGI：
    GET /mcp 是长连接 SSE 流，若等响应体结束才写日志，排查连接卡顿/挂死时永远看不到记录；
    同时必须零缓冲透传 receive/send，避免干扰 StreamableHTTP 流式传输。
    """

    def __init__(self, app, session_manager, log_path, *, v3_runtime: dict[str, Any] | None = None):
        self.app = app
        self.session_manager = session_manager
        self.log_path = log_path
        self.v3_runtime = v3_runtime

    @staticmethod
    def _summarize_session_id(sid: str) -> str:
        """仅输出会话标识短哈希摘要（sha256 前 8 位），绝不向诊断/结构化日志打印完整原始会话标识。"""
        clean = str(sid or "").strip()
        if not clean:
            return "-"
        from hashlib import sha256

        return f"sha256:{sha256(clean.encode('utf-8', 'replace')).hexdigest()[:8]}"

    def _diag(self, line, *, event=None, rid="", channel=""):
        if _mcp_diag_stdout_enabled():
            with suppress(Exception):
                print(line, flush=True)
        if event:
            with suppress(Exception):
                log = _MCP_DIAG_LOGGER.warning if event == "mcp_abort" else _MCP_DIAG_LOGGER.info
                log("%s", line, extra={"event": event, "_gw_rid": rid, "_gw_channel": channel})
        _schedule_rotating_log(self.log_path, line + "\n")

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "").rstrip("/")
        update = getattr((self.v3_runtime or {}).get("update_bus"), "idle_update", None)
        if update is not None and update.stopping:
            response = JSONResponse({"ok": False, "code": "UPDATE_IN_PROGRESS"}, status_code=503)
            return await response(scope, receive, send)
        if path in ("/mcp", "/register"):
            ip = (scope.get("client") or ("", 0))[0]
            token = _CURRENT_CLIENT_IP.set(ip or "unknown")
            try:
                handler = self._log_mcp if path == "/mcp" else self._log_register
                await handler(scope, receive, send, ip)
            finally:
                _CURRENT_CLIENT_IP.reset(token)
            return
        # Count mutations, including the idle shutdown request; exclude long-lived streams.
        track = (update is not None and path != "/admin/events"
                 and scope.get("method") in ("POST", "PUT", "PATCH", "DELETE"))
        if track:
            update.posts += 1
        try:
            await self.app(scope, receive, send)
        finally:
            if track:
                update.posts -= 1

    async def _log_mcp(self, scope, receive, send, ip):
        method = str(scope.get("method", "")).upper()
        sid, auth = "", "none"
        for key, value in scope.get("headers") or ():
            if key.lower() == b"mcp-session-id":
                sid = value.decode("latin-1").strip()
            elif key.lower() == b"authorization":
                # Record credential shape only, never the credential.
                value = value.decode("latin-1").strip()
                if value:
                    auth = "bearer" if value.lower().startswith("bearer ") else "other"

        # Inspect sessions before the downstream app can create a session.
        instances = getattr(self.session_manager, "_server_instances", None)
        state = _session_state(self.session_manager, sid, instances)
        runtime = self.v3_runtime
        channel = str((runtime or {}).get("channel_id") or "default")
        start = time.perf_counter()
        peek = ctx = token = status = connect_ms = None
        flushed = False
        close_reason, abort = "completed", ""
        trace_token = trace = ingress = None
        # POST records tool telemetry. GET records only the SSE connection at close.
        if method == "POST":
            ctx = {
                "request_id": secrets.token_hex(8), "t_start": start, "ttfb_ms": None,
                "channel_id": channel, "req_bytes": 0, "resp_bytes": 0,
                "rpc_method": None, "tool_records": [],
            }
            token = CURRENT_RPC_CONTEXT.set(ctx)

        async def read_request():
            nonlocal peek
            msg = await receive()
            if msg.get("type") == "http.request":
                body = msg.get("body") or b""
                ctx["req_bytes"] += len(body)
                if peek is None:
                    # Handshake fallback only; @_instrument supplies the actual method for calls.
                    match = _RPC_METHOD_RE.search(body[:4096])
                    peek = match.group(1).decode("utf-8", "replace") if match else "-"
            return msg

        def flush():
            nonlocal flushed
            if not flushed and ctx is not None and runtime is not None:
                flushed = True
                _enqueue_tool_records(runtime, ctx)

        def emit(code, response_sid="", *, error="", aborted=False):
            cur = ctx if ctx is not None else CURRENT_RPC_CONTEXT.get()
            cur = cur if isinstance(cur, dict) else {}
            rid = str(cur.get("request_id") or "")
            rid_part = f" rid={rid}" if rid else ""
            rpc = str(cur.get("rpc_method") or "").strip() or peek or "-"
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            label = "event=abort" if aborted else f"status={code}"
            line = (f"[mcp-diag] {stamp} {ip} {method} /mcp {label} auth={auth} rpc={rpc} "
                    f"req_sid={self._summarize_session_id(sid)}")
            if aborted:
                line += f" {error}{rid_part}"
            else:
                active = len(instances) if isinstance(instances, dict) else -1
                line += (f" state={state} resp_sid={self._summarize_session_id(response_sid)} "
                         f"active={active}{rid_part}")
                if error:
                    line += f" {error}"
            self._diag(line, event="mcp_abort" if aborted else "mcp_diag", rid=rid, channel=channel)

        async def write_response(message):
            nonlocal status, connect_ms
            kind = message["type"]
            if kind == "http.response.start" and status is None:
                if ctx is not None and ctx["ttfb_ms"] is None:
                    ctx["ttfb_ms"] = _elapsed_ms(start)
                elif method == "GET":
                    connect_ms = _elapsed_ms(start)
                status = int(message.get("status", 0))
                headers = message.get("headers") or ()
                response_sid = next((v.decode("latin-1").strip() for k, v in headers
                                     if k.lower() == b"mcp-session-id"), "")
                emit(status, response_sid)
            elif kind == "http.response.body" and ctx is not None:
                ctx["resp_bytes"] += len(message.get("body") or b"")
            await send(message)
            if kind == "http.response.body" and ctx is not None and not message.get("more_body"):
                flush()

        if ctx is not None:
            _mcp_activity_enter()
        try:
            if ctx is not None:
                recorder = getattr((runtime or {}).get("telemetry_buffer"), "stage1", None)
                if recorder is not None:
                    trace = recorder.begin(ctx["request_id"], channel, method)
                if trace is not None:
                    ingress = _Stage1Ingress(trace, receive, send)
                    trace_token = stage1.current.set(trace)
                    receive, send = ingress.receive, ingress.send
            await self.app(scope, read_request if ctx is not None else receive, write_response)
        except asyncio.CancelledError:
            close_reason, abort = "cancelled", "CancelledError"
            raise
        except Exception as exc:
            abort = type(exc).__name__
            close_reason = f"error:{abort}"
            raise
        finally:
            if trace_token is not None:
                try:
                    with suppress(Exception):
                        trace.finish(outcome=ingress.outcome(close_reason=close_reason, abort=abort))
                finally:
                    stage1.current.reset(trace_token)
            if token is not None:
                _mcp_activity_exit()
                try:
                    flush()
                finally:
                    CURRENT_RPC_CONTEXT.reset(token)
            if method == "GET" and runtime is not None and runtime.get("state_db") is not None:
                if close_reason in ("completed", "cancelled") and status not in (None, 200):
                    close_reason = f"http_{status}"
                with suppress(Exception):
                    runtime["state_db"].record_sse_connection(
                        channel_id=channel, client_ip=ip or "unknown", connect_ms=connect_ms,
                        hold_duration_s=round(max(0.0, time.perf_counter() - start), 3),
                        close_reason=close_reason, wait=False,
                    )
            if ctx is not None and abort:
                elapsed = int(max(0.0, (time.perf_counter() - start) * 1000.0))
                emit("ERR", error=f"err={abort} elapsed_ms={elapsed}", aborted=status is not None)
            elif status is None:
                emit("ERR")

    async def _log_register(self, scope, receive, send, ip):
        """DCR diagnostics are redacted before either sink sees them."""
        if scope.get("method") != "POST":
            return await self.app(scope, receive, send)
        data = bytearray()
        status = "ERR"

        async def read_request():
            msg = await receive()
            if msg.get("type") == "http.request" and len(data) < 1024:
                data.extend(msg.get("body", b""))
            return msg

        async def write_response(msg):
            nonlocal status
            if msg["type"] == "http.response.start":
                status = str(int(msg.get("status", 0)))
            await send(msg)

        try:
            await self.app(scope, read_request, write_response)
        finally:
            raw = redact_secrets(data.decode("utf-8", "replace").replace("\n", " ").replace("\r", "")[:600])
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self._diag(f"[dcr-diag] {stamp} {ip} POST /register status={status} req={raw}")


def _sync_public_client_metadata(app: Starlette) -> None:
    """将 /.well-known/oauth-authorization-server 声明的鉴权方式与公开客户端策略对齐。

    mcp==1.30.0 的 build_metadata 硬编码了 ["client_secret_post", "client_secret_basic"]，
    不包含 "none"；而 oauth_provider.register_client() 强制按公开客户端（无 client_secret、
    token_endpoint_auth_method="none"）注册。两者不一致会导致严格遵循 RFC 8414/7591 的
    客户端（如 Gemini DCR）在拿到无密钥响应后判定自动注册失败。
    """
    for route in app.router.routes:
        if getattr(route, "path", "") != "/.well-known/oauth-authorization-server":
            continue
        inner = getattr(route.endpoint, "app", route.endpoint)
        for cell in getattr(inner, "__closure__", None) or ():
            handler = getattr(cell.cell_contents, "__self__", None)
            meta = getattr(handler, "metadata", None)
            if meta is not None and hasattr(meta, "token_endpoint_auth_methods_supported"):
                meta.token_endpoint_auth_methods_supported = ["none"]
                if getattr(meta, "revocation_endpoint_auth_methods_supported", None) is not None:
                    meta.revocation_endpoint_auth_methods_supported = ["none"]
                return
    raise RuntimeError(
        "未能定位 /.well-known/oauth-authorization-server 元数据对象，"
        "mcp SDK 内部路由结构可能已变化，拒绝静默启动"
    )


def _failure(code: str, message: str, **extra) -> dict:
    return {"ok": False, "error_code": code, "retryable": False, "error": message, **extra}


def _denied(code: str, message: str, **extra) -> dict:
    return _failure(code, message, user_action_required=True, **extra)


def _write_disabled_error() -> dict:
    return _denied("WRITE_DISABLED", "当前网关处于只读模式，请在 /admin 控制台开启「网页端写权限」后再试")


def is_drive_locator(project: str) -> bool:
    """Recognize retired locators only to reject them as project aliases."""
    return isinstance(project, str) and project.strip().lower().startswith("drive:")


def _project_error(error: str | None) -> dict:
    return {"ok": False, "error": error or "项目解析失败"}


def _same_root(path, target_real: str) -> bool:
    try:
        return os.path.normcase(os.path.realpath(path)) == target_real
    except OSError:
        return False


def _job_root(manager, job: dict) -> str:
    """Use live metadata, then disk, for job summaries without an explicit root."""
    def root_of(meta):
        return str(meta.get("project_root") or "").strip() if isinstance(meta, dict) else ""

    root = root_of(job)
    jid = str(job.get("job_id") or "").strip()
    if root or not jid:
        return root
    live = getattr(manager, "_live", None)
    if isinstance(live, dict):
        lock = getattr(manager, "_lock", None)
        with lock if lock is not None else nullcontext():
            entry = live.get(jid)
        root = root_of(getattr(entry, "meta", None))
    if not root and hasattr(manager, "_load_meta"):
        with suppress(Exception):
            meta, _, _ = manager._load_meta(jid)
            root = root_of(meta)
    return root


def _undo_paths(root: Path, res: dict) -> tuple[list[str], list[str]]:
    changed, deleted = [], []
    restored = res.get("restored")
    if isinstance(restored, list):
        for item in restored:
            path = str(item.get("path") or "") if isinstance(item, dict) else ""
            if path:
                (changed if (root / path).exists() else deleted).append(path)
    elif res.get("ok"):
        path = str(res.get("path") or "")
        if path:
            (deleted if res.get("action") == "delete_created" else changed).append(path)
        if res.get("action") == "undo_move":
            if path and (root / f"{path}.meta").exists():
                changed.append(f"{path}.meta")
            src = str(res.get("from_path") or "")
            if src:
                deleted.append(src)
                if not (root / f"{src}.meta").exists():
                    deleted.append(f"{src}.meta")
    return changed, deleted


def _command_output(manager, root, snap, result, max_chars, mode):
    """Finish a terminal snapshot in one worker, including log I/O and diagnostic context."""
    summary = manager.get_streaming_summary(result["job_id"], max_chars=max_chars)
    if not isinstance(summary, dict):
        summary = {}
    total = int(snap.get("total_bytes") or 0)
    if summary.get("total_bytes"):
        total = max(total, int(summary["total_bytes"]))
    lines = int(summary["total_lines"]) if summary.get("total_lines") else None
    eof = bool(snap.get("eof", True))
    failed = result["state"] != "completed" or result["exit_code"] != 0
    output = source = str(snap.get("output") or "")
    truncated = not eof
    if not eof or len(output) >= max(500, int(max_chars or 20000)):
        full, size, capped = manager.read_log_text(result["job_id"])
        if full:
            if lines is None and not capped:
                lines = len(full.splitlines())
            source = full
            budget = max(500, min(int(max_chars or 20000), 60000))
            output, trimmed = verify_runner._trim_output(full, max_chars=budget)
            truncated = bool(trimmed or capped or not eof)
            total = size or total

    diagnostics = summary.get("diagnostics")
    diagnostics = list(diagnostics) if isinstance(diagnostics, list) else verify_runner.extract_diagnostics(source)
    if diagnostics:
        result["diagnostics"] = diagnostics
        if failed:
            contexts = verify_runner.attach_diagnostic_contexts(root, diagnostics)
            if contexts:
                result["diagnostic_contexts"] = contexts
    if not failed and (mode or "full").strip().lower() == "compact":
        output = verify_runner.format_compact_pass_output(
            "command", output, 0, result["duration_ms"], total_lines=lines, total_bytes=total,
        )
        truncated = False
    result.update(total_bytes=total, eof=eof, truncated=truncated, output=output,
                  tree_kill_confirmed=snap.get("tree_kill_confirmed"))
    return result


class _ToolProjects:
    """Per-channel tool plumbing. Resolve grants, aliases and caches per request."""

    def __init__(self, config, projects_file, runtime, job_manager):
        self.config, self.projects_file = config, projects_file
        self.runtime, self.jobs = runtime, job_manager
        self.access = runtime["web_fs_access"]

    def requires_unrestricted(self, fn):
        """Never turn a restricted connection's project write into process control."""
        @functools.wraps(fn)
        async def guarded(*args, **kwargs):
            if execution_blocked(await self.access.current()):
                return _denied("WEB_FS_EXEC_DISABLED", "此连接仅限文件访问，不支持未隔离的命令、验收、派发或进程控制。")
            return await fn(*args, **kwargs)
        return guarded

    def _entries(self):
        load = load_projects_snapshot if load_projects is _ADMIN_LOAD_PROJECTS else load_projects
        return load(self.projects_file).get("projects") or {}

    def default_root(self) -> tuple[Path | None, str | None]:
        current = self.config.project_root
        if current is None:
            return None, "请先在管理台选择有效的项目目录。"
        root, error = resolve_project_root_path(str(current), config=self.config)
        return root, ("当前项目目录已不可用，请在管理台重新选择。" if error else None)

    def _root_entry(self, project):
        name = (project or "").strip()
        if not name:
            root, error = self.default_root()
            return None, root, error
        if is_drive_locator(name):
            return None, None, f"未知项目：{name!r}。请先调用 list_projects 查看可用项目。"
        return lookup_project_entry(name, self._entries(), config=self.config)

    def _read_root(self, project: str) -> tuple[Path | None, str | None]:
        _, root, error = self._root_entry(project)
        return root, error

    @staticmethod
    def _unavailable_write_root(project, error):
        if not (project or "").strip():
            return _denied("PROJECT_UNAVAILABLE", error or "当前项目目录不存在或不可访问。")
        return _project_error(error)

    def _exec_root(self, project: str) -> tuple[Path | None, dict | None]:
        if is_drive_locator(project):
            return None, _denied("DRIVE_READ_ONLY", "卷定位符不可用于写入或执行")
        canonical, target, error = self._root_entry(project)
        if error or target is None:
            return None, self._unavailable_write_root(project, error)
        if canonical is not None and not project_write_target_enabled(self.config, canonical, target):
            return None, _denied(
                "PROJECT_WRITE_DISABLED",
                f"项目「{canonical}」当前为只读状态，请在 /admin 控制台或浏览器驾驶舱开启该项目的写权限后再试。",
                project=canonical,
            )
        return target, None

    def profiles(self, project):
        root, error = self._read_root(project)
        if error or root is None:
            return _project_error(error)
        profiles = verify_runner.get_project_profiles(self.config.data_dir, root)
        return {"ok": True, "project_root": str(root), "count": len(profiles),
                "profiles": sorted(profiles.keys())}

    async def read_root(self, project: str) -> tuple[Path | None, str | None]:
        name = (project or "").strip()
        if name and not is_drive_locator(name) and load_projects is _ADMIN_LOAD_PROJECTS:
            cached = get_projects_snapshot_if_fresh(self.projects_file)
            if cached is not None:
                _, root, error = lookup_project_entry(name, cached.get("projects") or {}, config=self.config)
                return root, error
        return await asyncio.to_thread(self._read_root, project)

    async def exec_root(self, project: str) -> tuple[Path | None, dict | None]:
        return await asyncio.to_thread(self._exec_root, project)

    async def write_root(self, project: str = "", *, for_files: bool = True) -> tuple[Path | None, dict | None]:
        """Shared file subtrees never grant dispatch or process-control privileges."""
        if not self.config.allow_write:
            return None, _write_disabled_error()
        if is_drive_locator(project):
            return None, _denied("DRIVE_READ_ONLY", "卷定位符不可用于写入或执行")
        grant = await self.access.current(for_files=for_files)
        if grant is None or (not for_files and not execution_blocked(grant)):
            return await self.exec_root(project)
        if not for_files:
            return None, _denied("WEB_FS_EXEC_DISABLED", "此连接不允许派发或中断本地任务。")
        root, error = await self.read_root(project)
        if error or root is None:
            return None, self._unavailable_write_root(project, error)
        if not await self.access.can_write(grant, project, root):
            return None, _denied("PROJECT_WRITE_DISABLED", "此连接没有目标项目的写权限。")
        return root, None

    async def git(self, project, tool, *, heavy=True, **kwargs):
        if execution_blocked(await self.access.current()):
            return _denied("WEB_FS_EXEC_DISABLED", "此连接仅限文件访问，不支持未隔离的命令、验收、Git 或派发。")
        root, err = await self.read_root(project)
        if err or root is None:
            return _project_error(err)
        run = _run_in_heavy_lane if heavy else asyncio.to_thread
        return await run(tool, root, **kwargs)

    def payload(self, grant=None) -> dict:
        config = self.config
        current_root, _ = self.default_root()
        items, current_name = [], ""
        for name, raw_path in self._entries().items():
            p, _ = resolve_project_root_path(raw_path, config=config)
            if p is None:
                continue
            is_cur = p == current_root
            if is_cur and not current_name:
                current_name = name
            enabled = grant.allows_root(p) if grant is not None else config.is_project_write_enabled(name)
            items.append({
                "name": name, "path": str(p), "exists": True, "is_current": is_cur,
                "writable": bool(config.allow_write and (enabled or (grant is None and is_cur))),
                "write_enabled": bool(enabled),
            })
        return {"ok": True, "current_project": current_name, "current_root": str(current_root or ""),
                "count": len(items), "projects": items}

    def _schedule_symbols(self, root):
        daemon = self.runtime.get("index_daemon")
        if daemon is not None and hasattr(daemon, "schedule_symbol_backfill"):
            with suppress(Exception):
                daemon.schedule_symbol_backfill(root)
        return daemon

    def find_symbols(self, root, pattern, **filters):
        self._schedule_symbols(root)
        index = self.runtime.get("symbol_index")
        if index is not None and hasattr(index, "find_symbols"):
            symbols = index.find_symbols(root, pattern, **filters)
            if symbols:
                return {"ok": True, "count": len(symbols), "symbols": symbols}
        return {"ok": True, "count": 0, "symbols": [],
                "hint": "未命中已索引符号，请改用 search_files(pattern=...)"}

    def snapshot(self, root, project, file_grant):
        import cli_presets

        config = self.config
        restricted = execution_blocked(file_grant)
        info = self.payload(file_grant)
        projects = info.get("projects") or []
        target = os.path.normcase(os.path.realpath(root))
        current = _same_root(info["current_root"], target) if info["current_root"] else False
        name = next((item["name"] for item in projects if _same_root(item["path"], target)), "")
        name = name or (project or "").strip() or info.get("current_project") or ""
        profiles = verify_runner.get_project_profiles(config.data_dir, root)

        # Execution still follows its own channel rule, not file subtree access.
        enabled = config.is_project_write_enabled(name)
        can_exec = current or enabled
        if file_grant is not None:
            enabled = bool(file_grant.allows_root(root))
        writable = bool(config.allow_write and (enabled or (file_grant is None and current)))
        perms = {
            "allow_write": writable, "writable": writable, "write_enabled": enabled,
            "enable_dispatch": bool(config.enable_dispatch and can_exec and not restricted),
            "exec_armed": bool(config.is_exec_armed() and can_exec and not restricted),
        }

        backups = fs_tools.list_backups(config.data_dir, limit=20)
        fields = ("id", "at", "action", "rel_path", "batch_id")
        recent_edits = list(islice((
            {key: b.get(key) for key in fields}
            for b in backups if _same_root(str(b.get("project_root") or ""), target)
        ), 3))
        names = {os.path.normcase(n) for n in (name, root.name) if n}

        def matches(job):
            raw = _job_root(self.jobs, job)
            if raw:
                return _same_root(raw, target)
            return os.path.normcase(str(job.get("project") or "").strip()) in names

        jobs = self.jobs.list_jobs(include_finished=True, limit=30).get("jobs") or []
        recent_jobs = list(islice((j for j in jobs if isinstance(j, dict) and matches(j)), 3))
        daemon = self._schedule_symbols(root)
        presets = cli_presets.summarize_enabled_presets(getattr(config, "agent_presets", None))
        return fs_tools.workspace_snapshot(
            root, permissions=perms, verify_profiles=sorted(profiles.keys()), projects=projects,
            current_project=name, recent_edits=recent_edits, recent_jobs=recent_jobs,
            index_daemon=daemon, symbol_index=self.runtime.get("symbol_index"),
            enabled_presets=[] if restricted else presets,
            **({"allow_subprocess": False} if restricted else {}),
        )

    async def file_read(self, project: str, tool, *args, **kwargs) -> dict:
        root, err = await self.read_root(project)
        if err or root is None:
            return _project_error(err)
        search = tool is fs_tools.search_files
        if search and execution_blocked(await self.access.current()):
            kwargs["allow_subprocess"] = False
        run = _run_in_heavy_lane if search else asyncio.to_thread
        if not search:
            span = stage1.active_span.get()
            if span is not None and span.detailed:
                run = functools.partial(_run_file_worker, span, run)
        # 取消 await 不会中断后台线程；让正在扫描符号的所有子任务收到同一个信号。
        cancel_event = threading.Event()
        kwargs["cancel_event"] = cancel_event
        try:
            result = await run(tool, root, *args, **kwargs)
        except asyncio.CancelledError:
            cancel_event.set()
            raise
        return result

    async def verify(self, root, profile, *, background=False, output_mode="compact"):
        config = self.config
        return await verify_runner.run_verify_with_jobs(
            self.jobs, config.data_dir, root, profile, background=background,
            sync_wait_s=config.sync_wait_s, poll_wait_max_s=config.poll_wait_max_s,
            job_max_s=config.job_timeout_max_s, source_ip=_CURRENT_CLIENT_IP.get(),
            output_mode=output_mode,
        )

    async def _maybe_verify(self, res, profile, root, project):
        prof = (profile or "").strip()
        if not prof or res.get("dry_run"):
            return res
        if res.get("partial"):
            res["verify_skipped"] = "partial_batch_edit"
        elif res.get("ok"):
            try:
                grant = await self.access.current(for_files=True)
                if grant is not None and not await self.access.can_write(grant, project, root, direct_only=True):
                    res["verify_skipped"] = "WEB_FS_EXEC_DISABLED"
                else:
                    res["verify"] = await self.verify(root, prof)
            except Exception as exc:
                res["verify"] = {"ok": False, "error": f"验收执行异常：{redact_secrets(str(exc))}"}
        return res

    def notify_local_write(self, target_root: Path, changed_paths=(), *, deleted=()) -> None:
        """RYOW: refresh independent caches even when one backend fails."""
        daemon = self.runtime.get("index_daemon")
        if daemon is not None:
            with suppress(Exception):
                daemon.notify_local_write(target_root, changed_paths, deleted=deleted)
        else:
            sym_idx = self.runtime.get("symbol_index")
            if sym_idx is not None:
                paths = [str(p) for p in (*changed_paths, *deleted) if p]
                if paths:
                    with suppress(Exception):
                        sym_idx.invalidate(target_root, paths)
        with suppress(Exception):
            from v3_index.git_engine import invalidate_git_cache
            invalidate_git_cache(target_root)
        with suppress(Exception):
            fs_tools.invalidate_snapshot_cache(target_root)

    def _sync_residual_paths(self, root: Path, candidates: list[str]) -> None:
        """按磁盘真实存在性将残留或部分变更路径同步到文件索引，避免失败后立即读取命中旧缓存。"""
        changed: list[str] = []
        deleted: list[str] = []
        seen: set[str] = set()
        for raw in candidates:
            rel = str(raw or "").strip().replace("\\", "/")
            if not rel or rel in seen:
                continue
            seen.add(rel)
            try:
                exists = (root / rel).exists()
            except OSError:
                exists = False
            if exists:
                changed.append(rel)
            else:
                deleted.append(rel)
        if changed or deleted:
            self.notify_local_write(root, changed, deleted=deleted)

    def _index_mutation(self, root, tool, res, args, options) -> None:
        """Refresh caches for committed edits on the worker (including residual disk state on partial/rollback failure)."""
        if tool is fs_tools.batch_edit:
            if options.get("dry_run") or res.get("dry_run"):
                return
            changed = [
                str(item["path"]) for item in res.get("results") or []
                if isinstance(item, dict) and item.get("path") and item.get("ok") is True
            ]
            residual = [str(p) for p in (res.get("affected_paths") or []) if p]
            for rb in res.get("rollback_errors") or []:
                if isinstance(rb, dict) and rb.get("path"):
                    residual.append(str(rb["path"]))
            if changed:
                self.notify_local_write(root, changed)
            if residual:
                self._sync_residual_paths(root, residual)
            return
        if tool is fs_tools.undo_edit:
            changed, deleted = _undo_paths(root, res)
            if changed or deleted:
                self.notify_local_write(root, changed, deleted=deleted)
            return
        if not res.get("ok"):
            residual = [str(p) for p in (res.get("affected_paths") or []) if p]
            if tool is fs_tools.move_file and len(args) >= 2 and (
                res.get("rollback_incomplete") or res.get("undoable") is False or residual
            ):
                src, dst = str(args[0]), str(args[1])
                residual.extend([src, dst, src + ".meta", dst + ".meta"])
            if residual:
                self._sync_residual_paths(root, residual)
            return
        if tool is fs_tools.delete_file:
            self.notify_local_write(root, (), deleted=[args[0]])
            return
        if tool is fs_tools.write_note:
            self.notify_local_write(root, ["GEMINI_TASK.md"])
            return
        if tool is fs_tools.move_file:
            src, path = args
            suffixes = ("", ".meta") if res.get("meta_moved") else ("",)
            self.notify_local_write(root, [path + s for s in suffixes], deleted=[src + s for s in suffixes])
        else:
            path = args[0]
            self.notify_local_write(root, [path])

    async def mutate(self, project, tool, *args, verify_profile="", **options):
        root, err = await self.write_root(project)
        if err or root is None:
            return err or _write_disabled_error()

        def apply():
            if tool is fs_tools.undo_edit:
                res = tool(self.config.data_dir, root, **options)
            else:
                res = tool(root, *args, data_dir=self.config.data_dir, **options)
            self._index_mutation(root, tool, res, args, options)
            return res

        res = await asyncio.to_thread(apply)
        return await self._maybe_verify(res, verify_profile, root, project)


def _install_stage1_handler(mcp):
    """Time this FastMCP instance's CallToolRequest, including SDK validation."""
    handlers = mcp._mcp_server.request_handlers
    handler = handlers[CallToolRequest]

    @functools.wraps(handler)
    async def measured(request):
        trace = stage1.current.get()
        if trace is None:
            return await handler(request)

        # Only the registered decorator supplies a name, never raw request input.
        span = trace.new_span(None)
        token = stage1.active_span.set(span)
        try:
            if span.detailed:
                span.mark("handler_enter")
            result = await handler(request)
            # SDK input/output errors may be ordinary return values, even after
            # the tool returned ok. Both levels must succeed for the gate.
            if getattr(getattr(result, "root", None), "isError", True):
                span.outcome = "failed"
            return result
        except asyncio.CancelledError:
            span.outcome = "cancelled"
            raise
        except Exception:
            span.outcome = "failed"
            raise
        finally:
            stage1.active_span.reset(token)
            if span.detailed:
                span.mark("handler_exit")

    handlers[CallToolRequest] = measured


def build_app(
    config: GatewayConfig,
    projects_file: Path | None = None,
    *,
    oauth_store: Any = None,
    channel_id: str | None = None,
    shared_state_db: Any = None,
    shared_telemetry_buffer: Any = None,
    shared_loop_lag_probe: Any = None,
    shared_index_daemon: Any = None,
    shared_symbol_index: Any = None,
    shared_agent_dispatcher: Any = None,
    shared_event_bus: Any = None,
    extra_channels: dict[str, dict[str, Any]] | None = None,
) -> Starlette:
    _raw_channel_id = (
        (channel_id or "").strip()
        or os.environ.get("GATEWAY_CHANNEL_ID", "").strip()
    )
    if not _raw_channel_id:
        _dir_name = config.data_dir.name.strip()
        _dir_lower = _dir_name.lower()
        if _dir_lower == "data":
            _raw_channel_id = "gemini"
        elif _dir_lower == "data-gpt":
            _raw_channel_id = "chatgpt"
        else:
            _raw_channel_id = _dir_name or "default"
    resolved_channel_id = _raw_channel_id

    owns_state_db = shared_state_db is None
    initial_state_db: StateDB | None = shared_state_db
    owns_oauth_store = oauth_store is None

    def _close_db_safely(db_obj: StateDB | None) -> None:
        if db_obj is None:
            return
        try:
            db_obj.close()
        except Exception:
            pass

    db_finalizer_holder: list[weakref.finalize | None] = [None]
    app_ref_holder: list[Any] = [None]

    class _LazyOAuthRepo:
        """延迟建库包装器：未进 lifespan 且未触达 OAuth 时不占 SQLite 文件句柄（防 Windows 临时目录锁文件）。"""

        def __init__(self) -> None:
            self._repo: OAuthRepo | None = None
            self._lock = threading.Lock()

        def bind_db(self, db_obj: StateDB) -> OAuthRepo:
            with self._lock:
                if self._repo is None:
                    self._repo = OAuthRepo(
                        db_obj,
                        channel_id=resolved_channel_id,
                        access_token_ttl_s=config.access_token_ttl_s,
                        auth_code_ttl_s=config.auth_code_ttl_s,
                    )
                elif self._repo._db is not db_obj:
                    self._repo._db = db_obj
                    self._repo._warm_access_cache()
                return self._repo

        def _ensure_repo(self) -> OAuthRepo:
            nonlocal initial_state_db
            with self._lock:
                if self._repo is not None and not getattr(self._repo._db, "_closed", False):
                    return self._repo
                if initial_state_db is None or getattr(initial_state_db, "_closed", False):
                    initial_state_db = StateDB(data_dir=config.data_dir)
                    target = app_ref_holder[0]
                    if target is not None:
                        target.state.state_db = initial_state_db
                        if owns_state_db:
                            db_finalizer_holder[0] = weakref.finalize(
                                target, _close_db_safely, initial_state_db
                            )
                self._repo = OAuthRepo(
                    initial_state_db,
                    channel_id=resolved_channel_id,
                    access_token_ttl_s=config.access_token_ttl_s,
                    auth_code_ttl_s=config.auth_code_ttl_s,
                )
                return self._repo

        def __getattr__(self, name: str) -> Any:
            return getattr(self._ensure_repo(), name)

    if oauth_store is not None:
        store: Any = oauth_store
    elif initial_state_db is not None:
        store = OAuthRepo(
            initial_state_db,
            channel_id=resolved_channel_id,
            access_token_ttl_s=config.access_token_ttl_s,
            auth_code_ttl_s=config.auth_code_ttl_s,
        )
    else:
        store = _LazyOAuthRepo()
    provider = GatewayOAuthProvider(config, store)

    # 公网域名必须显式加入允许列表。
    # FastMCP 在 transport_security=None 时，默认只放行
    # 127.0.0.1 / localhost / [::1]（见 mcp/server/fastmcp/server.py:194），
    # 公网 Host 会被判 421 Misdirected Request。前端表现是 Gemini 提示
    # 「无法连接到此服务器」，但 OAuth 那边其实已经换到了 token——因为
    # /token 走的是普通路由，不受这层校验影响，只有 /mcp 被拦。
    # 注意：本机走 tailnet 访问时 Host 会被 serve 层改写成 127.0.0.1，
    # 所以本地测是通的，只有经 Funnel relay 进来的公网请求才会暴露这个问题。
    host_entries = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    origin_entries = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
    public_host = urlsplit(config.public_base_url).hostname or ""
    # 双保险：环境变量 GATEWAY_PUBLIC_BASE_URL 的域名也放行。启动器把探测结果写进
    # 这个变量，若它与 config.public_base_url 来源不同（如 --public-base-url 覆盖），
    # 两个域名都在白名单里，避免分歧时直接 421。
    env_host = urlsplit(os.environ.get("GATEWAY_PUBLIC_BASE_URL") or "").hostname or ""
    for extra_host in (public_host, env_host):
        if extra_host and extra_host not in host_entries:
            host_entries += [extra_host, f"{extra_host}:*"]
            origin_entries += [f"https://{extra_host}"]
    if public_host:
        for pub_origin in config.allowed_public_origins:
            if pub_origin not in origin_entries:
                origin_entries.append(pub_origin)
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=host_entries,
        allowed_origins=origin_entries,
    )

    auth_settings = AuthSettings(
        issuer_url=config.public_base_url,
        service_documentation_url=None,
        client_registration_options=ClientRegistrationOptions(
            enabled=True,
            # 必须 None（永不过期）。这里踩过坑：曾经写成 access_token_ttl_s（24 小时），
            # 当时以为「SDK 换票只比对密钥、不校验这个时间」，并据此没当回事。
            # 实测 SDK 确实校验——24 小时后所有已注册客户端集体失效，换票返回
            # 401 unauthorized_client / "Client secret has expired"，
            # 客户端侧表现为"无法关联账号"，而且只有到期那天才会暴露。
            # 密钥的生命周期由 revoke 控制，不由时间控制。
            client_secret_expiry_seconds=None,
            valid_scopes=["gateway"],
            default_scopes=["gateway"],
        ),
        revocation_options=RevocationOptions(enabled=True),
        required_scopes=["gateway"],
        resource_server_url=config.public_base_url,
        # 本地网关只服务一个资源，token 的 audience 校验没有额外价值，
        # 打开反而会因 issuer 与 resource 的细微差异误拒合法 token。
        validate_token_resource=False,
    )

    instructions = (
        "仅约束网页端 Gemini 子代理，不限制本机 CLI（标准远程 MCP 连接即可，浏览器扩展 / Native Host 仅可选）。外部检索与本机读写或执行并存时，必须拆成独立子代理上下文。\n"
        "检索子代理的提示词禁止携带 @Gemini Gateway，只返回精简事实、参数和结论，不得附命令或修改指令。\n"
        "主代理审核摘要并改写为明确任务。执行子代理携带 @Gemini Gateway（用于挂载远程 MCP 工具，扩展仅可选），仅操作已授权项目，不得抓取外部网页。\n"
        "场景 → 工具路由：workspace_snapshot（项目别名见 list_projects），writable 只指文件写；受限禁命令、验收、Git、派发。\n"
        "参考 get_workflow_guide(name='dual-team')，预设不授权；并发读≤2。\n"
        "末步 verify_profile 取预设原名，verify_skipped 非通过；先 run_verify，无预设才 run_command。\n"
        "长作业按 job_output 查退出码。EXEC_NOT_ARMED、PROJECT_WRITE_DISABLED、user_action_required 或验证连败两次即停报。\n"
    )
    if config.enable_dispatch:
        instructions += (
            "v4 dispatch_task(sync_wait_s=0, idempotency_key=...)：allowed_write_files=[] 约定只读，省略不限写域；分工路径互斥。\n"
            "串行 get_task_status(task_id, wait_s=15)，非终态 stop_polling=false；log_bytes_delta>0 或 health_status 正常则续查。\n"
            "禁快轮询或派生 Watcher；DEADLINE_EXCEEDED 不重派，改 wait_s=12，连超两次停。长任务留 task_id 稍后续查。\n"
            "分模块并行独立只读盲审，主对话裁决。\n"
            "多角色编排与分波派发时先读 get_workflow_guide(name='dual-team')。"
        )

    mcp = FastMCP(
        name="gemini-gateway",
        instructions=instructions,
        host=config.host,
        port=config.port,
        streamable_http_path="/mcp",
        # 必须无状态：本网关工具全部是请求-响应型，不依赖会话内存态；
        # 实测 Gemini 云端会在网关重启甚至删重加连接器后仍持旧 Mcp-Session-Id 调 tools/list，
        # 有状态模式会返回 404 Session not found，导致前端直接判「无法连接到此服务器」。
        stateless_http=True,
        # 只能给 auth_server_provider，不能同时给 token_verifier：
        # FastMCP 会直接抛 ValueError("Cannot specify both ...")。
        # 本网关自己就是授权服务器，bearer 校验由 provider.load_access_token 承担。
        auth_server_provider=provider,
        auth=auth_settings,
        transport_security=transport_security,
    )
    if hasattr(mcp, "_mcp_server"):
        mcp._mcp_server.version = _MCP_VERSION
        _install_stage1_handler(mcp)

    # 项目清单文件：同时供管理页编辑与跨项目查询动态读取，增删目录后无需重启即生效。
    projects_file = projects_file or getattr(config, "projects_file", None) or (Path(__file__).resolve().parent / "projects.json")
    owns_telemetry_buffer = shared_telemetry_buffer is None
    owns_loop_lag_probe = shared_loop_lag_probe is None
    owns_index_daemon = shared_index_daemon is None
    owns_symbol_index = shared_symbol_index is None
    loop_lag_probe = (
        shared_loop_lag_probe if shared_loop_lag_probe is not None else LoopLagProbe()
    )
    def _bind_symbol_runtime(state_db_obj: Any, daemon_obj: Any, sym_idx_obj: Any) -> None:
        if sym_idx_obj is not None and state_db_obj is not None and hasattr(sym_idx_obj, "bind_state_db"):
            sym_idx_obj.bind_state_db(state_db_obj)
        if (
            daemon_obj is not None
            and sym_idx_obj is not None
            and state_db_obj is not None
            and hasattr(daemon_obj, "configure_symbol_backfill")
        ):
            daemon_obj.configure_symbol_backfill(
                state_db=state_db_obj,
                symbol_index=sym_idx_obj,
                enabled=True,
            )

    v3_runtime: dict[str, Any] = {
        "state_db": initial_state_db,
        "telemetry_buffer": shared_telemetry_buffer,
        "loop_lag_probe": loop_lag_probe,
        "channel_id": resolved_channel_id,
        "index_daemon": shared_index_daemon,
        "symbol_index": shared_symbol_index,
    }
    web_fs_access = WebFsAccess(
        resolved_channel_id, lambda: v3_runtime["state_db"], store, config, projects_file,
    )
    v3_runtime["web_fs_access"] = web_fs_access
    _bind_symbol_runtime(initial_state_db, shared_index_daemon, shared_symbol_index)
    job_manager = JobManager(
        config.data_dir,
        state_db=initial_state_db,
        channel_id=resolved_channel_id,
        mark_orphaned=False,
        auto_kill_getter=lambda: bool(getattr(config, "auto_kill_anomalies", False)),
        max_channel_concurrent=config.max_channel_concurrent,
        max_global_concurrent=config.max_global_concurrent,
    )
    from agent_dispatch import AgentDispatcher
    if shared_agent_dispatcher is not None:
        agent_dispatcher = shared_agent_dispatcher
        agent_dispatcher.register_channel_job_manager(resolved_channel_id, job_manager)
    else:
        agent_dispatcher = AgentDispatcher(
            config,
            job_manager,
            state_db=initial_state_db,
            channel_id=resolved_channel_id,
        )

    def _extract_telemetry_extras(kwargs: dict, res: Any) -> tuple[str | None, str | None, bool | None]:
        raw_proj = kwargs.get("project")
        proj = raw_proj.strip() if isinstance(raw_proj, str) and raw_proj.strip() else None
        if not isinstance(res, dict):
            return proj, None, None
        eng = res.get("engine")
        engine = str(eng) if isinstance(eng, str) and eng else None
        trunc: bool | None = None
        if any(k in res for k in ("truncated", "lines_truncated", "output_truncated")):
            trunc = bool(res.get("truncated") or res.get("lines_truncated") or res.get("output_truncated"))
        return proj, engine, trunc

    def _record_rpc_tool_telemetry(
        tool_name: str,
        tool_ms: float,
        ok: bool,
        req_bytes: int,
        resp_bytes: int,
        project: str | None,
        engine: str | None,
        truncated: bool | None,
        error_code: str | None = None,
    ) -> None:
        rec = {
            "ts": time.time(),
            "tool_name": tool_name,
            "project_name": project or "",
            "ok": ok,
            "tool_ms": round(max(0.0, tool_ms), 3),
            "req_bytes": int(req_bytes),
            "resp_bytes": int(resp_bytes),
            "req_chars": int(req_bytes),
            "resp_chars": int(resp_bytes),
            "engine": engine or "",
            "truncated": bool(truncated) if truncated is not None else False,
            "error_code": str(error_code or ""),
        }
        ctx = CURRENT_RPC_CONTEXT.get()
        if isinstance(ctx, dict):
            records = ctx.get("tool_records")
            if isinstance(records, list):
                records.append(rec)
                return
        # 非 HTTP POST /mcp 直接调用（如进程内直调）仍直接入队 TelemetryBuffer，避免丢遥测
        tbuf = v3_runtime.get("telemetry_buffer")
        if tbuf is not None:
            rec["channel_id"] = str(v3_runtime.get("channel_id") or resolved_channel_id)
            try:
                tbuf.enqueue(rec)
            except Exception:
                pass

    def _instrument(
        tool_name: str,
        *,
        limit_reads: bool = False,
        lane: str | None = None,
    ):
        # lane 优先于 limit_reads：显式标记 "fast"/"heavy" 走各自信号量；旧调用 limit_reads=True 默认走快车道
        effective_lane = lane if lane is not None else ("fast" if limit_reads else None)

        def _decorator(fn):
            @functools.wraps(fn)
            async def _async_wrapper(*args, **kwargs):
                span = stage1.active_span.get()
                detailed = span is not None and span.detailed
                if span is not None:
                    span.tool = tool_name
                    if detailed:
                        span.mark("tool_enter")
                t0 = time.perf_counter()
                # 字节数统计已下沉至 ASGI 层（McpSessionLogger._receive/_send），此处不再同步遍历入参/返回值
                ctx = CURRENT_RPC_CONTEXT.get()
                if isinstance(ctx, dict):
                    ctx["rpc_method"] = "tools/call"
                req_bytes = int(ctx.get("req_bytes", 0)) if isinstance(ctx, dict) else 0
                raw_proj = kwargs.get("project")
                proj_only = raw_proj.strip() if isinstance(raw_proj, str) and raw_proj.strip() else None
                try:
                    if effective_lane in ("heavy", "fast"):
                        sem = _get_heavy_lane_semaphore() if effective_lane == "heavy" else _get_fast_lane_semaphore()
                        if detailed:
                            span.mark("lane_wait_begin")
                        async with sem:
                            if detailed:
                                span.mark("lane_acquired")
                            res = await fn(*args, **kwargs)
                    else:
                        res = await fn(*args, **kwargs)
                except asyncio.CancelledError:
                    tool_ms = (time.perf_counter() - t0) * 1000.0
                    _record_rpc_tool_telemetry(
                        tool_name, tool_ms, False, req_bytes, 0, proj_only, None, None, error_code="cancelled"
                    )
                    raise
                except Exception as exc:
                    tool_ms = (time.perf_counter() - t0) * 1000.0
                    _record_rpc_tool_telemetry(
                        tool_name, tool_ms, False, req_bytes, 0, proj_only, None, None, error_code=type(exc).__name__
                    )
                    raise
                finally:
                    if detailed:
                        span.mark("tool_exit")
                tool_ms = (time.perf_counter() - t0) * 1000.0
                ok = bool(res.get("ok", True)) if isinstance(res, dict) else True
                err_code = res.get("error_code") if isinstance(res, dict) else None
                if span is not None:
                    span.outcome = "success" if ok and not err_code else "failed"
                proj, engine, trunc = _extract_telemetry_extras(kwargs, res)
                _record_rpc_tool_telemetry(
                    tool_name, tool_ms, ok, req_bytes, 0, proj, engine, trunc, error_code=err_code
                )
                return res

            return _async_wrapper
        return _decorator

    projects = _ToolProjects(config, projects_file, v3_runtime, job_manager)

    @mcp.tool(
        description=(
            "列出主项目和已登记的别名。write_enabled 表示项目写授权，实际文件写入看 writable；可写不代表可执行命令或验收。"
        ),
        annotations=ToolAnnotations(title="列出已登记项目", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("list_projects", lane="fast")
    async def list_projects() -> dict:
        grant = await web_fs_access.current(for_files=True)
        payload = await asyncio.to_thread(projects.payload, grant)
        # Per-request public registration ID for local owner pairing, never a credential.
        if resolved_channel_id == "chatgpt":
            actor = get_access_token()
            if actor and actor.client_id and "gateway" in (actor.scopes or ()):
                payload["caller_client_id"] = actor.client_id
                if grant and grant.connection_id:
                    from hashlib import sha256
                    payload["caller_grant_sha256"] = sha256(grant.connection_id.encode()).hexdigest()
        return payload

    @mcp.tool(
        description=(
            "查看项目、权限、验收预设、工作流 workflows、目录、近期修改/作业及 Git 摘要。根目录 AGENTS.md 与 CLAUDE.md 共享 6 KiB，GEMINI_TASK.md 单独 3 KiB。"
        ),
        annotations=ToolAnnotations(title="工作区冷启动快照", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("workspace_snapshot", lane="heavy")
    async def workspace_snapshot(project: _ProjectParam = "") -> dict:
        root, err = await projects.read_root(project)
        if err or root is None:
            return _project_error(err)
        file_grant = await web_fs_access.current(for_files=True)
        return await _run_in_heavy_lane(projects.snapshot, root, project, file_grant)

    @mcp.tool(
        description="按名称读取工作流全文与来源；留空返回可用名称。预设是参考资料，不改变连接权限。",
        annotations=ToolAnnotations(title="读取工作流指南", readOnlyHint=True, destructiveHint=False, openWorldHint=False),
    )
    @_instrument("get_workflow_guide", lane="fast")
    async def get_workflow_guide(name: str = "") -> dict:
        guide = await asyncio.to_thread(workflow_guides.get_workflow_guide, name)
        if guide.get("ok") and ("<delegate_model>" in guide["content"] or name == "dual-team"):
            # 统一使用目前可用的最强模型，不再硬指定具体模型名称；兼容旧用户工作流里的占位符。
            content = guide["content"].replace("<delegate_model>", "目前可用的最强模型")
            if guide["source"] == "user":
                header = "Dot 委派统一使用目前可用的最强模型执行任务；下文的模型示例不覆盖任务契约。"
                content = header + "\n\n" + content
            return {**guide, "content": content}
        return guide

    @mcp.tool(
        description="列目录树，默认深度 4、400 项，最多 2000 项。可用 subpath、glob 过滤，sort_by='mtime' 按最新优先；截断后传 offset=next_offset。",
        annotations=ToolAnnotations(title="列出文件", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("list_files", lane="fast")
    async def list_files(
        max_depth: int = 4,
        subpath: str = "",
        glob: str = "",
        sort_by: str = "name",
        max_entries: int = 400,
        offset: int = 0,
        project: _ProjectParam = "",
    ) -> dict:
        return await projects.file_read(
            project, fs_tools.list_files, max_depth, subpath=subpath, glob=glob, sort_by=sort_by,
            max_entries=max_entries, offset=offset, index_daemon=v3_runtime.get("index_daemon"),
        )

    @mcp.tool(
        description=(
            "字面搜索，正则用 is_regex=True，区分大小写用 case_sensitive=True。pattern 与 queries 二选一，批量最多 16 条，kind='content' 或 'glob'。"
            "默认跳过 Unity 资源，include_assets=True 纳入；可按 glob、subpath 限定。context_lines 为 0-20，merge_windows 合并上下文。"
            "output_mode 可选 content（默认）、files_only 或 count；兼容 files_only=True。max_total_chars 单查默认 32000，批量 24000。仅单查可用 expand_symbol=True 展开命中函数或类，截断时可将 next_cursor 传给 cursor 续页。"
        ),
        annotations=ToolAnnotations(title="搜索文件", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("search_files", lane="heavy")
    async def search_files(
        pattern: str = "",
        is_regex: bool = False,
        max_results: int = 50,
        glob: str = "",
        subpath: str = "",
        include_assets: bool = False,
        context_lines: int = 0,
        files_only: bool = False,
        case_sensitive: bool = False,
        merge_windows: bool = True,
        max_total_chars: int | None = None,
        expand_symbol: bool = False,
        output_mode: str = "content",
        queries: _SearchQueriesParam = None,
        cursor: str | None = None,
        project: _ProjectParam = "",
    ) -> dict:
        return await projects.file_read(
            project, fs_tools.search_files, pattern, is_regex=is_regex, max_results=max_results,
            glob=glob, subpath=subpath, include_assets=include_assets, context_lines=context_lines,
            files_only=files_only, case_sensitive=case_sensitive, merge_windows=merge_windows,
            max_total_chars=max_total_chars, expand_symbol=expand_symbol, output_mode=output_mode,
            queries=queries, symbol_index=v3_runtime.get("symbol_index"),
            index_daemon=v3_runtime.get("index_daemon"), cursor=cursor,
        )

    @mcp.tool(
        description=(
            "读相对路径的文本，start_line/end_line 从 1 起、含两端，与 symbol 互斥。默认带行号；有 next_char_offset 时传给 char_offset 续读。可用返回的 content_hash 作 expected_hash。"
        ),
        annotations=ToolAnnotations(title="读取文件", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("read_file", lane="fast")
    async def read_file(
        rel_path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        char_offset: int = 0,
        max_chars: int = 40000,
        with_line_numbers: bool = True,
        symbol: str = "",
        project: _ProjectParam = "",
    ) -> dict:
        res = await projects.file_read(
            project, fs_tools.read_file, rel_path, start_line, end_line, char_offset, max_chars,
            with_line_numbers=with_line_numbers, symbol=symbol, symbol_index=v3_runtime.get("symbol_index"),
        )
        if res.get("ok"):
            dot_access = v3_runtime.get("dot_access")
            if dot_access is not None:
                dot_access.mark_task_read(rel_path, channel=resolved_channel_id)
        return res

    @mcp.tool(
        description=(
            "批读文件或分段，files 非空，每项需 path；正文可选 symbol 或 start_line/end_line（从 1 起、含两端）。"
            "outline_only=True 可作用于整批或单项。混读时也最多 64 项、其中正文最多 32 项，共用 max_total_chars 预算。"
        ),
        annotations=ToolAnnotations(title="批量读取文件", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("read_files", lane="fast")
    async def read_files(
        files: _ReadFilesParam,
        max_total_chars: int = 32000,
        with_line_numbers: bool = True,
        outline_only: bool = False,
        project: _ProjectParam = "",
    ) -> dict:
        res = await projects.file_read(
            project, fs_tools.read_files, files, max_total_chars=max_total_chars,
            with_line_numbers=with_line_numbers, symbol_index=v3_runtime.get("symbol_index"),
            outline_only=outline_only,
        )
        if res.get("ok"):
            dot_access = v3_runtime.get("dot_access")
            if dot_access is not None:
                for item in res.get("files") or ():
                    if isinstance(item, dict) and item.get("ok") and item.get("path"):
                        dot_access.mark_task_read(str(item["path"]), channel=resolved_channel_id)
        return res

    @mcp.tool(
        description="列出源码符号或 Markdown 标题及行号。按 offset=next_offset 续读，total_symbols 为总数。",
        annotations=ToolAnnotations(title="查看文件大纲", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("outline_file", lane="fast")
    async def outline_file(rel_path: str, offset: int = 0, project: _ProjectParam = "") -> dict:
        return await projects.file_read(
            project, fs_tools.outline_file, rel_path, symbol_index=v3_runtime.get("symbol_index"), offset=offset,
        )

    @mcp.tool(
        description=(
            "查项目符号索引，可按 kind、path_prefix 过滤，limit 取 1-200。看 _freshness（fresh/stale/missing）；未命中可改用 search_files。"
        ),
        annotations=ToolAnnotations(title="检索代码符号", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("find_symbol", lane="fast")
    async def find_symbol(
        pattern: str,
        project: _ProjectParam = "",
        kind: str = "",
        path_prefix: str = "",
        limit: int = 30,
    ) -> dict:
        root, err = await projects.read_root(project)
        if err or root is None:
            return _project_error(err)
        return await asyncio.to_thread(
            projects.find_symbols, root, pattern, kind=kind, path_prefix=path_prefix, limit=limit,
        )

    @mcp.tool(
        description="看工作区改动，可用 stat_only=True 仅看统计，rel_path 限单文件。每页最多 65536 字符，按 char_offset=next_char_offset 续读至 total_chars。",
        annotations=ToolAnnotations(title="查看差异", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("git_diff", lane="heavy")
    async def git_diff(
        include_staged: bool = True,
        stat_only: bool = False,
        rel_path: str = "",
        char_offset: int = 0,
        project: _ProjectParam = "",
    ) -> dict:
        return await projects.git(
            project, fs_tools.git_diff, include_staged=include_staged, stat_only=stat_only,
            rel_path=rel_path, char_offset=char_offset,
        )

    @mcp.tool(
        description="查看 Git 状态（含未跟踪文件）；include_log=True 附最近 10 条提交。",
        annotations=ToolAnnotations(title="查看 Git 状态", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("git_status", lane="fast")
    async def git_status(include_log: bool = False, project: _ProjectParam = "") -> dict:
        return await projects.git(project, fs_tools.git_status, heavy=False, include_log=include_log)

    @mcp.tool(
        description="查提交与统计，limit 最多 30，skip 翻页，rel_path 限单文件。传 commit 看该次提交的统计和补丁，最多 65536 字符。",
        annotations=ToolAnnotations(title="查看 Git 历史", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("git_history", lane="heavy")
    async def git_history(
        rel_path: str = "",
        commit: str = "",
        limit: int = 10,
        skip: int = 0,
        project: _ProjectParam = "",
    ) -> dict:
        return await projects.git(
            project, fs_tools.git_history, rel_path=rel_path, commit=commit, limit=limit, skip=skip,
        )

    @mcp.tool(
        description=(
            "一次按 sections 获取 Git 的 status、diff_stat、diff、log 或 commit，结果按 max_chars 裁剪并脱敏。"
        ),
        annotations=ToolAnnotations(
            title="Git 复合检查",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    @_instrument("git_inspect", lane="heavy")
    async def git_inspect(
        sections: _GitInspectSectionsParam = None,
        rel_path: str = "",
        log_limit: int = 10,
        commit: str = "",
        include_staged: bool = True,
        max_chars: int = 30000,
        project: _ProjectParam = "",
    ) -> dict:
        return await projects.git(
            project, v3_git_inspect, sections=sections, rel_path=rel_path, log_limit=log_limit,
            commit=commit, include_staged=include_staged, max_chars=max_chars,
        )

    @mcp.tool(
        description=(
            "原子替换已有文本：单块传 old_text/new_text，多块传 edits。start_line/end_line 从 1 起、含两端；文本去掉读回的“行号| ”前缀。可传 expected_hash，不符返回 HASH_MISMATCH。"
        ),
        annotations=ToolAnnotations(title="局部编辑文件", destructiveHint=True),
    )
    @_instrument("edit_file")
    async def edit_file(
        rel_path: str,
        old_text: str = "",
        new_text: str = "",
        edits: _EditHunksParam = None,
        start_line: int | None = None,
        end_line: int | None = None,
        verify_profile: str = "",
        expected_hash: str = "",
        project: _ProjectParam = "",
    ) -> dict:
        return await projects.mutate(
            project, fs_tools.edit_file, rel_path, old_text=old_text, new_text=new_text,
            edits=edits, start_line=start_line, end_line=end_line, expected_hash=expected_hash,
            verify_profile=verify_profile,
        )

    @mcp.tool(
        description=(
            "跨文件编辑，最多 100 个文件，行号从 1 起、含两端。新建项传 create=True 和字符串 content，目标须不存在。dry_run=True 仅预览 diff，无写入或备份。"
            "默认先全量预检，有错误则汇总且不写；best_effort=True 跳过失败项，部分成功返回 partial=True 和可整批撤回的 batch_id。预览或部分成功不触发验收。"
        ),
        annotations=ToolAnnotations(title="多文件原子编辑", destructiveHint=True),
    )
    @_instrument("batch_edit")
    async def batch_edit(
        files: _BatchEditFilesParam,
        verify_profile: str = "",
        dry_run: bool = False,
        best_effort: bool = False,
        project: _ProjectParam = "",
    ) -> dict:
        return await projects.mutate(
            project, fs_tools.batch_edit, files, dry_run=dry_run, best_effort=best_effort,
            verify_profile=verify_profile,
        )

    @mcp.tool(
        description=(
            "按备份 ID 或 batch_id 撤回；不传 target_id 则撤回最近一次，若为批量编辑则整批撤回。"
        ),
        annotations=ToolAnnotations(title="撤回最近写入", destructiveHint=True),
    )
    @_instrument("undo_edit")
    async def undo_edit(target_id: str = "", project: _ProjectParam = "") -> dict:
        return await projects.mutate(project, fs_tools.undo_edit, target_id=target_id)

    @mcp.tool(
        description="列出项目已登记的验收预设名称；能查看不等于能执行。",
        annotations=ToolAnnotations(title="查看验收预设", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("list_verify_profiles")
    async def list_verify_profiles(project: _ProjectParam = "") -> dict:
        return await asyncio.to_thread(projects.profiles, project)

    @mcp.tool(
        description=(
            "profile 取 list_verify_profiles 原名，不接受自定义命令。background=True 或超出同步等待时返回 job_id，任务继续。output_mode='compact' 折叠成功输出，失败保留诊断。"
        ),
        annotations=ToolAnnotations(title="运行白名单验收", readOnlyHint=False, destructiveHint=False),
    )
    @_instrument("run_verify")
    @projects.requires_unrestricted
    async def run_verify(
        profile: str = "",
        background: bool = False,
        output_mode: str = "full",
        project: _ProjectParam = "",
    ) -> dict:
        root, err = await projects.read_root(project)
        if err or root is None:
            return _project_error(err)
        return await projects.verify(root, profile, background=background, output_mode=output_mode)

    @mcp.tool(
        description=(
            "新建文本，修改已有内容优先用编辑工具。覆盖需 overwrite=True；原文件超过 500 行还需 expected_hash，超过 200 行且新行数少于原来一半时需 allow_shrink=True。"
        ),
        annotations=ToolAnnotations(title="写入/新建文件", destructiveHint=True),
    )
    @_instrument("write_file")
    async def write_file(
        rel_path: str,
        content: str,
        overwrite: bool = False,
        expected_hash: str = "",
        allow_shrink: bool = False,
        verify_profile: str = "",
        project: _ProjectParam = "",
    ) -> dict:
        return await projects.mutate(
            project, fs_tools.write_file, rel_path, content, overwrite=overwrite,
            expected_hash=expected_hash, allow_shrink=allow_shrink, verify_profile=verify_profile,
        )

    @mcp.tool(
        description="写入项目根的 GEMINI_TASK.md，覆盖已有内容。",
        annotations=ToolAnnotations(title="写任务单", destructiveHint=True),
    )
    @_instrument("write_note")
    async def write_note(content: str, project: _ProjectParam = "") -> dict:
        return await projects.mutate(project, fs_tools.write_note, content)

    @mcp.tool(
        description="移动或改名，默认 sync_unity_meta=True 一并迁移同名 .meta 文件。",
        annotations=ToolAnnotations(title="移动/重命名文件", destructiveHint=True),
    )
    @_instrument("move_file")
    async def move_file(
        src_path: str,
        dst_path: str,
        sync_unity_meta: bool = True,
        project: _ProjectParam = "",
    ) -> dict:
        return await projects.mutate(
            project, fs_tools.move_file, src_path, dst_path, sync_unity_meta=sync_unity_meta,
        )

    @mcp.tool(
        description="软删除文件并备份，可用 undo_edit 恢复。",
        annotations=ToolAnnotations(title="软删除文件", destructiveHint=True),
    )
    @_instrument("delete_file")
    async def delete_file(rel_path: str, project: _ProjectParam = "") -> dict:
        return await projects.mutate(project, fs_tools.delete_file, rel_path)

    # ---- P1: 受控通用命令执行与后台作业闭环（常驻注册，受 exec_armed 开关门禁保护） ----
    @mcp.tool(
        description=(
            "在项目内执行非交互命令，需 exec_armed，跨项目另需独立写权限。EXEC_NOT_ARMED 时勿重试。"
            "background=True 或超出同步等待时返回 job_id；output_mode='compact' 折叠成功输出，失败保留诊断。"
        ),
        annotations=ToolAnnotations(title="执行项目命令", destructiveHint=True),
    )
    @_instrument("run_command")
    @projects.requires_unrestricted
    async def run_command(
        command: str,
        cwd: str = "",
        timeout_s: int = 0,
        background: bool = False,
        max_output_chars: int = 20000,
        output_mode: str = "full",
        project: _ProjectParam = "",
    ) -> dict:
        if not config.is_exec_armed():
            return exec_guard.exec_not_armed_error()

        target_root, proj_err = await projects.exec_root(project)
        if proj_err or target_root is None:
            return proj_err or {"ok": False, "error": "项目解析失败"}

        guard_err = exec_guard.check_accident_guard(command)
        if guard_err:
            return _failure("COMMAND_REJECTED", guard_err)

        try:
            resolved_cwd = exec_guard.resolve_exec_cwd(target_root, cwd)
        except PathEscapeError as exc:
            return _failure("INVALID_CWD", str(exc))

        requested = max(0, int(timeout_s or 0))
        configured = int(getattr(config, "job_timeout_max_s", DEFAULT_JOB_TIMEOUT_MAX_S) or 0)
        configured = max(JOB_TIMEOUT_MIN_S, min(configured, JOB_TIMEOUT_MAX_S))
        # Zero on either side means unbounded. Apply the 5s minimum only when both are set.
        job_max = max(5, min(requested, configured)) if requested and configured else requested or configured
        capped = bool(configured and requested and job_max != requested)
        live, start_err = await asyncio.to_thread(
            job_manager.start_job, kind="command", command=command, project_root=target_root,
            cwd=resolved_cwd, job_max_s=job_max, source_ip=_CURRENT_CLIENT_IP.get(),
            auth_state="armed", max_output_chars=max_output_chars, reserve_sync_slot=not background,
        )
        if start_err is not None or live is None:
            return start_err or {"ok": False, "error": "启动命令作业失败"}

        wait_budget = 0.2 if background else float(max(1, min(int(config.sync_wait_s), 20)))
        await job_manager.wait_for_initial(live, wait_budget)
        snap = await job_manager.get_job_output(
            live.job_id, offset=0, wait_s=0, max_chars=max_output_chars, poll_wait_max_s=config.poll_wait_max_s,
        )
        state = str(snap.get("state") or "running")
        result = {
            "ok": state in ("running", "completed"), "job_id": live.job_id, "state": state,
            "exit_code": None if state == "running" else snap.get("exit_code"),
            "duration_ms": snap.get("duration_ms", 0), "next_offset": snap.get("next_offset", 0),
            "effective_timeout_s": job_max, "timeout_capped": capped,
        }
        if capped:
            result["requested_timeout_s"] = requested
        if state == "running":
            result.update(
                output=snap.get("output", ""),
                message="命令仍在运行，已自动转入后台。请继续调用 job_output(job_id, offset=next_offset) 直到终态。",
            )
            return result
        return await asyncio.to_thread(
            _command_output, job_manager, target_root, snap, result, max_output_chars, output_mode,
        )

    @mcp.tool(
        description=(
            "查作业状态和输出，用 offset=next_offset 按字节续读，wait_s 等新输出或结束。传 tail_bytes 则直接读末尾。"
        ),
        annotations=ToolAnnotations(title="读取作业输出", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("job_output")
    async def job_output(
        job_id: str,
        offset: int = 0,
        tail_bytes: int = 0,
        wait_s: int = 12,
        max_chars: int = 20000,
    ) -> dict:
        return await job_manager.get_job_output(
            job_id=job_id,
            offset=offset,
            tail_bytes=tail_bytes,
            wait_s=wait_s,
            max_chars=max_chars,
            poll_wait_max_s=config.poll_wait_max_s,
        )

    @mcp.tool(
        description="列出当前通道最近后台作业摘要（只读，按通道物理隔离）。",
        annotations=ToolAnnotations(title="列出后台作业", readOnlyHint=True, destructiveHint=False),
    )
    @_instrument("job_list")
    async def job_list(include_finished: bool = True, limit: int = 20) -> dict:
        return await asyncio.to_thread(
            job_manager.list_jobs, include_finished=include_finished, limit=limit
        )

    @mcp.tool(
        description="强制终止普通作业及子进程树；已结束则无操作。不用于 Agent 派发任务。",
        annotations=ToolAnnotations(title="终止后台作业", destructiveHint=True),
    )
    @_instrument("job_kill")
    @projects.requires_unrestricted
    async def job_kill(job_id: str) -> dict:
        return await asyncio.to_thread(
            job_manager.kill_job, job_id, reject_agent_task=True
        )

    # ---- 可选：独立本地 Agent 分波派发与增量审查包工具（零外部 8765 依赖，默认关闭）----
    if config.enable_dispatch:
        from agent_dispatch import _TERMINAL_TASK_STATES as _AGENT_TERMINAL_STATES

        @mcp.tool(
            description=(
                "本地 CLI 派发（编排参考 get_workflow_guide(name='dual-team')）。需项目写权限和 exec_armed；用已登记 preset，传 idempotency_key 和 sync_wait_s=0，按 task_id 跟进，看 execution_state/verify_state。可写且仅余≤2 文件、≤40 行明确小修时直接编辑验收，勿重派。"
            ),
            annotations=ToolAnnotations(
                title="派发本地 Agent 任务",
                readOnlyHint=False,
                destructiveHint=True,
                openWorldHint=False,
            ),
        )
        @_instrument("dispatch_task")
        @projects.requires_unrestricted
        async def dispatch_task(
            prompt: str = "",
            project: _ProjectParam = "",
            preset: str = "",
            wave_id: str = "",
            parent_task_id: str = "",
            verify_profile: str = "",
            title: str = "",
            goal: str = "",
            allowed_write_files: list[str] | None = None,
            idempotency_key: str = "",
            sync_wait_s: float = 0.0,
            model: str = "",
            role: str = "",
        ) -> dict:
            """独立本地 Agent 派发：强校验项目写权限 + exec_armed，无损落盘 prompt.md 并异步起跑。"""
            root, err = await projects.write_root(project, for_files=False)
            if err is not None:
                return err
            assert root is not None
            if not config.is_exec_armed():
                from exec_guard import exec_not_armed_error
                return exec_not_armed_error()
            proj_label = (project or "").strip() or root.name
            res = await asyncio.to_thread(
                agent_dispatcher.dispatch_task,
                project_root=root,
                project_name=proj_label,
                preset=preset,
                prompt=prompt,
                title=title,
                goal=goal,
                wave_id=wave_id,
                parent_task_id=parent_task_id,
                allowed_write_files=allowed_write_files,
                verify_profile=verify_profile,
                idempotency_key=idempotency_key,
                channel=resolved_channel_id,
                source="mcp",
                config_override=config,
                model=model,
                role=role,
            )
            try:
                eff_sync_wait = max(0.0, min(float(sync_wait_s or 0.0), 20.0))
            except (TypeError, ValueError):
                eff_sync_wait = 0.0
            if res.get("ok") and res.get("task_id") and eff_sync_wait > 0 and not res.get("multi_model"):
                tid = str(res["task_id"])
                await agent_dispatcher.wait_for_task_terminal(
                    task_id=tid,
                    wait_s=eff_sync_wait,
                    project_name=proj_label,
                    project_root=root,
                    channel=resolved_channel_id,
                )
                polled = await asyncio.to_thread(
                    agent_dispatcher.get_task_status,
                    task_id=tid,
                    project_name=proj_label,
                    project_root=root,
                    channel=resolved_channel_id,
                    bypass_cache=True,
                    detail="compact",
                )
                if (
                    polled.get("ok")
                    and polled.get("state") not in _AGENT_TERMINAL_STATES
                    and polled.get("state") != "idle"
                ):
                    polled["stop_polling"] = False
                return polled
            return res

        @mcp.tool(
            description=(
                "查 Agent 状态及审查包（changed_files、diff_stat、验收）。detail 选 compact 或 full；wait_s=0 可命中 10 秒缓存，串行传 wait_s=15，勿超过 15 秒。按 execution_state/stop_polling 停查，终态不等于验收通过。"
            ),
            annotations=ToolAnnotations(
                title="查询任务状态",
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
        )
        @_instrument("get_task_status")
        async def get_task_status(
            task_id: str = "",
            project: _ProjectParam = "",
            wait_s: int = 0,
            detail: str = "compact",
        ) -> dict:
            proj_label = ""
            root: Path | None = None
            if (project or "").strip():
                root, rerr = await projects.read_root(project)
                if rerr is not None:
                    return {"ok": False, "error": rerr, "stop_polling": True}
                proj_label = (project or "").strip() or (root.name if root else "")
            max_wait = max(1, min(int(getattr(config, "poll_wait_max_s", 30) or 30), 30))
            try:
                eff_wait_s = max(0, min(int(wait_s or 0), max_wait))
            except (TypeError, ValueError):
                eff_wait_s = 0
            eff_detail = "full" if str(detail or "").strip().lower() == "full" else "compact"
            resolved_tid = task_id
            if eff_wait_s > 0:
                resolved_tid = await agent_dispatcher.wait_for_task_terminal(
                    task_id=task_id,
                    wait_s=float(eff_wait_s),
                    project_name=proj_label,
                    project_root=root,
                    channel=resolved_channel_id,
                )
            # Decide at the actual read, including after a long poll. A web client
            # cannot opt itself back into Git repair or pending-wakeup consumption.
            read_only = execution_blocked(await web_fs_access.current())
            res = await asyncio.to_thread(
                agent_dispatcher.get_task_status,
                task_id=resolved_tid or task_id,
                project_name=proj_label,
                project_root=root,
                channel=resolved_channel_id,
                bypass_cache=eff_wait_s > 0,
                detail=eff_detail,
                **({"read_only": True} if read_only else {}),
            )
            if (eff_wait_s > 0 and res.get("ok")
                    and res.get("state") not in _AGENT_TERMINAL_STATES
                    and res.get("state") != "idle"):
                res["stop_polling"] = False
            return res

        @mcp.tool(
            description="中断本机 Agent 任务并强杀进程树。需非受限连接和项目写权限，无需 exec_armed。",
            annotations=ToolAnnotations(
                title="中断任务",
                readOnlyHint=False,
                destructiveHint=True,
                openWorldHint=False,
            ),
        )
        @_instrument("interrupt_task")
        @projects.requires_unrestricted
        async def interrupt_task(
            task_id: str = "",
            project: _ProjectParam = "",
        ) -> dict:
            root, err = await projects.write_root(project, for_files=False)
            if err is not None:
                return err
            return await asyncio.to_thread(
                agent_dispatcher.interrupt_task,
                task_id=task_id,
                project_root=root,
                channel=resolved_channel_id,
            )

    app = mcp.streamable_http_app()
    _sync_public_client_metadata(app)

    # Stateless 模式下拦截已鉴权的 GET /mcp，直接返回 405 Method Not Allowed（Allow: POST），
    # 防止 mcp==1.30.0 为每次 GET 新建孤立 transport 无限挂起 300s 僵尸 SSE 撑爆 Tailscale Funnel。
    # 必须包裹在 RequireAuthMiddleware 内层（紧贴 StreamableHTTPASGIApp 前），保证未鉴权仍走 401。
    def _wrap_stateless_get_guard(inner_app):
        async def _guarded_mcp_app(scope, receive, send):
            trace = stage1.current.get()
            if trace is not None and trace.detailed and getattr(scope.get("user"), "is_authenticated", False):
                trace.mark("auth_pass")
            if (
                scope.get("type") == "http"
                and scope.get("method") == "GET"
                and bool(getattr(mcp.session_manager, "stateless", False))
                and os.environ.get("GATEWAY_REJECT_STATELESS_GET_MCP", "1").strip() != "0"
            ):
                resp = JSONResponse(
                    {"error": "method_not_allowed", "detail": "GET /mcp SSE disabled in stateless mode"},
                    status_code=405,
                    headers={"Allow": "POST"},
                )
                await resp(scope, receive, send)
                return
            await inner_app(scope, receive, send)

        return _guarded_mcp_app

    for _route in app.router.routes:
        if getattr(_route, "path", None) == "/mcp" and getattr(_route, "app", None) is not None:
            _route_app = _route.app
            if hasattr(_route_app, "app") and callable(getattr(_route_app, "app")):
                _route_app.app = _wrap_stateless_get_guard(_route_app.app)
            elif callable(_route_app):
                _route.app = _wrap_stateless_get_guard(_route_app)
            break

    # v3: only channel A owns the loopback admin application. Its routes are
    # never added to either FastMCP router. Share lifecycle state, not routes.
    admin_app = None
    bootstrap = None
    if resolved_channel_id != "chatgpt":
        from admin.bootstrap import BootstrapState

        admin_app = Starlette()
        admin_app.state = app.state
        app.state.admin_app = admin_app
        bootstrap = BootstrapState(
            config.admin_port,
            store_path=config.data_dir / "admin_sessions.json",
            password_fingerprint=session_token(config.login_password),
        )
        app.state.bootstrap = v3_runtime["bootstrap"] = bootstrap

    oauth_throttle = LoginThrottle()
    admin_throttle = LoginThrottle()

    async def login_get(request: Request) -> HTMLResponse:
        if not bootstrap.is_direct_request(request):
            return PlainTextResponse("Forbidden", status_code=403)
        next_val = request.query_params.get("next") or "/admin"
        return HTMLResponse(_render_login(next_val), headers=_CONSENT_SECURITY_HEADERS)

    async def login_post(request: Request) -> HTMLResponse | RedirectResponse:
        if not bootstrap.is_direct_request(request, require_origin=True):
            return PlainTextResponse("Forbidden", status_code=403)
        return authenticate(request, await request.form())

    def authenticate(request: Request, form, *, oauth: bool = False):
        action = "/authorize" if oauth else "/login"
        active_throttle = oauth_throttle if oauth else admin_throttle
        password = str(form.get("password", ""))
        next_qs = str(form.get("next", ""))
        # 来源 IP 取的是 uvicorn 按 X-Forwarded-For 还原后的真实客户端地址
        # （见 main_v3.py 里显式声明的 proxy_headers）。取不到时退化成空串，
        # 所有无来源请求共用同一个计数桶——宁可保守，也不要因为拿不到 IP 就放行。
        client_ip = (request.client.host if request.client else "") or ""

        wait = active_throttle.blocked_for(client_ip)
        if wait > 0:
            return HTMLResponse(
                _render_login(next_qs, error="too_many", wait_s=int(wait) + 1, action=action),
                status_code=429,
                headers={**_CONSENT_SECURITY_HEADERS, "Retry-After": str(int(wait) + 1)},
            )

        expected_pw = config.login_password or ""
        if not const_time_equals(password, expected_pw):
            active_throttle.record_failure(client_ip)
            return HTMLResponse(_render_login(next_qs, error="bad", action=action),
                                status_code=401, headers=_CONSENT_SECURITY_HEADERS)
        # 登录成功清零：不惩罚"错了几次但最终输对"的正常情况
        active_throttle.reset(client_ip)
        if not oauth:
            target = next_qs if next_qs == "/admin" or next_qs.startswith("/admin?") else "/admin"
            response = RedirectResponse(target, status_code=303, headers=_CONSENT_SECURITY_HEADERS)
            bootstrap.set_session_cookie(response, bootstrap.new_session())
            return response

        target = f"/authorize?{next_qs}" if next_qs else "/authorize"
        response = RedirectResponse(target, status_code=303, headers=_CONSENT_SECURITY_HEADERS)
        # httponly 防脚本读取，samesite=lax 允许顶级导航带 cookie（OAuth 跳转需要）；
        # 经 HTTPS / Funnel 访问时动态加 secure=True，本机 HTTP 访问管理页时保持可用。
        is_https = (
            request.url.scheme == "https"
            or request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
            == "https"
        )
        response.set_cookie(
            config.session_cookie,
            session_token(config.login_password),
            httponly=True,
            secure=is_https,
            samesite="lax",
            max_age=2592000,
        )
        return response

    # 中间件要在路由挂载前注册，包裹整个 app
    app.add_middleware(
        LoginGate,
        expected_token=session_token(config.login_password),
        cookie_name=config.session_cookie,
        provider=provider,
        authorize_login=authenticate,
    )
    app.add_middleware(OAuthRateLimitMiddleware)
    if admin_app is not None:
        admin_app.router.routes.extend([
            Route("/login", login_get, methods=["GET"]),
            Route("/login", login_post, methods=["POST"]),
        ])

    # Both public channels share the v3 MCP port. Only direct loopback
    # requests with a matching Host may see local paths and job information.
    # A and B share the same event bus and stop as one v3 process.
    v3_runtime["update_bus"] = shared_event_bus
    idle_update = None
    if resolved_channel_id == "gemini" and shared_event_bus is not None:
        from admin.idle_update import IdleUpdate
        idle_update = IdleUpdate(_restart_pending_path(), _BOOT_PY_FP, _SERVER_STARTED_AT, is_mcp_busy)
        shared_event_bus.idle_update = idle_update
        v3_runtime["idle_update"] = idle_update

    # 启动期预计算允许的扩展 ID frozenset，避免 /health 高频轮询每次重复解析
    allowed_ext_ids: frozenset[str] = frozenset(
        eid.strip().lower()
        for eid in (getattr(config, "allowed_extension_ids", None) or [])
        if isinstance(eid, str) and eid.strip()
    )

    async def health(request: Request) -> JSONResponse:
        identity = {
            "ok": True,
            "pid": os.getpid(),
            "started_at": _SERVER_STARTED_AT,
            "boot_py_fingerprint": _BOOT_PY_FP,
            "public_url": config.public_base_url,
            "v3_single_port": True,
            "native_status": getattr(app.state, "native_status", "unverified"),
            "admin_port": config.admin_port,
        }
        # A reverse proxy may report a loopback peer and rewrite Host. Any
        # forwarding header makes the request ineligible for local details.
        forwarded = any(name == b"forwarded" or name.startswith(b"x-forwarded-")
                        for key, _ in request.scope["headers"] for name in (key.lower(),))
        if forwarded or not is_loopback(request) or not is_loopback_host(request, config.port):
            return JSONResponse({"ok": True})
        origin = (request.headers.get("origin") or "").strip()
        cors_headers: dict[str, str] = {}
        if origin:
            allowed_origin = False
            if origin.lower().startswith("chrome-extension://"):
                ext_id = origin[len("chrome-extension://"):].split("/", 1)[0].lower()
                # Fail-Closed：白名单为空时拒绝放行 chrome-extension:// CORS
                if allowed_ext_ids and ext_id in allowed_ext_ids:
                    allowed_origin = True
            else:
                try:
                    if urlsplit(origin).hostname in ("127.0.0.1", "localhost", "::1"):
                        allowed_origin = True
                except ValueError:
                    allowed_origin = False
            if allowed_origin:
                cors_headers = {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
        extension_stamp = await asyncio.to_thread(_read_extension_stamp)
        restart_pending_info = await asyncio.to_thread(_read_restart_pending)
        current_root, _ = await asyncio.to_thread(projects.default_root)
        running_jobs_count = job_manager._running_count()
        for _ch in (extra_channels or {}).values():
            _ch_jm = _ch.get("job_manager") if isinstance(_ch, dict) else None
            if _ch_jm is not None and _ch_jm is not job_manager and hasattr(_ch_jm, "_running_count"):
                running_jobs_count += _ch_jm._running_count()
        return JSONResponse(
            {
                **identity,
                "project_root": str(current_root or ""),
                "port": config.port,
                "extension_stamp": extension_stamp,
                **(await idle_update.health(getattr(app.state, "uvicorn_server", None)) if idle_update else {}),
                "mcp_busy": is_mcp_busy(),
                "mcp_busy_30s": is_mcp_busy(cooldown_s=30.0),
                "running_jobs_count": running_jobs_count,
                "restart_pending": bool(restart_pending_info),
                "restart_pending_fp": (
                    str(restart_pending_info.get("py_fingerprint") or "")
                    if restart_pending_info
                    else ""
                ),
            },
            headers=cors_headers,
        )

    app.router.routes.insert(0, Route("/health", health, methods=["GET"]))

    if admin_app is not None:
        admin_app.router.routes.extend(build_admin_routes(
            config,
            projects_file,
            job_manager=job_manager,
            loop_lag_probe=loop_lag_probe,
            extra_channels=extra_channels,
            on_local_write=projects.notify_local_write,
            event_bus=shared_event_bus,
            agent_dispatcher=agent_dispatcher,
            v3_runtime=v3_runtime,
        ))

    # 诊断用：/token 失败时把响应体记下来。
    # 为什么需要它：uvicorn 的访问日志只记状态码，401 到底是
    # "Client secret is required" 还是 "Invalid client_secret" 还是 PKCE 问题，
    # 从访问日志里完全看不出来，只能靠猜——这个客户端侧（Google）错误又是
    # 用户点一次才复现一次，猜错就要再让用户点一遍。
    # 只记 4xx/5xx 且有上限，不会把正常流量写进日志。
    app.add_middleware(TokenErrorLogger, log_path=config.data_dir / "token_errors.log")
    # 诊断用：记录 /mcp 请求头 Mcp-Session-Id 与是否命中内存会话表，
    # 用于区分新会话、已知会话与重启/超时后失效的旧会话；同时按 HTTP Method 分轨采集遥测。
    for target in (app, admin_app) if admin_app is not None else (app,):
        target.add_middleware(
            McpSessionLogger,
            session_manager=mcp.session_manager,
            log_path=config.data_dir / "mcp_sessions.log",
            v3_runtime=v3_runtime,
        )

    orig_lifespan = app.router.lifespan_context
    app_ref_holder[0] = app

    @asynccontextmanager
    async def _v3_lifespan(target_app: Starlette):
        nonlocal initial_state_db
        state_db: StateDB | None = initial_state_db if owns_state_db else shared_state_db
        telemetry_buffer: TelemetryBuffer | None = (
            None if owns_telemetry_buffer else shared_telemetry_buffer
        )
        index_daemon: Any = None if owns_index_daemon else shared_index_daemon
        symbol_index: Any = None if owns_symbol_index else shared_symbol_index
        registered_local_invalidator = False
        try:
            if owns_state_db:
                if state_db is None or getattr(state_db, "_closed", False):
                    state_db = StateDB(data_dir=config.data_dir)
                    initial_state_db = state_db
                    db_finalizer_holder[0] = weakref.finalize(
                        target_app, _close_db_safely, state_db
                    )
                if owns_oauth_store and isinstance(store, _LazyOAuthRepo):
                    store.bind_db(state_db)
                elif owns_oauth_store and isinstance(store, OAuthRepo):
                    store._db = state_db
                    store._warm_access_cache()
            if owns_index_daemon:
                index_daemon = IndexDaemon()
            if owns_symbol_index:
                symbol_index = SymbolIndex()
            if index_daemon is not None and symbol_index is not None and (owns_index_daemon or owns_symbol_index):
                index_daemon.register_symbol_invalidator(symbol_index.invalidate)
                registered_local_invalidator = True
            _bind_symbol_runtime(state_db, index_daemon, symbol_index)
            if owns_telemetry_buffer and state_db is not None:
                telemetry_buffer = TelemetryBuffer(state_db)
            v3_runtime["state_db"] = state_db
            v3_runtime["telemetry_buffer"] = telemetry_buffer
            if isinstance(loop_lag_probe, LoopLagProbe):
                loop_lag_probe.stage1 = getattr(telemetry_buffer, "stage1", None)
            v3_runtime["index_daemon"] = index_daemon
            v3_runtime["symbol_index"] = symbol_index
            if state_db is not None:
                job_manager.attach_state_db(state_db)
            else:
                job_manager.mark_orphaned_on_startup()
            agent_dispatcher.attach_state_db(state_db)
            target_app.state.state_db = state_db
            target_app.state.telemetry_buffer = telemetry_buffer
            target_app.state.index_daemon = index_daemon
            target_app.state.symbol_index = symbol_index
            if owns_telemetry_buffer and telemetry_buffer is not None:
                telemetry_buffer.start()
            if owns_loop_lag_probe:
                loop_lag_probe.start()
            _cleanup_stale_restart_pending()
            # 启动 boot 指纹：便于事后对照 /health 的 pid/started_at 区分本机重启与公网中继抖动
            boot_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _schedule_rotating_log(
                config.data_dir / "mcp_sessions.log",
                (
                    f"[mcp-diag] {boot_ts} - BOOT channel={resolved_channel_id} "
                    f"pid={os.getpid()} keep_alive={UVICORN_KEEP_ALIVE_S} "
                    f"graceful_shutdown={UVICORN_GRACEFUL_SHUTDOWN_S}\n"
                ),
            )
            review_events = v3_runtime.get("review_events")
            if review_events is not None:
                try:
                    await review_events.start()
                except Exception:
                    _MCP_DIAG_LOGGER.warning("Review event recovery unavailable")
            if orig_lifespan is not None:
                async with orig_lifespan(target_app):
                    yield
            else:
                yield
        finally:
            # Drain official delivery jobs before closing the state database.
            # 嵌套 try/finally 确保任一异步收尾步骤遇 CancelledError 时，本地资源与 StateDB 仍可靠关闭。
            try:
                review_events = v3_runtime.get("review_events")
                if review_events is not None:
                    with suppress(Exception):
                        await review_events.close()
            finally:
                try:
                    if owns_loop_lag_probe:
                        with suppress(Exception):
                            await loop_lag_probe.stop()
                finally:
                    try:
                        if registered_local_invalidator and not owns_index_daemon and index_daemon is not None and symbol_index is not None:
                            with suppress(Exception):
                                index_daemon.unregister_symbol_invalidator(symbol_index.invalidate)
                        if owns_index_daemon and index_daemon is not None:
                            with suppress(Exception):
                                index_daemon.shutdown()
                            v3_runtime["index_daemon"] = None
                            target_app.state.index_daemon = None
                        if owns_symbol_index:
                            v3_runtime["symbol_index"] = None
                            target_app.state.symbol_index = None
                    finally:
                        try:
                            if owns_telemetry_buffer and telemetry_buffer is not None:
                                telemetry_buffer.stop()
                        finally:
                            try:
                                with suppress(Exception):
                                    await asyncio.to_thread(job_manager.kill_all_running)
                            finally:
                                with suppress(Exception):
                                    job_manager.close()
                                if owns_telemetry_buffer:
                                    v3_runtime["telemetry_buffer"] = None
                                if owns_state_db:
                                    if (
                                        symbol_index is not None
                                        and getattr(symbol_index, "_state_db", None) is state_db
                                        and hasattr(symbol_index, "bind_state_db")
                                    ):
                                        with suppress(Exception):
                                            symbol_index.bind_state_db(None)
                                    v3_runtime["state_db"] = None
                                    job_manager._state_db = None
                                    agent_dispatcher._state_db = None
                                    fin = db_finalizer_holder[0]
                                    db_finalizer_holder[0] = None
                                    if fin is not None:
                                        fin()
                                    elif state_db is not None:
                                        _close_db_safely(state_db)
                                    initial_state_db = None
                                shutdown_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    _schedule_rotating_log(
                        config.data_dir / "mcp_sessions.log",
                        f"[mcp-diag] {shutdown_ts} - SHUTDOWN channel={resolved_channel_id} pid={os.getpid()}\n",
                    )
                    # 仅等待本轮前置日志落盘，不关闭全局写入池（避免多 TestClient/双通道复启报错）
                    await asyncio.to_thread(flush_diag_logs, 2.0)

    app.router.lifespan_context = _v3_lifespan
    if owns_state_db and initial_state_db is not None:
        db_finalizer_holder[0] = weakref.finalize(
            app, _close_db_safely, initial_state_db
        )

    app.state.mcp = mcp
    app.state.projects_path = projects_file
    app.state.job_manager = job_manager
    app.state.agent_dispatcher = agent_dispatcher
    app.state.loop_lag_probe = loop_lag_probe
    app.state.state_db = initial_state_db
    app.state.telemetry_buffer = shared_telemetry_buffer
    app.state.index_daemon = shared_index_daemon
    app.state.symbol_index = shared_symbol_index
    app.state.oauth_store = store
    app.state.channel_id = resolved_channel_id
    app.state.web_fs_access = web_fs_access
    app.state.v3_runtime = v3_runtime
    return app
