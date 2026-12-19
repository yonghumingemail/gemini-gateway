# === FILE: jobs.py ===
"""后台作业管理器：StateDB 唯一事实源、事件驱动管道采集、三条件联合唤醒、流式诊断与终态钩子。"""
from __future__ import annotations

import asyncio
import difflib
import json
import logging
import os
import queue
import re
import secrets
import shutil
import subprocess
import threading
import time
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator, TextIO

from exec_runner import (
    _AUDIT_ROTATE_BYTES,
    _MAX_LOG_BYTES,
    align_tail_offset,
    build_direct_or_shell_argv,
    build_exec_env,
    decode_and_normalize_log,
    strip_ansi,
    trim_utf8_boundary,
    write_exec_audit,
)
from process_monitor import ProcessHealthMonitor
from redact import redact_secrets
from verify_runner import StreamingDiagnosticCollector
from win_job import (
    close_job_handle,
    query_job_accounting,
    spawn_in_job_object,
    terminate_job_only,
    terminate_process_tree,
)
from win_platform import atomic_write_text

_MONITOR_LOGGER = logging.getLogger("gateway.monitor")

_TERMINAL_STATES = {"completed", "timeout", "killed", "failed", "orphaned"}
_MAX_CHANNEL_CONCURRENT = 8
_MAX_GLOBAL_CONCURRENT = 10
_RESERVED_SYNC_SLOTS = 2
_MAX_WAITERS_PER_JOB = 2
_MAX_RETAINED_FINISHED = 50
_MAX_RETENTION_SECONDS = 24 * 3600
_MAX_CHANNEL_JOBS_BYTES = 200 * 1024 * 1024
_IDLE_WARNING_SECONDS = 120.0
_PRUNE_INTERVAL_SECONDS = 60.0

# 三条件唤醒与内存热区常量（暴露为模块级常量以便单元测试按需加速/覆盖）
_IMMEDIATE_CHUNK_BYTES = 8192
_QUIET_WAKE_SECONDS = 1.5
_HOT_BUFFER_MAX_BYTES = 256 * 1024
_PIPE_READ_CHUNK_BYTES = 16384
_PIPE_DRAIN_TIMEOUT_S = 2.0
_MAX_STREAMING_SUMMARIES = 50
_WATCHDOG_POLL_INTERVAL_S = 5.0
_PENDING_TERMINAL_FILENAME = "pending_terminal.json"
_PENDING_TERMINAL_SCHEMA_VERSION = 1
_MAX_PENDING_TERMINAL_SYNC = 200

_GLOBAL_LOCK = threading.Lock()
_GLOBAL_RUNNING = 0
# 跨通道同项目写独占表：normcase(realpath(project_root)) -> active job_id，在 _GLOBAL_LOCK 下维护
_PROJECT_WRITE_RUNNING: dict[str, str] = {}
# 项目写槽位阶段：normcase(realpath(project_root)) -> "running" | "verifying"
_PROJECT_WRITE_STATE: dict[str, str] = {}


def _normalize_project_key(project_root: Path | str) -> str:
    return os.path.normcase(os.path.realpath(str(project_root)))


def get_project_write_running(project_root: Path | str) -> str | None:
    """查询指定项目当前是否有独占写任务的活跃 job_id（线程安全）。"""
    key = _normalize_project_key(project_root)
    with _GLOBAL_LOCK:
        return _PROJECT_WRITE_RUNNING.get(key)


@dataclass
class _Waiter:
    loop: asyncio.AbstractEventLoop
    event: asyncio.Event
    target_size: int
    offset: int = 0
    evicted: bool = False

    def notify(self) -> None:
        try:
            self.loop.call_soon_threadsafe(self.event.set)
        except RuntimeError:
            pass


@dataclass
class _LiveJob:
    job_id: str
    meta: dict[str, Any]
    meta_path: Path
    log_path: Path
    proc: Any = None
    job_handle: int | None = None
    kill_requested: bool = False
    timed_out: bool = False
    fail_fast_reason: str | None = None
    last_size: int = 0
    last_output_mono: float = field(default_factory=time.monotonic)
    start_mono: float = field(default_factory=time.monotonic)
    waiters: list[_Waiter] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    done_event: threading.Event = field(default_factory=threading.Event)
    # 内存热区字节分块双端队列（O(1) 追加与头部淘汰），命中时零读盘切片
    hot_buf: deque[bytes] = field(default_factory=deque)
    hot_buf_bytes: int = 0
    hot_buf_start: int = 0
    # 单遍流式诊断与 errors_first 收集器，消除终态 read_log_text 二次读盘
    collector: StreamingDiagnosticCollector | None = None
    max_output_chars: int | None = None
    stream_monitor: Any = None
    health_monitor: ProcessHealthMonitor | None = None
    watchdog_interval_s: float = _WATCHDOG_POLL_INTERVAL_S
    on_terminal: list[Callable[[dict[str, Any]], Any]] = field(default_factory=list)
    project_write_key: str | None = None
    has_verify_hook: bool = False
    job_object_degraded: bool = False
    job_bind_error: str | None = None
    kill_confirmed: bool | None = None
    pipe_drain_timed_out: bool = False


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _read_job_json(path: Path) -> dict[str, Any] | None:
    with suppress(json.JSONDecodeError, OSError):
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    return None


def _log_bytes(path: Path) -> int:
    with suppress(OSError):
        return path.stat().st_size if path.is_file() else 0
    return 0


def _snapshot_collector(live: _LiveJob) -> dict[str, Any]:
    options = {"max_chars": live.max_output_chars} if live.max_output_chars is not None else {}
    return live.collector.snapshot(**options)


def _close_process(proc: Any) -> None:
    close = getattr(proc, "close", None)
    if callable(close):
        with suppress(Exception):
            close()


_LOG_REDACT_CONTEXT_BYTES = 8192
_REDACTED_MARKER_RE = re.compile(r"\[REDACTED(?:_PRIVATE_KEY)?\]")
_PEM_END_MARKER_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")


def _decode_and_normalize_log_raw(raw: bytes, *, is_stream_start: bool = False) -> str:
    """与 decode_and_normalize_log 等价的解码与归一化，但不执行凭据脱敏。"""
    if not raw:
        return ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("gb18030", errors="replace")

    if is_stream_start and text.startswith("\ufeff"):
        text = text.lstrip("\ufeff")

    text = text.replace("\r\n", "\n")
    if "\r" in text:
        text = "\n".join(line.rstrip("\r").rsplit("\r", 1)[-1] for line in text.split("\n"))
    return strip_ansi(text)


def _extract_redacted_slice_fallback(orig: str, redacted: str, t_start: int, t_end: int) -> str:
    """极端歧义场景的 SequenceMatcher 精确回退对齐。"""
    out_parts: list[str] = []
    matcher = difflib.SequenceMatcher(None, orig, redacted, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            ov_a = max(i1, t_start)
            ov_b = min(i2, t_end)
            if ov_b > ov_a:
                out_parts.append(orig[ov_a:ov_b])
        elif t_start <= i1 < t_end:
            out_parts.append(redacted[j1:j2])
    return "".join(out_parts)


def _extract_redacted_slice(orig: str, redacted: str, t_start: int, t_end: int) -> str:
    """将完整上下文的脱敏结果精确映射切回原始目标区间 [t_start, t_end)。"""
    if redacted == orig:
        return orig[t_start:t_end]
    out_parts: list[str] = []
    i = 0
    j = 0
    n_orig = len(orig)
    n_red = len(redacted)
    matches = list(_REDACTED_MARKER_RE.finditer(redacted))

    def _emit_identical(o_start: int, length: int) -> None:
        if length <= 0:
            return
        ov_a = max(o_start, t_start)
        ov_b = min(o_start + length, t_end)
        if ov_b > ov_a:
            out_parts.append(orig[ov_a:ov_b])

    for idx, match in enumerate(matches):
        m_start, m_end = match.start(), match.end()
        marker = match.group(0)
        pre_len = m_start - j
        if pre_len > 0:
            if orig[i : i + pre_len] != redacted[j:m_start]:
                return _extract_redacted_slice_fallback(orig, redacted, t_start, t_end)
            _emit_identical(i, pre_len)
            i += pre_len
            j = m_start

        next_m_start = matches[idx + 1].start() if idx + 1 < len(matches) else n_red
        anchor = redacted[m_end:next_m_start]
        if orig.startswith(marker, i) and (
            not anchor or orig.startswith(anchor[:64], i + len(marker))
        ):
            _emit_identical(i, len(marker))
            i += len(marker)
            j = m_end
            continue

        if not anchor:
            i_after = n_orig
        elif marker == "[REDACTED_PRIVATE_KEY]" and orig.startswith("-----BEGIN ", i):
            end_m = _PEM_END_MARKER_RE.search(orig, i)
            if end_m is not None and orig.startswith(anchor[:64], end_m.end()):
                i_after = end_m.end()
            else:
                i_after = orig.find(anchor, i)
                if i_after == -1:
                    i_after = orig.find(anchor[:64], i)
        else:
            probe = anchor if len(anchor) <= 128 else anchor[:128]
            i_after = orig.find(probe, i)
            if i_after == -1:
                return _extract_redacted_slice_fallback(orig, redacted, t_start, t_end)

        if i_after < i:
            return _extract_redacted_slice_fallback(orig, redacted, t_start, t_end)

        if t_start <= i < t_end:
            out_parts.append(marker)
        i = i_after
        j = m_end

    rem_len = n_red - j
    if rem_len != n_orig - i or orig[i:] != redacted[j:]:
        return _extract_redacted_slice_fallback(orig, redacted, t_start, t_end)
    _emit_identical(i, rem_len)
    return "".join(out_parts)


def redact_text_slice_with_context(prefix_text: str, target_text: str, suffix_text: str) -> str:
    """在前后上下文中脱敏并精确切回 target_text 对应片段，消除跨页敏感串泄漏。"""
    if not target_text:
        return ""
    if not prefix_text and not suffix_text:
        return redact_secrets(target_text)
    combined = prefix_text + target_text + suffix_text
    redacted = redact_secrets(combined)
    t_start = len(prefix_text)
    t_end = t_start + len(target_text)
    if redacted == combined:
        return target_text
    return _extract_redacted_slice(combined, redacted, t_start, t_end)


def redact_log_slice_with_context(
    raw_slice: bytes,
    *,
    prefix_bytes: bytes = b"",
    suffix_bytes: bytes = b"",
    is_stream_start: bool = False,
    prefix_is_stream_start: bool = False,
) -> str:
    """对已对齐的日志字节切片结合前后重叠窗口完成解码、归一化与跨界脱敏。"""
    if not raw_slice:
        return ""
    if not prefix_bytes and not suffix_bytes:
        return decode_and_normalize_log(raw_slice, is_stream_start=is_stream_start)

    clean_prefix = prefix_bytes
    if clean_prefix and not prefix_is_stream_start:
        skip = align_tail_offset(clean_prefix)
        clean_prefix = clean_prefix[skip:]
    clean_suffix = suffix_bytes
    if clean_suffix:
        clean_suffix, _ = trim_utf8_boundary(clean_suffix)

    prefix_text = _decode_and_normalize_log_raw(clean_prefix, is_stream_start=prefix_is_stream_start)
    target_text = _decode_and_normalize_log_raw(raw_slice, is_stream_start=is_stream_start)
    suffix_text = _decode_and_normalize_log_raw(clean_suffix, is_stream_start=False)
    return redact_text_slice_with_context(prefix_text, target_text, suffix_text)


def read_redacted_log_slice(
    log_path: Path,
    start: int,
    length: int,
    *,
    total_bytes: int | None = None,
    context_bytes: int = _LOG_REDACT_CONTEXT_BYTES,
    align_utf8: bool = False,
    terminal: bool = False,
) -> tuple[str, int, int, int]:
    """从日志文件读取 [start, start+length) 并结合前后重叠窗口脱敏，保持原始字节游标不变。

    返回 (redacted_text, aligned_start, stop, total_bytes)。
    终态切片读到物理文件末尾时，游标跳过末尾不可补齐的 UTF-8 残字节，但不展示它们。
    """
    if not log_path.is_file():
        return "", 0, 0, 0
    total = total_bytes if total_bytes is not None else log_path.stat().st_size
    req_start = max(0, min(int(start), total))
    req_len = max(0, min(int(length), total - req_start))
    if req_len <= 0:
        return "", req_start, req_start, total

    ctx = max(0, int(context_bytes))
    ctx_start = max(0, req_start - ctx)
    target_end = min(total, req_start + req_len)
    ctx_end = min(total, target_end + ctx)
    with open(log_path, "rb") as stream:
        stream.seek(ctx_start)
        window = stream.read(ctx_end - ctx_start)

    rel_target_start = req_start - ctx_start
    rel_target_end = min(len(window), rel_target_start + req_len)
    raw_target = window[rel_target_start:rel_target_end]

    read_end = req_start + len(raw_target)
    aligned_start = req_start
    if align_utf8 and raw_target:
        if aligned_start > 0:
            skip = align_tail_offset(raw_target)
            aligned_start += skip
            rel_target_start += skip
            raw_target = raw_target[skip:]
        raw_target, used_len = trim_utf8_boundary(raw_target)
        rel_target_end = rel_target_start + used_len

    stop = total if terminal and read_end == total else aligned_start + len(raw_target)
    if not raw_target:
        return "", aligned_start, stop, total

    prefix_bytes = window[:rel_target_start]
    suffix_bytes = window[rel_target_end:]
    text = redact_log_slice_with_context(
        raw_target,
        prefix_bytes=prefix_bytes,
        suffix_bytes=suffix_bytes,
        is_stream_start=(aligned_start == 0),
        prefix_is_stream_start=(ctx_start == 0),
    )
    return text, aligned_start, stop, total


def _format_output_from_bytes(
    meta: dict[str, Any],
    raw_slice: bytes,
    total_bytes: int,
    actual_offset: int,
    req_tail: int,
    capped_max_chars: int,
    *,
    prefix_bytes: bytes = b"",
    suffix_bytes: bytes = b"",
    prefix_is_stream_start: bool = False,
) -> dict[str, Any]:
    """根据已取得的字节切片执行 UTF-8 边界裁剪、跨界上下文脱敏归一化与响应拼装。"""
    if req_tail > 0 and actual_offset > 0 and raw_slice:
        skip = align_tail_offset(raw_slice)
        if skip > 0:
            prefix_bytes = (prefix_bytes + raw_slice[:skip])[-_LOG_REDACT_CONTEXT_BYTES:]
            if len(prefix_bytes) >= _LOG_REDACT_CONTEXT_BYTES and actual_offset > _LOG_REDACT_CONTEXT_BYTES:
                prefix_is_stream_start = False
            actual_offset += skip
            raw_slice = raw_slice[skip:]

    valid_bytes, used_len = trim_utf8_boundary(raw_slice)
    if used_len < len(raw_slice):
        suffix_bytes = (raw_slice[used_len:] + suffix_bytes)[:_LOG_REDACT_CONTEXT_BYTES]
    next_offset = actual_offset + used_len

    text = redact_log_slice_with_context(
        valid_bytes,
        prefix_bytes=prefix_bytes,
        suffix_bytes=suffix_bytes,
        is_stream_start=(actual_offset == 0),
        prefix_is_stream_start=prefix_is_stream_start,
    )
    output_truncated = False
    if len(text) > capped_max_chars:
        output_truncated = True
        # 脱敏占位符可能比原文更长导致字符数超限；以比例插值作首轮探测点，
        # 完整精确二分使 next_offset 与实际返回文本严格对齐（仅在精确命中上限时提前退出）
        total_vlen = len(valid_bytes)
        lo, hi = 0, total_vlen
        best_len = 0
        best_text = ""
        est = max(1, min(total_vlen, int(total_vlen * (capped_max_chars / max(1, len(text))) * 0.98)))
        first_probe = True
        while lo <= hi:
            if first_probe:
                probe = max(lo, min(hi, est))
                first_probe = False
            else:
                probe = (lo + hi) // 2
            if probe <= 0:
                lo = 1
                continue
            sub_bytes, sub_used = trim_utf8_boundary(valid_bytes[:probe])
            if sub_used == 0:
                lo = probe + 1
                continue
            sub_suffix = (valid_bytes[sub_used:] + suffix_bytes)[:_LOG_REDACT_CONTEXT_BYTES]
            sub_text = redact_log_slice_with_context(
                sub_bytes,
                prefix_bytes=prefix_bytes,
                suffix_bytes=sub_suffix,
                is_stream_start=(actual_offset == 0),
                prefix_is_stream_start=prefix_is_stream_start,
            )
            sub_len = len(sub_text)
            if sub_len <= capped_max_chars:
                best_len = sub_used
                best_text = sub_text
                lo = probe + 1
                if sub_len == capped_max_chars:
                    break
            else:
                hi = probe - 1
        if best_len > 0:
            text = best_text
            next_offset = actual_offset + best_len
        else:
            text = text[:capped_max_chars]

    state = str(meta.get("state") or "failed")
    exit_code = meta.get("exit_code") if state == "completed" else None
    idle_s = float(meta.get("idle_seconds") or 0.0)
    eof = (state in _TERMINAL_STATES) and (next_offset >= total_bytes)

    res: dict[str, Any] = {
        "ok": True,
        "job_id": meta["job_id"],
        "kind": meta.get("kind"),
        "state": state,
        "exit_code": exit_code,
        "duration_ms": int(meta.get("duration_ms") or 0),
        "idle_seconds": idle_s,
        "offset": actual_offset,
        "next_offset": next_offset,
        "total_bytes": total_bytes,
        "eof": eof,
        "output": text,
    }
    if output_truncated:
        res["output_truncated"] = True
    if state == "running" and idle_s >= _IDLE_WARNING_SECONDS:
        res["idle_warning"] = True
    if meta.get("tree_kill_confirmed") is not None:
        res["tree_kill_confirmed"] = meta["tree_kill_confirmed"]
    if meta.get("log_truncated"):
        res["log_truncated"] = True
    return res


class JobManager:
    """按 data_dir 物理隔离的作业生命周期与事件驱动长轮询管理器。"""

    def __init__(
        self,
        data_dir: Path,
        state_db: Any = None,
        channel_id: str = "default",
        event_bus: Any = None,
        mark_orphaned: bool = True,
        auto_kill_getter: Callable[[], bool] | None = None,
        max_channel_concurrent: int | None = None,
        max_global_concurrent: int | None = None,
    ) -> None:
        self.data_dir = Path(os.path.realpath(data_dir))
        self.jobs_dir = self.data_dir / "jobs"
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self._state_db = state_db
        self._channel_id = str(channel_id or "default")
        self._lock = threading.Lock()
        self._live: dict[str, _LiveJob] = {}
        self._pending_terminal_sync: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._channel_running: int = 0
        self._max_channel_concurrent: int | None = (
            max(1, int(max_channel_concurrent)) if max_channel_concurrent is not None else None
        )
        self._max_global_concurrent: int | None = (
            max(1, int(max_global_concurrent)) if max_global_concurrent is not None else None
        )
        self.orphaned_on_boot_count: int = 0
        self._prune_lock = threading.Lock()
        self._last_prune_mono: float | None = None
        self._auto_kill_getter: Callable[[], bool] | None = auto_kill_getter

        # 受锁常驻审计文件句柄（仅在无 StateDB.record_audit 时启用，并在空闲/close 时自动释放防 WinError 32）
        self._audit_lock = threading.Lock()
        self._audit_path = self.data_dir / "exec_audit.log"
        self._audit_fp: TextIO | None = None

        # 终态流式诊断摘要缓存（Bounded LRU，供 verify_runner 终态直接消费零二次读盘）
        self._summary_lock = threading.Lock()
        self._streaming_summaries: OrderedDict[str, dict[str, Any]] = OrderedDict()

        # 终态钩子、排空栅栏与 SSE 事件总线
        self._hooks_lock = threading.Lock()
        self._hooks_idle_cond = threading.Condition(self._hooks_lock)
        self._closing: bool = False
        self._active_hooks: int = 0
        self._event_bus: Any = event_bus

        if mark_orphaned:
            self._mark_orphaned_on_startup()

    @property
    def is_closing(self) -> bool:
        return self._closing

    def drain_terminal_hooks(self, timeout_s: float = 5.0) -> bool:
        """优雅停机排空栅栏：置 _closing=True 短路新耗时 verify，等待在途终态回调归零。"""
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        with self._hooks_idle_cond:
            self._closing = True
            while self._active_hooks > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._hooks_idle_cond.wait(timeout=remaining)
            return True

    def set_event_bus(self, event_bus: Any) -> None:
        self._event_bus = event_bus

    def _is_auto_kill_enabled(self) -> bool:
        getter = self._auto_kill_getter
        if getter is None:
            return False
        try:
            return bool(getter())
        except Exception:
            return False

    def _emit_monitor_events(self, live: _LiveJob, events: list[dict[str, Any]]) -> None:
        """将异常检测/自愈事件写入全局结构化日志并推送 SSE 事件。"""
        if not events:
            return
        with live.lock:
            pid = live.meta.get("pid")
            kind = str(live.meta.get("kind") or "")
            cmd = str(live.meta.get("command") or "")[:120]
            proj = str(live.meta.get("project_root") or "")
        for ev in events:
            action = str(ev.get("action") or "detected")
            anom_type = str(ev.get("anomaly_type") or "")
            severity = str(ev.get("severity") or ("info" if action == "recovered" else "warning"))
            detail = str(ev.get("detail") or "")
            event_name = "job_anomaly_recovered" if action == "recovered" else "job_anomaly_detected"
            fields = {"job_id": live.job_id, "anomaly_type": anom_type, "severity": severity}
            log_extra = dict(fields, event=event_name, pid=pid, project=Path(proj).name if proj else "",
                             _gw_channel=self._channel_id)
            msg = f"[{live.job_id}] ({kind}, pid={pid}) {detail} | cmd={cmd}"
            if action == "recovered":
                _MONITOR_LOGGER.info(msg, extra=log_extra)
            elif severity == "critical":
                _MONITOR_LOGGER.error(msg, extra=log_extra)
            else:
                _MONITOR_LOGGER.warning(msg, extra=log_extra)
            self._publish_bus_event("job_anomaly", dict(fields, channel=self._channel_id, action=action, detail=detail))

    def attach_state_db(self, state_db: Any) -> None:
        """单通道延迟挂载 StateDB 时同步回写启动残留孤儿作业。"""
        self._state_db = state_db
        if state_db is not None:
            self._mark_orphaned_on_startup()

    def mark_orphaned_on_startup(self) -> int:
        return self._mark_orphaned_on_startup()

    def register_job_terminal_hook(
        self, job_id: str, callback: Callable[[dict[str, Any]], Any]
    ) -> bool:
        """为指定作业挂载一次性终态回调；若作业已进入终态则立即执行。"""
        with self._lock:
            live = self._live.get(job_id)
        if live is not None:
            with live.lock:
                if live.meta.get("state") not in _TERMINAL_STATES:
                    live.on_terminal.append(callback)
                    return True
                meta = dict(live.meta)
        else:
            meta, _, _ = self._load_meta(job_id)
            if meta is None or meta.get("state") not in _TERMINAL_STATES:
                return False
        try:
            callback(meta)
        except Exception as exc:
            _MONITOR_LOGGER.warning("终态回调执行异常 [%s]: %s", job_id, exc)
        return True

    def get_streaming_summary(
        self,
        job_id: str,
        *,
        max_chars: int | None = None,
    ) -> dict[str, Any] | None:
        """返回作业在采集期间单遍生成的流式 errors_first 与 diagnostics 摘要（无则返回 None）。"""
        clean_id = (job_id or "").strip()
        if not clean_id:
            return None
        eff_max = max(500, int(max_chars)) if (max_chars is not None and int(max_chars) > 0) else None
        with self._lock:
            live = self._live.get(clean_id)
        if live is not None and live.collector is not None and eff_max is not None:
            return live.collector.snapshot(max_chars=eff_max)
        with self._summary_lock:
            snap = self._streaming_summaries.get(clean_id)
            if snap is not None:
                out = dict(snap)
                if eff_max is not None and isinstance(out.get("output"), str) and len(out["output"]) > eff_max:
                    from verify_runner import _trim_output

                    trimmed, extra_trunc = _trim_output(out["output"], max_chars=eff_max)
                    out["output"] = trimmed
                    out["truncated"] = bool(out.get("truncated", False) or extra_trunc)
                return out
        if live is not None and live.collector is not None:
            return _snapshot_collector(live)
        return None

    def _store_streaming_summary(self, job_id: str, summary: dict[str, Any]) -> None:
        with self._summary_lock:
            self._streaming_summaries[job_id] = summary
            self._streaming_summaries.move_to_end(job_id)
            while len(self._streaming_summaries) > _MAX_STREAMING_SUMMARIES:
                self._streaming_summaries.popitem(last=False)

    def _publish_bus_event(self, event_type: str, payload: dict[str, Any]) -> None:
        bus = self._event_bus
        if bus is None:
            return
        pub = getattr(bus, "publish", None)
        if callable(pub):
            try:
                pub("core", event_type, payload)
            except Exception:
                pass

    @contextmanager
    def _terminal_phase(
        self,
        meta_snapshot: dict[str, Any] | None,
        per_job_hooks: list[Callable[[dict[str, Any]], Any]] | None = None,
    ):
        """先登记终态活动，再释放并发槽；不持锁执行原回调和 SSE 推送。"""
        with self._hooks_idle_cond:
            self._active_hooks += 1
        try:
            yield
            if meta_snapshot is None:
                return
            meta_snapshot = dict(meta_snapshot)
            for cb in per_job_hooks or ():
                try:
                    cb(meta_snapshot)
                except Exception as exc:
                    _MONITOR_LOGGER.warning("终态钩子执行异常 [%s]: %s", meta_snapshot.get("job_id"), exc)
            self._publish_bus_event("job_terminal", {
                "channel": self._channel_id, "duration_ms": meta_snapshot.get("duration_ms", 0),
                **{key: meta_snapshot.get(key) for key in ("job_id", "kind", "state", "exit_code")},
            })
        finally:
            with self._hooks_idle_cond:
                if self._active_hooks > 0:
                    self._active_hooks -= 1
                if self._active_hooks == 0:
                    self._hooks_idle_cond.notify_all()

    def _close_audit_fp(self) -> None:
        with self._audit_lock:
            fp = self._audit_fp
            self._audit_fp = None
            if fp is not None:
                try:
                    fp.flush()
                    fp.close()
                except OSError:
                    pass

    def close(self) -> None:
        """关闭常驻审计句柄，供网关停机或测试清理调用。"""
        self._close_audit_fp()

    def __del__(self) -> None:
        try:
            self._close_audit_fp()
        except Exception:
            pass

    def _write_audit(self, record: dict[str, Any]) -> None:
        """记录执行审计：StateDB 存在且支持 record_audit 时直写入库，否则使用受锁常驻句柄避免频繁 open/close。"""
        safe_rec = dict(record)
        if "command" in safe_rec and isinstance(safe_rec["command"], str):
            safe_rec["command"] = redact_secrets(safe_rec["command"])
        safe_rec.setdefault("ts", datetime.now().isoformat(timespec="milliseconds"))

        db = self._state_db
        if db is not None and hasattr(db, "record_audit"):
            try:
                db.record_audit(
                    "exec",
                    str(safe_rec.get("event") or "exec"),
                    channel_id=self._channel_id,
                    source_ip=str(safe_rec.get("source_ip") or ""),
                    detail=safe_rec,
                    wait=False,
                )
                return
            except Exception:
                pass

        try:
            line = json.dumps(safe_rec, ensure_ascii=False) + "\n"
            with self._audit_lock:
                self._audit_path.parent.mkdir(parents=True, exist_ok=True)
                if self._audit_fp is not None:
                    try:
                        if self._audit_fp.tell() >= _AUDIT_ROTATE_BYTES:
                            self._audit_fp.flush()
                            self._audit_fp.close()
                            self._audit_fp = None
                            try:
                                os.replace(self._audit_path, self._audit_path.with_suffix(".log.1"))
                            except OSError:
                                pass
                    except OSError:
                        try:
                            self._audit_fp.close()
                        except OSError:
                            pass
                        self._audit_fp = None
                if self._audit_fp is None:
                    if (
                        self._audit_path.is_file()
                        and self._audit_path.stat().st_size >= _AUDIT_ROTATE_BYTES
                    ):
                        try:
                            os.replace(self._audit_path, self._audit_path.with_suffix(".log.1"))
                        except OSError:
                            pass
                    self._audit_fp = open(self._audit_path, "a", encoding="utf-8")
                self._audit_fp.write(line)
                self._audit_fp.flush()
        except OSError:
            write_exec_audit(self.data_dir, record)

    def _mark_orphaned_on_startup(self) -> int:
        """网关启动时清理本通道残留 running 作业：先对账待补写终态，再同步标记 orphaned。"""
        now_ts = time.time()
        db_orphaned = 0
        fs_orphaned = 0
        db = self._state_db
        unresolved_pending: set[str] = set()
        reconcile_incomplete = False
        if db is not None:
            self._reconcile_all_pending_terminals()
            unresolved_pending = set(getattr(self, "_unresolved_pending_on_startup", set()))
            reconcile_incomplete = bool(getattr(self, "_reconcile_incomplete_on_startup", False))
        if reconcile_incomplete:
            # 枚举待补写目录失败时无法确认未知集合，保守跳过孤儿覆盖以保护真终态
            return 0
        if db is not None and hasattr(db, "mark_orphaned_jobs"):
            try:
                if unresolved_pending:
                    try:
                        res = db.mark_orphaned_jobs(
                            self._channel_id,
                            finished_at=now_ts,
                            exclude_job_ids=sorted(unresolved_pending),
                        )
                    except TypeError:
                        # 旧式 stub 不支持排除未决终态时跳过批量 DB 覆盖，防止真终态被 orphaned 吞掉
                        res = 0
                else:
                    res = db.mark_orphaned_jobs(self._channel_id, finished_at=now_ts)
                if isinstance(res, int) and res > 0:
                    db_orphaned = res
            except Exception:
                pass

        orphan = dict(event="orphaned", state="orphaned", kill_reason="gateway_restart", error_code="ORPHANED_ON_STARTUP")
        try:
            dir_entries = list(self.jobs_dir.iterdir())
        except OSError:
            dir_entries = []
        if dir_entries:
            with self._lock:
                live_ids = set(self._live)
            for entry in dir_entries:
                if entry.name in live_ids or entry.name in unresolved_pending:
                    continue
                meta_path, log_file = entry / "meta.json", entry / "output.log"
                meta = _read_job_json(meta_path)
                if not meta or meta.get("state") != "running":
                    continue
                jid = str(meta.get("job_id") or entry.name)
                db_row = None
                db_checked = False
                if db is not None and hasattr(db, "get_job"):
                    try:
                        db_row = db.get_job(jid, self._channel_id)
                        db_checked = True
                    except Exception:
                        # A failed lookup is not evidence that the stale disk row is an orphan.
                        continue
                db_state = (
                    str(db_row.get("state") or db_row.get("status") or "")
                    if isinstance(db_row, dict)
                    else ""
                )
                # StateDB 模式下若 DB 已有非 orphaned 终态，绝不用陈旧 running meta.json 覆盖 DB 或篡改磁盘终态
                if db is not None and db_state in _TERMINAL_STATES and db_state != "orphaned":
                    continue
                fs_orphaned += 1
                meta.update(state="orphaned", exit_code=None, finished_at=now_ts, kill_reason="gateway_restart")
                with suppress(OSError):
                    _atomic_write_json(meta_path, meta)
                # 仅在 DB 尚无记录或仍为 running（或无 mark_orphaned_jobs 能力的旧 stub）时回补 DB，避免覆盖已终态行
                should_sync_db = (
                    db is not None
                    and hasattr(db, "record_job")
                    and (
                        (db_checked and (db_row is None or db_state == "running"))
                        or (not hasattr(db, "mark_orphaned_jobs") and not hasattr(db, "get_job"))
                    )
                )
                if should_sync_db:
                    with suppress(Exception):
                        self._record_job_to_state_db(meta, log_file, wait=False)
                self._write_audit(dict(
                    orphan, job_id=jid, kind=meta.get("kind"),
                    profile=meta.get("profile"), log_bytes=_log_bytes(log_file), log_truncated=bool(meta.get("log_truncated")),
                ))
        if db_orphaned > 0 and not fs_orphaned:
            self._write_audit(dict(orphan, count=db_orphaned))
        marked = max(db_orphaned, fs_orphaned)
        if marked > 0 and self._running_count() == 0:
            self._close_audit_fp()
        if marked > self.orphaned_on_boot_count:
            self.orphaned_on_boot_count = marked
        return marked

    def _running_count(self) -> int:
        with _GLOBAL_LOCK:
            return self._channel_running

    def busy_for_update(self) -> bool:
        # 同一作业先登记终态活动再释放槽位；顺序读槽位、钩子，不嵌套两把锁。
        if self._running_count():
            return True
        with self._hooks_idle_cond:
            return self._active_hooks > 0

    def _acquire_slot(self) -> str | None:
        """向后兼容的槽位占位接口，返回错误消息或 None。"""
        err, _active = self._acquire_slot_ex()
        return err

    def _acquire_slot_ex(
        self,
        *,
        project_write_key: str | None = None,
        job_id: str = "",
        return_detail: bool = False,
        reserve_sync_slot: bool = False,
    ) -> Any:
        """在 _GLOBAL_LOCK 下原子占位（通道并发 + 全局并发 + 可选同项目写独占）。

        当 reserve_sync_slot=True（同步短命令）时，允许借用预留管理槽位（_RESERVED_SYNC_SLOTS），
        避免后台长耗时任务占满常规配额后饿死同步探活/观测命令。

        默认返回 (error_message, active_task_id_if_project_busy)；
        return_detail=True 时返回 (error_message, active_task_id, detail_dict)。
        """
        global _GLOBAL_RUNNING
        with _GLOBAL_LOCK:
            if project_write_key:
                active = _PROJECT_WRITE_RUNNING.get(project_write_key)
                if active:
                    phase = _PROJECT_WRITE_STATE.get(project_write_key, "running")
                    if phase == "verifying":
                        msg = f"该项目上一个本地 Agent 任务（{active}）正在执行终态验收，请稍后重试。"
                        detail = {"retryable": True, "retry_after_s": 5, "phase": "verifying"}
                    else:
                        msg = f"该项目已有正在执行的本地 Agent 任务（{active}），请等待完成或先终止。"
                        detail = {"retryable": False, "phase": "running"}
                    return (msg, active, detail) if return_detail else (msg, active)
            ch_limit, gl_limit = self._max_channel_concurrent, self._max_global_concurrent
            extra = _RESERVED_SYNC_SLOTS if reserve_sync_slot else 0
            eff_ch_limit = (_MAX_CHANNEL_CONCURRENT if ch_limit is None else ch_limit) + extra
            eff_gl_limit = (_MAX_GLOBAL_CONCURRENT if gl_limit is None else gl_limit) + extra
            if self._channel_running >= eff_ch_limit:
                msg = f"当前通道并发运行作业已达上限（{eff_ch_limit} 个），请先等待或终止旧作业。"
                return (msg, None, {"retryable": True}) if return_detail else (msg, None)
            if _GLOBAL_RUNNING >= eff_gl_limit:
                msg = f"全局并发运行作业已达上限（{eff_gl_limit} 个），请稍后再试。"
                return (msg, None, {"retryable": True}) if return_detail else (msg, None)
            self._channel_running += 1
            _GLOBAL_RUNNING += 1
            if project_write_key and job_id:
                _PROJECT_WRITE_RUNNING[project_write_key] = job_id
                _PROJECT_WRITE_STATE[project_write_key] = "running"
        return (None, None, {}) if return_detail else (None, None)

    def _settle_slot(self, key: str | None, job_id: str, *, verifying: bool = False, project_only: bool = False) -> int:
        """Drop capacity once; a verification hook keeps only its own project reservation."""
        global _GLOBAL_RUNNING
        with _GLOBAL_LOCK:
            if key and _PROJECT_WRITE_RUNNING.get(key) == job_id:
                if verifying:
                    _PROJECT_WRITE_STATE[key] = "verifying"
                else:
                    _PROJECT_WRITE_RUNNING.pop(key, None)
                    _PROJECT_WRITE_STATE.pop(key, None)
            if not project_only:
                if self._channel_running > 0:
                    self._channel_running -= 1
                if _GLOBAL_RUNNING > 0:
                    _GLOBAL_RUNNING -= 1
            return self._channel_running

    def _demote_slot_to_verifying(self, *, project_write_key: str | None = None, job_id: str = "") -> int:
        return self._settle_slot(project_write_key, job_id, verifying=True)

    def _release_project_verify_slot(self, *, project_write_key: str | None = None, job_id: str = "") -> None:
        self._settle_slot(project_write_key, job_id, project_only=True)

    def _release_slot(self, *, project_write_key: str | None = None, job_id: str = "") -> int:
        return self._settle_slot(project_write_key, job_id)

    def _is_path_within_jobs_dir(self, candidate: Path) -> bool:
        """严格校验候选路径规范化后位于 self.jobs_dir 之内（防路径穿越与跨通道读取）。"""
        try:
            base = os.path.normcase(os.path.realpath(str(self.jobs_dir)))
            target = os.path.normcase(os.path.realpath(str(candidate)))
            return os.path.commonpath([base, target]) == base and target != base
        except (ValueError, OSError):
            return False

    def _owns_job(self, row: dict[str, Any]) -> bool:
        return row.get("channel_id") is None or str(row["channel_id"]) == str(self._channel_id)

    @staticmethod
    def _job_fields(row: dict[str, Any]) -> dict[str, Any]:
        """Metadata fields shared by the DB reader and writer; keep NULL and empty-string rules distinct."""
        return {
            **{k: row.get(k) for k in ("pid", "exit_code", "created_at", "finished_at", "kill_reason")},
            **{k: row.get(k) or "" for k in ("kind", "command", "exec_mode")},
            "log_truncated": bool(row.get("log_truncated", False)),
        }

    def _db_row_to_meta(self, row: dict[str, Any]) -> tuple[dict[str, Any] | None, Path, Path]:
        jid = str(row.get("job_id") or "").strip()
        if not jid or "/" in jid or "\\" in jid or ".." in jid:
            return None, Path(), Path()
        jdir = self.jobs_dir / jid
        meta_path = jdir / "meta.json"
        default_log_path = jdir / "output.log"
        if not self._owns_job(row):
            return None, meta_path, default_log_path
        raw_log_path = row.get("log_path")
        log_path = Path(str(raw_log_path)) if raw_log_path else default_log_path
        if not self._is_path_within_jobs_dir(log_path):
            return None, meta_path, default_log_path
        confirmed = row.get("tree_kill_confirmed")
        meta = {
            **self._job_fields(row), "job_id": jid, "profile": row.get("profile") or None,
            **{k: row.get(k) or "" for k in ("project_root", "cwd", "source_ip", "auth_state")},
            "state": str(row.get("state") or row.get("status") or "failed"), "idle_seconds": 0.0,
            "duration_ms": int(row.get("duration_ms") or 0), "log_bytes": int(row.get("log_bytes") or 0),
            "tree_kill_confirmed": bool(confirmed) if confirmed is not None else None,
        }
        return meta, meta_path, log_path

    def _query_db_recent_jobs(self, limit: int) -> list[dict[str, Any]]:
        db = self._state_db
        if db is None or not hasattr(db, "query_recent_jobs"):
            return []
        try:
            # 统一使用关键字参数 channel_id / limit，同时兼容旧版与 Wave 2A-3 新版签名
            return list(db.query_recent_jobs(channel_id=self._channel_id, limit=limit))
        except TypeError:
            try:
                return list(db.query_recent_jobs(limit, channel_id=self._channel_id))
            except Exception:
                return []
        except Exception:
            return []

    def _prune_old_jobs(self) -> None:
        """保留最近 24h / 50 条终态作业，且单通道 jobs/ 目录不超过 200MB（非阻塞锁 + 60s 节流）。"""
        now_mono = time.monotonic()
        if self._last_prune_mono is not None and (now_mono - self._last_prune_mono) < _PRUNE_INTERVAL_SECONDS:
            return
        if not self._prune_lock.acquire(blocking=False):
            return
        try:
            now_mono = time.monotonic()
            if self._last_prune_mono is not None and (now_mono - self._last_prune_mono) < _PRUNE_INTERVAL_SECONDS:
                return
            self._last_prune_mono = now_mono
            if not self.jobs_dir.is_dir():
                return
            now = time.time()
            finished: list[tuple[float, int, Path, str]] = []
            total_bytes = 0

            with self._lock:
                live_ids = set(self._live.keys())

            # Never consult meta.json in DB mode; absent DB timestamps fall back to log/directory mtime.
            db_times = None
            if self._state_db is not None:
                db_times = {
                    str(r.get("job_id") or ""): (str(r.get("state") or r.get("status") or ""),
                                                 float(r.get("finished_at") or r.get("created_at") or 0.0))
                    for r in self._query_db_recent_jobs(limit=200)
                }
            for entry in self.jobs_dir.iterdir():
                if not entry.is_dir():
                    continue
                log_path, meta_path = entry / "output.log", entry / "meta.json"
                sz, mtime = 0, 0.0
                with suppress(OSError):
                    if log_path.is_file():
                        st = log_path.stat()
                        sz, mtime = st.st_size, st.st_mtime
                    elif db_times is not None:
                        mtime = entry.stat().st_mtime
                    if db_times is None and meta_path.is_file():
                        sz += meta_path.stat().st_size
                total_bytes += sz
                if db_times is not None:
                    state_ts = db_times.get(entry.name)
                    if entry.name in live_ids or (state_ts is not None and state_ts[0] not in _TERMINAL_STATES):
                        continue
                    ts = state_ts[1] if state_ts is not None and state_ts[1] > 0 else mtime
                else:
                    meta = _read_job_json(meta_path)
                    if not meta or meta.get("state") not in _TERMINAL_STATES:
                        continue
                    ts = float(meta.get("finished_at") or meta.get("created_at") or 0.0)
                finished.append((ts, sz, entry, entry.name))

            finished.sort(key=lambda x: x[0], reverse=True)
            kept: list[tuple[float, int, Path, str]] = []
            deleted_ids: list[str] = []
            def discard(sz: int, entry: Path, jid: str) -> None:
                nonlocal total_bytes
                with suppress(OSError):
                    shutil.rmtree(entry, ignore_errors=True)
                    total_bytes = max(0, total_bytes - sz)
                    deleted_ids.append(jid)

            for idx, (ts, sz, entry, jid) in enumerate(finished):
                if (now - ts) > _MAX_RETENTION_SECONDS or idx >= _MAX_RETAINED_FINISHED:
                    discard(sz, entry, jid)
                else:
                    kept.append((ts, sz, entry, jid))
            while total_bytes > _MAX_CHANNEL_JOBS_BYTES and len(kept) > 5:
                _, sz, entry, jid = kept.pop()
                discard(sz, entry, jid)

            if deleted_ids and self._state_db is not None and hasattr(self._state_db, "delete_jobs"):
                try:
                    self._state_db.delete_jobs(deleted_ids, self._channel_id, wait=False)
                except Exception:
                    pass
        finally:
            self._prune_lock.release()

    def _pending_terminal_path(self, job_id: str) -> Path:
        return self.jobs_dir / job_id / _PENDING_TERMINAL_FILENAME

    def _clear_pending_terminal(self, job_id: str) -> None:
        with self._lock:
            self._pending_terminal_sync.pop(job_id, None)
        pending_path = self._pending_terminal_path(job_id)
        if self._is_path_within_jobs_dir(pending_path):
            with suppress(OSError):
                pending_path.unlink(missing_ok=True)

    def _record_pending_terminal(
        self,
        meta_snapshot: dict[str, Any],
        log_path: Path,
        *,
        log_bytes: int | None = None,
    ) -> None:
        """终态写 StateDB 失败时记录带版本的待补写终态（内存缓存 + 磁盘 pending_terminal.json），不写陈旧 meta.json。"""
        job_id = str(meta_snapshot.get("job_id") or "").strip()
        if not job_id or "/" in job_id or "\\" in job_id or ".." in job_id:
            return
        if meta_snapshot.get("state") not in _TERMINAL_STATES:
            return
        size = int(log_bytes if log_bytes is not None else _log_bytes(log_path))
        meta_copy = dict(meta_snapshot)
        meta_copy["channel_id"] = self._channel_id
        meta_ver = int(meta_copy.get("meta_version") or 1)
        meta_copy["meta_version"] = meta_ver
        record = {
            "schema_version": _PENDING_TERMINAL_SCHEMA_VERSION,
            "channel_id": self._channel_id,
            "job_id": job_id,
            "meta_version": meta_ver,
            "recorded_at": time.time(),
            "log_bytes": size,
            "log_path": str(log_path),
            "meta": meta_copy,
        }
        with self._lock:
            self._pending_terminal_sync[job_id] = record
            self._pending_terminal_sync.move_to_end(job_id)
            while len(self._pending_terminal_sync) > _MAX_PENDING_TERMINAL_SYNC:
                self._pending_terminal_sync.popitem(last=False)
        pending_path = self._pending_terminal_path(job_id)
        if self._is_path_within_jobs_dir(pending_path):
            with suppress(OSError):
                pending_path.parent.mkdir(parents=True, exist_ok=True)
                _atomic_write_json(pending_path, record)
        _MONITOR_LOGGER.warning(
            "终态写入 StateDB 失败，已记录待补写终态 [%s] state=%s version=%s",
            job_id,
            meta_copy.get("state"),
            meta_ver,
        )

    def _read_pending_terminal(
        self,
        job_id: str,
        *,
        raise_on_io_error: bool = False,
    ) -> tuple[dict[str, Any], Path, int, int] | None:
        """读取并严格校验待补写终态记录（隔离 channel_id 与 jobs_dir 边界）。"""
        with self._lock:
            rec = self._pending_terminal_sync.get(job_id)
        if rec is None:
            pending_path = self._pending_terminal_path(job_id)
            if not self._is_path_within_jobs_dir(pending_path) or not pending_path.is_file():
                return None
            if raise_on_io_error:
                try:
                    raw_text = pending_path.read_text(encoding="utf-8")
                except FileNotFoundError:
                    return None
                try:
                    rec = json.loads(raw_text)
                except ValueError:
                    return None
            else:
                rec = _read_job_json(pending_path)
        if not isinstance(rec, dict):
            return None
        try:
            schema_ver = int(rec.get("schema_version") or 0)
        except (TypeError, ValueError):
            return None
        if schema_ver != _PENDING_TERMINAL_SCHEMA_VERSION:
            return None
        if str(rec.get("job_id") or "").strip() != job_id:
            return None
        if str(rec.get("channel_id") or "") != str(self._channel_id):
            return None
        meta = rec.get("meta")
        if not isinstance(meta, dict) or meta.get("state") not in _TERMINAL_STATES:
            return None
        if not self._owns_job(meta):
            return None
        default_log = self.jobs_dir / job_id / "output.log"
        raw_log = rec.get("log_path")
        log_path = Path(str(raw_log)) if raw_log else default_log
        if not self._is_path_within_jobs_dir(log_path):
            return None
        try:
            meta_ver = int(rec.get("meta_version") or meta.get("meta_version") or 1)
            size = int(rec.get("log_bytes")) if rec.get("log_bytes") is not None else _log_bytes(log_path)
        except (TypeError, ValueError):
            return None
        return dict(meta), log_path, size, meta_ver

    def _reconcile_pending_terminal_with_status(
        self,
        job_id: str,
        db_row: dict[str, Any] | None,
        *,
        raise_on_io_error: bool = False,
    ) -> tuple[dict[str, Any] | None, Path, Path, bool]:
        """在 StateDB 模式下按终态权威性对账待补写记录，并返回写回是否已获 DB 确认。"""
        pending = self._read_pending_terminal(job_id, raise_on_io_error=raise_on_io_error)
        if pending is None:
            return None, Path(), Path(), False
        p_meta, p_log, p_bytes, _p_ver = pending
        p_meta_path = self.jobs_dir / job_id / "meta.json"
        db_state = str(db_row.get("state") or db_row.get("status") or "") if isinstance(db_row, dict) else ""
        if db_state in _TERMINAL_STATES:
            self._clear_pending_terminal(job_id)
            return None, p_meta_path, p_log, True
        db = self._state_db
        if db is None or not self._record_job_to_state_db(p_meta, p_log, wait=True, log_bytes=p_bytes):
            return p_meta, p_meta_path, p_log, False
        # A competing terminal may already have won the conditional upsert.
        # Confirm the authoritative row before removing the recovery record.
        if hasattr(db, "get_job"):
            try:
                saved = db.get_job(job_id, self._channel_id)
            except Exception:
                return p_meta, p_meta_path, p_log, False
            if not isinstance(saved, dict) or (saved.get("state") or saved.get("status")) not in _TERMINAL_STATES:
                return p_meta, p_meta_path, p_log, False
            p_meta, p_meta_path, p_log = self._db_row_to_meta(saved)
        self._clear_pending_terminal(job_id)
        return p_meta, p_meta_path, p_log, True

    def _reconcile_pending_terminal(
        self,
        job_id: str,
        db_row: dict[str, Any] | None,
    ) -> tuple[dict[str, Any] | None, Path, Path]:
        """在 StateDB 模式下按终态权威性对账待补写记录：DB 尚未终态时回补 DB 并返回终态；DB 已终态则清理陈旧待补写记录。"""
        meta, meta_path, log_path, _ = self._reconcile_pending_terminal_with_status(job_id, db_row)
        return meta, meta_path, log_path

    def _reconcile_all_pending_terminals(self) -> int:
        """启动/恢复阶段批量对账本通道待补写终态，隔离损坏记录并追踪未确认/瞬时不可读作业，防止孤儿扫描覆盖真终态。"""
        self._unresolved_pending_on_startup: set[str] = set()
        self._reconcile_incomplete_on_startup: bool = False
        if self._state_db is None:
            return 0
        with self._lock:
            live_ids = set(self._live)
            candidate_ids = set(self._pending_terminal_sync.keys())
        reconciled = 0
        unresolved: set[str] = set()
        try:
            entries = list(self.jobs_dir.iterdir())
        except OSError:
            self._reconcile_incomplete_on_startup = True
            entries = []
        for entry in entries:
            try:
                if entry.is_dir() and entry.name not in live_ids:
                    if (entry / _PENDING_TERMINAL_FILENAME).is_file():
                        candidate_ids.add(entry.name)
            except OSError:
                # 单个目录/文件探测遇瞬时 I/O 错误时保守排除出孤儿扫描
                unresolved.add(entry.name)
        db = self._state_db
        for jid in candidate_ids:
            if jid in live_ids:
                continue
            try:
                row = None
                if hasattr(db, "get_job"):
                    try:
                        row = db.get_job(jid, self._channel_id)
                    except Exception:
                        # DB 查询失败时状态未知，保守保留待补写记录并排除出孤儿扫描
                        unresolved.add(jid)
                        continue
                meta, _, _, confirmed = self._reconcile_pending_terminal_with_status(
                    jid, row if isinstance(row, dict) else None, raise_on_io_error=True
                )
                if meta is not None:
                    if confirmed:
                        reconciled += 1
                    else:
                        unresolved.add(jid)
            except OSError:
                # 瞬时文件读锁/I/O 错误时保守排除出孤儿扫描，避免真终态被 orphaned 覆盖
                unresolved.add(jid)
            except Exception:
                continue
        self._unresolved_pending_on_startup = unresolved
        return reconciled

    def _load_meta(self, job_id: str) -> tuple[dict[str, Any] | None, Path, Path]:
        clean_id = (job_id or "").strip()
        if not clean_id or "/" in clean_id or "\\" in clean_id or ".." in clean_id:
            return None, Path(), Path()
        with self._lock:
            live = self._live.get(clean_id)
        if live is not None:
            with live.lock:
                return dict(live.meta), live.meta_path, live.log_path

        jdir = self.jobs_dir / clean_id
        meta_path, log_path = jdir / "meta.json", jdir / "output.log"
        db = self._state_db
        if db is not None:
            # StateDB is authoritative: never fall through to stale meta.json after a DB miss,
            # only reconcile versioned pending terminal records written on DB failure.
            row = None
            if hasattr(db, "get_job"):
                try:
                    row = db.get_job(clean_id, self._channel_id)
                except Exception:
                    # Preserve degraded reads but never treat an unavailable DB as a miss.
                    pending = self._read_pending_terminal(clean_id)
                    if pending is not None:
                        return pending[0], meta_path, pending[1]
                    return None, meta_path, log_path
            else:
                row = next((r for r in self._query_db_recent_jobs(limit=100) if r.get("job_id") == clean_id), None)
            rec_meta, rec_meta_path, rec_log_path = self._reconcile_pending_terminal(
                clean_id, row if isinstance(row, dict) else None
            )
            if rec_meta is not None:
                return rec_meta, rec_meta_path, rec_log_path
            if isinstance(row, dict):
                meta, path, log = self._db_row_to_meta(row)
                if meta is not None and self._is_path_within_jobs_dir(log):
                    return meta, path, log
        elif self._is_path_within_jobs_dir(log_path) and meta_path.is_file():
            meta = _read_job_json(meta_path)
            if meta is not None and self._owns_job(meta):
                return meta, meta_path, log_path
        return None, meta_path, log_path

    def _persist_meta(
        self,
        meta_snapshot: dict[str, Any],
        meta_path: Path,
        log_path: Path,
        *,
        wait: bool = True,
        log_bytes: int | None = None,
    ) -> None:
        """持久化作业元数据：StateDB 存在时写 StateDB(wait=True) 不写 meta.json；终态写 DB 失败时记录待补写终态；无 StateDB 时写 meta.json。"""
        if self._state_db is not None:
            if self._record_job_to_state_db(meta_snapshot, log_path, wait=wait, log_bytes=log_bytes):
                jid = str(meta_snapshot.get("job_id") or "").strip()
                if jid and meta_snapshot.get("state") in _TERMINAL_STATES:
                    self._clear_pending_terminal(jid)
                return
            if meta_snapshot.get("state") in _TERMINAL_STATES:
                self._record_pending_terminal(meta_snapshot, log_path, log_bytes=log_bytes)
            return
        with suppress(OSError):
            _atomic_write_json(meta_path, meta_snapshot)

    def _record_job_to_state_db(
        self,
        meta_snapshot: dict[str, Any],
        log_path: Path,
        *,
        wait: bool = True,
        log_bytes: int | None = None,
    ) -> bool:
        """写入作业到 SQLite StateDB，异常静默兜底返回 False 不影响主流程。"""
        db = self._state_db
        if db is None:
            return False
        try:
            if log_bytes is None:
                log_bytes = _log_bytes(log_path)
            root = str(meta_snapshot.get("project_root") or "")
            name = str(meta_snapshot.get("project_name") or (Path(root).name if root else ""))
            db.record_job({
                **self._job_fields(meta_snapshot),
                "job_id": meta_snapshot.get("job_id"), "channel_id": self._channel_id,
                "project_name": name, "project_root": root, "duration_ms": meta_snapshot.get("duration_ms"),
                **{k: str(meta_snapshot.get(k) or "") for k in ("cwd", "source_ip", "auth_state")},
                **{k: meta_snapshot.get(k) or "" for k in ("profile", "state")},
                "log_path": str(log_path), "log_bytes": int(log_bytes),
                "tree_kill_confirmed": bool(meta_snapshot.get("tree_kill_confirmed", False)),
            }, wait=wait)
            return True
        except Exception:
            return False

    def _persist_terminal(
        self, meta: dict[str, Any], meta_path: Path, log_path: Path, size: int, code: str,
        *, confirmed: bool = True,
    ) -> None:
        self._persist_meta(meta, meta_path, log_path, wait=True, log_bytes=size)
        self._write_audit({
            "event": "finished", "job_id": meta["job_id"], "state": meta["state"],
            "exit_code": meta.get("exit_code"), "duration_ms": meta.get("duration_ms", 0),
            "tree_kill_confirmed": confirmed, "log_bytes": size, "log_truncated": bool(meta.get("log_truncated")),
            "kill_reason": meta.get("kill_reason"), "error_code": code,
        })

    def start_job(
        self,
        *,
        kind: str,
        command: str,
        project_root: Path,
        cwd: Path,
        job_max_s: int = 0,
        profile: str | None = None,
        source_ip: str = "unknown",
        auth_state: str = "armed",
        explicit_argv: list[str] | None = None,
        stdin_path: Path | None = None,
        env_override: dict[str, str] | None = None,
        exclusive_project_write: bool = False,
        on_terminal: Callable[[dict[str, Any]], Any] | None = None,
        on_finish_callback: Callable[[dict[str, Any]], Any] | None = None,
        job_id_override: str | None = None,
        stream_monitor: Any = None,
        health_monitor: ProcessHealthMonitor | None = None,
        watchdog_interval_s: float | None = None,
        model: str | None = None,
        env_allowlist: list[str] | None = None,
        has_verify_hook: bool = False,
        max_output_chars: int | None = None,
        reserve_sync_slot: bool = False,
    ) -> tuple[_LiveJob | None, dict[str, Any] | None]:
        """创建作业目录、先写审计、以无竞态方式拉起子进程并启动事件驱动采集器。"""
        job_id = (
            str(job_id_override).strip()
            if job_id_override
            else f"job_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
        )
        project_write_key = _normalize_project_key(project_root) if exclusive_project_write else None
        slot_err, active_task_id, slot_detail = self._acquire_slot_ex(
            project_write_key=project_write_key, job_id=job_id, return_detail=True, reserve_sync_slot=reserve_sync_slot,
        )
        if slot_err:
            if active_task_id is None:
                return None, {"ok": False, "error_code": "CONCURRENCY_LIMIT", "retryable": True, "error": slot_err}
            busy = {
                "ok": False, "code": "PROJECT_AGENT_BUSY", "error_code": "PROJECT_AGENT_BUSY", "error": slot_err,
                "active_task_id": active_task_id, "retryable": bool(slot_detail.get("retryable", False)),
            }
            if slot_detail.get("retry_after_s") is not None:
                busy["retry_after_s"] = int(slot_detail["retry_after_s"])
            return None, busy

        callbacks: list[Callable[[dict[str, Any]], Any]] = []
        if on_terminal is not None:
            callbacks.append(on_terminal)
        if on_finish_callback is not None and on_finish_callback is not on_terminal:
            callbacks.append(on_finish_callback)

        started = False
        slot_released = False
        proc: Any = None
        job_handle: int | None = None
        try:
            jdir = self.jobs_dir / job_id
            jdir.mkdir(parents=True, exist_ok=True)
            meta_path = jdir / "meta.json"
            log_path = jdir / "output.log"

            resolved_argv, exec_mode = build_direct_or_shell_argv(
                command, cwd=cwd, explicit_argv=explicit_argv, stdin_redirected=stdin_path is not None,
            )
            now = time.time()
            identity = dict(job_id=job_id, kind=kind, profile=profile, model=str(model or ""),
                            source_ip=source_ip, auth_state=auth_state)
            meta = dict(
                identity, command=redact_secrets(command), exec_mode=exec_mode,
                project_root=str(Path(os.path.realpath(project_root))), cwd=str(Path(os.path.realpath(cwd))),
                state="running", exit_code=None, pid=None, created_at=now, finished_at=None,
                duration_ms=0, idle_seconds=0.0, job_max_s=int(job_max_s),
                tree_kill_confirmed=None, log_truncated=False, kill_reason=None,
                meta_version=1,
            )
            self._persist_meta(dict(meta), meta_path, log_path, wait=True, log_bytes=0)

            # Audit before creation; only names, never environment values.
            names = list(map(str, env_allowlist)) if env_allowlist is not None else sorted(map(str, env_override or {}))
            self._write_audit(dict(
                identity, event="started", command=command, argv=[redact_secrets(str(a)) for a in resolved_argv],
                timeout_s=int(job_max_s), env_allowlist=names, cwd=str(cwd), decision="allowed",
            ))

            try:
                # 使用 CreateProcessW(CREATE_SUSPENDED) -> AssignProcessToJobObject -> ResumeThread
                # 与管道直读，根除 Job 绑定竞态并启用事件驱动流式采集
                proc, job_handle = spawn_in_job_object(
                    resolved_argv,
                    cwd=cwd,
                    env=env_override if env_override is not None else build_exec_env(),
                    stdin_path=stdin_path,
                )
            except Exception as exc:
                with self._terminal_phase(meta, callbacks):
                    # Register terminal activity before freeing capacity; callbacks may re-enter start_job.
                    remaining = self._release_slot(project_write_key=project_write_key, job_id=job_id)
                    slot_released = True
                    error = f"启动进程失败：{exc}"
                    meta.update(
                        state="failed",
                        finished_at=time.time(),
                        error=error,
                        meta_version=int(meta.get("meta_version") or 1) + 1,
                    )
                    self._persist_terminal(dict(meta), meta_path, log_path, 0, "SPAWN_FAILED")
                if remaining == 0:
                    self._close_audit_fp()
                return None, {"ok": False, "error_code": "SPAWN_FAILED", "job_id": job_id,
                              "state": "failed", "exit_code": None, "error": error}

            job_bind_error = getattr(proc, "job_bind_error", None)
            job_object_degraded = bool(
                os.name == "nt" and (job_handle is None or getattr(proc, "job_bound", True) is False)
            )
            meta["pid"] = proc.pid
            meta["meta_version"] = int(meta.get("meta_version") or 1) + 1
            if job_object_degraded:
                meta["job_object_degraded"] = True
                if job_bind_error:
                    meta["job_bind_error"] = str(job_bind_error)
            self._persist_meta(dict(meta), meta_path, log_path, wait=True, log_bytes=0)

            has_pipe = getattr(proc, "stdout", None) is not None
            hm = health_monitor if health_monitor is not None else ProcessHealthMonitor()
            cap = int(max_output_chars) if max_output_chars is not None else 0
            cap = max(500, cap) if cap > 0 else None
            collector = None
            if has_pipe and kind in ("exec", "verify", "command"):
                options = {"max_output_chars": cap} if cap is not None else {}
                collector = StreamingDiagnosticCollector(**options)
            interval = float(_WATCHDOG_POLL_INTERVAL_S) if watchdog_interval_s is None else max(0.02, float(watchdog_interval_s))
            live = _LiveJob(
                job_id=job_id, meta=meta, meta_path=meta_path, log_path=log_path, proc=proc, job_handle=job_handle,
                collector=collector, max_output_chars=cap, stream_monitor=stream_monitor, health_monitor=hm,
                watchdog_interval_s=interval, on_terminal=callbacks, project_write_key=project_write_key,
                has_verify_hook=bool(has_verify_hook),
                job_object_degraded=job_object_degraded,
                job_bind_error=str(job_bind_error) if job_bind_error else None,
            )
            with self._lock:
                self._live[job_id] = live

            _MONITOR_LOGGER.info(
                f"任务启动 [{job_id}] kind={kind} pid={proc.pid} max_s={int(job_max_s)} cmd={redact_secrets(command)[:120]}",
                extra={"event": "job_started", "job_id": job_id, "pid": proc.pid,
                       "project": Path(os.path.realpath(project_root)).name, "_gw_channel": self._channel_id},
            )
            self._publish_bus_event("job_started", {
                "channel": self._channel_id, "job_id": job_id, "kind": kind, "profile": profile, "state": "running",
            })
            threading.Thread(target=self._collect_job_loop, args=(live,), daemon=True, name=f"gw-job-{job_id}").start()
            started = True
            return live, None
        finally:
            if not started:
                if job_id:
                    with self._lock:
                        self._live.pop(job_id, None)
                if proc is not None:
                    try:
                        terminate_process_tree(proc, job_handle)
                    except Exception:
                        if job_handle is not None:
                            close_job_handle(job_handle)
                    finally:
                        _close_process(proc)
                elif job_handle is not None:
                    try:
                        terminate_job_only(job_handle)
                    finally:
                        close_job_handle(job_handle)
                if not slot_released:
                    rem = self._release_slot(project_write_key=project_write_key, job_id=job_id)
                    if rem == 0:
                        self._close_audit_fp()

    def _wake_waiters(self, live: _LiveJob, cur_size: int, is_terminal: bool) -> None:
        with live.lock:
            for w in live.waiters:
                if is_terminal or cur_size >= w.target_size or cur_size > w.offset:
                    w.notify()

    def _append_hot_buf_locked(self, live: _LiveJob, data: bytes) -> None:
        if not data:
            return
        if len(data) >= _HOT_BUFFER_MAX_BYTES:
            # 单块大于热区上限时仅保留最新 _HOT_BUFFER_MAX_BYTES 字节
            drop = len(data) - _HOT_BUFFER_MAX_BYTES
            tail = data[drop:]
            live.hot_buf.clear()
            live.hot_buf.append(tail)
            live.hot_buf_bytes = len(tail)
            live.hot_buf_start = live.last_size - live.hot_buf_bytes
            return
        live.hot_buf.append(data)
        live.hot_buf_bytes += len(data)
        overflow = live.hot_buf_bytes - _HOT_BUFFER_MAX_BYTES
        while overflow > 0 and live.hot_buf:
            head = live.hot_buf[0]
            if len(head) <= overflow:
                live.hot_buf.popleft()
                live.hot_buf_bytes -= len(head)
                live.hot_buf_start += len(head)
                overflow -= len(head)
            else:
                live.hot_buf[0] = head[overflow:]
                live.hot_buf_bytes -= overflow
                live.hot_buf_start += overflow
                overflow = 0

    def _trigger_abort_kill(self, live: _LiveJob, *, reason: str) -> None:
        """统一主动中止强杀（硬超时 / 静默卡死 / 重复失败熔断 / 致命 CLI 错误）。"""
        clean_reason = str(reason or "timeout").strip() or "timeout"
        job_terminated = False
        with live.lock:
            if live.meta.get("state") in _TERMINAL_STATES or live.kill_requested:
                return
            if clean_reason == "timeout":
                live.timed_out = True
            elif live.fail_fast_reason is None:
                live.fail_fast_reason = clean_reason
            else:
                return
            live.meta["kill_reason"] = clean_reason
            proc = live.proc
            jh = live.job_handle
            degraded = live.job_object_degraded
            if jh is not None:
                job_terminated = terminate_job_only(jh)
        kill_confirmed = False
        if proc is not None:
            try:
                if job_terminated:
                    try:
                        wait_rc = proc.wait(timeout=5)
                        kill_confirmed = (wait_rc is not None or proc.poll() is not None)
                    except subprocess.TimeoutExpired:
                        terminate_process_tree(proc, None)
                        kill_confirmed = False
                elif proc.poll() is None:
                    kill_confirmed = bool(terminate_process_tree(proc, None))
                else:
                    # Windows 下未通过 Job Object 终止时，父进程已退不能证明整树终止
                    kill_confirmed = (os.name != "nt")
            except Exception:
                kill_confirmed = False
        if degraded:
            kill_confirmed = False
        with live.lock:
            live.kill_confirmed = kill_confirmed

    def _abort_if_enabled(self, live: _LiveJob, reason: str | None) -> bool:
        if not reason or not self._is_auto_kill_enabled():
            return False
        _MONITOR_LOGGER.warning(
            f"异常自动熔断已触发 [{live.job_id}] reason={reason}",
            extra={"event": "job_auto_killed", "job_id": live.job_id, "anomaly_type": reason,
                   "pid": live.meta.get("pid"), "_gw_channel": self._channel_id},
        )
        self._trigger_abort_kill(live, reason=reason)
        return True

    def _collect_pipe_stream(self, live: _LiveJob, proc: Any) -> tuple[int | None, int]:
        """事件驱动阻塞读管道，写入前精确按 _MAX_LOG_BYTES 硬截断；中止或父进程退出后限制排空上限防止后代持管阻塞。"""
        stdout = proc.stdout
        written_bytes = 0
        capped = False
        drain_timeout_s = max(0.05, float(getattr(self, "_pipe_drain_timeout_s", _PIPE_DRAIN_TIMEOUT_S)))
        poll_step_s = min(0.1, max(0.02, drain_timeout_s / 4.0))
        drain_deadline: float | None = None
        reader_thread: threading.Thread | None = None
        reader_done = threading.Event()
        stop_reading = threading.Event()
        chunk_q: queue.Queue[bytes | None] = queue.Queue(maxsize=32)

        def _pipe_reader() -> None:
            try:
                while not stop_reading.is_set():
                    try:
                        data = stdout.read(_PIPE_READ_CHUNK_BYTES)
                    except (OSError, ValueError):
                        break
                    if not data:
                        break
                    while not stop_reading.is_set():
                        try:
                            chunk_q.put(data, timeout=0.1)
                            break
                        except queue.Full:
                            continue
            finally:
                reader_done.set()
                with suppress(Exception):
                    chunk_q.put_nowait(None)
                if stop_reading.is_set():
                    with suppress(Exception):
                        stdout.close()

        log_fp = open(live.log_path, "wb", buffering=0)
        try:
            if stdout is not None:
                reader_thread = threading.Thread(
                    target=_pipe_reader,
                    daemon=True,
                    name=f"gw-pipe-{live.job_id}",
                )
                reader_thread.start()
                while True:
                    now_mono = time.monotonic()
                    if drain_deadline is None:
                        with live.lock:
                            aborting = bool(live.kill_requested or live.timed_out or live.fail_fast_reason is not None)
                        if aborting or proc.poll() is not None:
                            drain_deadline = now_mono + drain_timeout_s
                    if drain_deadline is not None and now_mono >= drain_deadline:
                        stop_reading.set()
                        with live.lock:
                            live.pipe_drain_timed_out = True
                        _MONITOR_LOGGER.warning(
                            "输出管道排空超时（%.2fs 仍无 EOF，疑似后代进程持续持有管道）[%s]",
                            drain_timeout_s,
                            live.job_id,
                        )
                        break

                    wait_timeout = (
                        poll_step_s
                        if drain_deadline is None
                        else min(poll_step_s, max(0.01, drain_deadline - now_mono))
                    )
                    try:
                        chunk = chunk_q.get(timeout=wait_timeout)
                    except queue.Empty:
                        if reader_done.is_set():
                            break
                        continue
                    if chunk is None:
                        break

                    now_mono = time.monotonic()
                    elapsed = now_mono - live.start_mono
                    cap_limit = int(_MAX_LOG_BYTES)
                    ff_reason: str | None = None

                    # 1. 磁盘落盘按 cap_limit 精确截断；超限仅停止继续落盘，不阻断实时监控与状态更新
                    to_write = b"" if capped else chunk[:max(0, cap_limit - written_bytes)]
                    if to_write:
                        log_fp.write(to_write)
                        written_bytes += len(to_write)
                    if not capped and written_bytes >= cap_limit:
                        capped = True
                        with live.lock:
                            live.meta["log_truncated"] = True

                    # 2. 实时监控、流式步骤解析与活跃心跳与磁盘落盘解耦，始终处理完整 chunk；热区缓存严格对齐已落盘字节
                    if live.collector is not None:
                        live.collector.feed_bytes(chunk)
                    if live.stream_monitor is not None:
                        try:
                            ff_reason = live.stream_monitor.feed_bytes(chunk, now_mono)
                        except Exception as exc:
                            _MONITOR_LOGGER.warning("stream_monitor.feed_bytes 异常 [%s]: %s", live.job_id, exc)
                            ff_reason = None
                    if live.health_monitor is not None:
                        try:
                            hm_events = live.health_monitor.feed_bytes(chunk, now_mono)
                            if hm_events:
                                self._emit_monitor_events(live, hm_events)
                        except Exception as exc:
                            _MONITOR_LOGGER.warning("health_monitor.feed_bytes 异常 [%s]: %s", live.job_id, exc)
                    with live.lock:
                        if to_write:
                            live.last_size = written_bytes
                            self._append_hot_buf_locked(live, to_write)
                        live.last_output_mono = now_mono
                        live.meta["duration_ms"] = int(elapsed * 1000)
                        live.meta["idle_seconds"] = 0.0
                    if to_write:
                        self._wake_waiters(live, written_bytes, is_terminal=False)

                    kill_reason = ff_reason
                    if not kill_reason and live.health_monitor is not None:
                        kill_reason = live.health_monitor.get_kill_candidate()
                    self._abort_if_enabled(live, kill_reason)
        finally:
            stop_reading.set()
            with suppress(OSError):
                log_fp.flush()
                log_fp.close()
            if stdout is not None:
                if reader_thread is not None and reader_thread.is_alive():
                    reader_thread.join(timeout=0.05)
                if reader_thread is None or not reader_thread.is_alive():
                    with suppress(Exception):
                        stdout.close()
                else:
                    # 读线程仍阻塞在管道读调用中时剥离 proc.stdout，避免后续 proc.close() 阻塞在 CRT 锁
                    with suppress(Exception):
                        proc.stdout = None

        rc: int | None
        if live.pipe_drain_timed_out:
            rc = proc.poll()
        else:
            try:
                rc = proc.wait(timeout=float(getattr(self, "_eof_wait_timeout_s", 5.0)))
            except subprocess.TimeoutExpired:
                rc = proc.poll()
        return (int(rc) if rc is not None else None), written_bytes

    def _sample_health(self, live: _LiveJob, now: float) -> str | None:
        with live.lock:
            last, size, handle = live.last_output_mono, live.last_size, live.job_handle
            accounting = query_job_accounting(handle) if handle else None
        health, stream = live.health_monitor, live.stream_monitor
        try:
            if health is not None:
                events, reason = health.sample_and_evaluate(now, last, size, accounting=accounting, stream_monitor=stream)
                if events:
                    self._emit_monitor_events(live, events)
                return reason
            if stream is not None:
                return stream.check_idle(now, last)
        except Exception as exc:
            stage = "health_monitor 采样" if health is not None else "stream_monitor 空闲检查"
            _MONITOR_LOGGER.warning("%s异常 [%s]: %s", stage, live.job_id, exc)
        return None

    @staticmethod
    def _outcome(
        killed: bool, fail_fast: str | None, timed_out: bool, rc: int | None,
        *, exit_code_error: str | None = None,
    ) -> tuple[str, int | None, str | None, str]:
        if killed:
            return "killed", None, "user_kill", "USER_KILLED"
        reason = fail_fast or ("timeout" if timed_out else None)
        if reason:
            state = "timeout" if reason in ("idle_stall", "timeout", "cli_timeout") else "failed"
            return state, None, reason, str(reason).upper()
        if rc is None:
            if exit_code_error:
                return "failed", None, "exit_code_unavailable", "EXIT_CODE_UNAVAILABLE"
            return "failed", None, "eof_exit_timeout", "EOF_EXIT_TIMEOUT"
        return "completed", int(rc), None, f"EXIT_{int(rc)}" if int(rc) else ""

    def _finish_hooks(self, live: _LiveJob, meta: dict[str, Any] | None, callbacks: list[Callable]) -> None:
        # Register terminal activity before releasing capacity. Only verification holds the project lock.
        verifying = live.has_verify_hook and live.project_write_key
        release = self._demote_slot_to_verifying if verifying else self._release_slot
        remaining = None
        try:
            with self._terminal_phase(meta, callbacks):
                # 一旦发布完成，等待方就可能立即停机，排空逻辑必须已能看到这次收尾。
                live.done_event.set()
                with self._lock:
                    if self._live.get(live.job_id) is live:
                        self._live.pop(live.job_id, None)
                remaining = release(project_write_key=live.project_write_key, job_id=live.job_id)
        finally:
            if remaining is not None:
                if verifying:
                    self._release_project_verify_slot(project_write_key=live.project_write_key, job_id=live.job_id)
                if remaining == 0:
                    self._close_audit_fp()
                self._prune_old_jobs()

    def _collect_job_loop(self, live: _LiveJob) -> None:
        """Pipe, watchdog and hook lifetimes overlap. Never join the watchdog while holding live.lock."""
        watchdog_stop = threading.Event()
        watchdog_thread: threading.Thread | None = None
        watchdog_exited = False
        deferred_job_handle: int | None = None
        per_job_hooks: list[Callable[[dict[str, Any]], Any]] = []
        meta_snap: dict[str, Any] | None = None

        def _stop_watchdog() -> bool:
            """通知并等待 watchdog 线程退出（严禁持有 live.lock 或 self._lock 调用）；返回是否仍存活。"""
            watchdog_stop.set()
            wt = watchdog_thread
            if wt is not None and wt is not threading.current_thread() and wt.is_alive():
                wt.join(timeout=2.0)
                return wt.is_alive()
            return False

        def _handoff_or_close_job_handle(jh: int | None, wd_still_alive: bool) -> None:
            """若 watchdog 仍存活则延迟托管至其退出时关闭，否则立即释放 Job Handle。"""
            nonlocal deferred_job_handle
            if jh is None:
                return
            if wd_still_alive:
                with live.lock:
                    if not watchdog_exited:
                        deferred_job_handle = jh
                        _MONITOR_LOGGER.warning(
                            "watchdog 线程 join 超时仍在运行，延迟托管释放 Job Handle [%s]",
                            live.job_id,
                        )
                        return
            close_job_handle(jh)

        def _terminate(proc: Any, handle: int | None, watching: bool) -> bool:
            if not watching:
                return terminate_process_tree(proc, handle)  # transfers ownership
            job_terminated = False
            if handle is not None:
                job_terminated = terminate_job_only(handle)
            try:
                if job_terminated:
                    try:
                        wait_rc = proc.wait(timeout=5)
                        return bool(wait_rc is not None or proc.poll() is not None)
                    except subprocess.TimeoutExpired:
                        terminate_process_tree(proc, None)
                        return False
                return terminate_process_tree(proc, None)
            finally:
                _handoff_or_close_job_handle(handle, True)

        def _snapshot_locked(state: str, rc: int | None, duration: int, **changes: Any) -> None:
            nonlocal meta_snap
            next_ver = int(live.meta.get("meta_version") or 1) + 1
            live.meta.update(
                state=state,
                exit_code=rc,
                finished_at=time.time(),
                duration_ms=duration,
                meta_version=next_ver,
                **changes,
            )
            meta_snap = dict(live.meta)
            per_job_hooks.extend(live.on_terminal)
            live.on_terminal.clear()

        def _duration() -> int:
            return int((time.monotonic() - live.start_mono) * 1000)

        try:
            with live.lock:
                proc = live.proc
                raw_max_s = live.meta.get("job_max_s")
                max_s = float(raw_max_s) if raw_max_s is not None else 0.0
                if proc is None and live.meta.get("state") == "running":
                    _snapshot_locked("killed" if live.kill_requested else "failed", None, _duration())
            if proc is None:
                if meta_snap is not None:
                    self._persist_terminal(meta_snap, live.meta_path, live.log_path, 0, "PROC_NONE")
                self._wake_waiters(live, live.last_size, is_terminal=True)
                return

            deadline: float | None = (live.start_mono + max(0.05, max_s)) if max_s > 0 else None
            poll_interval = max(0.02, float(live.watchdog_interval_s))

            def _watchdog_loop() -> None:
                nonlocal watchdog_exited, deferred_job_handle
                try:
                    while not watchdog_stop.is_set():
                        wait_s = poll_interval
                        if deadline is not None:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                self._trigger_abort_kill(live, reason="timeout")
                                return
                            wait_s = min(poll_interval, max(0.02, remaining))
                        if watchdog_stop.wait(timeout=wait_s):
                            return
                        now = time.monotonic()
                        if deadline is not None and now >= deadline:
                            self._trigger_abort_kill(live, reason="timeout")
                            return
                        if self._abort_if_enabled(live, self._sample_health(live, now)):
                            return
                finally:
                    with live.lock:
                        watchdog_exited = True
                        to_close = deferred_job_handle
                        deferred_job_handle = None
                    if to_close is not None:
                        close_job_handle(to_close)

            watchdog_thread = threading.Thread(target=_watchdog_loop, daemon=True, name=f"gw-wd-{live.job_id}")
            watchdog_thread.start()

            rc, final_bytes = self._collect_pipe_stream(live, proc)

            # 必须无锁等待 watchdog 线程退出后再释放 live.job_handle，防止跨线程 Win32 Job Handle Use-After-Close
            wd_still_alive = _stop_watchdog()

            if live.stream_monitor is not None:
                with suppress(Exception):
                    live.stream_monitor.flush(time.monotonic())

            with live.lock:
                target, handle = live.proc, live.job_handle
                live.proc = live.job_handle = None
                killed, timed_out, fail_fast = live.kill_requested, live.timed_out, live.fail_fast_reason
                degraded = live.job_object_degraded
                prev_kill_confirmed = live.kill_confirmed
                drain_timed_out = live.pipe_drain_timed_out

            confirmed = not degraded
            if drain_timed_out or prev_kill_confirmed is False:
                confirmed = False
            exit_code_error: str | None = None
            try:
                polled = target.poll() if target is not None else None
                if target is not None and polled is None:
                    term_ok = _terminate(target, handle, wd_still_alive)
                    confirmed = confirmed and bool(term_ok)
                else:
                    if rc is None and polled is not None:
                        rc = int(polled)
                    if (killed or timed_out or fail_fast) and prev_kill_confirmed is None:
                        if handle is not None and not degraded:
                            job_ok = terminate_job_only(handle)
                            confirmed = confirmed and bool(job_ok)
                        elif os.name == "nt":
                            confirmed = False
                    _handoff_or_close_job_handle(handle, wd_still_alive)
            finally:
                exit_code_error = getattr(target, "exit_code_error", None) if target is not None else None
                _close_process(target)

            if live.collector is not None:
                live.collector.flush()
                self._store_streaming_summary(live.job_id, _snapshot_collector(live))
            duration = _duration()
            state, rc, reason, code = self._outcome(
                killed, fail_fast, timed_out, rc, exit_code_error=exit_code_error
            )
            changes: dict[str, Any] = {"tree_kill_confirmed": confirmed, "kill_reason": reason}
            if drain_timed_out:
                changes["pipe_drain_timed_out"] = True
            if code:
                changes["error_code"] = code
            if reason and live.health_monitor is not None:
                with suppress(Exception):
                    for anomaly in live.health_monitor.snapshot().get("anomalies") or ():
                        if isinstance(anomaly, dict) and str(anomaly.get("type") or "") == str(reason):
                            detail = str(anomaly.get("detail") or "").strip()
                            if detail:
                                changes["kill_detail"] = detail
                            break
            with live.lock:
                live.last_size = final_bytes
                _snapshot_locked(state, rc, duration, **changes)

            self._persist_terminal(meta_snap, live.meta_path, live.log_path, final_bytes, code, confirmed=confirmed)
            warning = state in ("failed", "timeout") or (state == "completed" and rc not in (None, 0))
            log = _MONITOR_LOGGER.warning if warning else _MONITOR_LOGGER.info
            log(
                f"任务结束 [{live.job_id}] state={state} exit_code={rc} duration_ms={duration} kill_reason={reason or '-'}",
                extra={"event": "job_finished", "job_id": live.job_id, "pid": meta_snap.get("pid"),
                       "anomaly_type": reason or "", "_gw_channel": self._channel_id},
            )
            self._wake_waiters(live, final_bytes, is_terminal=True)
        except Exception as exc:
            watching = _stop_watchdog()
            with live.lock:
                handle, target = live.job_handle, live.proc
                live.job_handle = live.proc = None
                degraded = live.job_object_degraded
            exc_confirmed = False
            if target is None:
                _handoff_or_close_job_handle(handle, watching)
            else:
                try:
                    term_ok = bool(_terminate(target, handle, watching))
                    exc_confirmed = term_ok and (not degraded)
                except Exception:
                    exc_confirmed = False
                    if not watching:
                        _handoff_or_close_job_handle(handle, False)
                _close_process(target)
            with live.lock:
                _snapshot_locked(
                    "failed",
                    None,
                    _duration(),
                    error=f"采集线程异常：{exc}",
                    tree_kill_confirmed=exc_confirmed,
                )
                size = live.last_size
            self._persist_terminal(
                meta_snap, live.meta_path, live.log_path, size, "COLLECTOR_EXCEPTION", confirmed=exc_confirmed
            )
            self._wake_waiters(live, size, is_terminal=True)
        finally:
            wd_still_alive = _stop_watchdog()
            with live.lock:
                jh = live.job_handle
                live.job_handle = None
            if jh is not None:
                _handoff_or_close_job_handle(jh, wd_still_alive=wd_still_alive)
            self._finish_hooks(live, meta_snap, per_job_hooks)

    async def wait_for_initial(
        self,
        live: _LiveJob,
        wait_s: float,
        target_bytes: int = 65536,
    ) -> None:
        """Auto-Detach 初始同步等待（或 background=True 的 0.2s 探测）。"""
        if wait_s <= 0:
            return
        with live.lock:
            if live.meta.get("state") in _TERMINAL_STATES:
                return
            loop = asyncio.get_running_loop()
            ev = asyncio.Event()
            waiter = _Waiter(loop=loop, event=ev, target_size=10**12, offset=10**12)
            live.waiters.append(waiter)
        try:
            await asyncio.wait_for(ev.wait(), timeout=wait_s)
        except asyncio.TimeoutError:
            pass
        finally:
            with live.lock:
                if waiter in live.waiters:
                    live.waiters.remove(waiter)

    async def wait_for_output_or_done(
        self,
        job_id: str,
        offset: int,
        target_bytes: int,
        wait_s: float,
    ) -> None:
        """三条件联合唤醒长轮询（单 Event + evicted 标记 + 先 clear 后锁检防 Lost Wakeup）：
        1) 作业进入终态立即返回；
        2) 增量达到 min(8192, target_bytes) 立即返回；
        3) 已有新输出且连续静默 _QUIET_WAKE_SECONDS（默认 1.5s）提前返回，消灭 12s 死等与碎包。
        """
        if wait_s <= 0:
            return
        with self._lock:
            live = self._live.get(job_id)
        if live is None:
            return

        wake_chunk = max(1, min(_IMMEDIATE_CHUNK_BYTES, int(target_bytes or _IMMEDIATE_CHUNK_BYTES)))
        target_size = offset + wake_chunk
        deadline = time.monotonic() + float(wait_s)

        loop = asyncio.get_running_loop()
        ev = asyncio.Event()

        with live.lock:
            if live.meta.get("state") in _TERMINAL_STATES:
                return
            if live.last_size >= target_size:
                return
            if len(live.waiters) >= _MAX_WAITERS_PER_JOB:
                old = live.waiters.pop(0)
                old.evicted = True
                old.notify()
            waiter = _Waiter(
                loop=loop,
                event=ev,
                target_size=target_size,
                offset=offset,
            )
            live.waiters.append(waiter)

        try:
            while True:
                now = time.monotonic()
                remaining = deadline - now
                if remaining <= 0:
                    return

                # 严格先 clear() 再持锁重检，杜绝 Lost Wakeup
                ev.clear()
                with live.lock:
                    if waiter.evicted:
                        return
                    if live.meta.get("state") in _TERMINAL_STATES:
                        return
                    cur_size = live.last_size
                    last_out = live.last_output_mono

                if cur_size >= target_size:
                    return

                quiet_s = max(0.01, float(_QUIET_WAKE_SECONDS))
                if cur_size > offset:
                    quiet_rem = quiet_s - max(0.0, now - last_out)
                    if quiet_rem <= 0:
                        return
                    step_timeout = min(remaining, quiet_rem)
                else:
                    step_timeout = remaining

                try:
                    await asyncio.wait_for(ev.wait(), timeout=step_timeout)
                except asyncio.TimeoutError:
                    # 若当前处于静默窗口计时则条件 3 满足，提前返回；否则总等待到期返回
                    return
        finally:
            with live.lock:
                if waiter in live.waiters:
                    live.waiters.remove(waiter)

    @staticmethod
    def _slice_hot_deque_locked(
        hot_buf: deque[bytes],
        rel_start: int,
        length: int,
    ) -> bytes:
        """从 deque[bytes] 仅拷贝命中的字节区间，避免整块 join。"""
        if length <= 0 or not hot_buf:
            return b""
        rel_end = rel_start + length
        pos = 0
        parts: list[bytes] = []
        for blk in hot_buf:
            blk_len = len(blk)
            blk_end = pos + blk_len
            if blk_end <= rel_start:
                pos = blk_end
                continue
            if pos >= rel_end:
                break
            s = max(0, rel_start - pos)
            e = min(blk_len, rel_end - pos)
            if e > s:
                parts.append(blk[s:e])
            pos = blk_end
        if not parts:
            return b""
        return parts[0] if len(parts) == 1 else b"".join(parts)

    def _try_read_live_hot_raw(
        self,
        job_id: str,
        req_offset: int,
        req_tail: int,
        read_byte_budget: int,
    ) -> tuple[dict[str, Any], bytes, int, int, bytes, bytes, bool] | None:
        """命中 self._live 内存热区时在锁内提取目标字节切片与前后脱敏上下文窗口。"""
        with self._lock:
            live = self._live.get(job_id)
        if live is None:
            return None
        with live.lock:
            total_bytes = live.last_size
            buf_start = live.hot_buf_start
            buf_end = buf_start + live.hot_buf_bytes
            # 无管道兼容路径或热区未覆盖请求偏移时回退磁盘
            if total_bytes > 0 and buf_end != total_bytes:
                return None

            if req_tail > 0:
                actual_offset = max(0, total_bytes - min(req_tail, read_byte_budget))
                target_len = total_bytes - actual_offset
            else:
                actual_offset = min(req_offset, total_bytes)
                target_len = min(read_byte_budget, max(0, total_bytes - actual_offset))

            ctx_start = max(0, actual_offset - _LOG_REDACT_CONTEXT_BYTES)
            if actual_offset < buf_start or ctx_start < buf_start:
                return None
            target_end = min(total_bytes, actual_offset + target_len)
            ctx_end = min(total_bytes, target_end + _LOG_REDACT_CONTEXT_BYTES)

            rel_ctx_start = ctx_start - buf_start
            rel_start = actual_offset - buf_start
            rel_end = target_end - buf_start
            prefix_bytes = (
                self._slice_hot_deque_locked(live.hot_buf, rel_ctx_start, rel_start - rel_ctx_start)
                if rel_start > rel_ctx_start
                else b""
            )
            raw_slice = (
                self._slice_hot_deque_locked(live.hot_buf, rel_start, target_len)
                if target_len > 0
                else b""
            )
            suffix_bytes = (
                self._slice_hot_deque_locked(live.hot_buf, rel_end, ctx_end - target_end)
                if ctx_end > target_end
                else b""
            )
            prefix_is_stream_start = ctx_start == 0

            meta_copy = dict(live.meta)
            if meta_copy.get("state") == "running":
                now_mono = time.monotonic()
                meta_copy["duration_ms"] = int((now_mono - live.start_mono) * 1000)
                meta_copy["idle_seconds"] = round(max(0.0, now_mono - live.last_output_mono), 1)

        return (
            meta_copy,
            raw_slice,
            total_bytes,
            actual_offset,
            prefix_bytes,
            suffix_bytes,
            prefix_is_stream_start,
        )

    def _read_output_snapshot(
        self,
        job_id: str,
        req_offset: int,
        req_tail: int,
        read_byte_budget: int,
        capped_max_chars: int,
    ) -> dict[str, Any]:
        """同步读取日志切片、前后重叠脱敏上下文、UTF-8 边界裁剪与脱敏归一化（供 asyncio.to_thread 调用）。"""
        meta, _, log_path = self._load_meta(job_id)
        if meta is None:
            return {
                "ok": False,
                "error_code": "NOT_FOUND",
                "error": f"未找到作业：{job_id}",
            }

        total_bytes = log_path.stat().st_size if log_path.is_file() else 0
        if req_tail > 0:
            actual_offset = max(0, total_bytes - min(req_tail, read_byte_budget))
            size = total_bytes - actual_offset
        else:
            actual_offset = min(req_offset, total_bytes)
            size = min(read_byte_budget, max(0, total_bytes - actual_offset))
        raw_slice = b""
        prefix_bytes = b""
        suffix_bytes = b""
        ctx_start = max(0, actual_offset - _LOG_REDACT_CONTEXT_BYTES)
        if log_path.is_file() and total_bytes > actual_offset and size > 0:
            target_end = min(total_bytes, actual_offset + size)
            ctx_end = min(total_bytes, target_end + _LOG_REDACT_CONTEXT_BYTES)
            with open(log_path, "rb") as f:
                f.seek(ctx_start)
                window = f.read(ctx_end - ctx_start)
            rel_start = actual_offset - ctx_start
            rel_end = min(len(window), rel_start + size)
            prefix_bytes = window[:rel_start]
            raw_slice = window[rel_start:rel_end]
            suffix_bytes = window[rel_end:]
        return _format_output_from_bytes(
            meta,
            raw_slice,
            total_bytes,
            actual_offset,
            req_tail,
            capped_max_chars,
            prefix_bytes=prefix_bytes,
            suffix_bytes=suffix_bytes,
            prefix_is_stream_start=(ctx_start == 0),
        )

    async def get_job_output(
        self,
        job_id: str,
        offset: int = 0,
        tail_bytes: int = 0,
        wait_s: float = 12.0,
        max_chars: int = 20000,
        poll_wait_max_s: int = 20,
    ) -> dict[str, Any]:
        """兼任状态查询与字节级分页读取（命中 _live 时按切片大小分流，>4KB 交线程池格式化）。"""
        capped_max_chars = max(500, min(int(max_chars or 20000), 60000))
        read_byte_budget = min(capped_max_chars, 128 * 1024)
        capped_wait = max(0.0, min(float(wait_s or 0), float(poll_wait_max_s)))
        req_tail = max(0, int(tail_bytes or 0))
        req_offset = max(0, int(offset or 0))

        with self._lock:
            live = self._live.get(job_id)

        if live is not None:
            with live.lock:
                is_running = live.meta.get("state") == "running"
                cur_sz = live.last_size
            if req_tail <= 0 and is_running and capped_wait > 0:
                wake_chunk = max(1, min(_IMMEDIATE_CHUNK_BYTES, read_byte_budget))
                if cur_sz < req_offset + wake_chunk:
                    await self.wait_for_output_or_done(
                        job_id, req_offset, read_byte_budget, capped_wait
                    )
            # 优先直读内存热区缓冲：<=4KB 零 to_thread，>4KB 在锁外交线程池格式化防阻塞事件循环
            hot_pack = self._try_read_live_hot_raw(
                job_id, req_offset, req_tail, read_byte_budget
            )
            if hot_pack is not None:
                (
                    meta_copy,
                    raw_slice,
                    total_bytes,
                    actual_offset,
                    prefix_bytes,
                    suffix_bytes,
                    prefix_is_stream_start,
                ) = hot_pack
                if len(raw_slice) + len(prefix_bytes) + len(suffix_bytes) > 4096:
                    return await asyncio.to_thread(
                        _format_output_from_bytes,
                        meta_copy,
                        raw_slice,
                        total_bytes,
                        actual_offset,
                        req_tail,
                        capped_max_chars,
                        prefix_bytes=prefix_bytes,
                        suffix_bytes=suffix_bytes,
                        prefix_is_stream_start=prefix_is_stream_start,
                    )
                return _format_output_from_bytes(
                    meta_copy,
                    raw_slice,
                    total_bytes,
                    actual_offset,
                    req_tail,
                    capped_max_chars,
                    prefix_bytes=prefix_bytes,
                    suffix_bytes=suffix_bytes,
                    prefix_is_stream_start=prefix_is_stream_start,
                )

        meta, _, _ = await asyncio.to_thread(self._load_meta, job_id)
        if meta is None:
            return {
                "ok": False,
                "error_code": "NOT_FOUND",
                "error": f"未找到作业：{job_id}",
            }

        return await asyncio.to_thread(
            self._read_output_snapshot,
            job_id,
            req_offset,
            req_tail,
            read_byte_budget,
            capped_max_chars,
        )

    def read_log_text(
        self,
        job_id: str,
        max_bytes: int = 2 * 1024 * 1024,
        *,
        include_start_offset: bool = False,
    ) -> tuple[str, int, bool] | tuple[str, int, bool, int]:
        """读取作业完整日志（超 max_bytes 时按头 25% + 尾 75% 对齐采样），用于旧路径兜底。"""
        meta, _, log_path = self._load_meta(job_id)
        if meta is None or not log_path.is_file():
            return ("", 0, False, 0) if include_start_offset else ("", 0, False)
        total_bytes = log_path.stat().st_size
        if total_bytes <= 0:
            return ("", 0, False, 0) if include_start_offset else ("", 0, False)
        cap = max(65536, int(max_bytes or 2 * 1024 * 1024))
        if total_bytes <= cap:
            raw = log_path.read_bytes()
            text = decode_and_normalize_log(raw, is_stream_start=True)
            return (text, total_bytes, False, 0) if include_start_offset else (text, total_bytes, False)

        head_len = cap // 4
        tail_len = cap - head_len
        tail_seek = max(0, total_bytes - tail_len)
        tail_ctx_start = max(0, tail_seek - _LOG_REDACT_CONTEXT_BYTES)
        with open(log_path, "rb") as f:
            head_window = f.read(min(total_bytes, head_len + _LOG_REDACT_CONTEXT_BYTES))
            f.seek(tail_ctx_start)
            tail_window = f.read(total_bytes - tail_ctx_start)
        raw_head = head_window[:head_len]
        head_valid, head_used = trim_utf8_boundary(raw_head)
        head_suffix = head_window[head_used:]
        tail_rel_start = tail_seek - tail_ctx_start
        raw_tail = tail_window[tail_rel_start:]
        skip = align_tail_offset(raw_tail)
        tail_valid, _ = trim_utf8_boundary(raw_tail[skip:])
        tail_prefix = tail_window[: tail_rel_start + skip]
        head_txt = redact_log_slice_with_context(
            head_valid,
            suffix_bytes=head_suffix,
            is_stream_start=True,
            prefix_is_stream_start=True,
        )
        tail_txt = redact_log_slice_with_context(
            tail_valid,
            prefix_bytes=tail_prefix,
            is_stream_start=False,
            prefix_is_stream_start=(tail_ctx_start == 0),
        )
        omitted_kb = max(1, (total_bytes - len(head_valid) - len(tail_valid)) // 1024)
        combined = f"{head_txt}\n... [日志过大，已省略中间约 {omitted_kb} KB] ...\n{tail_txt}"
        start_offset = min(total_bytes, tail_seek + skip)
        return (combined, total_bytes, True, start_offset) if include_start_offset else (combined, total_bytes, True)

    @staticmethod
    def _project_name(meta: dict[str, Any]) -> str:
        root = str(meta.get("project_root") or "")
        return str(meta.get("project_name") or "").strip() or (Path(root).name if root else "")

    def _live_rows(self, include_finished: bool) -> Iterator[tuple[dict[str, Any], dict[str, Any], int]]:
        with self._lock:
            jobs = list(self._live.values())
        for live in jobs:
            with live.lock:
                meta, monitor, size = dict(live.meta), live.health_monitor, live.last_size
                if meta.get("state") == "running":
                    now = time.monotonic()
                    meta.update(duration_ms=int((now - live.start_mono) * 1000),
                                idle_seconds=round(max(0.0, now - live.last_output_mono), 1))
                elif not include_finished:
                    continue
            yield meta, monitor.snapshot() if monitor is not None else {}, size

    def _list_item(self, meta: dict[str, Any], health: dict[str, Any] | None = None) -> dict[str, Any]:
        state = meta.get("state")
        item = {
            "job_id": meta["job_id"], "kind": meta.get("kind"), "profile": meta.get("profile"),
            "project": self._project_name(meta), "model": str(meta.get("model") or ""), "command": meta.get("command"),
            "state": state, "exit_code": meta.get("exit_code") if state == "completed" else None,
            "duration_ms": meta.get("duration_ms", 0), "idle_seconds": meta.get("idle_seconds", 0.0),
            "created_at": meta.get("created_at"),
        }
        if health is not None:
            item.update(
                pid=meta.get("pid"), kill_reason=meta.get("kill_reason"),
                health_status=health.get("health_status", "healthy"), anomalies=health.get("anomalies", []),
                cpu_pct=health.get("cpu_pct"), active_processes=health.get("active_processes"),
            )
        return item

    def list_jobs(self, include_finished: bool = True, limit: int = 20) -> dict[str, Any]:
        """Prefer live metrics to persisted data. Never expose full_output_path."""
        cap = max(1, min(int(limit or 20), 1000))
        items = {m["job_id"]: self._list_item(m, h) for m, h, _ in self._live_rows(include_finished)}
        if include_finished and self._state_db is not None:
            db_rows_by_id: dict[str, dict[str, Any]] = {}
            for row in self._query_db_recent_jobs(limit=cap + 4):
                jid = str(row.get("job_id") or "")
                if jid:
                    db_rows_by_id[jid] = row
                if jid and jid not in items:
                    items[jid] = self._list_item(dict(
                        row, job_id=jid, state=str(row.get("state") or row.get("status") or ""),
                        profile=row.get("profile") or None, duration_ms=int(row.get("duration_ms") or 0), idle_seconds=0.0,
                    ))
            with self._lock:
                pending_ids = list(self._pending_terminal_sync.keys())
            for jid in pending_ids:
                existing = items.get(jid)
                if existing is not None and existing.get("state") in _TERMINAL_STATES:
                    continue
                rec_meta, _, _ = self._reconcile_pending_terminal(jid, db_rows_by_id.get(jid))
                if rec_meta is not None:
                    items[jid] = self._list_item(rec_meta)
        elif include_finished and self.jobs_dir.is_dir():
            dirs = (e for e in self.jobs_dir.iterdir() if e.is_dir())
            for entry in sorted(dirs, key=lambda e: e.name, reverse=True):
                if entry.name in items:
                    continue
                meta, _, _ = self._load_meta(entry.name)
                if meta:
                    items[meta["job_id"]] = self._list_item(meta)
                    if len(items) >= cap + 4:
                        break
        jobs = sorted(items.values(), key=lambda x: float(x.get("created_at") or 0.0), reverse=True)[:cap]
        return {"ok": True, "count": len(jobs), "jobs": jobs}

    def kill_job(self, job_id: str, *, reject_agent_task: bool = False) -> dict[str, Any]:
        """幂等终止指定作业的整棵进程树。"""
        meta, _, _ = self._load_meta(job_id)
        if meta is None:
            return {"ok": False, "error_code": "NOT_FOUND", "error": f"未找到作业：{job_id}"}

        if reject_agent_task and str(meta.get("kind") or "") == "agent_task":
            return {
                "ok": False,
                "code": "USE_INTERRUPT_TASK",
                "error_code": "USE_INTERRUPT_TASK",
                "job_id": job_id,
                "error": "agent_task 作业受项目写权限门禁保护，请使用 interrupt_task 中断。",
            }

        state = str(meta.get("state") or "")
        if state in _TERMINAL_STATES:
            default_confirmed = False if meta.get("job_object_degraded") else True
            return {"ok": True, "job_id": job_id, "state": state, "already_finished": True,
                    "tree_kill_confirmed": meta.get("tree_kill_confirmed", default_confirmed)}

        with self._lock:
            live = self._live.get(job_id)
        if live is None:
            return {"ok": True, "job_id": job_id, "state": state, "already_finished": True}

        job_terminated = False
        with live.lock:
            live.kill_requested = True
            proc = live.proc
            jh = live.job_handle
            degraded = live.job_object_degraded
            if jh is not None:
                job_terminated = terminate_job_only(jh)
        confirmed = not degraded
        if proc is not None:
            if job_terminated:
                try:
                    wait_rc = proc.wait(timeout=5)
                    confirmed = (not degraded) and (wait_rc is not None or proc.poll() is not None)
                except subprocess.TimeoutExpired:
                    terminate_process_tree(proc, None)
                    confirmed = False
            else:
                term_ok = bool(terminate_process_tree(proc, None))
                confirmed = term_ok and (not degraded)
        with live.lock:
            live.kill_confirmed = confirmed

        done = live.done_event.wait(timeout=1.5)
        with live.lock:
            if live.pipe_drain_timed_out or live.job_object_degraded:
                confirmed = False
            elif live.meta.get("tree_kill_confirmed") is False:
                confirmed = False
        if not done and degraded:
            confirmed = False

        meta_after, _, _ = self._load_meta(job_id)
        final_state = (meta_after or {}).get("state") or "killed"
        if isinstance(meta_after, dict) and meta_after.get("tree_kill_confirmed") is False:
            confirmed = False
        _MONITOR_LOGGER.warning(
            f"人工终止任务进程树 [{job_id}] state={final_state} confirmed={confirmed}",
            extra={"event": "job_manual_killed", "job_id": job_id, "pid": (meta_after or meta).get("pid"),
                   "_gw_channel": self._channel_id},
        )
        return {"ok": True, "job_id": job_id, "state": final_state,
                "already_finished": False, "tree_kill_confirmed": confirmed}

    @staticmethod
    def _normalize_category(kind: Any) -> str:
        k = str(kind or "").strip().lower()
        return k if k in ("agent_task", "verify") else "command"

    @staticmethod
    def _past_health(state: str, reason: Any, rc: Any) -> dict[str, Any]:
        labels = {"failed": "执行失败", "timeout": "执行超时", "orphaned": "孤儿进程"}
        if state not in labels and not (state == "completed" and rc not in (None, 0)):
            return {"active_processes": 0}
        label = f"异常终止 ({reason})" if reason else labels.get(state, f"非零退出 (退出码 {rc})")
        return {
            "active_processes": 0, "health_status": "anomaly",
            "anomalies": [{"type": str(reason or state), "label": label, "severity": "critical",
                           "detail": f"任务以 {state} 结束（exit_code={rc}, reason={reason or '-'}）"}],
        }

    def _monitor_item(
        self, row: dict[str, Any], health: dict[str, Any] | None = None, size: int = 0,
    ) -> dict[str, Any]:
        live = health is not None
        kind = row.get("kind") or "command"
        state = (row.get("state") or "running") if live else str(row.get("state") or "")
        pid, reason, rc = row.get("pid"), row.get("kill_reason"), row.get("exit_code")
        if health is None:
            health = self._past_health(state, reason, rc)
        return {
            "job_id": row["job_id"] if live else str(row["job_id"]), "channel": self._channel_id,
            "kind": kind, "category": self._normalize_category(kind), "profile": row.get("profile") or "",
            "project": self._project_name(row) if live else str(row.get("project") or ""),
            "model": str(row.get("model") or ""), "command": str(row.get("command") or "")[:200],
            "state": state, "pid": pid, "pids": health.get("pids") or ([pid] if live and pid else []),
            "active_processes": health.get("active_processes"), "exit_code": rc,
            "duration_ms": int(row.get("duration_ms") or 0), "idle_seconds": float(row.get("idle_seconds") or 0.0),
            "created_at": row.get("created_at"), "finished_at": row.get("finished_at") if live else None,
            "kill_reason": reason, "job_max_s": int(row.get("job_max_s") or 0) if live else 0,
            "output_bytes": int(size), "output_bytes_per_s": health.get("output_bytes_per_s", 0.0),
            "cpu_pct": health.get("cpu_pct"), "io_bytes_per_s": health.get("io_bytes_per_s"),
            "phase": health.get("phase") or state, "repeat_line_streak": int(health.get("repeat_line_streak") or 0),
            "silent_working": bool(health.get("silent_working", False)),
            "health_status": health.get("health_status", "healthy"), "anomalies": health.get("anomalies", []),
        }

    def get_process_monitor_snapshot(self, *, include_finished: bool = True, limit: int = 30) -> list[dict[str, Any]]:
        """返回供 /admin 可视化异常监控面板消费的进程健康与实时指标列表。"""
        cap = max(1, min(int(limit or 30), 1000))
        items = {m["job_id"]: self._monitor_item(m, h, size) for m, h, size in self._live_rows(include_finished)}
        if include_finished:
            for row in self.list_jobs(include_finished=True, limit=cap).get("jobs") or []:
                jid = str(row.get("job_id") or "")
                if jid and jid not in items:
                    items[jid] = self._monitor_item(row)

        def _sort_key(item: dict[str, Any]) -> tuple[int, int, float]:
            is_running = item.get("state") == "running"
            running_rank = 0 if is_running else 1
            hs = item.get("health_status")
            health_rank = (0 if hs == "anomaly" else (1 if hs == "warning" else 2)) if is_running else 0
            return (running_rank, health_rank, -float(item.get("created_at") or 0.0))

        return sorted(items.values(), key=_sort_key)[:cap]

    def kill_all_running(self) -> int:
        """供 /admin 急停「Kill All」调用：并发终止本通道全部运行中作业并同步返回。"""
        with self._lock:
            running_ids = [
                jid for jid, j in self._live.items() if j.meta.get("state") == "running"
            ]
        if not running_ids:
            return 0
        if len(running_ids) == 1:
            return 1 if self.kill_job(running_ids[0]).get("ok") else 0
        count = 0
        with ThreadPoolExecutor(
            max_workers=min(8, len(running_ids)),
            thread_name_prefix="gw-killall",
        ) as pool:
            futs = [pool.submit(self.kill_job, jid) for jid in running_ids]
            for fut in futs:
                try:
                    res = fut.result()
                    if isinstance(res, dict) and res.get("ok"):
                        count += 1
                except Exception:
                    pass
        return count
