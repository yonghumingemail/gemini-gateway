"""统一异步 JSONL 结构化日志引擎（纯标准库，QueueHandler + QueueListener + RotatingFileHandler）。"""

from __future__ import annotations

import copy
import json
import logging
import logging.handlers
import os
import queue
import threading
import time
from contextlib import suppress
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from redact import is_sensitive_key, redact_object, redact_secrets

_QUEUE_MAXSIZE = 4096
_ROTATE_MAX_BYTES = 10 * 1024 * 1024
_ROTATE_BACKUP_COUNT = 5
_LOG_SCAN_CHUNK_BYTES = 64 * 1024
_LOG_MAX_LINE_CARRY_BYTES = 4 * 1024 * 1024

_STATE_LOCK = threading.Lock()
_LISTENER: logging.handlers.QueueListener | None = None
_QUEUE_HANDLER: _BoundedQueueHandler | None = None
_FILE_HANDLER: logging.handlers.RotatingFileHandler | None = None
_LOG_QUEUE: queue.Queue[logging.LogRecord] | None = None
_LOG_PATH: Path | None = None


def _get_rpc_context() -> dict[str, Any]:
    with suppress(Exception):
        from v3_state.telemetry import CURRENT_RPC_CONTEXT
        ctx = CURRENT_RPC_CONTEXT.get()
        if isinstance(ctx, dict):
            return ctx
    return {}


def _message(record):
    try:
        return record.getMessage()
    except Exception:
        return str(record.msg)


_ROLLOVER_RETRY_DELAYS_S: tuple[float, ...] = (0.01, 0.02, 0.04, 0.08, 0.16)
_ROLLOVER_COOLDOWN_S = 30.0


def _redact_extra_value(val: Any, *, key: str | None = None) -> Any:
    """按键值对整体脱敏结构化 extra 字段，保留键名敏感语义（含 token/secret/auth/password/key 等直接遮蔽）。"""
    if key is not None and is_sensitive_key(key, match_substrings=True) and val is not None and val != "":
        low_k = key.strip().lower()
        if low_k == "cookie" and isinstance(val, str) and ("gw_auth=" in val.lower() or "gw_gpt_auth=" in val.lower()):
            return redact_secrets(val)
        return "[REDACTED]"
    return redact_object(val, match_sensitive_key_substrings=True, stringify_unknown=True)


class _WindowsSafeRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """Windows 安全的日志轮转处理器：对 PermissionError/WinError 32 短退避重试，仍失败则重开追加并进入冷却期。"""

    def __init__(
        self, filename: str | os.PathLike[str], mode: str = "a", maxBytes: int = 0,
        backupCount: int = 0, encoding: str | None = None, delay: bool = False,
        errors: str | None = None, *, retry_delays: tuple[float, ...] = _ROLLOVER_RETRY_DELAYS_S,
        cooldown_s: float = _ROLLOVER_COOLDOWN_S,
    ) -> None:
        super().__init__(filename, mode=mode, maxBytes=maxBytes, backupCount=backupCount,
                         encoding=encoding, delay=delay, errors=errors)
        self._rollover_retry_delays: tuple[float, ...] = tuple(retry_delays)
        self._rollover_cooldown_s: float = max(0.0, float(cooldown_s))
        self._rollover_cooldown_until: float = 0.0

    def shouldRollover(self, record: logging.LogRecord) -> int:
        if time.monotonic() < self._rollover_cooldown_until:
            return 0
        return super().shouldRollover(record)

    def doRollover(self) -> None:
        for delay in (*self._rollover_retry_delays, None):
            try:
                super().doRollover()
                self._rollover_cooldown_until = 0.0
                return
            except OSError as exc:
                if not isinstance(exc, PermissionError) and getattr(exc, "winerror", None) != 32:
                    raise
            if delay is not None:
                time.sleep(delay)

        # Keep appending during cooldown after all lock retries fail.
        self._rollover_cooldown_until = time.monotonic() + self._rollover_cooldown_s
        if getattr(self.stream, "closed", False):
            self.stream = None
        if self.stream is None and not self.delay:
            with suppress(OSError):
                self.stream = self._open()


class _JsonlRedactingFormatter(logging.Formatter):
    """在后台 QueueListener 线程统一执行脱敏并输出单行 JSONL。"""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created).isoformat(timespec="milliseconds")
        rid = getattr(record, "_gw_rid", None)
        channel = getattr(record, "_gw_channel", None)
        if rid is None or channel is None:
            ctx = _get_rpc_context()
            if rid is None:
                rid = str(ctx.get("request_id") or "")
            if channel is None:
                channel = str(ctx.get("channel_id") or "")
        event = str(getattr(record, "event", "") or "")
        raw_msg = _message(record)
        detail = self.formatException(record.exc_info) if record.exc_info else record.exc_text
        if detail or record.exc_info:
            raw_msg = f"{raw_msg}\n{detail}" if raw_msg else str(detail)
        payload: dict[str, Any] = {
            "ts": ts, "level": record.levelname, "logger": record.name,
            "rid": redact_secrets(str(rid or "")), "channel": redact_secrets(str(channel or "")),
            "event": redact_secrets(event), "msg": redact_secrets(raw_msg),
        }
        extra_fields: dict[str, Any] = {}
        for extra_key in ("job_id", "task_id", "anomaly_type", "pid", "project", "severity", "bridge_trace"):
            val = getattr(record, extra_key, None)
            if val is not None and val != "":
                extra_fields[extra_key] = val
        if extra_fields:
            redacted_extra = _redact_extra_value(extra_fields)
            if isinstance(redacted_extra, dict):
                payload.update(redacted_extra)
        return json.dumps(payload, ensure_ascii=False, default=str)


class _BoundedQueueHandler(logging.handlers.QueueHandler):
    """有界非阻塞队列处理器：队满优先丢 DEBUG/INFO，保 WARNING+ 并记录 dropped_logs。"""

    def __init__(self, log_queue: queue.Queue[logging.LogRecord]) -> None:
        super().__init__(log_queue)
        self._drop_lock = threading.Lock()
        self.dropped_logs: int = 0

    def prepare(self, record: logging.LogRecord) -> logging.LogRecord:
        # 在调用线程捕获 ContextVar 并冻结可变 args，避免跨线程可变对象竞态；
        # 脱敏与 JSON 序列化仍留在后台线程，避免阻塞热路径
        if record.args:
            record = copy.copy(record)
            record.msg = _message(record)
            record.args = None
        ctx = _get_rpc_context()
        if not hasattr(record, "_gw_rid"):
            setattr(record, "_gw_rid", str(ctx.get("request_id") or ""))
        if not hasattr(record, "_gw_channel"):
            setattr(record, "_gw_channel", str(ctx.get("channel_id") or ""))
        return record

    def _dropped(self):
        with self._drop_lock:
            self.dropped_logs += 1

    def enqueue(self, record: logging.LogRecord) -> None:
        with suppress(queue.Full):
            return self.queue.put_nowait(record)
        if record.levelno >= logging.WARNING:
            # Evict the oldest item for WARNING+, but never wait for a consumer.
            with suppress(queue.Empty):
                self.queue.get_nowait()
                self._dropped()
            with suppress(queue.Full):
                return self.queue.put_nowait(record)
        self._dropped()


def quiet_mcp_loggers() -> None:
    """将高频噪音 MCP 底层 logger 降级为 WARNING。"""
    for name in (
        "mcp.server.lowlevel.server",
        "mcp.server.streamable_http",
        "mcp.server.streamable_http_manager",
    ):
        logging.getLogger(name).setLevel(logging.WARNING)


def init_gateway_logging(data_dir: Path | str, console: bool = False) -> Path:
    """初始化统一异步 JSONL 日志管道，幂等支持重复调用。"""
    global _LISTENER, _QUEUE_HANDLER, _FILE_HANDLER, _LOG_QUEUE, _LOG_PATH
    shutdown_logging()

    logs_dir = Path(data_dir) / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_path = logs_dir / "gateway.jsonl"

    formatter = _JsonlRedactingFormatter()
    file_handler = _WindowsSafeRotatingFileHandler(
        str(log_path), maxBytes=_ROTATE_MAX_BYTES, backupCount=_ROTATE_BACKUP_COUNT, encoding="utf-8",
    )
    sinks: list[logging.Handler] = [file_handler]
    if console:
        sinks.append(logging.StreamHandler())
    for sink in sinks:
        sink.setFormatter(formatter)
    log_queue: queue.Queue[logging.LogRecord] = queue.Queue(maxsize=_QUEUE_MAXSIZE)
    q_handler = _BoundedQueueHandler(log_queue)
    listener = logging.handlers.QueueListener(log_queue, *sinks, respect_handler_level=True)
    listener.start()

    root_logger = logging.getLogger()
    root_logger.addHandler(q_handler)
    if root_logger.level == logging.NOTSET or root_logger.level > logging.INFO:
        root_logger.setLevel(logging.INFO)

    quiet_mcp_loggers()

    with _STATE_LOCK:
        _LISTENER, _QUEUE_HANDLER, _FILE_HANDLER = listener, q_handler, file_handler
        _LOG_QUEUE, _LOG_PATH = log_queue, log_path
    return log_path


def flush_logging(timeout_s: float = 2.0) -> None:
    """等待日志队列排空并刷盘，便于优雅停机与测试断言。"""
    with _STATE_LOCK:
        q, fh = _LOG_QUEUE, _FILE_HANDLER
    if q is not None:
        deadline = time.monotonic() + max(0.05, float(timeout_s))
        while not q.empty() and time.monotonic() < deadline:
            time.sleep(0.005)
    if fh is not None:
        with suppress(Exception):
            fh.flush()


def shutdown_logging() -> None:
    """排空并关闭异步日志监听器与文件句柄，释放 Windows 文件锁。"""
    global _LISTENER, _QUEUE_HANDLER, _FILE_HANDLER, _LOG_QUEUE, _LOG_PATH
    with _STATE_LOCK:
        listener, q_handler = _LISTENER, _QUEUE_HANDLER
        file_handler, log_queue = _FILE_HANDLER, _LOG_QUEUE
        _LISTENER = _QUEUE_HANDLER = _FILE_HANDLER = _LOG_QUEUE = _LOG_PATH = None

    if q_handler is not None:
        with suppress(Exception):
            logging.getLogger().removeHandler(q_handler)
    if listener is not None:
        for _ in range(8):
            try:
                listener.stop()
                break
            except queue.Full:
                if log_queue is not None:
                    with suppress(queue.Empty):
                        log_queue.get_nowait()
            except Exception:
                break
        listener_thread = getattr(listener, "_thread", None)
        if listener_thread is not None and listener_thread.is_alive():
            with suppress(Exception):
                listener_thread.join(timeout=2.0)
    if file_handler is not None:
        with suppress(Exception):
            file_handler.flush()
            file_handler.close()


def get_logging_stats() -> dict[str, Any]:
    """返回统一日志管道的当前运行指标快照。"""
    with _STATE_LOCK:
        q, qh, lp = _LOG_QUEUE, _QUEUE_HANDLER, _LOG_PATH
    return {
        "initialized": q is not None and qh is not None,
        "log_path": str(lp) if lp is not None else "",
        "queue_size": q.qsize() if q is not None else 0,
        "queue_maxsize": _QUEUE_MAXSIZE,
        "dropped_logs": qh.dropped_logs if qh is not None else 0,
    }


def _iter_log_files(logs_dir: Path) -> list[Path]:
    """按时间从新到旧返回所有存在的轮转日志文件（gateway.jsonl -> .1 .. .5 及更高序号）。"""
    primary = logs_dir / "gateway.jsonl"
    regular = [primary, *(logs_dir / f"gateway.jsonl.{i}" for i in range(1, _ROTATE_BACKUP_COUNT + 1))]
    files = [p for p in regular if p.is_file()]
    # Keep the current rotation order even if directory enumeration fails.
    if logs_dir.is_dir():
        seen = {p.name for p in files}
        with suppress(OSError):
            rotated = [(int(p.suffix[1:]), p) for p in logs_dir.iterdir()
                       if p.name not in seen and p.name.startswith("gateway.jsonl.")
                       and p.name[len("gateway.jsonl."):].isdigit() and p.is_file()]
            files.extend(p for _, p in sorted(rotated, key=lambda item: item[0]))
    return files


def _iter_reverse_jsonl_lines(
    path: Path,
    *,
    start_byte_offset: int | None = None,
    chunk_size: int = _LOG_SCAN_CHUNK_BYTES,
) -> Iterator[tuple[str, int]]:
    """逆向 64KB 分块流式扫描 JSONL 文件，按倒序逐行产出 (line_str, line_start_offset)。"""
    if not path.is_file():
        return
    eff_chunk = max(1024, int(chunk_size or _LOG_SCAN_CHUNK_BYTES))
    try:
        with path.open("rb") as fp:
            fp.seek(0, os.SEEK_END)
            file_size = fp.tell()
            pos = file_size if start_byte_offset is None else min(file_size, max(0, int(start_byte_offset)))
            carry = b""

            while pos > 0:
                read_len = min(eff_chunk, pos)
                pos -= read_len
                fp.seek(pos)
                chunk = fp.read(read_len)
                if not chunk:
                    break
                buf = chunk + carry
                parts = buf.split(b"\n")
                carry = parts[0][:_LOG_MAX_LINE_CARRY_BYTES]

                # cur_end points to the segment's exact byte offset; avoid copying all segments.
                cur_end = pos + len(buf)
                for idx in range(len(parts) - 1, 0, -1):
                    seg = parts[idx]
                    line_start = cur_end - len(seg)
                    cur_end = line_start - 1  # 跳过前导 '\n'
                    if seg:
                        yield seg.decode("utf-8", errors="replace"), line_start

            if carry:
                yield carry.decode("utf-8", errors="replace"), 0
    except OSError:
        return


def _safe_file_inode(path: Path) -> int | None:
    try:
        ino = int(path.stat().st_ino)
        return ino if ino > 0 else None
    except OSError:
        return None


def _parse_log_cursor(cursor: str) -> tuple[int, int | None, int | None]:
    parts = str(cursor or "").strip().split(":")
    try:
        file_idx = max(0, int(parts[0]))
        offset = parts[1].strip()
    except (ValueError, IndexError):
        return 0, None, None
    inode = byte_offset = None
    with suppress(ValueError, IndexError):
        inode = max(0, int(parts[2])) or None
    if offset and offset != "-1":
        with suppress(ValueError):
            byte_offset = max(0, int(offset))
    return file_idx, byte_offset, inode


def query_global_logs(
    data_dir: Path | str,
    *,
    level: str = "",
    category: str = "",
    q: str = "",
    job_id: str = "",
    module: str = "",
    since: str = "",
    until: str = "",
    offset: int = 0,
    cursor: str = "",
    limit: int = 200,
    chunk_size: int = _LOG_SCAN_CHUNK_BYTES,
) -> dict[str, Any]:
    """只读逆向分块流式查询全量轮转日志（gateway.jsonl -> .1..5），边读边滤、凑满即停。"""
    cap = max(1, min(int(limit or 200), 1000))
    skip_offset = max(0, int(offset or 0))
    logs_dir = Path(data_dir) / "logs"
    log_files = _iter_log_files(logs_dir)

    level_rank = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "WARN": 30, "ERROR": 40, "CRITICAL": 50}
    min_rank = level_rank.get(str(level or "").strip().upper(), 0)
    cat, query, job, mod = (str(x or "").strip().lower() for x in (category, q, job_id, module))
    since_filter, until_filter = str(since or "").strip(), str(until or "").strip()

    start_file_idx, start_byte_offset, cursor_inode = _parse_log_cursor(cursor)
    if cursor_inode is not None and log_files:
        current = log_files[start_file_idx] if start_file_idx < len(log_files) else None
        if current is None or _safe_file_inode(current) != cursor_inode:
            moved = next((i for i, path in enumerate(log_files) if _safe_file_inode(path) == cursor_inode), None)
            if moved is None:
                start_byte_offset = None
            else:
                start_file_idx = moved

    entries: list[dict[str, Any]] = []
    anomaly_count = 0
    error_count = 0
    matched_skipped = 0
    has_more = False
    last_entry_pos: tuple[int, int, int | None] | None = None

    for file_idx in range(start_file_idx, len(log_files)):
        path = log_files[file_idx]
        cur_ino = _safe_file_inode(path)
        file_start_off = start_byte_offset if file_idx == start_file_idx else None
        rows = _iter_reverse_jsonl_lines(path, start_byte_offset=file_start_off, chunk_size=chunk_size)
        for raw_line, line_offset in rows:
            try:
                obj = json.loads(raw_line.strip())
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            rank = level_rank.get(str(obj.get("level") or "INFO").upper(), 20)
            event, logger, message, jid, anomaly, ts = (
                str(obj.get(key) or "") for key in ("event", "logger", "msg", "job_id", "anomaly_type", "ts")
            )
            event_lower = event.lower()
            is_anomaly = bool(anomaly) or any(key in event_lower for key in ("anomaly", "stall", "loop", "spin", "killed"))
            # Count scanned rows before filtering, but exclude all lookahead after the page fills.
            if len(entries) < cap:
                anomaly_count += int(is_anomaly)
                error_count += int(rank >= 40)
            if rank < min_rank or (mod and mod not in logger.lower()):
                continue
            job_event = logger.startswith("gateway.monitor") or event_lower.startswith("job_")
            if cat == "anomaly" and not (is_anomaly or rank >= 30):
                continue
            if cat == "job" and not (job_event or jid):
                continue
            if cat == "system" and job_event:
                continue
            if ts and ((since_filter and ts < since_filter) or (until_filter and ts > until_filter)):
                continue
            if job and job not in jid.lower() and job not in message.lower():
                continue
            if query and query not in f"{event} {logger} {message} {jid} {anomaly}".lower():
                continue
            if len(entries) >= cap:
                has_more = True
                break

            if matched_skipped < skip_offset:
                matched_skipped += 1
                continue

            entries.append(obj)
            last_entry_pos = (file_idx, line_offset, cur_ino)

        if has_more:
            break

    next_cursor: str | None = None
    if has_more and last_entry_pos is not None:
        f_idx, line_off, f_ino = last_entry_pos
        if line_off <= 0:
            f_idx, line_off = f_idx + 1, -1
            f_ino = _safe_file_inode(log_files[f_idx]) if f_idx < len(log_files) else None
        next_cursor = f"{f_idx}:{line_off}" + (f":{f_ino}" if f_ino is not None else "")

    return {
        "ok": True,
        "count": len(entries),
        "anomaly_count": anomaly_count,
        "error_count": error_count,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "entries": entries,
        "stats": get_logging_stats(),
    }
