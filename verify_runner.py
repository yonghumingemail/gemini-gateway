"""白名单预置验收命令执行器。

设计红线：
1. 绝不接受网页端传入自定义命令或额外命令行参数——网页端只能按别名触发本机在 /admin
   预先登记好的固定命令；
2. 验收命令按规范化项目根路径隔离，A 项目只能跑 A 自己的验收预设；
3. 默认不设硬超时；输出按字符预算缩放，优先保留关键错误和尾部报错堆栈。
"""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import os
import re
import shlex
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

# 可重入锁：保护 verify_profiles.json 读写与进程内按 (path, mtime_ns, size) 快照缓存
_VERIFY_PROFILES_LOCK = threading.RLock()
_VERIFY_PROFILES_CACHE: dict[str, tuple[tuple[int, int], dict[str, dict[str, Any]]]] = {}

from config import JOB_TIMEOUT_MAX_S
from exec_guard import check_accident_guard
from exec_runner import (
    build_direct_or_shell_argv,
    build_exec_env,
    strip_ansi,
)
import path_guard
import win_platform
import redact
from win_job import (
    close_job_handle,
    spawn_in_job_object,
    terminate_job_only,
    terminate_process_tree,
)

if TYPE_CHECKING:
    from jobs import JobManager

_VERIFY_TIMEOUT_S = 0
_VERIFY_JOB_MAX_S = 0
_MAX_OUTPUT_LINES = 60
_MAX_OUTPUT_CHARS = 6000
_MAX_LINE_CARRY = 32768
_COMPACT_PASSTHROUGH_MAX_LINES = 3
_COMPACT_PASSTHROUGH_MAX_CHARS = 240
_COMPACT_TAIL_MAX_CHARS = 160
_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_ERROR_LINE_RE = re.compile(
    r"(?:error\s+CS\d+|warning\s+CS\d+|FAILED|Traceback|SyntaxError:|AssertionError|Error:|Exception:)",
    re.IGNORECASE,
)
# 结构化诊断提取正则：覆盖 C#/Unity/MSBuild、TS/ESLint、Python Traceback、pytest/ruff/mypy
_DIAG_CS_TS_RE = re.compile(
    r"^(?P<file>[^\s:(][^():\r\n]*?\.(?:cs|ts|tsx|js|jsx|cpp|h|hpp))\((?P<line>\d+)(?:,(?P<col>\d+))?\)\s*:\s*(?P<sev>error|warning)\s+(?P<code>[A-Z]+\d+)\s*:\s*(?P<msg>.+)$",
    re.IGNORECASE,
)
_DIAG_PY_TRACE_RE = re.compile(
    r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+)(?:, in (?P<func>[^\r\n]+))?'
)
_DIAG_COLON_RE = re.compile(
    r"^(?P<file>[^\s:][^:\r\n]*?\.(?:py|cs|ts|tsx|js|jsx|go|rs|java|kt|cpp|c|h)):(?P<line>\d+)(?::(?P<col>\d+))?\s*[-:]\s*(?P<msg>.+)$"
)


def _parse_cs_ts_diag(ln: str) -> tuple[dict[str, Any], tuple[str, int, str]] | None:
    m_cs = _DIAG_CS_TS_RE.match(ln)
    if not m_cs:
        return None
    item = {
        "file": m_cs.group("file").replace("\\", "/"),
        "line": int(m_cs.group("line")),
        "col": int(m_cs.group("col")) if m_cs.group("col") else None,
        "severity": m_cs.group("sev").lower(),
        "code": m_cs.group("code"),
        "message": m_cs.group("msg").strip()[:240],
    }
    return item, (item["file"], item["line"], item["code"] or item["message"][:60])


def _parse_colon_diag(ln: str) -> tuple[dict[str, Any], tuple[str, int, str]] | None:
    m_col = _DIAG_COLON_RE.match(ln)
    if not m_col:
        return None
    msg_txt = m_col.group("msg").strip()
    if not _ERROR_LINE_RE.search(msg_txt) and not re.search(r"\b(?:TS|E|F|W|CS)\d+\b", msg_txt):
        return None
    sev = "warning" if "warning" in msg_txt.lower() else "error"
    code_m = re.search(r"\b([A-Z]{1,4}\d{2,5})\b", msg_txt)
    item = {
        "file": m_col.group("file").replace("\\", "/"),
        "line": int(m_col.group("line")),
        "col": int(m_col.group("col")) if m_col.group("col") else None,
        "severity": sev,
        "code": code_m.group(1) if code_m else None,
        "message": msg_txt[:240],
    }
    return item, (item["file"], item["line"], item["code"] or item["message"][:60])


def _exception_line(line: str) -> bool:
    return not line.startswith("File ") and any(
        token in line for token in ("Error:", "Exception:", "SyntaxError", "AssertionError")
    )


def _diagnostic_line(raw: str, *, streaming=False):
    """统一匹配优先级；Python 帧等向后 3 行补齐消息后再计算去重键。"""
    line = raw.strip()
    if not line:
        return None
    parsed = _parse_cs_ts_diag(line)
    if parsed is not None:
        return parsed
    frame = _DIAG_PY_TRACE_RE.match(raw)
    if not frame:
        return _parse_colon_diag(line)
    name = frame.group("func")
    func = name.strip() if name else None
    return {
        "file": frame.group("file").replace("\\", "/"), "line": int(frame.group("line")),
        "col": None, "severity": "error", "code": func,
        "message": f"in {func}" if (func if streaming else name) else "traceback",
    }, None


def extract_diagnostics(text: str, limit: int = 20) -> list[dict[str, Any]]:
    """从构建/测试终态输出提取结构化错误定位，保留日志顺序。"""
    lines = text.splitlines() if text else []
    out, seen = [], set()
    for idx, line in enumerate(lines):
        if len(out) >= limit:
            break
        parsed = _diagnostic_line(line)
        if not parsed:
            continue
        item, key = parsed
        if key is None:
            for candidate in lines[idx + 1:idx + 4]:
                if _exception_line(candidate.strip()):
                    item["message"] = candidate.strip()[:240]
                    break
            key = (item["file"], item["line"], item["message"][:60])
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _decode_stream(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("gb18030", errors="replace")


def _cap_output(text: str, limit: int, truncated: bool) -> tuple[str, bool]:
    """错误优先摘要和旧日志回退都要保留顶部错误及尾部摘要。"""
    if len(text) <= limit:
        return text, truncated
    marker = "\n... [字符超限，已截断中间输出] ...\n"
    available = max(0, limit - len(marker))
    head = int(available * 0.65)
    tail = available - head
    return (text[:head] + marker + text[-tail:] if tail else text[:limit]), True


def _error_excerpt(errors, tail, total, limit):
    last = list(tail)[-max(10, limit - len(errors) - 1):]
    omitted = max(0, total - len(errors) - len(last))
    return [*errors, f"... [errors_first: 已提取 {len(errors)} 条关键行，省略其余 {omitted} 行] ...", *last]


class StreamingDiagnosticCollector:
    """行级流式诊断与 errors_first 单遍状态机。

    为什么这么改：
    旧路径在作业终态通过 read_log_text 二次全量读盘后再扫描全量文本提取 errors_first 与 diagnostics，
    大日志下耗时 80-350ms 且产生额外内存拷贝。流式状态机在管道采集期间单遍增量维护：
    - 首 15 行 + 前 35 条错误行 + 尾 45 行（以及总行数 <= 60 时的完整行缓冲）
    - 前 20 条去重结构化诊断（含 Python Traceback 最多 3 行前瞻异常消息）
    终态直接 O(1) 产出结果，彻底消除二次读盘。
    """

    def __init__(
        self,
        *,
        diag_limit: int = 20,
        head_limit: int | None = None,
        error_limit: int | None = None,
        tail_limit: int | None = None,
        max_output_chars: int = _MAX_OUTPUT_CHARS,
        max_output_lines: int | None = None,
    ) -> None:
        self._max_output_chars = max(500, int(max_output_chars or _MAX_OUTPUT_CHARS))
        scale = max(1.0, self._max_output_chars / float(_MAX_OUTPUT_CHARS))
        self._max_output_lines = (
            max(1, int(max_output_lines))
            if max_output_lines is not None
            else max(_MAX_OUTPUT_LINES, int(round(_MAX_OUTPUT_LINES * scale)))
        )
        self._diag_limit = max(1, int(diag_limit))
        self._head_limit = (
            max(1, int(head_limit))
            if head_limit is not None
            else max(15, int(round(15 * scale)))
        )
        self._error_limit = (
            max(1, int(error_limit))
            if error_limit is not None
            else max(35, int(round(35 * scale)))
        )
        self._tail_limit = (
            max(1, int(tail_limit))
            if tail_limit is not None
            else max(45, int(round(45 * scale)))
        )

        self.total_lines: int = 0
        self.total_bytes: int = 0
        self._small_lines: list[str] | None = []
        self._small_chars: int = 0
        self._head_lines: list[str] = []
        self._error_lines: list[str] = []
        self._tail_lines: deque[str] = deque(maxlen=self._tail_limit)

        self._diagnostics: list[dict[str, Any]] = []
        self._diag_seen: set[tuple[str, int, str]] = set()
        # 待补齐异常消息的 Python Traceback 帧：[(diag_item, remaining_lookahead_lines)]
        self._pending_py_frames: list[tuple[dict[str, Any], int]] = []

        self._byte_carry = b""
        self._line_carry = ""
        self._stream_started = False
        self._flushed = False
        self._lock = threading.Lock()

    @staticmethod
    def _fold_cr(line: str) -> str:
        if "\r" not in line:
            return line
        segments = [seg for seg in line.split("\r") if seg != ""]
        return segments[-1] if segments else ""

    def _commit_py_frame(self, item: dict[str, Any]) -> None:
        if len(self._diagnostics) >= self._diag_limit:
            return
        key = (item["file"], item["line"], item["message"][:60])
        if key not in self._diag_seen:
            self._diag_seen.add(key)
            self._diagnostics.append(item)

    def _process_line_locked(self, raw_line: str) -> None:
        line = strip_ansi(self._fold_cr(raw_line))
        self.total_lines += 1

        if self._small_lines is not None:
            self._small_chars += len(line) + 1
            if self.total_lines <= self._max_output_lines and self._small_chars <= self._max_output_chars * 2:
                self._small_lines.append(line)
            else:
                self._small_lines = None

        if len(self._head_lines) < self._head_limit:
            self._head_lines.append(line)
        if len(self._error_lines) < self._error_limit and _ERROR_LINE_RE.search(line):
            self._error_lines.append(line)
        self._tail_lines.append(line)

        ln = line.strip()

        # 先尝试用当前行补齐待决 Python Traceback 帧的异常消息（最多向后看 3 行）
        if self._pending_py_frames:
            next_pending: list[tuple[dict[str, Any], int]] = []
            is_exc_line = _exception_line(ln)
            for item, rem in self._pending_py_frames:
                if is_exc_line:
                    item["message"] = ln[:240]
                    self._commit_py_frame(item)
                elif rem <= 1:
                    self._commit_py_frame(item)
                else:
                    next_pending.append((item, rem - 1))
            self._pending_py_frames = next_pending

        if len(self._diagnostics) + len(self._pending_py_frames) >= self._diag_limit:
            return
        parsed = _diagnostic_line(line, streaming=True)
        if parsed is None:
            return
        item, key = parsed
        if key is None:
            self._pending_py_frames.append((item, 3))
        elif key not in self._diag_seen:
            self._diag_seen.add(key)
            self._diagnostics.append(item)

    def _normalize_text_locked(self, text: str) -> str:
        if not self._stream_started:
            self._stream_started = True
            text = text.lstrip("\ufeff")
        return text.replace("\r\n", "\n")

    def _feed_text_locked(self, text: str) -> None:
        parts = (self._line_carry + self._normalize_text_locked(text)).split("\n")
        self._line_carry = parts.pop()
        for line in parts:
            self._process_line_locked(line)
        if len(self._line_carry) > _MAX_LINE_CARRY:
            # 无换行巨行按上限强制冲刷，避免后续 chunk 触发平方级字符串拼接。
            self._process_line_locked(self._line_carry[:_MAX_LINE_CARRY])
            self._line_carry = ""

    def feed_text(self, text: str) -> None:
        if text:
            with self._lock:
                self._feed_text_locked(text)

    def feed_bytes(self, chunk: bytes) -> None:
        if not chunk:
            return
        from exec_runner import trim_utf8_boundary

        with self._lock:
            self.total_bytes += len(chunk)
            combined = self._byte_carry + chunk
            valid, used = trim_utf8_boundary(combined)
            self._byte_carry = combined[used:]
            if len(self._byte_carry) > _MAX_LINE_CARRY:
                self._byte_carry = self._byte_carry[-_MAX_LINE_CARRY:]
            if valid:
                self._feed_text_locked(_decode_stream(valid))

    def flush(self) -> None:
        with self._lock:
            if self._flushed:
                return
            self._flushed = True
            if self._byte_carry:
                self._line_carry += self._normalize_text_locked(_decode_stream(self._byte_carry))
                self._byte_carry = b""
            if self._line_carry:
                for raw_line in self._line_carry.split("\n"):
                    self._process_line_locked(raw_line)
                self._line_carry = ""
            if self._pending_py_frames:
                for item, _ in self._pending_py_frames:
                    self._commit_py_frame(item)
                self._pending_py_frames = []

    def build_errors_first(self, max_chars: int | None = None) -> tuple[str, bool]:
        self.flush()
        with self._lock:
            truncated = False
            if self._small_lines is not None and not (
                self._error_lines and self.total_lines > _MAX_OUTPUT_LINES
            ):
                lines = list(self._small_lines)
            elif self._error_lines:
                picked_err = list(self._error_lines[: self._error_limit])
                lines = _error_excerpt(picked_err, self._tail_lines, self.total_lines, self._max_output_lines)
                truncated = True
            else:
                tail_lines = list(self._tail_lines)[-self._tail_limit :]
                lines = (
                    list(self._head_lines[: self._head_limit])
                    + [f"... [已截断中间 {max(0, self.total_lines - self._max_output_lines)} 行] ..."]
                    + tail_lines
                )
                truncated = True

        # 拼装完成后仅执行单次脱敏，避免对被丢弃的中间海量日志行做无意义正则扫描
        joined = redact.redact_secrets("\n".join(lines)).strip()
        eff_max = self._max_output_chars if max_chars is None else int(max_chars or self._max_output_chars)
        return _cap_output(joined, max(500, eff_max), truncated)

    def get_diagnostics(self) -> list[dict[str, Any]]:
        self.flush()
        with self._lock:
            out: list[dict[str, Any]] = []
            for item in self._diagnostics[: self._diag_limit]:
                cloned = dict(item)
                if isinstance(cloned.get("message"), str):
                    cloned["message"] = redact.redact_secrets(cloned["message"])
                out.append(cloned)
            return out

    def snapshot(self, max_chars: int | None = None) -> dict[str, Any]:
        output, truncated = self.build_errors_first(max_chars=max_chars)
        return {
            "output": output,
            "truncated": truncated,
            "diagnostics": self.get_diagnostics(),
            "total_bytes": self.total_bytes,
            "total_lines": self.total_lines,
        }


_DIAG_NOISE_DIRS = frozenset(
    {
        ".venv",
        "venv",
        "site-packages",
        "node_modules",
        "library",
        "temp",
        "obj",
        "__pycache__",
        ".git",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
    }
)
_DIAG_MAX_FILE_BYTES = 5 * 1024 * 1024


def _resolve_diag_safe_file(
    project_root: Path, real_root: Path, abs_root: Path, raw_file: str
) -> tuple[Path, str] | None:
    """对单条诊断路径执行 1-3 道防线（根边界、符号链接/NTFS Junction、敏感黑名单），失败返回 None。"""
    cleaned = (raw_file or "").strip()
    if not cleaned:
        return None

    raw_path = Path(cleaned)
    if raw_path.is_absolute() or raw_path.drive or raw_path.root:
        real_candidate = Path(os.path.realpath(raw_path))
        if not real_candidate.is_relative_to(real_root):
            return None
        abs_raw = Path(os.path.abspath(raw_path))
        if abs_raw.is_relative_to(real_root):
            rel_obj = abs_raw.relative_to(real_root)
        elif abs_raw.is_relative_to(abs_root):
            rel_obj = abs_raw.relative_to(abs_root)
        else:
            return None
    else:
        rel_obj = raw_path

    # 逐级检查未解析路径片段，100% 拦截项目内符号链接与 Windows NTFS Junction，同时阻断 ../ 逃逸
    cur = real_root
    for part in rel_obj.parts:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            if not cur.is_relative_to(real_root):
                return None
            continue
        cur = cur / part
        if path_guard._is_link_or_junction(cur):
            return None

    real_target = Path(os.path.realpath(cur))
    if not real_target.is_relative_to(real_root):
        return None
    if os.path.normcase(str(real_target)) != os.path.normcase(str(cur)):
        return None

    rel_posix = real_target.relative_to(real_root).as_posix()
    if not rel_posix or rel_posix == ".":
        return None

    # 统一再过 path_guard.resolve_safe_path 与 is_sensitive_path
    safe_target = path_guard.resolve_safe_path(project_root, rel_posix)
    if path_guard.is_sensitive_path(project_root, safe_target):
        return None

    # 第 4 道防线（目录部分）：过滤噪声/依赖/缓存目录
    rel_parts = Path(rel_posix).parts
    if any(part.lower() in _DIAG_NOISE_DIRS for part in rel_parts[:-1]):
        return None
    if not safe_target.is_file():
        return None

    return safe_target, rel_posix


_PEM_BEGIN_RE = redact._PEM_BEGIN_RE
_PEM_END_RE = redact._PEM_END_RE


def _format_and_redact_window(file_lines: list[str], start_line: int, end_line: int) -> str:
    """格式化带行号片段并执行第 5 道防线凭据脱敏（兼容行首环境变量与跨行/截断 PEM 私钥）。

    为什么这么改：
    1. PEM 预扫先做 `"-----BEGIN " in prefix` 快速短路，绝大多数不含私钥的源码直接跳过逐行正则扫描；
    2. 窗口内非 PEM 行先保留原始行文本拼装，整窗完成后仅执行**单次** redact.redact_secrets，
       再回贴 `ln| ` 行号前缀（同时保持 `_ENV_SECRET_RE` 的行首 `^` 锚点语义不变）。
    """
    in_pem = False
    prefix_end = max(0, start_line - 1)
    if prefix_end > 0:
        prefix = "\n".join(file_lines[:prefix_end])
        if "-----BEGIN " in prefix:
            for prev_line in file_lines[:prefix_end]:
                if "-----" not in prev_line:
                    continue
                last_begin = -1
                for m in _PEM_BEGIN_RE.finditer(prev_line):
                    last_begin = m.start()
                last_end = -1
                for m in _PEM_END_RE.finditer(prev_line):
                    last_end = m.start()
                if last_begin != -1 or last_end != -1:
                    in_pem = last_begin > last_end

    # 每项为 (line_no | None, raw_text)；PEM 块折叠项的 line_no 为 None
    entries: list[tuple[int | None, str]] = []
    pem_start_idx = 0 if in_pem else -1

    for ln in range(start_line, end_line + 1):
        line_text = file_lines[ln - 1]
        has_pem_marker = "PRIVATE KEY-----" in line_text or "PRIVATE KEY BLOCK-----" in line_text
        m_begin = _PEM_BEGIN_RE.search(line_text) if has_pem_marker else None
        m_end = _PEM_END_RE.search(line_text) if has_pem_marker else None
        if not m_begin and not m_end:
            entries.append((ln, line_text))
            continue

        if m_end and (not m_begin or m_end.start() < m_begin.start()):
            # 结束当前 PEM 块（含窗口前预扫进入与孤立 END）：窗口起点或 BEGIN 起至该 END 全部脱敏
            if in_pem and pem_start_idx >= 0:
                entries[pem_start_idx:] = [(None, "[REDACTED_PRIVATE_KEY]")]
            else:
                entries = [(None, "[REDACTED_PRIVATE_KEY]")]
            in_pem = False
            pem_start_idx = -1

            if m_begin:
                # 同行 END...BEGIN：仅保留 BEGIN 及之后片段进入新 PEM 状态，不再回填 END 前原文
                tail_from_begin = line_text[m_begin.start():]
                if _PEM_END_RE.search(tail_from_begin):
                    entries.append((ln, tail_from_begin))
                else:
                    pem_start_idx = len(entries)
                    in_pem = True
                    entries.append((ln, tail_from_begin))
            else:
                trailing = line_text[m_end.end():]
                if trailing.strip():
                    entries.append((ln, trailing))
        elif m_begin:
            if m_end and m_begin.start() < m_end.start():
                entries.append((ln, line_text))
                in_pem = False
                pem_start_idx = -1
            else:
                if not in_pem:
                    pem_start_idx = len(entries)
                    in_pem = True
                entries.append((ln, line_text))

    if in_pem and pem_start_idx >= 0:
        # 窗口内存在未闭合 BEGIN（含超长 PEM 私钥中部窗口）：直至窗口末尾全部脱敏
        entries[pem_start_idx:] = [(None, "[REDACTED_PRIVATE_KEY]")]

    if not entries:
        return ""

    # 窗口行拼装完成后仅执行单次脱敏，再回贴行号前缀
    raw_block = "\n".join(text for _, text in entries)
    redacted_block = redact.redact_secrets(raw_block)
    redacted_lines = redacted_block.split("\n")
    if len(redacted_lines) == len(entries):
        out_lines = [
            f"{ln}| {rline}" if ln is not None else rline
            for (ln, _), rline in zip(entries, redacted_lines)
        ]
        return "\n".join(out_lines)
    return redacted_block


def _read_diag_lines(path: Path) -> list[str] | None:
    try:
        if path.stat().st_size > _DIAG_MAX_FILE_BYTES:
            return None
        with path.open("rb") as fh:
            head = fh.read(8192)
            if b"\x00" in head:
                return None
            return (head + fh.read()).decode("utf-8", errors="replace").splitlines()
    except Exception:
        return None


def attach_diagnostic_contexts(
    project_root: Path,
    diagnostics: list[dict[str, Any]],
    *,
    context_lines: int = 15,
    max_items: int = 4,
    max_total_chars: int = 12000,
) -> list[dict[str, Any]]:
    """为诊断报错自动内联项目内源码上下文片段（±context_lines），严格执行 5 道安全防线。

    受环境变量 GW_ENABLE_DIAG_INLINE 控制（默认 "1" 开启，设为 "0"/"false" 关闭）。
    任一防线不通过或 I/O 异常均静默跳过，绝不抛异常。
    """
    try:
        flag = os.environ.get("GW_ENABLE_DIAG_INLINE", "1").strip().lower()
        if flag in ("0", "false", "no", "off"):
            return []
        if not diagnostics or max_items <= 0 or max_total_chars <= 0:
            return []

        real_root = Path(os.path.realpath(project_root))
        abs_root = Path(os.path.abspath(project_root))
        if not real_root.is_dir():
            return []

        ctx = max(0, int(context_lines))
        # 先按原始文件字符串内存聚合报错行号，再按 max_items 懒校验，避免为被截断的尾部诊断做多余文件系统校验
        raw_groups: dict[str, set[int]] = {}
        for diag in diagnostics:
            if not isinstance(diag, dict):
                continue
            raw_file = diag.get("file")
            raw_line = diag.get("line")
            if not isinstance(raw_file, str) or not raw_file.strip():
                continue
            try:
                err_line = int(raw_line)
            except (TypeError, ValueError):
                continue
            if err_line > 0:
                raw_groups.setdefault(raw_file.strip(), set()).add(err_line)

        # 字典按首次出现顺序遍历，按路径别名复用同一份源文件。
        file_lines_cache: dict[str, list[str] | None] = {}

        results: list[dict[str, Any]] = []
        used_chars = 0

        for cleaned_raw, err_numbers in raw_groups.items():
            if len(results) >= max_items or used_chars >= max_total_chars:
                break

            try:
                resolved = _resolve_diag_safe_file(project_root, real_root, abs_root, cleaned_raw)
            except Exception:
                continue
            if resolved is None:
                continue

            safe_target, rel_posix = resolved
            if rel_posix not in file_lines_cache:
                file_lines_cache[rel_posix] = _read_diag_lines(safe_target)

            file_lines = file_lines_cache[rel_posix]
            if not file_lines:
                continue
            total_lines = len(file_lines)

            # 对同一文件内相近报错行的 ±context_lines 窗口做自动合并
            windows: list[tuple[int, int, list[int]]] = []
            for err_line in sorted(err_numbers):
                clamped = min(err_line, total_lines)
                s = max(1, clamped - ctx)
                e = min(total_lines, clamped + ctx)
                if windows and s <= windows[-1][1] + 1:
                    prev_s, prev_e, prev_lines = windows[-1]
                    windows[-1] = (prev_s, max(prev_e, e), prev_lines + [err_line])
                else:
                    windows.append((s, e, [err_line]))

            for start_line, end_line, err_lines in windows:
                if len(results) >= max_items or used_chars >= max_total_chars:
                    break
                snippet = _format_and_redact_window(file_lines, start_line, end_line)
                remaining = max_total_chars - used_chars
                if len(snippet) > remaining:
                    if remaining < 64:
                        return results
                    marker = "\n... [truncated]"
                    snippet = snippet[: remaining - len(marker)] + marker
                results.append({
                    "path": rel_posix, "lines": err_lines, "start_line": start_line,
                    "end_line": end_line, "snippet": snippet,
                })
                used_chars += len(snippet)

        return results
    except Exception:
        return []


def _norm_root(project_root: Path | str) -> str:
    return os.path.normcase(os.path.realpath(str(project_root)))


def _store_path(data_dir: Path) -> Path:
    return Path(data_dir) / "verify_profiles.json"


def _format_display_command(argv: list[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(argv)
    return shlex.join(argv)


def _parse_profile_entry(raw_entry: Any) -> tuple[str | None, list[str] | None, str | None]:
    """解析单条 verify_profiles.json 配置，兼容旧字符串与 {command, argv} 结构化对象。"""
    if isinstance(raw_entry, str):
        cmd = raw_entry.strip()
        if not cmd:
            return None, None, "command 不能为空"
        return cmd, None, None

    if isinstance(raw_entry, dict):
        has_argv = "argv" in raw_entry and raw_entry["argv"] is not None
        explicit_argv: list[str] | None = None
        if has_argv:
            raw_argv = raw_entry["argv"]
            if (
                not isinstance(raw_argv, list)
                or len(raw_argv) == 0
                or not all(isinstance(x, str) for x in raw_argv)
                or not raw_argv[0].strip()
            ):
                return None, None, "argv 必须为非空字符串列表且首项不能为空"
            explicit_argv = list(raw_argv)

        raw_cmd = raw_entry.get("command")
        display_cmd = raw_cmd.strip() if isinstance(raw_cmd, str) and raw_cmd.strip() else ""
        if explicit_argv is not None:
            if not display_cmd:
                display_cmd = _format_display_command(explicit_argv)
            return display_cmd, explicit_argv, None

        if display_cmd:
            return display_cmd, None, None
        return None, None, "profile 必须包含非空 command 或 argv"

    return None, None, "profile 配置格式无效"


def _profiles_cache_key(path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _clone_all_raw(mapping: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """返回隔离副本，避免调用方原地修改污染进程内缓存。"""
    cloned: dict[str, dict[str, Any]] = {}
    for root_key, bucket in mapping.items():
        bucket_copy: dict[str, Any] = {}
        for pn, entry in bucket.items():
            if isinstance(entry, dict):
                entry_copy = dict(entry)
                if isinstance(entry_copy.get("argv"), list):
                    entry_copy["argv"] = list(entry_copy["argv"])
                bucket_copy[pn] = entry_copy
            else:
                bucket_copy[pn] = entry
        cloned[root_key] = bucket_copy
    return cloned


_INVALID_PROFILES = "验收预设文件损坏或不可读，已拒绝覆盖，请先修复 verify_profiles.json"


def _unique_profile_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError(_INVALID_PROFILES)
    return fields


def _load_all_raw(data_dir: Path, *, for_update: bool = False) -> dict[str, dict[str, Any]]:
    path = _store_path(data_dir)
    key = _profiles_cache_key(path)
    with _VERIFY_PROFILES_LOCK:
        try:
            st = path.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except FileNotFoundError:
            _VERIFY_PROFILES_CACHE.pop(key, None)
            return {}
        except OSError as exc:
            _VERIFY_PROFILES_CACHE.pop(key, None)
            if for_update:
                raise ValueError(_INVALID_PROFILES) from exc
            return {}
        cached = _VERIFY_PROFILES_CACHE.get(key)
        # 只读查询可忽略单条坏记录，写回前必须重新检查完整原文，避免覆盖被过滤的内容。
        if not for_update and cached is not None and cached[0] == sig:
            return _clone_all_raw(cached[1])
        try:
            raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_profile_fields)
            if not isinstance(raw, dict):
                raise ValueError(_INVALID_PROFILES)
            out: dict[str, dict[str, Any]] = {}
            for k, v in raw.items():
                root = _norm_root(k)
                if not k.strip() or root in out or not isinstance(v, dict):
                    if for_update:
                        raise ValueError(_INVALID_PROFILES)
                    continue
                bucket = {}
                for pn, entry in v.items():
                    key_name = pn.strip()
                    if for_update and (not key_name or key_name in bucket or _parse_profile_entry(entry)[2]):
                        raise ValueError(_INVALID_PROFILES)
                    if key_name and isinstance(entry, (str, dict)):
                        bucket[key_name] = entry
                out[root] = bucket
            after = path.stat()
            if sig != (after.st_mtime_ns, after.st_size):
                raise ValueError(_INVALID_PROFILES)
            _VERIFY_PROFILES_CACHE[key] = (sig, _clone_all_raw(out))
            return out
        except (ValueError, OSError, RecursionError) as exc:
            _VERIFY_PROFILES_CACHE.pop(key, None)
            if for_update:
                raise ValueError(_INVALID_PROFILES) from exc
            return {}


def _load_all(data_dir: Path) -> dict[str, dict[str, str]]:
    raw_map = _load_all_raw(data_dir)
    out: dict[str, dict[str, str]] = {}
    for norm_root, bucket in raw_map.items():
        parsed_bucket: dict[str, str] = {}
        for pn, entry in bucket.items():
            display_cmd, _argv, err = _parse_profile_entry(entry)
            if err is None and display_cmd:
                parsed_bucket[pn] = display_cmd
        if parsed_bucket:
            out[norm_root] = parsed_bucket
    return out


def _save_all(data_dir: Path, mapping: dict[str, dict[str, Any]]) -> None:
    path = _store_path(data_dir)
    key = _profiles_cache_key(path)
    with _VERIFY_PROFILES_LOCK:
        win_platform.atomic_write_text(
            path,
            json.dumps(mapping, ensure_ascii=False, indent=2) + "\n",
        )
        # 写盘后主动刷新进程内缓存，避免紧随其后的读取再次解析 JSON
        try:
            st_after = path.stat()
            _VERIFY_PROFILES_CACHE[key] = ((st_after.st_mtime_ns, st_after.st_size), _clone_all_raw(mapping))
        except OSError:
            _VERIFY_PROFILES_CACHE.pop(key, None)


def load_verify_profiles(data_dir: Path, project_root: Path) -> dict[str, dict[str, Any]]:
    """加载指定项目的结构化验收预设映射：{name: {'command': str, 'argv': list[str] | None}}。"""
    with _VERIFY_PROFILES_LOCK:
        bucket = _load_all_raw(data_dir).get(_norm_root(project_root), {})
    out: dict[str, dict[str, Any]] = {}
    for pn, entry in bucket.items():
        display_cmd, explicit_argv, err = _parse_profile_entry(entry)
        if err is None and display_cmd:
            out[pn] = {
                "command": display_cmd,
                "argv": explicit_argv,
            }
    return out


def get_project_profiles(data_dir: Path, project_root: Path) -> dict[str, str]:
    with _VERIFY_PROFILES_LOCK:
        return dict(_load_all(data_dir).get(_norm_root(project_root), {}))


def add_project_profile(
    data_dir: Path, project_root: Path, name: str, command: str
) -> str | None:
    """为指定项目新增或覆盖一条验收预设；返回错误信息，None 表示成功。"""
    clean_name = (name or "").strip()
    clean_cmd = (command or "").strip()
    if not _PROFILE_NAME_RE.match(clean_name):
        return "预设名仅允许 1-32 位字母、数字、下划线或短横线（如 syntax / test / build）"
    if not clean_cmd or len(clean_cmd) > 500:
        return "命令不能为空且长度不得超过 500 字符"
    with _VERIFY_PROFILES_LOCK:
        try:
            mapping = _load_all_raw(data_dir, for_update=True)
        except ValueError:
            return _INVALID_PROFILES
        key = _norm_root(project_root)
        bucket = mapping.setdefault(key, {})
        bucket[clean_name] = clean_cmd
        _save_all(data_dir, mapping)
    return None


def remove_project_profile(data_dir: Path, project_root: Path, name: str) -> str | None:
    clean_name = (name or "").strip()
    if not clean_name:
        return
    with _VERIFY_PROFILES_LOCK:
        try:
            mapping = _load_all_raw(data_dir, for_update=True)
        except ValueError:
            return _INVALID_PROFILES
        key = _norm_root(project_root)
        bucket = mapping.get(key)
        if bucket and clean_name in bucket:
            bucket.pop(clean_name, None)
            if not bucket:
                mapping.pop(key, None)
            _save_all(data_dir, mapping)


def _trim_output(text: str, max_chars: int = _MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    char_limit = max(500, int(max_chars or _MAX_OUTPUT_CHARS))
    scale = max(1.0, char_limit / float(_MAX_OUTPUT_CHARS))
    line_limit = max(_MAX_OUTPUT_LINES, int(round(_MAX_OUTPUT_LINES * scale)))
    err_limit = max(35, int(round(35 * scale)))
    head_limit = max(15, int(round(15 * scale)))
    tail_limit = max(45, int(round(45 * scale)))

    lines = text.splitlines()
    truncated = False
    errors = [line for line in lines if _ERROR_LINE_RE.search(line)] if len(lines) > _MAX_OUTPUT_LINES else []
    if errors:
        lines = _error_excerpt(errors[:err_limit], lines, len(lines), line_limit)
        truncated = True
    elif len(lines) > line_limit:
        # 未命中显式错误行时按字符预算缩放后的行上限退回首部 + 尾部摘要
        lines = (
            lines[:head_limit]
            + [f"... [已截断中间 {len(lines) - line_limit} 行] ..."]
            + lines[-tail_limit:]
        )
        truncated = True

    return _cap_output("\n".join(lines), char_limit, truncated)


def _normalize_output_mode(output_mode: str | None) -> str:
    mode = (output_mode or "full").strip().lower()
    return "compact" if mode == "compact" else "full"


def format_compact_pass_output(
    profile: str,
    output: str,
    exit_code: int,
    duration_ms: int | float | None,
    *,
    total_lines: int | None = None,
    total_bytes: int | None = None,
) -> str:
    """将绿灯验收输出格式化为 compact 模式：短输出直通，长输出折叠为 1 行摘要。

    安全铁律：必须先完成 redact_secrets 脱敏后再提取与截断尾行，避免截断破坏脱敏匹配。
    """
    safe_output = redact.redact_secrets(strip_ansi(output or "")).strip()
    lines = safe_output.splitlines() if safe_output else []
    if (
        len(lines) <= _COMPACT_PASSTHROUGH_MAX_LINES
        and len(safe_output) <= _COMPACT_PASSTHROUGH_MAX_CHARS
    ):
        return safe_output

    line_count = int(total_lines) if total_lines is not None and int(total_lines) > 0 else len(lines)
    byte_count = int(total_bytes) if total_bytes is not None and int(total_bytes) > 0 else len(safe_output.encode("utf-8"))
    dur_ms = max(0, int(duration_ms or 0))
    last_nonempty = next((line.strip() for line in reversed(lines) if line.strip()), "")
    if len(last_nonempty) > _COMPACT_TAIL_MAX_CHARS:
        last_nonempty = last_nonempty[: _COMPACT_TAIL_MAX_CHARS - 3].rstrip() + "..."
    label = (profile or "verify").strip() or "verify"
    header = (
        f"PASS [{label}] exit={int(exit_code)} duration={dur_ms}ms "
        f"lines={line_count} bytes={byte_count}"
    )
    if last_nonempty:
        return f"{header} | {last_nonempty}"
    return header


def _resolve_verify_spec(
    data_dir: Path, project_root: Path, profile: str = ""
) -> tuple[str | None, str | None, list[str] | None, Path | None, dict[str, Any] | None]:
    """解析验收预设规格，同时兼容旧 command 字符串与新结构化 argv，并统一过 exec_guard 校验。"""
    with _VERIFY_PROFILES_LOCK:
        raw_bucket = dict(_load_all_raw(data_dir).get(_norm_root(project_root), {}))

    def fail(message):
        return None, None, None, None, {"ok": False, "error": message}

    if not raw_bucket:
        return fail("当前主项目尚未配置白名单验收命令。请在本机 /admin 控制台的「白名单验收命令」区块添加预设后再调用。")

    chosen = (profile or "").strip()
    if not chosen:
        if len(raw_bucket) == 1:
            chosen = next(iter(raw_bucket))
        else:
            return fail(f"当前项目有多个验收预设，请通过 profile 指定其一：{sorted(raw_bucket.keys())}")

    if chosen not in raw_bucket:
        return fail(f"未找到验收预设 {chosen!r}，可用预设：{sorted(raw_bucket.keys())}")

    display_cmd, explicit_argv, parse_err = _parse_profile_entry(raw_bucket[chosen])
    if parse_err is not None or not display_cmd:
        return fail(f"验收预设 {chosen!r} 配置无效：{parse_err or '命令不能为空'}")

    guard_err = check_accident_guard(display_cmd)
    if guard_err is None and explicit_argv is not None:
        guard_err = check_accident_guard(_format_display_command(explicit_argv))
    if guard_err is not None:
        return fail(f"验收预设 {chosen!r} 被安全门禁拦截：{guard_err}")

    root = Path(os.path.realpath(project_root))
    if not root.is_dir():
        return fail(f"项目目录不存在：{root}")

    return chosen, display_cmd, explicit_argv, root, None


def _resolve_verify_command(
    data_dir: Path, project_root: Path, profile: str = ""
) -> tuple[str | None, str | None, Path | None, dict[str, Any] | None]:
    chosen, command, _explicit_argv, root, err_res = _resolve_verify_spec(
        data_dir, project_root, profile
    )
    return chosen, command, root, err_res


_DEFAULT_RESOLVE_VERIFY_COMMAND = _resolve_verify_command


def _verify_result(root, chosen, exit_code, duration_ms, summary, output_mode, *, job=None, error=None):
    """仅成功态可折叠；同步和作业路径共用失败输出、诊断上下文与脱敏后的摘要。"""
    ok = error is None and exit_code == 0 and (job is None or job["state"] == "completed")
    output = summary["output"]
    truncated = summary["truncated"]
    if ok and _normalize_output_mode(output_mode) == "compact":
        output = format_compact_pass_output(
            chosen, output, int(exit_code or 0), duration_ms,
            total_lines=summary.get("total_lines"), total_bytes=summary.get("total_bytes"),
        )
        truncated = False
    result = {
        "ok": ok, "profile": chosen, "exit_code": exit_code, "duration_ms": duration_ms,
        "truncated": truncated, "output": output,
    }
    if job is not None:
        result.update(job, total_bytes=summary["total_bytes"])
    if error is not None:
        result["error"] = error
    diagnostics = summary.get("diagnostics")
    if diagnostics:
        result["diagnostics"] = diagnostics
        if not ok and (contexts := attach_diagnostic_contexts(root, diagnostics)):
            result["diagnostic_contexts"] = contexts
    return result


def _supported_kwargs(signature: inspect.Signature, **options: Any) -> dict[str, Any]:
    """在作业边界取得签名后，复用同一套可选参数过滤规则。"""
    params = signature.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return options
    return {key: value for key, value in options.items() if key in params}


def _run_hooks(hooks):
    for hook in hooks or ():
        if hook is not None:
            with contextlib.suppress(Exception):
                hook()


def run_verify_sync(
    data_dir: Path,
    project_root: Path,
    profile: str = "",
    output_mode: str = "full",
    timeout_s: int | None = None,
    max_output_chars: int = _MAX_OUTPUT_CHARS,
) -> dict:
    """在主项目目录内同步执行已登记的白名单验收命令（默认无硬时间上限，支持显式正超时兼容）。"""
    chosen, command, explicit_argv, root, err_res = _resolve_verify_spec(
        data_dir, project_root, profile
    )
    if err_res is not None:
        return err_res
    assert chosen is not None and command is not None and root is not None

    t0 = time.monotonic()
    resolved_argv, _exec_mode = build_direct_or_shell_argv(command, cwd=root, explicit_argv=explicit_argv)
    try:
        proc, job_handle = spawn_in_job_object(resolved_argv, cwd=root, env=build_exec_env())
    except OSError as exc:
        return {
            "ok": False,
            "profile": chosen,
            "exit_code": None,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "error": redact.redact_secrets(f"启动验收命令失败：{exc}"),
        }

    eff_timeout_s = int(_VERIFY_TIMEOUT_S if timeout_s is None else timeout_s)
    timed_out_ev = threading.Event()
    kill_lock = threading.Lock()
    job_handle_closed = False
    proc_closed = False

    def _on_timeout() -> None:
        timed_out_ev.set()
        with kill_lock:
            if job_handle is not None and not job_handle_closed:
                terminate_job_only(job_handle)
            if not proc_closed:
                with contextlib.suppress(Exception):
                    if proc.poll() is None:
                        terminate_process_tree(proc, None)

    timer: threading.Timer | None = None
    if eff_timeout_s > 0:
        timer = threading.Timer(float(eff_timeout_s), _on_timeout)
        timer.daemon = True
        timer.start()

    eff_max_chars = max(500, int(max_output_chars or _MAX_OUTPUT_CHARS))
    collector = StreamingDiagnosticCollector(max_output_chars=eff_max_chars)
    stdout = getattr(proc, "stdout", None)
    try:
        if stdout is not None:
            while True:
                try:
                    chunk = stdout.read(16384)
                except (OSError, ValueError):
                    break
                if not chunk:
                    break
                collector.feed_bytes(chunk)
        # 区分 stdout EOF 与子进程真实退出：不再在提前关 stdout 时硬等 5s 强杀，交由外层 timer 控制超时
        try:
            proc.wait()
        except subprocess.TimeoutExpired:
            timed_out_ev.set()
            with kill_lock:
                if job_handle is not None and not job_handle_closed:
                    terminate_job_only(job_handle)
                if not proc_closed:
                    terminate_process_tree(proc, None)
    finally:
        if timer is not None:
            timer.cancel()
        if stdout is not None:
            with contextlib.suppress(Exception):
                stdout.close()
        with kill_lock:
            if job_handle is not None and not job_handle_closed:
                job_handle_closed = True
                close_job_handle(job_handle)
            if not proc_closed:
                proc_closed = True
                close_fn = getattr(proc, "close", None)
                if callable(close_fn):
                    with contextlib.suppress(Exception):
                        close_fn()

    summary = collector.snapshot(max_chars=eff_max_chars)
    timed_out = timed_out_ev.is_set()
    return _verify_result(
        root, chosen, None if timed_out else proc.returncode, int((time.monotonic() - t0) * 1000),
        summary, output_mode, error=f"验收命令执行超时（上限 {eff_timeout_s} 秒）" if timed_out else None,
    )


def _finalize_verify_terminal_result(
    job_manager: JobManager,
    job_id: str,
    root: Path,
    chosen: str,
    state: Any,
    exit_code: Any,
    snap: dict[str, Any],
    *,
    fallback_hooks: tuple[Callable[[], Any] | None, Callable[[], Any] | None] | None = None,
    output_mode: str = "full",
    max_output_chars: int | None = None,
) -> dict[str, Any]:
    """终态同步后处理 helper：优先消费流式单遍诊断结果，兼容旧路径 read_log_text 兜底。"""
    _run_hooks(fallback_hooks)

    eff_max_chars = (
        max(500, int(max_output_chars))
        if max_output_chars is not None and int(max_output_chars) > 0
        else _MAX_OUTPUT_CHARS
    )
    streaming_summary: dict[str, Any] | None = None
    get_stream_fn = getattr(job_manager, "get_streaming_summary", None)
    if callable(get_stream_fn):
        with contextlib.suppress(Exception):
            kwargs = {}
            if max_output_chars is not None:
                with contextlib.suppress(TypeError, ValueError):
                    kwargs = _supported_kwargs(inspect.signature(get_stream_fn), max_chars=eff_max_chars)
            streaming_summary = get_stream_fn(job_id, **kwargs)

    total_lines: int | None = None
    if isinstance(streaming_summary, dict):
        trimmed = str(streaming_summary.get("output") or "")
        trimmed_flag = bool(streaming_summary.get("truncated", False))
        if max_output_chars is not None and len(trimmed) > eff_max_chars:
            trimmed, extra_trunc = _trim_output(trimmed, max_chars=eff_max_chars)
            trimmed_flag = bool(trimmed_flag or extra_trunc)
        diagnostics = list(streaming_summary.get("diagnostics") or [])
        total_bytes = int(streaming_summary.get("total_bytes") or 0)
        raw_lines = streaming_summary.get("total_lines")
        if isinstance(raw_lines, int) and raw_lines > 0:
            total_lines = raw_lines
        log_capped = bool(snap.get("log_truncated", False))
    else:
        full_text, total_bytes, log_capped = job_manager.read_log_text(job_id)
        source_text = full_text.strip() if full_text else str(snap.get("output") or "").strip()
        source_text = redact.redact_secrets(strip_ansi(source_text))
        total_lines = len(source_text.splitlines()) if source_text else 0
        trimmed, trimmed_flag = _trim_output(source_text, max_chars=eff_max_chars)
        diagnostics = extract_diagnostics(source_text)

    summary = {
        "output": trimmed, "truncated": bool(trimmed_flag or log_capped), "diagnostics": diagnostics,
        "total_lines": total_lines, "total_bytes": total_bytes or snap.get("total_bytes", 0),
    }
    return _verify_result(
        root, chosen, exit_code, snap.get("duration_ms", 0), summary, output_mode,
        job={"job_id": job_id, "state": state},
    )


async def run_verify_with_jobs(
    job_manager: JobManager,
    data_dir: Path,
    project_root: Path,
    profile: str = "",
    background: bool = False,
    sync_wait_s: int = 12,
    poll_wait_max_s: int = 20,
    job_max_s: int = _VERIFY_JOB_MAX_S,
    max_output_chars: int = 20000,
    source_ip: str = "unknown",
    flush_watch_debounce: Callable[[], Any] | None = None,
    bump_git_gen: Callable[[], Any] | None = None,
    output_mode: str = "full",
) -> dict[str, Any]:
    """将 run_verify 迁入统一作业内核：支持 Auto-Detach 与 background=True，并彻底清除事件循环同步阻塞。"""
    if _resolve_verify_command is _DEFAULT_RESOLVE_VERIFY_COMMAND:
        chosen, command, explicit_argv, root, err_res = await asyncio.to_thread(
            _resolve_verify_spec, data_dir, project_root, profile
        )
    else:
        chosen, command, root, err_res = await asyncio.to_thread(
            _resolve_verify_command, data_dir, project_root, profile
        )
        explicit_argv = None
    if err_res is not None:
        return err_res
    assert chosen is not None and command is not None and root is not None

    # 终态钩子统一下沉到 JobManager，同时覆盖同步完成与后台转异步任务
    def _terminal_post_hook(_meta: dict[str, Any]) -> None:
        _run_hooks((flush_watch_debounce, bump_git_gen))

    has_post_hook = flush_watch_debounce is not None or bump_git_gen is not None

    raw_max_s = int(job_max_s) if job_max_s is not None else int(_VERIFY_JOB_MAX_S)
    eff_job_max_s = 0 if raw_max_s <= 0 else max(10, min(raw_max_s, JOB_TIMEOUT_MAX_S))
    optional = {"reserve_sync_slot": not background, "max_output_chars": max_output_chars}
    if explicit_argv is not None:
        optional["explicit_argv"] = explicit_argv
    if has_post_hook:
        optional["on_terminal"] = _terminal_post_hook
    options = {}
    with contextlib.suppress(TypeError, ValueError):
        options = _supported_kwargs(inspect.signature(job_manager.start_job), **optional)
    if "max_output_chars" in options:
        options["max_output_chars"] = max(500, int(max_output_chars or 20000))
    hook_attached_to_jm = "on_terminal" in options
    live, start_err = await asyncio.to_thread(
        job_manager.start_job, kind="verify", command=command, project_root=root, cwd=root,
        job_max_s=eff_job_max_s, profile=chosen, source_ip=source_ip, auth_state="verify_profile", **options,
    )
    if start_err is not None or live is None:
        return start_err or {"ok": False, "error": "启动验收作业失败"}

    if has_post_hook and not hook_attached_to_jm:
        reg_job_hook = getattr(job_manager, "register_job_terminal_hook", None)
        if callable(reg_job_hook):
            try:
                reg_job_hook(live.job_id, _terminal_post_hook)
                hook_attached_to_jm = True
            except Exception:
                hook_attached_to_jm = False

    wait_budget = 0.2 if background else float(max(1, min(int(sync_wait_s), 20)))
    await job_manager.wait_for_initial(live, wait_budget)
    snap = await job_manager.get_job_output(
        live.job_id,
        offset=0,
        wait_s=0,
        max_chars=max_output_chars,
        poll_wait_max_s=poll_wait_max_s,
    )
    state = snap.get("state")
    exit_code = snap.get("exit_code")
    if state == "running":
        return {
            "ok": True,
            "profile": chosen,
            "job_id": live.job_id,
            "state": "running",
            "exit_code": None,
            "duration_ms": snap.get("duration_ms", 0),
            "next_offset": snap.get("next_offset", 0),
            "output": snap.get("output", ""),
            "message": "验收命令仍在运行，已自动转入后台。请继续调用 job_output(job_id, offset=next_offset) 获取完整输出。",
        }

    return await asyncio.to_thread(
        _finalize_verify_terminal_result, job_manager, live.job_id, root, chosen, state, exit_code, snap,
        fallback_hooks=None if hook_attached_to_jm else (flush_watch_debounce, bump_git_gen),
        output_mode=output_mode, max_output_chars=max_output_chars,
    )
