"""文件写入与生命周期工具集：edit_file / batch_edit / write_file / write_note / move_file / delete_file。"""
from __future__ import annotations

import ast
import bisect
import contextlib
import difflib
import hashlib
import json
import logging
from typing import Any
import os
import sqlite3
import re
import secrets
import shutil
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import fs_backup as _fs_backup
from fs_backup import (
    _archive_large_file,
    _backup_existing,
    _batch_backup_index_session,
    _cleanup_large_backup_files,
    _delete_backup_record,
    _record_created_backup,
    _record_move_backup,
    _record_write_audit,
    _record_write_audit_batch,
)
from fs_common import (
    _BINARY_PROBE_BYTES,
    _MAX_BATCH_FILES,
    _MAX_DIFF_PREVIEW_CHARS,
    _MAX_WRITE_BYTES,
    _WRITE_FILE_OVERWRITE_MAX_LINES,
    _WRITE_FILE_SHRINK_GUARD_MIN_LINES,
    _WRITE_FILE_SHRINK_GUARD_MIN_RATIO,
    _XML_SYNTAX_EXTS,
    _decode_text_with_meta,
    _get_file_lock,
    _is_binary,
    _read_text_with_meta,
)
from path_guard import PathEscapeError, resolve_note_path, resolve_writable_path
from redact import redact_source_secrets, slice_preserving_markers
import win_platform

_DIFF_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(,\d+)? \+(\d+)(,\d+)? @@(.*)$")
_logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class FileSnapshot:
    """单句柄文件快照：一次 read_bytes 同步产出二进制探测、SHA-256、解码结果与 stat 元数据。"""

    raw_bytes: bytes
    sha256: str
    text: str
    newline: str
    has_bom: bool
    norm_text: str
    size: int
    mtime_ns: int
    encoding: str = "utf-8"


def _read_file_snapshot(
    target: Path, *, strict: bool = True
) -> tuple[FileSnapshot | None, str | None]:
    """单次读入字节并同步完成二进制探测、SHA-256 与 UTF-8/GB18030 解码，消除持锁期多次重复读盘。"""
    try:
        st = target.stat()
        raw_bytes = target.read_bytes()
    except OSError as exc:
        return None, f"读取失败：{exc}"

    if b"\x00" in raw_bytes[:_BINARY_PROBE_BYTES]:
        return None, "目标是二进制文件，拒绝按文本修改"

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    encoding = "utf-8"
    try:
        text, newline, has_bom = _decode_text_with_meta(raw_bytes, strict=True)
    except UnicodeDecodeError:
        try:
            text = raw_bytes.decode("gb18030", errors="strict")
            newline = "\r\n" if b"\r\n" in raw_bytes else "\n"
            has_bom = False
            encoding = "gb18030"
        except UnicodeDecodeError:
            if strict:
                return None, "文件不是有效的 UTF-8 或 GB18030 文本，拒绝修改"
            text, newline, has_bom = _decode_text_with_meta(raw_bytes, strict=False)
            encoding = "utf-8"

    return (
        FileSnapshot(
            raw_bytes=raw_bytes,
            sha256=sha256,
            text=text,
            newline=newline,
            has_bom=has_bom,
            norm_text=text.replace("\r\n", "\n"),
            size=len(raw_bytes),
            mtime_ns=int(st.st_mtime_ns),
            encoding=encoding,
        ),
        None,
    )


def _should_fsync_on_write() -> bool:
    """默认开启落盘 fsync；设置 GW_FSYNC_ON_WRITE=0/false 可关闭。"""
    raw = os.environ.get("GW_FSYNC_ON_WRITE", "").strip().lower()
    return raw not in ("0", "false")


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """委托 win_platform.atomic_write_bytes 执行原子写盘（支持 GW_FSYNC_ON_WRITE 开关）。"""
    win_platform.atomic_write_bytes(target, data, fsync=_should_fsync_on_write())


def write_note(
    project_root: Path,
    content: str,
    data_dir: Path | None = None,
) -> dict:
    encoded = content.replace("\r\n", "\n").encode("utf-8")
    if len(encoded) > _MAX_WRITE_BYTES:
        return {"ok": False, "error": f"内容超出单次写入上限（{_MAX_WRITE_BYTES} 字节）"}

    root = Path(os.path.realpath(project_root))
    try:
        expected = resolve_note_path(root)
    except PathEscapeError as exc:
        return {"ok": False, "error": str(exc)}

    backup_name = ""
    lock_key = os.path.normcase(os.path.realpath(str(expected)))
    with _get_file_lock(expected):
        try:
            expected = resolve_note_path(root)
        except PathEscapeError as exc:
            return {"ok": False, "error": str(exc)}
        if os.path.normcase(os.path.realpath(str(expected))) != lock_key:
            return {"ok": False, "error": "任务笔记路径在加锁期间发生变化，已中止写入"}
        existed = expected.is_file()
        if existed:
            backup_name, backup_err = _ensure_recoverable_backup(
                expected, root, data_dir, "write_note", "GEMINI_TASK.md", "覆写", fail_verb="写入",
            )
            if backup_err is not None:
                return backup_err
        try:
            # encoding="utf-8" 不写 BOM；统一 LF 保证跨平台不产生 CRLF，
            # 避免后续 git diff 里满屏 ^M 噪声。
            _atomic_write_bytes(expected, encoded)
        except OSError as exc:
            if data_dir is not None and backup_name:
                with contextlib.suppress(Exception):
                    _delete_backup_record(Path(data_dir), backup_name)
            return {"ok": False, "error": f"写入失败：{exc}"}

        if not existed:
            backup_name = _record_created_backup(expected, root, data_dir)
            if data_dir is not None and not backup_name:
                return _cleanup_created_file(
                    expected, "GEMINI_TASK.md", "新建任务单",
                    expected_sha256=hashlib.sha256(encoded).hexdigest(),
                )

    _record_write_audit(
        data_dir,
        "write_note",
        root,
        "GEMINI_TASK.md",
        f"bytes={len(encoded)} backup={backup_name or '-'}",
    )
    res: dict[str, object] = {
        "ok": True,
        "path": "GEMINI_TASK.md",
        "bytes": len(encoded),
    }
    if backup_name:
        res["backup"] = backup_name
    return res


def _closest_line_hints(norm_text: str, old_text: str, top_k: int = 3) -> str:
    """当 old_text 未命中时，找文件中最相似的几行并附最接近锚点前后 ±10 行带行号片段，减少重试往返。"""
    anchor = ""
    for ln in old_text.splitlines():
        if ln.strip():
            anchor = ln.strip()
            break
    if not anchor:
        return ""
    all_lines = norm_text.splitlines()
    scored: list[tuple[float, int, str]] = []
    for idx, line in enumerate(all_lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        ratio = difflib.SequenceMatcher(None, anchor, stripped).ratio()
        if ratio >= 0.45:
            scored.append((ratio, idx, stripped))
    scored.sort(key=lambda x: x[0], reverse=True)
    if not scored:
        return ""
    hints = " | ".join(
        f"L{idx}: {slice_preserving_markers(redact_source_secrets(txt), 0, 100)}"
        for _, idx, txt in scored[:top_k]
    )
    best_line = scored[0][1]
    ctx_start = max(1, best_line - 8)
    ctx_end = min(len(all_lines), best_line + 10)
    snippet_lines = [
        f"{ln_no}| {slice_preserving_markers(redact_source_secrets(all_lines[ln_no - 1]), 0, 160)}"
        for ln_no in range(ctx_start, ctx_end + 1)
    ]
    snippet = redact_source_secrets("\n".join(snippet_lines))
    if len(snippet) > 1400:
        snippet = slice_preserving_markers(snippet, 0, 1400) + "\n..."
    return f"；文件中最接近的行：{hints}\n最接近位置（L{best_line}）附近上下文（edit_file 时请去掉行号前缀）：\n{snippet}"


def _syntax_check(rel_path: str, norm_text: str) -> dict | None:
    """写盘后毫秒级内置静态语法检查（不启子进程），把明显语法错当场暴露给模型自修。"""
    ext = Path(rel_path).suffix.lower()
    if ext == ".py":
        try:
            ast.parse(norm_text, filename=rel_path)
            return {"ok": True, "engine": "python_ast"}
        except SyntaxError as exc:
            return {
                "ok": False,
                "engine": "python_ast",
                "line": exc.lineno,
                "col": exc.offset,
                "error": exc.msg,
            }
    if ext == ".json":
        try:
            json.loads(norm_text)
            return {"ok": True, "engine": "json"}
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "engine": "json",
                "line": exc.lineno,
                "col": exc.colno,
                "error": exc.msg,
            }
    if ext in _XML_SYNTAX_EXTS:
        try:
            ET.fromstring(norm_text)
            return {"ok": True, "engine": "xml"}
        except ET.ParseError as exc:
            line, col = exc.position if hasattr(exc, "position") else (None, None)
            return {
                "ok": False,
                "engine": "xml",
                "line": line,
                "col": col,
                "error": str(exc),
            }
    return None


def _make_unified_diff(
    rel_path: str, old_norm: str, new_norm: str, max_chars: int = _MAX_DIFF_PREVIEW_CHARS
) -> str:
    """生成带前后 3 行上下文的精简 unified diff；先裁剪首尾公共行以加速大文件小改动 Diff。"""
    old_lines = old_norm.splitlines()
    new_lines = new_norm.splitlines()
    old_len = len(old_lines)
    new_len = len(new_lines)
    min_len = min(old_len, new_len)

    # 先寻找最长公共前缀与最长公共后缀，仅将变化窗口（含前后 3 行上下文）喂给 difflib
    prefix = 0
    while prefix < min_len and old_lines[prefix] == new_lines[prefix]:
        prefix += 1
    if prefix == old_len == new_len:
        return ""

    suffix = 0
    max_suffix = min_len - prefix
    while (
        suffix < max_suffix
        and old_lines[old_len - 1 - suffix] == new_lines[new_len - 1 - suffix]
    ):
        suffix += 1

    ctx = 3
    trim_start = max(0, prefix - ctx)
    old_trim_end = min(old_len, old_len - suffix + ctx)
    new_trim_end = min(new_len, new_len - suffix + ctx)

    diff_lines = list(
        difflib.unified_diff(
            old_lines[trim_start:old_trim_end],
            new_lines[trim_start:new_trim_end],
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=ctx,
            lineterm="",
        )
    )
    if trim_start > 0:
        adjusted: list[str] = []
        for line in diff_lines:
            if line.startswith("@@ "):
                m = _DIFF_HUNK_HEADER_RE.match(line)
                if m:
                    old_s = int(m.group(1)) + trim_start
                    new_s = int(m.group(3)) + trim_start
                    line = (
                        f"@@ -{old_s}{m.group(2) or ''} "
                        f"+{new_s}{m.group(4) or ''} @@{m.group(5)}"
                    )
            adjusted.append(line)
        diff_lines = adjusted

    text = "\n".join(diff_lines)
    text = redact_source_secrets(text)
    if len(text) > max_chars:
        text = text[:max_chars] + f"\n... [diff 已截断，共 {len(text)} 字符]"
    return text


def _normalize_ops(
    old_text: str = "",
    new_text: str = "",
    edits: list[dict] | None = None,
    start_line: int | None = None,
    end_line: int | None = None,
) -> tuple[list[dict] | None, str | None]:
    """统一校验单块或 edits 多块参数，每块支持可选 start_line/end_line 行号窗口。"""
    ops: list[dict] = []
    if edits:
        if not isinstance(edits, list):
            return None, "edits 必须是替换对象列表"
        for idx, item in enumerate(edits, start=1):
            if not isinstance(item, dict):
                return None, f"edits[{idx}] 必须是包含 old_text/new_text 的对象"
            o = str(item.get("old_text") or "")
            n = str(item.get("new_text") if item.get("new_text") is not None else "")
            if not o:
                return None, f"edits[{idx}].old_text 不能为空"
            sl = item.get("start_line")
            el = item.get("end_line")
            try:
                sl_i = int(sl) if sl is not None else None
                el_i = int(el) if el is not None else None
            except (TypeError, ValueError):
                return None, f"edits[{idx}] 的 start_line/end_line 必须是整数"
            ops.append({"old_text": o, "new_text": n, "start_line": sl_i, "end_line": el_i})
    elif old_text:
        ops.append(
            {
                "old_text": old_text,
                "new_text": new_text,
                "start_line": int(start_line) if start_line is not None else None,
                "end_line": int(end_line) if end_line is not None else None,
            }
        )
    else:
        return None, "必须提供 old_text 或非空 edits 列表；新建文件请改用 write_file"
    return ops, None


_LINE_NUM_PREFIX_RE = re.compile(r"^\s*(\d+)\|\s?(.*)$")


def _has_line_number_prefix(text: str) -> bool:
    """检测未命中文本是否疑似误带了 read_file 的 '行号| ' 前缀。"""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return False
    if _has_incrementing_line_numbers(text):
        return True
    if len(lines) == 1 and re.match(r"^\s*\d+\|\s+\S", lines[0]):
        return True
    return False


def _has_incrementing_line_numbers(text: str) -> bool:
    """检测是否存在至少连续 3 行递增的 'N| ' 行号前缀（降低 Markdown/单测文本误拦，保留带行号粘贴防护）。"""
    prev_num: int | None = None
    streak = 0
    for ln in text.splitlines():
        m = _LINE_NUM_PREFIX_RE.match(ln)
        if m:
            num = int(m.group(1))
            if prev_num is not None and num == prev_num + 1:
                streak += 1
                if streak >= 3:
                    return True
            else:
                streak = 1
            prev_num = num
        else:
            prev_num = None
            streak = 0
    return False


def _describe_indent(ws: str) -> str:
    if not ws:
        return "无缩进"
    tabs = ws.count("\t")
    spaces = ws.count(" ")
    if tabs and not spaces:
        return f"{tabs} 个 Tab"
    if spaces and not tabs:
        return f"{spaces} 个空格"
    return f"混合缩进({tabs} Tab, {spaces} 空格)"


def _indent_mismatch_hint(
    win_lines: list[str], old_lines: list[str], b_idx: int
) -> str:
    """当内容忽略行首空白后唯一匹配时，给出精确的 Tab/空格缩进差异诊断（绝不静默改写缩进）。"""
    old_core = [ln.strip() for ln in old_lines]
    k = len(old_core)
    if k == 0 or k > len(win_lines):
        return ""
    win_core = [ln.strip() for ln in win_lines]
    hits: list[int] = []
    for i in range(0, len(win_core) - k + 1):
        if win_core[i : i + k] == old_core:
            hits.append(i)
            if len(hits) > 1:
                break
    if len(hits) != 1:
        return ""
    start_i = hits[0]
    for offset in range(k):
        raw_file_ln = win_lines[start_i + offset].rstrip("\r\n")
        raw_old_ln = old_lines[offset]
        file_ws = raw_file_ln[: len(raw_file_ln) - len(raw_file_ln.lstrip(" \t"))]
        old_ws = raw_old_ln[: len(raw_old_ln) - len(raw_old_ln.lstrip(" \t"))]
        if file_ws != old_ws:
            lineno = b_idx + start_i + offset + 1
            return (
                f"；检测到 L{lineno} 文本一致但行首缩进不匹配"
                f"（原文件为 {_describe_indent(file_ws)}，传入为 {_describe_indent(old_ws)}，请按原文件缩进重试）"
            )
    return ""


_DRIFT_WINDOW_LINES = 50
_DRIFT_MIN_SINGLE_LINE_CHARS = 16


def _find_exact_matches(
    full_text: str,
    line_starts: list[int],
    norm_old: str,
    b_idx: int,
    e_idx: int,
) -> list[tuple[int, int, int]]:
    """在 [b_idx, e_idx) 行区间内查找精确匹配，返回 (span_start, span_end, start_lineno) 列表。"""
    if b_idx >= e_idx or not norm_old:
        return []
    win_start = line_starts[b_idx]
    win_end = line_starts[e_idx]
    window = full_text[win_start:win_end]
    hits: list[tuple[int, int, int]] = []
    step = max(1, len(norm_old))
    pos = window.find(norm_old)
    while pos != -1:
        abs_start = win_start + pos
        lineno = bisect.bisect_right(line_starts, abs_start)
        hits.append((abs_start, abs_start + len(norm_old), lineno))
        pos = window.find(norm_old, pos + step)
    return hits


def _find_fuzzy_matches(
    lines_with_ends: list[str],
    line_starts: list[int],
    norm_old: str,
    b_idx: int,
    e_idx: int,
) -> list[tuple[int, int, int]]:
    """在 [b_idx, e_idx) 行区间内做「忽略行尾空白」逐行匹配，返回 (span_start, span_end, start_lineno) 列表。"""
    if b_idx >= e_idx:
        return []
    old_lines = norm_old.splitlines()
    if not old_lines:
        return []
    win_lines = lines_with_ends[b_idx:e_idx]
    old_has_trailing_nl = norm_old.endswith("\n")
    old_stripped = [ln.rstrip(" \t") for ln in old_lines]
    win_stripped = [ln.rstrip("\n").rstrip(" \t") for ln in win_lines]
    k = len(old_stripped)
    if k > len(win_stripped):
        return []
    hits: list[tuple[int, int, int]] = []
    for i in range(0, len(win_stripped) - k + 1):
        if win_stripped[i : i + k] == old_stripped:
            span_start = line_starts[b_idx + i]
            last_idx = b_idx + i + k - 1
            last_raw = lines_with_ends[last_idx]
            # 若 old_text 未带末尾换行，则保留目标末行的原有换行符，避免把下一行拼到同一行
            if old_has_trailing_nl or not last_raw.endswith("\n"):
                span_end = line_starts[last_idx + 1]
            else:
                span_end = line_starts[last_idx + 1] - 1
            hits.append((span_start, span_end, b_idx + i + 1))
    return hits


def _format_drift_labels(drifted_hunks: list[dict]) -> str:
    labels: list[str] = []
    for d in drifted_hunks:
        drifted_from = d["drifted_from"]
        old_line = drifted_from[0] if drifted_from[0] is not None else drifted_from[1]
        labels.append(f"L{old_line}->L{d['actual_line']} ({d['delta']:+d})")
    return ", ".join(labels)


def _build_match_note(
    fuzzy_matched: int,
    drifted_hunks: list[dict],
    *,
    compact: bool = False,
) -> str:
    parts: list[str] = []
    if fuzzy_matched:
        if compact:
            parts.append(f"{fuzzy_matched} 处忽略行尾空白唯一匹配")
        else:
            parts.append(f"其中 {fuzzy_matched} 处通过「忽略行尾空白」唯一匹配")
    if drifted_hunks:
        parts.append(f"行号漂移自动恢复：{_format_drift_labels(drifted_hunks)}")
    return "；".join(parts)


def _match_single_hunk(
    full_text: str,
    lines_with_ends: list[str],
    line_starts: list[int],
    norm_old: str,
    start_line: int | None,
    end_line: int | None,
    prefix: str,
) -> tuple[int, int, str, dict | None] | tuple[None, None, str, None]:
    """在全文件或 [start_line, end_line] 窗口内查找唯一匹配：
    优先精确匹配；若未命中则降级做「忽略行尾空白」的逐行唯一匹配；
    若传入了行号窗口且原窗口 0 命中，则按双重唯一性门禁在 ±50 行扩展窗口内尝试漂移恢复。
    """
    total_lines = len(lines_with_ends)
    has_window = start_line is not None or end_line is not None
    interval = f"[{start_line}, {end_line}]"
    if (start_line is not None and start_line <= 0) or (end_line is not None and end_line <= 0):
        return None, None, f"{prefix} 的行号区间 {interval} 非法（行号必须为正整数）", None
    if start_line is not None and end_line is not None and start_line > end_line:
        return None, None, f"{prefix} 的行号区间 {interval} 非法（start_line 不能大于 end_line）", None
    raw_b = 0 if start_line is None else start_line - 1
    raw_e = total_lines if end_line is None else end_line
    if has_window and raw_b - _DRIFT_WINDOW_LINES >= total_lines:
        return None, None, f"{prefix} 的行号区间 {interval} 超出文件行数（共 {total_lines} 行）", None
    b_idx, e_idx = min(total_lines, raw_b), min(total_lines, raw_e)
    modes = (
        ("exact", _find_exact_matches, full_text, "", "通过 start_line/end_line 缩小范围"),
        ("trailing_whitespace", _find_fuzzy_matches, lines_with_ends, "（忽略行尾空白后）", "传 start_line/end_line"),
    )

    def positions(hits):
        preview = ", ".join(f"L{line}" for _, _, line in hits[:10])
        return preview + ("..." if len(hits) > 10 else "")

    # 每个窗口内精确优先；歧义必须报错，不能降级匹配。
    for mode, find, source, label, advice in modes:
        hits = find(source, line_starts, norm_old, b_idx, e_idx)
        if len(hits) == 1:
            return hits[0][0], hits[0][1], mode, None
        if hits:
            message = (f"{prefix}{label}在目标范围内命中 {len(hits)} 处（{positions(hits)}），"
                       f"不唯一；请补充上下文行或{advice}")
            return None, None, message, None

    old_lines = norm_old.splitlines()
    size = len(norm_old.strip())
    if has_window and (size >= _DRIFT_MIN_SINGLE_LINE_CHARS or (len(old_lines) >= 2 and size >= 4)):
        ext_b = max(0, min(total_lines, raw_b - _DRIFT_WINDOW_LINES))
        ext_e = min(total_lines, raw_e + _DRIFT_WINDOW_LINES)
        ref_line = start_line if start_line is not None else end_line
        # 漂移恢复要求扩展窗口和全文件均唯一，且两次查找使用同一匹配模式。
        for mode, find, source, label, _ in modes:
            hits = find(source, line_starts, norm_old, ext_b, ext_e)
            if not hits:
                continue
            reason = "扩展窗口内存在"
            if len(hits) == 1:
                start, end, actual = hits[0]
                hits = find(source, line_starts, norm_old, 0, total_lines)
                if len(hits) == 1:
                    return start, end, mode, {
                        "drifted_from": [start_line, end_line], "actual_line": actual, "delta": actual - ref_line,
                    }
                reason = "漂移探测在全文件发现"
            message = (f"{prefix}{label}在指定行号区间 {interval} 未命中；{reason} {len(hits)} 处候选"
                       f"（{positions(hits)}），为防误改已拒绝自动恢复，请核对行号后重试")
            return None, None, message, None

    if _has_line_number_prefix(norm_old):
        message = (f"{prefix}未命中，且检测到 old_text 疑似包含 read_file 返回的行号前缀（如 '755| '）；"
                   "请去掉每行开头的 '行号| ' 后重试")
        return None, None, message, None

    win_lines = lines_with_ends[b_idx:e_idx]
    indent_hint = _indent_mismatch_hint(win_lines, old_lines, b_idx) if old_lines else ""
    hint = _closest_line_hints(full_text, norm_old)
    return None, None, f"{prefix}未在文件中找到匹配内容，请先调用 read_file 核对精确原文{indent_hint}{hint}", None


def _hash_error(expected: str, current: str, action: str) -> dict | None:
    if not expected or (len(expected) in (12, 64) and current.startswith(expected)):
        return None
    return {
        "ok": False, "error_code": "HASH_MISMATCH",
        "expected_hash": expected, "actual_hash": current[:12],
        "error": f"文件已被外部修改，请重新读取后再{action}",
    }


def _split_content(content: str) -> tuple[str, bool]:
    return content.replace("\r\n", "\n").lstrip("\ufeff"), content.startswith("\ufeff")


def _encode_content(text: str, snapshot: FileSnapshot | None, bom: bool = False) -> bytes:
    encoding = (snapshot and snapshot.encoding) or "utf-8"
    if snapshot and snapshot.newline == "\r\n":
        text = text.replace("\n", "\r\n")
    if encoding == "utf-8" and (bom or (snapshot and snapshot.has_bom)):
        return b"\xef\xbb\xbf" + text.encode(encoding)
    return text.encode(encoding)


def _backup_snapshot(target, root, data_dir, action, raw, digest, **options):
    return _backup_existing(
        target, root, data_dir, action=action, raw_bytes=raw,
        content_sha256=digest, **options,
    )


def _ensure_recoverable_backup(
    target: Path,
    root: Path,
    data_dir: Path | None,
    action: str,
    rel_path: str,
    op_label: str,
    *,
    raw_bytes: bytes | None = None,
    content_sha256: str | None = None,
    fail_verb: str | None = None,
) -> tuple[str, dict | None]:
    """写前创建必须包含正文的可还原快照；超限或失败时返回结构化错误且不遗留空壳备份。"""
    if data_dir is None:
        return "", None
    meta: dict[str, object] = {}
    backup_name = _backup_snapshot(
        target, root, data_dir, action, raw_bytes, content_sha256, meta_out=meta,
    )
    if meta.get("backup_content_skipped"):
        if backup_name:
            with contextlib.suppress(Exception):
                _delete_backup_record(Path(data_dir), backup_name)
        return "", {
            "ok": False,
            "error_code": "BACKUP_TOO_LARGE",
            "error": (
                f"原文件体积超过备份上限（{_fs_backup.MAX_BACKUP_BLOB_BYTES} 字节），"
                f"拒绝无备份{op_label}：{rel_path}"
            ),
        }
    if not backup_name:
        verb = fail_verb or op_label
        return "", {"ok": False, "error": f"备份快照失败，已中止{verb}：{rel_path}"}
    return backup_name, None


def _cleanup_created_file(
    target: Path,
    rel_path: str,
    label: str,
    *,
    expected_sha256: str | None = None,
) -> dict:
    """新建文件登记备份失败后的安全补偿删除：删除前校验版本且绝不静默吞掉异常。"""
    if expected_sha256 is not None:
        if not os.path.lexists(target):
            return {"ok": False, "error": f"{label}备份记录失败，且目标文件已不存在，已中止写入：{rel_path}"}
        try:
            if target.is_symlink() or not target.is_file():
                raise OSError("目标路径类型已变化，已保留避免误删")
            # 补偿删除前校验内容 hash 与本次写入一致，防止误删并发落盘的外部新内容
            if _fs_backup._file_sha256(target) != expected_sha256:
                raise OSError("文件在补偿删除前已被外部修改，已保留新内容避免误删")
        except OSError as rb_exc:
            _logger.error("%s补偿删除冲突: path=%s err=%s", label, rel_path, rb_exc)
            return {
                "ok": False,
                "error_code": "ROLLBACK_INCOMPLETE",
                "rollback_incomplete": True,
                "rollback_errors": [{"path": rel_path, "error": str(rb_exc)}],
                "affected_paths": [rel_path],
                "recoverable": False,
                "error": (
                    f"{label}备份记录失败，且补偿删除前校验冲突（{rel_path}：{rb_exc}），"
                    "已保留磁盘文件且无备份记录，请手动检查"
                ),
            }
    try:
        _remove_created(target)
    except OSError as rb_exc:
        _logger.error("%s补偿删除失败: path=%s err=%s", label, rel_path, rb_exc)
        return {
            "ok": False,
            "error_code": "ROLLBACK_INCOMPLETE",
            "rollback_incomplete": True,
            "rollback_errors": [{"path": rel_path, "error": str(rb_exc)}],
            "affected_paths": [rel_path],
            "recoverable": False,
            "error": (
                f"{label}备份记录失败，且补偿删除新建文件失败（{rel_path}：{rb_exc}），"
                "文件仍可能残留于磁盘且无备份记录，请手动检查清理"
            ),
        }
    return {"ok": False, "error": f"{label}备份记录失败，已中止写入并清理：{rel_path}"}


def _check_result(result: dict, text: str, *, compact=False, undo=False) -> dict:
    syntax = _syntax_check(result["path"], text)
    if syntax is not None:
        result["syntax_check"] = syntax
        if not compact and not syntax.get("ok"):
            result["warning"] = (
                f"文件已写入，但内置 {syntax['engine']} 语法体检报错"
                f"（第 {syntax.get('line')} 行：{syntax.get('error')}），请立即修复"
                + ("或调 undo_edit 撤回" if undo else "")
            )
    return result


def _edit_result(plan: dict, *, compact: bool) -> dict:
    result = {
        "ok": True, "path": plan["rel_path"],
        "applied": plan["applied"], "bytes": len(plan["updated_bytes"]),
    }
    drifted = plan.get("drifted_hunks") or []
    if drifted:
        result["drifted_hunks"] = drifted
    note = _build_match_note(plan["fuzzy_matched"], drifted, compact=compact)
    if note:
        result["match_note"] = note
    return _check_result(result, plan["working_norm"], compact=compact, undo=True)


def _ops_size(ops: list[dict]) -> int:
    return sum(len(op["new_text"].encode("utf-8")) for op in ops)


def _plan_file_edit(
    root: Path,
    rel_path: str,
    ops: list[dict],
    *,
    snapshot: FileSnapshot | None = None,
    target: Path | None = None,
) -> tuple[dict | None, str | None]:
    """在内存中校验并计算单文件的全部替换结果（绝不写盘），支持复用 FileSnapshot 消除重复读盘。"""
    if target is None:
        try:
            target = resolve_writable_path(root, rel_path)
        except PathEscapeError as exc:
            return None, str(exc)

    if snapshot is None:
        if not target.is_file():
            return None, f"目标文件不存在：{rel_path}（新建请用 write_file）"
        snapshot, snap_err = _read_file_snapshot(target, strict=True)
        if snap_err or snapshot is None:
            return None, snap_err or "读取失败"

    orig_norm = snapshot.norm_text
    lines_with_ends = orig_norm.splitlines(keepends=True)
    line_starts = [0]
    for line in lines_with_ends:
        line_starts.append(line_starts[-1] + len(line))

    # 先基于原文件统一解析全部 hunk 的绝对字符区间，收集所有失败项后一次性返回
    resolved: list[tuple[int, int, str, int, str]] = []
    errors: list[str] = []
    fuzzy_count = 0
    drifted_hunks: list[dict] = []
    for idx, op in enumerate(ops, start=1):
        norm_old = op["old_text"].replace("\r\n", "\n")
        norm_new = op["new_text"].replace("\r\n", "\n")
        prefix = f"第 {idx} 处替换" if len(ops) > 1 else "old_text"
        s, e, mode_or_err, drift_info = _match_single_hunk(
            orig_norm, lines_with_ends, line_starts, norm_old,
            op.get("start_line"), op.get("end_line"), prefix,
        )
        if s is None or e is None:
            errors.append(mode_or_err)
            continue
        orig_slice = orig_norm[s:e]
        if _has_incrementing_line_numbers(norm_new) and not _has_incrementing_line_numbers(orig_slice):
            errors.append(
                f"{prefix} 的 new_text 检测到连续多行递增行号前缀（如 '12| '），疑似误粘贴了 read_file 输出，已拦截"
            )
            continue
        if mode_or_err == "trailing_whitespace":
            fuzzy_count += 1
        if drift_info is not None:
            drifted_hunks.append(drift_info)
        resolved.append((s, e, norm_new, idx, mode_or_err))

    if errors:
        return None, "；".join(errors)

    # 检出重叠区间，防止两处替换互相踩踏
    by_start = sorted(resolved, key=lambda x: (x[0], x[1]))
    for prev, curr in zip(by_start, by_start[1:]):
        if curr[0] < prev[1]:
            return None, f"第 {prev[3]} 处与第 {curr[3]} 处替换区域存在重叠，请合并为一个替换块"

    # 从文件尾部向前替换，保持偏移绝对准确
    working_norm = orig_norm
    for s, e, norm_new, _, _ in reversed(by_start):
        working_norm = working_norm[:s] + norm_new + working_norm[e:]

    try:
        updated_bytes = _encode_content(working_norm, snapshot)
    except UnicodeEncodeError:
        return None, f"新内容包含无法使用原文件编码（{snapshot.encoding or 'utf-8'}）表示的字符，拒绝修改"
    if len(updated_bytes) > _MAX_WRITE_BYTES * 4:
        return None, "修改后文件体积超出安全上限，拒绝写入"

    return {
        "target": target, "rel_path": rel_path, "updated_bytes": updated_bytes,
        "orig_norm": orig_norm, "working_norm": working_norm,
        "orig_bytes": snapshot.raw_bytes, "orig_sha256": snapshot.sha256,
        "orig_size": snapshot.size, "orig_mtime_ns": snapshot.mtime_ns,
        "applied": len(ops), "fuzzy_matched": fuzzy_count, "drifted_hunks": drifted_hunks,
    }, None


def edit_file(
    project_root: Path,
    rel_path: str,
    old_text: str = "",
    new_text: str = "",
    edits: list[dict] | None = None,
    start_line: int | None = None,
    end_line: int | None = None,
    data_dir: Path | None = None,
    expected_hash: str = "",
) -> dict:
    """对主项目内已有文本文件做原子局部替换（单句柄 FileSnapshot 消除重复读盘与哈希）。"""
    ops, err = _normalize_ops(
        old_text=old_text, new_text=new_text, edits=edits, start_line=start_line, end_line=end_line,
    )
    if err or not ops:
        return {"ok": False, "error": err or "参数无效"}

    if _ops_size(ops) > _MAX_WRITE_BYTES:
        return {"ok": False, "error": f"本次替换内容超出单次写入上限（{_MAX_WRITE_BYTES} 字节）"}

    root = Path(os.path.realpath(project_root))
    try:
        target = resolve_writable_path(root, rel_path)
    except PathEscapeError as exc:
        return {"ok": False, "error": str(exc)}

    clean_expected_hash = (expected_hash or "").strip().lower()
    lock_key = os.path.normcase(os.path.realpath(str(target)))
    with _get_file_lock(target):
        try:
            target = resolve_writable_path(root, rel_path)
        except PathEscapeError as exc:
            return {"ok": False, "error": str(exc)}
        if os.path.normcase(os.path.realpath(str(target))) != lock_key:
            return {"ok": False, "error": f"目标路径在加锁期间发生变化，已中止编辑：{rel_path}"}
        if not target.is_file():
            return {"ok": False, "error": f"目标文件不存在：{rel_path}（新建请用 write_file）"}

        # 持锁期间单次读取 FileSnapshot，复用完成二进制探测、乐观锁校验、替换规划与备份
        snapshot, snap_err = _read_file_snapshot(target, strict=True)
        if snap_err or snapshot is None:
            return {"ok": False, "error": snap_err or "读取失败"}

        if error := _hash_error(clean_expected_hash, snapshot.sha256, "编辑"):
            return error

        plan, plan_err = _plan_file_edit(root, rel_path, ops, snapshot=snapshot, target=target)
        if plan_err or plan is None:
            return {"ok": False, "error": plan_err or "校验失败"}

        updated_bytes: bytes = plan["updated_bytes"]
        backup_name, backup_err = _ensure_recoverable_backup(
            target, root, data_dir, "edit_file", rel_path, "编辑",
            raw_bytes=snapshot.raw_bytes, content_sha256=snapshot.sha256,
        )
        if backup_err is not None:
            return backup_err
        try:
            _atomic_write_bytes(target, updated_bytes)
        except OSError as exc:
            if data_dir is not None and backup_name:
                with contextlib.suppress(Exception):
                    _delete_backup_record(Path(data_dir), backup_name)
            return {"ok": False, "error": f"写入失败：{exc}"}

    result = _edit_result(plan, compact=False)
    result.update(
        content_hash=hashlib.sha256(updated_bytes).hexdigest()[:12], backup=backup_name or None,
        diff=_make_unified_diff(rel_path, plan["orig_norm"], plan["working_norm"]),
    )
    _record_write_audit(
        data_dir, "edit_file", root, rel_path,
        f"hunks={plan['applied']} bytes={len(updated_bytes)} backup={backup_name or '-'}",
    )
    return result


def _prepare_batch_item(root: Path, idx: int, item: object):
    """预检保留原始索引与字节消耗（即使匹配失败，也计入替换总量）。"""
    rel = ""

    def fail(message, nbytes=0):
        return None, {"index": idx, "path": rel, "error": message}, nbytes

    if not isinstance(item, dict):
        return fail(f"files[{idx}] 必须是对象")
    rel = str(item.get("path") or item.get("rel_path") or "").strip()
    if not rel:
        return fail(f"files[{idx}] 缺少 path")
    if item.get("create") is True:
        content = item.get("content")
        if not isinstance(content, str):
            return fail("create=True 时必须提供字符串 content")
        try:
            target = resolve_writable_path(root, rel)
        except PathEscapeError as exc:
            return fail(str(exc))
        if target.exists():
            return fail(f"目标已存在，create=True 仅用于新建文件：{rel}")
        norm, bom = _split_content(content)
        data = _encode_content(norm, None, bom)
        return {
            "index": idx, "target": target, "rel_path": rel, "is_create": True,
            "orig_norm": "", "working_norm": norm, "updated_bytes": data,
            "applied": 1, "fuzzy_matched": 0, "drifted_hunks": [],
        }, None, len(data)

    ops, err = _normalize_ops(
        old_text=str(item.get("old_text") or ""),
        new_text=str(item.get("new_text") if item.get("new_text") is not None else ""),
        edits=item.get("edits"), start_line=item.get("start_line"), end_line=item.get("end_line"),
    )
    if err or not ops:
        return fail(err or "参数无效")
    size = _ops_size(ops)
    plan, err = _plan_file_edit(root, rel, ops)
    if err or plan is None:
        return fail(err or "校验失败", size)
    plan["index"] = idx
    return plan, None, size


def _prepare_batch(root: Path, files: list[dict]) -> tuple[list, list]:
    if len(files) == 1:
        prepared = [_prepare_batch_item(root, 1, files[0])]
    else:
        with ThreadPoolExecutor(max_workers=min(8, len(files))) as pool:
            prepared = list(pool.map(lambda p: _prepare_batch_item(root, *p), enumerate(files, 1)))

    seen, plans, errors = set(), [], []
    total = 0
    for plan, error, size in prepared:
        total += size
        if error:
            errors.append(error)
            continue
        rel = plan["rel_path"]
        key = os.path.normcase(str(plan["target"]))
        if total > _MAX_WRITE_BYTES * 4:
            message = f"批量替换总内容超出单次上限（{_MAX_WRITE_BYTES * 4} 字节）"
        elif key in seen:
            message = f"文件 {rel} 重复出现"
            if not plan.get("is_create"):
                message += "，请把同一文件的多处替换合并到其 edits 列表中"
        else:
            seen.add(key)
            plans.append(plan)
            continue
        errors.append({"index": plan["index"], "path": rel, "error": message})
    return plans, errors


def _batch_failures(errors, message, best_effort, *, partial=False, any_disk_written=False):
    summary = " | ".join(
        f"{e['path'] or 'files[%s]' % e['index']}: {e['error']}" for e in errors
    )
    if not partial and not any_disk_written:
        message += f"（共 {len(errors)} 个文件存在错误，未写入任何文件）"
    result = {"ok": False, "failed_count": len(errors), "errors": errors, "error": f"{message}：{summary}"}
    if best_effort:
        result["partial"] = partial
    return result


def _stage_batch_plan(plan, root, data_dir, batch_id, batch_size, best_effort):
    target, rel = plan["target"], plan["rel_path"]
    conflict = "" if best_effort else "，已中止"
    abort = "" if best_effort else "，已中止批量编辑"
    if plan.get("is_create"):
        if target.exists():
            raise OSError(f"目标文件在批量创建期间已存在{conflict}：{rel}")
        bid = _record_created_backup(target, root, data_dir, batch_id=batch_id, batch_size=batch_size)
        if data_dir is not None and not bid:
            raise OSError(f"新建文件备份记录失败{abort}：{rel}")
        return bid

    st = target.stat()
    raw, digest = plan["orig_bytes"], plan["orig_sha256"]
    if (int(st.st_size), int(st.st_mtime_ns)) != (plan["orig_size"], plan["orig_mtime_ns"]):
        raw = target.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise OSError(f"文件在批量编辑期间被外部修改{conflict}：{rel}")
    meta = {}
    bid = _backup_snapshot(
        target, root, data_dir, "batch_edit", raw, digest,
        batch_id=batch_id, batch_size=batch_size, meta_out=meta,
    )
    if data_dir is not None and meta.get("backup_content_skipped"):
        reason = "，拒绝无备份编辑" if best_effort else abort
        raise OSError(f"原文件体积超过备份上限（{_fs_backup.MAX_BACKUP_BLOB_BYTES} 字节）{reason}：{rel}")
    if data_dir is not None and not bid:
        raise OSError(f"备份快照失败{abort}：{rel}")
    return bid


def _remove_created(target: Path) -> None:
    if target.is_file():
        target.unlink()


def _rollback_batch(written, exc, *, batch_id: str | None = None):
    failures = []
    for plan, _ in reversed(written):
        created = bool(plan.get("is_create"))
        target = plan["target"]
        expected_sha = hashlib.sha256(plan["updated_bytes"]).hexdigest()
        try:
            # 普通异常回滚前必须校验磁盘内容仍为本批所写，绝不覆盖或删除外部用户的新内容
            if not os.path.lexists(target):
                if created:
                    continue
                raise OSError("文件在回滚前已不存在（可能已被外部删除），拒绝静默重建")
            if target.is_symlink() or not target.is_file():
                raise OSError("目标路径在回滚前类型已变化，拒绝覆盖")
            if _fs_backup._file_sha256(target) != expected_sha:
                raise OSError("文件在回滚前已被外部修改，拒绝覆盖或删除用户新内容")
            if created:
                _remove_created(target)
            elif isinstance(plan.get("orig_bytes"), bytes):
                _atomic_write_bytes(target, plan["orig_bytes"])
        except OSError as err:
            action = "删除新建文件" if created else "恢复原文件"
            _logger.error("batch_edit 回滚%s失败: path=%s err=%s", action, plan["rel_path"], err)
            failures.append({"path": str(plan["rel_path"]), "error": str(err)})
    if not failures:
        return {"ok": False, "error": f"批量写入中途发生错误（已尝试回滚已写文件）：{exc}"}
    affected = [item["path"] for item in failures if item["path"]]
    paths = ", ".join(affected)
    return {
        "ok": False, "error_code": "BATCH_ROLLBACK_INCOMPLETE",
        "batch_id": batch_id,
        "rollback_incomplete": True, "rollback_errors": failures,
        "affected_paths": affected, "recoverable": False,
        "error": (f"批量写入中途发生错误（{exc}），且部分文件回滚失败（{paths}），"
                  "工作区可能处于部分写入状态，请检查受影响文件"),
    }


def _batch_results(
    root,
    data_dir,
    entries,
    errors,
    best_effort,
    *,
    batch_id=None,
    commit_err=None,
):
    """预览与实写复用相同的体检、漂移报告和 diff 预算；预览不产生备份和审计。"""
    entries = list(entries)
    dry_run = batch_id is None
    has_recoverable_backup = data_dir is not None and any(bid for _, bid in entries if bid)
    # 写前事务已以 pending 状态持久化快照，即便 _finish_batch 失败仍可按 batch_id 整批校验撤回。
    effective_id = batch_id if has_recoverable_backup else None
    results, diffs, omitted, drifted, warnings, audit = [], [], [], [], [], []
    budget, truncated = 6000, False
    for plan, bid in entries:
        rel = plan["rel_path"]
        result = _edit_result(plan, compact=True)
        results.append(result)
        drifted.extend({"path": rel, **d} for d in result.get("drifted_hunks", []))
        if budget > 200:
            diff = _make_unified_diff(rel, plan["orig_norm"], plan["working_norm"], max_chars=min(2000, budget))
            if diff:
                truncated |= "... [diff 已截断" in diff
                diffs.append(diff)
                budget -= len(diff) + 2
        elif plan["orig_norm"] != plan["working_norm"]:
            truncated = True
            omitted.append(rel)
        if dry_run:
            continue
        result["backup"] = bid or None
        syntax = result.get("syntax_check")
        if syntax is not None and not syntax.get("ok"):
            warnings.append(f"{rel} 第 {syntax.get('line')} 行（{syntax['engine']}）：{syntax.get('error')}")
        audit.append((
            "batch_edit", root, rel,
            f"batch_id={effective_id or '-'} hunks={plan['applied']} bytes={result['bytes']} backup={result['backup'] or '-'}",
        ))

    succeeded_count = sum(1 for r in results if r.get("ok") is True)
    undoable_paths = [
        str(r["path"]) for r in results
        if r.get("ok") is True and bool(r.get("backup"))
    ]
    if not dry_run and not undoable_paths:
        effective_id = None

    out = {
        "ok": not errors, "results": results, "diff": "\n\n".join(diffs),
        "diff_truncated": truncated, "diff_omitted_files": omitted,
    }
    if best_effort:
        out["partial"] = bool(errors and succeeded_count > 0)
    if dry_run:
        out.update(dry_run=True, files_checked=len(results))
        if errors:
            out.update(failed_count=len(errors), errors=errors)
    else:
        _record_write_audit_batch(data_dir, audit)
        out.update(batch_id=effective_id, files_modified=succeeded_count)
        if errors:
            if commit_err and effective_id:
                message = (
                    f"部分文件写入成功（成功 {succeeded_count} 个，失败 {len(errors)} 个），"
                    "写前 pending 备份已保留，但批次收尾提交失败（请按 batch_id 整批校验后撤回）"
                )
            elif effective_id:
                message = f"部分文件写入成功（成功 {succeeded_count} 个，失败 {len(errors)} 个，可按 batch_id 撤回已写子集）"
            else:
                message = (
                    f"部分文件已落盘（成功 {succeeded_count} 个，失败 {len(errors)} 个），"
                    "未生成可用备份索引，无法通过 batch_id 撤回"
                )
            out.update(
                _batch_failures(
                    errors,
                    message,
                    best_effort,
                    partial=bool(succeeded_count > 0),
                    any_disk_written=bool(succeeded_count > 0),
                )
            )
        if commit_err:
            if effective_id:
                out["backup_pending"] = True
                out["backup_warning"] = (
                    f"文件已落盘，写前 pending 备份已保留（batch_id={effective_id}），"
                    f"但批次收尾提交失败（请按 batch_id 整批校验后撤回）：{commit_err}"
                )
            else:
                out["backup_warning"] = f"文件已落盘，但批量备份索引提交失败（无法通过 undo_edit 撤回）：{commit_err}"
                out["undoable"] = False
        elif not effective_id and succeeded_count > 0:
            out["undoable"] = False
        if warnings:
            if effective_id:
                out["warning"] = "部分文件内置语法体检报错，请立即修复或调 undo_edit 整批撤回：" + " | ".join(warnings)
            else:
                out["warning"] = "部分文件内置语法体检报错，请立即修复（本次无可用整批撤回）：" + " | ".join(warnings)
    if drifted:
        out["drifted_hunks"] = drifted
    return out


def batch_edit(
    project_root: Path,
    files: list[dict],
    data_dir: Path | None = None,
    dry_run: bool = False,
    best_effort: bool = False,
) -> dict:
    """多文件原子事务编辑：先在内存中全量校验所有文件与替换块，全部通过才统一备份并落盘，共享 batch_id 可一键整批撤回。
    当 best_effort=True 时允许跳过预检或写盘失败的文件，继续应用其余文件并按三态契约返回。
    """
    if not isinstance(files, list) or not files:
        return {"ok": False, "error": "files 必须是非空列表，每项包含 path 以及 edits（或 old_text/new_text）"}
    if len(files) > _MAX_BATCH_FILES:
        return {"ok": False, "error": f"单次批量编辑最多支持 {_MAX_BATCH_FILES} 个文件"}

    root = Path(os.path.realpath(project_root))
    plans, errors = _prepare_batch(root, files)
    if errors and (not best_effort or not plans):
        return _batch_failures(errors, "预检失败", best_effort)
    if dry_run:
        return _batch_results(root, data_dir, ((p, None) for p in plans), errors, best_effort)

    batch_id = f"batch_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}"
    staged, written, commit_err = [], [], None
    # 以固定顺序持有所有路径锁，直到同一 WAL 会话提交或回滚完成。
    plan_lock_keys = {
        plan["index"]: os.path.normcase(os.path.realpath(str(plan["target"])))
        for plan in plans
    }
    keys = set(plan_lock_keys.values())
    with contextlib.ExitStack() as stack:
        for key in sorted(keys):
            stack.enter_context(_get_file_lock(Path(key)))
        try:
            with _batch_backup_index_session(data_dir) as buf:
                for plan in plans:
                    mark = len(buf)
                    try:
                        # 持锁后复核路径并校验与锁键一致，消除锁前解析 TOCTOU 窗口
                        rechecked = resolve_writable_path(root, plan["rel_path"])
                        if os.path.normcase(os.path.realpath(str(rechecked))) != plan_lock_keys[plan["index"]]:
                            raise PathEscapeError(f"目标路径在加锁期间发生变化，已中止批量编辑：{plan['rel_path']}")
                        plan["target"] = rechecked
                        bid = _stage_batch_plan(plan, root, data_dir, batch_id, len(plans), best_effort)
                        if data_dir is not None:
                            entry = buf[-1][0]
                            entry["post_sha256"] = hashlib.sha256(plan["updated_bytes"]).hexdigest()
                            if plan.get("is_create"):
                                entry["bytes"] = len(plan["updated_bytes"])
                        staged.append((plan, bid))
                    except Exception as exc:
                        if not best_effort:
                            raise
                        del buf[mark:]
                        errors.append({"index": plan["index"], "path": plan["rel_path"], "error": str(exc)})
        except Exception as exc:
            return _batch_failures(errors + [{"index": -1, "path": "", "error": str(exc) or type(exc).__name__}],
                                   "批量备份失败", best_effort)

        try:
            for plan, bid in staged:
                target = plan["target"]
                try:
                    rechecked = resolve_writable_path(root, plan["rel_path"])
                    if os.path.normcase(os.path.realpath(str(rechecked))) != plan_lock_keys[plan["index"]]:
                        raise PathEscapeError(f"目标路径在批量写入期间发生变化，已中止写入：{plan['rel_path']}")
                    target = rechecked
                    plan["target"] = target
                    # 预写索引会延长校验与替换之间的间隔，不能覆盖此时的外部改动。
                    if plan.get("is_create"):
                        if os.path.lexists(target):
                            raise OSError(f"目标文件在批量创建期间已存在：{plan['rel_path']}")
                    elif _fs_backup._file_sha256(target) != plan["orig_sha256"]:
                        raise OSError(f"文件在批量编辑期间被外部修改：{plan['rel_path']}")
                    _atomic_write_bytes(target, plan["updated_bytes"])
                    written.append((plan, bid))
                except Exception as exc:
                    if not best_effort:
                        raise
                    errors.append({"index": plan["index"], "path": plan["rel_path"], "error": str(exc)})
            if data_dir is not None and staged:
                _fs_backup._finish_batch(data_dir, batch_id, written)
        except Exception as exc:
            if not best_effort:
                effective_batch_id = batch_id if (data_dir is not None and any(bid for _, bid in staged)) else None
                result = _rollback_batch(written, exc, batch_id=effective_batch_id)
                if data_dir is not None and not result.get("rollback_incomplete"):
                    with contextlib.suppress(OSError, sqlite3.Error):
                        _fs_backup._finish_batch(data_dir, batch_id, [])
                return result
            commit_err = str(exc) or type(exc).__name__

    if best_effort and not written:
        return _batch_failures(errors, "批量写入全部失败", True)
    return _batch_results(
        root, data_dir, written, errors, best_effort,
        batch_id=batch_id, commit_err=commit_err,
    )


def write_file(
    project_root: Path,
    rel_path: str,
    content: str,
    overwrite: bool = False,
    data_dir: Path | None = None,
    expected_hash: str = "",
    allow_shrink: bool = False,
) -> dict:
    """在主项目内新建文本文件，或显式 overwrite=True 覆盖已有文件（覆写前自动备份，写后自动语法体检）。"""
    encoded = content.encode("utf-8")
    if len(encoded) > _MAX_WRITE_BYTES:
        return {"ok": False, "error": f"内容超出单次写入上限（{_MAX_WRITE_BYTES} 字节）"}

    root = Path(os.path.realpath(project_root))
    try:
        target = resolve_writable_path(root, rel_path)
    except PathEscapeError as exc:
        return {"ok": False, "error": str(exc)}

    clean_expected_hash = (expected_hash or "").strip().lower()
    norm_content, content_has_bom = _split_content(content)
    new_lines = len(norm_content.splitlines())

    lock_key = os.path.normcase(os.path.realpath(str(target)))
    with _get_file_lock(target):
        try:
            target = resolve_writable_path(root, rel_path)
        except PathEscapeError as exc:
            return {"ok": False, "error": str(exc)}
        if os.path.normcase(os.path.realpath(str(target))) != lock_key:
            return {"ok": False, "error": f"目标路径在加锁期间发生变化，已中止写入：{rel_path}"}
        existed = target.exists()
        old_norm: str | None = None
        existing_snap: FileSnapshot | None = None
        if existed:
            if not target.is_file():
                return {"ok": False, "error": f"目标已存在且不是普通文件：{rel_path}"}
            if not overwrite:
                return {
                    "ok": False,
                    "error": (
                        f"文件已存在：{rel_path}。修改已有文件请优先使用 edit_file；"
                        "若确需整文件覆盖请显式传 overwrite=True"
                    ),
                }
            existing_snap, snap_err = _read_file_snapshot(target, strict=False)
            if snap_err:
                if "二进制" in snap_err:
                    return {"ok": False, "error": "目标是二进制文件，拒绝按文本覆盖"}
                return {"ok": False, "error": snap_err}
            if existing_snap is not None:
                old_norm = existing_snap.norm_text
                existing_lines = len(old_norm.splitlines())
                cur_sha256 = existing_snap.sha256
                # 护栏 1：覆写已有 >500 行大文件时，强制要求传入 expected_hash 防盲写覆盖
                if existing_lines > _WRITE_FILE_OVERWRITE_MAX_LINES and not clean_expected_hash:
                    return {
                        "ok": False,
                        "error_code": "EXPECTED_HASH_REQUIRED",
                        "existing_lines": existing_lines,
                        "actual_hash": cur_sha256[:12],
                        "error": (
                            f"文件已有 {existing_lines} 行（超过 {_WRITE_FILE_OVERWRITE_MAX_LINES} 行），"
                            "write_file(overwrite=True) 覆写大文件必须传入 expected_hash 防盲写覆盖"
                            "（请先 read_file 获取 content_hash；若文件过大导致 read_file 未返回 content_hash，"
                            f"可直接复用本次错误响应中的 actual_hash={cur_sha256[:12]} 重新调用）"
                        ),
                    }
                if error := _hash_error(clean_expected_hash, cur_sha256, "覆写"):
                    return error
                # 护栏 2：防腰斩守卫（>200 行文件新内容行数 < 原文件 50% 时默认拒绝）
                if (
                    existing_lines > _WRITE_FILE_SHRINK_GUARD_MIN_LINES
                    and not allow_shrink
                    and new_lines < existing_lines * _WRITE_FILE_SHRINK_GUARD_MIN_RATIO
                ):
                    return {
                        "ok": False,
                        "error_code": "SHRINK_GUARD_REJECTED",
                        "existing_lines": existing_lines,
                        "new_lines": new_lines,
                        "error": (
                            f"防腰斩守卫拦截：原文件 {existing_lines} 行，新内容仅 {new_lines} 行"
                            "（低于原文件 50%）；若确需大幅删减，请显式传入 allow_shrink=True 确认"
                        ),
                    }

        try:
            final_bytes = _encode_content(norm_content, existing_snap, content_has_bom)
        except UnicodeEncodeError:
            encoding = (existing_snap and existing_snap.encoding) or "utf-8"
            return {"ok": False, "error": f"新内容包含无法使用原文件编码（{encoding}）表示的字符，拒绝写入"}

        backup_name = ""
        if existed:
            backup_name, backup_err = _ensure_recoverable_backup(
                target, root, data_dir, "write_file", rel_path, "覆写",
                raw_bytes=existing_snap and existing_snap.raw_bytes,
                content_sha256=existing_snap and existing_snap.sha256,
                fail_verb="覆盖",
            )
            if backup_err is not None:
                return backup_err
        try:
            _atomic_write_bytes(target, final_bytes)
        except OSError as exc:
            if data_dir is not None and backup_name:
                with contextlib.suppress(Exception):
                    _delete_backup_record(Path(data_dir), backup_name)
            return {"ok": False, "error": f"写入失败：{exc}"}

        if not existed:
            backup_name = _record_created_backup(target, root, data_dir)
            if data_dir is not None and not backup_name:
                return _cleanup_created_file(
                    target, rel_path, "新建文件",
                    expected_sha256=hashlib.sha256(final_bytes).hexdigest(),
                )

    res = _check_result({
        "ok": True, "path": rel_path, "created": not existed,
        "bytes": len(final_bytes), "lines": new_lines, "backup": backup_name or None,
    }, norm_content)
    _record_write_audit(
        data_dir, "write_file", root, rel_path,
        f"created={not existed} bytes={len(final_bytes)} backup={backup_name or '-'}",
    )
    if old_norm is not None:
        res["diff"] = _make_unified_diff(rel_path, old_norm, norm_content)
    return res


def move_file(
    project_root: Path,
    src_path: str,
    dst_path: str,
    sync_unity_meta: bool = True,
    data_dir: Path | None = None,
) -> dict:
    """在当前主项目内移动/重命名文件（可选联动迁移 Unity .meta 伴随文件）。"""
    root = Path(os.path.realpath(project_root))
    try:
        src = resolve_writable_path(root, src_path)
        dst = resolve_writable_path(root, dst_path)
    except PathEscapeError as exc:
        return {"ok": False, "error": str(exc)}

    if not src.is_file():
        return {"ok": False, "error": f"源文件不存在：{src_path}"}
    if os.path.lexists(str(dst)):
        return {"ok": False, "error": f"目标路径已存在，拒绝覆盖：{dst_path}"}

    meta_moved = False
    raw_src_meta = Path(str(src) + ".meta")
    raw_dst_meta = Path(str(dst) + ".meta")
    lock_key_set = {
        os.path.normcase(os.path.realpath(str(src))),
        os.path.normcase(os.path.realpath(str(dst))),
    }
    if sync_unity_meta:
        lock_key_set.add(os.path.normcase(os.path.realpath(str(raw_src_meta))))
        lock_key_set.add(os.path.normcase(os.path.realpath(str(raw_dst_meta))))
    lock_keys = sorted(lock_key_set)
    main_moved = False
    with contextlib.ExitStack() as stack:
        for k in lock_keys:
            stack.enter_context(_get_file_lock(Path(k)))
        try:
            src = resolve_writable_path(root, src_path)
            dst = resolve_writable_path(root, dst_path)
        except PathEscapeError as exc:
            return {"ok": False, "error": str(exc)}
        if not src.is_file():
            return {"ok": False, "error": f"源文件不存在：{src_path}"}
        if os.path.lexists(str(dst)):
            return {"ok": False, "error": f"目标路径已存在，拒绝覆盖：{dst_path}"}
        src_meta: Path | None = None
        dst_meta: Path | None = None
        should_move_meta = False
        if sync_unity_meta and os.path.lexists(str(Path(str(src) + ".meta"))):
            src_rel_norm = src.relative_to(root).as_posix()
            dst_rel_norm = dst.relative_to(root).as_posix()
            try:
                src_meta = resolve_writable_path(root, f"{src_rel_norm}.meta")
                dst_meta = resolve_writable_path(root, f"{dst_rel_norm}.meta")
            except PathEscapeError as exc:
                return {"ok": False, "error": f"联动 .meta 路径校验失败：{exc}"}
            if src_meta.is_file():
                if os.path.lexists(str(dst_meta)):
                    return {"ok": False, "error": f"目标 .meta 已存在，拒绝覆盖：{dst_path}.meta"}
                should_move_meta = True
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
            main_moved = True
            if should_move_meta and src_meta is not None and dst_meta is not None:
                shutil.move(str(src_meta), str(dst_meta))
                meta_moved = True
        except OSError as exc:
            if main_moved:
                try:
                    shutil.move(str(dst), str(src))
                    # shutil.move can copy the sidecar, then fail to unlink the source.
                    if src_meta is not None and dst_meta is not None and (
                        os.path.lexists(dst_meta) or not os.path.lexists(src_meta)
                    ):
                        return {
                            "ok": False,
                            "error_code": "MOVE_META_PARTIAL",
                            "undoable": False,
                            "rolled_back": False,
                            "rollback_incomplete": True,
                            "src_path": src_path,
                            "dst_path": dst_path,
                            "affected_paths": [src_path, dst_path, f"{src_path}.meta", f"{dst_path}.meta"],
                            "error": f"主文件已回滚，但 .meta 未恢复原状：{exc}",
                        }
                    return {
                        "ok": False,
                        "src_path": src_path,
                        "dst_path": dst_path,
                        "affected_paths": [src_path, dst_path],
                        "error": f"移动 .meta 文件失败（主文件已回滚成功）：{exc}",
                    }
                except OSError as rb_exc:
                    _logger.error(
                        "move_file .meta move and main rollback both failed for %s -> %s: %s; %s",
                        src_path, dst_path, exc, rb_exc,
                    )
                    return {
                        "ok": False,
                        "error_code": "MOVE_META_ROLLBACK_FAILED",
                        "undoable": False,
                        "rolled_back": False,
                        "rollback_incomplete": True,
                        "src_path": src_path,
                        "dst_path": dst_path,
                        "affected_paths": [src_path, dst_path, f"{src_path}.meta", f"{dst_path}.meta"],
                        "error": f"移动 .meta 文件失败：{exc}；主文件回滚失败：{rb_exc}",
                    }
            partial_paths = [src_path, dst_path] if os.path.lexists(str(dst)) else []
            out: dict[str, Any] = {"ok": False, "error": f"移动文件失败：{exc}"}
            if partial_paths:
                out["affected_paths"] = partial_paths
            return out

        backup_id = _record_move_backup(src_path, dst_path, root, data_dir, meta_moved=meta_moved)
        if data_dir is not None and not backup_id:
            rb_errors: list[str] = []
            meta_rolled_back = not meta_moved
            main_rolled_back = False
            if meta_moved and src_meta is not None and dst_meta is not None:
                try:
                    shutil.move(str(dst_meta), str(src_meta))
                    meta_rolled_back = True
                except OSError as rb_exc:
                    rb_errors.append(f".meta 回滚失败：{rb_exc}")
            try:
                shutil.move(str(dst), str(src))
                main_rolled_back = True
            except OSError as rb_exc:
                rb_errors.append(f"主文件回滚失败：{rb_exc}")
            if main_rolled_back and meta_rolled_back:
                _logger.warning(
                    "move_file backup registration failed; rolled back %s -> %s",
                    dst_path,
                    src_path,
                )
                return {
                    "ok": False,
                    "error_code": "MOVE_BACKUP_FAILED",
                    "backup_failed": True,
                    "undoable": False,
                    "rolled_back": True,
                    "src_path": src_path,
                    "dst_path": dst_path,
                    "error": f"移动备份登记失败，已原样移回恢复：{src_path}",
                }
            rb_detail = "；".join(rb_errors) or "未知回滚异常"
            _logger.error(
                "move_file backup registration and rollback failed for %s -> %s: %s",
                src_path,
                dst_path,
                rb_detail,
            )
            return {
                "ok": False,
                "error_code": "MOVE_BACKUP_ROLLBACK_FAILED",
                "backup_failed": True,
                "undoable": False,
                "rolled_back": False,
                "rollback_incomplete": True,
                "src_path": src_path,
                "dst_path": dst_path,
                "meta_moved": meta_moved and not meta_rolled_back,
                "affected_paths": (
                    [src_path, dst_path, f"{src_path}.meta", f"{dst_path}.meta"]
                    if should_move_meta
                    else [src_path, dst_path]
                ),
                "error": f"移动备份登记失败且原样移回未完全恢复（不可通过 undo_edit 撤回）：{rb_detail}",
            }

    _record_write_audit(
        data_dir,
        "move_file",
        root,
        dst_path,
        f"src={src_path} sync_unity_meta={meta_moved} backup={backup_id or '-'}",
    )
    res: dict = {
        "ok": True,
        "src_path": src_path,
        "dst_path": dst_path,
        "meta_moved": meta_moved,
        "undoable": bool(backup_id),
    }
    if backup_id:
        res["backup_id"] = backup_id
    return res


def delete_file(
    project_root: Path,
    rel_path: str,
    data_dir: Path | None = None,
) -> dict:
    """软删除当前主项目内文件：先备份快照到 backups/ 并记入 index.json，支持 undo_edit 复活。"""
    root = Path(os.path.realpath(project_root))
    try:
        target = resolve_writable_path(root, rel_path)
    except PathEscapeError as exc:
        return {"ok": False, "error": str(exc)}

    backup_meta: dict[str, Any] = {}
    lock_key = os.path.normcase(os.path.realpath(str(target)))
    with _get_file_lock(target):
        try:
            target = resolve_writable_path(root, rel_path)
        except PathEscapeError as exc:
            return {"ok": False, "error": str(exc)}
        if os.path.normcase(os.path.realpath(str(target))) != lock_key:
            return {"ok": False, "error": f"目标路径在加锁期间发生变化，已中止删除：{rel_path}"}
        if not target.is_file():
            return {"ok": False, "error": f"目标文件不存在或不是普通文件：{rel_path}"}

        backup_name = _backup_existing(
            target, root, data_dir, action="delete", meta_out=backup_meta, allow_content_skip=True,
        )
        if data_dir is not None and not backup_name:
            return {"ok": False, "error": f"备份快照失败，已中止删除：{rel_path}"}

        archived = False
        try:
            if data_dir is not None and backup_meta.get("backup_content_skipped"):
                _archive_large_file(target, data_dir, backup_name)
                archived = True
            else:
                target.unlink()
        except OSError as exc:
            if data_dir is not None and backup_name:
                try:
                    _delete_backup_record(Path(data_dir), backup_name)
                except Exception:
                    pass
                _cleanup_large_backup_files(Path(data_dir), [backup_name])
            return {"ok": False, "error": f"删除文件失败：{exc}"}

    _record_write_audit(
        data_dir,
        "delete_file",
        root,
        rel_path,
        f"backup={backup_name or '-'}{' archived=1' if archived else ''}",
    )
    res: dict[str, Any] = {
        "ok": True,
        "path": rel_path,
        "deleted": True,
        "backup": backup_name or None,
    }
    if backup_meta.get("backup_content_skipped"):
        res["backup_content_skipped"] = True
    if archived:
        res["archived"] = True
    return res
