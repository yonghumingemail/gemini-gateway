# === FILE: agent_dispatch.py ===
"""独立解耦本地 Agent 派发与增量审查包引擎（零外部 8765 依赖）。

为什么单独成模块：
将本地 CLI 预设白名单、双向 _GATEWAY_ROOT 拦截、prompt.md 无损落盘、
跨通道同项目写独占、后台增量审查包（changed_files + diff_stat + verify_profile + 脱敏尾日志）
以及 10s 软防抖状态缓存全内聚于单一宿主单例 AgentDispatcher，供双通道 MCP 与 /admin 共享。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime
from pathlib import Path
from typing import Any

from agent_monitor import (
    AgentStreamMonitor,
    build_error_summary,
    detect_agy_zero_exit_timeout,
)
from cli_presets import KNOWN_CLI_SPECS
from config import GatewayConfig
from exec_runner import (
    build_agent_env,
    decode_and_normalize_log,
    trim_utf8_boundary,
)
from fs_git import _build_git_readonly_cmd, _git_readonly_env
import win_platform
from jobs import (
    JobManager,
    _normalize_project_key,
    get_project_write_running,
    read_redacted_log_slice,
)
from path_guard import (
    PathEscapeError,
    _GATEWAY_ROOT,
    ensure_within_root,
    is_protected_gateway_dir,
    is_sensitive_path,
    resolve_writable_path,
    resolve_safe_path,
)
from redact import redact_object, redact_secrets, redact_source_secrets
from verify_runner import get_project_profiles, run_verify_sync

# Shared by both channel dispatchers and all DB attachments in one gateway process.
_CURRENT_BOOT_EPOCH = str(uuid.uuid4())

# 10s 状态查询软防抖窗口（G-4：非终态短时间重复查询返回缓存快照，严禁 429）
STATUS_CACHE_TTL_S = 10.0
# 审查包尾日志上限（4KB）
REVIEW_BUNDLE_LOG_TAIL_BYTES = 4096
# SSE 终态摘要推送载荷硬上限（6KB）
_TERMINAL_SSE_MAX_BYTES = 6144
# 终态映射：jobs.py 状态 -> agent_tasks 状态
_JOB_STATE_TO_TASK_STATE: dict[str, str] = {
    "running": "running",
    "timeout": "timed_out",
    "killed": "cancelled",
    "orphaned": "orphaned",
    "failed": "failed",
}
# 人工复审适用的 5 种终态（排除用户主动取消 cancelled 与重启残留 orphaned）
_REVIEW_ELIGIBLE_STATES = frozenset({
    "succeeded",
    "failed",
    "timed_out",
    "verify_failed",
    "scope_violation",
})
# 同波次兄弟任务写域豁免时间下界（秒）：防止历史同名 wave_id 永久豁免
_SAME_WAVE_TIME_WINDOW_S = 3600.0

# 工作流事件流解析器已独立抽离至 workflow_parser.py；此处透出常用符号保持对外与单测兼容
from workflow_parser import (
    MIN_MEAN_OUTPUT_TOKENS,
    MIN_SPEED_DURATION_SECONDS,
    _MODEL_PRICING_PER_1M,
    _TERMINAL_TASK_STATES,
    _WORKFLOW_CACHE_MAX_ITEMS,
    _WORKFLOW_MAX_DETAILED_STEPS,
    _WORKFLOW_MAX_LINE_CARRY_BYTES,
    _WORKFLOW_PARAM_SUMMARY_KEYS,
    _WORKFLOW_PARAM_VALUE_MAX_CHARS,
    _WORKFLOW_READ_CHUNK_BYTES,
    _WORKFLOW_STEP_OUTPUT_MAX_CHARS,
    _WORKFLOW_STEP_TEXT_MAX_CHARS,
    _WorkflowCheckpoint,
    _WorkflowLogParser,
    _compute_cache_hit_pct,
    _compute_usage_cost_usd,
    _extract_usage_fields,
    _lookup_model_pricing,
    _make_empty_step,
    _normalize_step_state,
    _normalize_subagents_list,
    _parse_event_timestamp,
    _parse_task_workflow_log,
    _sanitize_workflow_params,
    _summarize_workflow_params,
    _to_nonneg_float,
    _to_nonneg_int,
    _truncate_text,
)

_WILDCARD_CHARS = ("*", "?", "[")
_SAFE_TASK_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_REVIEW_BUNDLE_MAX_CHANGED_FILES = 50
_REVIEW_BUNDLE_DIFF_STAT_MAX_LINES = 20
_REVIEW_BUNDLE_DIFF_STAT_MAX_CHARS = 1500
_COMPACT_VERIFY_SUMMARY_CHARS = 300
_COMPACT_FAIL_LOG_TAIL_CHARS = 2048
_SCOPE_EXEMPT_PREFIXES = (".smart-orchestration/", "runs/")
_DEFAULT_STREAM_STARTUP_IDLE_S = 120.0
_NON_STREAM_STARTUP_IDLE_CAP_S = 1800.0
# diff 新增 '+' 行凭据扫描上限（防超大 diff 拖慢收尾或超时卡死）
_DIFF_SECRET_SCAN_MAX_BYTES = 256 * 1024
_DIFF_SECRET_SCAN_MAX_LINES = 4000
_DIFF_SECRET_SCAN_TIMEOUT_S = 1.5
_DIFF_HUNK_NEW_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))?")


def _resolve_startup_idle_s(
    argv: list[str],
    preset_cfg: dict[str, Any],
    effective_timeout_s: int | float,
) -> float:
    """按 preset 显式覆盖及流式/非流式输出模式计算 AgentStreamMonitor.startup_idle_s。"""
    raw_override = preset_cfg.get("startup_idle_s")
    if raw_override is not None and not isinstance(raw_override, bool):
        try:
            override_val = float(raw_override)
            if math.isfinite(override_val) and override_val > 0:
                return override_val
        except (TypeError, ValueError):
            pass

    is_stream_json = any(
        str(arg) == "stream-json" or str(arg).endswith("=stream-json")
        for arg in argv
    )
    if is_stream_json:
        return _DEFAULT_STREAM_STARTUP_IDLE_S

    eff_timeout = float(effective_timeout_s)
    if not math.isfinite(eff_timeout) or eff_timeout <= 0:
        return _NON_STREAM_STARTUP_IDLE_CAP_S
    if eff_timeout >= _DEFAULT_STREAM_STARTUP_IDLE_S:
        return min(eff_timeout, _NON_STREAM_STARTUP_IDLE_CAP_S)
    return eff_timeout


def is_gateway_root_overlap(project_root: Path) -> bool:
    """仅检测目标目录是否等于或位于 _GATEWAY_ROOT 内部，不再向上封杀包含网关的父工作区。"""
    real_proj = Path(os.path.realpath(project_root))
    real_gw = Path(os.path.realpath(_GATEWAY_ROOT))
    if os.path.normcase(str(real_proj)) == os.path.normcase(str(real_gw)):
        return True
    try:
        ensure_within_root(real_gw, real_proj)
        return True
    except PathEscapeError:
        pass
    return False


def validate_allowed_write_files(
    project_root: Path,
    allowed_write_files: list[str] | None,
    *,
    allow_self_dispatch: bool = False,
) -> tuple[list[str], str | None]:
    """校验可选写范围提示列表：禁止 '.'/'./'/real==root/通配符/越界/受保护目录/敏感文件。"""
    if not allowed_write_files:
        return [], None
    real_root = Path(os.path.realpath(project_root))
    norm_root = os.path.normcase(str(real_root))
    cleaned: list[str] = []
    for raw in allowed_write_files:
        if not isinstance(raw, str):
            return [], "allowed_write_files 仅允许字符串相对路径"
        item = raw.strip()
        if not item:
            return [], "allowed_write_files 不允许空路径"
        if any(ch in item for ch in _WILDCARD_CHARS):
            return [], f"allowed_write_files 禁止包含通配符：{item}"
        norm_raw = item.replace("\\", "/").strip("/")
        if norm_raw in ("", ".") or item in (".", "./", ".\\"):
            return [], f"allowed_write_files 禁止放行整仓根目录：{item}"
        if Path(item).is_absolute() or (len(item) >= 2 and item[1] == ":"):
            return [], f"allowed_write_files 禁止使用绝对路径：{item}"
        try:
            target = resolve_writable_path(real_root, item)
        except PathEscapeError as exc:
            return [], f"allowed_write_files 路径越界或禁止写入：{exc}"
        if os.path.normcase(str(target)) == norm_root:
            return [], f"allowed_write_files 禁止指向项目根目录本身：{item}"
        if not allow_self_dispatch and is_gateway_root_overlap(target):
            return [], f"allowed_write_files 禁止指向网关目录：{item}"
        if is_protected_gateway_dir(target):
            return [], f"allowed_write_files 禁止指向受保护网关目录：{item}"
        if is_sensitive_path(real_root, target):
            return [], f"allowed_write_files 禁止指向敏感凭据文件：{item}"
        rel = os.path.relpath(str(target), str(real_root)).replace("\\", "/")
        if rel in ("", "."):
            return [], f"allowed_write_files 禁止指向项目根目录本身：{item}"
        if item.endswith(("/", "\\")) and not rel.endswith("/"):
            rel += "/"
        if rel not in cleaned:
            cleaned.append(rel)
    return cleaned, None


def _run_git_capture(project_root: Path, args: list[str], *, timeout_s: float = 5.0) -> tuple[bool, str]:
    """轻量只读 Git 采集（复用 fs_git 只读命令与隔离环境，非 Git 目录或超时自动降级）。"""
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        res = subprocess.run(
            _build_git_readonly_cmd(args),
            cwd=str(project_root),
            env=_git_readonly_env(project_root),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            **kwargs,
        )
        if res.returncode != 0:
            return False, ""
        return True, res.stdout
    except (OSError, subprocess.SubprocessError):
        return False, ""


def _get_git_head(project_root: Path) -> str:
    ok, out = _run_git_capture(project_root, ["rev-parse", "--short=12", "HEAD"], timeout_s=3.0)
    return out.strip() if ok else ""


def _fingerprint_file(project_root: Path, rel_path: str) -> str:
    """轻量文件指纹：<=2MB 算 sha256，否则 size:mtime_ns，已删记 DELETED。"""
    target = project_root / rel_path
    try:
        st = target.stat()
    except OSError:
        return "DELETED"
    if not target.is_file():
        return f"NONFILE:{st.st_mtime_ns}"
    if st.st_size <= 2 * 1024 * 1024:
        try:
            return hashlib.sha256(target.read_bytes()).hexdigest()
        except OSError:
            return f"{st.st_size}:{st.st_mtime_ns}"
    return f"{st.st_size}:{st.st_mtime_ns}"


def _is_git_repo_dir(project_root: Path) -> bool:
    """Only the project root may own .git (directory or worktree/submodule file)."""
    try:
        return (project_root / ".git").exists()
    except OSError:
        return False


def _baseline_meta(row: dict[str, Any]) -> dict[str, Any]:
    """Old tasks have no persisted baseline. Never expose this internal blob in MCP."""
    try:
        value = json.loads(row.get("baseline_meta_json") or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _display_metadata(baseline: dict[str, Any]) -> dict[str, Any]:
    # Preserve the difference between an unknown old record, None and [].
    return {k: baseline[k] for k in ("allowed_write_files", "role") if k in baseline}


def _baseline_fingerprints(baseline: dict[str, Any]) -> dict[str, str] | None:
    # An empty, successfully captured unborn repository is valid. Legacy {} is unknown.
    fps = baseline.get("pre_dirty_fingerprints")
    return fps if baseline.get("baseline_ok") is True and isinstance(fps, dict) else None

def _dispatch_conflict(code: str) -> dict[str, Any]:
    return {
        "ok": False, "code": code, "error_code": code, "http_status": 409,
        "error": ("幂等键已用于不同请求，请确认任务内容后更换键。"
                  if code == "IDEMPOTENCY_CONFLICT" else "任务版本已变化，请重新获取当前状态。"),
        "stop_polling": True,
    }


def _project_task_status(
    *,
    state: str,
    task_id: str = "",
    verify_profile: str = "",
    review_bundle: dict[str, Any] | None = None,
    cancel_requested: bool = False,
) -> dict[str, Any]:
    """统一任务状态投影（派发首包、幂等重放、状态轮询与中断回包共用单一真源）。

    拆开执行阶段（execution_state）与验收状态（verify_state）：
    - 非终态时 stop_polling 恒为 False，并明确提示沿用原 task_id 继续查询；
    - 仅终态（或无任务的 idle）返回 stop_polling=True，且明确说明终态不自动等于验收通过；
    - 保留既有 verify_status 字段向后兼容。
    """
    norm_state = str(state or "unknown").strip() or "unknown"
    bundle = review_bundle if isinstance(review_bundle, dict) else {}
    eff_profile = str(verify_profile or bundle.get("verify_profile") or "").strip()
    raw_verify_status = str(bundle.get("verify_status") or "").strip().lower()
    raw_verify_passed = bundle.get("verify_passed")

    if norm_state == "idle":
        execution_state = "idle"
        stop_polling = True
    elif norm_state in _TERMINAL_TASK_STATES:
        execution_state = "terminal"
        stop_polling = True
    elif norm_state == "queued":
        execution_state = "accepted"
        stop_polling = False
    else:
        execution_state = "running"
        stop_polling = False

    if raw_verify_status == "passed" or (raw_verify_passed is True and raw_verify_status != "failed"):
        verify_state = "passed"
    elif raw_verify_status == "failed" or raw_verify_passed is False or norm_state == "verify_failed":
        verify_state = "failed"
    elif raw_verify_status == "skipped_closing" or eff_profile:
        verify_state = "skipped"
    else:
        verify_state = "not_required"

    if raw_verify_status:
        compat_verify_status = raw_verify_status
    elif verify_state in ("passed", "failed"):
        compat_verify_status = verify_state
    else:
        compat_verify_status = "skipped"

    tid = str(task_id or "").strip()
    target = f"task_id={tid}" if tid else "原 task_id"
    if execution_state == "idle":
        message = "当前暂无本地 Agent 任务记录。"
    elif not stop_polling:
        if cancel_requested:
            message = (
                f"任务已收到取消请求，尚未到达终态（execution_state={execution_state}）。"
                f"请继续沿用 {target} 串行调用 get_task_status 确认终态，不要重派。"
            )
        elif execution_state == "accepted":
            message = (
                f"任务已受理排队（execution_state=accepted），尚未到达终态。"
                f"请继续沿用 {target} 串行调用 get_task_status(wait_s=15) 跟进，不要换键重派。"
            )
        else:
            message = (
                f"任务仍在执行中（execution_state=running），尚未到达终态。"
                f"请继续沿用 {target} 串行调用 get_task_status(wait_s=15) 跟进，不要换键重派。"
            )
    else:
        if norm_state == "succeeded" and verify_state == "passed":
            message = (
                "任务已到达终态（execution_state=terminal，verify_state=passed），可停止轮询。"
                "终态不自动等于最终验收通过，仍须核对变更范围、越界记录与审查证据。"
            )
        elif norm_state == "succeeded":
            message = (
                f"任务执行已到达终态（execution_state=terminal，verify_state={verify_state}），可停止轮询。"
                "终态不自动等于验收通过，当前未配置自动验收或验收已跳过，仍须核对变更并执行宿主验收。"
            )
        else:
            message = (
                f"任务已到达终态（state={norm_state}，execution_state=terminal，verify_state={verify_state}），可停止轮询。"
                "终态不自动等于验收通过，请检查 error_code、error_summary 与审查包证据。"
            )

    return {
        "execution_state": execution_state,
        "verify_state": verify_state,
        "verify_status": compat_verify_status,
        "stop_polling": stop_polling,
        "message": message,
    }


def _workspace_digest(root: Path, status: str, paths: list[str]) -> str:
    """Fold staged OIDs, HEAD and working-tree fingerprints into an advisory drift signal."""
    digest = hashlib.sha256(status.encode("utf-8"))
    for rel in sorted(paths):
        try:
            target = root / rel
            ensure_within_root(root, target)
            if target.is_symlink() or is_sensitive_path(root, target):
                continue
            fingerprint = _fingerprint_file(root, rel)
        except (OSError, ValueError, PathEscapeError):
            fingerprint = "UNAVAILABLE"
        digest.update(json.dumps([rel, fingerprint]).encode("utf-8"))
    return digest.hexdigest()


def _review_drift(row: dict[str, Any]) -> str | None:
    if row.get("baseline_status") not in ("ok", "empty") or not row.get("project_root"):
        return None
    try:
        bundle = json.loads(row.get("review_bundle_json") or "{}")
    except (TypeError, ValueError):
        return None
    prior = bundle.get("post_diff_digest") if isinstance(bundle, dict) else None
    if not prior:
        return None
    root = Path(row["project_root"])
    if not _is_git_repo_dir(root):
        return "stale"
    ok, status = _run_git_capture(root, ["status", "--porcelain=v2", "--branch", "-uall"])
    if not ok:
        return "stale"
    _, paths = _parse_porcelain_v2_head_and_paths(status)
    return "stale" if _workspace_digest(root, status, paths) != prior else None



def _elapsed_ms(start: float) -> int:
    return max(0, round((time.monotonic() - start) * 1000))


def _parse_porcelain_v2_head_and_paths(status_out: str) -> tuple[str, list[str]]:
    """解析 git status --porcelain=v2 --branch -uall，一次提取 short-12 HEAD 与全部脏路径（重命名同时提取新旧路径）。"""
    head_short = ""
    paths: list[str] = []
    seen: set[str] = set()

    for line in status_out.splitlines():
        if not line:
            continue
        if line.startswith("# "):
            if line.startswith("# branch.oid "):
                oid = line[len("# branch.oid "):].strip()
                if oid and oid != "(initial)":
                    head_short = oid[:12]
            continue

        tag = line[0]
        raw_paths: list[str] = []
        if tag == "1":
            parts = line.split(" ", 8)
            if len(parts) >= 9:
                raw_paths.append(parts[8])
        elif tag == "2":
            parts = line.split(" ", 9)
            if len(parts) >= 10:
                path_pair = parts[9]
                if "\t" in path_pair:
                    new_p, old_p = path_pair.split("\t", 1)
                    raw_paths.extend([new_p, old_p])
                else:
                    raw_paths.append(path_pair)
        elif tag == "u":
            parts = line.split(" ", 10)
            if len(parts) >= 11:
                raw_paths.append(parts[10])
        elif tag == "?":
            if len(line) >= 3:
                raw_paths.append(line[2:])
        else:
            continue

        for raw_path in raw_paths:
            rel = raw_path.strip().strip('"').replace("\\", "/")
            if rel and rel not in seen:
                seen.add(rel)
                paths.append(rel)

    return head_short, paths


def _parse_porcelain_v2_staged_paths(status_out: str) -> list[str]:
    """复用 porcelain=v2 输出提取 index 暂存路径（XY[0] != '.'），零额外 git 进程。"""
    staged, seen, col_map = [], set(), {"1": 8, "2": 9, "u": 10}
    for line in status_out.splitlines():
        idx = col_map.get(line[:1])
        if idx is None:
            continue
        parts = line.split(" ", idx)
        if len(parts) <= idx or parts[1][:1] in ("", "."):
            continue
        raw = parts[idx].split("\t", 1)[0] if line[0] == "2" else parts[idx]
        rel = raw.strip().strip('"').replace("\\", "/")
        if rel and rel not in seen:
            seen.add(rel)
            staged.append(rel)
    return staged


def _scan_diff_added_secrets(
    project_root: Path, base_head: str, changed_files: list[str], *, untracked: tuple[str, ...] = (),
) -> tuple[list[str], bool]:
    """有状态扫描 diff 新增 '+' 行强特征凭据，防 '++ /dev/null' 等内容绕过并始终按 changed_files 过滤。"""
    allowed = {_normalize_rel_path(p.strip().strip('"')) for p in changed_files}
    hits, cur_file, cur_line, new_rem, n_lines, n_bytes = [], "", 0, 0, 0, 0
    untracked_lines, untracked_bytes = 0, 0
    truncated = False
    # git diff 不含未跟踪文件。复用同次 status，排除派发前已有且未改动的文件。
    real_root = Path(os.path.realpath(project_root))
    for raw_rel in untracked:
        rel = _normalize_rel_path(raw_rel.strip().strip('"'))
        if rel not in allowed:
            continue
        try:
            path = resolve_safe_path(real_root, rel, root_is_real=True)
            if path != real_root / rel or not path.is_file():
                truncated = True
                continue
            with path.open("rb") as stream:
                probe = stream.read(8192)
                if b"\x00" in probe:
                    # 二进制未跟踪文件直接跳过，且不计入 256 KB 扫描预算
                    continue
                remaining = _DIFF_SECRET_SCAN_MAX_BYTES - untracked_bytes + 1
                if remaining <= len(probe):
                    raw = probe[:remaining]
                else:
                    raw = probe + stream.read(remaining - len(probe))
        except (OSError, PathEscapeError):
            truncated = True
            continue
        untracked_bytes += len(raw)
        line_cap_hit = False
        for number, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
            untracked_lines += 1
            if untracked_lines > _DIFF_SECRET_SCAN_MAX_LINES:
                truncated = True
                line_cap_hit = True
                break
            if redact_source_secrets(line) != line:
                hits.append(f"secret:{rel}:L{number}")
                if len(hits) >= 20:
                    return hits, True
        if line_cap_hit or untracked_bytes > _DIFF_SECRET_SCAN_MAX_BYTES:
            # 未跟踪文本超预算时仅跳出未跟踪循环，确保后续 git diff 密钥扫描照常执行
            truncated = True
            break
    if not base_head or not changed_files:
        return hits, truncated
    args = ["diff", "-U0", base_head] + (["--", *changed_files] if len(changed_files) <= 64 else [])
    ok, diff_out = _run_git_capture(project_root, args, timeout_s=_DIFF_SECRET_SCAN_TIMEOUT_S)
    if not ok:
        return hits, True
    for line in diff_out.splitlines():
        if new_rem == 0:
            if line.startswith("+++ "):
                raw_p = line[4:].strip().strip('"')
                cur_file = "" if raw_p == "/dev/null" else _normalize_rel_path(raw_p[2:] if raw_p.startswith("b/") else raw_p)
                cur_line = 0
            elif line.startswith("@@ "):
                if m := _DIFF_HUNK_NEW_RE.match(line):
                    cur_line = int(m.group(1))
                    new_rem = int(m.group(2)) if m.group(2) is not None else 1
        elif line.startswith("+"):
            if cur_file and cur_file in allowed:
                added = line[1:]
                n_lines += 1
                n_bytes += len(added.encode("utf-8"))
                if n_lines > _DIFF_SECRET_SCAN_MAX_LINES or n_bytes > _DIFF_SECRET_SCAN_MAX_BYTES:
                    return hits, True
                if redact_source_secrets(added) != added:
                    loc = f"secret:{cur_file}:L{cur_line}"
                    if loc not in hits:
                        hits.append(loc)
                        if len(hits) >= 20:
                            return hits, True
            cur_line += 1
            new_rem -= 1
        elif line.startswith(" "):
            cur_line += 1
            new_rem -= 1
    return hits, truncated


def _capture_dispatch_git_baseline(project_root: Path) -> tuple[str, dict[str, str] | None, bool]:
    """派发前单次 status 取 HEAD 和脏文件指纹；失败不是空基线。"""
    ok_status, status_out = _run_git_capture(
        project_root, ["status", "--porcelain=v2", "--branch", "-uall"]
    )
    if not ok_status:
        return "", None, False
    base_head, paths = _parse_porcelain_v2_head_and_paths(status_out)
    fps: dict[str, str] = {}
    for rel in paths:
        fps[rel] = _fingerprint_file(project_root, rel)
    return base_head, fps, True


def _truncate_diff_stat(
    diff_stat: str,
    *,
    max_lines: int = _REVIEW_BUNDLE_DIFF_STAT_MAX_LINES,
    max_chars: int = _REVIEW_BUNDLE_DIFF_STAT_MAX_CHARS,
) -> str:
    text = (diff_stat or "").strip()
    if not text:
        return ""
    lines = text.splitlines()
    if len(lines) > max_lines + 1:
        omitted = len(lines) - max_lines - 1
        lines = [*lines[:max_lines], f"... ({omitted} more lines omitted)", lines[-1]]
        text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[: max(0, max_chars - 3)].rstrip() + "..."
    return text


_AGY_ERR_LINE_RE = re.compile(r"^AGY_ERROR:\s*.*(?:DEADLINE_EXCEEDED|print_timeout)")
_AGY_TIMEOUT_TAIL_CHARS = 16384


def _args_have_model_flag(raw_args: list[str], model_flag: str) -> bool:
    if not model_flag:
        return False
    prefix = f"{model_flag}="
    for a in raw_args:
        s = str(a)
        if s == model_flag or s.startswith(prefix):
            return True
    return False


def _apply_model_flag(raw_args: list[str], model_flag: str, model: str) -> list[str]:
    """将受控 [model_flag, model] 注入 argv；若静态 args 已含同名 flag 则原位替换防重复。

    若静态 args 头部存在位置参数/子命令（不以 '-' 开头，如 codex 的 'exec'），
    将 [model_flag, model] 插在这些前导位置参数之后、首个选项之前，避免覆盖位置参数语义。
    """
    if not model_flag or not model:
        return list(raw_args)
    out: list[str] = []
    prefix = f"{model_flag}="
    replaced = False
    i = 0
    n = len(raw_args)
    while i < n:
        cur = str(raw_args[i])
        if cur == model_flag:
            out.extend([model_flag, model])
            replaced = True
            i += 2 if (i + 1 < n) else 1
            continue
        if cur.startswith(prefix):
            out.extend([model_flag, model])
            replaced = True
            i += 1
            continue
        out.append(cur)
        i += 1
    if not replaced:
        insert_idx = 0
        while insert_idx < len(out) and out[insert_idx] and not out[insert_idx].startswith("-"):
            insert_idx += 1
        out = [*out[:insert_idx], model_flag, model, *out[insert_idx:]]
    return out


def _detect_agy_zero_exit_timeout(raw_log_text: str) -> bool:
    """检测 agy 内部超时但 exit_code==0 的假成功信号（委托至 agent_monitor 单一实现）。"""
    return detect_agy_zero_exit_timeout(raw_log_text)


def _extract_structured_summary(log_text: str) -> dict[str, Any] | None:
    """从已读出的日志文本尾部倒序提取含 {'round','ok','exit_code'} 的末行 JSON（零额外磁盘 I/O）。"""
    if not log_text:
        return None
    required = {"round", "ok", "exit_code"}
    for raw_line in reversed(log_text.splitlines()):
        line = raw_line.strip()
        if not (line.startswith("{") and line.endswith("}")):
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, TypeError, ValueError):
            continue
        if isinstance(obj, dict) and required.issubset(obj.keys()):
            return obj
    return None


def _normalize_rel_path(rel_path: str) -> str:
    s = rel_path.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def _is_scope_exempt_path(rel_path: str) -> bool:
    norm_rel = _normalize_rel_path(rel_path)
    nc_rel = os.path.normcase(norm_rel)
    for pfx in _SCOPE_EXEMPT_PREFIXES:
        nc_pfx = os.path.normcase(pfx)
        if nc_rel.startswith(nc_pfx) or nc_rel == nc_pfx.rstrip("/\\"):
            return True
    return False


def _matches_scope_patterns(norm_rel: str, patterns: list[str]) -> bool:
    nc_rel = os.path.normcase(norm_rel)
    for entry in patterns:
        norm_entry = _normalize_rel_path(entry)
        nc_entry = os.path.normcase(norm_entry)
        if norm_entry.endswith("/"):
            if nc_rel.startswith(nc_entry):
                return True
        else:
            if nc_rel == nc_entry:
                return True
    return False


def _find_write_scope_overlap(scope_a: list[str] | None, scope_b: list[str] | None) -> list[str]:
    """空列表只读，其余写域按项目相对路径判交；None 表示整个项目。"""
    if scope_a == [] or scope_b == []:
        return []
    if scope_a is None and scope_b is None:
        return ["."]
    if scope_a is None or scope_b is None:
        return list((scope_b if scope_a is None else scope_a)[:5])
    norm_b = [(p, os.path.normcase(_normalize_rel_path(p)).replace("\\", "/")) for p in scope_b]
    overlaps: list[str] = []
    for pa in scope_a:
        na = os.path.normcase(_normalize_rel_path(pa)).replace("\\", "/")
        for pb, nb in norm_b:
            if na == nb or (na.endswith("/") and nb.startswith(na)) or (nb.endswith("/") and na.startswith(nb)):
                hit = pb if na.endswith("/") and not nb.endswith("/") else pa
                if hit not in overlaps:
                    overlaps.append(hit)
                    if len(overlaps) >= 5:
                        return overlaps
    return overlaps


def _check_scope_and_redlines(
    project_root: Path,
    changed_files: list[str],
    allowed_write_files: list[str] | None,
    *,
    peer_allowed_write_files: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """对账写域越界（精确/尾斜杠目录前缀，豁免内部产物目录与同仓并行兄弟任务写域）与红线敏感文件命中。"""
    scope_violations: list[str] = []
    redline_hits: list[str] = []
    enforce_scope = allowed_write_files is not None
    allowed_list = list(allowed_write_files or [])
    # A read-only task never borrows a peer's write scope.
    peer_list = (peer_allowed_write_files or []) if allowed_list else []
    hooks_pfx = os.path.normcase(".git/hooks/")
    hooks_exact = os.path.normcase(".git/hooks")

    for rel in changed_files:
        norm_rel = _normalize_rel_path(rel)
        nc_rel = os.path.normcase(norm_rel)

        # 红线检查：敏感文件 + .git/hooks/（无条件强制拦截）
        is_redline = nc_rel.startswith(hooks_pfx) or nc_rel == hooks_exact
        if not is_redline:
            try:
                is_redline = is_sensitive_path(project_root, project_root / norm_rel)
            except Exception as exc:
                logging.getLogger("gateway.dispatch").warning(
                    "is_sensitive_path failed for %s (fail-closed as redline): %s",
                    norm_rel,
                    exc,
                )
                is_redline = True
        if is_redline:
            redline_hits.append(rel)

        # 白名单写域检查（None 不限制；[] 严格只读；非空列表按前缀/精确匹配，仅有写域的任务豁免实际并行兄弟任务的白名单）
        if enforce_scope and not _is_scope_exempt_path(norm_rel):
            if not _matches_scope_patterns(norm_rel, allowed_list):
                if not (peer_list and _matches_scope_patterns(norm_rel, peer_list)):
                    scope_violations.append(rel)

    return scope_violations, redline_hits


_NUMSTAT_LINE_RE = re.compile(r"^(?:\d+|-)\t(?:\d+|-)\t(.+)$")
_NUMSTAT_BRACED_RENAME_RE = re.compile(r"^(.*)\{(.*?) => (.*?)\}(.*)$")


def _extract_numstat_paths(raw_path: str) -> list[str]:
    """解析 git diff --numstat 路径字段，重命名同时返回 [new_path, old_path]（去重保序）。"""
    cleaned = raw_path.strip().strip('"').replace("\\", "/")
    if not cleaned:
        return []
    m = _NUMSTAT_BRACED_RENAME_RE.match(cleaned)
    candidates: list[str]
    if m:
        prefix, old_seg, new_seg, suffix = m.groups()
        new_p = (prefix + new_seg + suffix).replace("//", "/").strip("/")
        old_p = (prefix + old_seg + suffix).replace("//", "/").strip("/")
        candidates = [new_p, old_p]
    elif " => " in cleaned:
        old_raw, new_raw = cleaned.split(" => ", 1)
        new_p = new_raw.strip().strip('"').replace("\\", "/")
        old_p = old_raw.strip().strip('"').replace("\\", "/")
        candidates = [new_p, old_p]
    else:
        candidates = [cleaned]
    out: list[str] = []
    for p in candidates:
        if p and p not in out:
            out.append(p)
    return out


def _parse_numstat_and_stat(raw_out: str) -> tuple[list[str], str]:
    """分离 git diff --numstat --stat 的路径列表（重命名同时保留新旧路径）与标准 --stat 文本。"""
    paths: list[str] = []
    seen_paths: set[str] = set()
    stat_lines: list[str] = []
    in_stat = False
    for line in (raw_out or "").splitlines():
        if not in_stat:
            m = _NUMSTAT_LINE_RE.match(line)
            if m:
                for rel in _extract_numstat_paths(m.group(1)):
                    if rel and rel not in seen_paths:
                        seen_paths.add(rel)
                        paths.append(rel)
                continue
            in_stat = True
        stat_lines.append(line)
    return paths, "\n".join(stat_lines).strip()


def _rebuild_diff_stat_excluding(
    raw_diff_out: str,
    diff_stat: str,
    excluded_paths: set[str],
    has_base_head: bool,
) -> str:
    """在内存按 excluded_paths 剔除既有脏文件的 diff_stat 行，避免额外启动 git 子进程。"""
    if not excluded_paths or not diff_stat:
        return diff_stat
    if has_base_head:
        kept: list[tuple[str, int | None, int | None]] = []
        hit_excluded = False
        for line in (raw_diff_out or "").splitlines():
            m = _NUMSTAT_LINE_RE.match(line)
            if not m:
                break
            parts = line.split("\t", 2)
            if len(parts) < 3:
                continue
            line_paths = _extract_numstat_paths(parts[2])
            if not line_paths:
                continue
            rel = line_paths[0]
            if all(p in excluded_paths for p in line_paths):
                hit_excluded = True
                continue
            ins = int(parts[0]) if parts[0].isdigit() else None
            dels = int(parts[1]) if parts[1].isdigit() else None
            kept.append((rel, ins, dels))
        if not hit_excluded:
            return diff_stat
        if not kept:
            return ""
        lines: list[str] = []
        total_ins = 0
        total_dels = 0
        for rel, ins, dels in kept:
            if ins is None or dels is None:
                lines.append(f" {rel} | Bin")
            else:
                total_ins += ins
                total_dels += dels
                lines.append(f" {rel} | {ins + dels} (+{ins}/-{dels})")
        summary_parts = [f"{len(kept)} file{'s' if len(kept) != 1 else ''} changed"]
        if total_ins:
            summary_parts.append(f"{total_ins} insertion{'s' if total_ins != 1 else ''}(+)")
        if total_dels:
            summary_parts.append(f"{total_dels} deletion{'s' if total_dels != 1 else ''}(-)")
        lines.append(" " + ", ".join(summary_parts))
        return "\n".join(lines)
    # 无 base_head 时按 --stat 行首路径剔除
    kept_lines: list[str] = []
    hit_excluded = False
    for line in diff_stat.splitlines():
        if "|" in line:
            lhs = line.split("|", 1)[0].strip().strip('"').replace("\\", "/")
            if lhs in excluded_paths:
                hit_excluded = True
                continue
        kept_lines.append(line)
    if not hit_excluded:
        return diff_stat
    return "\n".join(kept_lines).strip()


def _collect_git_head_and_diff_summary(
    project_root: Path,
    base_head: str,
    *,
    pre_dirty_fingerprints: dict[str, str] | None = None,
    current_head: str = "",
    collect_meta: dict[str, Any] | None = None,
) -> tuple[str, list[str], str]:
    """并行采集 current_head、changed_files 与 diff_stat，合并重复 git 子进程扫描（区分非 Git 目录与 Git 采集失败）。"""
    from fs_git import get_inner_git_pool

    is_git_repo = bool(base_head) or _is_git_repo_dir(project_root)
    if collect_meta is not None:
        collect_meta["is_git_repo"] = is_git_repo
        collect_meta["git_capture_failed"] = False

    changed: list[str] = []
    seen: set[str] = set()

    def _add(rel_path: str) -> None:
        p = rel_path.strip().strip('"').replace("\\", "/")
        if p and p not in seen:
            seen.add(p)
            changed.append(p)

    # 1) 并行启动 status --porcelain=v2 --branch -uall 与 diff（合并 --numstat 与 --stat 为单次扫描）
    pool = get_inner_git_pool()
    fut_status = pool.submit(
        _run_git_capture, project_root, ["status", "--porcelain=v2", "--branch", "-uall"]
    )
    if base_head:
        fut_diff = pool.submit(
            _run_git_capture, project_root, ["diff", "--numstat", "--stat", base_head]
        )
    else:
        fut_diff = pool.submit(_run_git_capture, project_root, ["diff", "--stat"])

    ok_status, status_out = fut_status.result()
    if not ok_status:
        if collect_meta is not None and is_git_repo:
            collect_meta["git_capture_failed"] = True
        return "", [], ""

    v2_head, status_paths = _parse_porcelain_v2_head_and_paths(status_out)
    if collect_meta is not None:
        collect_meta["untracked"] = tuple(
            line[2:].strip().strip('"') for line in status_out.splitlines() if line.startswith("? ")
        )
        collect_meta["post_diff_digest"] = _workspace_digest(project_root, status_out, status_paths)
        if pre_dirty_fingerprints is not None:
            pre_keys = {k.strip().strip('"').replace("\\", "/") for k in pre_dirty_fingerprints}
            collect_meta["new_staged"] = [p for p in _parse_porcelain_v2_staged_paths(status_out) if p not in pre_keys]
    cur_h = current_head or v2_head
    for rel in status_paths:
        _add(rel)

    # 2) 若 HEAD 已推进，补查 base_head..HEAD 期间已提交文件集合（用于排除未改动的既有脏文件）
    committed_paths: set[str] = set()
    fut_committed = None
    if base_head and cur_h and cur_h != base_head:
        fut_committed = pool.submit(
            _run_git_capture, project_root, ["diff", "--name-only", base_head, "HEAD"]
        )

    ok_diff, diff_out = fut_diff.result()
    diff_stat = ""
    if base_head:
        if ok_diff:
            diff_paths, diff_stat = _parse_numstat_and_stat(diff_out)
            for rel in diff_paths:
                _add(rel)
        elif collect_meta is not None:
            collect_meta["git_capture_failed"] = True
    else:
        if ok_diff:
            diff_stat = diff_out.strip()

    if fut_committed is not None:
        ok_c, c_out = fut_committed.result()
        if ok_c:
            for line in c_out.splitlines():
                p = line.strip().strip('"').replace("\\", "/")
                if p:
                    committed_paths.add(p)
        elif collect_meta is not None:
            collect_meta["git_capture_failed"] = True

    # 3) 合并派发前既有脏/未跟踪文件集合与末态 status/diff 候选集合，逐一比对存在性与指纹；
    #    原有修改恢复为干净或原有未跟踪文件消失时纳入变更列表，仅剔除指纹未变且未进入新提交的既有脏文件
    excluded_pre_dirty: set[str] = set()
    if pre_dirty_fingerprints:
        norm_pre_fps: dict[str, str] = {}
        for raw_rel, fp in pre_dirty_fingerprints.items():
            p = raw_rel.strip().strip('"').replace("\\", "/")
            if p:
                norm_pre_fps[p] = fp
                _add(p)
        filtered: list[str] = []
        for rel in changed:
            if rel in norm_pre_fps and rel not in committed_paths:
                if _fingerprint_file(project_root, rel) == norm_pre_fps[rel]:
                    excluded_pre_dirty.add(rel)
                    continue
            filtered.append(rel)
        changed = filtered

    if excluded_pre_dirty:
        if not changed:
            diff_stat = ""
        else:
            diff_stat = _rebuild_diff_stat_excluding(
                diff_out if ok_diff else "",
                diff_stat,
                excluded_pre_dirty,
                bool(base_head),
            )

    raw_stat = diff_stat.strip()
    diff_stat = _truncate_diff_stat(diff_stat)
    if collect_meta is not None:
        collect_meta["diff_stat_truncated"] = diff_stat != raw_stat
    if not diff_stat and changed:
        diff_stat = f"{len(changed)} file(s) changed (working tree / untracked)"
    return cur_h, changed, diff_stat


def _collect_git_diff_summary(
    project_root: Path,
    base_head: str,
    *,
    pre_dirty_fingerprints: dict[str, str] | None = None,
    current_head: str = "",
) -> tuple[list[str], str]:
    """对比 base_head 与当前工作区，产出精确 changed_files 与 diff_stat（非 Git 目录降级为空）。"""
    _cur_h, changed, diff_stat = _collect_git_head_and_diff_summary(
        project_root,
        base_head,
        pre_dirty_fingerprints=pre_dirty_fingerprints,
        current_head=current_head,
    )
    return changed, diff_stat


_DEFAULT_COLLECT_GIT_DIFF_SUMMARY = _collect_git_diff_summary


def _strip_local_paths(obj: Any, project_root: Path) -> Any:
    """递归剥离本机绝对路径前缀并做凭据脱敏，避免公网 MCP 响应泄露宿主机目录布局。"""
    proj_str = str(Path(os.path.realpath(project_root)))
    gw_str = str(Path(os.path.realpath(_GATEWAY_ROOT)))
    proj_fwd = proj_str.replace("\\", "/")
    gw_fwd = gw_str.replace("\\", "/")

    # 按前缀长度降序构建替换规则，Windows 下做大小写不敏感匹配，避免盘符或目录大小写差异漏替换
    raw_pairs = [
        (proj_str, "<project>"),
        (proj_fwd, "<project>"),
        (gw_str, "<gateway>"),
        (gw_fwd, "<gateway>"),
    ]
    seen_pfx: set[str] = set()
    patterns: list[tuple[re.Pattern[str], str]] = []
    flags = re.IGNORECASE if os.name == "nt" else 0
    for pfx, repl in sorted(raw_pairs, key=lambda x: len(x[0]), reverse=True):
        if not pfx:
            continue
        key = pfx.lower() if os.name == "nt" else pfx
        if key in seen_pfx:
            continue
        seen_pfx.add(key)
        patterns.append((re.compile(re.escape(pfx), flags), repl))

    def _clean(val: Any) -> Any:
        if isinstance(val, str):
            s = val
            for pat, repl in patterns:
                s = pat.sub(lambda _m, r=repl: r, s)
            return redact_secrets(s)
        if isinstance(val, dict):
            return {k: _clean(v) for k, v in val.items()}
        if isinstance(val, list):
            return [_clean(v) for v in val]
        if isinstance(val, tuple):
            return tuple(_clean(v) for v in val)
        return val

    return _clean(obj)


_STREAM_JSON_FINAL_TEXT_MAX_BYTES = 16 * 1024 * 1024


def _extract_stream_json_final_text(
    log_path: Path,
    *,
    max_bytes: int = _STREAM_JSON_FINAL_TEXT_MAX_BYTES,
) -> str:
    """从 stream-json NDJSON 日志中提取最终报告正文（非 JSON 日志返回空串）。

    优先级：最后一个非空 type=='result' 事件的 result 字段 > 最后一个 type=='assistant'
    的文本块（兼容 Codex item.completed / agent_message）。
    """
    try:
        if not log_path.is_file():
            return ""
        file_size = log_path.stat().st_size
        if file_size <= 0:
            return ""
    except OSError:
        return ""

    last_result_text = ""
    last_assistant_text = ""
    try:
        with open(log_path, "rb") as f:
            if max_bytes > 0 and file_size > max_bytes:
                f.seek(file_size - max_bytes)
                f.readline()  # 丢弃对齐后的首条残行
            for raw_line in f:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line or not line.startswith("{") or not line.endswith("}"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue
                evt_type = obj.get("type")
                if evt_type == "result":
                    res = obj.get("result")
                    if isinstance(res, str) and res.strip():
                        last_result_text = res.strip()
                elif evt_type == "assistant":
                    msg = obj.get("message")
                    content = msg.get("content") if isinstance(msg, dict) else obj.get("content")
                    if isinstance(content, str) and content.strip():
                        last_assistant_text = content.strip()
                    elif isinstance(content, list):
                        parts = [
                            b.get("text", "")
                            for b in content
                            if isinstance(b, dict)
                            and b.get("type") == "text"
                            and isinstance(b.get("text"), str)
                            and b.get("text")
                        ]
                        joined = "\n".join(parts).strip()
                        if joined:
                            last_assistant_text = joined
                elif evt_type == "item.completed":
                    item = obj.get("item")
                    if (
                        isinstance(item, dict)
                        and item.get("type") == "agent_message"
                        and isinstance(item.get("text"), str)
                        and item["text"].strip()
                    ):
                        last_assistant_text = item["text"].strip()
    except OSError:
        return ""
    return last_result_text or last_assistant_text


def _is_toast_disabled() -> bool:
    """默认静默 Windows Toast；仅在非单测环境下显式 opt-in GATEWAY_ENABLE_NOTIFY=1 时开启。"""
    if "unittest" in sys.modules:
        return True
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return True
    raw = str(os.environ.get("GATEWAY_DISABLE_NOTIFY") or "").strip().lower()
    if raw and raw not in ("0", "false", "no", "off"):
        return True
    enable_raw = str(os.environ.get("GATEWAY_ENABLE_NOTIFY") or "").strip().lower()
    return enable_raw not in ("1", "true", "yes", "on")


def _escape_xml_text(text: str) -> str:
    return (
        str(text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _notify_task_terminal_toast(summary: dict[str, Any]) -> None:
    """任务进入终态时非阻塞弹出 Windows WinRT ToastText02 通知（含提示音，异常静默吞掉）。"""
    try:
        if _is_toast_disabled() or os.name != "nt":
            return
        task_id = str(summary.get("task_id") or "")[:64]
        project = str(summary.get("project") or "default")[:48]
        state = str(summary.get("state") or "unknown")[:32]
        changed_count = int(summary.get("changed_count") or 0)
        verify_status = str(summary.get("verify_status") or "skipped")
        title = _escape_xml_text(f"Gemini Gateway: {project} ({state})")
        body = _escape_xml_text(f"task={task_id} | changed={changed_count} | verify={verify_status}")
        xml_payload = (
            "<toast><visual><binding template='ToastText02'>"
            f"<text id='1'>{title}</text>"
            f"<text id='2'>{body}</text>"
            "</binding></visual>"
            "<audio src='ms-winsoundevent:Notification.Default'/></toast>"
        )
        # 通过子进程环境变量传 XML，避免 PowerShell 对 Unicode 智能引号等字符的解析注入
        ps_script = (
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
            "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; "
            "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; $xml.LoadXml($env:GW_TOAST_XML); "
            "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); "
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('GeminiGateway').Show($toast)"
        )
        toast_env = dict(os.environ)
        toast_env["GW_TOAST_XML"] = xml_payload
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_script],
            env=toast_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        pass


def _compose_prompt_markdown(
    *,
    prompt: str,
    title: str = "",
    goal: str = "",
    wave_id: str = "",
    parent_task_id: str = "",
    allowed_write_files: list[str] | None = None,
) -> str:
    """将结构化任务参数与长计划正文拼装为 UTF-8 Markdown 文档，供 stdin / {prompt_file} 无损喂给本地 Agent。"""
    clean_title = (title or "").strip()
    clean_goal = (goal or "").strip()
    body = (prompt or "").strip()

    parts: list[str] = []
    if clean_title:
        parts.append(f"# {clean_title}")
    if clean_goal:
        parts.append(clean_goal)
    if body:
        parts.append(body)
    merged_body = "\n\n".join(parts)
    if not merged_body:
        return ""

    header_lines: list[str] = []
    if wave_id:
        header_lines.append(f"- Wave: {wave_id}")
    if parent_task_id:
        header_lines.append(f"- Parent Task: {parent_task_id}")
    if allowed_write_files is not None:
        if allowed_write_files:
            header_lines.append(
                "- Allowed Write Scope (hint): " + ", ".join(allowed_write_files)
            )
        else:
            header_lines.append(
                "- Allowed Write Scope (hint): (read-only; no file writes allowed)"
            )
    if header_lines:
        return "\n".join(header_lines) + "\n\n" + merged_body + "\n"
    return merged_body + ("\n" if not merged_body.endswith("\n") else "")


class AgentDispatcher:
    """宿主级独立本地 Agent 调度器（跨 Gemini/ChatGPT 双通道与 /admin 共享）。"""

    def __init__(
        self,
        config: GatewayConfig,
        job_manager: JobManager | None = None,
        *,
        state_db: Any = None,
        channel_id: str = "gemini",
        status_cache_ttl_s: float = STATUS_CACHE_TTL_S,
    ) -> None:
        self._config = config
        self._default_channel = (channel_id or "gemini").strip() or "gemini"
        self._default_job_manager: JobManager | None = job_manager
        self._channel_job_managers: dict[str, JobManager] = (
            {self._default_channel: job_manager} if job_manager is not None else {}
        )
        self._state_db: Any = state_db
        self._boot_epoch = _CURRENT_BOOT_EPOCH
        self._status_cache_ttl_s = max(0.0, float(status_cache_ttl_s))

        # 仅在 StateDB 尚未挂载或单元测试直调时使用的内存后备表
        self._mem_lock = threading.Lock()
        self._mem_by_task_id: dict[str, dict[str, Any]] = {}
        self._mem_by_req_id: dict[str, str] = {}
        # Single-flight orphan checks without holding the DB writer, cache or memory lock.
        self._orphan_locks = tuple(threading.Lock() for _ in range(16))

        # 10s 非终态软防抖缓存：task_id -> (monotonic_ts, sanitized_payload, project_root_str)
        self._cache_lock = threading.Lock()
        self._status_cache: dict[str, tuple[float, dict[str, Any], str]] = {}
        self._cache_epoch: dict[str, int] = {}
        # get_task_status 增量日志水位线：task_id -> 上次观测到的日志字节数（有界 200 条）
        self._status_log_bytes: OrderedDict[str, int] = OrderedDict()
        # 同仓实际并行任务的写域记录；不淘汰活跃占位。
        self._scope_lock = threading.Lock()
        self._task_scopes: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # 工作流增量解析 LRU 检查点缓存：task_id -> _WorkflowCheckpoint
        self._workflow_cache_lock = threading.Lock()
        self._workflow_cache: OrderedDict[str, _WorkflowCheckpoint] = OrderedDict()

        # 严守叶锁的异步长挂起等待者表：task_id -> list[(loop, asyncio.Event)]
        self._waiters_lock = threading.Lock()
        self._task_waiters: dict[str, list[tuple[asyncio.AbstractEventLoop, asyncio.Event]]] = {}
        # 统一启动/作业登记/收尾/取消握手状态表（叶锁，仅保护内存状态，不持锁做 I/O）
        self._lifecycle_lock = threading.Lock()
        self._task_lifecycle: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._event_bus: Any = None
        self._pending_lock = threading.Lock()
        self._pending_terminals: dict[str, dict[str, Any]] = {}
        self._pending_retry_paths: set[Path] = set()
        self.attach_state_db(state_db)

    def register_channel_job_manager(self, channel_id: str, job_manager: JobManager) -> None:
        ch = str(channel_id or self._default_channel).strip() or self._default_channel
        self._channel_job_managers[ch] = job_manager
        if ch == self._default_channel or self._default_job_manager is None:
            self._default_job_manager = job_manager

    def _get_job_manager(self, channel_id: str | None = None) -> JobManager:
        ch = str(channel_id or self._default_channel).strip() or self._default_channel
        jm = self._channel_job_managers.get(ch) or self._default_job_manager
        if jm is None:
            raise RuntimeError(f"AgentDispatcher 尚未绑定通道 {ch!r} 的 JobManager")
        return jm

    def attach_state_db(self, state_db: Any) -> None:
        if self._state_db is not state_db:
            with self._pending_lock:
                self._pending_terminals.clear()
                self._pending_retry_paths.clear()
                self._state_db = state_db
        if state_db is not None and hasattr(state_db, "mark_orphans_on_boot"):
            # 孤儿迁移会改变 revision 和 boot_epoch，必须先重放失败的终态写入。
            protected_task_ids: set[str] = set()
            unread_request_hashes: set[str] = set()
            scan_failed = False
            with self._pending_lock:
                folder = self._pending_folder()
                try:
                    folder.stat()
                except (FileNotFoundError, NotADirectoryError):
                    pending_paths = []
                except OSError as exc:
                    logging.getLogger("gateway.dispatch").warning(
                        "扫描派发终态补写目录失败，跳过本次 orphan 迁移: %s", exc,
                    )
                    pending_paths = []
                    scan_failed = True
                else:
                    try:
                        pending_paths = sorted(folder.glob("*.json"))
                    except OSError as exc:
                        logging.getLogger("gateway.dispatch").warning(
                            "扫描派发终态补写目录失败，跳过本次 orphan 迁移: %s", exc,
                        )
                        pending_paths = []
                        scan_failed = True
                for path in pending_paths:
                    request, record, io_err = self._load_pending_file(path)
                    if io_err:
                        # 临时 I/O 失败保留文件待后续重试，并保护对应任务免于被标为 orphaned
                        self._pending_retry_paths.add(path)
                        unread_request_hashes.add(path.stem)
                        continue
                    self._pending_retry_paths.discard(path)
                    if request is None or record is None:
                        continue
                    self._pending_terminals[request] = record
                for request in tuple(self._pending_terminals):
                    try:
                        self._replay_terminal(request)
                    except Exception as exc:
                        # 临时 DB 写异常保留记录与文件，绝不中断 attach_state_db 或跳过后续文件
                        logging.getLogger("gateway.dispatch").warning(
                            "启动重放派发终态失败，保留记录待重试: %s (%s)", request, exc,
                        )
                        protected_task_ids.add(request)
                        try:
                            row = state_db.get_agent_task_by_request_id(request)
                        except Exception:
                            row = None
                        if row and row.get("task_id"):
                            protected_task_ids.add(str(row["task_id"]))
            if scan_failed:
                return
            if unread_request_hashes:
                state_db.mark_orphans_on_boot(
                    self._boot_epoch,
                    exclude_task_ids=protected_task_ids,
                    pending_request_hashes=unread_request_hashes,
                )
            elif protected_task_ids:
                state_db.mark_orphans_on_boot(self._boot_epoch, exclude_task_ids=protected_task_ids)
            else:
                state_db.mark_orphans_on_boot(self._boot_epoch)

    def _load_pending_file(self, path: Path) -> tuple[str | None, dict[str, Any] | None, bool]:
        """读取并校验单条 pending_terminal 文件，严格区分临时 I/O 异常与 JSON 格式损坏。"""
        try:
            raw_text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            logging.getLogger("gateway.dispatch").warning("忽略非 UTF-8 的派发终态补写记录: %s", path.name)
            return None, None, False
        except OSError as exc:
            logging.getLogger("gateway.dispatch").warning(
                "读取派发终态补写记录失败，保留文件待重试: %s (%s)", path.name, exc,
            )
            return None, None, True
        try:
            pending = json.loads(raw_text)
            if not isinstance(pending, dict):
                raise ValueError("invalid pending terminal")
            request = pending["client_request_id"]
            exit_code = pending.get("exit_code")
            error_code = pending.get("error_code", "")
            finished_at = pending.get("finished_at")
            if (not isinstance(request, str) or self._pending_path(request) != path
                    or type(pending["expected_rev"]) is not int
                    or not isinstance(pending["boot_epoch"], str)
                    or pending["terminal_state"] not in _TERMINAL_TASK_STATES
                    or pending["terminal_state"] == "orphaned"
                    or not isinstance(pending["baseline_status"], str)
                    or not isinstance(json.loads(pending["bundle_json"]), dict)
                    or (exit_code is not None and type(exit_code) is not int)
                    or not isinstance(error_code, str)
                    or (finished_at is not None and (
                        isinstance(finished_at, bool)
                        or not isinstance(finished_at, (int, float))
                        or not math.isfinite(float(finished_at))
                    ))):
                raise ValueError("invalid pending terminal")
        except (KeyError, TypeError, ValueError):
            logging.getLogger("gateway.dispatch").warning("忽略无效的派发终态补写记录")
            return None, None, False
        # 仅保留 finalize_task 白名单字段，防止异常文件夹带未知参数导致启动崩溃。
        record = {
            "client_request_id": request,
            "expected_rev": pending["expected_rev"],
            "boot_epoch": pending["boot_epoch"],
            "terminal_state": pending["terminal_state"],
            "bundle_json": pending["bundle_json"],
            "baseline_status": pending["baseline_status"],
            "exit_code": exit_code,
            "error_code": error_code,
            "finished_at": finished_at,
        }
        return request, record, False

    def _pending_folder(self) -> Path:
        db_path = getattr(self._state_db, "db_path", None)
        if isinstance(db_path, (Path, str)):
            raw = str(db_path).strip()
            if raw and raw != ":memory:" and not raw.startswith("file::memory:"):
                return Path(raw + ".pending_terminal")
        return Path(self._config.data_dir) / "agent_pending_terminal"

    def _pending_path(self, request: str) -> Path:
        return self._pending_folder() / (hashlib.sha256(request.encode()).hexdigest() + ".json")

    def _replay_terminal(self, request: str) -> bool:
        # finalize_task 原有三元组 CAS 返回 False 代表旧版本已失效，不可改绑到新任务。
        record = self._pending_terminals[request]
        changed = self._state_db.finalize_task(**record)
        del self._pending_terminals[request]
        try:
            self._pending_path(request).unlink(missing_ok=True)
        except OSError:
            logging.getLogger("gateway.dispatch").warning("无法删除已处理的派发终态补写记录")
        return changed

    def _reconcile_terminal(self, row: dict[str, Any] | None) -> dict[str, Any] | None:
        if not row:
            return row
        request = row["client_request_id"]
        if request not in self._pending_terminals and not self._pending_retry_paths:
            return row
        record: dict[str, Any] | None = None
        with self._pending_lock:
            if request not in self._pending_terminals:
                path = self._pending_path(request)
                if path not in self._pending_retry_paths:
                    return row
                loaded_req, loaded_rec, io_err = self._load_pending_file(path)
                if io_err:
                    return row
                self._pending_retry_paths.discard(path)
                if loaded_req != request or loaded_rec is None:
                    return row
                self._pending_terminals[request] = loaded_rec
            record = self._pending_terminals[request]
            try:
                changed = self._replay_terminal(request)
            except Exception as exc:
                logging.getLogger("gateway.dispatch").warning(
                    "重试补写派发终态失败，保留记录待下次重试: %s (%s)", request, exc,
                )
                return row
        updated = self._state_db.get_agent_task_by_request_id(request)
        if changed:
            self._invalidate_status_cache(row["task_id"])
            self._notify_task_waiters(row["task_id"])
            if record is not None and record.get("boot_epoch") == self._boot_epoch:
                # 仅同次运行内延迟补写成功时补发一次终态事件与 Toast，跨重启历史记录不追发桌面 Toast
                target_row = updated or row
                raw_root = str(target_row.get("project_root") or "").strip()
                fallback_bundle = None
                try:
                    parsed = json.loads(record.get("bundle_json") or "{}")
                    if isinstance(parsed, dict):
                        fallback_bundle = parsed
                except (ValueError, TypeError):
                    fallback_bundle = None
                self._emit_terminal_event_and_toast(
                    str(target_row.get("task_id") or row["task_id"]),
                    project_root=Path(raw_root) if raw_root else Path("."),
                    fallback_state=str(target_row.get("state") or record["terminal_state"]),
                    fallback_exit_code=(
                        target_row.get("exit_code") if "exit_code" in target_row else record.get("exit_code")
                    ),
                    fallback_bundle=fallback_bundle,
                    task_row=updated,
                )
        return updated

    def set_event_bus(self, bus: Any) -> None:
        """注入 StateEventBus，任务进入终态时通过 core topic 推送 agent_task_terminal 事件。"""
        self._event_bus = bus

    @staticmethod
    def _build_terminal_sse_payload(
        task_data: dict[str, Any],
        *,
        project_root: Path | None = None,
    ) -> dict[str, Any]:
        """构造 <=6KB 且严格脱敏的终态 SSE / 快照摘要载荷。"""
        bundle_raw = task_data.get("review_bundle")
        if bundle_raw is None:
            bundle_raw = task_data.get("review_bundle_json")
        if isinstance(bundle_raw, str):
            try:
                bundle = json.loads(bundle_raw)
            except (json.JSONDecodeError, TypeError):
                bundle = {}
        elif isinstance(bundle_raw, dict):
            bundle = bundle_raw
        else:
            bundle = {}
        if not isinstance(bundle, dict):
            bundle = {}

        def _pick(key: str, default: Any) -> Any:
            for source in (bundle, task_data):
                if source.get(key) is not None:
                    return source[key]
            return default

        def _paths(key: str) -> list[str]:
            raw = _pick(key, [])
            return [str(x) for x in raw[:30]] if isinstance(raw, list) else []

        changed_files = _paths("changed_files")
        raw_structured = _pick("structured_summary", None)
        structured_summary = raw_structured if isinstance(raw_structured, dict) else None
        raw_error_summary = _pick("error_summary", None)
        error_summary = dict(raw_error_summary) if isinstance(raw_error_summary, dict) else None
        error_code = str(task_data.get("error_code") or "").strip()

        exit_raw = task_data.get("exit_code")
        exit_code = int(exit_raw) if isinstance(exit_raw, int) and not isinstance(exit_raw, bool) else None

        has_handoff = False
        if project_root is not None:
            try:
                has_handoff = (project_root / "runs" / "LATEST_HANDOFF.md").is_file()
            except OSError:
                has_handoff = False

        payload: dict[str, Any] = {
            "task_id": str(task_data.get("task_id") or ""),
            "channel": str(task_data.get("channel") or ""),
            "project": str(task_data.get("project") or task_data.get("project_name") or ""),
            "state": str(task_data.get("state") or "unknown"),
            "error_code": error_code,
            "error_summary": error_summary,
            "has_handoff": has_handoff,
            "exit_code": exit_code,
            "verify_status": str(_pick("verify_status", "skipped")),
            "head_changed": bool(_pick("head_changed", False)),
            "changed_count": int(_pick("changed_count", len(changed_files)) or 0),
            "changed_files": changed_files,
            "scope_violations": _paths("scope_violations"),
            "redline_hits": _paths("redline_hits"),
            "diff_stat": str(_pick("diff_stat", ""))[:1500],
            "structured_summary": structured_summary,
            "verify_summary": str(_pick("verify_summary", ""))[:1000],
            "log_tail": str(_pick("log_tail", ""))[:1500],
        }

        proj_root = project_root
        if proj_root is None and task_data.get("project_root"):
            proj_root = Path(str(task_data["project_root"]))
        if proj_root is None:
            proj_root = _GATEWAY_ROOT

        payload = _strip_local_paths(payload, proj_root)
        payload = redact_object(payload)  # type: ignore[assignment]

        def _json_bytes(obj: dict[str, Any]) -> int:
            return len(json.dumps(obj, ensure_ascii=False).encode("utf-8"))

        if _json_bytes(payload) > _TERMINAL_SSE_MAX_BYTES:
            for field, caps in (
                ("log_tail", (600, 200, 0)), ("diff_stat", (600, 200, 0)), ("verify_summary", (400, 100, 0)),
                ("changed_files", (15, 5, 0)), ("scope_violations", (10, 3, 0)), ("redline_hits", (10, 3, 0)),
            ):
                for cap in caps:
                    if _json_bytes(payload) <= _TERMINAL_SSE_MAX_BYTES:
                        return payload
                    value = payload.get(field)
                    if isinstance(value, (str, list)) and len(value) > cap:
                        payload[field] = value[:cap]
            if _json_bytes(payload) > _TERMINAL_SSE_MAX_BYTES and isinstance(payload.get("structured_summary"), dict):
                ss = payload["structured_summary"]
                digest = ss.get("digest") if isinstance(ss.get("digest"), dict) else None
                if digest is not None:
                    compact_digest = {
                        k: (str(v)[:200] if isinstance(v, str) else v)
                        for k, v in digest.items()
                    }
                    payload["structured_summary"] = {"digest": compact_digest}
                if _json_bytes(payload) > _TERMINAL_SSE_MAX_BYTES:
                    payload["structured_summary"] = None
            # error_summary 核心字段（category/code/headline/idle_seconds/failed_command）设为最高保留优先级，
            # 仅在其余全部字段裁剪完毕仍超 6KB 时，才按次要字段降级裁剪 stderr_tail -> last_steps
            if _json_bytes(payload) > _TERMINAL_SSE_MAX_BYTES and isinstance(payload.get("error_summary"), dict):
                es = dict(payload["error_summary"])
                for cap in (300, 120, 0):
                    if _json_bytes(payload) <= _TERMINAL_SSE_MAX_BYTES:
                        break
                    st = str(es.get("stderr_tail") or "")
                    if len(st) > cap:
                        es["stderr_tail"] = st[-cap:] if cap > 0 else ""
                        payload["error_summary"] = es
                steps = list(es.get("last_steps") or [])
                while steps and _json_bytes(payload) > _TERMINAL_SSE_MAX_BYTES:
                    steps.pop(0)
                    es["last_steps"] = steps
                    payload["error_summary"] = es

        return payload

    def _terminal_rows(self, channel: str | None, limit: int) -> list[dict[str, Any]]:
        channel = (channel or "").strip() or None
        db = self._state_db
        if db is not None and hasattr(db, "list_agent_tasks"):
            rows = db.list_agent_tasks(limit=limit, channel=channel)
        else:
            with self._mem_lock:
                rows = list(self._mem_by_task_id.values())
            if channel:
                rows = [r for r in rows if str(r.get("channel") or "") == channel]
        return sorted(
            (r for r in rows if isinstance(r, dict) and str(r.get("state") or "") in _TERMINAL_TASK_STATES),
            key=lambda r: (float(r.get("finished_at") or 0.0), float(r.get("created_at") or 0.0)), reverse=True,
        )

    def get_last_terminal_task(self, channel: str | None = None) -> dict[str, Any] | None:
        rows = self._terminal_rows(channel, 20)
        return self._build_terminal_sse_payload(rows[0]) if rows else None

    def get_recent_terminal_tasks_by_project(
        self,
        channel: str | None = None,
        *,
        limit_projects: int = 8,
    ) -> list[dict[str, Any]]:
        """按项目分桶返回指定通道最近若干项目的最新终态摘要，防止多项目并行时单标量互相覆盖。"""
        cap_projects = max(1, min(int(limit_projects), 32))
        terminal_rows = self._terminal_rows(channel, 100)
        seen_projects: set[str] = set()
        picked: list[dict[str, Any]] = []
        for r in terminal_rows:
            proj = str(r.get("project_name") or r.get("project") or "").strip()
            key = proj or f"__unnamed__:{r.get('task_id') or ''}"
            if key in seen_projects:
                continue
            seen_projects.add(key)
            picked.append(self._build_terminal_sse_payload(r))
            if len(picked) >= cap_projects:
                break
        return picked

    def get_task_by_request_id(self, client_request_id: str) -> dict[str, Any] | None:
        db = self._state_db
        if db is not None:
            return self._reconcile_terminal(db.get_agent_task_by_request_id(client_request_id))
        with self._mem_lock:
            tid = self._mem_by_req_id.get(client_request_id)
            row = self._mem_by_task_id.get(tid) if tid else None
            return dict(row) if row and row["client_request_id"] == client_request_id else None

    def transition_task_review(
        self,
        task_id: str,
        to_status: str = "reviewed",
        *,
        expected_status: str = "pending_review",
        client_request_id: str | None = None,
        expected_rev: int | None = None,
    ) -> bool:
        tid = (task_id or "").strip()
        if not tid or to_status != "reviewed" or expected_status != "pending_review":
            return False
        row = self.get_task_by_request_id(client_request_id) if client_request_id else self._load_task(tid)
        if (not row or row["task_id"] != tid or row.get("review_status") != expected_status
                or (expected_rev is not None and row["revision"] != expected_rev)):
            return False
        rev = row["revision"]
        # Git must run before CAS, outside both the SQLite writer transaction and the memory lock.
        drift = _review_drift(row)
        db = self._state_db
        if db is not None:
            changed = db.transition_review(
                client_request_id=row["client_request_id"], expected_rev=rev,
                to_status=to_status, expected_status=expected_status, baseline_status=drift,
            )
        else:
            with self._mem_lock:
                current = self._mem_by_task_id.get(tid)
                changed = self._matches_snapshot(current, row) and current["review_status"] == expected_status
                if changed:
                    current.update(review_status=to_status, revision=rev + 1, updated_at=time.time())
                    if drift:
                        current["baseline_status"] = drift
        self._invalidate_status_cache(tid)
        return changed

    def _emit_terminal_event_and_toast(
        self,
        task_id: str,
        *,
        project_root: Path,
        fallback_state: str,
        fallback_exit_code: int | None,
        fallback_bundle: dict[str, Any] | None = None,
        task_row: dict[str, Any] | None = None,
    ) -> None:
        """终态落库后：通过 core topic 推送 agent_task_terminal SSE 事件并触发非阻塞 Toast。"""
        try:
            row = task_row if task_row is not None else (self._load_task(task_id) or {})
            task_data: dict[str, Any] = dict(row)
            task_data.setdefault("task_id", task_id)
            task_data.setdefault("state", fallback_state)
            if "exit_code" not in task_data:
                task_data["exit_code"] = fallback_exit_code
            if fallback_bundle is not None and not task_data.get("review_bundle_json"):
                task_data["review_bundle"] = fallback_bundle
            sse_payload = self._build_terminal_sse_payload(task_data, project_root=project_root)
            bus = self._event_bus
            if bus is not None and hasattr(bus, "publish"):
                try:
                    bus.publish("core", "agent_task_terminal", sse_payload)
                except Exception:
                    pass
            _notify_task_terminal_toast(sse_payload)
        except Exception:
            pass

    def _invalidate_status_cache(self, task_id: str) -> None:
        with self._cache_lock:
            self._status_cache.pop(task_id, None)
            self._cache_epoch[task_id] = self._cache_epoch.get(task_id, 0) + 1
            if len(self._cache_epoch) > 500:
                self._cache_epoch.pop(next(iter(self._cache_epoch)), None)

    def _reserve_task_scope(
        self, task_id: str, *, project_root: Path, wave_id: str,
        allowed_write_files: list[str] | None, started_at: float | None = None, _check_conflict: bool = True,
        exclusive_project_write: bool = False, fanout_group: str = "",
    ) -> tuple[str, list[str]] | None:
        """同锁原子校验同仓活跃写集互斥并占位（None=全仓必须占位；超限时优先淘汰已完成项）。"""
        if allowed_write_files == []:
            return None
        proj_key = _normalize_project_key(project_root)
        with self._scope_lock:
            if _check_conflict:
                for other_tid, entry in self._task_scopes.items():
                    if other_tid == task_id or entry.get("project_key") != proj_key or entry.get("finished_at") is not None:
                        continue
                    # 仅明确只读任务（allowed_write_files == []，已在上方短路放行）可同 fanout_group 并发；
                    # 可写任务（含 None 全仓写、路径交集与 exclusive_project_write）一律参与互斥校验。
                    # Two explicitly exclusive jobs already share JobManager's atomic project slot.
                    # Preserve its running/verifying busy response; a mixed-mode pair still needs scope arbitration.
                    if exclusive_project_write and entry.get("exclusive_project_write"):
                        continue
                    overlaps = _find_write_scope_overlap(allowed_write_files, entry.get("allowed_write_files"))
                    if overlaps:
                        return other_tid, overlaps
            self._task_scopes[task_id] = {
                "project_key": proj_key, "wave_id": (wave_id or "").strip(),
                "allowed_write_files": None if allowed_write_files is None else list(allowed_write_files),
                "started_at": started_at, "finished_at": None,
                "exclusive_project_write": exclusive_project_write,
            }
            self._task_scopes.move_to_end(task_id)
            while len(self._task_scopes) > 200:
                done_tid = next((k for k, v in self._task_scopes.items() if v.get("finished_at") is not None), None)
                if done_tid is None:
                    break
                self._task_scopes.pop(done_tid)
        return None

    def _register_task_scope(
        self, task_id: str, *, project_root: Path, wave_id: str,
        allowed_write_files: list[str] | None, started_at: float,
    ) -> None:
        self._reserve_task_scope(
            task_id, project_root=project_root, wave_id=wave_id,
            allowed_write_files=allowed_write_files, started_at=started_at, _check_conflict=False,
        )

    def _record_task_scope_execution(
        self, task_id: str, *, started_at: float | None = None, finished_at: float | None = None,
    ) -> None:
        """Record confirmed CLI execution without releasing the write reservation."""
        with self._scope_lock:
            entry = self._task_scopes.get(task_id)
            if entry is None or entry["finished_at"] is not None:
                return
            if started_at is not None and entry["started_at"] is None:
                entry["started_at"] = started_at
            if finished_at is not None:
                entry["execution_finished_at"] = finished_at

    def _unregister_task_scope(self, task_id: str) -> None:
        with self._scope_lock:
            self._task_scopes.pop(task_id, None)

    def _finish_task_scope(self, task_id: str, finished_at: float | None = None) -> None:
        ts = time.time() if finished_at is None else float(finished_at)
        with self._scope_lock:
            entry = self._task_scopes.get(task_id)
            if entry is not None and entry.get("finished_at") is None:
                entry["finished_at"] = ts

    def _collect_peer_allowed_write_files(
        self,
        task_id: str,
        *,
        project_root: Path,
        wave_id: str,
        started_at: float | None,
        finished_at: float,
    ) -> list[str]:
        proj_key = _normalize_project_key(project_root)
        peer_patterns: list[str] = []
        seen: set[str] = set()
        with self._scope_lock:
            own = self._task_scopes.get(task_id)
            eff_start = started_at if started_at is not None else (own or {}).get("started_at")
            if eff_start is None:
                eff_start = finished_at
            for other_tid, entry in self._task_scopes.items():
                if other_tid == task_id:
                    continue
                if entry.get("project_key") != proj_key:
                    continue
                other_start = entry.get("started_at")
                other_end = entry.get("execution_finished_at", entry.get("finished_at"))
                overlapped = other_start is not None and other_start <= finished_at and (
                    other_end is None or float(other_end) >= eff_start
                )
                if overlapped:
                    for pat in entry.get("allowed_write_files") or ():
                        if pat not in seen:
                            seen.add(pat)
                            peer_patterns.append(pat)
        return peer_patterns

    def _notify_task_waiters(self, task_id: str) -> None:
        """叶锁通知所有等待该 task_id 到达终态的协程事件（绝不在持有其他锁时调用）。"""
        with self._waiters_lock:
            waiters = list(self._task_waiters.get(task_id) or ())
        for loop, ev in waiters:
            try:
                if not loop.is_closed():
                    loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                pass

    def _init_lifecycle(
        self, task_id: str, selected: dict[str, Any], *, verify_profile: str = "",
    ) -> None:
        with self._lifecycle_lock:
            if task_id in self._task_lifecycle:
                raise ValueError("task_id already reserved")
            self._task_lifecycle[task_id] = {
                "phase": "queued",
                "cancel_requested": False,
                "cancel_requested_at": None,
                "job_registered": False,
                "job_finished": False,
                "finalize_done": threading.Event(),
                "selected": dict(selected),
                "verify_profile": str(verify_profile or "").strip(),
            }
            self._task_lifecycle.move_to_end(task_id)
            while len(self._task_lifecycle) > 500:
                oldest_tid, oldest_entry = next(iter(self._task_lifecycle.items()))
                if oldest_entry.get("phase") == "terminal":
                    self._task_lifecycle.pop(oldest_tid, None)
                else:
                    break

    def _get_lifecycle_verify_profile(self, task_id: str) -> str:
        """读取内存生命周期记录中的 verify_profile，兼容尚未落盘 baseline 的 queued 任务。"""
        lock = getattr(self, "_lifecycle_lock", None)
        lifecycle = getattr(self, "_task_lifecycle", None)
        tid = str(task_id or "").strip()
        if lock is None or lifecycle is None or not tid:
            return ""
        with lock:
            entry = lifecycle.get(tid)
            if not isinstance(entry, dict):
                return ""
            return str(entry.get("verify_profile") or "").strip()

    def _resolve_verify_profile(
        self,
        row: dict[str, Any],
        *,
        bundle: dict[str, Any] | None = None,
        explicit_verify_profile: str = "",
    ) -> str:
        """按显式参数 -> 审查包 -> 任务行 -> baseline 元数据 -> 内存生命周期解析 verify_profile。"""
        candidates = (
            explicit_verify_profile,
            (bundle or {}).get("verify_profile") if isinstance(bundle, dict) else "",
            row.get("verify_profile"),
            _baseline_meta(row).get("verify_profile"),
            self._get_lifecycle_verify_profile(str(row.get("task_id") or "")),
        )
        for cand in candidates:
            val = str(cand or "").strip()
            if val:
                return val
        return ""

    def _transition_lifecycle_starting(self, task_id: str) -> bool:
        with self._lifecycle_lock:
            entry = self._task_lifecycle.get(task_id)
            if entry is None:
                return True
            if entry["cancel_requested"] or entry["phase"] != "queued":
                return False
            entry["phase"] = "starting"
            return True

    def _update_lifecycle_selected(self, task_id: str, selected: dict[str, Any]) -> None:
        with self._lifecycle_lock:
            entry = self._task_lifecycle.get(task_id)
            if entry is not None:
                entry["selected"] = dict(selected)

    def _mark_lifecycle_job_registered(self, task_id: str, *, registered: bool) -> bool:
        with self._lifecycle_lock:
            entry = self._task_lifecycle.get(task_id)
            if entry is None:
                return False
            entry["job_registered"] = registered
            if registered and entry["phase"] == "starting":
                entry["phase"] = "running"
            return bool(entry["cancel_requested"])

    def _enter_lifecycle_finalizing(self, task_id: str, selected: dict[str, Any] | None = None) -> bool:
        with self._lifecycle_lock:
            entry = self._task_lifecycle.get(task_id)
            if entry is None:
                entry = {
                    "phase": "finalizing",
                    "cancel_requested": False,
                    "cancel_requested_at": None,
                    "job_registered": True,
                    "job_finished": True,
                    "finalize_done": threading.Event(),
                    "selected": dict(selected) if selected else {},
                }
                self._task_lifecycle[task_id] = entry
                return True
            if str(entry.get("phase") or "") in ("finalizing", "committing", "terminal"):
                # 整段收尾只有一个所有者，重复回调不能重跑验证或抢发完成信号。
                return False
            entry["job_finished"] = True
            entry["phase"] = "finalizing"
            if selected is not None:
                entry["selected"] = dict(selected)
            return True

    def _mark_lifecycle_terminal(self, task_id: str) -> None:
        with self._lifecycle_lock:
            entry = self._task_lifecycle.get(task_id)
            if entry is not None:
                entry["phase"] = "terminal"
                entry["finalize_done"].set()

    def _is_cancel_requested(self, task_id: str) -> bool:
        with self._lifecycle_lock:
            entry = self._task_lifecycle.get(task_id)
            return bool(entry and entry.get("cancel_requested"))

    def _wait_lifecycle_terminal(self, task_id: str, timeout: float = 1.5) -> bool:
        with self._lifecycle_lock:
            entry = self._task_lifecycle.get(task_id)
            ev = entry["finalize_done"] if entry is not None else None
        if ev is None:
            return False
        return ev.wait(timeout=timeout)

    async def wait_for_task_terminal(
        self,
        *,
        task_id: str = "",
        wait_s: float = 0.0,
        project_name: str = "",
        project_root: Path | None = None,
        channel: str = "",
    ) -> str:
        """异步等待任务进入终态（或超时返回）：先验项目归属防侧信道，再注册并复查防 Lost Wakeup。"""
        tid = (task_id or "").strip()
        if not tid:
            recent = await asyncio.to_thread(
                self.list_tasks,
                limit=1,
                channel=channel or None,
                project_name=project_name or None,
                strip_paths=True,
            )
            if not recent:
                return ""
            tid = str(recent[0].get("task_id") or "")
        if not tid:
            return ""

        row = await asyncio.to_thread(self._load_task, tid)
        if row is None:
            return tid
        if not self._matches_project_scope(
            row_project_root=str(row.get("project_root") or ""),
            row_project_name=str(row.get("project_name") or ""),
            project_root=project_root,
            project_name=project_name,
        ):
            return tid
        if str(row.get("state") or "") in _TERMINAL_TASK_STATES:
            return tid
        if wait_s <= 0:
            return tid

        loop = asyncio.get_running_loop()
        ev = asyncio.Event()
        entry = (loop, ev)
        with self._waiters_lock:
            self._task_waiters.setdefault(tid, []).append(entry)
        try:
            row2 = await asyncio.to_thread(self._load_task, tid)
            if row2 is None or str(row2.get("state") or "") in _TERMINAL_TASK_STATES:
                return tid
            try:
                await asyncio.wait_for(ev.wait(), timeout=float(wait_s))
            except asyncio.TimeoutError:
                pass
            return tid
        finally:
            with self._waiters_lock:
                lst = self._task_waiters.get(tid)
                if lst is not None:
                    try:
                        lst.remove(entry)
                    except ValueError:
                        pass
                    if not lst:
                        self._task_waiters.pop(tid, None)

    def _get_presets(self, config_override: GatewayConfig | None = None) -> dict[str, dict[str, Any]]:
        cfg = config_override or self._config
        return dict(getattr(cfg, "agent_presets", {}) or {})

    def _save_task_if_absent(self, record: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        db = self._state_db
        if db is not None and hasattr(db, "create_agent_task_if_absent"):
            return db.create_agent_task_if_absent(
                client_request_id=record["client_request_id"],
                request_digest=record.get("request_digest", ""),
                boot_epoch=self._boot_epoch,
                task_id=record["task_id"],
                parent_task_id=record.get("parent_task_id", ""),
                wave_id=record.get("wave_id", ""),
                channel=record.get("channel", ""),
                source=record.get("source", ""),
                project_name=record.get("project_name", ""),
                project_root=record.get("project_root", ""),
                preset=record.get("preset", ""),
                state=record.get("state", "running"),
                base_head=record.get("base_head", ""),
                baseline_meta_json=record.get("baseline_meta_json", "{}"),
                review_bundle_json=record.get("review_bundle_json", "{}"),
                error_code=record.get("error_code", ""),
                created_at=record.get("created_at"),
                wait=True,
            )
        with self._mem_lock:
            req_id = record["client_request_id"]
            if req_id in self._mem_by_req_id:
                existing_tid = self._mem_by_req_id[req_id]
                return False, dict(self._mem_by_task_id[existing_tid])
            if record["task_id"] in self._mem_by_task_id:
                raise ValueError("task_id already active in the in-memory dispatcher")
            snap = dict(record)
            snap.setdefault("boot_epoch", self._boot_epoch)
            snap.setdefault("revision", 1)
            snap.setdefault("baseline_status", "unknown")
            snap.setdefault("is_git_repo", False)
            snap.setdefault("review_bundle_json", "{}")
            snap.setdefault("baseline_meta_json", "{}")
            snap.setdefault("review_status", "none")
            self._mem_by_req_id[req_id] = snap["task_id"]
            self._mem_by_task_id[snap["task_id"]] = snap
            return True, dict(snap)

    @staticmethod
    def _matches_snapshot(current: dict[str, Any] | None, selected: dict[str, Any]) -> bool:
        return bool(current and current["client_request_id"] == selected["client_request_id"]
                    and current["revision"] == selected["revision"])

    def _start_selected(self, selected: dict[str, Any], *, base_head: str, baseline_meta_json: str,
                        baseline_status: str, is_git_repo: bool) -> bool:
        fields = dict(base_head=base_head, baseline_meta_json=baseline_meta_json, baseline_status=baseline_status,
                      is_git_repo=is_git_repo)
        rev = selected["revision"]
        db = self._state_db
        if db is not None:
            changed = db.start_task(client_request_id=selected["client_request_id"], expected_rev=rev,
                                    boot_epoch=self._boot_epoch, **fields)
        else:
            with self._mem_lock:
                current = self._mem_by_task_id.get(selected["task_id"])
                changed = (self._matches_snapshot(current, selected) and current["state"] == "queued"
                           and current["boot_epoch"] == self._boot_epoch)
                if changed:
                    current.update(state="running", revision=rev + 1, updated_at=time.time(), **fields)
        self._invalidate_status_cache(selected["task_id"])
        return changed

    def _finalize_selected(
        self, selected: dict[str, Any], *, state: str, exit_code: int | None = None,
        review_bundle_json: str | None = None, error_code: str | None = None, finished_at: float | None = None,
        baseline_status: str | None = None,
    ) -> bool:
        """Finalize only the request/revision captured at launch. Never rebind by display task_id."""
        if (not selected or state not in _TERMINAL_TASK_STATES or state == "orphaned"
                or selected.get("boot_epoch") != self._boot_epoch):
            return False
        tid, rev = selected["task_id"], selected["revision"]
        status = baseline_status or selected.get("baseline_status") or "unknown"
        finished = time.time() if finished_at is None else finished_at
        if review_bundle_json is None:
            review_bundle_json = json.dumps(redact_object(_display_metadata(_baseline_meta(selected))), ensure_ascii=False)
        db = self._state_db
        if db is not None:
            record = dict(
                client_request_id=selected["client_request_id"], expected_rev=rev, boot_epoch=self._boot_epoch,
                terminal_state=state, bundle_json=review_bundle_json, baseline_status=status,
                exit_code=exit_code, error_code=error_code or "", finished_at=finished,
            )
            try:
                changed = db.finalize_task(**record)
            except Exception:
                # 保留真正的审计结果，避免上层把暂时性数据库错误改写为 FINALIZE_ERROR。
                request = selected["client_request_id"]
                with self._pending_lock:
                    pending = self._pending_terminals.setdefault(request, record)
                    try:
                        path = self._pending_path(request)
                        win_platform.atomic_write_text(path, json.dumps(pending, ensure_ascii=False))
                    except OSError:
                        logging.getLogger("gateway.dispatch").error("派发终态补写记录仅保留在内存")
                changed = False
        else:
            with self._mem_lock:
                current = self._mem_by_task_id.get(tid)
                changed = (self._matches_snapshot(current, selected) and current["state"] in ("queued", "running")
                           and current["boot_epoch"] == self._boot_epoch)
                if changed:
                    current.update(state=state, revision=rev + 1, updated_at=time.time(), finished_at=finished,
                                   baseline_status=status, exit_code=exit_code, error_code=error_code or "",
                                   review_bundle_json=review_bundle_json)
                    if current.get("source") == "mcp" and state in _REVIEW_ELIGIBLE_STATES:
                        current["review_status"] = "pending_review"
        self._invalidate_status_cache(tid)
        if changed:
            self._notify_task_waiters(tid)
        return changed

    def _delete_task(self, task_id: str, *, only_if_state: str | None = None,
                     selected: dict[str, Any] | None = None) -> bool:
        selected = selected or self._load_task(task_id)
        if not selected or selected.get("boot_epoch") != self._boot_epoch:
            return False
        db = self._state_db
        if db is not None and hasattr(db, "delete_agent_task"):
            ok = db.delete_agent_task(task_id, only_if_state=only_if_state, wait=True,
                                      client_request_id=selected["client_request_id"],
                                      expected_rev=selected["revision"], boot_epoch=self._boot_epoch)
            self._invalidate_status_cache(task_id)
            if ok:
                self._finish_task_scope(task_id, time.time())
                self._notify_task_waiters(task_id)
            return bool(ok)
        with self._mem_lock:
            row = self._mem_by_task_id.get(task_id)
            if not self._matches_snapshot(row, selected):
                return False
            if only_if_state is not None and row.get("state") != only_if_state:
                return False
            self._mem_by_task_id.pop(task_id, None)
            req_id = row.get("client_request_id")
            if req_id and self._mem_by_req_id.get(req_id) == task_id:
                self._mem_by_req_id.pop(req_id, None)
        self._invalidate_status_cache(task_id)
        self._finish_task_scope(task_id, time.time())
        self._notify_task_waiters(task_id)
        return True

    def _load_task(self, task_id: str) -> dict[str, Any] | None:
        db = self._state_db
        if db is not None and hasattr(db, "get_agent_task"):
            return db.get_agent_task(task_id)
        with self._mem_lock:
            row = self._mem_by_task_id.get(task_id)
            return dict(row) if row is not None else None

    def list_tasks(
        self,
        *,
        limit: int = 50,
        channel: str | None = None,
        project_name: str | None = None,
        review_status: str | None = None,
        strip_paths: bool = False,
        include_bundle: bool = True,
    ) -> list[dict[str, Any]]:
        db = self._state_db
        if db is not None and hasattr(db, "list_agent_tasks"):
            rows = db.list_agent_tasks(
                limit=limit,
                channel=channel,
                project_name=project_name,
                review_status=review_status,
                include_bundle=include_bundle,
            )
        else:
            with self._mem_lock:
                rows = [dict(r) for r in self._mem_by_task_id.values()]
            if channel:
                rows = [r for r in rows if r.get("channel") == channel]
            if project_name:
                rows = [r for r in rows if r.get("project_name") == project_name]
            if review_status:
                rows = [r for r in rows if (r.get("review_status") or "none") == review_status]
            rows.sort(key=lambda r: float(r.get("created_at") or 0.0), reverse=True)
            rows = rows[: max(1, min(int(limit), 500))]
            if not include_bundle:
                rows = [{k: v for k, v in r.items() if k not in ("review_bundle_json", "baseline_meta_json")}
                        for r in rows]
        return [self._format_task_row(r, strip_paths=strip_paths) for r in rows]

    def _format_task_row(
        self,
        row: dict[str, Any],
        *,
        strip_paths: bool = True,
        verify_profile: str = "",
        cancel_requested: bool = False,
    ) -> dict[str, Any]:
        bundle_raw = row.get("review_bundle_json") or "{}"
        try:
            bundle = json.loads(bundle_raw) if isinstance(bundle_raw, str) else dict(bundle_raw)
        except (json.JSONDecodeError, TypeError):
            bundle = {}
        if not isinstance(bundle, dict):
            bundle = {}
        if strip_paths:
            bundle.pop("final_text_path", None)
        created_at = float(row.get("created_at") or 0.0)
        finished_at = row.get("finished_at")
        end_ts = float(finished_at) if finished_at is not None else time.time()
        duration_ms = max(0, int((end_ts - created_at) * 1000)) if created_at > 0 else 0
        task_id = str(row.get("task_id") or "")
        state = str(row.get("state") or "unknown")
        eff_verify_profile = self._resolve_verify_profile(
            row, bundle=bundle, explicit_verify_profile=verify_profile,
        )
        projection = _project_task_status(
            state=state,
            task_id=task_id,
            verify_profile=eff_verify_profile,
            review_bundle=bundle,
            cancel_requested=cancel_requested,
        )
        payload: dict[str, Any] = {
            "ok": True,
            "task_id": task_id,
            "client_request_id": row.get("client_request_id") or "",
            "revision": int(row.get("revision") or 1),
            "baseline_status": row.get("baseline_status") or "unknown",
            "is_git_repo": bool(row.get("is_git_repo")),
            "parent_task_id": row.get("parent_task_id") or "",
            "wave_id": row.get("wave_id") or "",
            "channel": row.get("channel") or "",
            "source": row.get("source") or "",
            "project": row.get("project_name") or "",
            "preset": row.get("preset") or "",
            "verify_profile": eff_verify_profile,
            "state": state,
            "status": state,
            "exit_code": row.get("exit_code"),
            "error_code": row.get("error_code") or (
                "REVIEW_UNAVAILABLE" if row.get("state") == "orphaned"
                and bundle.get("error_code") == "REVIEW_UNAVAILABLE" else ""
            ),
            "review_status": str(row.get("review_status") or "none"),
            "base_head": row.get("base_head") or "",
            "created_at": created_at,
            "updated_at": row.get("updated_at"),
            "finished_at": finished_at,
            "duration_ms": duration_ms,
            "review_bundle": bundle,
            **_display_metadata(_baseline_meta(row)),
            **projection,
        }
        if strip_paths and row.get("project_root"):
            return _strip_local_paths(payload, Path(str(row["project_root"])))
        return redact_object(payload)  # type: ignore[return-value]

    def dispatch_task(
        self,
        *,
        project_root: Path,
        project_name: str,
        preset: str,
        prompt: str = "",
        title: str = "",
        goal: str = "",
        wave_id: str = "",
        parent_task_id: str = "",
        allowed_write_files: list[str] | None = None,
        verify_profile: str = "",
        idempotency_key: str = "",
        channel: str = "gemini",
        source: str = "mcp",
        source_ip: str = "unknown",
        config_override: GatewayConfig | None = None,
        model: str = "",
        role: str = "",
        _fanout_group: str = "",
    ) -> dict[str, Any]:
        """校验安全门禁与白名单，落盘 prompt.md 并异步启动本地 Agent，2 秒内即发即返。"""
        import cli_presets

        cfg = config_override or self._config
        norm_channel = (channel or "").strip() or self._default_channel
        real_root = Path(os.path.realpath(project_root))

        def reject(code: str, message: str, **extra: Any) -> dict[str, Any]:
            return _strip_local_paths(self._status_error(code, message, **extra), real_root)

        if not real_root.is_dir():
            return reject("PROJECT_NOT_FOUND", f"目标项目目录不存在：{project_name}")

        # 1) 双向 _GATEWAY_ROOT 拦截（当 config.local.json 显式开启 allow_self_dispatch=true 时放行）
        if not getattr(cfg, "allow_self_dispatch", False) and is_gateway_root_overlap(real_root):
            return reject(
                "FORBIDDEN_GATEWAY_ROOT",
                "安全门禁拦截：禁止向网关自身或其父子目录派发本地 Agent 写任务（如需放行请在 config.local.json 设置 allow_self_dispatch=true）。",
            )

        # 2) preset 白名单校验 + 字段级内置规格回填
        presets = self._get_presets(cfg)
        preset_key = (preset or "").strip()
        if not preset_key or preset_key not in presets:
            avail = sorted(presets.keys())
            return reject("INVALID_PRESET", f"未配置或不在白名单内的 preset：{preset_key!r}（可用：{avail}）",
                          available_presets=avail)
        preset_cfg = cli_presets.enrich_preset_with_spec(preset_key, presets[preset_key])

        # 2b) 可选 model 参数双层防注入校验（model_flag 仅来自后端 preset 配置）
        try:
            clean_model = cli_presets.validate_model_id(model)
        except ValueError as exc:
            return reject("INVALID_MODEL_OPTION", str(exc))
        model_flag = str(preset_cfg.get("model_flag") or "").strip()
        default_models = cli_presets.resolve_default_models(preset_cfg)
        default_model = default_models[0] if len(default_models) == 1 else ""
        if clean_model and not model_flag:
            return reject("INVALID_MODEL_OPTION", f"预设 {preset_key!r} 未配置 model_flag，不支持指定 model 参数。")
        if not clean_model and len(default_models) > 1:
            if not model_flag:
                return reject(
                    "INVALID_MODEL_OPTION",
                    f"预设 {preset_key!r} 配置了多个默认模型但未配置 model_flag，无法按模型派发。",
                )
            raw_idem = (idempotency_key or "").strip()
            if (wave_id or "").strip():
                eff_wave_id = wave_id.strip()
            elif raw_idem:
                eff_wave_id = f"fanout_{hashlib.sha256(raw_idem.encode('utf-8')).hexdigest()[:12]}"
            else:
                eff_wave_id = f"fanout_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
            fanout_group = _fanout_group or f"fg_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"
            tasks: list[dict[str, Any]] = []
            for idx, m in enumerate(default_models):
                sub_idem = f"{raw_idem}::{m}" if raw_idem else ""
                sub_res = self.dispatch_task(
                    project_root=project_root,
                    project_name=project_name,
                    preset=preset,
                    prompt=prompt,
                    title=title,
                    goal=goal,
                    wave_id=eff_wave_id,
                    parent_task_id=parent_task_id,
                    allowed_write_files=allowed_write_files,
                    verify_profile=verify_profile,
                    idempotency_key=sub_idem,
                    channel=channel,
                    source=source,
                    source_ip=source_ip,
                    config_override=config_override,
                    model=m,
                    role=role,
                    _fanout_group=fanout_group,
                )
                if idx == 0 and not sub_res.get("ok"):
                    return sub_res
                tasks.append(sub_res)
            succeeded = [t for t in tasks if t.get("ok")]
            failed = [t for t in tasks if not t.get("ok")]
            out: dict[str, Any] = {
                "ok": len(succeeded) > 0,
                "multi_model": True,
                "preset": preset_key,
                "models": list(default_models),
                "wave_id": eff_wave_id,
                "task_id": str(succeeded[0]["task_id"]) if succeeded and succeeded[0].get("task_id") else "",
                "task_ids": [str(t["task_id"]) for t in succeeded if t.get("task_id")],
                "dispatched_count": len(succeeded),
                "failed_count": len(failed),
                "tasks": tasks,
            }
            if succeeded and all(bool(t.get("deduplicated")) for t in succeeded):
                out["deduplicated"] = True
            if not succeeded and failed:
                if failed[0].get("code"):
                    out["code"] = failed[0]["code"]
                if failed[0].get("error"):
                    out["error"] = failed[0]["error"]
            return out

        if not isinstance(role, str) or len(role) > 32:
            return reject("INVALID_ROLE", "role 须为不超过 32 字的展示名称。")

        # 3) 可选 allowed_write_files 校验
        clean_allowed, allowed_err = validate_allowed_write_files(
            real_root,
            allowed_write_files,
            allow_self_dispatch=bool(getattr(cfg, "allow_self_dispatch", False)),
        )
        if allowed_err:
            return reject("INVALID_ALLOWED_WRITE_FILES", allowed_err)

        # 4) 可选 verify_profile 白名单校验（禁止公网自由 verify_cmd）
        clean_verify_profile = (verify_profile or "").strip()
        if clean_verify_profile:
            available_profiles = get_project_profiles(cfg.data_dir, real_root)
            if clean_verify_profile not in available_profiles:
                return reject("INVALID_VERIFY_PROFILE", f"verify_profile 不在项目白名单内：{clean_verify_profile}",
                              available_verify_profiles=sorted(available_profiles.keys()))

        # 5) 组装 prompt 正文（区分 None=不限制 与 []=严格只读）
        effective_allowed = None if allowed_write_files is None else clean_allowed
        scope_meta = {"allowed_write_files": effective_allowed, "role": role.strip()}
        clean_wave_id, parent_tid = (wave_id or "").strip(), (parent_task_id or "").strip()
        prompt_text = _compose_prompt_markdown(
            prompt=prompt, title=title, goal=goal, wave_id=clean_wave_id,
            parent_task_id=parent_tid, allowed_write_files=effective_allowed,
        )
        if not prompt_text.strip():
            return reject("EMPTY_PROMPT", "prompt（或 title/goal）不能为空。")

        # Reserve the unique request before Git or probing; only its creator may launch a CLI.
        raw_idem = (idempotency_key or "").strip()
        if raw_idem:
            proj_hash = hashlib.sha256(
                _normalize_project_key(real_root).encode("utf-8")
            ).hexdigest()[:12]
            req_id = f"{proj_hash}:{raw_idem}"
        else:
            req_id = f"req_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"

        request_digest = hashlib.sha256(json.dumps({
            "root": _normalize_project_key(real_root), "project": project_name,
            "channel": norm_channel, "source": source, "preset": preset_key,
            "model": clean_model or default_model, "prompt": prompt_text,
            "allowed_write_files": effective_allowed, "verify_profile": clean_verify_profile,
            "wave_id": clean_wave_id, "parent_task_id": parent_tid,
            **({"role": scope_meta["role"]} if scope_meta["role"] else {}),
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        task_id = f"job_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
        now_ts = time.time()
        pending_row = {
            "client_request_id": req_id, "request_digest": request_digest, "task_id": task_id,
            "parent_task_id": parent_tid, "wave_id": clean_wave_id,
            "channel": norm_channel, "source": source, "project_name": project_name,
            "project_root": str(real_root), "preset": preset_key, "state": "queued", "created_at": now_ts,
            "baseline_meta_json": json.dumps(scope_meta, ensure_ascii=False),
        }
        # 发布任务行之前先保留生命周期；取消一看到 queued 就能参加同一仲裁。
        self._init_lifecycle(task_id, pending_row, verify_profile=clean_verify_profile)
        created = False
        try:
            created, selected = self._save_task_if_absent(pending_row)
        finally:
            if not created:
                with self._lifecycle_lock:
                    self._task_lifecycle.pop(task_id, None)
        if not created:
            if selected.get("request_digest") != request_digest:
                return _dispatch_conflict("IDEMPOTENCY_CONFLICT")
            replay_tid = str(selected.get("task_id") or "")
            replay_cancel = (
                str(selected.get("state") or "") not in _TERMINAL_TASK_STATES
                and self._is_cancel_requested(replay_tid)
            )
            snap = self._format_task_row(
                selected,
                strip_paths=True,
                verify_profile=clean_verify_profile,
                cancel_requested=replay_cancel,
            )
            if replay_cancel:
                snap["cancel_requested"] = True
            snap["deduplicated"] = True
            return snap

        self._update_lifecycle_selected(task_id, selected)
        # 派发前原子校验活跃写集互斥并占位，冲突立即拒绝且不跑 Git 基线/不拉起子进程
        exclusive_project_write = os.environ.get("GATEWAY_EXCLUSIVE_PROJECT_WRITE", "").strip().lower() in ("1", "true", "yes")
        scope_conflict = self._reserve_task_scope(
            task_id, project_root=real_root, wave_id=clean_wave_id,
            allowed_write_files=effective_allowed, exclusive_project_write=exclusive_project_write,
            fanout_group=_fanout_group,
        )
        if scope_conflict is not None:
            conflict_tid, overlaps = scope_conflict
            self._delete_task(task_id, only_if_state="queued", selected=selected)
            self._mark_lifecycle_terminal(task_id)
            return reject(
                "WRITE_SCOPE_CONFLICT", f"写域与活跃任务 {conflict_tid} 冲突：{', '.join(overlaps)}",
                conflicting_task_id=conflict_tid, overlapping_paths=overlaps,
            )

        def _cancelled_response(latest_row: dict[str, Any], message: str) -> dict[str, Any]:
            final_state = str(latest_row.get("state") or "cancelled")
            bundle_raw = latest_row.get("review_bundle_json") or "{}"
            try:
                latest_bundle = json.loads(bundle_raw) if isinstance(bundle_raw, str) else dict(bundle_raw)
            except (json.JSONDecodeError, TypeError):
                latest_bundle = {}
            if not isinstance(latest_bundle, dict):
                latest_bundle = {}
            projection = _project_task_status(
                state=final_state,
                task_id=task_id,
                verify_profile=clean_verify_profile,
                review_bundle=latest_bundle,
                cancel_requested=True,
            )
            resp: dict[str, Any] = {
                "ok": True,
                "task_id": task_id,
                "client_request_id": req_id,
                "revision": latest_row.get("revision", selected["revision"]),
                "baseline_status": baseline_status,
                "is_git_repo": is_repo,
                "parent_task_id": parent_tid,
                "wave_id": clean_wave_id,
                "project": project_name,
                "preset": preset_key,
                "verify_profile": clean_verify_profile,
                "state": final_state,
                "status": final_state,
                "cancel_requested": True,
                "base_head": base_head,
                **projection,
                "message": message or projection["message"],
            }
            if effective_model:
                resp["model"] = effective_model
            return _strip_local_paths(resp, real_root)

        def _commit_pre_spawn_cancel(latest_row: dict[str, Any]) -> dict[str, Any]:
            if str(latest_row.get("state") or "") not in _TERMINAL_TASK_STATES:
                cancel_bundle = self._row_diff(latest_row, real_root, "cancel")
                cancel_bundle.update(
                    log_tail="",
                    log_tail_truncated=False,
                    structured_summary=None,
                    verify_profile=clean_verify_profile,
                    verify_status="skipped",
                    verify_passed=None,
                    verify_summary="",
                    cancelled=True,
                )
                self._commit_review(latest_row, real_root, cancel_bundle, "cancelled", "CANCELLED_BY_USER")
                latest_row = self.get_task_by_request_id(req_id) or latest_row
            self._mark_lifecycle_terminal(task_id)
            return latest_row

        effective_model = ""
        base_head = ""
        baseline_status = "unknown"
        is_repo = False
        try:
            prep_start = time.monotonic()
            baseline_started_at = time.time()
            base_head, pre_dirty_fingerprints, baseline_ok = _capture_dispatch_git_baseline(real_root)
            prep_git_ms = _elapsed_ms(prep_start)
            is_repo = _is_git_repo_dir(real_root)
            baseline_status = ("unknown" if not baseline_ok or not is_repo
                               else "ok" if base_head or pre_dirty_fingerprints else "empty")
            prep_timings = {"prep_git_ms": prep_git_ms}
            baseline_json = json.dumps({
                "baseline_ok": baseline_ok, "scope_enforced": effective_allowed is not None,
                "pre_dirty_fingerprints": pre_dirty_fingerprints if baseline_ok else None,
                "verify_profile": clean_verify_profile,
                **scope_meta, **prep_timings,
            }, ensure_ascii=False)
            if not self._transition_lifecycle_starting(task_id):
                self._unregister_task_scope(task_id)
                self._wait_lifecycle_terminal(task_id, timeout=1.5)
                latest = self.get_task_by_request_id(req_id) or selected
                latest = _commit_pre_spawn_cancel(latest)
                return _cancelled_response(latest, "任务在启动前已被取消，未启动本地 Agent 进程。")
            if not self._start_selected(selected, base_head=base_head, baseline_meta_json=baseline_json,
                                        baseline_status=baseline_status, is_git_repo=is_repo):
                self._unregister_task_scope(task_id)
                latest = self.get_task_by_request_id(req_id)
                if self._is_cancel_requested(task_id) or (latest and latest.get("state") == "cancelled"):
                    self._mark_lifecycle_terminal(task_id)
                    return _cancelled_response(latest or selected, "任务在启动前已被取消，未启动本地 Agent 进程。")
                self._mark_lifecycle_terminal(task_id)
                return _dispatch_conflict("TASK_REVISION_CONFLICT")
            selected = dict(selected, revision=selected["revision"] + 1, state="running",
                            baseline_status=baseline_status, is_git_repo=is_repo)
            self._update_lifecycle_selected(task_id, selected)
        except Exception:
            self._unregister_task_scope(task_id)
            self._delete_task(task_id, only_if_state="queued", selected=selected)
            self._mark_lifecycle_terminal(task_id)
            raise
        jdir: Path | None = None
        try:
            jm = self._get_job_manager(norm_channel)

            # 7) 将长计划无损落盘为 prompt.md
            jdir = jm.jobs_dir / task_id
            jdir.mkdir(parents=True, exist_ok=True)
            prompt_path = jdir / "prompt.md"
            prompt_path.write_text(prompt_text, encoding="utf-8")

            # 8) 构造白名单无 Shell argv 与净化环境变量
            exe = str(preset_cfg["exe"])
            raw_args = list(preset_cfg.get("args") or [])
            if clean_model and model_flag:
                raw_args = _apply_model_flag(raw_args, model_flag, clean_model)
                effective_model = clean_model
            elif default_model and model_flag and not _args_have_model_flag(raw_args, model_flag):
                raw_args = _apply_model_flag(raw_args, model_flag, default_model)
                effective_model = default_model
            zero_exit_timeout_guard = bool(preset_cfg.get("zero_exit_timeout_guard"))
            prompt_mode = str(preset_cfg.get("prompt_mode") or "stdin")
            stdin_path: Path | None = None
            if prompt_mode == "file_arg":
                if not _SAFE_TASK_ID_RE.fullmatch(task_id):
                    self._unregister_task_scope(task_id)
                    self._finalize_selected(selected, state="failed", error_code="INVALID_TASK_ID", finished_at=time.time())
                    self._mark_lifecycle_terminal(task_id)
                    return reject("INVALID_TASK_ID", f"非法 task_id 格式：{task_id!r}")
                template = [str(arg) for arg in raw_args]
                argv = [exe] + [
                    arg.replace("{prompt_file}", str(prompt_path)).replace("{task_id}", task_id)
                    .replace("{project_root}", str(real_root)) for arg in template
                ]
                if not any("{prompt_file}" in arg for arg in template):
                    argv.append(str(prompt_path))
            else:
                argv = [exe, *raw_args]
                stdin_path = prompt_path

            agent_env = build_agent_env(preset_cfg.get("env_allowlist"))
            raw_preset_timeout = preset_cfg.get("timeout_s")
            timeout_s = int(raw_preset_timeout) if raw_preset_timeout is not None and int(raw_preset_timeout) > 0 else 0
            display_cmd = f"[agent:{preset_key}] {exe}"

            idle_preset_cfg = dict(preset_cfg)
            builtin_spec = KNOWN_CLI_SPECS.get(preset_key)
            for idle_key in ("startup_idle_s", "active_idle_s", "between_steps_idle_s"):
                if idle_key not in idle_preset_cfg and isinstance(builtin_spec, dict) and builtin_spec.get(idle_key) is not None:
                    idle_preset_cfg[idle_key] = builtin_spec[idle_key]
            startup_idle_s = _resolve_startup_idle_s(argv, idle_preset_cfg, timeout_s)
            monitor_kwargs: dict[str, Any] = {"startup_idle_s": startup_idle_s}
            for idle_key in ("active_idle_s", "between_steps_idle_s"):
                raw_idle = idle_preset_cfg.get(idle_key)
                if raw_idle is not None and not isinstance(raw_idle, bool):
                    try:
                        idle_val = float(raw_idle)
                        if math.isfinite(idle_val) and idle_val > 0:
                            monitor_kwargs[idle_key] = min(idle_val, 7200.0)
                    except (TypeError, ValueError):
                        pass
            stream_monitor = AgentStreamMonitor(**monitor_kwargs)

            if self._is_cancel_requested(task_id):
                self._unregister_task_scope(task_id)
                shutil.rmtree(jdir, ignore_errors=True)
                latest = self.get_task_by_request_id(req_id) or selected
                latest = _commit_pre_spawn_cancel(latest)
                return _cancelled_response(latest, "任务在创建进程前已被取消，未启动本地 Agent 进程。")

            def _on_job_finished(meta: dict[str, Any]) -> None:
                self._finalize_task_review_bundle(
                    task_id=task_id, selected=selected, job_manager=jm, data_dir=cfg.data_dir,
                    project_root=real_root, base_head=base_head, verify_profile=clean_verify_profile,
                    meta=meta, allowed_write_files=effective_allowed,
                    pre_dirty_fingerprints=pre_dirty_fingerprints if baseline_ok else None,
                    zero_exit_timeout_guard=zero_exit_timeout_guard, model=effective_model,
                    stream_monitor=stream_monitor, wave_id=clean_wave_id,
                    started_at=baseline_started_at, prep_timings=prep_timings,
                )

            live, start_err = jm.start_job(
                kind="agent_task", command=display_cmd, project_root=real_root, cwd=real_root,
                job_max_s=timeout_s, profile=preset_key, source_ip=source_ip, auth_state="armed",
                explicit_argv=argv, stdin_path=stdin_path, env_override=agent_env,
                exclusive_project_write=exclusive_project_write,
                on_finish_callback=_on_job_finished, job_id_override=task_id, stream_monitor=stream_monitor,
                model=effective_model, env_allowlist=sorted(str(k) for k in agent_env), has_verify_hook=bool(clean_verify_profile),
            )
            if start_err is None and live is not None:
                # LiveJob captures start_mono after spawning, not when the request enters the queue.
                started_mono = getattr(live, "start_mono", None)
                elapsed = max(0.0, time.monotonic() - started_mono) if isinstance(started_mono, (int, float)) else 0.0
                self._record_task_scope_execution(task_id, started_at=time.time() - elapsed)
        except Exception:
            self._unregister_task_scope(task_id)
            try:
                self._delete_task(task_id, only_if_state="running", selected=selected)
            except Exception:
                pass
            self._mark_lifecycle_terminal(task_id)
            if jdir is not None:
                shutil.rmtree(jdir, ignore_errors=True)
            raise
        cancel_after_spawn = self._mark_lifecycle_job_registered(
            task_id, registered=(start_err is None and live is not None),
        )
        if start_err is not None or live is None:
            self._unregister_task_scope(task_id)
            if cancel_after_spawn:
                if jdir is not None:
                    shutil.rmtree(jdir, ignore_errors=True)
                latest = self.get_task_by_request_id(req_id) or selected
                latest = _commit_pre_spawn_cancel(latest)
                return _cancelled_response(latest, "任务在创建中已被取消。")
            start_err = start_err or {}
            err_code = str(start_err.get("code") or start_err.get("error_code") or "SPAWN_FAILED")
            if err_code in ("PROJECT_AGENT_BUSY", "CONCURRENCY_LIMIT"):
                # 瞬态拒绝回滚占位行并清理临时目录，避免永久污染幂等键
                self._delete_task(task_id, only_if_state="running", selected=selected)
                shutil.rmtree(jdir, ignore_errors=True)
            else:
                self._finalize_selected(selected, state="failed", error_code=err_code, finished_at=time.time())
            self._mark_lifecycle_terminal(task_id)
            resp = self._status_error(err_code, str(start_err.get("error") or "启动本地 Agent 失败"))
            if start_err and start_err.get("active_task_id"):
                resp["active_task_id"] = str(start_err["active_task_id"])
            if start_err and "retryable" in start_err:
                resp["retryable"] = bool(start_err["retryable"])
            if start_err and start_err.get("retry_after_s") is not None:
                resp["retry_after_s"] = int(start_err["retry_after_s"])
            return _strip_local_paths(resp, real_root)

        if cancel_after_spawn:
            kill_res = jm.kill_job(task_id)
            kill_confirmed = bool(kill_res.get("ok")) and (kill_res.get("tree_kill_confirmed", True) is not False)
            if kill_confirmed:
                # 进程结束早于 on_finish_callback；已登记的任务只由回调发布完整审查结果。
                self._wait_lifecycle_terminal(task_id, timeout=1.5)
            latest = self.get_task_by_request_id(req_id) or selected
            if latest.get("state") == "cancelled":
                msg = "任务在启动过程中收到取消请求，已完成进程终止。"
            elif latest.get("state") in _TERMINAL_TASK_STATES:
                msg = "任务已结束，请查看最终状态和审查结果。"
            else:
                msg = (
                    f"任务在启动过程中收到取消请求，正在等待进程退出和收尾确认。"
                    f"请继续沿用 task_id={task_id} 调用 get_task_status 确认终态。"
                )
            return _cancelled_response(latest, msg)

        # 派发首包与重放/轮询共用统一状态投影，消除 running + stop_polling=True 矛盾
        projection = _project_task_status(
            state="running",
            task_id=task_id,
            verify_profile=clean_verify_profile,
        )
        dispatch_resp: dict[str, Any] = {
            "ok": True,
            "task_id": task_id,
            "client_request_id": req_id,
            "revision": selected["revision"],
            "baseline_status": baseline_status,
            "is_git_repo": is_repo,
            "parent_task_id": parent_tid, "wave_id": clean_wave_id,
            **scope_meta,
            "project": project_name,
            "preset": preset_key,
            "verify_profile": clean_verify_profile,
            "state": "running",
            "status": "running",
            "base_head": base_head,
            **projection,
        }
        if effective_model:
            dispatch_resp["model"] = effective_model
        return _strip_local_paths(dispatch_resp, real_root)

    @staticmethod
    def _review_diff(
        root: Path | None, base: str, fps: dict[str, str] | None, *,
        mode: str, timings: dict[str, Any], scoped: bool = False,
    ) -> tuple[dict[str, Any], list[str]]:
        """Collect once. Only the outward projection is capped; scope checks need every path."""
        orphan, cancelled = mode == "orphan", mode == "cancel"
        repo = bool(root and root.is_dir() and _is_git_repo_dir(root)) if orphan else None
        start = time.monotonic()
        info: dict[str, Any] = {}
        head, paths, stat = "", [], ""
        if (root is not None and (not cancelled or root.is_dir())
                and (not orphan or (repo and fps is not None))):
            try:
                if orphan or _collect_git_diff_summary is _DEFAULT_COLLECT_GIT_DIFF_SUMMARY:
                    head, paths, stat = _collect_git_head_and_diff_summary(
                        root, base, pre_dirty_fingerprints=fps, collect_meta=info,
                    )
                else:
                    paths, stat = _collect_git_diff_summary(root, base, pre_dirty_fingerprints=fps)
                    head = _get_git_head(root)
            except Exception:
                if not cancelled:
                    raise
                info["git_capture_failed"] = True
                head, paths, stat = "", [], ""
        timings.update(finalize_git_ms=_elapsed_ms(start), verify_ms=0)
        if cancelled:
            repo = bool(info.get("is_git_repo", bool(base)))
        elif not orphan:
            repo = info.get("is_git_repo")
            if repo is None:
                repo = bool(base) or _is_git_repo_dir(root)
        if fps is None:  # A later successful status cannot distinguish pre-existing edits.
            paths, stat = [], ""
        failed = bool(info.get("git_capture_failed"))
        unavailable = failed or fps is None or (not repo and (orphan or scoped))
        result = {
            "base_head": base, "current_head": head, "head_changed": bool(base and head and head != base),
            "new_staged": list(info.get("new_staged") or []) if fps is not None else [],
            "changed_count": len(paths), "changed_files": paths[:_REVIEW_BUNDLE_MAX_CHANGED_FILES],
            "changed_files_truncated": len(paths) > _REVIEW_BUNDLE_MAX_CHANGED_FILES,
            "diff_stat": stat, "diff_stat_truncated": bool(info.get("diff_stat_truncated")),
            "is_git_repo": repo, "baseline_ok": fps is not None, "timings": timings,
        }
        if unavailable or orphan or cancelled:
            result["review_unavailable"] = unavailable
        if unavailable and scoped:
            result["error_code"] = "REVIEW_UNAVAILABLE"
        if orphan:
            result.update(orphan_dirty_checked=bool(repo and fps is not None), orphan_baseline_missing=fps is None)
            if fps is None:
                result["orphan_dirty_notice"] = "派发时的 Git 基线不可用，无法区分任务前后的改动。"
            elif not repo:
                result["orphan_dirty_notice"] = "目标目录不是 Git 仓库，无法核验未归属工作区改动。"
            elif failed:
                result["orphan_dirty_notice"] = "工作区核验未完成，无法确认未归属工作区改动。"
            elif paths:
                result["orphan_dirty_notice"] = "未归属工作区改动：可能包含重启后的人工编辑，不能据此归因于本任务。"
        elif not cancelled and not failed and info.get("post_diff_digest"):
            result["post_diff_digest"] = info["post_diff_digest"]
        # 审计覆盖取消、超时、失败及重启后的孤儿记录，保留原有终态原因。
        hits = []
        if result["head_changed"]:
            hits.append(f"git:head_changed({base}->{head})")
        hits.extend(f"git:new_staged:{p}" for p in result["new_staged"][:10])
        if root is not None and repo and paths:
            secrets_found, truncated = _scan_diff_added_secrets(
                root, base, paths, untracked=info.get("untracked", ()),
            )
            hits.extend(secrets_found)
            if truncated:
                result["diff_secret_scan_truncated"] = True
        result["redline_hits"] = hits
        return result, paths

    def _row_diff(self, row: dict[str, Any], root: Path | None, mode: str, duration: Any = None) -> dict[str, Any]:
        baseline = _baseline_meta(row)
        base = str(row.get("base_head") or "")
        result, paths = self._review_diff(
            root, base.strip() if mode == "cancel" else base, _baseline_fingerprints(baseline),
            mode=mode, scoped=mode == "orphan" and baseline.get("scope_enforced", True),
            timings={"prep_git_ms": baseline.get("prep_git_ms"), "cli_exec_ms": duration},
        )
        if root is not None:
            violations, redlines = _check_scope_and_redlines(root, paths, baseline.get("allowed_write_files"))
            result["scope_violations"] = violations
            result["redline_hits"].extend(redlines)
        result.update(_display_metadata(baseline))
        return result

    @staticmethod
    def _review_log(
        jm: JobManager, tid: str, monitor: AgentStreamMonitor | None = None, truncated: bool = False,
    ) -> tuple[dict[str, Any], str, bool]:
        snapshot = getattr(monitor, "snapshot_review_summary", None)
        if callable(snapshot):
            try:
                data = snapshot()
                if isinstance(data, dict) and data.get("has_data"):
                    tail = str(data.get("log_tail") or "")
                    truncated |= bool(data.get("log_tail_truncated"))
                    summary = data.get("structured_summary")
                    return {
                        "log_tail": tail, "log_tail_truncated": truncated,
                        "structured_summary": dict(summary) if isinstance(summary, dict) else None,
                    }, tail, bool(data.get("agy_zero_exit_timeout"))
            except Exception:
                pass
        try:
            text, _, short = jm.read_log_text(tid, max_bytes=65536)
            truncated |= bool(short or len(text) > REVIEW_BUNDLE_LOG_TAIL_BYTES)
            summary = _extract_structured_summary(text)
            timeout = _detect_agy_zero_exit_timeout(text)
        except Exception:
            text, summary, timeout = "", None, False
        return {"log_tail": text[-REVIEW_BUNDLE_LOG_TAIL_BYTES:], "log_tail_truncated": truncated,
                "structured_summary": summary}, text, timeout

    @staticmethod
    def _review_state(
        meta: dict[str, Any], reason: str, monitor: AgentStreamMonitor | None, zero_timeout: bool,
    ) -> tuple[str, str]:
        job_state = str(meta.get("state") or "failed")
        state = _JOB_STATE_TO_TASK_STATE.get(job_state, "failed")
        raw_exit_code = meta.get("exit_code")
        valid_exit_code = isinstance(raw_exit_code, int) and not isinstance(raw_exit_code, bool)
        unknown_exit_code = False
        if job_state == "completed":
            if not valid_exit_code or bool(meta.get("exit_code_unknown")):
                state = "failed"
                unknown_exit_code = True
            else:
                state = "succeeded" if raw_exit_code == 0 else "failed"
        elif job_state == "failed" and reason in ("exit_code_unknown", "exit_code_unavailable"):
            unknown_exit_code = True
        if reason in ("idle_stall", "cli_timeout", "timeout"):
            return "timed_out", reason.upper()
        if reason in ("repeat_tool_failure", "fatal_cli_error", "output_loop", "cpu_spin", "eof_exit_timeout"):
            return "failed", reason.upper()
        if state == "succeeded" and zero_timeout:
            return "timed_out", "AGY_PRINT_TIMEOUT"
        # A CLI may exit with code 0 or during the fatal-error grace period before a kill is issued.
        if monitor is not None:
            pending = monitor.pending_fatal_reason
            if pending in ("timeout", "fatal_cli_error"):
                return ("timed_out" if pending == "timeout" else "failed"), pending.upper()
        if unknown_exit_code:
            return "failed", ("EXIT_CODE_UNAVAILABLE" if reason == "exit_code_unavailable" else "EXIT_CODE_UNKNOWN")
        return state, ""

    @staticmethod
    def _review_verify(
        bundle: dict[str, Any], data_dir: Path, root: Path, jm: JobManager,
    ) -> tuple[str, str]:
        if bundle.get("error_code") == "REVIEW_UNAVAILABLE":
            return "failed", "REVIEW_UNAVAILABLE"
        redline_hits = bundle["redline_hits"]
        if bundle["scope_violations"] or redline_hits:
            return "scope_violation", "REDLINE_VIOLATION" if redline_hits else "SCOPE_VIOLATION"
        profile = bundle["verify_profile"]
        if profile and getattr(jm, "is_closing", False):
            bundle.update(verify_status="skipped_closing", verify_summary="网关正在关闭，已跳过终态验收")
        elif profile:
            start = time.monotonic()
            result = run_verify_sync(data_dir, root, profile, timeout_s=300, max_output_chars=2000)
            bundle["timings"]["verify_ms"] = _elapsed_ms(start)
            passed = bool(result.get("ok"))
            output = "\n".join(str(result[k]).strip() for k in ("error", "output") if result.get(k))
            bundle.update(
                verify_exit_code=result.get("exit_code"), verify_duration_ms=result.get("duration_ms"),
                verify_passed=passed, verify_status="passed" if passed else "failed", verify_summary=output[:2000],
                verify_summary_truncated=bool(result.get("truncated") or len(output) > 2000),
            )
            if not passed:
                return "verify_failed", "VERIFY_FAILED"
        return "succeeded", ""

    @staticmethod
    def _save_final_text(jm: JobManager, task_id: str) -> dict[str, Any]:
        tid = (task_id or "").strip()
        if not tid or tid == "." or any(part in tid for part in ("/", "\\", "..")):
            return {}
        path = None
        load = getattr(jm, "_load_meta", None)
        if callable(load):
            try:
                _, _, candidate = load(tid)
                if isinstance(candidate, Path) and candidate.is_file():
                    path = candidate
            except Exception:
                pass
        if path is None:
            jobs_dir = getattr(jm, "jobs_dir", None)
            if not isinstance(jobs_dir, Path):
                return {}
            path = jobs_dir / tid / "output.log"
            if not path.is_file():
                return {}
        extracted = _extract_stream_json_final_text(path)
        if not extracted:
            return {}
        try:
            win_platform.atomic_write_text(path.parent / "final_text.md", extracted)
        except OSError:
            return {}
        return {"final_text_path": f"jobs/{tid}/final_text.md", "final_text_chars": len(extracted)}

    def _commit_review(
        self, selected: dict[str, Any], root: Path | None, raw: dict[str, Any], state: str, code: str, *,
        exit_code: int | None = None, finished_at: float | None = None, fallback_root: Path | None = None,
    ) -> bool:
        """One CAS publishes both state and bundle. Only the winner may emit SSE and toast."""
        raw = {**raw, **_display_metadata(_baseline_meta(selected))}
        bundle = _strip_local_paths(raw, root) if root is not None else redact_object(raw)
        encoded = json.dumps(bundle, ensure_ascii=False)
        cancelled_by_user = code == "CANCELLED_BY_USER"
        if cancelled_by_user:
            finished_at = time.time()
        changed = self._finalize_selected(
            selected, state=state, error_code=code, exit_code=exit_code, finished_at=finished_at,
            review_bundle_json=encoded,
        )
        tid = selected["task_id"]
        if cancelled_by_user:
            self._finish_task_scope(tid, finished_at)
        if changed:
            self._emit_terminal_event_and_toast(
                tid, project_root=root or fallback_root or Path("."), fallback_state=state,
                fallback_exit_code=exit_code, fallback_bundle=bundle,
            )
        return changed

    def _finalize_task_review_bundle(
        self,
        *,
        task_id: str,
        job_manager: JobManager,
        data_dir: Path,
        project_root: Path,
        base_head: str,
        verify_profile: str,
        meta: dict[str, Any],
        allowed_write_files: list[str] | None = None,
        pre_dirty_fingerprints: dict[str, str] | None = None,
        zero_exit_timeout_guard: bool = False,
        model: str = "",
        stream_monitor: AgentStreamMonitor | None = None,
        wave_id: str = "",
        started_at: float | None = None,
        prep_timings: dict[str, int] | None = None,
        selected: dict[str, Any] | None = None,
    ) -> None:
        """后台收尾回调：自动对账 Git 变更、越界/红线门禁、按需跑白名单 verify_profile、采尾日志并写入 StateDB。"""
        finished_at = float(meta.get("finished_at") or time.time())
        owns_finalization = False
        try:
            selected = selected or self._load_task(task_id)
            if not selected or selected.get("boot_epoch") != self._boot_epoch:
                return
            owns_finalization = self._enter_lifecycle_finalizing(task_id, selected=selected)
            if not owns_finalization:
                return
            # An immediate callback can win the race against start_job's return.
            # JobManager only reports a positive integer PID after creating a process.
            pid = meta.get("pid")
            duration_ms = meta.get("duration_ms")
            elapsed = max(0, duration_ms) / 1000 if type(duration_ms) is int else 0.0
            started_from_callback = finished_at - elapsed if type(pid) is int and pid > 0 else None
            self._record_task_scope_execution(task_id, started_at=started_from_callback, finished_at=finished_at)
            current = self.get_task_by_request_id(selected["client_request_id"])
            if (
                not current
                or current.get("client_request_id") != selected.get("client_request_id")
                or current.get("boot_epoch") != self._boot_epoch
                or current.get("state") not in ("queued", "running")
            ):
                return
            if not self._matches_snapshot(current, selected):
                selected = dict(current)
                self._update_lifecycle_selected(task_id, selected)

            exit_code = meta.get("exit_code")
            if isinstance(exit_code, bool) or not isinstance(exit_code, int):
                exit_code = None
            reason = str(meta.get("kill_reason") or "").strip().lower()
            detail = str(meta.get("kill_detail") or meta.get("monitor_detail") or "").strip()
            log, text, timeout = self._review_log(job_manager, task_id, stream_monitor, bool(meta.get("log_truncated")))
            state, code = self._review_state(meta, reason, stream_monitor, zero_exit_timeout_guard and timeout)
            bundle, paths = self._review_diff(
                project_root, base_head, pre_dirty_fingerprints, mode="finish", scoped=allowed_write_files is not None,
                timings={"prep_git_ms": 0, **(prep_timings or {}),
                         "cli_exec_ms": int(meta.get("duration_ms") or 0)},
            )
            peers = self._collect_peer_allowed_write_files(
                task_id, project_root=project_root, wave_id=wave_id, started_at=started_at,
                finished_at=finished_at,
            ) if allowed_write_files else []
            violations, redlines = _check_scope_and_redlines(
                project_root, paths, allowed_write_files, peer_allowed_write_files=peers,
            )
            bundle.update(
                log, scope_violations=violations, redline_hits=redlines + bundle["redline_hits"], verify_profile=verify_profile,
                verify_status="skipped", verify_passed=None, verify_summary="", verify_exit_code=None,
                verify_duration_ms=None, verify_summary_truncated=False,
            )
            if self._is_cancel_requested(task_id):
                if meta.get("tree_kill_confirmed") is False:
                    bundle["tree_kill_confirmed"] = False
                    state, code = "failed", "CANCEL_UNCONFIRMED"
                else:
                    state, code = "cancelled", "CANCELLED_BY_USER"
                    bundle["cancelled"] = True
            elif state == "succeeded":
                state, code = self._review_verify(bundle, data_dir, project_root, job_manager)
            bundle.update(self._save_final_text(job_manager, task_id))
            if detail:
                bundle["monitor_detail"] = detail
            # 在提交前通过单一生命周期仲裁点原子收敛“取消受理 vs 终态提交”，杜绝检查与提交之间的窗口竞态
            with self._lifecycle_lock:
                lc_entry = self._task_lifecycle.get(task_id)
                if lc_entry is not None:
                    if str(lc_entry.get("phase") or "") in ("committing", "terminal"):
                        return
                    if lc_entry.get("cancel_requested"):
                        if meta.get("tree_kill_confirmed") is False:
                            bundle["tree_kill_confirmed"] = False
                            state, code = "failed", "CANCEL_UNCONFIRMED"
                        else:
                            state, code = "cancelled", "CANCELLED_BY_USER"
                            bundle["cancelled"] = True
                    lc_entry["phase"] = "committing"
            if state != "succeeded":
                bundle["error_summary"] = build_error_summary(
                    task_state=state, error_code=code, kill_reason=reason, exit_code=exit_code,
                    idle_seconds=meta.get("idle_seconds"), monitor=stream_monitor, log_text=text,
                    verify_summary=bundle["verify_summary"], scope_violations=violations,
                    redline_hits=bundle["redline_hits"], project_root=project_root, monitor_detail=detail,
                )
            if model:
                bundle["model"] = model
            latest_before_commit = self.get_task_by_request_id(selected["client_request_id"])
            if (
                latest_before_commit is not None
                and latest_before_commit.get("boot_epoch") == self._boot_epoch
                and latest_before_commit.get("state") in ("queued", "running")
            ):
                selected = dict(latest_before_commit)
            self._commit_review(
                selected, project_root, bundle, state, code,
                exit_code=exit_code, finished_at=finished_at,
            )
        except Exception as exc:
            try:
                if owns_finalization and selected is not None:
                    self._commit_review(
                        selected, project_root, {"error": f"finalize failed: {str(exc)[:500]}"},
                        "failed", "FINALIZE_ERROR",
                    )
            except Exception:
                pass
        finally:
            if owns_finalization:
                self._finish_task_scope(task_id, finished_at)
                self._mark_lifecycle_terminal(task_id)
                self._notify_task_waiters(task_id)

    @staticmethod
    def _matches_project_scope(
        *,
        row_project_root: str,
        row_project_name: str,
        project_root: Path | None,
        project_name: str,
    ) -> bool:
        """校验任务归属项目：显式传 project_root 时优先比对规范路径，回落比对 project_name。"""
        if project_root is not None:
            if not row_project_root:
                return False
            return os.path.normcase(os.path.realpath(row_project_root)) == os.path.normcase(
                os.path.realpath(project_root)
            )
        clean_name = (project_name or "").strip()
        if clean_name:
            return (row_project_name or "").strip() == clean_name
        return True

    @staticmethod
    def _apply_detail_mode(payload: dict[str, Any], detail: str) -> dict[str, Any]:
        mode = (detail or "full").strip().lower()
        if mode != "compact":
            return payload
        if not payload.get("ok"):
            return payload
        state = str(payload.get("state") or "")
        if state == "idle":
            return payload
        if state not in _TERMINAL_TASK_STATES:
            proj = _project_task_status(
                state=state,
                task_id=str(payload.get("task_id") or ""),
                verify_profile=str(payload.get("verify_profile") or ""),
                review_bundle=payload.get("review_bundle") if isinstance(payload.get("review_bundle"), dict) else None,
                cancel_requested=bool(payload.get("cancel_requested")),
            )
            return {
                "ok": True,
                "task_id": payload.get("task_id") or "",
                "state": state,
                "execution_state": str(payload.get("execution_state") or proj["execution_state"]),
                "verify_state": str(payload.get("verify_state") or proj["verify_state"]),
                "verify_status": str(payload.get("verify_status") or proj["verify_status"]),
                "duration_ms": int(payload.get("duration_ms") or 0),
                "log_bytes_delta": int(payload.get("log_bytes_delta") or 0),
                "health_status": str(payload.get("health_status") or "healthy"),
                "stop_polling": bool(payload.get("stop_polling", proj["stop_polling"])),
                "message": str(payload.get("message") or proj["message"]),
            }
        out = dict(payload)
        bundle = dict(out.get("review_bundle") or {})
        clean_success = (
            state == "succeeded"
            and not bundle.get("scope_violations")
            and not bundle.get("redline_hits")
            and bundle.get("verify_status") != "failed"
            and bundle.get("verify_passed") is not False
        )
        if clean_success:
            bundle.pop("log_tail", None)
            bundle["log_tail_omitted"] = True
            vs = str(bundle.get("verify_summary") or "")
            if len(vs) > _COMPACT_VERIFY_SUMMARY_CHARS:
                bundle["verify_summary"] = vs[:_COMPACT_VERIFY_SUMMARY_CHARS]
                bundle["verify_summary_truncated"] = True
        else:
            # 非成功态完整保留 error_summary，仅按上限收敛尾日志
            lt = str(bundle.get("log_tail") or "")
            if len(lt) > _COMPACT_FAIL_LOG_TAIL_CHARS:
                bundle["log_tail"] = lt[-_COMPACT_FAIL_LOG_TAIL_CHARS:]
                bundle["log_tail_truncated"] = True
        out["review_bundle"] = bundle
        return out

    def _compute_task_progress_metrics(
        self, tid: str, row: dict[str, Any], *, consume: bool = True,
    ) -> tuple[int, str]:
        """计算任务自上次状态查询以来的日志增量字节（log_bytes_delta）与健康状态（health_status）。"""
        state = str(row.get("state") or "unknown")
        cur_bytes = 0
        idle_s = 0.0
        kill_candidate = ""

        ch_key = str(row.get("channel") or "").strip()
        jm = self._channel_job_managers.get(ch_key) or self._default_job_manager
        live = None
        if jm is not None and hasattr(jm, "_lock") and hasattr(jm, "_live"):
            with jm._lock:
                live = jm._live.get(tid)
        if live is not None:
            with live.lock:
                cur_bytes = int(getattr(live, "last_size", 0) or 0)
                idle_s = float(live.meta.get("idle_seconds") or 0.0)
                last_out_mono = float(getattr(live, "last_output_mono", 0.0) or 0.0)
                if idle_s <= 0.0 and last_out_mono > 0.0:
                    idle_s = max(0.0, time.monotonic() - last_out_mono)
                hm = getattr(live, "health_monitor", None)
                if hm is not None and hasattr(hm, "get_kill_candidate"):
                    try:
                        kill_candidate = str(hm.get_kill_candidate() or "")
                    except Exception:
                        kill_candidate = ""
        else:
            log_path = str(row.get("log_path") or "").strip()
            if log_path:
                try:
                    cur_bytes = os.path.getsize(log_path)
                except OSError:
                    cur_bytes = 0

        with self._cache_lock:
            prev_bytes = int(self._status_log_bytes.get(tid, 0))
            delta = max(0, cur_bytes - prev_bytes)
            if consume:
                self._status_log_bytes[tid] = cur_bytes
                self._status_log_bytes.move_to_end(tid)
                while len(self._status_log_bytes) > 200:
                    self._status_log_bytes.popitem(last=False)

        if state in _TERMINAL_TASK_STATES:
            if state == "succeeded":
                health = "completed"
            elif state == "cancelled":
                health = "cancelled"
            else:
                health = "failed"
        elif kill_candidate:
            health = "unhealthy"
        elif idle_s >= 120.0:
            health = "stalled"
        else:
            health = "healthy"
        return delta, health

    def _check_orphan_once(self, row: dict[str, Any]) -> dict[str, Any]:
        """Compare with the dispatch baseline on explicit status reads only, never on startup/list."""
        tid = row["task_id"]
        req_id = row.get("client_request_id")
        if not req_id:
            return row
        db = self._state_db

        def read_selected() -> dict[str, Any] | None:
            current = db.get_agent_task_by_request_id(req_id) if db is not None else self._load_task(tid)
            if (current and current.get("client_request_id") == req_id and current.get("task_id") == tid
                    and current.get("project_root") == row.get("project_root")):
                return current
            return None

        with self._orphan_locks[hash(req_id) % len(self._orphan_locks)]:
            latest = read_selected()
            if not latest or latest.get("state") != "orphaned":
                return latest or row
            if str(latest.get("review_bundle_json") or "").strip() not in ("", "{}"):
                return latest
            path = latest.get("project_root")
            if not path:
                return latest
            root = Path(path)
            bundle = self._row_diff(latest, root, "orphan")
            # task_id can be reused. CAS must address the exact request selected before Git ran.
            encoded = json.dumps(_strip_local_paths(bundle, root), ensure_ascii=False)
            rev = latest["revision"]
            status = (latest.get("baseline_status") if bundle["orphan_dirty_checked"] else None) or "unknown"
            if db is not None:
                changed = db.backfill_orphan_bundle(
                    client_request_id=req_id, expected_rev=rev, bundle_json=encoded, baseline_status=status,
                )
            else:
                with self._mem_lock:
                    current = self._mem_by_task_id.get(tid)
                    changed = bool(current and current.get("client_request_id") == req_id
                                   and current["revision"] == rev
                                   and current.get("state") == "orphaned"
                                   and str(current.get("review_bundle_json") or "").strip() in ("", "{}"))
                    if changed and current is not None:
                        current.update(review_bundle_json=encoded, baseline_status=status,
                                       revision=rev + 1, updated_at=time.time())
            if changed:
                self._invalidate_status_cache(tid)
            return read_selected() or latest

    @staticmethod
    def _status_error(code: str, message: str, **extra: Any) -> dict[str, Any]:
        return {"ok": False, "code": code, "error_code": code, "error": message, "stop_polling": True, **extra}

    def get_task_status(
        self,
        *,
        task_id: str = "",
        project_name: str = "",
        project_root: Path | None = None,
        channel: str = "",
        bypass_cache: bool = False,
        detail: str = "full",
        read_only: bool = False,
    ) -> dict[str, Any]:
        """只读快照不修复孤儿任务、不消费增量；普通查询保留原有回填。"""
        bypass_cache = bypass_cache or read_only
        tid = (task_id or "").strip()
        if not tid:
            recent = self.list_tasks(limit=1, channel=channel or None, project_name=project_name or None, strip_paths=True)
            if not recent:
                idle_proj = _project_task_status(state="idle", task_id="")
                return {"ok": True, "state": "idle", "status": "idle", "task_id": "", **idle_proj}
            tid = str(recent[0].get("task_id") or "")

        now_mono = time.monotonic()
        if (not bypass_cache and self._status_cache_ttl_s > 0
                and not self._pending_terminals and not self._pending_retry_paths):
            with self._cache_lock:
                cached_entry = self._status_cache.get(tid)
            if cached_entry is not None:
                cached_ts, cached_payload, cached_proj_root = cached_entry
                if (now_mono - cached_ts) < self._status_cache_ttl_s:
                    if not self._matches_project_scope(
                        row_project_root=cached_proj_root,
                        row_project_name=str(cached_payload.get("project") or ""),
                        project_root=project_root,
                        project_name=project_name,
                    ):
                        return self._status_error("FORBIDDEN_TASK_SCOPE", f"任务 {tid} 不属于目标项目，拒绝跨项目查询。", task_id=tid)
                    # 缓存快照沿用统一状态投影（非终态仍为 stop_polling=False），仅标记 cached=True 与零增量
                    out = dict(cached_payload, cached=True, log_bytes_delta=0)
                    return self._apply_detail_mode(out, detail)

        with self._cache_lock:
            epoch_before = self._cache_epoch.get(tid, 0)
        row = self._load_task(tid)
        if row is None:
            return self._status_error("TASK_NOT_FOUND", f"未找到任务：{tid}", task_id=tid)

        if not self._matches_project_scope(
            row_project_root=str(row.get("project_root") or ""),
            row_project_name=str(row.get("project_name") or ""),
            project_root=project_root,
            project_name=project_name,
        ):
            return self._status_error("FORBIDDEN_TASK_SCOPE", f"任务 {tid} 不属于目标项目，拒绝跨项目查询。", task_id=tid)

        if not read_only:
            row = self._reconcile_terminal(row) or row
        if (not read_only and row.get("state") == "orphaned"
                and str(row.get("review_bundle_json") or "").strip() in ("", "{}")):
            row = self._check_orphan_once(row)
        cancel_requested = (
            str(row.get("state") or "") not in _TERMINAL_TASK_STATES
            and self._is_cancel_requested(tid)
        )
        payload = self._format_task_row(row, strip_paths=True, cancel_requested=cancel_requested)
        payload["cached"] = False
        log_bytes_delta, health_status = self._compute_task_progress_metrics(tid, row, consume=not read_only)
        payload["log_bytes_delta"] = log_bytes_delta
        payload["health_status"] = health_status
        if cancel_requested:
            payload["cancel_requested"] = True
        if not bypass_cache and payload.get("state") not in _TERMINAL_TASK_STATES and self._status_cache_ttl_s > 0:
            with self._cache_lock:
                if self._cache_epoch.get(tid, 0) == epoch_before:
                    self._status_cache[tid] = (
                        now_mono,
                        dict(payload),
                        str(row.get("project_root") or ""),
                    )
        return self._apply_detail_mode(payload, detail)

    def interrupt_task(
        self,
        *,
        task_id: str = "",
        project_root: Path | None = None,
        channel: str = "",
    ) -> dict[str, Any]:
        """急停运行中的本地 Agent：复用 JobManager.kill_job 强杀整棵进程树（不要求 exec_armed）。"""
        tid = (task_id or "").strip()
        if not tid and project_root is not None:
            tid = get_project_write_running(project_root) or ""
            if not tid:
                # 默认并行模式下不写入 _PROJECT_WRITE_RUNNING，回落查询该项目下 running 状态活跃任务
                norm_target = _normalize_project_key(project_root)
                db = self._state_db
                if db is not None and hasattr(db, "list_agent_tasks"):
                    raw_rows = db.list_agent_tasks(limit=50, include_bundle=False)
                else:
                    with self._mem_lock:
                        raw_rows = list(self._mem_by_task_id.values())
                active_ids = [
                    str(r.get("task_id") or "")
                    for r in raw_rows
                    if str(r.get("state") or "") == "running"
                    and r.get("task_id")
                    and r.get("project_root")
                    and _normalize_project_key(Path(str(r.get("project_root")))) == norm_target
                ]
                if len(active_ids) == 1:
                    tid = active_ids[0]
                elif len(active_ids) > 1:
                    return self._status_error(
                        "MULTIPLE_ACTIVE_TASKS",
                        f"当前项目有 {len(active_ids)} 个并行运行中的本地 Agent 任务，请显式传入 task_id。",
                        active_task_ids=active_ids,
                    )
        if not tid:
            return self._status_error("NO_ACTIVE_TASK", "未指定 task_id，且当前项目没有运行中的本地 Agent 任务。")
        row = self._load_task(tid)
        if row is None:
            return self._status_error("TASK_NOT_FOUND", f"未找到任务：{tid}", task_id=tid)
        if not self._matches_project_scope(
            row_project_root=str(row.get("project_root") or "").strip(), row_project_name="",
            project_root=project_root, project_name="",
        ):
            return self._status_error("FORBIDDEN_TASK_SCOPE", f"任务 {tid} 不属于目标项目，拒绝跨项目中断。", task_id=tid)

        def result(state: str, ok: bool = True, stop_polling: bool | None = None, **extra: Any) -> dict[str, Any]:
            bundle_raw = row.get("review_bundle_json") or "{}"
            try:
                row_bundle = json.loads(bundle_raw) if isinstance(bundle_raw, str) else dict(bundle_raw)
            except (json.JSONDecodeError, TypeError):
                row_bundle = {}
            proj = _project_task_status(
                state=state,
                task_id=tid,
                verify_profile=self._resolve_verify_profile(row, bundle=row_bundle if isinstance(row_bundle, dict) else None),
                review_bundle=row_bundle if isinstance(row_bundle, dict) else None,
                cancel_requested=bool(extra.get("cancel_requested", False)),
            )
            if stop_polling is not None:
                proj["stop_polling"] = stop_polling
            return redact_object({
                "ok": ok, "task_id": tid, "state": state, "status": state, **proj, **extra,
            })

        cur_state = str(row.get("state") or "")
        if cur_state in _TERMINAL_TASK_STATES:
            return result(cur_state, already_finished=True, cancel_requested=False)

        if row.get("boot_epoch") != self._boot_epoch:
            return _dispatch_conflict("TASK_REVISION_CONFLICT")
        norm_channel = (channel or "").strip() or self._default_channel
        task_channel = (str(row.get("channel") or "").strip()) or norm_channel
        jm = self._get_job_manager(task_channel)

        lifecycle_action = "kill"
        terminal_reread_cancel_requested = True
        with self._lifecycle_lock:
            entry = self._task_lifecycle.get(tid)
            if entry is not None:
                phase = str(entry.get("phase") or "")
                if phase in ("committing", "terminal"):
                    lifecycle_action = "terminal_reread"
                    terminal_reread_cancel_requested = bool(entry.get("cancel_requested", False))
                else:
                    entry["cancel_requested"] = True
                    if entry.get("cancel_requested_at") is None:
                        entry["cancel_requested_at"] = time.time()
                    if phase == "queued":
                        entry["phase"] = "cancelling"
                        lifecycle_action = "cancel_queued"
                    elif phase == "starting" and not entry.get("job_registered"):
                        lifecycle_action = "starting_pending"
                    elif phase == "finalizing":
                        lifecycle_action = "finalizing_pending"
                    elif phase == "cancelling":
                        lifecycle_action = "cancelling_wait"

        if lifecycle_action == "starting_pending":
            return result(
                cur_state,
                ok=True,
                stop_polling=False,
                cancel_requested=True,
                message="任务正在启动中，已记录取消请求，待进程登记并确认退出后终止。",
            )

        if lifecycle_action == "finalizing_pending":
            return result(
                cur_state,
                ok=True,
                stop_polling=False,
                cancel_requested=True,
                message="任务正在收尾验证中，已记录取消请求，待收尾完成后确认终止。",
            )

        if lifecycle_action in ("cancelling_wait", "terminal_reread"):
            self._wait_lifecycle_terminal(tid, timeout=1.5)
            reread = self.get_task_by_request_id(row["client_request_id"]) or row
            reread_state = str(reread.get("state") or cur_state)
            cancel_req = terminal_reread_cancel_requested if lifecycle_action == "terminal_reread" else True
            if reread_state in _TERMINAL_TASK_STATES:
                return result(
                    reread_state,
                    ok=True,
                    cancel_requested=cancel_req,
                    already_finished=(reread_state != "cancelled"),
                )
            return result(reread_state, ok=True, stop_polling=False, cancel_requested=cancel_req)

        if lifecycle_action == "cancel_queued":
            latest_row = self.get_task_by_request_id(row["client_request_id"]) or row
            latest_state = str(latest_row.get("state") or "")
            if latest_state in _TERMINAL_TASK_STATES:
                self._finish_task_scope(tid, time.time())
                self._mark_lifecycle_terminal(tid)
                return result(latest_state, already_finished=(latest_state != "cancelled"), cancel_requested=True)
            path = str(latest_row.get("project_root") or "").strip()
            root = Path(path) if path else None
            bundle = self._row_diff(latest_row, root, "cancel")
            bundle.update(
                log_tail="", log_tail_truncated=False, structured_summary=None,
                verify_profile=self._resolve_verify_profile(latest_row),
                verify_status="skipped", verify_passed=None, verify_summary="", cancelled=True,
            )
            if self._commit_review(latest_row, root, bundle, "cancelled", "CANCELLED_BY_USER", fallback_root=project_root):
                self._mark_lifecycle_terminal(tid)
                return result("cancelled", ok=True, cancel_requested=True)
            reread = self.get_task_by_request_id(row["client_request_id"])
            self._mark_lifecycle_terminal(tid)
            state = str((reread or {}).get("state") or "")
            if state not in _TERMINAL_TASK_STATES:
                return _dispatch_conflict("TASK_REVISION_CONFLICT")
            return result(state, already_finished=(state != "cancelled"), cancel_requested=True)

        kill_res = jm.kill_job(tid)
        latest_row = self.get_task_by_request_id(row["client_request_id"])
        latest_state = str((latest_row or {}).get("state") or "")
        if latest_state in _TERMINAL_TASK_STATES:
            self._finish_task_scope(tid, time.time())
            self._mark_lifecycle_terminal(tid)
            return result(
                latest_state,
                already_finished=(latest_state != "cancelled"),
                cancel_requested=True,
                kill_result=kill_res,
            )

        kill_ok = bool(kill_res.get("ok", False))
        tree_confirmed = kill_res.get("tree_kill_confirmed", True) is not False
        queued_not_spawned = cur_state == "queued" and str(kill_res.get("error_code") or "") == "NOT_FOUND"
        kill_confirmed = queued_not_spawned or (kill_ok and tree_confirmed)

        if not kill_confirmed:
            return result(
                latest_state or cur_state,
                ok=kill_ok,
                stop_polling=False,
                cancel_requested=True,
                kill_result=kill_res,
                message="已请求取消，但尚未确认进程退出，暂不提前标记为 cancelled。",
            )

        with self._lifecycle_lock:
            entry = self._task_lifecycle.get(tid)
            phase = str(entry.get("phase") or "") if entry is not None else ""
            # kill_job 可以在 finish hook 进入 finalizing 之前返回。仅无回调的任务允许兜底提交。
            owner_finalizing = bool(entry and entry.get("job_registered")) or phase in (
                "finalizing", "committing", "terminal",
            )
            if entry is not None and not owner_finalizing:
                # 独占提交权，阻断收尾回调并行进入 fallback/committing
                entry["phase"] = "committing"

        if owner_finalizing:
            self._wait_lifecycle_terminal(tid, timeout=1.5)
            reread = self.get_task_by_request_id(row["client_request_id"])
            reread_state = str((reread or {}).get("state") or latest_state or cur_state)
            if reread_state in _TERMINAL_TASK_STATES:
                return result(
                    reread_state,
                    ok=True,
                    already_finished=(reread_state != "cancelled"),
                    cancel_requested=True,
                    kill_result=kill_res,
                )
            return result(
                reread_state,
                ok=True,
                stop_polling=False,
                cancel_requested=True,
                kill_result=kill_res,
            )

        # Assemble before CAS so queued tasks without workers never publish an empty bundle.
        selected = latest_row or row
        path = str(selected.get("project_root") or "").strip()
        root = Path(path) if path else None
        bundle = self._row_diff(selected, root, "cancel", kill_res.get("duration_ms"))
        log, _, _ = self._review_log(jm, tid)
        bundle.update(
            log, verify_profile=self._resolve_verify_profile(selected),
            verify_status="skipped", verify_passed=None, verify_summary="", cancelled=True,
        )
        if self._commit_review(selected, root, bundle, "cancelled", "CANCELLED_BY_USER", fallback_root=project_root):
            self._mark_lifecycle_terminal(tid)
            return result("cancelled", ok=True, cancel_requested=True, kill_result=kill_res)
        reread = self.get_task_by_request_id(row["client_request_id"])
        self._mark_lifecycle_terminal(tid)
        state = str((reread or {}).get("state") or "")
        if state not in _TERMINAL_TASK_STATES:
            return _dispatch_conflict("TASK_REVISION_CONFLICT")
        return result(state, already_finished=state != "cancelled", cancel_requested=True, kill_result=kill_res)

    def _log_owner(self, tid: str, channel: str | None) -> tuple[dict[str, Any] | None, str]:
        row = self._load_task(tid)
        if row is None:
            return None, ""
        requested = (channel or "").strip()
        actual = str(row.get("channel") or "").strip()
        if requested and actual and actual != requested:
            return None, ""
        return row, actual or requested or self._default_channel

    def read_task_log(
        self,
        task_id: str,
        *,
        max_bytes: int = 256 * 1024,
        channel: str | None = None,
        offset: int | None = None,
    ) -> dict[str, Any]:
        """供本机 /admin 读取脱敏纯文本尾日志（最大 256KB）或按 offset 增量读取。"""
        tid = (task_id or "").strip()
        row, owner = self._log_owner(tid, channel)
        if row is None:
            return {"ok": False, "code": "TASK_NOT_FOUND", "error": f"未找到任务：{tid}"}
        jm = self._get_job_manager(owner)
        cap = max(1024, min(int(max_bytes), 5 * 1024 * 1024))
        state = str(row.get("state") or "unknown")

        skip_prompt = offset is not None and int(offset) > 0
        prompt_text = ""
        prompt_chars = 0
        prompt_truncated = False
        if not skip_prompt:
            prompt_path = jm.jobs_dir / tid / "prompt.md"
            if prompt_path.is_file():
                try:
                    prompt_max_bytes = 65536
                    st_size = prompt_path.stat().st_size
                    with open(prompt_path, "rb") as pf:
                        raw_head = pf.read(prompt_max_bytes + 4)
                    valid_head, _used = trim_utf8_boundary(raw_head[:prompt_max_bytes])
                    raw_prompt = valid_head.decode("utf-8", errors="replace")
                    if st_size > prompt_max_bytes or len(raw_prompt) > 65536:
                        raw_prompt = raw_prompt[:65536]
                        prompt_truncated = True
                    prompt_chars = len(raw_prompt)
                    prompt_text = redact_secrets(raw_prompt)
                except OSError:
                    pass
        result = {"ok": True, "task_id": tid, "state": state}
        if not skip_prompt:
            result.update(prompt=prompt_text, prompt_chars=prompt_chars, prompt_truncated=prompt_truncated)

        log_path = jm.jobs_dir / tid / "output.log"
        terminal = state in _TERMINAL_TASK_STATES
        if offset is not None:
            req_offset = max(0, int(offset))
            total_bytes = log_path.stat().st_size if log_path.is_file() else 0
            reset = req_offset > total_bytes
            actual_offset = 0 if reset else req_offset
            inc_text = ""
            next_offset = actual_offset
            if log_path.is_file() and total_bytes > actual_offset:
                try:
                    inc_text, aligned_start, next_offset, total_bytes = read_redacted_log_slice(
                        log_path,
                        actual_offset,
                        cap,
                        total_bytes=total_bytes,
                        align_utf8=True,
                        terminal=terminal,
                    )
                    actual_offset = aligned_start
                except OSError:
                    inc_text = ""
                    next_offset = actual_offset
            eof = terminal and next_offset >= total_bytes
            return dict(result, truncated=next_offset < total_bytes, offset=actual_offset, start_offset=actual_offset,
                        next_offset=next_offset, total_bytes=total_bytes, eof=eof, reset=reset, log=inc_text)

        # 后台审查的头尾摘要不能用于前端分页：游标必须对应一段连续原始字节。
        try:
            total_bytes = log_path.stat().st_size if log_path.is_file() else 0
            start = max(0, total_bytes - cap)
            text, start_offset, stop, total_bytes = read_redacted_log_slice(
                log_path, start, cap, total_bytes=total_bytes, align_utf8=True, terminal=terminal,
            )
            # 短值脱敏后占位符可能膨胀；保留字符预算，不从展示文本反推偏移。
            if len(text) > cap:
                lo, hi = start_offset + 1, stop
                text, start_offset = "", stop
                while lo <= hi:
                    mid = (lo + hi) // 2
                    candidate, first, _, _ = read_redacted_log_slice(
                        log_path, mid, stop - mid, total_bytes=total_bytes, align_utf8=True,
                        terminal=terminal,
                    )
                    if len(candidate) <= cap:
                        text, start_offset = candidate, first
                        hi = mid - 1
                    else:
                        lo = mid + 1
        except OSError:
            return {"ok": False, "code": "LOG_READ_FAILED", "error": "任务日志读取失败"}
        return dict(result, truncated=start_offset > 0 or stop < total_bytes, start_offset=start_offset,
                    next_offset=stop, total_bytes=total_bytes,
                    eof=terminal and stop >= total_bytes, log=text)

    def get_task_workflow(
        self,
        task_id: str,
        *,
        channel: str | None = None,
    ) -> dict[str, Any]:
        """完整解析任务 output.log 事件流，返回结构化工作流步骤、实时活动状态与 Usage & Speed 指标。

        内置基于 (log_size, mtime_ns, state) 的内存缓存，避免高频轮询重复解析大日志。
        """
        tid = (task_id or "").strip()
        row, eff_channel = self._log_owner(tid, channel)
        if row is None:
            return {"ok": False, "code": "TASK_NOT_FOUND", "error": f"未找到任务：{tid}"}
        state = str(row.get("state") or "unknown")
        jm = self._get_job_manager(eff_channel)
        log_path = jm.jobs_dir / tid / "output.log"
        log_path_str = str(log_path)
        log_size = mtime_ns = inode = 0
        if log_path.is_file():
            try:
                st = log_path.stat()
                log_size, mtime_ns, inode = int(st.st_size), int(st.st_mtime_ns), int(getattr(st, "st_ino", 0) or 0)
            except OSError:
                pass

        is_terminal = state in _TERMINAL_TASK_STATES

        # 从 review_bundle 提取 model 兜底与任务标题
        bundle_model = ""
        try:
            rb = json.loads(str(row.get("review_bundle_json") or "{}"))
            if isinstance(rb, dict):
                bundle_model = str(rb.get("model") or "").strip()
        except Exception:
            pass
        preset_name = str(row.get("preset") or "").strip()
        project_name = str(row.get("project_name") or "").strip()
        title_str = str(row.get("title") or "").strip()
        if not title_str:
            title_str = f"{preset_name or 'agent'} · {project_name or tid}"
        created_at = _to_nonneg_float(row.get("created_at"))
        finished_at = _to_nonneg_float(row.get("finished_at"))

        with self._workflow_cache_lock:
            cp = self._workflow_cache.get(tid)
            if cp is not None:
                self._workflow_cache.move_to_end(tid)

        def advance(checkpoint: _WorkflowCheckpoint, *, initial: bool) -> dict[str, Any]:
            # Cold scans and resumed reads use the same chunking, terminal flush and projection.
            parser = checkpoint.parser
            if log_path.is_file() and log_size > checkpoint.byte_offset:
                try:
                    with open(log_path, "rb") as lf:
                        if not initial:
                            lf.seek(checkpoint.byte_offset)
                        while chunk := lf.read(_WORKFLOW_READ_CHUNK_BYTES):
                            parser.feed_bytes(chunk)
                            checkpoint.byte_offset += len(chunk)
                except OSError:
                    if initial:
                        checkpoint.byte_offset = 0
            if is_terminal and parser.has_partial_bytes():
                parser.flush_partial()
                checkpoint.flushed_partial = True
            checkpoint.mtime_ns = mtime_ns
            checkpoint.state = state
            checkpoint.snapshot = parser.build_workflow(
                task_id=tid, preset=preset_name, state=state, project=project_name, channel=eff_channel,
                title=title_str, default_model=bundle_model, created_at=created_at, finished_at=finished_at,
            )
            return checkpoint.snapshot

        if cp is not None:
            with cp.lock:
                same_file = cp.path == log_path_str and cp.inode == inode
                if (same_file and cp.byte_offset == log_size and cp.mtime_ns == mtime_ns and cp.state == state
                        and (not is_terminal or cp.flushed_partial or not cp.parser.has_partial_bytes())):
                    snap = json.loads(json.dumps(cp.snapshot, ensure_ascii=False))
                    if not is_terminal and created_at is not None and created_at > 0:
                        snap["metrics"]["duration_s"] = round(max(0.0, time.time() - created_at), 2)
                    return snap
                if same_file and (log_size == cp.byte_offset or (log_size > cp.byte_offset and not cp.flushed_partial)):
                    return json.loads(json.dumps(advance(cp, initial=False), ensure_ascii=False))

        new_cp = _WorkflowCheckpoint(
            path=log_path_str, inode=inode, mtime_ns=mtime_ns, byte_offset=0, state=state,
            parser=_WorkflowLogParser(default_model=bundle_model), snapshot={}, flushed_partial=False,
        )
        workflow = advance(new_cp, initial=True)
        with self._workflow_cache_lock:
            self._workflow_cache[tid] = new_cp
            self._workflow_cache.move_to_end(tid)
            while len(self._workflow_cache) > _WORKFLOW_CACHE_MAX_ITEMS:
                self._workflow_cache.popitem(last=False)
        return json.loads(json.dumps(workflow, ensure_ascii=False))
