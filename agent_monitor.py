# === FILE: agent_monitor.py ===
"""纯逻辑流式异常观察器与结构化错误摘要构造器（纯标准库，零 WMI/psutil 依赖）。

设计原则：
1. 防误杀正常长任务：按 stream-json 实时阶段分级静默看门狗
   - startup（未收到任何有效字节/未收 init）：默认 120s
   - active_tool / thinking / subagent / 非 stream-json CLI（工具运行中、模型深度思考或子代理执行中）：默认 900s（15 分钟）
   - between_steps（stream-json 步骤已 DONE 且无活跃子代理）：默认 300s
2. 防误杀正常 TDD 循环：仅在 tool 结束帧统计失败签名，排除只读查看类工具普通文本命中，
   中间出现成功步骤清零连续计数，中间出现代码写入成功则彻底重置连续计数与滑动窗口。
3. 致命 CLI 错误宽限期：命中高置信度不可恢复错误后挂起并给予 3s 宽限期刷完尾帧。
4. 结构化错误摘要：零 DDL 迁移，严格脱敏、路径剥离、体积 <= 1.8KB。
"""
from __future__ import annotations

import codecs
import json
import os
import re
import threading
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any

from redact import redact_object, redact_secrets

ERROR_SUMMARY_MAX_BYTES = 1843  # <= 1.8KB
REVIEW_BUNDLE_LOG_TAIL_BYTES = 4096
_STRUCTURED_SUMMARY_KEYS = frozenset({"round", "ok", "exit_code"})
_AGY_ERR_LINE_RE = re.compile(r"^AGY_ERROR:\s*.*(?:DEADLINE_EXCEEDED|print_timeout)")
_AGY_TIMEOUT_TAIL_CHARS = 16384

# 只读查看类工具：普通文本输出中出现 error/fail 字样不视为工具失败
_READONLY_TOOLS = frozenset({
    "read_file", "read_files", "view_file", "view_file_outline", "view_code_item",
    "grep_search", "list_dir", "find_by_name", "list_files", "search_files", "outline_file",
})

# 代码写入类工具：一旦成功执行即视为有效进展，清零连续计数与失败窗口，防误杀正常 TDD 循环
_CODE_WRITE_TOOLS = frozenset({
    "edit_file", "batch_edit", "write_file", "write_to_file", "replace_file_content",
    "multi_replace_file_content", "mcp_agy-fast_fast_apply_edits",
})

# 通用工具失败检测正则（命令/执行类工具）
_TOOL_ERROR_RE = re.compile(
    r"(?:"
    r"Command exited with code\s+[1-9]\d*"
    r"|Traceback \(most recent call last\):"
    r"|^\s*(?:ERROR|FAIL|FATAL|AGY_ERROR):"
    r'|"(?:ok|success)"\s*:\s*false'
    r'|"(?:is_error|error)"\s*:\s*true'
    r")",
    re.IGNORECASE | re.MULTILINE,
)

# 只读工具仅在明确结构化错误或行首错误标记时才算失败
_READONLY_STRICT_ERROR_RE = re.compile(
    r'(?:"(?:ok|success)"\s*:\s*false|"(?:is_error|error)"\s*:\s*true|^\s*(?:ERROR|Error):)',
    re.MULTILINE,
)

# 非 JSON 裸行中的高置信度不可恢复 CLI 错误
_FATAL_RAW_LINE_RE = re.compile(
    r"(?:"
    r"^AGY_ERROR:"
    r"|\bAuthenticationError\b"
    r"|\bPERMISSION_DENIED\b"
    r"|\bUNAUTHENTICATED\b"
    r"|\bMODEL_NOT_FOUND\b"
    r"|\bInvalidArgumentError\b"
    r"|unknown flag:"
    r"|\b401 Unauthorized\b"
    r"|\b403 Forbidden\b"
    r")",
    re.IGNORECASE,
)

# 普通测试/访问日志行（如 httpx/uvicorn/pytest/logging 输出），严禁误判为 CLI 致命错误
_BENIGN_LOG_LINE_RE = re.compile(
    r"(?:"
    r"\bHTTP/\d(?:\.\d)?\b"
    r"|\bHTTP Request:"
    r"|^\s*(?:\[\s*)?(?:INFO|DEBUG|WARNING|WARN)\b"
    r"|\b(?:INFO|DEBUG|WARNING|WARN)\s*[:|\]]"
    r")",
    re.IGNORECASE,
)

_AGY_TIMEOUT_TEXT_RE = re.compile(
    r"(?:print_timeout|deadline_exceeded|timed?\s*out)",
    re.IGNORECASE,
)

_TIMEOUT_FINISHED_REASONS = frozenset({
    "print_timeout",
    "deadline_exceeded",
    "timeout",
    "idle_timeout",
})

_ABS_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|]+")
_ABS_POSIX_PATH_RE = re.compile(r"(?:(?<=^)|(?<=[\s(\"'=:,]))/(?:Users|home|var|tmp|opt|etc)/[^\s\"'<>|]+")
_NORM_HEX_RE = re.compile(r"0x[0-9a-fA-F]+")
_NORM_LINE_NUM_RE = re.compile(r"(?:line\s+\d+|:\d+(?::\d+)?)")
_NORM_WS_RE = re.compile(r"\s+")

_PARAM_TARGET_KEYS = (
    "CommandLine", "command", "AbsolutePath", "TargetFile", "FilePath", "path",
    "rel_path", "Query", "pattern", "SearchPath", "DirectoryPath",
)


def _strip_paths_text(text: str, project_root: Path | None = None) -> str:
    """剥离本机绝对路径与敏感信息，保留可读相对路径。"""
    s = str(text or "")
    if not s:
        return ""
    if project_root is not None:
        try:
            root_str = str(Path(os.path.realpath(project_root)))
        except OSError:
            root_str = str(project_root)
        if root_str:
            variants = {
                root_str,
                root_str.replace("\\", "/"),
                root_str.replace("/", "\\"),
            }
            for v in variants:
                if v and len(v) >= 3:
                    s = re.sub(re.escape(v) + r"[\\/]+", "", s, flags=re.IGNORECASE)
                    s = re.sub(re.escape(v), "<project>", s, flags=re.IGNORECASE)
    try:
        home_str = str(Path.home())
        if home_str and len(home_str) >= 3:
            for v in {home_str, home_str.replace("\\", "/"), home_str.replace("/", "\\")}:
                s = re.sub(re.escape(v), "<home>", s, flags=re.IGNORECASE)
    except Exception:
        pass
    s = _ABS_WIN_PATH_RE.sub("<path>", s)
    s = _ABS_POSIX_PATH_RE.sub("<path>", s)
    return redact_secrets(s)


def _extract_param_summary(params: Any, *, max_len: int = 160) -> str:
    if not isinstance(params, dict):
        return ""
    for k in _PARAM_TARGET_KEYS:
        val = params.get(k)
        if isinstance(val, str) and val.strip():
            cleaned = _NORM_WS_RE.sub(" ", val.strip())
            return cleaned[:max_len]
    try:
        raw = json.dumps(params, ensure_ascii=False)
        return raw[:max_len]
    except Exception:
        return ""


def _normalize_signature_piece(text: str, *, max_len: int = 120) -> str:
    s = _strip_paths_text(text)
    s = _NORM_HEX_RE.sub("0xHEX", s)
    s = _NORM_LINE_NUM_RE.sub(":N", s)
    s = _NORM_WS_RE.sub(" ", s).strip().lower()
    return s[:max_len]


def _extract_err_head(output: str, fallback: str = "") -> str:
    text = str(output or "").strip()
    if not text:
        return str(fallback or "")[:120]
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in lines:
        if _TOOL_ERROR_RE.search(ln) or "error" in ln.lower() or "fail" in ln.lower():
            return ln[:160]
    return lines[0][:160] if lines else str(fallback or "")[:120]


def detect_agy_zero_exit_timeout(raw_log_text: str) -> bool:
    """检测 agy 内部超时但 exit_code==0 的假成功信号（末行 JSON + 尾 10 行行首锚定，防 diff 误杀）。"""
    if not raw_log_text:
        return False
    tail = raw_log_text
    if len(tail) > _AGY_TIMEOUT_TAIL_CHARS:
        tail = tail[-_AGY_TIMEOUT_TAIL_CHARS:]
        nl = tail.find("\n")
        if nl != -1:
            tail = tail[nl + 1 :]
    non_empty = [ln.strip() for ln in tail.splitlines() if ln.strip()]
    if not non_empty:
        return False
    # 一级强判定：最后 3 个非空行存在顶层 JSON 且 status=="ERROR" & finished_reason=="print_timeout"
    for line in reversed(non_empty[-3:]):
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
            except (json.JSONDecodeError, TypeError, ValueError):
                obj = None
            if isinstance(obj, dict):
                res = obj.get("result") if isinstance(obj.get("result"), dict) else obj
                st = str(res.get("status") or obj.get("status") or "").strip().upper()
                fr = str(res.get("finished_reason") or obj.get("finished_reason") or "").strip().lower()
                if st in ("ERROR", "FAILED", "TIMEOUT") and fr in (
                    "print_timeout", "deadline_exceeded", "timeout", "idle_timeout",
                ):
                    return True
                if fr in ("print_timeout", "deadline_exceeded", "idle_timeout"):
                    return True
    # 二级锚定判定：仅在最后 10 个非空行做行首锚定匹配，天然排除 diff 前缀(+/-)与缩进代码
    for line in reversed(non_empty[-10:]):
        if _AGY_ERR_LINE_RE.match(line):
            return True
    return False


class AgentStreamMonitor:
    """单作业流式异常观察器（线程安全，供 JobManager 管道线程与 watchdog 共享）。"""

    def __init__(
        self,
        *,
        startup_idle_s: float = 120.0,
        active_idle_s: float = 900.0,
        between_steps_idle_s: float = 300.0,
        fatal_grace_s: float = 3.0,
        repeat_fail_consecutive: int = 4,
        repeat_fail_window: int = 8,
        repeat_fail_window_total: int = 6,
        repeat_fail_window_same: int = 4,
        raw_fatal_consecutive: int = 2,
        start_mono: float | None = None,
        review_tail_bytes: int = REVIEW_BUNDLE_LOG_TAIL_BYTES,
    ) -> None:
        self._lock = threading.Lock()
        self._startup_idle_s = max(0.05, float(startup_idle_s))
        self._active_idle_s = max(0.05, float(active_idle_s))
        self._between_steps_idle_s = max(0.05, float(between_steps_idle_s))
        self._fatal_grace_s = max(0.0, float(fatal_grace_s))
        self._repeat_fail_consecutive = max(2, int(repeat_fail_consecutive))
        self._repeat_fail_window = max(2, int(repeat_fail_window))
        self._repeat_fail_window_total = max(2, int(repeat_fail_window_total))
        self._repeat_fail_window_same = max(2, int(repeat_fail_window_same))
        self._raw_fatal_consecutive = max(1, int(raw_fatal_consecutive))

        now = time.monotonic() if start_mono is None else float(start_mono)
        self._last_output_mono: float = now
        self._phase: str = "startup"
        self._is_stream_json: bool = False
        self._line_buf: str = ""
        self._discarding_oversize_line: bool = False
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

        # 终态/触发原因
        self._fail_fast_reason: str | None = None
        self._fail_fast_detail: str = ""
        self._idle_seconds_at_trigger: float = 0.0

        # 致命错误宽限期状态
        self._pending_fatal_since: float | None = None
        self._pending_fatal_reason: str | None = None
        self._pending_fatal_headline: str = ""
        self._raw_fatal_streak: int = 0

        # 重复失败检测状态
        self._counted_tool_steps: set[str] = set()
        self._last_fail_sig: tuple[str, str, str] | None = None
        self._consecutive_same_fail: int = 0
        self._recent_outcomes: deque[tuple[str, str, str] | None] = deque(
            maxlen=self._repeat_fail_window
        )

        # 上下文摘录（用于 build_error_summary）
        self._steps_order: list[str] = []
        self._steps_by_key: dict[str, dict[str, Any]] = {}
        self._active_tools: set[str] = set()
        self._active_subagents: dict[str, dict[str, Any]] = {}
        self._failed_command: str = ""
        self._stderr_lines: deque[str] = deque(maxlen=40)

        # 终态审查包单遍采集缓冲（复用同一增量 UTF-8 解码与 self._lock，零二次解码/读盘）
        self._review_tail_bytes: int = max(256, int(review_tail_bytes))
        self._review_tail: str = ""
        self._review_tail_truncated = False
        self._review_last_nonempty: deque[str] = deque(maxlen=12)
        self._review_structured_summary: dict[str, Any] | None = None
        self._review_has_data: bool = False

    @property
    def phase(self) -> str:
        with self._lock:
            return self._phase

    @property
    def fail_fast_reason(self) -> str | None:
        with self._lock:
            return self._fail_fast_reason

    @property
    def pending_fatal_reason(self) -> str | None:
        with self._lock:
            return self._pending_fatal_reason

    def touch(self, now_mono: float | None = None) -> None:
        """日志达到截断上限后仍持续排空管道时刷新最后输出时间戳，防止误判静默并清除瞬态 idle_stall。"""
        ts = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            if ts > self._last_output_mono:
                self._last_output_mono = ts
            if self._fail_fast_reason == "idle_stall":
                self._fail_fast_reason = None
                self._fail_fast_detail = ""
                self._idle_seconds_at_trigger = 0.0

    def _feed_decoded_locked(self, text: str, ts: float, *, final=False) -> None:
        """拆行前保留原始尾部；超长残片必须 drain 到下一个换行，不做错误探测。"""
        self._review_tail += text.replace("\r\n", "\n")
        if len(self._review_tail) > self._review_tail_bytes * (1 if final else 2):
            self._review_tail_truncated = True
            self._review_tail = self._review_tail[-self._review_tail_bytes:]
        if self._discarding_oversize_line:
            _, sep, text = text.partition("\n")
            self._discarding_oversize_line = not sep
        if not text:
            return
        parts = (self._line_buf + text).split("\n")
        self._line_buf = parts.pop()
        for line in parts:
            if len(line) <= 32768:
                self._process_line_locked(line.strip(), ts)
            elif not final:
                self._drop_oversize_locked()
        if len(self._line_buf) > 32768:
            self._line_buf = ""
            if not final:
                self._discarding_oversize_line = True
                self._drop_oversize_locked()

    def _drop_oversize_locked(self):
        self._raw_fatal_streak = 0
        if not self._is_stream_json and self._phase == "startup":
            self._phase = "between_steps"

    def _pending_failure_locked(self, ts):
        if self._fail_fast_reason is None and self._pending_fatal_since is not None:
            if ts - self._pending_fatal_since >= self._fatal_grace_s:
                self._fail_fast_reason = self._pending_fatal_reason or "fatal_cli_error"
                self._fail_fast_detail = self._pending_fatal_headline
        return self._fail_fast_reason

    def feed_bytes(self, data: bytes, now_mono: float | None = None) -> str | None:
        """喂入新读到的管道字节，更新阶段与异常检测，若需立即熔断则返回原因字符串。"""
        if not data:
            return None
        ts = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            self._review_has_data = True
            text = self._decoder.decode(data, final=False)
            if ts > self._last_output_mono:
                self._last_output_mono = ts
            # 非自动熔断场景下若后续恢复输出，自动清除瞬态 idle_stall 记录，避免污染正常退出结果
            if self._fail_fast_reason == "idle_stall":
                self._fail_fast_reason = None
                self._fail_fast_detail = ""
                self._idle_seconds_at_trigger = 0.0
            self._feed_decoded_locked(text, ts)
            return self._pending_failure_locked(ts)

    def flush(self, now_mono: float | None = None) -> str | None:
        """管道 EOF 时冲刷增量解码器残余与半行缓冲。"""
        ts = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            self._feed_decoded_locked(self._decoder.decode(b"", final=True), ts, final=True)
            if not self._discarding_oversize_line and self._line_buf.strip() and len(self._line_buf) <= 32768:
                self._process_line_locked(self._line_buf.strip(), ts)
            self._line_buf = ""
            self._discarding_oversize_line = False
            return self._fail_fast_reason

    def check_idle(self, now_mono: float, last_output_mono: float | None = None) -> str | None:
        """Watchdog 周期调用：检查致命错误宽限期到期或分级静默超时。"""
        ts = float(now_mono)
        with self._lock:
            # 致命错误宽限期优先于静默看门狗。
            if self._fail_fast_reason is not None or self._pending_fatal_since is not None:
                return self._pending_failure_locked(ts)

            # 2. 状态感知分级静默看门狗
            ref_mono = self._last_output_mono
            if last_output_mono is not None and float(last_output_mono) > ref_mono:
                ref_mono = float(last_output_mono)
            idle = max(0.0, ts - ref_mono)

            if self._phase == "startup":
                threshold = self._startup_idle_s
            elif (
                not self._is_stream_json
                or self._phase in ("active_tool", "thinking", "subagent")
                or bool(self._active_tools)
                or bool(self._active_subagents)
            ):
                threshold = self._active_idle_s
            else:
                threshold = self._between_steps_idle_s

            if idle >= threshold:
                self._idle_seconds_at_trigger = round(idle, 1)
                self._fail_fast_reason = "idle_stall"
                self._fail_fast_detail = (
                    f"任务在 {self._phase} 阶段静默 {self._idle_seconds_at_trigger:.0f}s "
                    f"（超过阈值 {int(threshold)}s），已触发看门狗静默告警"
                )
                return "idle_stall"
            return None

    def _upsert_step_locked(self, key: str, item: dict[str, Any]) -> None:
        if key not in self._steps_by_key:
            self._steps_order.append(key)
            self._steps_by_key[key] = dict(item)
            if len(self._steps_order) > 12:
                old_key = self._steps_order.pop(0)
                self._steps_by_key.pop(old_key, None)
        else:
            self._steps_by_key[key].update(item)

    def _refresh_phase_locked(self) -> None:
        """按 _active_tools -> _active_subagents -> between_steps 优先级收口当前阶段。"""
        if self._active_tools:
            self._phase = "active_tool"
        elif self._active_subagents:
            self._phase = "subagent"
        else:
            self._phase = "between_steps"

    def _record_pending_fatal_locked(self, reason: str, headline: str, ts: float) -> None:
        if self._pending_fatal_since is None:
            self._pending_fatal_since = ts
            self._pending_fatal_reason = reason
            self._pending_fatal_headline = headline[:200]
        elif reason == "timeout":
            self._pending_fatal_reason = "timeout"
            self._pending_fatal_headline = headline[:200]

    def _process_line_locked(self, line: str, ts: float) -> None:
        if not line:
            return
        self._review_last_nonempty.append(line)
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
            except (json.JSONDecodeError, TypeError, ValueError):
                obj = None
            if isinstance(obj, dict):
                if _STRUCTURED_SUMMARY_KEYS.issubset(obj.keys()):
                    self._review_structured_summary = obj
                # 任何合法 JSON 对象帧均不穿透至非 JSON 裸行正则，避免 Codex/Claude/Qodercli
                # 正常流式 JSON 帧文本中的 403/401/AuthenticationError 等字样误触 fatal_cli_error
                if (
                    "event" in obj
                    or "status" in obj
                    or "step_update" in obj
                    or obj.get("is_error") is True
                    or str(obj.get("type") or "").strip().lower() == "result"
                ):
                    self._process_json_event_locked(obj, ts)
                elif not self._is_stream_json and self._phase == "startup":
                    self._phase = "between_steps"
                self._raw_fatal_streak = 0
                return

        # 非 JSON 裸行：只要收到非空输出，非 stream-json CLI 离开 startup（静默阈值采用 active_idle_s 防长思考误杀）
        if not self._is_stream_json and self._phase == "startup":
            self._phase = "between_steps"
        self._stderr_lines.append(line[:400])
        if line.upper().startswith("AGY_ERROR:"):
            self._raw_fatal_streak = 0
            reason = "timeout" if _AGY_TIMEOUT_TEXT_RE.search(line) else "fatal_cli_error"
            self._record_pending_fatal_locked(reason, line, ts)
            return

        if _FATAL_RAW_LINE_RE.search(line) and not _BENIGN_LOG_LINE_RE.search(line):
            self._raw_fatal_streak += 1
            if self._raw_fatal_streak >= self._raw_fatal_consecutive:
                reason = "timeout" if _AGY_TIMEOUT_TEXT_RE.search(line) else "fatal_cli_error"
                self._record_pending_fatal_locked(reason, line, ts)
        else:
            self._raw_fatal_streak = 0

    def _record_step_locked(self, key, index, kind, title, state, meta=""):
        self._upsert_step_locked(key, {
            "step_index": index, "kind": kind, "title": title, "state": state, "meta": meta,
        })

    def _process_json_event_locked(self, obj: dict[str, Any], ts: float) -> None:
        ev = str(obj.get("event") or "").strip().lower()
        if ev == "init":
            self._is_stream_json = True
            self._phase = "between_steps"
            info = obj.get("init") if isinstance(obj.get("init"), dict) else {}
            model = str(info.get("model") or "默认模型")
            self._record_step_locked("init", 0, "init", f"会话初始化 · {model}", "DONE", str(info.get("permission_mode") or ""))
            return

        if ev == "step_update" and isinstance(obj.get("step_update"), dict):
            self._is_stream_json = True
            su = obj["step_update"]
            stype = str(su.get("step_type") or "").strip().lower()
            st_state = str(su.get("state") or "ACTIVE").strip().upper()
            raw_idx = su.get("step_index")
            step_idx = raw_idx if raw_idx is not None else len(self._steps_order)
            step_key = f"step_{step_idx}"
            terminal = st_state in ("DONE", "ERROR", "COMPLETED", "FAILED")
            if stype in ("user_input", "system_message"):
                return

            if stype == "tool":
                ti = su.get("tool_info") if isinstance(su.get("tool_info"), dict) else {}
                tool_name = str(su.get("tool_name") or ti.get("name") or "tool").strip()
                params = ti.get("parameters")
                param_summary = _extract_param_summary(params, max_len=160)
                output = str(ti.get("output") or "")
                self._record_step_locked(step_key, step_idx, "tool", f"工具调用 · {tool_name}", st_state, param_summary[:120])
                if terminal:
                    self._active_tools.discard(step_key)
                    self._refresh_phase_locked()
                    if step_key not in self._counted_tool_steps:
                        self._counted_tool_steps.add(step_key)
                        self._evaluate_tool_completion_locked(
                            tool_name=tool_name, state=st_state, params=params,
                            param_summary=param_summary, tool_info=ti, output=output,
                        )
                else:
                    self._active_tools.add(step_key)
                    self._phase = "active_tool"
                return

            if stype == "subagent":
                if ts > self._last_output_mono:
                    self._last_output_mono = ts
                si = su.get("subagent_info") if isinstance(su.get("subagent_info"), dict) else {}
                raw_subs = si.get("subagents") if isinstance(si.get("subagents"), list) else []
                sub_count = len(raw_subs)
                running_subs = 0
                for sub in raw_subs:
                    if isinstance(sub, dict):
                        sub_st = str(sub.get("state") or sub.get("status") or "ACTIVE").strip().upper()
                        if sub_st not in ("DONE", "ERROR", "COMPLETED", "FAILED", "CANCELLED"):
                            running_subs += 1
                sub_meta = f"共 {sub_count} 个子代理" if sub_count else ""
                if running_subs:
                    sub_meta = f"{running_subs}/{sub_count} 子代理运行中"
                title = f"子代理协作 ({sub_count})" if sub_count else "子代理协作"
                self._record_step_locked(step_key, step_idx, "subagent", title, st_state, sub_meta)
                if terminal and running_subs == 0:
                    self._active_subagents.pop(step_key, None)
                    self._refresh_phase_locked()
                else:
                    self._active_subagents[step_key] = {
                        "step_index": step_idx, "state": st_state, "count": sub_count,
                        "running": running_subs, "updated_mono": ts,
                    }
                    self._phase = "active_tool" if self._active_tools else "subagent"
                return

            if stype in ("agent_response", "thinking"):
                title = "Agent 回复" if su.get("text_delta") else "Agent 思考与规划"
                self._record_step_locked(step_key, step_idx, "agent", title, st_state)
                if terminal:
                    self._refresh_phase_locked()
                else:
                    self._phase = "thinking"
                return

        _terminal_status_enum = ("SUCCESS", "ERROR", "FAILED", "OK", "COMPLETED", "CANCELLED", "TIMEOUT")
        _terminal_hint_keys = ("finished_reason", "result", "response", "session_id", "stats", "usage", "duration_ms", "total_cost_usd")
        obj_type = str(obj.get("type") or "").strip().lower()
        res_probe = obj.get("result") if isinstance(obj.get("result"), dict) else obj
        is_implicit_result = False
        if not ev and "status" in obj:
            raw_st = str(res_probe.get("status") or obj.get("status") or "").strip().upper()
            has_hint = any(k in obj for k in _terminal_hint_keys)
            if raw_st in _terminal_status_enum and (self._is_stream_json or has_hint):
                is_implicit_result = True
            elif not self._is_stream_json and self._phase == "startup":
                self._phase = "between_steps"
        if (
            not ev
            and obj_type != "tool_result"
            and (obj_type == "result" or (
                (res_probe.get("is_error") is True or obj.get("is_error") is True)
                and (any(k in obj for k in _terminal_hint_keys) or "subtype" in obj or "error" in obj)
            ))
        ):
            is_implicit_result = True

        if ev == "result" or is_implicit_result:
            self._is_stream_json = True
            self._active_tools.clear()
            self._active_subagents.clear()
            self._phase = "between_steps"
            res = obj.get("result") if isinstance(obj.get("result"), dict) else obj
            status = str(res.get("status") or obj.get("status") or "").strip().upper()
            finished_reason = str(res.get("finished_reason") or obj.get("finished_reason") or "").strip().lower()
            raw_err = (
                res.get("error")
                or obj.get("error")
                or res.get("message")
                or obj.get("message")
                or res.get("response")
                or obj.get("response")
                or (obj.get("result") if isinstance(obj.get("result"), str) else "")
                or ""
            )
            if isinstance(raw_err, dict):
                err_msg = " ".join(
                    str(raw_err.get(k) or "").strip()
                    for k in ("code", "status", "message")
                    if raw_err.get(k)
                ).strip() or json.dumps(raw_err, ensure_ascii=False)
            else:
                err_msg = str(raw_err).strip()
            is_error_flag = (res.get("is_error") is True) or (obj.get("is_error") is True)
            has_timeout_reason = finished_reason in _TIMEOUT_FINISHED_REASONS
            is_failed_result = (
                status in ("ERROR", "FAILED", "TIMEOUT")
                or is_error_flag
                or has_timeout_reason
            )
            title = f"执行异常 ({status or 'ERROR'})" if is_failed_result else "执行完成"
            self._record_step_locked("result", len(self._steps_order), "result", title,
                                     "ERROR" if is_failed_result else "DONE", finished_reason)
            if is_failed_result:
                if err_msg:
                    self._stderr_lines.append(err_msg[:400])
                if has_timeout_reason or status == "TIMEOUT" or _AGY_TIMEOUT_TEXT_RE.search(err_msg):
                    headline = err_msg or f"CLI 返回超时终态 ({finished_reason or status or 'timeout'})"
                    self._record_pending_fatal_locked("timeout", headline, ts)
                else:
                    reason_label = finished_reason or str(obj.get("subtype") or "").strip().lower() or "unknown"
                    headline = err_msg or (
                        f"CLI 返回致命错误终态 (status={status or 'ERROR'}, reason={reason_label})"
                    )
                    self._record_pending_fatal_locked("fatal_cli_error", headline, ts)

    def _is_tool_failure_locked(
        self,
        *,
        tool_name: str,
        state: str,
        tool_info: dict[str, Any],
        output: str,
    ) -> bool:
        if state in ("ERROR", "FAILED"):
            return True
        if tool_info.get("is_error") is True:
            return True
        exit_code = tool_info.get("exit_code")
        if isinstance(exit_code, int) and not isinstance(exit_code, bool):
            if exit_code != 0:
                return True
            if exit_code == 0 and state == "DONE":
                return False
        lower_name = tool_name.lower()
        if lower_name in _READONLY_TOOLS:
            return bool(_READONLY_STRICT_ERROR_RE.search(output))
        return bool(_TOOL_ERROR_RE.search(output))

    def _evaluate_tool_completion_locked(
        self,
        *,
        tool_name: str,
        state: str,
        params: Any,
        param_summary: str,
        tool_info: dict[str, Any],
        output: str,
    ) -> None:
        lower_name = tool_name.lower()
        failed = self._is_tool_failure_locked(
            tool_name=tool_name,
            state=state,
            tool_info=tool_info,
            output=output,
        )
        if not failed:
            self._consecutive_same_fail = 0
            self._last_fail_sig = None
            if lower_name in _CODE_WRITE_TOOLS:
                # 代码写入成功说明 Agent 在实质性修改代码（如 TDD 循环），清空失败滑动窗口防误杀
                self._recent_outcomes.clear()
            else:
                self._recent_outcomes.append(None)
            return

        err_head = _extract_err_head(output, fallback=f"{tool_name} failed")
        self._stderr_lines.append(output.strip()[-400:] if output.strip() else err_head)
        self._failed_command = (param_summary or tool_name)[:240]

        sig = (
            lower_name,
            _normalize_signature_piece(param_summary, max_len=120),
            _normalize_signature_piece(err_head, max_len=120),
        )
        if sig == self._last_fail_sig:
            self._consecutive_same_fail += 1
        else:
            self._last_fail_sig = sig
            self._consecutive_same_fail = 1
        self._recent_outcomes.append(sig)

        # 判定 1：连续同签名失败 >= 4 次
        tripped = self._consecutive_same_fail >= self._repeat_fail_consecutive
        # 判定 2：近 8 次内失败 >= 6 且同签名 >= 4
        if not tripped:
            fails = [x for x in self._recent_outcomes if x is not None]
            if len(fails) >= self._repeat_fail_window_total:
                top_count = Counter(fails).most_common(1)[0][1]
                if top_count >= self._repeat_fail_window_same:
                    tripped = True

        if tripped and self._fail_fast_reason is None:
            self._fail_fast_reason = "repeat_tool_failure"
            self._fail_fast_detail = (
                f"工具 {tool_name} 重复失败（连续 {self._consecutive_same_fail} 次，"
                f"窗口命中 {sum(1 for x in self._recent_outcomes if x == sig)}/{len(self._recent_outcomes)}）：{err_head[:100]}"
            )

    def snapshot_diagnostics(self) -> dict[str, Any]:
        """提取线程安全诊断快照供 build_error_summary 使用。"""
        with self._lock:
            steps = [dict(self._steps_by_key[k]) for k in self._steps_order[-3:] if k in self._steps_by_key]
            return {
                "phase": self._phase,
                "fail_fast_reason": self._fail_fast_reason,
                "fail_fast_detail": self._fail_fast_detail,
                "pending_fatal_reason": self._pending_fatal_reason,
                "pending_fatal_headline": self._pending_fatal_headline,
                "idle_seconds": self._idle_seconds_at_trigger,
                "active_subagents": len(self._active_subagents),
                "failed_command": self._failed_command,
                "last_steps": steps,
                "stderr_tail": "\n".join(self._stderr_lines),
            }

    def snapshot_review_summary(self) -> dict[str, Any]:
        """线程安全返回单遍采集的终态审查包快照（零二次读盘，脱敏在锁外执行）。"""
        with self._lock:
            tail_raw = self._review_tail[-self._review_tail_bytes:]
            truncated = self._review_tail_truncated or len(self._review_tail) > self._review_tail_bytes
            last_lines = "\n".join(self._review_last_nonempty)
            summary = dict(self._review_structured_summary) if self._review_structured_summary is not None else None
            has_data = self._review_has_data
        return {
            "has_data": has_data,
            "log_tail": redact_secrets(tail_raw),
            "log_tail_truncated": truncated,
            "structured_summary": redact_object(summary) if summary is not None else None,
            "agy_zero_exit_timeout": detect_agy_zero_exit_timeout(last_lines),
        }


def _shrink_error_summary(summary: dict[str, Any], max_bytes: int = ERROR_SUMMARY_MAX_BYTES) -> dict[str, Any]:
    """确保序列化后的 UTF-8 JSON 严格 <= max_bytes（默认 1.8KB）。"""
    def _size(obj: dict[str, Any]) -> int:
        return len(json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    if _size(summary) <= max_bytes:
        return summary

    out = dict(summary)
    for cap in (500, 260, 120, 0):
        if _size(out) <= max_bytes:
            return out
        st = str(out.get("stderr_tail") or "")
        if len(st) > cap:
            out["stderr_tail"] = st[-cap:] if cap > 0 else ""

    steps = list(out.get("last_steps") or [])
    while steps and _size(out) > max_bytes:
        steps.pop(0)
        out["last_steps"] = steps

    for cap in (140, 80, 0):
        if _size(out) <= max_bytes:
            return out
        fc = str(out.get("failed_command") or "")
        if len(fc) > cap:
            out["failed_command"] = fc[:cap]

    if _size(out) > max_bytes:
        out["headline"] = str(out.get("headline") or "")[:100]
    return out


# 顺序即判定优先级；kill_reason 与外部 error_code 同时出现时仍按原顺序命中。
# 第三列给出详情来源的优先级，不把暂态 CLI 消息误当成其他熔断原因。
_FAILURE_RULES = (
    ("idle_stall", "idle_stall", ("diag", "monitor"), "任务长时间无输出静默卡死，看门狗已主动中止"),
    ("repeat_tool_failure", "repeat_tool_failure", ("diag", "monitor"), "检测到工具连续重复失败死循环，已触发快速失败熔断"),
    ("output_loop", "output_loop", ("monitor", "diag"), "检测到输出流死循环，已触发自动熔断"),
    ("cpu_spin", "cpu_spin", ("monitor", "diag"), "检测到进程无输出持续高 CPU 空转，已触发自动熔断"),
    ("fatal_cli_error", "fatal_cli_error", ("diag", "monitor", "pending"), "CLI 返回不可恢复的致命错误"),
    ("cli_timeout", "timeout", ("monitor", "diag", "pending"), "CLI 触发超时异常被强杀"),
    ("eof_exit_timeout", "exit_error", ("monitor",), "输出管道 EOF 后子进程超时未退出，已强杀回收"),
)


def _classify_failure(ts, ec, kr, diag, detail, hits, redline, verify_summary, exit_code):
    details = {"diag": diag.get("fail_fast_detail"), "monitor": detail, "pending": diag.get("pending_fatal_headline")}
    for reason, category, priority, fallback in _FAILURE_RULES:
        if kr == reason or ec == reason.upper():
            headline = next((details[key] for key in priority if details[key]), fallback)
            return category, ec or reason.upper(), headline
    if ts == "scope_violation" or ec in ("SCOPE_VIOLATION", "REDLINE_VIOLATION"):
        code = ec or ("REDLINE_VIOLATION" if redline else "SCOPE_VIOLATION")
        headline = f"触碰红线/越界文件 ({len(hits)} 项)：{', '.join(hits[:3])}" if hits else "任务修改了允许范围外的文件"
        return "scope_violation", code, headline
    if ts == "verify_failed" or ec == "VERIFY_FAILED":
        first = _extract_err_head(verify_summary, fallback="自动验收未通过")
        return "verify_failed", ec or "VERIFY_FAILED", f"自动验收失败：{first}"
    if ts == "timed_out" or kr == "timeout" or ec in ("TIMEOUT", "AGY_PRINT_TIMEOUT"):
        fallback = "CLI 内部打印超时 (AGY_PRINT_TIMEOUT)" if ec == "AGY_PRINT_TIMEOUT" else "任务超过最大允许耗时被强杀"
        headline = details["pending"] if diag.get("pending_fatal_reason") == "timeout" else detail or fallback
        return "timeout", ec or "TIMEOUT", headline
    if diag.get("pending_fatal_reason") == "fatal_cli_error":
        return "fatal_cli_error", ec or "FATAL_CLI_ERROR", details["pending"] or "CLI 返回不可恢复的致命错误"
    code = ec or (f"EXIT_{exit_code}" if isinstance(exit_code, int) else ts.upper() or "EXIT_ERROR")
    if ts == "cancelled":
        headline = "任务被用户主动急停中止"
    elif ts == "orphaned":
        headline = "网关重启导致任务孤儿化中止"
    elif isinstance(exit_code, int) and exit_code != 0:
        headline = f"子进程异常退出 (exit_code={exit_code})"
    else:
        headline = details["diag"] or f"任务执行失败 ({ts})"
    return "exit_error", code, headline


def build_error_summary(
    *,
    task_state: str,
    error_code: str = "",
    kill_reason: str = "",
    exit_code: int | None = None,
    idle_seconds: float | None = None,
    monitor: AgentStreamMonitor | None = None,
    log_text: str = "",
    verify_summary: str = "",
    scope_violations: list[str] | None = None,
    redline_hits: list[str] | None = None,
    project_root: Path | None = None,
    monitor_detail: str = "",
) -> dict[str, Any]:
    """构造统一、脱敏、剥离绝对路径且 <= 1.8KB 的结构化错误摘要。"""
    diag = monitor.snapshot_diagnostics() if monitor is not None else {}
    clean_monitor_detail = str(monitor_detail or "").strip()

    ts = (task_state or "failed").strip().lower()
    ec = (error_code or "").strip().upper()
    raw_kr = (kill_reason or "").strip().lower()
    # 非自动熔断状态下（kill_reason 为空），不得用未触发强杀的瞬态 fail_fast_reason 覆盖正常退出或其他明确终态
    kr = raw_kr
    if (not kr and ts not in ("succeeded", "scope_violation", "verify_failed", "cancelled", "orphaned")
            and not ec and exit_code in (None, 0)):
        kr = str(diag.get("fail_fast_reason") or "").strip().lower()
    category, code, headline = _classify_failure(
        ts, ec, kr, diag, clean_monitor_detail, redline_hits or scope_violations or [],
        bool(redline_hits), verify_summary, exit_code,
    )

    # 2. 静默时长
    idle_val = diag.get("idle_seconds") or 0.0
    if not idle_val and isinstance(idle_seconds, (int, float)) and idle_seconds > 0:
        idle_val = float(idle_seconds)
    idle_out = round(float(idle_val), 1)

    # 3. 失败命令与最后步骤
    failed_cmd = _strip_paths_text(str(diag.get("failed_command") or ""), project_root)[:240]
    raw_steps = diag.get("last_steps") if isinstance(diag.get("last_steps"), list) else []
    last_steps: list[dict[str, Any]] = []
    for st in raw_steps[-3:]:
        if not isinstance(st, dict):
            continue
        last_steps.append({
            "step_index": st.get("step_index", 0),
            "kind": str(st.get("kind") or "tool")[:20],
            "title": _strip_paths_text(str(st.get("title") or ""), project_root)[:80],
            "state": str(st.get("state") or "")[:20],
            "meta": _strip_paths_text(str(st.get("meta") or ""), project_root)[:100],
        })

    # 4. stderr_tail（优先 verify_summary -> monitor stderr_tail -> log_text 尾部）
    raw_stderr = verify_summary if category == "verify_failed" else ""
    raw_stderr = raw_stderr or str(diag.get("stderr_tail") or "") or (log_text or "")[-1200:]
    stderr_tail = _strip_paths_text(raw_stderr, project_root)[-800:]

    clean_headline = _strip_paths_text(str(headline or ""), project_root)
    clean_headline = _NORM_WS_RE.sub(" ", clean_headline).strip()[:160]

    summary: dict[str, Any] = {
        "category": category,
        "code": code[:40],
        "headline": clean_headline,
        "idle_seconds": idle_out,
        "failed_command": failed_cmd,
        "last_steps": last_steps,
        "stderr_tail": stderr_tail,
    }
    summary = redact_object(summary)  # type: ignore[assignment]
    return _shrink_error_summary(summary, ERROR_SUMMARY_MAX_BYTES)
