# === FILE: process_monitor.py ===
"""通用进程与任务异常监控引擎（纯标准库，针对死循环、卡住、空转、进程树膨胀等根因实时诊断）。

设计原则：
1. 不依赖硬时间上限，而是直接监测进程与输出流的根本异常信号：
   - 死循环（output_loop / repeat_tool_failure）：输出流高频重复相同行，或 Agent 重复相同工具失败。
   - 卡住（idle_stall）：长时间无输出且 CPU/I/O 均几乎静止（区分正常静默计算/I/O 的 silent_work）。
   - 空转（cpu_spin）：长时间无输出且无显著 I/O，但 CPU 持续高占用（>=80%）。
   - 致命错误（fatal_cli_error）：不可恢复的鉴权/参数/CLI 致命错误。
   - 进程树膨胀（process_explosion）：Job Object 内活跃子进程数过高。
2. 默认只告警不强杀：异常状态实时输出给 /admin 可视化面板与全局日志；
   仅当用户在面板开启「异常自动熔断」开关时，才由 JobManager 触发终止（且无需重启立即生效）。
3. 自愈清除：若疑似卡住或空转的进程后续恢复正常多样化输出，自动解除瞬态告警并记录恢复事件。
"""
from __future__ import annotations

import codecs
import hashlib
import json
import os
import re
import threading
import time
from collections import deque
from typing import Any

_NORM_HEX_RE = re.compile(r"0x[0-9a-fA-F]+")
_NORM_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_NORM_WS_RE = re.compile(r"\s+")

# 默认阈值（纯异常监测，不做硬执行时长上限）
DEFAULT_IDLE_WARN_S = 120.0
DEFAULT_IDLE_STALL_S = 300.0
DEFAULT_SPIN_CPU_PCT = 80.0
DEFAULT_SPIN_MAX_CPU_PCT = 200.0
DEFAULT_SPIN_MIN_IDLE_S = 60.0
DEFAULT_SPIN_STREAK_S = 45.0
DEFAULT_ACTIVE_IO_BPS = 1024.0
DEFAULT_ACTIVE_CPU_PCT = 1.5
DEFAULT_LOOP_CONSECUTIVE = 25
DEFAULT_LOOP_WINDOW = 60
DEFAULT_LOOP_WINDOW_SAME = 40
DEFAULT_PROCESS_EXPLOSION_COUNT = 24

_JSON_HEARTBEAT_TYPES = frozenset(
    {"heartbeat", "ping", "pong", "keepalive", "keep_alive", "tick", "progress", "status", "health", "metrics"}
)
_JSON_BENIGN_STATUSES = frozenset({"ok", "alive", "running", "healthy", "working", "progress"})

# Severity and automatic-stop eligibility are independent of whether the manager has auto-kill enabled.
_ANOMALY_RULES = {
    "repeat_tool_failure": ("工具调用死循环", "critical", True),
    "cli_timeout": ("CLI 执行超时", "critical", True),
    "fatal_cli_error": ("致命 CLI 错误", "critical", True),
    "output_loop": ("输出死循环", "critical", True),
    "cpu_spin": ("CPU 疑似空转", "critical", True),
    "idle_stall": ("疑似卡住/静默", "critical", True),
    "idle_warning": ("静默预警", "warning", False),
    "process_explosion": ("子进程树膨胀", "warning", False),
}
_AGENT_FAILURES = {
    "repeat_tool_failure": ("repeat_tool_failure", "Agent 连续重复同一失败工具调用"),
    "timeout": ("cli_timeout", "CLI 触发超时异常 (timeout)"),
    "fatal_cli_error": ("fatal_cli_error", "CLI 触发不可恢复错误 (fatal_cli_error)"),
}
_KILL_PRIORITY = ("fatal_cli_error", "cli_timeout", "repeat_tool_failure", "output_loop", "cpu_spin", "idle_stall")


def _is_structured_json_heartbeat(raw_line: str) -> bool:
    """识别结构化 JSON 心跳/保活/纯数值进度帧，避免数字归一化误判 output_loop（保留错误帧检测）。"""
    s = raw_line.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return False
    try:
        obj = json.loads(s)
    except (ValueError, TypeError):
        return False
    if not isinstance(obj, dict) or not obj:
        return False
    if obj.get("error") or obj.get("is_error") is True:
        return False
    status_val = str(obj.get("status") or obj.get("state") or "").strip().lower()
    if status_val in ("error", "failed", "fatal"):
        return False
    ev_type = str(obj.get("event") or obj.get("type") or obj.get("kind") or "").strip().lower()
    if ev_type in _JSON_HEARTBEAT_TYPES or "heartbeat" in obj or "keepalive" in obj:
        return True
    return not ev_type and (status_val in _JSON_BENIGN_STATUSES or all(
        isinstance(v, (int, float, bool)) or v is None for v in obj.values()
    ))


def _normalize_output_line(line: str) -> str:
    """归一化单行输出（抹除数字/十六进制/多余空白），用于检测带递增计数器或时间戳的死循环日志。

    对 JSONL / stream-json 长信封及超长行并入全文归一化摘要，避免前 160 字符固定前缀截断
    导致正常流式事件被误判为输出死循环，同时保留对真正重复相同 JSON 错误帧的检测能力。
    """
    s = line.strip()
    if not s:
        return ""
    is_json_line = s.startswith("{") and (s.endswith("}") or len(s) > 160)
    s = _NORM_HEX_RE.sub("0xH", s)
    s = _NORM_NUM_RE.sub("#", s)
    s = _NORM_WS_RE.sub(" ", s).lower()
    if len(s) <= (120 if is_json_line else 160):
        return s
    prefix, width = (120, 16) if is_json_line else (147, 12)
    digest = hashlib.sha1(s.encode("utf-8", errors="ignore")).hexdigest()[:width]
    return f"{s[:prefix]}|{digest}"


class ProcessHealthMonitor:
    """单作业实时健康与异常监测器（线程安全，挂载于每个 _LiveJob）。"""

    def __init__(
        self,
        *,
        idle_warn_s: float = DEFAULT_IDLE_WARN_S,
        idle_stall_s: float = DEFAULT_IDLE_STALL_S,
        spin_cpu_pct: float = DEFAULT_SPIN_CPU_PCT,
        spin_max_cpu_pct: float = DEFAULT_SPIN_MAX_CPU_PCT,
        spin_min_idle_s: float = DEFAULT_SPIN_MIN_IDLE_S,
        spin_streak_s: float = DEFAULT_SPIN_STREAK_S,
        loop_consecutive: int = DEFAULT_LOOP_CONSECUTIVE,
        loop_window: int = DEFAULT_LOOP_WINDOW,
        loop_window_same: int = DEFAULT_LOOP_WINDOW_SAME,
        process_explosion_count: int = DEFAULT_PROCESS_EXPLOSION_COUNT,
        start_mono: float | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._idle_warn_s = max(1.0, float(idle_warn_s))
        self._idle_stall_s = max(self._idle_warn_s, float(idle_stall_s))
        self._spin_cpu_pct = max(10.0, float(spin_cpu_pct))
        self._spin_max_cpu_pct = max(self._spin_cpu_pct + 20.0, float(spin_max_cpu_pct))
        self._spin_min_idle_s = max(1.0, float(spin_min_idle_s))
        self._spin_streak_s = max(1.0, float(spin_streak_s))
        self._loop_consecutive = max(3, int(loop_consecutive))
        self._loop_window = max(self._loop_consecutive, int(loop_window))
        self._loop_window_same = max(self._loop_consecutive, int(loop_window_same))
        self._process_explosion_count = max(4, int(process_explosion_count))

        now = time.monotonic() if start_mono is None else float(start_mono)
        self._start_mono = now
        self._last_output_mono = now
        self._last_sample_mono: float | None = None
        self._last_cpu_time_s: float | None = None
        self._last_io_bytes: int | None = None
        self._last_log_bytes: int = 0

        # 实时指标
        self._cpu_pct: float | None = None
        self._cpu_pct_norm: float | None = None
        self._io_bytes_per_s: float | None = None
        self._output_bytes_per_s: float = 0.0
        self._active_processes: int | None = None
        self._pids: list[int] = []
        self._phase: str = "running"
        self._silent_working: bool = False
        self._high_cpu_since_mono: float | None = None

        # 输出死循环检测状态
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._line_buf: str = ""
        self._last_norm_line: str = ""
        self._repeat_line_streak: int = 0
        self._recent_lines: deque[str] = deque(maxlen=self._loop_window)
        self._window_counts: dict[str, int] = {}
        self._loop_sample_line: str = ""

        # 当前激活异常字典：type -> {type, severity, detail, since, auto_killable}
        self._anomalies: dict[str, dict[str, Any]] = {}

    def feed_bytes(self, data: bytes, now_mono: float | None = None) -> list[dict[str, Any]]:
        """喂入新管道输出字节，检测输出死循环并在正常输出恢复时清除瞬态卡住/空转告警。

        返回本次调用产生的状态变更事件列表（type: 'detected' | 'recovered'）。
        """
        if not data:
            return []
        ts = time.monotonic() if now_mono is None else float(now_mono)
        events: list[dict[str, Any]] = []
        with self._lock:
            if ts > self._last_output_mono:
                self._last_output_mono = ts
            self._high_cpu_since_mono = None
            self._silent_working = False

            lines = (self._line_buf + self._decoder.decode(data, final=False)).splitlines(keepends=True)
            self._line_buf = ""
            saw_diverse_line = False
            for line in lines:
                if not line.endswith(("\n", "\r")):
                    if len(line) <= 16384:
                        self._line_buf = line
                        continue
                    line, self._line_buf = line[:16384], ""
                if self._ingest_line_locked(line, ts, events):
                    saw_diverse_line = True

            for key in ("idle_stall", "idle_warning", "cpu_spin"):
                self._recover_locked(key, "进程恢复输出，已自动解除「{}」告警", events)
            if (saw_diverse_line and "output_loop" in self._anomalies
                    and self._repeat_line_streak < max(3, self._loop_consecutive // 3)
                    and max(self._window_counts.values(), default=0) < self._loop_window_same):
                self._recover_locked("output_loop", "输出恢复多样性，已自动解除「输出死循环」告警", events)
        return events

    def _ingest_line_locked(self, raw_line: str, ts: float, events: list[dict[str, Any]]) -> bool:
        # 忽略 \r 回车覆盖进度条行（Windows 正常换行 \r\n 不受影响），避免正常进度条误报 output_loop
        if raw_line.endswith("\r") or ("\r" in raw_line.rstrip("\r\n")):
            return False
        if _is_structured_json_heartbeat(raw_line):
            return False
        norm = _normalize_output_line(raw_line)
        if not norm or len(norm) < 4:
            return False
        diverse = norm != self._last_norm_line
        self._repeat_line_streak = 1 if diverse else self._repeat_line_streak + 1
        self._last_norm_line = norm
        if len(self._recent_lines) == self._loop_window:
            evicted = self._recent_lines[0]
            prev = self._window_counts.get(evicted, 0)
            if prev <= 1:
                self._window_counts.pop(evicted, None)
            else:
                self._window_counts[evicted] = prev - 1
        self._recent_lines.append(norm)
        cur_cnt = self._window_counts.get(norm, 0) + 1
        self._window_counts[norm] = cur_cnt

        consecutive = self._repeat_line_streak >= self._loop_consecutive
        if consecutive or cur_cnt >= self._loop_window_same:
            win_count = 0 if consecutive else cur_cnt
            self._loop_sample_line = raw_line.strip()[:120]
            detail = (
                f"输出流疑似陷入死循环（连续重复 {self._repeat_line_streak} 行"
                + (f"，近 {len(self._recent_lines)} 行重复 {win_count} 次" if win_count else "")
                + f"）：{self._loop_sample_line}"
            )
            self._report_locked("output_loop", detail, events)
        return diverse

    def sample_and_evaluate(
        self,
        now_mono: float,
        last_output_mono: float,
        log_bytes: int,
        accounting: dict[str, Any] | None = None,
        stream_monitor: Any = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Watchdog 周期采样 OS 进程树指标与流式状态，返回 (变更事件列表, 建议熔断原因或 None)。"""
        ts = float(now_mono)
        events: list[dict[str, Any]] = []

        with self._lock:
            ref_out = max(self._last_output_mono, float(last_output_mono))
            idle_s = max(0.0, ts - ref_out)

            # 1. 更新速率与 OS Job Object 指标
            dt = (ts - self._last_sample_mono) if self._last_sample_mono is not None else 0.0
            if dt > 0.05:
                delta_out = max(0, int(log_bytes) - self._last_log_bytes)
                self._output_bytes_per_s = round(delta_out / dt, 1)
            self._last_log_bytes = max(0, int(log_bytes))

            if isinstance(accounting, dict):
                self._active_processes = int(accounting.get("active_processes") or 0)
                raw_pids = accounting.get("pids")
                if isinstance(raw_pids, list):
                    self._pids = [int(p) for p in raw_pids if int(p) > 0][:32]
                cur_cpu = float(accounting.get("total_cpu_time_s") or 0.0)
                cur_io = int(accounting.get("total_io_bytes") or 0)
                if dt > 0.05 and self._last_cpu_time_s is not None and self._last_io_bytes is not None:
                    d_cpu = max(0.0, cur_cpu - self._last_cpu_time_s)
                    d_io = max(0, cur_io - self._last_io_bytes)
                    self._cpu_pct = round((d_cpu / dt) * 100.0, 1)
                    self._io_bytes_per_s = round(d_io / dt, 1)
                self._last_cpu_time_s = cur_cpu
                self._last_io_bytes = cur_io
            self._last_sample_mono = ts

            # 2. 桥接 AgentStreamMonitor（如果存在）
            agent_idle_reason: str | None = None
            agent_diag: dict[str, Any] = {}
            if stream_monitor is not None:
                try:
                    self._phase = str(getattr(stream_monitor, "phase", "running") or "running")
                    agent_idle_reason = stream_monitor.check_idle(ts, ref_out)
                    agent_diag = stream_monitor.snapshot_diagnostics() or {}
                except Exception:
                    agent_idle_reason = None
                    agent_diag = {}

            ff_reason = agent_diag.get("fail_fast_reason") or agent_idle_reason
            ff_detail = str(agent_diag.get("fail_fast_detail") or "")
            if isinstance(ff_reason, str) and ff_reason in _AGENT_FAILURES:
                key, fallback = _AGENT_FAILURES[ff_reason]
                self._report_locked(key, ff_detail or fallback, events)

            if self._active_processes is not None and self._active_processes >= self._process_explosion_count:
                detail = f"作业进程树内活跃进程数达到 {self._active_processes}（预警阈值 {self._process_explosion_count}）"
                self._report_locked("process_explosion", detail, events)
            else:
                self._recover_locked("process_explosion", "子进程数量回落至正常范围", events)

            # 4. CPU 空转 vs 真正卡住 vs 静默工作（有 I/O 或适度/多核并行 CPU 活动）
            has_os_telemetry = self._cpu_pct is not None and self._io_bytes_per_s is not None
            cpu_count = max(1, int(os.cpu_count() or 1))
            cpu_pct_norm = ((self._cpu_pct or 0.0) / cpu_count) if has_os_telemetry else 0.0
            self._cpu_pct_norm = round(cpu_pct_norm, 1) if has_os_telemetry else None
            # 统一使用核数当量口径 self._cpu_pct（1 核满载=100%）：
            # 单核/少核满载（默认 80% <= _cpu_pct < 200%）+ 低 I/O + 无输出判定为 cpu_spin；
            # 多核并行构建（如 >= 200%，含 11 核满载）归入 silent_working，不误判 cpu_spin。
            is_high_cpu = (
                has_os_telemetry
                and self._spin_cpu_pct <= (self._cpu_pct or 0.0) < self._spin_max_cpu_pct
            )
            is_low_io = (not has_os_telemetry) or (self._io_bytes_per_s or 0.0) < DEFAULT_ACTIVE_IO_BPS
            is_low_cpu = (not has_os_telemetry) or (self._cpu_pct or 0.0) < DEFAULT_ACTIVE_CPU_PCT

            if idle_s >= self._spin_min_idle_s and is_high_cpu and is_low_io:
                if self._high_cpu_since_mono is None:
                    self._high_cpu_since_mono = ts
                spin_dur = ts - self._high_cpu_since_mono
                if spin_dur >= self._spin_streak_s:
                    self._silent_working = False
                    detail = (
                        f"无输出 {idle_s:.0f}s 且持续单核高 CPU（核数当量 {self._cpu_pct:.1f}% / 整机归一化 {cpu_pct_norm:.1f}%，"
                        f"{cpu_count} 核，持续 {spin_dur:.0f}s）、"
                        f"几乎无 I/O（{self._io_bytes_per_s:.0f} B/s），疑似计算死循环/空转"
                    )
                    self._report_locked("cpu_spin", detail, events)
            else:
                self._high_cpu_since_mono = None

            # 静默卡住检测（结合 Agent 分级看门狗或通用阈值）
            stall_triggered = agent_idle_reason == "idle_stall" or (
                stream_monitor is None and idle_s >= self._idle_stall_s
            )
            cpu_busy = not is_low_cpu and not is_high_cpu
            if not stall_triggered and idle_s < self._idle_warn_s:
                self._silent_working = False
            elif has_os_telemetry and (cpu_busy or not is_low_io):
                # CPU activity takes precedence over I/O when both explain the silence.
                self._silent_working = True
                self._anomalies.pop("idle_warning", None)
                source = "CPU" if cpu_busy else "I/O"
                self._recover_locked("idle_stall", f"检测到后台 {source} 活动，已自动解除「{{}}」告警", events)
            elif "cpu_spin" not in self._anomalies:
                self._silent_working = False
                if stall_triggered:
                    self._anomalies.pop("idle_warning", None)
                    detail = ff_detail if agent_idle_reason == "idle_stall" else ""
                    if not detail:
                        rates = f"（CPU {self._cpu_pct:.1f}%，I/O {self._io_bytes_per_s:.0f} B/s）" if has_os_telemetry else ""
                        detail = f"进程已静默无输出 {idle_s:.0f}s{rates}，疑似卡住/死锁或等待交互输入"
                    self._report_locked("idle_stall", detail, events)
                elif "idle_stall" not in self._anomalies:
                    self._report_locked("idle_warning", f"进程已 {idle_s:.0f}s 无新输出，正在持续观察", events)
            return events, self._kill_candidate_locked()

    def _recover_locked(self, key: str, template: str, events: list[dict[str, Any]]) -> None:
        old = self._anomalies.pop(key, None)
        if old is not None:
            events.append({"action": "recovered", "anomaly_type": key, "detail": template.format(old.get("label", key))})

    def _report_locked(self, key: str, detail: str, events: list[dict[str, Any]]) -> None:
        label, severity, auto_killable = _ANOMALY_RULES[key]
        self._upsert_anomaly_locked(anom_type=key, label=label, severity=severity, detail=detail,
                                    auto_killable=auto_killable, events=events)

    def _upsert_anomaly_locked(
        self,
        *,
        anom_type: str,
        label: str,
        severity: str,
        detail: str,
        auto_killable: bool,
        events: list[dict[str, Any]],
    ) -> None:
        existing = self._anomalies.get(anom_type)
        now_wall = time.time()
        if existing is None:
            fields = dict(label=label, severity=severity, detail=detail, auto_killable=bool(auto_killable))
            self._anomalies[anom_type] = dict(fields, type=anom_type, since=now_wall)
            events.append(dict(fields, action="detected", anomaly_type=anom_type))
        else:
            existing.update(detail=detail, severity=severity)

    def _kill_candidate_locked(self) -> str | None:
        for key in _KILL_PRIORITY:
            if self._anomalies.get(key, {}).get("auto_killable"):
                return key
        return None

    def get_kill_candidate(self) -> str | None:
        with self._lock:
            return self._kill_candidate_locked()

    def snapshot(self) -> dict[str, Any]:
        """返回当前进程健康与异常诊断快照（线程安全，JSON 友好）。"""
        with self._lock:
            anomalies = [dict(v) for v in self._anomalies.values()]
            if any(a.get("severity") == "critical" for a in anomalies):
                health_status = "anomaly"
            elif anomalies:
                health_status = "warning"
            else:
                health_status = "healthy"
            return {
                "health_status": health_status,
                "anomalies": anomalies,
                "cpu_pct": self._cpu_pct,
                "cpu_pct_norm": self._cpu_pct_norm,
                "io_bytes_per_s": self._io_bytes_per_s,
                "output_bytes_per_s": self._output_bytes_per_s,
                "active_processes": self._active_processes,
                "pids": list(self._pids),
                "phase": self._phase,
                "repeat_line_streak": self._repeat_line_streak,
                "silent_working": self._silent_working,
            }
