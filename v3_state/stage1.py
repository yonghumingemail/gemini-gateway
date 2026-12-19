"""Optional POST diagnostics. No payloads; only the SQLite pump serializes data."""

from __future__ import annotations

import json
import os
import random
import secrets
import threading
import time
from collections import defaultdict
from contextvars import ContextVar
from dataclasses import astuple, dataclass
from typing import Callable
from weakref import ref

from .db import PRIORITY_LOW, StateDB

TRACE_VERSION = 1
THRESHOLD_NS = 5_260_000
_TARGETS = frozenset(("read_file", "read_files", "search_files"))
_OUTCOMES = frozenset(("success", "failed", "denied", "cancelled", "disconnected", "no_tool"))
_REQUEST = ("recv_begin", "body_first", "body_end", "auth_lookup_begin", "auth_lookup_end",
            "auth_pass", "response_start", "first_nonempty", "last_send_done")
_SPAN = ("handler_enter", "handler_exit", "tool_enter", "tool_exit", "lane_wait_begin",
         "lane_acquired", "pool_submit", "worker_start", "worker_end", "await_resume")

current: ContextVar[RequestTrace | None] = ContextVar("stage1_request", default=None)
active_span: ContextVar[ToolSpan | None] = ContextVar("stage1_span", default=None)


def gate_summary(n: int, k: int, u: int) -> dict:
    """Use integer comparisons, even at exactly 5%. U is not lost detail rows."""
    decision = "insufficient"
    if n and 20 * k > n:
        decision = "stop"
    elif n and 20 * (k + u) <= n:
        decision = "not_triggered"
    return dict(n=n, k=k, u=u, lower=k / n if n else None,
                upper=(k + u) / n if n else None, decision=decision)


def _tool_name(name):
    return name if name in _TARGETS else "other"


class ToolSpan:
    __slots__ = ("_trace", "tool", "outcome", "detailed", "marks", "__weakref__")

    def __init__(self, trace: RequestTrace, tool: str | None) -> None:
        self._trace = ref(trace)  # Do not create a GC cycle for every HTTP POST.
        self.tool = tool
        self.outcome = "failed"
        self.detailed = trace.detailed
        self.marks = dict.fromkeys(_SPAN) if self.detailed else {}

    def mark(self, name: str, at_ns: int | None = None) -> None:
        trace = self._trace()
        if self.detailed and trace is not None and not trace.finished and name in self.marks:
            self.marks[name] = trace.elapsed(at_ns)

    def detail(self) -> dict:
        outcome = self.outcome if self.outcome in _OUTCOMES else "failed"
        return dict(self.marks, tool=_tool_name(self.tool), outcome=outcome)


class RequestTrace:
    # ToolSpan holds a weak reference so a completed POST can be collected immediately.
    __slots__ = ("recorder", "request_id", "channel", "detailed", "start_ns", "marks", "spans",
                 "recv_wait_ns", "body_chunks", "req_bytes", "resp_bytes", "finished", "__weakref__")

    def __init__(self, recorder: Recorder, request_id: str, channel: str,
                 start_ns: int | None, detailed: bool) -> None:
        self.recorder = recorder
        self.request_id = request_id
        self.channel = channel
        self.detailed = detailed
        self.start_ns = recorder.clock_ns() if start_ns is None else start_ns
        self.marks = dict.fromkeys(_REQUEST) if detailed else {}
        self.spans: list[ToolSpan] = []
        self.recv_wait_ns: int | None = None
        self.body_chunks = self.req_bytes = self.resp_bytes = 0
        self.finished = False

    def elapsed(self, at_ns: int | None) -> int:
        return (self.recorder.clock_ns() if at_ns is None else at_ns) - self.start_ns

    def mark(self, name: str, at_ns: int | None = None) -> None:
        if self.detailed and not self.finished and name in self.marks:
            self.marks[name] = self.elapsed(at_ns)

    def new_span(self, tool: str | None = None) -> ToolSpan:
        span = ToolSpan(self, tool)
        if not self.finished:
            self.spans.append(span)
        return span

    def choose_outcome(self) -> str:
        if not self.spans:
            return "no_tool"
        if any(s.outcome == "cancelled" for s in self.spans):
            return "cancelled"
        return "success" if all(s.outcome == "success" for s in self.spans) else "failed"

    def finish(self, outcome: str | None = None) -> None:
        self.recorder.record(self, outcome or self.choose_outcome())

    def detail(self, tool: str, outcome: str) -> dict:
        # Copy only known scalar fields. A cancelled worker can still be running.
        return dict(self.marks, trace_version=TRACE_VERSION, request_id=self.request_id,
                    boot_id=self.recorder.boot_id,
                    channel=self.channel, tool=tool, outcome=outcome,
                    recv_wait_ns=self.recv_wait_ns, body_chunks=self.body_chunks,
                    req_bytes=self.req_bytes, resp_bytes=self.resp_bytes,
                    spans=[s.detail() for s in self.spans])


@dataclass(slots=True)
class _Counts:
    requests: int = 0
    n: int = 0
    k: int = 0
    u: int = 0
    sampled: int = 0
    dropped: int = 0

    def recover(self, previous: _Counts) -> None:
        # A failed transaction lost all its sampled details, never the gate.
        self.requests += previous.requests
        self.n += previous.n
        self.k += previous.k
        self.u += previous.u
        self.sampled += previous.sampled
        self.dropped += previous.sampled


class Recorder:
    """One recorder per TelemetryBuffer, shared by both channels."""

    def __init__(self, mode: str = "off", sample_rate: float = 1.0,
                 max_pending: int = 2048, clock_ns: Callable[[], int] | None = None):
        self.mode = mode if mode in ("gate", "full") else "off"
        self.sample_rate = sample_rate if 0 <= sample_rate <= 1 else 1.0
        self.max_pending = max_pending
        self.clock_ns = clock_ns or time.perf_counter_ns
        self.boot_id = secrets.token_hex(12) if self.mode != "off" else ""
        self.started_utc = int(time.time()) if self.mode != "off" else 0
        self._last_flush = 0
        self._closed = False
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._buckets = defaultdict(_Counts)
        self._details = []
        self._lags = defaultdict(list)
        self._lost_by_minute = defaultdict(int)
        self._totals = _Counts()
        self._flushed = self._lag_lost = 0

    @classmethod
    def from_env(cls) -> Recorder:
        try:
            rate = float(os.getenv("GATEWAY_STAGE1_SAMPLE_RATE", "1"))
        except ValueError:
            rate = 1.0
        return cls(os.getenv("GATEWAY_STAGE1_MODE", "off").strip().lower(), rate)

    def begin(self, request_id: str, channel: str, method: str, *,
              start_ns: int | None = None) -> RequestTrace | None:
        if self.mode == "off" or method != "POST":
            return None
        # Sampling only selects expensive marks. Every trace reaches record().
        detailed = self.mode == "full" and (
            self.sample_rate == 1 or self.sample_rate > 0 and random.random() < self.sample_rate
        )
        return RequestTrace(self, request_id, channel, start_ns, detailed)

    def record(self, trace: RequestTrace, outcome: str) -> None:
        names = [s.tool for s in trace.spans if s.tool in _TARGETS]
        tool = ("mixed_read" if len(names) > 1 else names[0] if names
                else "other" if trace.spans else "no_tool")
        if outcome not in _OUTCOMES:
            outcome = "failed"
        eligible = bool(names) and outcome == "success"
        wait = trace.recv_wait_ns
        with self._lock:
            if trace.finished:
                return
            trace.finished = True
            minute = int(time.time()) // 60 * 60
            bucket = self._buckets[minute, trace.channel, tool, outcome]
            dropped = trace.detailed and len(self._details) >= self.max_pending
            for counts in (bucket, self._totals):
                counts.requests += 1
                if eligible:
                    counts.n += 1
                    if wait is None:
                        counts.u += 1
                    elif wait > THRESHOLD_NS:
                        counts.k += 1
                if trace.detailed:
                    counts.sampled += 1
                    counts.dropped += dropped
            if trace.detailed and not dropped:
                self._details.append((minute, trace.detail(tool, outcome)))

    def record_lag(self, lag_ms: float) -> None:
        if self.mode != "off":
            with self._lock:
                self._lags[int(time.time()) // 60 * 60].append(round(lag_ms * 1_000_000))

    def snapshot(self) -> dict:
        with self._lock:
            t = self._totals
            return dict(gate=gate_summary(t.n, t.k, t.u), requests=t.requests,
                        sampled=t.sampled, pending=t.sampled - self._flushed - t.dropped,
                        flushed=self._flushed, dropped=t.dropped, lag_lost=self._lag_lost)

    def pending_gate(self) -> dict[str, int]:
        """Unwritten counters after a failed flush has restored its snapshot."""
        with self._lock:
            buckets = self._buckets.values()
            return {key: sum(getattr(b, key) for b in buckets) for key in ("requests", "n", "k", "u")}

    def flush(self, db: StateDB, *, closing: bool = False, periodic: bool = False) -> None:
        """Swap the active buffers quickly. The existing pump does all I/O."""
        if self.mode == "off":
            return
        with self._flush_lock:
            with self._lock:
                # Lifespan and host cleanup may both call stop(), even after db.close().
                if self._closed and not (self._buckets or self._lags or self._lost_by_minute):
                    return
                now = int(time.time())
                # Keep idle probes in RAM for at most one minute.
                if periodic and not (self._buckets or self._lost_by_minute) and 0 <= now - self._last_flush < 60:
                    return
                gates, self._buckets = self._buckets, defaultdict(_Counts)
                details, self._details = self._details, []
                lags, self._lags = self._lags, defaultdict(list)
                losses, self._lost_by_minute = self._lost_by_minute, defaultdict(int)
            try:
                run = (self.boot_id, self.mode, self.sample_rate, TRACE_VERSION,
                       self.started_utc, now, int(closing), self._lag_lost)
                rows = [(minute, self.boot_id, TRACE_VERSION, channel, tool, outcome, *astuple(c))
                        for (minute, channel, tool, outcome), c in gates.items()]
                traces = [(d["request_id"], minute, self.boot_id, json.dumps(d, separators=(",", ":")))
                          for minute, d in details]
                samples = [
                    (minute, self.boot_id, json.dumps(lags.get(minute, [])), losses.get(minute, 0))
                    for minute in lags.keys() | losses.keys()
                ]
                db._write(_persist, run, rows, traces, samples, priority=PRIORITY_LOW)
            except Exception:
                with self._lock:
                    for key, counts in gates.items():
                        self._buckets[key].recover(counts)
                    self._totals.dropped += len(details)
                    for minute, lost in losses.items():
                        self._lost_by_minute[minute] += lost
                    for minute, values in lags.items():
                        self._lost_by_minute[minute] += len(values)
                        self._lag_lost += len(values)
                raise
            with self._lock:
                self._flushed += len(details)
                self._last_flush = now
                self._closed = closing


def _persist(conn, run, gates, traces, samples):
    conn.execute(
        """INSERT INTO stage1_run
           (boot_id,mode,sample_rate,trace_version,started_utc,flushed_utc,closed,lag_lost)
           VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(boot_id) DO UPDATE SET
           flushed_utc=excluded.flushed_utc,closed=excluded.closed,lag_lost=excluded.lag_lost""",
        run,
    )
    conn.executemany(
        """INSERT INTO stage1_gate
           (minute_utc,boot_id,trace_version,channel,tool,outcome,requests,n,k,u,sampled,dropped)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(minute_utc,boot_id,channel,tool,outcome)
           DO UPDATE SET requests=requests+excluded.requests,n=n+excluded.n,k=k+excluded.k,
                         u=u+excluded.u,sampled=sampled+excluded.sampled,dropped=dropped+excluded.dropped""",
        gates,
    )
    conn.executemany(
        "INSERT INTO stage1_detail(request_id,minute_utc,boot_id,details_json) VALUES (?,?,?,?)",
        traces,
    )
    conn.executemany(
        "INSERT INTO stage1_lag(minute_utc,boot_id,samples_json,lost) VALUES (?,?,?,?)", samples,
    )


def prune(db: StateDB, max_age_days: float) -> None:
    """Retain all minute buckets within the telemetry age, not just the last N requests."""
    if max_age_days <= 0:
        return
    cutoff = int((time.time() - max_age_days * 86400) // 60) * 60

    def trim(conn):
        for table in ("stage1_gate", "stage1_detail", "stage1_lag"):
            conn.execute(f"DELETE FROM {table} WHERE minute_utc < ?", (cutoff,))
        conn.execute("DELETE FROM stage1_run WHERE flushed_utc < ?", (cutoff,))

    db._attach_bg_exception_logger(db._write(trim, wait=False, priority=PRIORITY_LOW), "stage1_prune")
