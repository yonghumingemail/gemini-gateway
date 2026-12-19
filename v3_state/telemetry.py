"""Async telemetry buffer, event-loop lag probe, and RPC ContextVar (Phase 1A)."""

from __future__ import annotations

import asyncio
import contextvars
import logging
import threading
import time
from collections import deque
from typing import Any

from . import stage1
from .db import StateDB, _percentile

logger = logging.getLogger("gemini_gateway.v3_state.telemetry")

# Request-scoped RPC context shared between POST /mcp middleware and @_instrument.
# Expected keys: request_id, t_start, ttfb_ms, channel_id.
CURRENT_RPC_CONTEXT: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "v3_current_rpc_context",
    default=None,
)


class TelemetryBuffer:
    """Bounded non-blocking telemetry queue with batched background SQLite flush.

    - Enqueue never blocks or backpressures MCP responses: when the bounded
      queue (`maxsize=2000`) is full, records are dropped and `dropped_count`
      is incremented.
    - A daemon background thread flushes every `flush_interval_s` (500ms) or
      whenever `batch_size` (50) records accumulate.
    - Periodically (every 6 hours and once asynchronously on start) invokes
      `StateDB.prune_telemetry(...)`.
    """

    def __init__(
        self,
        db: StateDB,
        *,
        maxsize: int = 2000,
        flush_interval_s: float = 0.5,
        batch_size: int = 50,
        prune_interval_s: float = 6 * 3600.0,
        prune_on_start: bool = True,
        max_age_days: float = 30,
        max_rows: int = 50000,
        prune_chunk_size: int = 2000,
    ) -> None:
        self._db = db
        self.stage1 = stage1.Recorder.from_env()
        self.maxsize = max(1, int(maxsize))
        self.flush_interval_s = max(0.01, float(flush_interval_s))
        self.batch_size = max(1, int(batch_size))
        self.prune_interval_s = max(1.0, float(prune_interval_s))
        self.prune_on_start = bool(prune_on_start)
        self.max_age_days = float(max_age_days)
        self.max_rows = int(max_rows)
        self.prune_chunk_size = int(prune_chunk_size)

        self._buffer: deque[dict[str, Any]] = deque()
        self._stats_lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._dropped_count = 0
        self._flushed_count = 0
        self._prune_runs = 0

        self._active_stop_event: threading.Event | None = None
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lifecycle_lock = threading.Lock()

    @property
    def dropped_count(self) -> int:
        with self._stats_lock:
            return self._dropped_count

    @property
    def flushed_count(self) -> int:
        with self._stats_lock:
            return self._flushed_count

    @property
    def pending_count(self) -> int:
        with self._stats_lock:
            return len(self._buffer)

    @property
    def prune_runs(self) -> int:
        with self._stats_lock:
            return self._prune_runs

    def stats_snapshot(self) -> dict[str, int]:
        """Return an atomic snapshot of pending, flushed, and dropped telemetry counters."""
        with self._stats_lock:
            return {
                "pending": len(self._buffer),
                "flushed": self._flushed_count,
                "dropped": self._dropped_count,
            }

    def enqueue(self, record: dict[str, Any]) -> bool:
        """Non-blocking enqueue. Returns False and increments dropped_count when full."""
        item = dict(record)
        should_wake = False
        with self._stats_lock:
            if len(self._buffer) >= self.maxsize:
                self._dropped_count += 1
                return False
            self._buffer.append(item)
            should_wake = len(self._buffer) >= self.batch_size

        if should_wake:
            self._wake_event.set()
        return True

    def start(self) -> None:
        """Start the background daemon flusher thread (idempotent, guards against timed-out stop)."""
        with self._lifecycle_lock:
            if (
                self._thread is not None
                and self._thread.is_alive()
                and self._active_stop_event is not None
                and not self._active_stop_event.is_set()
            ):
                return
            stop_ev = threading.Event()
            self._active_stop_event = stop_ev
            self._wake_event.clear()
            self._thread = threading.Thread(
                target=self._flush_loop,
                args=(stop_ev,),
                name="v3-telemetry-flusher",
                daemon=True,
            )
            self._thread.start()

    def _swap_snapshot(self, max_batches: int | None) -> deque[dict[str, Any]]:
        """Atomically swap out the active buffer (or up to max_batches * batch_size if explicitly bounded)."""
        with self._stats_lock:
            if not self._buffer:
                return deque()
            if max_batches is None:
                snapshot = self._buffer
                self._buffer = deque()
                return snapshot
            limit = max(0, int(max_batches)) * self.batch_size
            if limit == 0:
                return deque()
            if len(self._buffer) <= limit:
                snapshot = self._buffer
                self._buffer = deque()
                return snapshot
            snapshot = deque()
            for _ in range(limit):
                snapshot.append(self._buffer.popleft())
            return snapshot

    def flush_now(
        self,
        *,
        max_batches: int | None = None,
        deadline_s: float | None = None,
        _closing: bool = False,
    ) -> int:
        """Atomically swap out the current buffer snapshot and drain it in batches to StateDB.

        Concurrent enqueues enter the fresh buffer and never prevent this flush from terminating.
        Failed batches are accounted to dropped_count and never re-queued.
        """
        total = 0
        deadline = (
            time.monotonic() + float(deadline_s)
            if deadline_s is not None and float(deadline_s) > 0.0
            else None
        )
        with self._flush_lock:
            if self.stage1.mode != "off":
                self._flush_stage1(closing=_closing)
            snapshot = self._swap_snapshot(max_batches)
            while snapshot:
                if deadline is not None and time.monotonic() >= deadline:
                    # 显式传入 deadline_s 且到期时，将未触达的尾部放回新缓冲区前端以免静默丢失
                    with self._stats_lock:
                        while snapshot and len(self._buffer) < self.maxsize:
                            self._buffer.appendleft(snapshot.pop())
                        if snapshot:
                            self._dropped_count += len(snapshot)
                            snapshot.clear()
                    break
                batch: list[dict[str, Any]] = []
                while snapshot and len(batch) < self.batch_size:
                    batch.append(snapshot.popleft())
                try:
                    inserted = int(self._db.flush_telemetry_batch(batch))
                except Exception:
                    with self._stats_lock:
                        self._dropped_count += len(batch) + len(snapshot)
                    snapshot.clear()
                    raise
                total += inserted
                with self._stats_lock:
                    self._flushed_count += inserted
        return total

    def _flush_stage1(self, *, closing: bool) -> None:
        # The DB may close immediately after stop(). Retry a rolled-back batch now.
        for attempt in range(2 if closing else 1):
            try:
                self.stage1.flush(self._db, closing=closing,
                                  periodic=not closing and threading.current_thread() is self._thread)
                return
            except Exception:
                if not closing:
                    logger.exception("Stage 1 flush failed; gate counts retained for retry")
                elif attempt:
                    logger.critical(
                        "Stage 1 shutdown could not persist gate counts: boot=%s unwritten=%s",
                        self.stage1.boot_id, self.stage1.pending_gate(), exc_info=True,
                    )

    def _run_prune(self) -> None:
        try:
            self._db.prune_telemetry(
                max_age_days=self.max_age_days,
                max_rows=self.max_rows,
                chunk_size=self.prune_chunk_size,
                wait=False,
            )
            if hasattr(self._db, "prune_agent_tasks"):
                self._db.prune_agent_tasks(wait=False)
            if hasattr(self._db, "prune_audit_events"):
                self._db.prune_audit_events(wait=False)
            if hasattr(self._db, "prune_sse_connections"):
                self._db.prune_sse_connections(wait=False)
            if hasattr(self._db, "prune_jobs"):
                self._db.prune_jobs(wait=False)
            if isinstance(self._db, StateDB):
                stage1.prune(self._db, self.max_age_days)
            with self._stats_lock:
                self._prune_runs += 1
        except Exception:
            logger.exception("TelemetryBuffer periodic prune failed")

    def _flush_loop(self, stop_ev: threading.Event) -> None:
        last_prune_mono = time.monotonic()
        if self.prune_on_start and not stop_ev.is_set():
            self._run_prune()
            last_prune_mono = time.monotonic()

        while not stop_ev.is_set():
            self._wake_event.wait(timeout=self.flush_interval_s)
            self._wake_event.clear()

            if stop_ev.is_set():
                break

            try:
                self.flush_now()
            except Exception:
                logger.exception("TelemetryBuffer flush failed")

            now_mono = time.monotonic()
            if (now_mono - last_prune_mono) >= self.prune_interval_s:
                self._run_prune()
                last_prune_mono = now_mono

    def stop(self, timeout: float = 5.0, *, flush: bool = True) -> int:
        """Stop the background thread gracefully and optionally flush remaining records."""
        with self._lifecycle_lock:
            thread = self._thread
            stop_ev = self._active_stop_event
            if stop_ev is not None:
                stop_ev.set()
            self._wake_event.set()

        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

        with self._lifecycle_lock:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._thread = None
                if self._active_stop_event is stop_ev:
                    self._active_stop_event = None

        if flush:
            try:
                return self.flush_now(_closing=True)
            except Exception:
                return 0
        return 0


class LoopLagProbe:
    """Asyncio event-loop lag probe sampling wakeup drift every 100ms."""

    def __init__(
        self,
        *,
        interval_s: float = 0.1,
        window_size: int = 100,
    ) -> None:
        self.interval_s = max(0.005, float(interval_s))
        self.window_size = max(1, int(window_size))
        self._samples: deque[float] = deque(maxlen=self.window_size)
        self.stage1: stage1.Recorder | None = None
        self._task: asyncio.Task[None] | None = None
        self._running = False

    @property
    def running(self) -> bool:
        return self._running and self._task is not None and not self._task.done()

    def start(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Start the background asyncio sampling task (idempotent)."""
        if self.running:
            return
        target_loop = loop or asyncio.get_running_loop()
        self._running = True
        self._task = target_loop.create_task(self._sample_loop(), name="v3-loop-lag-probe")

    async def _sample_loop(self) -> None:
        try:
            while self._running:
                t0 = time.perf_counter()
                await asyncio.sleep(self.interval_s)
                actual = time.perf_counter() - t0
                lag_ms = max(0.0, (actual - self.interval_s) * 1000.0)
                self._samples.append(lag_ms)
                if self.stage1 is not None:
                    self.stage1.record_lag(lag_ms)
        except asyncio.CancelledError:
            raise
        finally:
            self._running = False

    async def stop(self) -> None:
        """Cancel and await the background sampling task."""
        self._running = False
        task = self._task
        self._task = None
        if task is None:
            return
        if not task.done():
            task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    @property
    def latest_ms(self) -> float:
        return round(self._samples[-1], 3) if self._samples else 0.0

    def reset(self) -> None:
        """Clear accumulated lag samples."""
        self._samples.clear()

    def snapshot(self) -> dict[str, Any]:
        """Return rolling window lag metrics: latest_ms, p95_ms, p99_ms, max_ms, samples."""
        vals = list(self._samples)
        if not vals:
            return {
                "latest_ms": 0.0,
                "p95_ms": 0.0,
                "p99_ms": 0.0,
                "max_ms": 0.0,
                "samples": 0,
            }
        sorted_vals = sorted(vals)
        return {
            "latest_ms": round(vals[-1], 3),
            "p95_ms": round(_percentile(sorted_vals, 95.0), 3),
            "p99_ms": round(_percentile(sorted_vals, 99.0), 3),
            "max_ms": round(sorted_vals[-1], 3),
            "samples": len(vals),
        }
