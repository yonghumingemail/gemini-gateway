"""进程内非阻塞 SSE 状态事件总线：v1/v2 兼容信封 + 512 环形缓冲 + 250ms 日志合批。"""
from __future__ import annotations

import asyncio
import threading
import time
from collections import deque
from typing import Any, Iterable

_EVENT_BUS_QUEUE_MAXSIZE = 64
_EVENT_BUS_RING_CAPACITY = 512
_GLOBAL_LOG_BATCH_INTERVAL_S = 0.25
_EVENT_BUS_CLOSE_SENTINEL: dict[str, Any] = {"__closed__": True}

# Phase 1 标准 6+1 订阅主题（另保留 core 兼容旧客户端）
SSE_STANDARD_TOPICS: frozenset[str] = frozenset(
    {
        "live_state",
        "tasks",
        "processes",
        "global_logs",
        "projects",
        "backups",
        "verify_profiles_updated",
    }
)


def normalize_filter_channel(channel: str | None) -> str:
    """归一化订阅/重放通道筛选器：空值或 all 表示接收全部通道，a/b 映射为 gemini/chatgpt。"""
    raw = str(channel or "").strip().lower()
    if not raw or raw in ("all", "*"):
        return "all"
    if raw == "a":
        return "gemini"
    if raw == "b":
        return "chatgpt"
    return raw


def normalize_event_channel(channel: str | None) -> str:
    """归一化事件所属通道：all/global 视为全局事件，空值/a 归为主通道 gemini，b 归为 chatgpt。"""
    raw = str(channel or "").strip().lower()
    if raw in ("all", "global", "*"):
        return "all"
    if not raw or raw == "a":
        return "gemini"
    if raw == "b":
        return "chatgpt"
    return raw


def event_channel_matches(sub_channel: str | None, event_channel: str | None) -> bool:
    """统一通道匹配规则：all 视图接收全部事件；全局事件对所有视图可见；单通道视图严格隔离。"""
    sub_norm = normalize_filter_channel(sub_channel)
    if sub_norm == "all":
        return True
    ev_norm = normalize_event_channel(event_channel)
    if ev_norm == "all":
        return True
    return sub_norm == ev_norm


class _EventSubscriber:
    """StateEventBus 的单个订阅者槽位（有界队列 + 主题/通道筛选 + 断档重同步标记）。"""

    __slots__ = ("queue", "topics", "channel", "loop", "needs_resync")

    def __init__(
        self,
        queue: asyncio.Queue[dict[str, Any]],
        topics: frozenset[str],
        loop: asyncio.AbstractEventLoop | None,
        *,
        channel: str = "all",
    ) -> None:
        self.queue = queue
        self.topics = topics
        self.channel = normalize_filter_channel(channel)
        self.loop = loop
        self.needs_resync = False


class StateEventBus:
    """进程内非阻塞状态事件总线：有界队列 + 512 环形缓冲断线补推 + global_logs 250ms 合批。"""

    def __init__(
        self,
        *,
        maxsize: int = _EVENT_BUS_QUEUE_MAXSIZE,
        ring_capacity: int = _EVENT_BUS_RING_CAPACITY,
        epoch: int | None = None,
        log_batch_interval_s: float = _GLOBAL_LOG_BATCH_INTERVAL_S,
    ) -> None:
        self._maxsize = max(1, int(maxsize))
        self._ring_capacity = max(1, int(ring_capacity))
        self._epoch = int(epoch) if epoch is not None else max(1, int(time.time() * 1000))
        self._seq = 0
        self._ring: deque[dict[str, Any]] = deque(maxlen=self._ring_capacity)
        self._lock = threading.Lock()
        self._subscribers: list[_EventSubscriber] = []
        self._closed: bool = False

        # global_logs 250ms 合批器状态（按 (channel, op) 聚合）
        self._log_batch_interval_s = max(0.01, float(log_batch_interval_s))
        self._log_batch_lock = threading.Lock()
        self._log_batch_buffers: dict[tuple[str, str], list[str]] = {}
        self._log_batch_timer: threading.Timer | None = None

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def current_seq(self) -> int:
        with self._lock:
            return self._seq

    @staticmethod
    def _topic_matches(sub_topics: frozenset[str], clean_topic: str) -> bool:
        if not sub_topics or "all" in sub_topics:
            return True
        if clean_topic in sub_topics:
            return True
        # 旧客户端默认订阅 "core"，需兼容接收核心业务与标准主题增量事件
        if "core" in sub_topics and clean_topic in SSE_STANDARD_TOPICS:
            return True
        return False

    @staticmethod
    def _channel_matches(sub_channel: str | None, event_channel: str | None) -> bool:
        return event_channel_matches(sub_channel, event_channel)

    def subscribe(
        self,
        topics: Iterable[str] | None = None,
        *,
        channel: str | None = None,
        maxsize: int | None = None,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> _EventSubscriber:
        q_size = self._maxsize if maxsize is None else max(1, int(maxsize))
        norm_topics = frozenset(
            str(t).strip().lower() for t in (topics or ()) if str(t).strip()
        )
        norm_channel = normalize_filter_channel(channel)
        if loop is None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None
        sub = _EventSubscriber(
            queue=asyncio.Queue(maxsize=q_size),
            topics=norm_topics,
            loop=loop,
            channel=norm_channel,
        )
        with self._lock:
            if self._closed:
                try:
                    sub.queue.put_nowait(_EVENT_BUS_CLOSE_SENTINEL)
                except asyncio.QueueFull:
                    pass
                return sub
            self._subscribers.append(sub)
        return sub

    def disconnect(self, sub: _EventSubscriber) -> None:
        self.unsubscribe(sub)
        if sub.loop is None or sub.loop.is_closed():
            return
        try:
            caller_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            caller_loop = None
        if sub.loop is caller_loop:
            self._enqueue_sentinel_nowait(sub)
            return
        try:
            sub.loop.call_soon_threadsafe(self._enqueue_sentinel_nowait, sub)
        except RuntimeError:
            # 事件循环在检查与投递间隙已关闭或不可调度，安全忽略避免中断清理链路
            pass

    def unsubscribe(self, sub: _EventSubscriber) -> None:
        with self._lock:
            if sub in self._subscribers:
                self._subscribers.remove(sub)

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    @staticmethod
    def _enqueue_nowait(sub: _EventSubscriber, item: dict[str, Any]) -> None:
        try:
            if sub.needs_resync:
                item = {**item, "needs_resync": True}
                sub.needs_resync = False
            sub.queue.put_nowait(item)
        except asyncio.QueueFull:
            # 队满丢弃最旧一条并标记 needs_resync，绝不阻塞发布者
            try:
                sub.queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            sub.needs_resync = True
            resync_item = {**item, "needs_resync": True}
            try:
                sub.queue.put_nowait(resync_item)
                sub.needs_resync = False
            except asyncio.QueueFull:
                pass

    @staticmethod
    def _enqueue_sentinel_nowait(sub: _EventSubscriber) -> None:
        try:
            sub.queue.put_nowait(_EVENT_BUS_CLOSE_SENTINEL)
        except asyncio.QueueFull:
            try:
                sub.queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                sub.queue.put_nowait(_EVENT_BUS_CLOSE_SENTINEL)
            except asyncio.QueueFull:
                pass

    def close(self) -> int:
        """关闭事件总线：向全部订阅者投递终止哨兵立即断开 SSE，关闭后 publish() 幂等返回 0。"""
        with self._log_batch_lock:
            if self._log_batch_timer is not None:
                self._log_batch_timer.cancel()
                self._log_batch_timer = None
            self._log_batch_buffers.clear()

        with self._lock:
            if self._closed:
                return 0
            self._closed = True
            targets = list(self._subscribers)

        try:
            caller_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            caller_loop = None

        for sub in targets:
            if sub.loop is not None and sub.loop is not caller_loop:
                try:
                    sub.loop.call_soon_threadsafe(self._enqueue_sentinel_nowait, sub)
                except RuntimeError:
                    pass
            else:
                self._enqueue_sentinel_nowait(sub)
        return len(targets)

    def _prepare_publish(
        self,
        topic: str,
        event_type: str,
        payload: dict[str, Any] | None,
        *,
        channel: str | None = None,
        op: str | None = None,
    ) -> tuple[dict[str, Any], list[_EventSubscriber], asyncio.AbstractEventLoop | None] | None:
        with self._lock:
            if self._closed:
                return None
            self._seq += 1
            seq = self._seq
            clean_topic = str(topic or "core").strip().lower() or "core"
            clean_type = str(event_type or "update")
            clean_payload = dict(payload or {})
            ev_channel = normalize_event_channel(
                channel if channel is not None else clean_payload.get("channel")
            )
            ev_op = str(op or clean_payload.get("op") or clean_type)
            ev_data = (
                dict(clean_payload["data"])
                if isinstance(clean_payload.get("data"), dict)
                else clean_payload
            )
            now_ts = time.time()
            item: dict[str, Any] = {
                "v": 1,
                "id": f"{self._epoch}:{seq}",
                "epoch": self._epoch,
                "seq": seq,
                "channel": ev_channel,
                "ts": now_ts,
                "topic": clean_topic,
                "op": ev_op,
                "data": ev_data,
                # 兼容旧版 /admin 与浏览器扩展 bg_sse.js
                "type": clean_type,
                "payload": clean_payload,
            }
            if clean_type == "agent_task_terminal" and clean_payload.get("task_id"):
                item["task"] = clean_payload
            self._ring.append(item)
            targets = [
                sub
                for sub in self._subscribers
                if self._topic_matches(sub.topics, clean_topic)
                and self._channel_matches(sub.channel, ev_channel)
            ]
        try:
            caller_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            caller_loop = None
        return item, targets, caller_loop

    def replay_since(
        self,
        last_event_id: str | None,
        topics: Iterable[str] | None = None,
        *,
        channel: str | None = None,
    ) -> tuple[bool, list[dict[str, Any]]]:
        """根据客户端重连携带的 Last-Event-ID (<epoch>:<seq>) 计算断线补推。

        返回 (needs_resync, events_to_replay)。
        """
        raw = str(last_event_id or "").strip()
        if not raw:
            return False, []
        parts = raw.split(":", 1)
        if len(parts) != 2:
            return True, []
        try:
            req_epoch = int(parts[0])
            req_seq = int(parts[1])
        except ValueError:
            return True, []
        if req_epoch != self._epoch or req_seq < 0:
            return True, []

        norm_topics = frozenset(
            str(t).strip().lower() for t in (topics or ()) if str(t).strip()
        )
        norm_channel = normalize_filter_channel(channel)
        with self._lock:
            current_seq = self._seq
            if req_seq > current_seq:
                return True, []
            if req_seq == current_seq:
                return False, []
            if not self._ring:
                return True, []
            oldest_seq = int(self._ring[0]["seq"])
            # 若请求 seq 早于环形缓冲最早保留的前一条，说明已有事件溢出丢失，必须 resync
            if req_seq < oldest_seq - 1:
                return True, []
            missed = [
                dict(ev)
                for ev in self._ring
                if int(ev["seq"]) > req_seq
                and self._topic_matches(norm_topics, str(ev.get("topic") or "core"))
                and self._channel_matches(norm_channel, ev.get("channel"))
            ]
        return False, missed

    def publish(
        self,
        topic: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
        *,
        channel: str | None = None,
        op: str | None = None,
    ) -> int:
        """向订阅了对应 topic 的所有客户端非阻塞投递事件（支持任意同步线程安全调用）。"""
        prepared = self._prepare_publish(
            topic,
            event_type,
            payload,
            channel=channel,
            op=op,
        )
        if prepared is None:
            return 0
        item, targets, caller_loop = prepared
        delivered = 0
        for sub in targets:
            delivered += 1
            if sub.loop is not None and sub.loop is not caller_loop:
                try:
                    sub.loop.call_soon_threadsafe(self._enqueue_nowait, sub, item)
                except RuntimeError:
                    pass
            else:
                self._enqueue_nowait(sub, item)
        return delivered

    def publish_global_log(
        self,
        lines: Iterable[str],
        *,
        channel: str = "all",
        op: str = "append",
    ) -> None:
        """将全局日志行加入 250ms 合批缓冲，到期合并为单条 global_logs 事件发布。"""
        clean_lines = [str(line) for line in lines if str(line)]
        if not clean_lines:
            return
        with self._lock:
            if self._closed:
                return
        key = (str(channel or "all"), str(op or "append"))
        with self._log_batch_lock:
            buf = self._log_batch_buffers.setdefault(key, [])
            buf.extend(clean_lines)
            if self._log_batch_timer is None:
                timer = threading.Timer(self._log_batch_interval_s, self.flush_global_logs)
                timer.daemon = True
                self._log_batch_timer = timer
                timer.start()

    def flush_global_logs(self) -> int:
        """立即刷新所有待合批的 global_logs 事件并推送到总线。"""
        with self._log_batch_lock:
            if self._log_batch_timer is not None:
                self._log_batch_timer.cancel()
                self._log_batch_timer = None
            pending = list(self._log_batch_buffers.items())
            self._log_batch_buffers.clear()

        total_delivered = 0
        for (ch, op), lines in pending:
            if not lines:
                continue
            total_delivered += self.publish(
                "global_logs",
                f"global_logs:{op}",
                {"channel": ch, "op": op, "lines": lines},
                channel=ch,
                op=op,
            )
        return total_delivered
