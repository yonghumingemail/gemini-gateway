"""登录失败限速：给公网 /login 加一道减速带。

为什么需要：/login 经 Funnel 直接暴露在公网。口令本身是 32 字符随机串
（约 192 bit），暴力破解在密码学上不成立，所以这里挡的不是"猜中口令"，
而是两件别的事：
  1. 无限次失败请求会持续消耗本机资源；
  2. 成片的登录失败是"口令可能已泄露、有人在试"的唯一异常信号。
没有限速，这个信号会被噪声淹没，也没法据此告警。

为什么按 IP 计数而不是全局计数：全局阈值会让一个恶意来源把主人自己
锁在门外，等于把限速变成拒绝服务的手段。

窗口实现用滑动窗口（记下每次失败的时刻，每次判前先剔除过期记录），
而不是固定窗口计数器——固定窗口存在"窗口边界前后各打满一次"就能
把有效速率翻倍的漏洞。
"""
from __future__ import annotations

import threading
import time

# 5 次 / 60 秒：正常人手误最多连错两三次，5 次留足余量；
# 而每秒一次的暴力尝试会在第 6 次被挡，速率被压到 5 次/分钟以下。
DEFAULT_MAX_FAILURES = 5
DEFAULT_WINDOW_S = 60.0

# 被记录的来源 IP 上限。超出后先清理已无有效记录的空条目，
# 仍超出就整体丢掉最早的一批，避免被大量伪造来源撑爆内存。
_MAX_TRACKED_IPS = 2048


class LoginThrottle:
    def __init__(
        self,
        max_failures: int = DEFAULT_MAX_FAILURES,
        window_s: float = DEFAULT_WINDOW_S,
    ) -> None:
        self._max_failures = max_failures
        self._window_s = window_s
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, ip: str, now: float) -> list[float]:
        """剔除窗口外的失败记录，返回仍在窗口内的列表（原地更新）。"""
        stamps = [t for t in self._failures.get(ip, []) if now - t < self._window_s]
        if stamps:
            self._failures[ip] = stamps
        else:
            self._failures.pop(ip, None)
        return stamps

    def blocked_for(self, ip: str) -> float:
        """还需要等待多少秒才能再试。返回 0 表示放行。"""
        now = time.monotonic()
        with self._lock:
            stamps = self._prune(ip, now)
            if len(stamps) < self._max_failures:
                return 0.0
            # 最早的一次失败滑出窗口时，就重新获得一次尝试机会。
            return max(0.0, self._window_s - (now - stamps[0]))

    def _evict_if_needed(self, now: float) -> None:
        if len(self._failures) > _MAX_TRACKED_IPS:
            # 先全量清理已过窗记录，再优先淘汰未达封锁阈值的 IP，防止大量伪造/轮换源 IP 挤出封锁中的条目
            for key in list(self._failures):
                self._prune(key, now)
            if len(self._failures) > _MAX_TRACKED_IPS:
                for key in [
                    k for k, v in list(self._failures.items())
                    if len(v) < self._max_failures
                ]:
                    self._failures.pop(key, None)
                    if len(self._failures) <= _MAX_TRACKED_IPS:
                        break
            if len(self._failures) > _MAX_TRACKED_IPS:
                for key in list(self._failures)[: len(self._failures) - _MAX_TRACKED_IPS]:
                    self._failures.pop(key, None)

    def check_and_record(self, ip: str) -> float:
        """单锁原子操作：检查是否已达限流上限；已封禁返回剩余等待秒数，未封禁则原子记录本次计数并返回 0.0。"""
        now = time.monotonic()
        with self._lock:
            stamps = self._prune(ip, now)
            if len(stamps) >= self._max_failures:
                if stamps:
                    return max(0.0, self._window_s - (now - stamps[0]))
                return max(0.0, self._window_s)
            stamps.append(now)
            self._failures[ip] = stamps
            self._evict_if_needed(now)
            return 0.0

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            stamps = self._prune(ip, now)
            stamps.append(now)
            self._failures[ip] = stamps
            self._evict_if_needed(now)

    def reset(self, ip: str) -> None:
        """登录成功后清零：不惩罚"错了几次但最终想起来"的正常使用。"""
        with self._lock:
            self._failures.pop(ip, None)
