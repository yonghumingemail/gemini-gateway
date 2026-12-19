"""v3.1 Phase 2-A：5 态项目文件树内存索引（ProjectFileIndex）。

核心设计：
- 5 态状态机：COLD -> WARMING -> READY <-> STALE -> EVICTED；
- 安全过滤前置：全量扫描、增量 watcher 事件与 RYOW 本地写入统一跳过
  `_SKIP_DIRS`、符号链接 / Windows NTFS Junction 与 `path_guard.is_sensitive_walk_path`；
- 纯内存查询：仅在 `READY` 状态命中，`COLD`/`WARMING`/`STALE`/`EVICTED` 均无阻塞返回 `None`；
- 写后即读一致性（RYOW）：`notify_local_write` 同步刷新内存表并触发失效回调；
- Windows `ReadDirectoryChangesW` 溢出自愈与句柄治理：单批事件数超阈值或 watcher 异常时
  立即置 `STALE`，防抖 `debounce_s` 后后台全量重扫恢复 `READY`；`stop()` 立即释放目录句柄。
"""
from __future__ import annotations

import bisect
import fnmatch
import heapq
import logging
import os
import stat
import threading
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from itertools import islice
from pathlib import Path
from typing import Callable, Iterator, Sequence, TypeVar

from fs_common import (
    _DEFAULT_LIST_ENTRIES,
    _MAX_LIST_ENTRIES,
    _SKIP_DIRS,
    _UNITY_ASSET_EXTS,
)
from path_guard import (
    _GATEWAY_ROOT,
    PathEscapeError,
    _is_link_or_junction,
    is_cloud_placeholder,
    is_sensitive_path,
    is_sensitive_walk_path,
    resolve_safe_path,
)

try:
    import gw_core as _gw_core  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - 原生扩展缺失时自动回退纯 Python 扫描
    _gw_core = None

try:
    import watchfiles as _watchfiles  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - 可选依赖缺失时优雅降级
    _watchfiles = None

_Snapshot = TypeVar("_Snapshot")
_LOGGER = logging.getLogger("gemini_gateway.v3_index.file_index")

_DEFAULT_MAX_INDEX_ENTRIES = 150_000
_DEFAULT_DEGRADED_TTL_S = 10.0


def _resolve_max_entries(max_entries: int | None) -> int:
    """解析单项目索引条目熔断上限（构造参数 > 环境变量 GW_INDEX_MAX_ENTRIES > 默认 150_000）。"""
    if max_entries is not None:
        return max(1, int(max_entries))
    raw = os.environ.get("GW_INDEX_MAX_ENTRIES", "").strip()
    if raw:
        try:
            val = int(raw)
            if val > 0:
                return val
        except ValueError:
            pass
    return _DEFAULT_MAX_INDEX_ENTRIES


class IndexState(str, Enum):
    """文件树索引 5 态状态机。"""

    COLD = "COLD"
    WARMING = "WARMING"
    READY = "READY"
    STALE = "STALE"
    EVICTED = "EVICTED"


@dataclass(frozen=True, slots=True)
class FileEntry:
    """单个文件或目录的内存索引条目。"""

    rel_path: str
    kind: str  # "file" | "dir"
    size: int
    mtime_ns: int
    depth: int


class _ScanResult(tuple):
    """(scanned, truncated) 二元组，兼容既有测试对 _scan_tree_on_disk 返回值做成员断言。"""

    def __new__(cls, scanned: dict[str, FileEntry] | None, truncated: bool) -> "_ScanResult":
        return super().__new__(cls, (scanned, bool(truncated)))

    def __contains__(self, item: object) -> bool:
        scanned = self[0]
        if isinstance(scanned, dict) and isinstance(item, str):
            return item in scanned
        return super().__contains__(item)


def _normalize_rel_path(rel_path: str) -> str:
    """规范化相对路径为无首尾斜杠的 POSIX 格式；非法路径返回空串。"""
    raw = (rel_path or "").strip().replace("\\", "/")
    while raw.startswith("./"):
        raw = raw[2:]
    raw = raw.strip("/")
    if not raw or raw == ".":
        return ""
    parts = [p for p in raw.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return ""
    # 拒绝带盘符的 Windows 绝对路径（如 C:/foo）
    if ":" in parts[0]:
        return ""
    return "/".join(parts)


def _has_skipped_part(rel_path: str) -> bool:
    """检查相对路径中是否包含任何应跳过的目录名（大小写不敏感）。"""
    return any(part.lower() in _SKIP_DIRS for part in rel_path.split("/"))


def _parent_paths(path: str) -> Iterator[str]:
    """Yield each ancestor from the outermost directory down to the immediate parent."""
    end = path.find("/")
    while end >= 0:
        yield path[:end]
        end = path.find("/", end + 1)


class _IndexDeltas:
    """每项目一条增量流：在文件树提交时排队，锁外按提交顺序同步应用。"""

    def __init__(self, apply: Callable[[list[str], set[str]], None]) -> None:
        self._apply = apply
        self._pending: deque[tuple[list[str], set[str]]] = deque()
        self._drain_lock = threading.RLock()

    def stage(self, paths: list[str], deleted: set[str]) -> None:
        # 仅追加，不等待原生 IO；调用方已持有本批文件树/建树锁。
        self._pending.append((paths, deleted))

    def flush(self) -> None:
        # 后到的通知可以代为应用尚未派发的前序批次，不等待原线程恢复。
        with self._drain_lock:
            while self._pending:
                self._apply(*self._pending.popleft())


class ProjectFileIndex:
    """单个项目的常驻内存文件树索引。"""

    def __init__(
        self,
        root: Path,
        *,
        overflow_threshold: int = 500,
        debounce_s: float = 0.5,
        idle_ttl_s: float = 1800.0,
        on_invalidate: Callable[[list[str]], None] | None = None,
        deltas: _IndexDeltas | None = None,
        max_index_depth: int = 64,
        enable_watcher: bool = True,
        degraded_ttl_s: float = _DEFAULT_DEGRADED_TTL_S,
        max_entries: int | None = None,
    ) -> None:
        self.root: Path = Path(os.path.realpath(root))
        self.overflow_threshold: int = max(1, int(overflow_threshold))
        self.debounce_s: float = max(0.01, float(debounce_s))
        self.idle_ttl_s: float = max(0.0, float(idle_ttl_s))
        self.max_index_depth: int = max(0, int(max_index_depth))
        self._enable_watcher: bool = bool(enable_watcher)
        self.degraded_ttl_s: float = max(0.0, float(degraded_ttl_s))
        self.max_entries: int = _resolve_max_entries(max_entries)

        self._lock = threading.RLock()
        self._state: IndexState = IndexState.COLD
        self._entries: dict[str, FileEntry] = {}
        self._sorted_entries: list[FileEntry] = []
        self._sorted_paths: list[str] = []
        self._sorted_dirty: bool = False
        self._file_count: int = 0
        self._dir_count: int = 0
        self._last_access_mono: float = time.monotonic()
        self._last_scan_mono: float = 0.0
        self._generation: int = 0
        # RYOW 单调写序号：用于 CAS 校验防止旧全量扫描覆盖较新的本地写入（防 ABA）
        self._write_seq: int = 0
        # 索引变更单调序号：任何目录/文件增删改、重扫提交或 STALE 均递增，用于 >512 目录 Git 锚点
        self._mutation_seq: int = 0

        # 扫描期间到达的 RYOW 变更缓冲，扫描结束后重放保证不丢写
        self._scanning: bool = False
        self._scan_epoch = 0
        self._pending_updates: set[str] = set()
        self._pending_deletes: set[str] = set()

        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._warm_thread: threading.Thread | None = None
        self._watcher_thread: threading.Thread | None = None
        self._watcher_gen: int = 0
        self._rescan_timer: threading.Timer | None = None

        self._deltas = deltas
        # 仅在 watcher 锁外探测期间保留尚未被其它提交覆盖的路径。
        self._watch_probes: dict[object, set[str]] = {}
        self._invalidators: list[Callable[[list[str]], None]] = []
        if on_invalidate is not None:
            self._invalidators.append(on_invalidate)

        self._watcher_backend: str = "none"
        self._degraded: bool = False
        self._logged_watcher_state: tuple[str, bool] | None = None
        self._scan_truncated: bool = False
        self._overflow_count: int = 0
        self._rescan_count: int = 0
        self._last_error: str = ""

    # ------------------------------------------------------------------
    # 属性与只读状态
    # ------------------------------------------------------------------

    @property
    def state(self) -> IndexState:
        with self._lock:
            return self._state

    @property
    def last_access_mono(self) -> float:
        with self._lock:
            return self._last_access_mono

    @property
    def write_seq(self) -> int:
        with self._lock:
            return self._write_seq

    def touch(self, now_mono: float | None = None) -> None:
        with self._lock:
            self._last_access_mono = time.monotonic() if now_mono is None else float(now_mono)

    def wait_ready(self, timeout_s: float) -> bool:
        """短等待冷启动预热就绪；超时或扫描失败时安全返回 False，绝不挂死。"""
        if timeout_s <= 0:
            return self.state == IndexState.READY
        ev = self._ready_event
        ev.wait(timeout=timeout_s)
        return self.state == IndexState.READY

    def add_invalidator(self, callback: Callable[[list[str]], None]) -> None:
        with self._lock:
            if callback not in self._invalidators:
                self._invalidators.append(callback)

    def remove_invalidator(self, callback: Callable[[list[str]], None]) -> None:
        with self._lock:
            try:
                self._invalidators.remove(callback)
            except ValueError:
                pass

    def stats(self) -> dict:
        with self._lock:
            age_s = max(0.0, time.monotonic() - self._last_access_mono)
            return {
                "root": str(self.root),
                "state": self._state.value,
                "entry_count": len(self._entries),
                "file_count": self._file_count,
                "dir_count": self._dir_count,
                "watcher_backend": self._watcher_backend,
                "degraded": self._degraded,
                "truncated": self._scan_truncated,
                "max_entries": self.max_entries,
                "overflow_count": self._overflow_count,
                "rescan_count": self._rescan_count,
                "last_access_age_s": round(age_s, 3),
                "last_error": self._last_error,
            }

    def _snapshot(
        self, capture: Callable[[], _Snapshot], *, refresh_expired: bool = False,
    ) -> _Snapshot | None:
        """Capture under lock; only user queries touch a stale index and schedule its refresh."""
        with self._lock:
            now = time.monotonic()
            if refresh_expired:
                self._last_access_mono = now
            if self._state != IndexState.READY:
                return None
            if not self._degraded or now - self._last_scan_mono < self.degraded_ttl_s:
                self._last_access_mono = now
                return capture()
            gen, stop_ev = self._generation, self._stop_event
        if refresh_expired:
            self._mark_stale_and_schedule_rescan(reason="degraded_ttl_expired", stop_ev=stop_ev, gen=gen)
        return None

    def get_ready_entries_ref(self) -> dict[str, FileEntry] | None:
        """FileEntry 不可变，浅拷贝可避免调用方遍历过程中字典变化。"""
        return self._snapshot(lambda: self._entries.copy())

    def search_snapshot(self) -> tuple[str | None, list[str]] | None:
        """文件范围和锚点必须来自同一次提交，不能先放锁再遍历。"""
        result = self._snapshot(lambda: (
            self.get_anchor_token(),
            [rel for rel, entry in self._entries.items() if entry.kind == "file"],
        ))
        if result is not None and self._deltas is not None:
            # 文件树已提交时，前一个写线程可能尚未向原生索引应用增量。
            self._deltas.flush()
        return result

    def get_anchor_token(self) -> str | None:
        """仅当索引处于 READY、watchfiles 实时监听且未降级/截断时，返回单调锚点令牌。"""
        with self._lock:
            if (
                self._state != IndexState.READY
                or self._watcher_backend != "watchfiles"
                or self._degraded
                or self._scan_truncated
            ):
                return None
            return f"idx:{self._generation}:{self._mutation_seq}:{self._overflow_count}"

    def snapshot_entries_values(self) -> list[FileEntry] | None:
        """若处于 READY 态且未降级超期，在锁内返回 _entries.values() 的浅快照列表。"""
        return self._snapshot(lambda: list(self._entries.values()))

    # ------------------------------------------------------------------
    # 生命周期：预热 / 监听 / 停止
    # ------------------------------------------------------------------

    def start_warming(self) -> bool:
        """非阻塞启动后台预热（仅 COLD / EVICTED 态触发）。"""
        with self._lock:
            if self._state not in (IndexState.COLD, IndexState.EVICTED):
                return False
            self._stop_event.set()
            stop_ev = threading.Event()
            self._stop_event = stop_ev
            self._ready_event.clear()
            self._state = IndexState.WARMING
            self._generation += 1
            gen = self._generation
            self._last_access_mono = time.monotonic()
            t = threading.Thread(
                target=self._warm_worker,
                args=(gen, stop_ev),
                name=f"gw-idx-warm-{self.root.name}",
                daemon=True,
            )
            self._warm_thread = t
        t.start()
        return True

    def warm_sync(self) -> bool:
        """同步执行一次全量扫描并进入 READY（供显式预热或测试使用）。"""
        with self._lock:
            self._stop_event.set()
            stop_ev = threading.Event()
            self._stop_event = stop_ev
            self._ready_event.clear()
            self._state = IndexState.WARMING
            self._generation += 1
            gen = self._generation
            self._last_access_mono = time.monotonic()
        return self._warm_worker(gen, stop_ev)

    def stop(self) -> None:
        """立刻触发 stop_event 释放 Windows 目录句柄并将状态置为 EVICTED。"""
        with self._lock:
            self._stop_event.set()
            old_ready_ev = self._ready_event
            self._ready_event = threading.Event()
            self._generation += 1
            timer = self._rescan_timer
            self._rescan_timer = None
            watcher = self._watcher_thread
            self._watcher_thread = None
            self._watcher_gen = 0
            warmer = self._warm_thread
            self._warm_thread = None
            self._state = IndexState.EVICTED
            self._entries.clear()
            self._sorted_entries = []
            self._sorted_paths = []
            self._sorted_dirty = False
            self._file_count = 0
            self._dir_count = 0
            self._pending_updates.clear()
            self._pending_deletes.clear()
            self._scanning = False
            self._watcher_backend = "none"
            self._degraded = False
            self._logged_watcher_state = None
            self._scan_truncated = False

        old_ready_ev.set()
        if timer is not None:
            try:
                timer.cancel()
            except Exception:
                pass
        cur = threading.current_thread()
        if watcher is not None and watcher.is_alive() and watcher is not cur:
            watcher.join(timeout=1.5)
        if warmer is not None and warmer.is_alive() and warmer is not cur:
            warmer.join(timeout=1.5)

    def _warm_worker(self, gen: int, stop_ev: threading.Event) -> bool:
        ok = self._run_full_scan(gen, stop_ev)
        if ok:
            self._ensure_watcher_started(gen, stop_ev)
        return ok

    # ------------------------------------------------------------------
    # 安全检查与扫描引擎
    # ------------------------------------------------------------------

    def _inspect_path(self, rel_path: str) -> FileEntry | None:
        """对单条相对路径执行安全检查 + lstat，非法/跳过/敏感/链接返回 None。"""
        rel_norm = _normalize_rel_path(rel_path)
        if not rel_norm or _has_skipped_part(rel_norm):
            return None

        cur = self.root
        try:
            for part in rel_norm.split("/"):
                cur = cur / part
                if _is_link_or_junction(cur):
                    return None
            if is_cloud_placeholder(cur):
                return None
            st = os.lstat(cur)
            is_dir = stat.S_ISDIR(st.st_mode)
            if is_dir:
                if _is_link_or_junction(cur) or cur.name.lower() in _SKIP_DIRS:
                    return None
            elif not stat.S_ISREG(st.st_mode):
                return None
        except OSError:
            return None
        if is_sensitive_walk_path(cur):
            return None
        return FileEntry(
            rel_norm, "dir" if is_dir else "file", 0 if is_dir else st.st_size,
            st.st_mtime_ns, rel_norm.count("/"),
        )

    def _scan_tree_on_disk(
        self,
        stop_ev: threading.Event | None = None,
    ) -> tuple[dict[str, FileEntry] | None, bool]:
        """优先走 gw_core 多线程 jwalk 扫描（零 isjunction syscall + 跳过云占位符），不可用时回退 os.scandir。"""
        if not self.root.is_dir():
            return _ScanResult({}, False)

        ev = stop_ev if stop_ev is not None else self._stop_event
        if ev.is_set():
            return _ScanResult(None, False)

        if _gw_core is not None:
            try:
                raw_entries, truncated = _gw_core.scan_tree(
                    str(self.root),
                    max_depth=self.max_index_depth,
                    max_entries=self.max_entries,
                    skip_dirs=list(_SKIP_DIRS),
                    gateway_root=str(_GATEWAY_ROOT),
                )
                if ev.is_set():
                    return _ScanResult(None, False)
                if truncated:
                    return _ScanResult(None, True)
                return _ScanResult({row[0]: FileEntry(*row) for row in raw_entries}, False)
            except Exception as exc:
                _LOGGER.debug("gw_core.scan_tree 回退至 Python scandir: %s", exc)

        scanned: dict[str, FileEntry] = {}
        for entry in self._walk_entries([(self.root, "", 0)], ev):
            if len(scanned) >= self.max_entries:
                return _ScanResult(None, True)
            scanned[entry.rel_path] = entry
        return _ScanResult(None if ev.is_set() else scanned, False)

    def _walk_entries(
        self, stack: list[tuple[Path, str, int]], stop_ev: threading.Event,
    ) -> Iterator[FileEntry]:
        """Shared Python fallback and bounded incremental scan. Never descend through links."""
        isjunction = getattr(os.path, "isjunction", None)
        while stack and not stop_ev.is_set():
            directory, prefix, depth = stack.pop()
            if depth > self.max_index_depth:
                continue
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        if stop_ev.is_set():
                            return
                        path = Path(entry.path)
                        try:
                            if entry.is_symlink():
                                continue
                            is_dir = entry.is_dir(follow_symlinks=False)
                            if is_dir:
                                if entry.name.lower() in _SKIP_DIRS:
                                    continue
                                junction = isjunction(entry.path) if isjunction is not None else _is_link_or_junction(path)
                                if junction:
                                    continue
                            elif not entry.is_file(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        if is_sensitive_walk_path(path):
                            continue
                        try:
                            st = entry.stat(follow_symlinks=False)
                            mtime, size = st.st_mtime_ns, 0 if is_dir else st.st_size
                        except OSError:
                            mtime, size = 0, 0 if is_dir else -1
                        rel = f"{prefix}/{entry.name}" if prefix else entry.name
                        yield FileEntry(rel, "dir" if is_dir else "file", size, mtime, depth)
                        if is_dir and depth < self.max_index_depth:
                            stack.append((path, rel, depth + 1))
            except OSError:
                continue

    def _run_full_scan(
        self,
        gen: int,
        stop_ev: threading.Event | None = None,
    ) -> bool:
        """执行全量扫描并原子提交，重放扫描期间并发到达的 RYOW/watcher 变更。"""
        with self._lock:
            ev = stop_ev if stop_ev is not None else self._stop_event
            if ev.is_set() or gen != self._generation:
                return False
            self._scan_epoch += 1
            scan_epoch = self._scan_epoch
            self._scanning = True
            self._scan_truncated = False
            self._pending_updates.clear()
            self._pending_deletes.clear()

        try:
            raw_scan = self._scan_tree_on_disk(ev)
            if isinstance(raw_scan, tuple) and len(raw_scan) == 2:
                scanned, scan_truncated = raw_scan
            else:
                scanned, scan_truncated = raw_scan, False
        except Exception as exc:  # pragma: no cover - 防御性兜底
            _LOGGER.warning("ProjectFileIndex 全量扫描失败 %s: %s", self.root, exc)
            with self._lock:
                if gen == self._generation and scan_epoch == self._scan_epoch:
                    self._scanning = False
                    self._last_error = str(exc)
                    if not ev.is_set():
                        self._state = IndexState.STALE
                    self._ready_event.set()
            return False

        if scanned is None:
            with self._lock:
                if gen == self._generation and scan_epoch == self._scan_epoch:
                    self._scanning = False
                    self._scan_truncated = bool(scan_truncated)
                    if self._scan_truncated and not ev.is_set():
                        # 截断清空文件表时一并驱逐 trigram 缓存，避免残留陈旧检索池。
                        if hasattr(_gw_core, "trigram_evict"):
                            try:
                                _gw_core.trigram_evict(str(self.root))
                            except Exception as exc:  # pragma: no cover - 回调隔离
                                _LOGGER.debug("ProjectFileIndex trigram_evict 异常 %s: %s", self.root, exc)
                        self._entries = {}
                        self._sorted_entries = []
                        self._sorted_paths = []
                        self._sorted_dirty = False
                        self._file_count = 0
                        self._dir_count = 0
                        self._state = IndexState.STALE
                        self._last_error = f"max_entries_exceeded:{self.max_entries}"
                    self._ready_event.set()
            return False

        with self._lock:
            if ev.is_set() or gen != self._generation or scan_epoch != self._scan_epoch:
                if gen == self._generation and scan_epoch == self._scan_epoch:
                    self._scanning = False
                    self._ready_event.set()
                return False

            self._scan_truncated = False
            pending_upd = list(self._pending_updates)
            pending_del = list(self._pending_deletes)
            self._pending_updates.clear()
            self._pending_deletes.clear()
            self._scanning = False

            # 重扫没有逐路径的增量事件，旧内容池必须在 READY 可见之前失效。
            if self._last_scan_mono and hasattr(_gw_core, "trigram_evict"):
                try:
                    _gw_core.trigram_evict(str(self.root))
                except Exception as exc:  # pragma: no cover - 回调隔离
                    _LOGGER.debug("ProjectFileIndex trigram_evict 异常 %s: %s", self.root, exc)
            self._entries = scanned
            file_count = sum(1 for e in scanned.values() if e.kind == "file")
            self._file_count = file_count
            self._dir_count = len(scanned) - file_count
            # 重放扫描期间到达的本地写入/删除与 watcher 变更，确保 write_seq CAS 语义不丢写、不发生 ABA 覆盖
            for rel in pending_del:
                self._remove_entry_locked(rel)
            for rel in pending_upd:
                self._upsert_entry_locked(rel)

            # Keep every concurrent increment and add one for this successful scan.
            self._write_seq += 1
            self._mutation_seq += 1

            self._sorted_dirty = True
            self._ensure_sorted_locked()
            self._last_scan_mono = time.monotonic()
            self._last_error = ""
            if self._enable_watcher and _watchfiles is None:
                self._watcher_backend = "fallback"
                self._degraded = True
            self._state = IndexState.READY
            self._ready_event.set()
            return True

    def _ensure_sorted_locked(self) -> tuple[list[FileEntry], list[str]]:
        if self._sorted_dirty:
            entries_sorted = sorted(self._entries.values(), key=lambda e: e.rel_path)
            self._sorted_entries = entries_sorted
            self._sorted_paths = [e.rel_path for e in entries_sorted]
            self._sorted_dirty = False
        return self._sorted_entries, self._sorted_paths

    def _change_count_locked(self, entry: FileEntry, delta: int) -> None:
        if entry.kind == "file":
            self._file_count += delta
        else:
            self._dir_count += delta

    def _drop_children_locked(self, rel: str) -> bool:
        prefix = rel + "/"
        children = [key for key in self._entries if key.startswith(prefix)]
        for key in children:
            self._change_count_locked(self._entries.pop(key), -1)
        if children:
            self._sorted_dirty = True
        return bool(children)

    def _put_entry_locked(self, entry: FileEntry) -> None:
        old = self._entries.get(entry.rel_path)
        if old is None or old.kind != entry.kind:
            if old is not None:
                self._change_count_locked(old, -1)
                if old.kind == "dir":
                    self._drop_children_locked(entry.rel_path)
            self._change_count_locked(entry, 1)
        self._entries[entry.rel_path] = entry

    def _remove_entry_locked(self, rel_norm: str) -> bool:
        old = self._entries.pop(rel_norm, None)
        if old is not None:
            self._change_count_locked(old, -1)
            self._sorted_dirty = True
        if old is None or old.kind == "dir":
            return self._drop_children_locked(rel_norm) or old is not None
        return True

    def _apply_inspected_entry_locked(
        self,
        entry: FileEntry,
        parent_entries: dict[str, FileEntry | None] | None = None,
    ) -> None:
        """锁内仅执行纯内存条目写入与祖先目录补齐，不触发任何文件系统 IO。"""
        old = self._entries.get(entry.rel_path)
        can_in_place = old is not None and not self._sorted_dirty and old.kind == entry.kind
        self._put_entry_locked(entry)
        # 补齐缺失的祖先目录条目，确保按目录查询时结构完整
        added_parent = False
        if parent_entries:
            for parent_rel in _parent_paths(entry.rel_path):
                if parent_rel in self._entries:
                    continue
                parent_entry = parent_entries.get(parent_rel)
                if parent_entry is not None and parent_entry.kind == "dir":
                    self._put_entry_locked(parent_entry)
                    added_parent = True
        if can_in_place and not added_parent:
            pos = bisect.bisect_left(self._sorted_paths, entry.rel_path)
            if (
                pos < len(self._sorted_paths)
                and self._sorted_paths[pos] == entry.rel_path
                and pos < len(self._sorted_entries)
            ):
                self._sorted_entries[pos] = entry
                return
        self._sorted_dirty = True

    def _upsert_entry_locked(self, rel_norm: str) -> bool:
        entry = self._inspect_path(rel_norm)
        if entry is None:
            return self._remove_entry_locked(rel_norm)

        parent_entries = {
            rel: self._inspect_path(rel) for rel in _parent_paths(entry.rel_path)
            if rel not in self._entries
        }
        self._apply_inspected_entry_locked(entry, parent_entries)
        return True

    # ------------------------------------------------------------------
    # 纯内存查询（仅 READY 态命中）
    # ------------------------------------------------------------------

    def query_list_files(
        self,
        *,
        max_depth: int = 4,
        subpath: str = "",
        glob: str = "",
        sort_by: str = "name",
        max_entries: int = _DEFAULT_LIST_ENTRIES,
        offset: int = 0,
    ) -> dict | None:
        """纯内存列目录；非 READY 态或降级模式超过 degraded_ttl_s 返回 None 回落 os.scandir。"""
        snapshot = self._snapshot(self._ensure_sorted_locked, refresh_expired=True)
        if snapshot is None:
            return None
        sorted_snapshot, sorted_paths = snapshot

        clean_sub = (subpath or "").strip()
        sub_rel = ""
        if clean_sub:
            try:
                scan_root = resolve_safe_path(self.root, clean_sub)
            except PathEscapeError as exc:
                return {"ok": False, "error": str(exc)}
            if is_sensitive_path(self.root, scan_root):
                return {"ok": False, "error": f"目标属于受保护的敏感路径，拒绝列出：{clean_sub}"}
            if not scan_root.is_dir():
                return {"ok": False, "error": f"子目录不存在：{clean_sub}"}
            rel_obj = scan_root.relative_to(self.root).as_posix()
            sub_rel = "" if rel_obj == "." else rel_obj

        sub_prefix = f"{sub_rel}/" if sub_rel else ""
        # Scan depth is root-relative; list_files depth starts again at the subdirectory.
        if sub_prefix.count("/") + max_depth > self.max_index_depth:
            return None
        sub_prefix_len = len(sub_prefix)
        clean_glob = (glob or "").strip()
        glob_has_slash = "/" in clean_glob
        sort_mode = (sort_by or "name").strip().lower()
        if sort_mode not in ("name", "mtime"):
            sort_mode = "name"
        cap = max(1, min(int(max_entries or _DEFAULT_LIST_ENTRIES), _MAX_LIST_ENTRIES))
        start_offset = max(0, int(offset or 0))

        start_idx = bisect.bisect_left(sorted_paths, sub_prefix) if sub_prefix else 0
        def _matches() -> Iterator[FileEntry]:
            for i in range(start_idx, len(sorted_snapshot)):
                entry = sorted_snapshot[i]
                if sub_prefix and not entry.rel_path.startswith(sub_prefix):
                    break
                relative = entry.rel_path[sub_prefix_len:]
                depth = relative.count("/") if sub_prefix else entry.depth
                if depth > max_depth:
                    continue
                if clean_glob:
                    target = relative if glob_has_slash else entry.rel_path.rsplit("/", 1)[-1]
                    if entry.kind != "file" or not fnmatch.fnmatch(target, clean_glob):
                        continue
                yield entry

        # One extra entry identifies truncation. Name order can stop early; mtime needs all candidates.
        if start_offset >= len(sorted_snapshot):
            selected: list[FileEntry] = []
        elif sort_mode == "name":
            selected = list(islice(_matches(), start_offset, start_offset + cap + 1))
        else:
            top = heapq.nlargest(
                start_offset + cap + 1,
                _matches(),
                key=lambda item: (item.mtime_ns, item.rel_path),
            )
            selected = top[start_offset:start_offset + cap + 1]
        truncated = len(selected) > cap
        if truncated:
            selected.pop()

        entries_out: list[dict] = []
        for e in selected:
            item: dict = {"path": e.rel_path, "type": e.kind}
            if e.kind == "file":
                item["size"] = e.size
            entries_out.append(item)

        result: dict = {
            "ok": True,
            "root": str(self.root),
            "count": len(entries_out),
            "truncated": truncated,
            "next_offset": start_offset + len(entries_out) if truncated else None,
            "entries": entries_out,
            "engine": "index_daemon",
        }
        if sort_mode == "mtime":
            result["mtime_scope"] = "index_complete"
        return result

    def query_recent_files(
        self,
        limit: int = 12,
        max_depth: int | None = None,
        *,
        exclude_unity_assets: bool = False,
    ) -> list[str] | None:
        """毫秒级获取全局近期修改文件列表；非 READY 态或降级超期返回 None。"""
        entries_snapshot = self._snapshot(lambda: list(self._entries.values()), refresh_expired=True)
        if entries_snapshot is None:
            return None

        cap = max(0, int(limit))
        if cap == 0:
            return []

        candidates: list[FileEntry] = []
        for e in entries_snapshot:
            if e.kind != "file":
                continue
            if _has_skipped_part(e.rel_path):
                continue
            if max_depth is not None and e.depth > max_depth:
                continue
            if exclude_unity_assets:
                dot_idx = e.rel_path.rfind(".")
                if dot_idx != -1 and e.rel_path[dot_idx:].lower() in _UNITY_ASSET_EXTS:
                    continue
            candidates.append(e)

        top = heapq.nlargest(cap, candidates, key=lambda item: (item.mtime_ns, item.rel_path))
        return [e.rel_path for e in top]

    # ------------------------------------------------------------------
    # 写后即读一致性（RYOW）
    # ------------------------------------------------------------------

    def _stage_scan_change_locked(self, path: str, *, deleted: bool) -> None:
        if not self._scanning:
            return
        pending, opposite = self._pending_updates, self._pending_deletes
        if deleted:
            pending, opposite = opposite, pending
        pending.add(path)
        opposite.discard(path)

    def notify_local_write(
        self,
        rel_paths: Sequence[str],
        *,
        deleted: Sequence[str] = (),
    ) -> None:
        """同步刷新内存表并触发失效回调，彻底消除 watcher 投递延迟。"""
        changes: dict[str, None] = {}
        removed: set[str] = set()
        with self._lock:
            for paths, deleting in ((deleted, True), (rel_paths, False)):
                apply = self._remove_entry_locked if deleting else self._upsert_entry_locked
                for raw in paths:
                    rel = _normalize_rel_path(raw)
                    if not rel:
                        continue
                    changes[rel] = None
                    if deleting:
                        removed.add(rel)
                    else:
                        removed.discard(rel)  # 同批先删后写，以写入为准
                    if not self._scan_truncated:
                        self._stage_scan_change_locked(rel, deleted=deleting)
                        if self._state != IndexState.EVICTED:
                            apply(rel)
            changed = list(changes)

            if changed:
                self._write_seq += 1
                self._mutation_seq += 1

            callbacks = self._stage_invalidators_locked(changed, removed)

        if changed:
            self._dispatch_invalidators(callbacks, changed)

    def _stage_invalidators_locked(
        self, paths: list[str], deleted: set[str] | None = None,
    ) -> list[Callable[[list[str]], None]]:
        # 较新的提交使同一路径或父子路径的旧探测失效，不连带丢弃同批其它项。
        if self._watch_probes:
            touched = set(paths)
            parents = {p for path in touched for p in _parent_paths(path)}
            for pending in self._watch_probes.values():
                pending.difference_update(touched, parents)
                for path in tuple(pending):
                    if not touched.isdisjoint(_parent_paths(path)):
                        pending.remove(path)
        if paths and self._deltas is not None:
            self._deltas.stage(paths, deleted or set())
        return list(self._invalidators)

    def _dispatch_invalidators(
        self,
        callbacks: list[Callable[[list[str]], None]],
        changed_paths: list[str],
    ) -> None:
        if self._deltas is not None:
            self._deltas.flush()
        # 任意符号回调均在文件树锁和增量流锁之外调用，可重入写通知。
        for cb in callbacks:
            try:
                cb(list(changed_paths))
            except Exception as exc:  # pragma: no cover - 回调隔离
                _LOGGER.warning("ProjectFileIndex invalidator 回调异常: %s", exc)

    # ------------------------------------------------------------------
    # Watcher 监听、溢出自愈与防抖重扫
    # ------------------------------------------------------------------

    def _ensure_watcher_started(self, gen: int, stop_ev: threading.Event) -> None:
        log_fallback = False
        log_watchfiles = False
        with self._lock:
            if stop_ev.is_set() or gen != self._generation:
                return
            if not self._enable_watcher:
                self._watcher_backend = "disabled"
                self._degraded = False
                return
            if _watchfiles is None:
                self._watcher_backend = "fallback"
                self._degraded = True
                if self._logged_watcher_state != ("fallback", True):
                    self._logged_watcher_state = ("fallback", True)
                    log_fallback = True
                t = None
            else:
                # 仅当当前活着的 watcher 属于本代次时才跳过；旧代次线程尚未退出时仍需为新代次拉起新 watcher
                if (
                    self._watcher_thread is not None
                    and self._watcher_thread.is_alive()
                    and self._watcher_gen == gen
                ):
                    return
                self._watcher_backend = "watchfiles"
                self._degraded = False
                self._watcher_gen = gen
                t = threading.Thread(
                    target=self._watch_loop,
                    args=(gen, stop_ev),
                    name=f"gw-idx-watch-{self.root.name}",
                    daemon=True,
                )
                self._watcher_thread = t
                if self._logged_watcher_state != ("watchfiles", False):
                    self._logged_watcher_state = ("watchfiles", False)
                    log_watchfiles = True

        if log_fallback:
            _LOGGER.warning("watcher_backend=fallback degraded=True root=%s", self.root)
            return
        if t is None:
            return
        try:
            t.start()
        except Exception as exc:
            _LOGGER.warning(
                "watcher_backend=failed degraded=True root=%s err=%s，降级为短 TTL 模式",
                self.root,
                exc,
            )
            with self._lock:
                if gen == self._generation:
                    self._watcher_thread = None
                    self._watcher_gen = 0
                    self._watcher_backend = "failed"
                    self._degraded = True
                    self._logged_watcher_state = ("failed", True)
                    self._last_error = f"watcher_start_failed:{exc}"
            return
        if log_watchfiles:
            _LOGGER.info("watcher_backend=watchfiles degraded=False root=%s", self.root)

    def _abs_to_rel(self, abs_path: str) -> str:
        try:
            p = Path(abs_path)
            rel = p.relative_to(self.root).as_posix()
            return _normalize_rel_path(rel)
        except Exception:
            # Windows 大小写或盘符差异兜底
            try:
                rel = os.path.relpath(abs_path, str(self.root))
                return _normalize_rel_path(rel)
            except Exception:
                return ""

    def _watch_filter(self, _change: object, path_str: str) -> bool:
        rel = self._abs_to_rel(path_str)
        if not rel:
            return False
        if _has_skipped_part(rel):
            return False
        return True

    def _watch_loop(self, gen: int, stop_ev: threading.Event) -> None:
        if _watchfiles is None:  # pragma: no cover
            return
        while not stop_ev.is_set():
            with self._lock:
                if gen != self._generation:
                    return
            try:
                for changes in _watchfiles.watch(
                    self.root,
                    watch_filter=self._watch_filter,
                    stop_event=stop_ev,
                    recursive=True,
                    raise_interrupt=False,
                ):
                    if stop_ev.is_set():
                        return
                    if changes:
                        self._handle_watch_batch(list(changes), stop_ev=stop_ev, gen=gen)
                # 正常退出（stop_ev 触发）
                return
            except Exception as exc:
                if stop_ev.is_set():
                    return
                _LOGGER.warning("watchfiles 监听异常 %s: %s，触发 STALE 自愈", self.root, exc)
                self._mark_stale_and_schedule_rescan(
                    reason=f"watcher_error:{exc}",
                    stop_ev=stop_ev,
                    gen=gen,
                )
                # 短暂退避再重试，避免异常紧循环
                if stop_ev.wait(timeout=max(0.2, self.debounce_s)):
                    return

    def _inspect_watch_paths(
        self, changed_rels: list[str],
    ) -> tuple[dict[str, FileEntry | None], dict[str, FileEntry | None]]:
        # 在锁外批量执行 _inspect_path（含祖先目录），避免持锁期间阻塞查询线程
        inspected: dict[str, FileEntry | None] = {}
        parent_entries: dict[str, FileEntry | None] = {}
        for rel in changed_rels:
            entry = self._inspect_path(rel)
            inspected[rel] = entry
            if entry is not None:
                for parent_rel in _parent_paths(entry.rel_path):
                    if parent_rel not in inspected and parent_rel not in parent_entries:
                        parent_entries[parent_rel] = self._inspect_path(parent_rel)
        for rel, entry in inspected.items():
            if entry is not None and rel not in parent_entries:
                parent_entries[rel] = entry
        return inspected, parent_entries

    def _handle_watch_batch(
        self,
        changes: Sequence[object],
        *,
        stop_ev: threading.Event | None = None,
        gen: int | None = None,
    ) -> None:
        """处理单批文件系统事件；超 overflow_threshold 触发 STALE + 防抖重扫。"""
        ev = stop_ev if stop_ev is not None else self._stop_event
        if ev.is_set():
            return

        if len(changes) > self.overflow_threshold:
            self._mark_stale_and_schedule_rescan(
                reason=f"overflow:{len(changes)}>{self.overflow_threshold}",
                stop_ev=ev,
                gen=gen,
            )
            return

        changed_rels: list[str] = []
        seen: set[str] = set()
        for item in changes:
            if isinstance(item, tuple) and len(item) >= 2:
                raw_path = str(item[1])
            else:
                raw_path = str(item)
            rel = self._abs_to_rel(raw_path) if os.path.isabs(raw_path) else _normalize_rel_path(raw_path)
            if not rel or _has_skipped_part(rel):
                continue
            if rel not in seen:
                seen.add(rel)
                changed_rels.append(rel)

        if not changed_rels:
            return

        # 截断熔断态跳过文件系统探测与 _entries 写入，但照常派发 _invalidators，避免 SymbolIndex 永不刷新
        with self._lock:
            cur_ev = stop_ev if stop_ev is not None else self._stop_event
            if cur_ev.is_set() or self._state == IndexState.EVICTED:
                return
            if gen is not None and gen != self._generation:
                return
            if self._scan_truncated:
                callbacks = self._stage_invalidators_locked(changed_rels)
                truncated_fast_path = True
            else:
                probe = object()
                self._watch_probes[probe] = seen
                truncated_fast_path = False

        if truncated_fast_path:
            self._dispatch_invalidators(callbacks, changed_rels)
            return

        try:
            inspected, parent_entries = self._inspect_watch_paths(changed_rels)
        except BaseException:
            with self._lock:
                self._watch_probes.pop(probe)
            raise

        new_dirs: list[str] = []
        seq_before: int = 0
        with self._lock:
            pending = self._watch_probes.pop(probe)
            cur_ev = stop_ev if stop_ev is not None else self._stop_event
            if cur_ev.is_set() or self._state == IndexState.EVICTED:
                return
            if gen is not None and gen != self._generation:
                return
            if not pending:
                return
            changed_rels = [p for p in changed_rels if p in pending]
            if not self._scan_truncated:
                pre_existing = {rel for rel in changed_rels if rel in self._entries}
                for rel in changed_rels:
                    entry = inspected.get(rel)
                    self._stage_scan_change_locked(rel, deleted=entry is None)
                    if entry is None:
                        self._remove_entry_locked(rel)
                    else:
                        if entry.kind == "dir" and rel not in pre_existing:
                            new_dirs.append(rel)
                        self._apply_inspected_entry_locked(entry, parent_entries)
            self._mutation_seq += 1
            seq_before = self._write_seq
            removed = {p for p in changed_rels if inspected[p] is None}
            callbacks = self._stage_invalidators_locked(changed_rels, removed)

        self._dispatch_invalidators(callbacks, changed_rels)

        # 检测到真新目录后优先在锁外增量扫描其子树（上限 overflow_threshold），避免无谓将整个索引置为 STALE；
        # 仅当新目录子树规模超阈值或扫描期间发生并发写入/目录根消失时才回退防抖全量重扫。
        if new_dirs:
            sub_entries, sub_overflow = self._scan_new_dirs_bounded(
                new_dirs,
                limit=self.overflow_threshold,
                stop_ev=cur_ev,
            )
            if sub_overflow:
                self._mark_stale_and_schedule_rescan(
                    reason="new_dir_overflow",
                    stop_ev=cur_ev,
                    gen=gen,
                )
            elif sub_entries:
                extra_changed: list[str] = []
                need_fallback_rescan = False
                extra_callbacks: list[Callable[[Sequence[str]], None]] = []
                with self._lock:
                    if cur_ev.is_set() or self._state == IndexState.EVICTED:
                        return
                    if gen is not None and gen != self._generation:
                        return
                    if not self._scan_truncated:
                        if self._write_seq != seq_before or any(
                            d not in self._entries or self._entries[d].kind != "dir"
                            for d in new_dirs
                        ):
                            need_fallback_rescan = True
                        else:
                            for sub_entry in sub_entries:
                                self._stage_scan_change_locked(sub_entry.rel_path, deleted=False)
                                if sub_entry.rel_path not in self._entries:
                                    extra_changed.append(sub_entry.rel_path)
                                self._apply_inspected_entry_locked(sub_entry)
                            self._rescan_count += 1
                            self._mutation_seq += 1
                    extra_callbacks = self._stage_invalidators_locked(extra_changed)
                if need_fallback_rescan:
                    self._mark_stale_and_schedule_rescan(
                        reason="new_dir_race",
                        stop_ev=cur_ev,
                        gen=gen,
                    )
                elif extra_changed:
                    self._dispatch_invalidators(extra_callbacks, extra_changed)

    def _scan_new_dirs_bounded(
        self,
        new_dirs: Sequence[str],
        *,
        limit: int,
        stop_ev: threading.Event,
    ) -> tuple[list[FileEntry], bool]:
        """在锁外有界增量扫描新创建目录的子树，超 limit 返回 ([], True) 交由全量重扫处理。"""
        stack = [
            (self.root.joinpath(*rel.split("/")), rel, rel.count("/") + 1)
            for rel in new_dirs
        ]
        collected: list[FileEntry] = []
        for entry in self._walk_entries(stack, stop_ev):
            if len(collected) >= limit:
                return [], True
            collected.append(entry)
        return ([] if stop_ev.is_set() else collected), False

    def _mark_stale_and_schedule_rescan(
        self,
        *,
        reason: str = "",
        stop_ev: threading.Event | None = None,
        gen: int | None = None,
    ) -> None:
        """将状态置为 STALE 并安排防抖后的后台全量重扫。"""
        with self._lock:
            ev = stop_ev if stop_ev is not None else self._stop_event
            if ev.is_set() or self._state == IndexState.EVICTED:
                return
            if gen is not None and gen != self._generation:
                return
            self._state = IndexState.STALE
            self._scan_epoch += 1
            self._mutation_seq += 1
            self._ready_event.clear()
            if reason.startswith("overflow"):
                self._overflow_count += 1
            if reason:
                self._last_error = reason
            old_timer = self._rescan_timer
            cur_gen = self._generation
            cur_ev = self._stop_event
            timer = threading.Timer(self.debounce_s, self._rescan_worker, args=(cur_gen, cur_ev))
            timer.daemon = True
            self._rescan_timer = timer

        if old_timer is not None:
            try:
                old_timer.cancel()
            except Exception:
                pass
        timer.start()

    def _rescan_worker(
        self,
        gen: int,
        stop_ev: threading.Event | None = None,
    ) -> None:
        with self._lock:
            ev = stop_ev if stop_ev is not None else self._stop_event
            if ev.is_set() or gen != self._generation:
                return
            self._rescan_timer = None
            self._rescan_count += 1
        self._run_full_scan(gen, ev)
