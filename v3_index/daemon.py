"""v3.1 Phase 2-A：多项目常驻文件树索引守护进程（IndexDaemon）。

核心职责：
- 受环境变量 `GW_ENABLE_INDEX_DAEMON` 控制（默认 `"1"`，`"0"`/`"false"`/`"no"`/`"off"` 关闭）；
- 按规范化 `realpath` 键管理多个 `ProjectFileIndex`；
- 首次请求零阻塞：`COLD`/`EVICTED` 态在后台线程启动预热并当次返回 `None`；
- 写后即读一致性：`notify_local_write` 同步刷新对应 `ProjectFileIndex` 并触发已注册的
  `symbol_invalidator` 回调；
- 句柄治理：`unwatch`、`evict_idle`、`shutdown` 及时释放 Windows 目录句柄。
"""
from __future__ import annotations

import logging
import os
import threading
import time
import weakref
from concurrent.futures import Future
from pathlib import Path
from typing import Any, Callable, Sequence

from fs_common import _DEFAULT_LIST_ENTRIES, _UNITY_ASSET_EXTS
from v3_index.file_index import IndexState, ProjectFileIndex, _IndexDeltas, _normalize_rel_path
from v3_index.symbol_index import _normalize_project_key

try:
    import gw_core as _gw_core  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - 原生扩展缺失时静默降级
    _gw_core = None

_LOGGER = logging.getLogger("gemini_gateway.v3_index.daemon")

_FALSY_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_BACKFILL_MAX_BATCH_FILES = 50
_BACKFILL_DEFAULT_QUEUE_HIGH_WATERMARK = 32
_BACKFILL_DEFAULT_MAX_FILES_PER_PROJECT = 20_000
_BACKFILL_SKIP_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".webp",
        ".ico",
        ".svg",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".tgz",
        ".7z",
        ".rar",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyd",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".wasm",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
        ".ogg",
        ".avi",
        ".mov",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".bin",
        ".dat",
        ".lock",
    }
) | set(_UNITY_ASSET_EXTS)


_ACTIVE_DAEMONS_LOCK = threading.Lock()
_ACTIVE_DAEMONS: weakref.WeakSet[IndexDaemon] = weakref.WeakSet()


def is_index_daemon_enabled() -> bool:
    """读取 GW_ENABLE_INDEX_DAEMON（默认 '1'；'0'/'false'/'no'/'off' 关闭）。"""
    raw = os.environ.get("GW_ENABLE_INDEX_DAEMON", "1").strip().lower()
    return raw not in _FALSY_ENV_VALUES


def get_anchor_token_for_root(project_root: Path | str) -> str | None:
    """从当前活跃 IndexDaemon 获取指定项目的 READY+watchfiles 锚点令牌（无阻塞）。"""
    if not is_index_daemon_enabled():
        return None
    with _ACTIVE_DAEMONS_LOCK:
        daemons = list(_ACTIVE_DAEMONS)
    for d in daemons:
        try:
            tok = d.get_anchor_token(project_root)
            if tok:
                return tok
        except Exception:
            continue
    return None


class IndexDaemon:
    """多项目常驻内存文件树索引管理器。"""

    def __init__(
        self,
        *,
        idle_ttl_s: float = 7200.0,
        evict_interval_s: float = 60.0,
        overflow_threshold: int = 500,
        debounce_s: float = 0.5,
        enable_watcher: bool = True,
        degraded_ttl_s: float = 10.0,
        max_entries: int | None = None,
        cold_start_wait_s: float = 0.5,
        state_db: Any | None = None,
        symbol_index: Any | None = None,
        enable_symbol_backfill: bool = False,
        backfill_batch_size: int = _BACKFILL_MAX_BATCH_FILES,
        backfill_queue_high_watermark: int = _BACKFILL_DEFAULT_QUEUE_HIGH_WATERMARK,
        backfill_max_files_per_project: int = _BACKFILL_DEFAULT_MAX_FILES_PER_PROJECT,
        backfill_yield_s: float = 0.02,
        backfill_pause_s: float = 0.1,
    ) -> None:
        self.idle_ttl_s: float = max(0.0, float(idle_ttl_s))
        self.evict_interval_s: float = max(0.0, float(evict_interval_s))
        self.overflow_threshold: int = max(1, int(overflow_threshold))
        self.debounce_s: float = max(0.01, float(debounce_s))
        self._enable_watcher: bool = bool(enable_watcher)
        self.degraded_ttl_s: float = max(0.0, float(degraded_ttl_s))
        self.max_entries: int | None = max_entries
        self.cold_start_wait_s: float = max(0.0, float(cold_start_wait_s))

        self._lock = threading.RLock()
        self._indexes: dict[str, ProjectFileIndex] = {}
        # 冷写与首次建树共享同一条流；未建树的项目在通知结束后不常驻。
        self._delta_streams: weakref.WeakValueDictionary[str, _IndexDeltas] = weakref.WeakValueDictionary()
        self._evicting: set[str] = set()
        self._symbol_invalidators: list[Callable[[Path, list[str]], None]] = []
        self._last_evict_mono: float = time.monotonic()

        # 受控空闲符号回填状态（默认关闭，不影响既有单测与冷启动路径）
        self._state_db: Any | None = state_db
        self._symbol_index: Any | None = symbol_index
        self._enable_symbol_backfill: bool = bool(enable_symbol_backfill)
        self._backfill_batch_size: int = max(1, min(_BACKFILL_MAX_BATCH_FILES, int(backfill_batch_size)))
        self._backfill_queue_high_watermark: int = max(0, int(backfill_queue_high_watermark))
        self._backfill_max_files_per_project: int = max(1, int(backfill_max_files_per_project))
        self._backfill_yield_s: float = max(0.0, float(backfill_yield_s))
        self._backfill_pause_s: float = max(0.005, float(backfill_pause_s))
        self._backfill_stop = threading.Event()
        self._backfill_wake = threading.Event()
        self._backfill_pending_keys: set[str] = set()
        self._backfill_fingerprints: dict[str, dict[str, tuple[int, int]]] = {}
        self._backfill_thread: threading.Thread | None = None
        self._backfill_stats: dict[str, int] = {
            "batches_submitted": 0,
            "files_submitted": 0,
            "backpressure_pauses": 0,
            "write_errors": 0,
        }
        with _ACTIVE_DAEMONS_LOCK:
            _ACTIVE_DAEMONS.add(self)

    # ------------------------------------------------------------------
    # 回调注册（供 Phase 2-B 符号索引挂载）
    # ------------------------------------------------------------------

    def register_symbol_invalidator(
        self,
        callback: Callable[[Path, list[str]], None],
    ) -> None:
        with self._lock:
            if callback not in self._symbol_invalidators:
                self._symbol_invalidators.append(callback)

    def unregister_symbol_invalidator(
        self,
        callback: Callable[[Path, list[str]], None],
    ) -> None:
        with self._lock:
            try:
                self._symbol_invalidators.remove(callback)
            except ValueError:
                pass

    def _deltas_locked(self, key: str, real_root: Path) -> _IndexDeltas:
        stream = self._delta_streams.get(key)
        if stream is None:
            stream = _IndexDeltas(lambda paths, deleted: self._update_trigram(real_root, paths, deleted))
            self._delta_streams[key] = stream
        return stream

    @staticmethod
    def _update_trigram(real_root: Path, paths: list[str], deleted: set[str]) -> None:
        if _gw_core is not None and hasattr(_gw_core, "trigram_update"):
            try:
                _gw_core.trigram_update(
                    str(real_root),
                    [p for p in paths if p not in deleted],
                    [p for p in paths if p in deleted],
                )
            except Exception as exc:  # pragma: no cover - 回调隔离
                _LOGGER.debug("IndexDaemon trigram_update 回调异常: %s", exc)
                if hasattr(_gw_core, "trigram_evict"):
                    try:
                        _gw_core.trigram_evict(str(real_root))
                    except Exception as evict_exc:  # pragma: no cover - 回调隔离
                        _LOGGER.debug("IndexDaemon trigram_evict 异常: %s", evict_exc)

    def _dispatch_symbol_invalidators(self, real_root: Path, changed_paths: list[str]) -> None:
        if not changed_paths:
            return
        with self._lock:
            callbacks = list(self._symbol_invalidators)
        for cb in callbacks:
            try:
                cb(real_root, list(changed_paths))
            except Exception as exc:  # pragma: no cover - 回调隔离
                _LOGGER.warning("IndexDaemon symbol_invalidator 回调异常: %s", exc)

    # ------------------------------------------------------------------
    # 内部索引获取与创建
    # ------------------------------------------------------------------

    def get_index(
        self,
        project_root: Path | str,
        *,
        create: bool = False,
    ) -> ProjectFileIndex | None:
        key, real_root = _normalize_project_key(project_root)
        with self._lock:
            idx = self._indexes.get(key)
            if idx is None and create:
                idx = ProjectFileIndex(
                    real_root,
                    overflow_threshold=self.overflow_threshold,
                    debounce_s=self.debounce_s,
                    idle_ttl_s=self.idle_ttl_s,
                    on_invalidate=lambda paths: self._dispatch_symbol_invalidators(real_root, paths),
                    deltas=self._deltas_locked(key, real_root),
                    enable_watcher=self._enable_watcher,
                    degraded_ttl_s=self.degraded_ttl_s,
                    max_entries=self.max_entries,
                )
                self._indexes[key] = idx
            return idx

    def get_ready_entries_ref(self, project_root: Path | str) -> dict | None:
        """若目标项目索引处于 READY 态，返回其内存条目快照；否则返回 None。"""
        idx = self.get_index(project_root) if is_index_daemon_enabled() else None
        return idx.get_ready_entries_ref() if idx is not None else None

    def search_snapshot(self, project_root: Path | str) -> tuple[str | None, list[str]] | None:
        idx = self.get_index(project_root) if is_index_daemon_enabled() else None
        return idx.search_snapshot() if idx is not None else None

    def get_anchor_token(self, project_root: Path | str) -> str | None:
        """若目标项目索引处于 READY+watchfiles 且未降级/截断，返回单调锚点令牌。"""
        idx = self.get_index(project_root) if is_index_daemon_enabled() else None
        return idx.get_anchor_token() if idx is not None else None

    # ------------------------------------------------------------------
    # 纯内存查询接口（首次请求零阻塞）
    # ------------------------------------------------------------------

    def _maybe_evict_idle(self, now_mono: float | None = None) -> list[str]:
        """按 evict_interval_s 节流惰性触发 evict_idle()，自动释放超期闲置项目句柄。"""
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            if (now - self._last_evict_mono) < self.evict_interval_s:
                return []
            self._last_evict_mono = now
        return self.evict_idle(now_mono=now)

    def _query_index(self, project_root: Path | str, *, backfill: bool = False) -> ProjectFileIndex | None:
        """Apply the same cold/warming timeout to all queries, never waiting on a stale index."""
        if not is_index_daemon_enabled():
            return None
        self._maybe_evict_idle()
        idx = self.get_index(project_root, create=True)
        assert idx is not None
        state = idx.state
        if state == IndexState.READY:
            if backfill and self._enable_symbol_backfill:
                self.schedule_symbol_backfill(idx.root)
            return idx
        if state in (IndexState.COLD, IndexState.EVICTED):
            idx.start_warming()
        else:
            idx.touch()
            if state != IndexState.WARMING:
                return None
        if self.cold_start_wait_s > 0.0 and idx.wait_ready(self.cold_start_wait_s):
            return idx
        return None

    def query_list_files(
        self,
        project_root: Path | str,
        *,
        max_depth: int = 4,
        subpath: str = "",
        glob: str = "",
        sort_by: str = "name",
        max_entries: int = _DEFAULT_LIST_ENTRIES,
        offset: int = 0,
    ) -> dict | None:
        idx = self._query_index(project_root, backfill=True)
        if idx is None:
            return None
        return idx.query_list_files(
            max_depth=max_depth,
            subpath=subpath,
            glob=glob,
            sort_by=sort_by,
            max_entries=max_entries,
            offset=offset,
        )

    def query_recent_files(
        self,
        project_root: Path | str,
        *,
        limit: int = 12,
        max_depth: int | None = None,
        exclude_unity_assets: bool = False,
    ) -> list[str] | None:
        idx = self._query_index(project_root)
        if idx is None:
            return None
        if idx.state != IndexState.READY:
            idx.touch()
            return None
        return idx.query_recent_files(
            limit=limit,
            max_depth=max_depth,
            exclude_unity_assets=exclude_unity_assets,
        )

    # ------------------------------------------------------------------
    # RYOW 写后即读同步通知
    # ------------------------------------------------------------------

    def notify_local_write(
        self,
        project_root: Path | str,
        rel_paths: Sequence[str],
        *,
        deleted: Sequence[str] = (),
    ) -> None:
        """同步更新对应 ProjectFileIndex 并通知已注册的 symbol_invalidator。"""
        key, real_root = _normalize_project_key(project_root)
        with self._lock:
            idx = self._indexes.get(key)
            fp_map = self._backfill_fingerprints.get(key)
            if fp_map is not None:
                for raw in (*deleted, *rel_paths):
                    norm_p = _normalize_rel_path(raw)
                    if norm_p:
                        fp_map.pop(norm_p, None)

            if idx is None:
                # 与建树互斥：不能让冷写在新索引的后续通知之后才入列。
                removed = dict.fromkeys(p for raw in deleted if (p := _normalize_rel_path(raw)))
                updated = dict.fromkeys(p for raw in rel_paths if (p := _normalize_rel_path(raw)))
                changed = list(removed | updated)
                if not changed:
                    return
                deltas = self._deltas_locked(key, real_root)
                deltas.stage(changed, removed.keys() - updated.keys())

        if idx is None:
            deltas.flush()
            self._dispatch_symbol_invalidators(real_root, changed)
            return

        idx.notify_local_write(rel_paths, deleted=deleted)
        if self._enable_symbol_backfill and idx.state == IndexState.READY:
            self.schedule_symbol_backfill(real_root)

    # ------------------------------------------------------------------
    # 受控空闲符号回填（Phase 2：<=50 文件/批、背压让路、绝不阻塞高优写）
    # ------------------------------------------------------------------

    def configure_symbol_backfill(
        self,
        *,
        state_db: Any | None = None,
        symbol_index: Any | None = None,
        enabled: bool | None = None,
        batch_size: int | None = None,
        queue_high_watermark: int | None = None,
        max_files_per_project: int | None = None,
        yield_s: float | None = None,
        pause_s: float | None = None,
    ) -> None:
        """动态绑定 StateDB/SymbolIndex 并调整空闲符号回填参数（供网关接线复用）。"""
        with self._lock:
            if state_db is not None:
                self._state_db = state_db
            if symbol_index is not None:
                self._symbol_index = symbol_index
            if enabled is not None:
                self._enable_symbol_backfill = bool(enabled)
            if batch_size is not None:
                self._backfill_batch_size = max(1, min(_BACKFILL_MAX_BATCH_FILES, int(batch_size)))
            if queue_high_watermark is not None:
                self._backfill_queue_high_watermark = max(0, int(queue_high_watermark))
            if max_files_per_project is not None:
                self._backfill_max_files_per_project = max(1, int(max_files_per_project))
            if yield_s is not None:
                self._backfill_yield_s = max(0.0, float(yield_s))
            if pause_s is not None:
                self._backfill_pause_s = max(0.005, float(pause_s))

    def _consume_backfill_future(
        self,
        fut: Future[Any],
        project_key: str,
        batch_fps: list[tuple[str, int, int]] | None = None,
    ) -> None:
        if fut.cancelled():
            return
        try:
            exc = fut.exception()
        except Exception as err:  # pragma: no cover - 防御性兜底
            with self._lock:
                self._backfill_stats["write_errors"] += 1
            _LOGGER.warning("IndexDaemon 符号回填 Future 读取异常 (%s): %s", project_key, err)
            return
        if exc is not None:
            with self._lock:
                self._backfill_stats["write_errors"] += 1
            _LOGGER.warning("IndexDaemon 符号回填写入失败 (%s): %s", project_key, exc)
            return
        if batch_fps:
            # 仅在 SQLite 持久化成功后记录指纹，避免 Future 失败/取消后永久跳过同版文件
            with self._lock:
                if project_key in self._indexes:
                    cur_fp = self._backfill_fingerprints.setdefault(project_key, {})
                    for rel_p, m_ns, sz in batch_fps:
                        cur_fp[rel_p] = (m_ns, sz)

    def _ensure_backfill_worker_locked(self) -> None:
        if self._backfill_stop.is_set():
            return
        if self._backfill_thread is not None and self._backfill_thread.is_alive():
            return
        self._backfill_thread = threading.Thread(
            target=self._backfill_worker_loop,
            name="v3-symbol-backfill",
            daemon=True,
        )
        self._backfill_thread.start()

    def schedule_symbol_backfill(self, project_root: Path | str) -> bool:
        """非阻塞预约活跃项目的后台符号回填（严禁在回调内同步等待写库）。"""
        if not self._enable_symbol_backfill or self._backfill_stop.is_set():
            return False
        if self._state_db is None or self._symbol_index is None:
            return False
        key, _ = _normalize_project_key(project_root)
        with self._lock:
            idx = self._indexes.get(key)
            if idx is None or idx.state != IndexState.READY:
                return False
            self._backfill_pending_keys.add(key)
            self._ensure_backfill_worker_locked()
        self._backfill_wake.set()
        return True

    def _backfill_worker_loop(self) -> None:
        while not self._backfill_stop.is_set():
            self._backfill_wake.wait(timeout=1.0)
            if self._backfill_stop.is_set():
                break
            self._backfill_wake.clear()

            while not self._backfill_stop.is_set():
                with self._lock:
                    if not self._backfill_pending_keys:
                        break
                    key = next(iter(self._backfill_pending_keys))
                    self._backfill_pending_keys.discard(key)
                    idx = self._indexes.get(key)
                if idx is None or idx.state != IndexState.READY:
                    continue
                try:
                    res = self.run_symbol_backfill_once(idx.root)
                except Exception as exc:  # pragma: no cover - 后台线程容错
                    _LOGGER.warning("IndexDaemon 符号回填异常 (%s): %s", key, exc)
                    continue
                if res.get("paused") and not self._backfill_stop.is_set():
                    with self._lock:
                        if key in self._indexes and self._indexes[key].state == IndexState.READY:
                            self._backfill_pending_keys.add(key)
                    self._backfill_stop.wait(self._backfill_pause_s)

    def run_symbol_backfill_once(
        self,
        project_root: Path | str,
        *,
        max_batches: int | None = None,
    ) -> dict[str, Any]:
        """对单个活跃项目执行受控限流符号回填（单批 <=50 文件、批间 yield、背压暂停）。"""
        db = self._state_db
        sym_idx = self._symbol_index
        if db is None or sym_idx is None:
            return {"ok": False, "reason": "not_configured", "batches": 0, "files": 0, "paused": False}

        key, real_root = _normalize_project_key(project_root)
        with self._lock:
            idx = self._indexes.get(key)
            if idx is None or idx.state != IndexState.READY:
                return {"ok": False, "reason": "inactive_project", "batches": 0, "files": 0, "paused": False}
            fp_map = self._backfill_fingerprints.setdefault(key, {})

        entries = idx.snapshot_entries_values()
        if not entries:
            return {"ok": True, "batches": 0, "files": 0, "paused": False}

        # 仅回填非二进制/非资源类源码文件，按最近修改优先并受单项目上限约束
        candidates = [
            entry for entry in entries
            if entry.kind == "file" and os.path.splitext(entry.rel_path)[1].lower() not in _BACKFILL_SKIP_EXTS
        ]
        candidates.sort(key=lambda e: (-e.mtime_ns, e.rel_path))
        with self._lock:
            pending_entries = [
                entry for entry in candidates[: self._backfill_max_files_per_project]
                if fp_map.get(entry.rel_path) != (entry.mtime_ns, entry.size)
            ]

        batch_size = max(1, min(_BACKFILL_MAX_BATCH_FILES, self._backfill_batch_size))
        batches_done = 0
        files_done = 0
        paused = False

        for offset in range(0, len(pending_entries), batch_size):
            if self._backfill_stop.is_set() or idx.state != IndexState.READY:
                break
            if max_batches is not None and batches_done >= max(0, int(max_batches)):
                break

            # 写队列深度背压检查：超阈值立即暂停让路，防止饿死高优写队列
            depth = int(db.get_write_queue_depth())
            if depth > self._backfill_queue_high_watermark:
                with self._lock:
                    self._backfill_stats["backpressure_pauses"] += 1
                self._backfill_stop.wait(self._backfill_pause_s)
                if self._backfill_stop.is_set():
                    break
                if int(db.get_write_queue_depth()) > self._backfill_queue_high_watermark:
                    paused = True
                    break

            slice_entries = pending_entries[offset : offset + batch_size]
            batch_records: list[dict[str, Any]] = []
            batch_fps: list[tuple[str, int, int]] = []
            for entry in slice_entries:
                if self._backfill_stop.is_set():
                    break
                rec = sym_idx.build_file_symbol_record(
                    real_root, entry.rel_path, populate_cache=False
                )
                if rec is not None:
                    batch_records.append(rec)
                    batch_fps.append((entry.rel_path, entry.mtime_ns, entry.size))

            if batch_records:
                fut = db.upsert_file_symbols_batch(
                    key,
                    batch_records,
                    max_files_per_project=self._backfill_max_files_per_project,
                    wait=False,
                )
                with self._lock:
                    self._backfill_stats["batches_submitted"] += 1
                    self._backfill_stats["files_submitted"] += len(batch_records)
                    if not isinstance(fut, Future) and key in self._indexes:
                        cur_fp = self._backfill_fingerprints.setdefault(key, {})
                        for rel_p, m_ns, sz in batch_fps:
                            cur_fp[rel_p] = (m_ns, sz)
                if isinstance(fut, Future):
                    fut.add_done_callback(
                        lambda f, pk=key, fps=list(batch_fps): self._consume_backfill_future(f, pk, fps)
                    )
                batches_done += 1
                files_done += len(batch_records)

            if self._backfill_yield_s > 0.0:
                self._backfill_stop.wait(self._backfill_yield_s)
            else:
                time.sleep(0)

        return {
            "ok": True,
            "batches": batches_done,
            "files": files_done,
            "paused": paused,
        }

    def backfill_stats(self) -> dict[str, Any]:
        """返回受控符号回填运行指标。"""
        with self._lock:
            return {
                "enabled": self._enable_symbol_backfill,
                "batch_size": self._backfill_batch_size,
                "queue_high_watermark": self._backfill_queue_high_watermark,
                "max_files_per_project": self._backfill_max_files_per_project,
                "pending_projects": len(self._backfill_pending_keys),
                **self._backfill_stats,
            }

    # ------------------------------------------------------------------
    # 句柄治理与统计
    # ------------------------------------------------------------------

    @staticmethod
    def _stop_index(idx: ProjectFileIndex) -> None:
        """Release watcher handles and the optional native cache outside the daemon lock."""
        idx.stop()
        if _gw_core is not None and hasattr(_gw_core, "trigram_evict"):
            try:
                _gw_core.trigram_evict(str(idx.root))
            except Exception:
                pass

    def unwatch(self, project_root: Path | str) -> bool:
        """主动停止并驱逐指定项目的监听器，释放目录句柄并将状态置为 EVICTED。"""
        key, _ = _normalize_project_key(project_root)
        with self._lock:
            idx = self._indexes.get(key)
            self._backfill_pending_keys.discard(key)
            self._backfill_fingerprints.pop(key, None)
        if idx is None:
            return False
        self._stop_index(idx)
        return True

    def evict_idle(self, now_mono: float | None = None) -> list[str]:
        """异步安全驱逐超过 idle_ttl_s 未访问的项目：锁外彻底释放全部 watcher 句柄后再标记完成。"""
        now = time.monotonic() if now_mono is None else float(now_mono)
        candidates: list[tuple[str, ProjectFileIndex]] = []
        with self._lock:
            for key, idx in self._indexes.items():
                if key in self._evicting:
                    continue
                if idx.state in (IndexState.COLD, IndexState.EVICTED):
                    continue
                if (now - idx.last_access_mono) >= idx.idle_ttl_s:
                    self._evicting.add(key)
                    self._backfill_pending_keys.discard(key)
                    self._backfill_fingerprints.pop(key, None)
                    candidates.append((key, idx))

        evicted: list[str] = []
        try:
            for _key, idx in candidates:
                # 严格在锁外停止 watcher 与后台扫描线程，等待全部句柄释放后再记录完成
                self._stop_index(idx)
                evicted.append(str(idx.root))
        finally:
            if candidates:
                with self._lock:
                    for key, _idx in candidates:
                        self._evicting.discard(key)
        return evicted

    def shutdown(self) -> None:
        """关闭全部监听器与后台线程，释放所有目录句柄。"""
        self._backfill_stop.set()
        self._backfill_wake.set()
        with self._lock:
            worker = self._backfill_thread
            self._backfill_thread = None
            self._backfill_pending_keys.clear()
            items = list(self._indexes.values())
        if worker is not None and worker.is_alive():
            worker.join(timeout=2.0)
        for idx in items:
            self._stop_index(idx)

    def stats(self) -> dict:
        """返回守护进程开关状态及各项目索引状态与文件数。"""
        with self._lock:
            items = list(self._indexes.values())
        projects_map = {str(idx.root): idx.stats() for idx in items}
        return {
            "enabled": is_index_daemon_enabled(),
            "project_count": len(projects_map),
            "projects": projects_map,
        }
