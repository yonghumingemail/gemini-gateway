"""SQLite WAL state database for gemini-gateway v3.1 (Phase 1A).

Zero external dependencies (Python stdlib sqlite3 only).
All writes are serialized through a dedicated single-writer thread
(ThreadPoolExecutor(max_workers=1, thread_name_prefix="v3-db-writer"))
to eliminate SQLITE_BUSY contention under concurrent MCP/HTTP load.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import logging
import math
import queue
import re
import sqlite3
import threading
import time
from concurrent.futures import Future
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

logger = logging.getLogger("gemini_gateway.v3_state.db")

DEFAULT_DB_FILENAME = "v3_state.db"
DEFAULT_BUSY_TIMEOUT_MS = 5000
DEFAULT_IDLE_CHECKPOINT_S = 30.0
DEFAULT_PRUNE_MAX_BATCH = 1000

# 双优先级写队列常量：数值越小优先级越高
PRIORITY_HIGH = 0
PRIORITY_LOW = 10
_PRIORITY_SHUTDOWN = 20
_SHUTDOWN_SENTINEL = object()

# 存量 jobs 表幂等补列清单（旧库平滑升级为作业唯一事实源）
_JOBS_MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("cwd", "TEXT DEFAULT ''"),
    ("project_root", "TEXT DEFAULT ''"),
    ("pid", "INTEGER"),
    ("source_ip", "TEXT DEFAULT ''"),
    ("auth_state", "TEXT DEFAULT ''"),
    ("log_truncated", "INTEGER DEFAULT 0"),
    ("kill_reason", "TEXT DEFAULT ''"),
)

# 存量 agent_tasks 表幂等补列清单；旧的浏览器唤醒列不读、不写、无需重建表。
_AGENT_TASKS_MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("review_status", "TEXT NOT NULL DEFAULT 'none'"),
    ("baseline_meta_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("request_digest", "TEXT NOT NULL DEFAULT ''"),
    ("revision", "INTEGER NOT NULL DEFAULT 1"),
    ("boot_epoch", "TEXT NOT NULL DEFAULT ''"),
    ("baseline_status", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("is_git_repo", "INTEGER NOT NULL DEFAULT 0"),
)

# 存量 tool_telemetry 表幂等补列清单（W2-2 error_code 归因列）
_TOOL_TELEMETRY_MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("error_code", "TEXT NOT NULL DEFAULT ''"),
)

# 复合覆盖索引：在建表与列迁移完成后幂等创建，加速按通道/工具/状态过滤的查询
_COMPOSITE_INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_telemetry_ch_ts
    ON tool_telemetry (channel_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_ch_tool_ts
    ON tool_telemetry (channel_id, tool_name, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_ch_ts
    ON audit_events (channel_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_sse_ch_ts
    ON sse_connections (channel_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_ch_status
    ON jobs (channel_id, state, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_review_pending
    ON agent_tasks (review_status, finished_at DESC)
    WHERE review_status = 'pending_review';
CREATE INDEX IF NOT EXISTS idx_agent_tasks_ch_created
    ON agent_tasks (channel, created_at DESC);
"""

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL DEFAULT '',
    project_name TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT '',
    profile TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL DEFAULT '',
    exec_mode TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT '',
    exit_code INTEGER,
    duration_ms REAL,
    log_path TEXT NOT NULL DEFAULT '',
    log_bytes INTEGER NOT NULL DEFAULT 0,
    tree_kill_confirmed INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    finished_at REAL,
    cwd TEXT DEFAULT '',
    project_root TEXT DEFAULT '',
    pid INTEGER,
    source_ip TEXT DEFAULT '',
    auth_state TEXT DEFAULT '',
    log_truncated INTEGER DEFAULT 0,
    kill_reason TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_jobs_ch_time
    ON jobs (channel_id, created_at DESC);

CREATE TABLE IF NOT EXISTS tool_telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    channel_id TEXT NOT NULL DEFAULT '',
    tool_name TEXT NOT NULL DEFAULT '',
    project_name TEXT NOT NULL DEFAULT '',
    ok INTEGER NOT NULL DEFAULT 1,
    e2e_ms REAL,
    ttfb_ms REAL,
    tool_ms REAL,
    overhead_ms REAL,
    loop_lag_ms REAL,
    req_chars INTEGER NOT NULL DEFAULT 0,
    resp_chars INTEGER NOT NULL DEFAULT 0,
    engine TEXT NOT NULL DEFAULT '',
    truncated INTEGER NOT NULL DEFAULT 0,
    error_code TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_telemetry_ts
    ON tool_telemetry (ts DESC);

CREATE TABLE IF NOT EXISTS stage1_run (
    boot_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    sample_rate REAL NOT NULL,
    trace_version INTEGER NOT NULL,
    started_utc INTEGER NOT NULL,
    flushed_utc INTEGER NOT NULL,
    closed INTEGER NOT NULL,
    lag_lost INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS stage1_gate (
    minute_utc INTEGER NOT NULL,
    boot_id TEXT NOT NULL,
    trace_version INTEGER NOT NULL,
    channel TEXT NOT NULL,
    tool TEXT NOT NULL,
    outcome TEXT NOT NULL,
    requests INTEGER NOT NULL,
    n INTEGER NOT NULL,
    k INTEGER NOT NULL,
    u INTEGER NOT NULL,
    sampled INTEGER NOT NULL,
    dropped INTEGER NOT NULL,
    PRIMARY KEY (minute_utc, boot_id, channel, tool, outcome)
);
CREATE TABLE IF NOT EXISTS stage1_detail (
    request_id TEXT NOT NULL,
    minute_utc INTEGER NOT NULL,
    boot_id TEXT NOT NULL,
    details_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_stage1_detail_minute ON stage1_detail(minute_utc);
CREATE TABLE IF NOT EXISTS stage1_lag (
    minute_utc INTEGER NOT NULL,
    boot_id TEXT NOT NULL,
    samples_json TEXT NOT NULL,
    lost INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_stage1_lag_minute ON stage1_lag(minute_utc);

CREATE TABLE IF NOT EXISTS sse_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    channel_id TEXT NOT NULL DEFAULT '',
    client_ip TEXT NOT NULL DEFAULT '',
    connect_ms REAL,
    hold_duration_s REAL,
    close_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sse_ts
    ON sse_connections (ts DESC);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    channel_id TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    event TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_ts
    ON audit_events (ts DESC);

CREATE TABLE IF NOT EXISTS oauth_clients (
    channel_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (channel_id, client_id)
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    channel_id TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    token_type TEXT NOT NULL,
    client_id TEXT NOT NULL,
    scopes_json TEXT NOT NULL DEFAULT '[]',
    resource TEXT,
    expires_at INTEGER NOT NULL,
    revoked_at REAL,
    created_at REAL NOT NULL,
    grant_redirect_sha256 TEXT,
    grant_id TEXT,
    PRIMARY KEY (channel_id, token_hash)
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_exp
    ON oauth_tokens (expires_at);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_client
    ON oauth_tokens (channel_id, client_id);

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_tasks (
    client_request_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    parent_task_id TEXT NOT NULL DEFAULT '',
    wave_id TEXT NOT NULL DEFAULT '',
    channel TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    project_name TEXT NOT NULL DEFAULT '',
    project_root TEXT NOT NULL DEFAULT '',
    preset TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'running',
    exit_code INTEGER,
    base_head TEXT NOT NULL DEFAULT '',
    review_bundle_json TEXT NOT NULL DEFAULT '{}',
    error_code TEXT NOT NULL DEFAULT '',
    review_status TEXT NOT NULL DEFAULT 'none',
    baseline_meta_json TEXT NOT NULL DEFAULT '{}',
    request_digest TEXT NOT NULL DEFAULT '',
    revision INTEGER NOT NULL DEFAULT 1,
    boot_epoch TEXT NOT NULL DEFAULT '',
    baseline_status TEXT NOT NULL DEFAULT 'unknown',
    is_git_repo INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    finished_at REAL
);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_task_id
    ON agent_tasks (task_id);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_created
    ON agent_tasks (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_state
    ON agent_tasks (state, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_ch_created
    ON agent_tasks (channel, created_at DESC);

CREATE TABLE IF NOT EXISTS symbols (
    project_key TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    name TEXT NOT NULL,
    name_norm TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    signature_redacted TEXT NOT NULL DEFAULT '',
    mtime_ns INTEGER NOT NULL,
    size INTEGER NOT NULL,
    parser_ver INTEGER NOT NULL,
    truncated INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_symbols_proj_name
    ON symbols (project_key, name_norm);
CREATE INDEX IF NOT EXISTS idx_symbols_proj_qname
    ON symbols (project_key, qualified_name);
CREATE INDEX IF NOT EXISTS idx_symbols_proj_path
    ON symbols (project_key, rel_path);
"""

_SYMBOL_BATCH_MAX_FILES = 50
_SYMBOL_SIG_MAX_LEN = 80
_SYMBOL_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _escape_like_pattern(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _normalize_symbol_rel_path(rel_path: str) -> str:
    raw = (rel_path or "").strip().replace("\\", "/")
    while raw.startswith("./"):
        raw = raw[2:]
    return raw.lstrip("/")

# agent_tasks 不可逆终态集合（用于单调终态守卫）
_AGENT_TASK_TERMINAL_STATES = (
    "succeeded",
    "failed",
    "cancelled",
    "timed_out",
    "orphaned",
    "verify_failed",
    "scope_violation",
)


# 只有下列 MCP 终态自动进入人工复审。
AGENT_TASK_REVIEW_ELIGIBLE_STATES = frozenset({
    "succeeded", "failed", "timed_out", "verify_failed", "scope_violation",
})
_BASELINE_STATES = frozenset({"ok", "empty", "unknown", "stale"})
_AGENT_TASK_LIGHT_COLUMNS = (
    "revision, baseline_status, is_git_repo, "
    "client_request_id, task_id, parent_task_id, wave_id, channel, source, "
    "project_name, project_root, preset, state, exit_code, base_head, "
    "error_code, review_status, "
    "created_at, updated_at, finished_at"
)
_AGENT_TASK_FULL_COLUMNS = _AGENT_TASK_LIGHT_COLUMNS + ", review_bundle_json, baseline_meta_json, boot_epoch, request_digest"


_TOKEN_VALUES = """INTO oauth_tokens (
    channel_id, token_hash, token_type, client_id, scopes_json, resource,
    expires_at, revoked_at, created_at, grant_redirect_sha256, grant_id
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
_TOKEN_IGNORE = "INSERT OR IGNORE " + _TOKEN_VALUES
_TOKEN_UPSERT = "INSERT " + _TOKEN_VALUES + """
    ON CONFLICT(channel_id, token_hash) DO UPDATE SET
        token_type = excluded.token_type,
        client_id = excluded.client_id,
        scopes_json = excluded.scopes_json,
        resource = excluded.resource,
        expires_at = excluded.expires_at,
        grant_redirect_sha256 = excluded.grant_redirect_sha256,
        grant_id = excluded.grant_id,
        revoked_at = COALESCE(oauth_tokens.revoked_at, excluded.revoked_at)
"""


def _decode_scopes(raw: Any) -> list[str]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return []
    return [str(scope) for scope in raw] if isinstance(raw, list) else []


def _token_row(rec: Mapping[str, Any], now: float, method: str) -> tuple:
    identity = tuple(str(rec.get(k) or "").strip() for k in ("channel_id", "token_hash", "token_type"))
    if not all(identity):
        raise ValueError(f"{method} requires non-empty channel_id, token_hash, token_type")
    return (
        *identity, str(rec.get("client_id") or ""), str(rec.get("scopes_json") or "[]"),
        str(rec["resource"]) if rec.get("resource") is not None else None,
        int(rec["expires_at"]),
        float(rec["revoked_at"]) if rec.get("revoked_at") is not None else None,
        float(rec["created_at"]) if rec.get("created_at") is not None else now,
        rec.get("grant_redirect_sha256"), rec.get("grant_id"),
    )


def _save_tokens(conn: sqlite3.Connection, rows: list[tuple], overwrite: bool) -> int:
    sql = _TOKEN_UPSERT if overwrite else _TOKEN_IGNORE
    for row in rows:
        conn.execute(sql, row)
    return len(rows)


def _revoke_client(
    conn: sqlite3.Connection, channel: str, client: str, timestamp: float, active_only: bool,
) -> tuple[int, list[str]]:
    # Cascading a token revoke also evicts already-revoked hashes from the cache.
    scope = "WHERE channel_id = ? AND client_id = ?"
    active = scope + " AND revoked_at IS NULL"
    sql = f"SELECT token_hash FROM oauth_tokens {active if active_only else scope}"
    hashes = [str(row[0]) for row in conn.execute(sql, (channel, client)).fetchall()]
    if not hashes:
        return 0, hashes
    changed = _affected(conn, f"UPDATE oauth_tokens SET revoked_at = ? {active}", (timestamp, channel, client))
    return changed, hashes


def _percentile(sorted_vals: list[float], p: float) -> float:
    """Compute linear-interpolated percentile p (0..100) on a non-empty sorted list."""
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_vals[0])
    rank = (p / 100.0) * (n - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return float(sorted_vals[lo])
    frac = rank - lo
    return float(sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]))


def _zero_write(wait: bool) -> int | Future[int]:
    if wait:
        return 0
    done: Future[int] = Future()
    done.set_result(0)
    return done


def _execute(conn: sqlite3.Connection, sql: str, params: Sequence[Any], result: Any = None) -> Any:
    conn.execute(sql, params)
    return result


def _affected(conn: sqlite3.Connection, sql: str, params: Sequence[Any]) -> int:
    return max(0, conn.execute(sql, params).rowcount or 0)


def _insert_id(conn: sqlite3.Connection, sql: str, params: Sequence[Any]) -> int:
    return int(conn.execute(sql, params).lastrowid or 0)


def _insert_batch(conn: sqlite3.Connection, sql: str, rows: Sequence[tuple]) -> int:
    conn.executemany(sql, rows)
    return len(rows)


def _delete_chunks(
    conn: sqlite3.Connection, sql: str, keys: list[str], scope: str, batch_size: int,
) -> int:
    # Only expand placeholders; both the item keys and mandatory channel/project scope are bound.
    deleted = 0
    for i in range(0, len(keys), batch_size):
        chunk = keys[i : i + batch_size]
        statement = sql.format(keys=",".join("?" for _ in chunk))
        deleted += _affected(conn, statement, [*chunk, scope])
    return deleted


class StateDB:
    """SQLite WAL state store with single-writer priority queue and thread-local read pool."""

    PRIORITY_HIGH = PRIORITY_HIGH
    PRIORITY_LOW = PRIORITY_LOW

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        data_dir: str | Path | None = None,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
        idle_checkpoint_s: float = DEFAULT_IDLE_CHECKPOINT_S,
        max_read_conns: int = 16,
        read_drain_timeout_s: float = 5.0,
    ) -> None:
        if db_path is not None:
            resolved = Path(db_path)
        elif data_dir is not None:
            resolved = Path(data_dir) / DEFAULT_DB_FILENAME
        else:
            resolved = Path(__file__).resolve().parent.parent / "data" / DEFAULT_DB_FILENAME

        self.db_path: Path = resolved
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._busy_timeout_ms: int = int(busy_timeout_ms)
        self._idle_checkpoint_s: float = max(0.0, float(idle_checkpoint_s))
        self._max_read_conns: int = max(1, int(max_read_conns))
        self._read_drain_timeout_s: float = max(0.05, float(read_drain_timeout_s))

        # 全局锁序：_state_lock -> _read_conns_lock；严禁反向加锁，严禁持锁调用 conn.close()/fut.result()/join()
        self._state_lock = threading.Lock()
        self._closed = False
        self._writer_conn: sqlite3.Connection | None = None
        self.last_checkpoint: tuple[int, int, int] | None = None
        self.last_checkpoint_error: str | None = None
        self.idle_checkpoint_count: int = 0
        self._dirty_since_checkpoint: bool = False

        # 有界可复用只读连接池 + 并发在借信号量 + 排空条件变量：防止连接/FD/mmap 泄漏，并确保 close() 关清防 WinError 32
        self._read_pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(
            maxsize=self._max_read_conns
        )
        self._read_sem = threading.BoundedSemaphore(self._max_read_conns)
        self._read_conns_lock = threading.Lock()
        self._read_drain_cond = threading.Condition(self._read_conns_lock)
        self._all_read_conns: set[sqlite3.Connection] = set()
        self._in_flight_conns: set[sqlite3.Connection] = set()
        self._in_flight_reads: int = 0

        # 双优先级单写者队列：用单调 seq 打破同优先级 tie-break，避免比较函数对象
        self._write_queue: queue.PriorityQueue[
            tuple[int, int, Any, tuple[Any, ...], Future[Any]]
        ] = queue.PriorityQueue()
        self._write_seq = itertools.count()

        init_fut: Future[None] = Future()
        self._writer_thread = threading.Thread(
            target=self._writer_loop,
            args=(init_fut,),
            name="v3-db-writer",
            daemon=True,
        )
        self._writer_thread.start()
        try:
            init_fut.result()
        except BaseException:
            with self._state_lock:
                with self._read_conns_lock:
                    self._closed = True
            self._writer_thread.join(timeout=5.0)
            raise

    # ------------------------------------------------------------------
    # Internal connection management
    # ------------------------------------------------------------------

    def _apply_pragmas(self, conn: sqlite3.Connection, *, read_only: bool = False) -> None:
        if not read_only:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA cache_size = -16000")
        conn.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA temp_store = MEMORY")
        if read_only:
            # 常驻只读连接启用 query_only、16MB 页缓存与 64MB mmap，消除每次建连与冷读开销
            conn.execute("PRAGMA query_only = ON")
            conn.execute("PRAGMA cache_size = -16000")
            conn.execute("PRAGMA mmap_size = 67108864")

    def _backup_before_task_migration(self, conn: sqlite3.Connection) -> None:
        """Take a WAL-aware snapshot only when an existing task table needs ALTER."""
        columns = {row[1] for row in conn.execute("PRAGMA table_info(agent_tasks)")}
        if not columns or all(name in columns for name, _ in _AGENT_TASKS_MIGRATION_COLUMNS):
            return
        backup = self.db_path.with_name(self.db_path.name + ".bak")
        if backup.exists():
            backup = self.db_path.with_name(f"{self.db_path.name}.{time.time_ns()}.bak")
        # Never overwrite an existing backup. Abort startup if a snapshot cannot be made.
        with backup.open("xb"):
            pass
        try:
            dest = sqlite3.connect(str(backup))
            try:
                conn.backup(dest)
            finally:
                dest.close()
        except BaseException:
            backup.unlink(missing_ok=True)
            raise

    def _init_writer_on_thread(self) -> None:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=self._busy_timeout_ms / 1000.0,
            isolation_level=None,  # explicit transactions via `with conn:` / BEGIN
        )
        try:
            self._backup_before_task_migration(conn)
            self._apply_pragmas(conn, read_only=False)
            conn.executescript(_SCHEMA_SQL)
            # Legacy diagnostics had only a boot-wide loss count. Keep minute loss unknown.
            lag_cols = {row[1] for row in conn.execute("PRAGMA table_info(stage1_lag)")}
            if "lost" not in lag_cols:
                conn.execute("ALTER TABLE stage1_lag ADD COLUMN lost INTEGER")
            # Old tokens remain valid, but never infer which grant produced them.
            oauth_cols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_tokens)")}
            if "grant_redirect_sha256" not in oauth_cols:
                conn.execute("ALTER TABLE oauth_tokens ADD COLUMN grant_redirect_sha256 TEXT")
            if "grant_id" not in oauth_cols:
                conn.execute("ALTER TABLE oauth_tokens ADD COLUMN grant_id TEXT")
            # 幂等迁移存量 jobs 表缺列，确保老库升级无需重建数据库
            existing_cols = {
                str(row[1])
                for row in conn.execute("PRAGMA table_info(jobs)").fetchall()
            }
            for col_name, col_ddl in _JOBS_MIGRATION_COLUMNS:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE jobs ADD COLUMN {col_name} {col_ddl}")
            # 幂等迁移存量 agent_tasks 表缺列（必须在 _COMPOSITE_INDEXES_SQL 建部分索引之前）
            existing_agent_cols = {
                str(row[1])
                for row in conn.execute("PRAGMA table_info(agent_tasks)").fetchall()
            }
            missing = [(name, ddl) for name, ddl in _AGENT_TASKS_MIGRATION_COLUMNS if name not in existing_agent_cols]
            if missing:
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    for col_name, col_ddl in missing:
                        conn.execute(f"ALTER TABLE agent_tasks ADD COLUMN {col_name} {col_ddl}")
            # 幂等迁移存量 tool_telemetry 表缺列（error_code）
            existing_tel_cols = {
                str(row[1])
                for row in conn.execute("PRAGMA table_info(tool_telemetry)").fetchall()
            }
            for col_name, col_ddl in _TOOL_TELEMETRY_MIGRATION_COLUMNS:
                if col_name not in existing_tel_cols:
                    conn.execute(f"ALTER TABLE tool_telemetry ADD COLUMN {col_name} {col_ddl}")
            conn.execute("DROP INDEX IF EXISTS idx_agent_tasks_wakeup_pending")
            conn.executescript(_COMPOSITE_INDEXES_SQL)
        except BaseException:
            conn.close()
            raise
        self._writer_conn = conn

    def _writer_loop(self, init_fut: Future[None]) -> None:
        """专用单写者线程主循环：按优先级调度写任务并在空闲窗口自动执行 PASSIVE checkpoint。"""
        try:
            self._init_writer_on_thread()
            init_fut.set_result(None)
        except BaseException as exc:
            init_fut.set_exception(exc)
            return

        try:
            while True:
                timeout = (
                    self._idle_checkpoint_s
                    if self._dirty_since_checkpoint and self._idle_checkpoint_s > 0.0
                    else None
                )
                try:
                    _prio, _seq, fn, args, fut = self._write_queue.get(timeout=timeout)
                except queue.Empty:
                    with self._state_lock:
                        is_closed = self._closed
                    if self._dirty_since_checkpoint and not is_closed:
                        self._run_passive_checkpoint_on_thread()
                    continue

                if fn is _SHUTDOWN_SENTINEL:
                    try:
                        self._close_writer_on_thread()
                        if not fut.done():
                            fut.set_result(None)
                    except BaseException as exc:
                        if not fut.done():
                            fut.set_exception(exc)
                    break

                if fut.set_running_or_notify_cancel():
                    try:
                        result = fn(*args)
                    except BaseException as exc:
                        fut.set_exception(exc)
                    else:
                        self._dirty_since_checkpoint = True
                        fut.set_result(result)
        finally:
            # 异常退出兜底：封口写队列并 fail 全部残余 Future，防止调用方永久挂死
            with self._state_lock:
                with self._read_conns_lock:
                    self._closed = True
            while True:
                try:
                    _prio, _seq, fn, _args, fut = self._write_queue.get_nowait()
                except queue.Empty:
                    break
                if fn is _SHUTDOWN_SENTINEL:
                    try:
                        if self._writer_conn is not None:
                            self._close_writer_on_thread()
                        if not fut.done():
                            fut.set_result(None)
                    except BaseException as exc:
                        if not fut.done():
                            fut.set_exception(exc)
                elif not fut.done():
                    fut.set_exception(
                        RuntimeError("StateDB writer thread exited before executing task")
                    )
            if self._writer_conn is not None:
                try:
                    self._close_writer_on_thread()
                except Exception:
                    logger.exception("StateDB writer cleanup failed on thread exit")

    def _run_passive_checkpoint_on_thread(self) -> None:
        """在写队列空闲窗口执行非阻塞 wal_checkpoint(PASSIVE)，控制 WAL 文件膨胀。"""
        conn = self._writer_conn
        if conn is None:
            return
        try:
            row = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            if row is not None:
                self.last_checkpoint = (int(row[0]), int(row[1]), int(row[2]))
            self.last_checkpoint_error = None
            self.idle_checkpoint_count += 1
            self._dirty_since_checkpoint = False
        except sqlite3.Error as exc:
            self.last_checkpoint_error = str(exc)
            logger.warning("StateDB passive checkpoint failed: %s", exc)

    def _get_writer_conn(self) -> sqlite3.Connection:
        if self._writer_conn is None:
            raise RuntimeError("StateDB writer connection is closed")
        return self._writer_conn

    def _borrow_read_conn(self) -> sqlite3.Connection:
        """从有界只读连接池借出健康连接；池空时按需新建并登记。"""
        pooled: sqlite3.Connection | None = None
        orphan_conns: list[sqlite3.Connection] = []
        with self._read_conns_lock:
            if self._closed:
                raise RuntimeError("StateDB is closed")
            self._in_flight_reads += 1
            while True:
                try:
                    cand = self._read_pool.get_nowait()
                except queue.Empty:
                    break
                if cand in self._all_read_conns:
                    self._in_flight_conns.add(cand)
                    pooled = cand
                    break
                # 离群连接（不在 _all_read_conns）：释锁后关闭，防止句柄泄漏
                orphan_conns.append(cand)

        for orphan in orphan_conns:
            try:
                orphan.close()
            except Exception:
                pass

        if pooled is not None:
            return pooled

        # check_same_thread=False 允许跨线程复用与 close() 从主线程统一强制关闭
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=self._busy_timeout_ms / 1000.0,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            self._apply_pragmas(conn, read_only=True)
        except BaseException:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            with self._read_conns_lock:
                self._in_flight_reads = max(0, self._in_flight_reads - 1)
                if self._in_flight_reads == 0:
                    self._read_drain_cond.notify_all()
            raise

        close_after_unlock = False
        with self._read_conns_lock:
            if self._closed:
                close_after_unlock = True
            else:
                self._all_read_conns.add(conn)
                self._in_flight_conns.add(conn)
                return conn

        if close_after_unlock:
            try:
                conn.close()
            except Exception:
                pass
            with self._read_conns_lock:
                self._in_flight_reads = max(0, self._in_flight_reads - 1)
                if self._in_flight_reads == 0:
                    self._read_drain_cond.notify_all()
            raise RuntimeError("StateDB is closed")
        return conn  # pragma: no cover

    def _return_read_conn(self, conn: sqlite3.Connection, *, broken: bool = False) -> None:
        """归还只读连接至有界池；若已关闭、损坏或池满则在锁外关闭并通知排空等待者。"""
        should_close = broken
        with self._read_conns_lock:
            self._in_flight_conns.discard(conn)
            if not should_close and not self._closed and conn in self._all_read_conns:
                try:
                    self._read_pool.put_nowait(conn)
                    self._in_flight_reads = max(0, self._in_flight_reads - 1)
                    if self._in_flight_reads == 0:
                        self._read_drain_cond.notify_all()
                    return
                except queue.Full:
                    self._all_read_conns.discard(conn)
                    should_close = True
            else:
                self._all_read_conns.discard(conn)
                should_close = True

        if should_close:
            try:
                conn.close()
            except Exception:
                pass
        with self._read_conns_lock:
            self._in_flight_reads = max(0, self._in_flight_reads - 1)
            if self._in_flight_reads == 0:
                self._read_drain_cond.notify_all()

    @contextmanager
    def _read_conn(self) -> Iterator[sqlite3.Connection]:
        self._read_sem.acquire()
        conn: sqlite3.Connection | None = None
        broken = False
        try:
            conn = self._borrow_read_conn()
            yield conn
        except sqlite3.ProgrammingError as exc:
            if "closed" in str(exc).lower():
                broken = True
            raise
        finally:
            try:
                if conn is not None:
                    self._return_read_conn(conn, broken=broken)
            finally:
                self._read_sem.release()

    def _submit_write(
        self,
        fn: Any,
        *args: Any,
        wait: bool = True,
        priority: int = PRIORITY_HIGH,
    ) -> Any:
        with self._state_lock:
            if self._closed:
                raise RuntimeError("StateDB is closed")
            fut: Future[Any] = Future()
            seq = next(self._write_seq)
            self._write_queue.put((int(priority), seq, fn, args, fut))
        if wait:
            return fut.result()
        return fut

    def _transaction(self, immediate: bool, fn: Any, args: tuple) -> Any:
        """Writer thread only: execute one complete unit of work, never return a live cursor."""
        conn = self._get_writer_conn()
        conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
        try:
            result = fn(conn, *args)
            conn.execute("COMMIT")
            return result
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    def _write(
        self, fn: Any, *args: Any, wait: bool = True,
        priority: int = PRIORITY_HIGH, immediate: bool = False,
    ) -> Any:
        return self._submit_write(self._transaction, immediate, fn, args, wait=wait, priority=priority)


    def get_write_queue_depth(self) -> int:
        """返回单写者队列当前积压深度，供后台回填背压判断。"""
        return int(self._write_queue.qsize())

    @staticmethod
    def _attach_bg_exception_logger(fut: Future[Any], op_name: str) -> Future[Any]:
        def _consume(done_fut: Future[Any]) -> None:
            if done_fut.cancelled():
                return
            try:
                exc = done_fut.exception()
            except Exception as err:  # pragma: no cover - 防御性兜底
                logger.warning("StateDB %s 后台写回调读取异常失败: %s", op_name, err)
                return
            if exc is not None:
                logger.warning("StateDB %s 后台写失败: %s", op_name, exc)

        fut.add_done_callback(_consume)
        return fut

    # ------------------------------------------------------------------
    # Write APIs (serialized on single writer thread)
    # ------------------------------------------------------------------

    def record_job(
        self,
        job: Mapping[str, Any] | None = None,
        *,
        cwd: str = "",
        project_root: str = "",
        pid: int | None = None,
        source_ip: str = "",
        auth_state: str = "",
        log_truncated: bool | None = None,
        kill_reason: str | None = None,
        wait: bool = True,
        priority: int = PRIORITY_HIGH,
        **kwargs: Any,
    ) -> str | Future[str]:
        """Merge active job metadata; the first terminal snapshot is immutable."""
        payload = dict(job) if job is not None else {}
        payload.update(kwargs)
        # Non-empty text and explicitly supplied optional fields override the input record.
        text = dict(cwd=cwd, project_root=project_root, source_ip=source_ip, auth_state=auth_state)
        optional = dict(pid=pid, log_truncated=log_truncated, kill_reason=kill_reason)
        payload.update((k, v) for k, v in text.items() if v)
        payload.update((k, v) for k, v in optional.items() if v is not None)

        job_id = str(payload.get("job_id") or "").strip()
        if not job_id:
            raise ValueError("record_job requires a non-empty job_id")

        now = time.time()
        pid_val = int(payload["pid"]) if payload.get("pid") is not None else None
        row = (
            job_id,
            str(payload.get("channel_id") or ""),
            str(payload.get("project_name") or ""),
            str(payload.get("kind") or ""),
            str(payload.get("profile") or ""),
            str(payload.get("command") or ""),
            str(payload.get("exec_mode") or ""),
            str(payload.get("state") or ""),
            payload.get("exit_code"),
            payload.get("duration_ms"),
            str(payload.get("log_path") or ""),
            int(payload.get("log_bytes") or 0),
            int(bool(payload.get("tree_kill_confirmed", False))),
            float(payload["created_at"]) if payload.get("created_at") is not None else now,
            float(payload["finished_at"]) if payload.get("finished_at") is not None else None,
            str(payload.get("cwd") or ""),
            str(payload.get("project_root") or ""),
            pid_val,
            str(payload.get("source_ip") or ""),
            str(payload.get("auth_state") or ""),
            int(bool(payload.get("log_truncated", False))),
            str(payload.get("kill_reason") or ""),
        )

        return self._write(
            _execute, """
            INSERT INTO jobs (
                job_id, channel_id, project_name, kind, profile, command,
                exec_mode, state, exit_code, duration_ms, log_path,
                log_bytes, tree_kill_confirmed, created_at, finished_at,
                cwd, project_root, pid, source_ip, auth_state,
                log_truncated, kill_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET
                channel_id = CASE WHEN excluded.channel_id != '' THEN excluded.channel_id ELSE jobs.channel_id END,
                project_name = CASE WHEN excluded.project_name != '' THEN excluded.project_name ELSE jobs.project_name END,
                kind = CASE WHEN excluded.kind != '' THEN excluded.kind ELSE jobs.kind END,
                profile = CASE WHEN excluded.profile != '' THEN excluded.profile ELSE jobs.profile END,
                command = CASE WHEN excluded.command != '' THEN excluded.command ELSE jobs.command END,
                exec_mode = CASE WHEN excluded.exec_mode != '' THEN excluded.exec_mode ELSE jobs.exec_mode END,
                state = CASE WHEN excluded.state != '' THEN excluded.state ELSE jobs.state END,
                exit_code = COALESCE(excluded.exit_code, jobs.exit_code),
                duration_ms = COALESCE(excluded.duration_ms, jobs.duration_ms),
                log_path = CASE WHEN excluded.log_path != '' THEN excluded.log_path ELSE jobs.log_path END,
                log_bytes = MAX(jobs.log_bytes, excluded.log_bytes),
                tree_kill_confirmed = MAX(jobs.tree_kill_confirmed, excluded.tree_kill_confirmed),
                finished_at = COALESCE(excluded.finished_at, jobs.finished_at),
                cwd = CASE WHEN excluded.cwd != '' THEN excluded.cwd ELSE jobs.cwd END,
                project_root = CASE WHEN excluded.project_root != '' THEN excluded.project_root ELSE jobs.project_root END,
                pid = COALESCE(excluded.pid, jobs.pid),
                source_ip = CASE WHEN excluded.source_ip != '' THEN excluded.source_ip ELSE jobs.source_ip END,
                auth_state = CASE WHEN excluded.auth_state != '' THEN excluded.auth_state ELSE jobs.auth_state END,
                log_truncated = MAX(jobs.log_truncated, excluded.log_truncated),
                kill_reason = CASE WHEN excluded.kill_reason != '' THEN excluded.kill_reason ELSE jobs.kill_reason END
            WHERE jobs.state NOT IN ('completed', 'failed', 'killed', 'timeout', 'orphaned')
            """, row, job_id, wait=wait, priority=priority,
        )

    def mark_orphaned_jobs(
        self,
        channel_id: str,
        *,
        finished_at: float | None = None,
        exclude_job_ids: Sequence[str] = (),
    ) -> int:
        """高优事务：仅将指定通道内残留的 running 作业标记为 orphaned，严禁跨通道误伤或覆盖未决终态。"""
        cid = str(channel_id or "").strip()
        if not cid:
            return 0
        fin_ts = float(finished_at) if finished_at is not None else time.time()
        excluded = list(dict.fromkeys(str(j).strip() for j in exclude_job_ids if str(j or "").strip()))
        if excluded:
            placeholders = ",".join("?" for _ in excluded)
            return self._write(
                _affected,
                f"""
                UPDATE jobs SET state = 'orphaned', exit_code = NULL, finished_at = ?
                WHERE channel_id = ? AND state = 'running' AND job_id NOT IN ({placeholders})
                """,
                (fin_ts, cid, *excluded),
            )

        return self._write(
            _affected, """
            UPDATE jobs SET state = 'orphaned', exit_code = NULL, finished_at = ?
            WHERE channel_id = ? AND state = 'running'
            """, (fin_ts, cid),
        )

    def delete_jobs(
        self,
        job_ids: Sequence[str],
        channel_id: str,
        *,
        wait: bool = False,
    ) -> int | Future[int]:
        """低优批量删除指定通道内的 job_id 记录（用于过期作业清理）。

        通道隔离硬契约：`channel_id` 为必填非空参数，SQL 恒带 `AND channel_id = ?`，
        从接口层彻底杜绝跨通道误删。
        """
        clean_ch = str(channel_id or "").strip()
        if not clean_ch:
            raise ValueError("channel_id is required")
        ids = list(dict.fromkeys(str(j).strip() for j in job_ids if str(j or "").strip()))
        if not ids:
            return _zero_write(wait)
        return self._write(
            _delete_chunks, "DELETE FROM jobs WHERE job_id IN ({keys}) AND channel_id = ?",
            ids, clean_ch, 500, wait=wait, priority=PRIORITY_LOW,
        )

    def record_audit(
        self,
        category: str,
        event: str,
        *,
        channel_id: str = "",
        source_ip: str = "",
        detail: Any = None,
        detail_json: str | None = None,
        ts: float | None = None,
        wait: bool = True,
    ) -> int | Future[int]:
        """Insert an audit event into `audit_events`."""
        ts_val = float(ts) if ts is not None else time.time()
        if detail_json is not None:
            detail_str = str(detail_json)
        elif isinstance(detail, str):
            detail_str = detail
        else:
            detail_str = json.dumps(detail if detail is not None else {}, ensure_ascii=False, default=str)
        return self._write(
            _insert_id, """
            INSERT INTO audit_events (ts, channel_id, category, event, source_ip, detail_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """, (ts_val, str(channel_id or ""), str(category or ""), str(event or ""),
                  str(source_ip or ""), detail_str),
            wait=wait, priority=PRIORITY_LOW,
        )

    def record_sse_connection(
        self,
        *,
        channel_id: str = "",
        client_ip: str = "",
        connect_ms: float | None = None,
        hold_duration_s: float | None = None,
        close_reason: str = "",
        ts: float | None = None,
        wait: bool = True,
    ) -> int | Future[int]:
        """Insert a long-lived GET /mcp SSE lifecycle record into `sse_connections`.

        Strictly isolated from `tool_telemetry`.
        """
        ts_val = float(ts) if ts is not None else time.time()
        row = (
            ts_val,
            str(channel_id or ""),
            str(client_ip or ""),
            float(connect_ms) if connect_ms is not None else None,
            float(hold_duration_s) if hold_duration_s is not None else None,
            str(close_reason or ""),
        )

        return self._write(
            _insert_id, """
            INSERT INTO sse_connections (ts, channel_id, client_ip, connect_ms, hold_duration_s, close_reason)
            VALUES (?, ?, ?, ?, ?, ?)
            """, row, wait=wait, priority=PRIORITY_LOW,
        )

    def flush_telemetry_batch(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        wait: bool = True,
    ) -> int | Future[int]:
        """Batch-insert tool telemetry rows into `tool_telemetry` in one transaction."""
        if not records:
            return _zero_write(wait)

        now = time.time()
        rows = [
            (
                float(r["ts"]) if r.get("ts") is not None else now,
                str(r.get("request_id") or ""),
                str(r.get("channel_id") or ""),
                str(r.get("tool_name") or ""),
                str(r.get("project_name") or ""),
                int(bool(r.get("ok", True))),
                *(float(r[key]) if r.get(key) is not None else None
                  for key in ("e2e_ms", "ttfb_ms", "tool_ms", "overhead_ms", "loop_lag_ms")),
                int(r.get("req_chars") or 0),
                int(r.get("resp_chars") or 0),
                str(r.get("engine") or ""),
                int(bool(r.get("truncated", False))),
                str(r.get("error_code") or ""),
            )
            for r in records
        ]

        return self._write(
            _insert_batch, """
            INSERT INTO tool_telemetry (
                ts, request_id, channel_id, tool_name, project_name,
                ok, e2e_ms, ttfb_ms, tool_ms, overhead_ms, loop_lag_ms,
                req_chars, resp_chars, engine, truncated, error_code
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, rows, wait=wait, priority=PRIORITY_LOW,
        )

    def _prune_table_cooperative(
        self,
        table: str, max_age_days: float, max_rows: int, chunk_size: int, wait: bool,
        *, pk_col: str = "id", ts_col: str = "ts", extra_where: str = "",
    ) -> int | Future[int]:
        """通用协作式分批清理模板：每批最多删除 <= 1000 行即让出写线程给高优任务。"""
        batch_limit = min(DEFAULT_PRUNE_MAX_BATCH, max(1, int(chunk_size)))
        cap = max(0, int(max_rows))
        cutoff_ts = time.time() - max(0.0, float(max_age_days)) * 86400.0
        extra_and = f" AND ({extra_where})" if extra_where else ""
        extra_only = f"WHERE {extra_where}" if extra_where else ""

        done: Future[int] = Future()
        by_age = True
        total = 0

        def _excess() -> int:
            row = self._get_writer_conn().execute(f"SELECT COUNT(*) FROM {table} {extra_only}").fetchone()
            return int(row[0]) - cap

        def _batch(where: str, params: tuple) -> int:
            sql = f"""
                DELETE FROM {table} WHERE {pk_col} IN (
                    SELECT {pk_col} FROM {table} {where}
                    ORDER BY {ts_col} ASC, {pk_col} ASC LIMIT ?
                )
            """
            return self._transaction(False, _affected, (sql, params))

        def _propagate_step_error(step_fut: Future) -> None:
            # 写线程异常退出或队列被关闭取消时，将异常透传给外层 done，防止调用方永久挂死
            if done.done():
                return
            try:
                if step_fut.cancelled():
                    done.set_exception(RuntimeError("StateDB 协作清理任务被取消"))
                    return
                exc = step_fut.exception()
                if exc is not None:
                    done.set_exception(exc)
            except Exception:
                pass

        def _step() -> None:
            nonlocal total, by_age
            if done.done():
                return
            try:
                if by_age:
                    deleted = _batch(f"WHERE {ts_col} < ?{extra_and}", (cutoff_ts, batch_limit))
                    by_age = deleted >= batch_limit
                    total += deleted
                    more = by_age or _excess() > 0
                else:
                    # Recheck the cap after yielding: other writes may have changed the count.
                    excess = _excess()
                    deleted = _batch(extra_only, (min(excess, batch_limit),)) if excess > 0 else 0
                    total += deleted
                    more = 0 < deleted < excess
                if more:
                    with self._state_lock:
                        if not self._closed:
                            next_fut: Future[Any] = Future()
                            next_fut.add_done_callback(_propagate_step_error)
                            self._write_queue.put((PRIORITY_LOW, next(self._write_seq), _step, (), next_fut))
                            return
                if not done.done():
                    done.set_result(total)
            except BaseException as exc:
                if not done.done():
                    done.set_exception(exc)

        first_fut = self._submit_write(_step, wait=False, priority=PRIORITY_LOW)
        if isinstance(first_fut, Future):
            first_fut.add_done_callback(_propagate_step_error)
        return done.result() if wait else done

    def prune_telemetry(
        self,
        max_age_days: float = 30,
        max_rows: int = 50000,
        chunk_size: int = DEFAULT_PRUNE_MAX_BATCH,
        *,
        wait: bool = True,
    ) -> int | Future[int]:
        """协作式分批清理 `tool_telemetry`：每批最多删除 <= 1000 行即让出写线程给高优任务。"""
        return self._prune_table_cooperative("tool_telemetry", max_age_days, max_rows, chunk_size, wait)

    def prune_audit_events(
        self,
        max_age_days: float = 90,
        max_rows: int = 100000,
        chunk_size: int = DEFAULT_PRUNE_MAX_BATCH,
        *,
        wait: bool = True,
    ) -> int | Future[int]:
        """保守低频协作式分批清理 `audit_events`（默认 90d / 100000 行）。"""
        return self._prune_table_cooperative("audit_events", max_age_days, max_rows, chunk_size, wait)

    def prune_sse_connections(
        self,
        max_age_days: float = 90,
        max_rows: int = 100000,
        chunk_size: int = DEFAULT_PRUNE_MAX_BATCH,
        *,
        wait: bool = True,
    ) -> int | Future[int]:
        """保守低频协作式分批清理 `sse_connections`（默认 90d / 100000 行）。"""
        return self._prune_table_cooperative("sse_connections", max_age_days, max_rows, chunk_size, wait)

    def prune_jobs(
        self,
        max_age_days: float = 90,
        max_rows: int = 100000,
        chunk_size: int = DEFAULT_PRUNE_MAX_BATCH,
        *,
        wait: bool = True,
    ) -> int | Future[int]:
        """保守低频协作式分批清理非运行态 `jobs`（默认 90d / 100000 行）。"""
        return self._prune_table_cooperative(
            "jobs", max_age_days, max_rows, chunk_size, wait,
            pk_col="job_id", ts_col="created_at", extra_where="state != 'running'",
        )

    # ------------------------------------------------------------------
    # Read-only query APIs
    # ------------------------------------------------------------------

    def _read_one(self, sql: str, params: tuple) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute(sql, params).fetchone()
            return dict(row) if row is not None else None

    def _read_many(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            return [dict(row) for row in conn.execute(sql, params).fetchall()]

    def _recent(
        self, table: str, limit: int, *, columns: str = "*", order: str = "ts DESC, id DESC",
        since_ts: float | None = None, **filters: Any,
    ) -> list[dict[str, Any]]:
        # Identifiers come only from fixed private call sites. Empty strings remain filters.
        active = {name: value for name, value in filters.items() if value is not None}
        clauses = [f"{name} = ?" for name in active]
        params = list(active.values())
        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(float(since_ts))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT {columns} FROM {table} {where} ORDER BY {order} LIMIT ?"
        return self._read_many(sql, (*params, max(1, int(limit))))

    def query_recent_telemetry(
        self,
        limit: int = 100,
        *,
        channel_id: str | None = None,
        tool_name: str | None = None,
        since_ts: float | None = None,
    ) -> list[dict[str, Any]]:
        """Query recent rows from `tool_telemetry` ordered by `ts DESC, id DESC`."""
        return self._recent(
            "tool_telemetry", limit, channel_id=channel_id, tool_name=tool_name, since_ts=since_ts,
        )

    def get_job(
        self,
        job_id: str,
        channel_id: str,
    ) -> dict[str, Any] | None:
        """按 job_id + channel_id 查询单条作业完整记录。

        通道隔离硬契约：`channel_id` 为必填非空参数，SQL 恒带 `AND channel_id = ?`，
        从接口层彻底杜绝跨通道读取。
        """
        clean_ch = str(channel_id or "").strip()
        if not clean_ch:
            raise ValueError("channel_id is required")
        jid = str(job_id or "").strip()
        if not jid:
            return None
        return self._read_one("SELECT * FROM jobs WHERE job_id = ? AND channel_id = ?", (jid, clean_ch))

    def query_recent_jobs(
        self,
        channel_id: str | int | None = None,
        *,
        limit: int = 50,
        project_name: str | None = None,
        state: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query recent rows from `jobs` ordered by `created_at DESC`."""
        # 兼容旧位置调用 query_recent_jobs(limit) 与新调用 query_recent_jobs(channel_id, limit=..., status=...)
        if isinstance(channel_id, int):
            limit = channel_id
            channel_id = None
        effective_state = state if state is not None else status
        return self._recent(
            "jobs", limit, order="created_at DESC", channel_id=channel_id,
            project_name=project_name, state=effective_state,
        )

    def query_recent_sse_connections(
        self,
        limit: int = 50,
        *,
        channel_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query recent SSE lifecycle records from `sse_connections`."""
        return self._recent("sse_connections", limit, channel_id=channel_id)

    def query_recent_audit_events(
        self,
        limit: int = 100,
        *,
        channel_id: str | None = None,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query recent rows from `audit_events` ordered by `ts DESC, id DESC`."""
        return self._recent("audit_events", limit, channel_id=channel_id, category=category)

    def get_telemetry_summary(
        self,
        *,
        since_ts: float | None = None,
        channel_id: str | None = None,
    ) -> dict[str, Any]:
        """下推 SQL GROUP BY 计算遥测聚合统计，仅拉取必要 e2e_ms 列计算分位数。"""
        clauses: list[str] = []
        params: list[Any] = []
        if channel_id is not None:
            clauses.append("channel_id = ?")
            params.append(channel_id)
        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(float(since_ts))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        e2e_clauses = list(clauses) + ["e2e_ms IS NOT NULL"]
        e2e_where_sql = f"WHERE {' AND '.join(e2e_clauses)}"

        group_sql = f"""
            SELECT
                tool_name,
                COUNT(*) AS calls,
                COALESCE(SUM(CASE WHEN ok != 0 THEN 1 ELSE 0 END), 0) AS ok_calls,
                COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END), 0) AS errors,
                SUM(e2e_ms) AS sum_e2e_ms,
                COUNT(e2e_ms) AS cnt_e2e_ms,
                AVG(e2e_ms) AS avg_e2e_ms,
                MAX(e2e_ms) AS max_e2e_ms,
                SUM(tool_ms) AS sum_tool_ms,
                COUNT(tool_ms) AS cnt_tool_ms,
                SUM(overhead_ms) AS sum_overhead_ms,
                COUNT(overhead_ms) AS cnt_overhead_ms,
                SUM(loop_lag_ms) AS sum_loop_lag_ms,
                COUNT(loop_lag_ms) AS cnt_loop_lag_ms
            FROM tool_telemetry
            {where_sql}
            GROUP BY tool_name
        """
        # SQL 侧排序后直接线性分组计算分位数，避免把全表 7 列拉入 Python
        pct_sql = f"""
            SELECT tool_name, e2e_ms
            FROM tool_telemetry
            {e2e_where_sql}
            ORDER BY e2e_ms ASC
        """

        with self._read_conn() as conn:
            # 同一只读事务内钉住快照，确保总量聚合与分位数口径一致
            conn.execute("BEGIN")
            try:
                group_rows = conn.execute(group_sql, params).fetchall()
                pct_rows = conn.execute(pct_sql, params).fetchall() if group_rows else []
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        all_e2e: list[float] = []
        per_tool_e2e: dict[str, list[float]] = {}
        for r in pct_rows:
            val = float(r["e2e_ms"])
            all_e2e.append(val)
            tname = str(r["tool_name"] or "")
            per_tool_e2e.setdefault(tname, []).append(val)

        total = ok_calls = 0
        metrics = ("e2e_ms", "tool_ms", "overhead_ms", "loop_lag_ms")
        sums = dict.fromkeys(metrics, 0.0)
        counts = dict.fromkeys(metrics, 0)

        by_tool: dict[str, dict[str, Any]] = {}
        for r in group_rows:
            calls = int(r["calls"])
            total += calls
            ok_calls += int(r["ok_calls"])
            for metric in metrics:
                count = int(r[f"cnt_{metric}"])
                if count:
                    sums[metric] += float(r[f"sum_{metric}"])
                    counts[metric] += count

            tname = str(r["tool_name"] or "")
            tsorted = per_tool_e2e.get(tname, [])
            by_tool[tname] = {
                "calls": calls,
                "errors": int(r["errors"]),
                "avg_e2e_ms": round(float(r["avg_e2e_ms"]), 3) if r["avg_e2e_ms"] is not None else 0.0,
                "max_e2e_ms": round(float(r["max_e2e_ms"]), 3) if r["max_e2e_ms"] is not None else 0.0,
                "p95_e2e_ms": round(_percentile(tsorted, 95.0), 3) if tsorted else 0.0,
            }

        def _mean(metric: str) -> float:
            return round(sums[metric] / counts[metric], 3) if counts[metric] else 0.0

        error_calls = total - ok_calls
        return {
            "total_calls": total,
            "ok_calls": ok_calls,
            "error_calls": error_calls,
            "error_rate": round(error_calls / total, 4) if total else 0.0,
            "avg_e2e_ms": _mean("e2e_ms"),
            "p95_e2e_ms": round(_percentile(all_e2e, 95.0), 3),
            "p99_e2e_ms": round(_percentile(all_e2e, 99.0), 3),
            "avg_tool_ms": _mean("tool_ms"),
            "avg_overhead_ms": _mean("overhead_ms"),
            "avg_loop_lag_ms": _mean("loop_lag_ms"),
            "by_tool": by_tool,
        }

    # ------------------------------------------------------------------
    # Phase 1B: OAuth APIs
    # ------------------------------------------------------------------

    def upsert_oauth_client_bounded(
        self,
        channel_id: str,
        client_id: str,
        payload_json: str,
        *,
        max_clients: int = 128,
        created_at: float | None = None,
        now_ts: float | None = None,
        wait: bool = True,
    ) -> str | Future[str]:
        """带活跃客户端上限的原子写入：超限时优先清理无活跃 token 的最旧客户端，仍超限则拒绝写入。"""
        cid = str(channel_id or "").strip()
        clid = str(client_id or "").strip()
        if not cid or not clid:
            raise ValueError("upsert_oauth_client_bounded requires non-empty channel_id and client_id")
        limit = max(1, int(max_clients))
        ts_val = float(created_at) if created_at is not None else time.time()
        check_now = float(now_ts) if now_ts is not None else time.time()

        def _register(conn: sqlite3.Connection) -> str:
            if _affected(conn, "UPDATE oauth_clients SET payload_json = ? WHERE channel_id = ? AND client_id = ?",
                         (str(payload_json), cid, clid)):
                return clid
            count = conn.execute("SELECT COUNT(*) FROM oauth_clients WHERE channel_id = ?", (cid,)).fetchone()[0]
            need_evict = count - limit + 1
            if need_evict > 0:
                removed = _affected(conn, """
                    DELETE FROM oauth_clients WHERE channel_id = ? AND client_id IN (
                        SELECT c.client_id FROM oauth_clients c
                        WHERE c.channel_id = ? AND NOT EXISTS (
                            SELECT 1 FROM oauth_tokens t
                            WHERE t.channel_id = c.channel_id AND t.client_id = c.client_id
                              AND t.revoked_at IS NULL AND t.expires_at > ?
                        )
                        ORDER BY c.created_at ASC, c.client_id ASC LIMIT ?
                    )
                """, (cid, cid, check_now, need_evict))
                if removed < need_evict:
                    raise ValueError(
                        f"OAuth 客户端数量已达上限 ({limit})，且所有已注册客户端均持有活跃令牌，拒绝注册新客户端"
                    )
            conn.execute(
                "INSERT INTO oauth_clients (channel_id, client_id, payload_json, created_at) VALUES (?, ?, ?, ?)",
                (cid, clid, str(payload_json), ts_val),
            )
            return clid

        return self._write(_register, wait=wait)

    def get_oauth_client(self, channel_id: str, client_id: str) -> dict[str, Any] | None:
        return self._read_one(
            "SELECT * FROM oauth_clients WHERE channel_id = ? AND client_id = ?",
            (str(channel_id), str(client_id)),
        )

    def list_oauth_clients(self, channel_id: str | None = None) -> list[dict[str, Any]]:
        if channel_id is None:
            return self._read_many("SELECT * FROM oauth_clients ORDER BY channel_id ASC, created_at ASC")
        return self._read_many(
            "SELECT * FROM oauth_clients WHERE channel_id = ? ORDER BY created_at ASC", (str(channel_id),),
        )

    def upsert_oauth_token(
        self,
        channel_id: str,
        token_hash: str,
        token_type: str,
        client_id: str,
        scopes_json: str,
        resource: str | None,
        expires_at: int,
        *,
        revoked_at: float | None = None,
        created_at: float | None = None,
        overwrite: bool = True,
        wait: bool = True,
    ) -> str | Future[str]:
        """Insert or update a hashed OAuth token record (never stores plaintext token)."""
        rec = dict(
            channel_id=channel_id, token_hash=token_hash, token_type=token_type, client_id=client_id,
            scopes_json=scopes_json, resource=resource, expires_at=expires_at, revoked_at=revoked_at,
            created_at=created_at,
        )
        # A single legacy write always clears both grant fields, never a pre-existing revocation.
        row = _token_row(rec, time.time() if created_at is None else created_at, "upsert_oauth_token")
        return self._write(_execute, _TOKEN_UPSERT if overwrite else _TOKEN_IGNORE, row, row[1], wait=wait)

    def upsert_oauth_tokens_batch(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        overwrite: bool = True,
        wait: bool = True,
    ) -> int | Future[int]:
        """在高优队列单事务内原子批量 upsert 多条 OAuth token 记录，供换票等复合写操作调用。"""
        if not records:
            return _zero_write(wait)
        now = time.time()
        rows = [_token_row(rec, now, "upsert_oauth_tokens_batch") for rec in records]
        return self._write(_save_tokens, rows, overwrite, wait=wait)

    def exchange_oauth_refresh_token(
        self,
        channel_id: str,
        refresh_token_hash: str,
        client_id: str,
        *,
        new_access_hash: str,
        new_access_expires_at: int,
        requested_scopes: Sequence[str] | None = None,
        now_ts: float | None = None,
        wait: bool = True,
    ) -> tuple[list[str], str | None, str | None, str | None] | Future[tuple[list[str], str | None, str | None, str | None]]:
        """单事务原子校验 refresh_token（未吊销、未过期、客户端匹配、scope 未越权）并签发新 access_token。"""
        cid = str(channel_id or "").strip()
        rhash = str(refresh_token_hash or "").strip()
        clid = str(client_id or "").strip()
        ahash = str(new_access_hash or "").strip()
        if not cid or not rhash or not clid or not ahash:
            raise ValueError(
                "exchange_oauth_refresh_token requires non-empty channel_id, refresh_token_hash, client_id, new_access_hash"
            )
        now_val = float(now_ts) if now_ts is not None else time.time()
        req_scopes = [str(s) for s in requested_scopes] if requested_scopes else None

        def _exchange(conn: sqlite3.Connection) -> tuple[list[str], str | None, str | None, str | None]:
            row = conn.execute(
                """
                SELECT client_id, scopes_json, resource, expires_at, revoked_at, grant_redirect_sha256, grant_id
                FROM oauth_tokens
                WHERE channel_id = ? AND token_hash = ? AND token_type = 'refresh'
                """,
                (cid, rhash),
            ).fetchone()
            if row is None:
                raise ValueError("refresh_token 不存在或无效")
            if row[4] is not None:
                raise ValueError("refresh_token 已被吊销")
            if int(row[3] or 0) < now_val:
                raise ValueError("refresh_token 已过期")
            if str(row[0] or "") != clid:
                raise ValueError("refresh_token 与客户端不匹配")
            original = _decode_scopes(row[1])
            if req_scopes and not set(req_scopes).issubset(original):
                raise ValueError("请求的 scope 超出原授权范围")
            final_scopes = req_scopes or original
            resource = str(row[2]) if row[2] is not None else None
            # Follow only this refresh grant, never another grant of the same client.
            redirect, grant_id = row[5], row[6]
            conn.execute(_TOKEN_UPSERT, (
                cid, ahash, "access", clid, json.dumps(final_scopes, ensure_ascii=False),
                resource, int(new_access_expires_at), None, now_val, redirect, grant_id,
            ))
            return final_scopes, resource, redirect, grant_id

        return self._write(_exchange, wait=wait)

    def get_oauth_token(
        self,
        channel_id: str,
        token_hash: str,
        *,
        token_type: str | None = None,
    ) -> dict[str, Any] | None:
        sql = "SELECT * FROM oauth_tokens WHERE channel_id = ? AND token_hash = ?"
        params = (str(channel_id), str(token_hash))
        if token_type is None:
            return self._read_one(sql, params)
        return self._read_one(sql + " AND token_type = ?", (*params, str(token_type)))

    def list_oauth_grants(self, channel_id: str) -> list[dict[str, Any]]:
        """Active connections for the local owner. No token or token hash leaves SQLite."""
        with self._read_conn() as conn:
            rows = conn.execute("""
                SELECT client_id, grant_id, grant_redirect_sha256, MIN(created_at) AS issued_at
                FROM oauth_tokens
                WHERE channel_id = ? AND revoked_at IS NULL
                  AND token_type IN ('access', 'refresh')
                  AND EXISTS (SELECT 1 FROM json_each(scopes_json) WHERE value = 'gateway')
                GROUP BY client_id, grant_id, grant_redirect_sha256
                HAVING MAX(expires_at) > ?
                ORDER BY issued_at DESC
            """, (channel_id, time.time())).fetchall()
            return [dict(row) for row in rows]

    def list_active_oauth_tokens(
        self,
        channel_id: str,
        *,
        token_type: str | None = "access",
        now_ts: float | None = None,
    ) -> list[dict[str, Any]]:
        """List non-expired, non-revoked tokens for cache warm-up."""
        now_val = float(now_ts) if now_ts is not None else time.time()
        sql = "SELECT * FROM oauth_tokens WHERE channel_id = ? AND revoked_at IS NULL AND expires_at >= ?"
        params = (str(channel_id), now_val)
        if token_type is None:
            return self._read_many(sql, params)
        return self._read_many(sql + " AND token_type = ?", (*params, str(token_type)))

    def revoke_oauth_token(
        self,
        channel_id: str,
        token_hash: str,
        *,
        revoked_at: float | None = None,
        cascade_client: bool = True,
        wait: bool = True,
    ) -> tuple[bool, list[str], str | None] | Future[tuple[bool, list[str], str | None]]:
        """Mark a token (and optionally all tokens for its client_id) as revoked in one transaction.

        Returns `(changed, revoked_hashes, client_id)`.
        """
        cid = str(channel_id or "").strip()
        th = str(token_hash or "").strip()
        rev_ts = float(revoked_at) if revoked_at is not None else time.time()

        def _revoke(conn: sqlite3.Connection) -> tuple[bool, list[str], str | None]:
            target = conn.execute(
                "SELECT client_id, revoked_at FROM oauth_tokens WHERE channel_id = ? AND token_hash = ?",
                (cid, th),
            ).fetchone()
            if target is None:
                return False, [], None
            client = str(target[0] or "") or None
            if cascade_client and client:
                changed, hashes = _revoke_client(conn, cid, client, rev_ts, active_only=False)
            else:
                hashes = [th]
                changed = _affected(
                    conn, "UPDATE oauth_tokens SET revoked_at = ? "
                    "WHERE channel_id = ? AND token_hash = ? AND revoked_at IS NULL",
                    (rev_ts, cid, th),
                )
            return changed > 0 or target[1] is not None, hashes, client

        return self._write(_revoke, wait=wait)

    def revoke_oauth_client_tokens(
        self,
        channel_id: str,
        client_id: str,
        *,
        revoked_at: float | None = None,
        wait: bool = True,
    ) -> list[str] | Future[list[str]]:
        """Revoke all tokens belonging to `(channel_id, client_id)` and return affected hashes."""
        cid = str(channel_id or "").strip()
        clid = str(client_id or "").strip()
        rev_ts = float(revoked_at) if revoked_at is not None else time.time()

        def _revoke(conn: sqlite3.Connection) -> list[str]:
            _, hashes = _revoke_client(conn, cid, clid, rev_ts, active_only=True)
            return hashes

        return self._write(_revoke, wait=wait)

    # ------------------------------------------------------------------
    # Schema metadata (key-value)
    # ------------------------------------------------------------------

    def get_meta_json(self, key: str) -> Any:
        value = self.get_meta(key)
        if not value:
            return None
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return None

    def set_meta_json(self, key: str, value: Any) -> None:
        self.set_meta(key, json.dumps(value, allow_nan=False, separators=(",", ":")))

    def get_meta(self, key: str) -> str | None:
        """Read a string value from `schema_meta`, or None if absent."""
        k = str(key or "").strip()
        if not k:
            return None
        row = self._read_one("SELECT value FROM schema_meta WHERE key = ?", (k,))
        return str(row["value"]) if row is not None else None

    def claim_meta_once(self, key: str, value: str) -> bool:
        """Durable, single-winner claim; no read/overwrite race across workers."""
        def _claim(conn: sqlite3.Connection) -> bool:
            return _affected(
                conn, "INSERT INTO schema_meta (key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO NOTHING", (key, value, time.time()),
            ) == 1

        return self._write(_claim)

    def release_meta_once(self, key: str, expected_value: str) -> bool:
        """仅当当前值仍等于 expected_value 时原子删除占坑键，防止误删其他并发请求的占坑。"""
        k = str(key or "").strip()
        if not k:
            return False

        return self._write(
            _affected, "DELETE FROM schema_meta WHERE key = ? AND value = ?", (k, str(expected_value)),
        ) == 1

    def set_meta(
        self,
        key: str,
        value: str,
        *,
        updated_at: float | None = None,
        wait: bool = True,
    ) -> None:
        """Insert or update a key-value entry in `schema_meta`."""
        k = str(key or "").strip()
        if not k:
            raise ValueError("set_meta requires a non-empty key")
        val_str = str(value)
        ts_val = float(updated_at) if updated_at is not None else time.time()

        self._write(
            _execute, """
            INSERT INTO schema_meta (key, value, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """, (k, val_str, ts_val), wait=wait,
        )

    # ------------------------------------------------------------------
    # Independent local Agent dispatch tasks (agent_tasks)
    # ------------------------------------------------------------------

    def create_or_dedup_task(
        self, client_request_id: str, request_digest: str, *, boot_epoch: str, task_id: str,
        parent_task_id: str = "", wave_id: str = "", channel: str = "", source: str = "",
        project_name: str = "", project_root: str = "", preset: str = "", created_at: float | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        """Reserve before Git/CLI. Dispatcher compares the returned digest before reusing a row."""
        if not request_digest or not boot_epoch or not task_id:
            raise ValueError("request_digest, boot_epoch and task_id are required")
        return self.create_agent_task_if_absent(
            client_request_id=client_request_id, request_digest=request_digest, boot_epoch=boot_epoch,
            task_id=task_id, parent_task_id=parent_task_id, wave_id=wave_id, channel=channel,
            source=source, project_name=project_name, project_root=project_root, preset=preset,
            state="queued", created_at=created_at,
        )

    def create_agent_task_if_absent(
        self,
        *,
        client_request_id: str,
        task_id: str,
        parent_task_id: str = "",
        wave_id: str = "",
        channel: str = "",
        source: str = "",
        project_name: str = "",
        project_root: str = "",
        preset: str = "",
        state: str = "running",
        base_head: str = "",
        review_bundle_json: str = "{}",
        baseline_meta_json: str = "{}",
        request_digest: str = "",
        boot_epoch: str = "",
        baseline_status: str = "unknown",
        is_git_repo: bool = False,
        error_code: str = "",
        created_at: float | None = None,
        wait: bool = True,
    ) -> tuple[bool, dict[str, Any]]:
        """按 client_request_id 幂等写入 agent_tasks；返回 (是否新建, 记录字典)。"""
        req_id = str(client_request_id or "").strip()
        if not req_id:
            raise ValueError("client_request_id must not be empty")
        now_ts = float(created_at) if created_at is not None else time.time()
        params = (
            req_id,
            str(task_id or ""),
            str(parent_task_id or ""),
            str(wave_id or ""),
            str(channel or ""),
            str(source or ""),
            str(project_name or ""),
            str(project_root or ""),
            str(preset or ""),
            str(state or "running"),
            str(base_head or ""),
            str(review_bundle_json or "{}"),
            str(baseline_meta_json or "{}"),
            str(request_digest or ""),
            str(boot_epoch or ""),
            baseline_status,
            int(bool(is_git_repo)),
            "pending_review" if source == "mcp" and state in AGENT_TASK_REVIEW_ELIGIBLE_STATES else "none",
            str(error_code or ""),
            now_ts,
            now_ts,
        )

        def _create(conn: sqlite3.Connection) -> tuple[bool, dict[str, Any]]:
            cur = conn.execute(
                """
                INSERT INTO agent_tasks (
                    client_request_id, task_id, parent_task_id, wave_id,
                    channel, source, project_name, project_root, preset,
                    state, base_head, review_bundle_json, baseline_meta_json,
                    request_digest, boot_epoch, baseline_status, is_git_repo,
                    review_status, error_code, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(client_request_id) DO NOTHING
                """,
                params,
            )
            created = cur.rowcount == 1
            row_cur = conn.execute(
                f"SELECT {_AGENT_TASK_FULL_COLUMNS} FROM agent_tasks WHERE client_request_id = ?",
                (req_id,),
            )
            row = row_cur.fetchone()
            cols = [d[0] for d in (row_cur.description or ())]
            return created, (dict(zip(cols, row)) if row is not None else {})

        res = self._write(_create, immediate=True, wait=wait)
        if not wait:
            self._attach_bg_exception_logger(res, "create_agent_task_if_absent")
            existing = self.get_agent_task_by_request_id(req_id) or {}
            return False, existing
        return res

    def _task_write(
        self, sql: str, params: tuple[Any, ...], *, bulk: bool = False, wait: bool = True,
    ) -> int:
        """Run one state command on the writer. A zero count means the caller must re-read."""
        def _command(conn: sqlite3.Connection) -> int:
            count = conn.execute(sql, params).rowcount
            if not bulk and count not in (0, 1):
                raise RuntimeError("agent task command did not address one request")
            return count

        result = self._write(_command, immediate=True, wait=wait)
        if not wait:
            self._attach_bg_exception_logger(result, "agent_task_write")
            return 0 if bulk else 1  # compatibility APIs: submission only
        return int(result)

    def start_task(
        self, client_request_id: str, expected_rev: int, *, boot_epoch: str, base_head: str = "",
        baseline_meta_json: str = "{}", baseline_status: str = "unknown",
        is_git_repo: bool = False,
    ) -> bool:
        if not boot_epoch or baseline_status not in _BASELINE_STATES:
            return False
        return self._task_write(
            "UPDATE agent_tasks SET state = 'running', revision = revision + 1, updated_at = ?, "
            "base_head = ?, baseline_meta_json = ?, baseline_status = ?, is_git_repo = ? "
            "WHERE client_request_id = ? AND revision = ? AND boot_epoch = ? AND state = 'queued'",
            (time.time(), base_head, baseline_meta_json, baseline_status, int(bool(is_git_repo)),
             client_request_id, expected_rev, boot_epoch),
        ) == 1

    def finalize_task(
        self, client_request_id: str, expected_rev: int, terminal_state: str, bundle_json: str,
        baseline_status: str, *, boot_epoch: str, exit_code: int | None = None,
        error_code: str | None = None, finished_at: float | None = None,
    ) -> bool:
        if not boot_epoch or terminal_state not in _AGENT_TASK_TERMINAL_STATES or baseline_status not in _BASELINE_STATES:
            return False
        eligible = int(terminal_state in AGENT_TASK_REVIEW_ELIGIBLE_STATES)
        now = time.time()
        return self._task_write(
            "UPDATE agent_tasks SET state = ?, revision = revision + 1, updated_at = ?, finished_at = ?, "
            "review_bundle_json = ?, baseline_status = ?, exit_code = ?, error_code = ?, "
            "review_status = CASE WHEN source = 'mcp' AND ? THEN 'pending_review' ELSE review_status END "
            "WHERE client_request_id = ? AND revision = ? AND boot_epoch = ? AND state IN ('queued', 'running')",
            (terminal_state, now, finished_at if finished_at is not None else now, bundle_json,
             baseline_status, exit_code, error_code or "", eligible, client_request_id, expected_rev, boot_epoch),
        ) == 1

    def mark_orphans_on_boot(
        self,
        current_boot_epoch: str,
        exclude_task_ids: Sequence[str] | set[str] | frozenset[str] | None = None,
        *,
        pending_request_hashes: set[str] | frozenset[str] | None = None,
    ) -> int:
        if not current_boot_epoch:
            raise ValueError("current_boot_epoch is required")
        excluded = sorted({str(tid or "").strip() for tid in (exclude_task_ids or ()) if str(tid or "").strip()})
        now = time.time()
        sql = (
            "UPDATE agent_tasks SET state = 'orphaned', revision = revision + 1, "
            "boot_epoch = ?, finished_at = ?, updated_at = ? "
            "WHERE boot_epoch != ? AND state IN ('queued', 'running')"
        )
        params: list[Any] = [current_boot_epoch, now, now, current_boot_epoch]
        if excluded:
            # 保护存在待重试 pending_terminal 记录的任务，保留其原 revision 与 boot_epoch 供后续补写
            placeholders = ",".join("?" for _ in excluded)
            sql += f" AND task_id NOT IN ({placeholders}) AND client_request_id NOT IN ({placeholders})"
            params.extend(excluded)
            params.extend(excluded)
        if pending_request_hashes:
            def _mark_with_pending(conn: sqlite3.Connection) -> int:
                # Match unread journal names against every eligible row in the same write transaction.
                protected_requests = [
                    req for (req,) in conn.execute(
                        "SELECT client_request_id FROM agent_tasks "
                        "WHERE boot_epoch != ? AND state IN ('queued', 'running')",
                        (current_boot_epoch,),
                    )
                    if hashlib.sha256(req.encode("utf-8")).hexdigest() in pending_request_hashes
                ]
                return conn.execute(
                    sql + " AND client_request_id NOT IN (SELECT value FROM json_each(?))",
                    (*params, json.dumps(protected_requests)),
                ).rowcount

            return int(self._write(_mark_with_pending, immediate=True))
        return self._task_write(sql, tuple(params), bulk=True)

    def backfill_orphan_bundle(
        self, client_request_id: str, expected_rev: int, bundle_json: str, baseline_status: str,
    ) -> bool:
        if not client_request_id or baseline_status not in _BASELINE_STATES or (bundle_json or "").strip() in ("", "{}"):
            return False
        return self._task_write(
            "UPDATE agent_tasks SET review_bundle_json = ?, baseline_status = ?, "
            "revision = revision + 1, updated_at = ? "
            "WHERE client_request_id = ? AND revision = ? AND state = 'orphaned' "
            "AND TRIM(COALESCE(review_bundle_json, '')) IN ('', '{}')",
            (bundle_json, baseline_status, time.time(), client_request_id, expected_rev),
        ) == 1

    def transition_review(
        self, client_request_id: str, expected_rev: int, to_status: str, *,
        expected_status: str = "pending_review", baseline_status: str | None = None,
    ) -> bool:
        if expected_status != "pending_review" or to_status != "reviewed" or baseline_status not in (None, "stale"):
            return False
        return self._task_write(
            "UPDATE agent_tasks SET review_status = ?, baseline_status = COALESCE(?, baseline_status), "
            "revision = revision + 1, updated_at = ? "
            "WHERE client_request_id = ? AND revision = ? AND review_status = ?",
            (to_status, baseline_status, time.time(), client_request_id, expected_rev, expected_status),
        ) == 1

    # Compatibility only: legacy unversioned callers may not mutate a command-owned run.
    def update_agent_task(
        self, task_id: str, *, state: str | None = None, exit_code: int | None = None,
        review_bundle_json: str | None = None, error_code: str | None = None,
        finished_at: float | None = None,
        updated_at: float | None = None, return_mode: bool = False, wait: bool = True,
    ) -> bool | str:
        row = self.get_agent_task(task_id)
        if not row or row["boot_epoch"] or row["request_digest"]:
            return "ignored" if return_mode else False
        now = time.time() if updated_at is None else updated_at
        key = (row["client_request_id"], row["revision"], row["state"])
        if row["state"] in _AGENT_TASK_TERMINAL_STATES:
            if (review_bundle_json or "").strip() in ("", "{}"):
                return "ignored" if return_mode else False
            mode = "backfilled"
            count = self._task_write(
                "UPDATE agent_tasks SET review_bundle_json = ?, revision = revision + 1, updated_at = ? "
                "WHERE client_request_id = ? AND revision = ? AND state = ? AND boot_epoch = '' "
                "AND TRIM(COALESCE(review_bundle_json, '')) IN ('', '{}')",
                (review_bundle_json, now, *key), wait=wait,
            )
        else:
            mode = "updated"
            if state in _AGENT_TASK_TERMINAL_STATES and finished_at is None:
                finished_at = now
            count = self._task_write(
                "UPDATE agent_tasks SET revision = revision + 1, updated_at = ?, state = COALESCE(?, state), "
                "exit_code = COALESCE(?, exit_code), review_bundle_json = COALESCE(?, review_bundle_json), "
                "error_code = COALESCE(?, error_code), "
                "finished_at = COALESCE(?, finished_at), "
                "review_status = CASE WHEN source = 'mcp' AND ? THEN 'pending_review' ELSE review_status END "
                "WHERE client_request_id = ? AND revision = ? AND state = ? AND boot_epoch = ''",
                (now, state, exit_code, review_bundle_json, error_code, finished_at,
                 int(state in AGENT_TASK_REVIEW_ELIGIBLE_STATES), *key), wait=wait,
            )
        return (mode if count else "ignored") if return_mode else count == 1

    def backfill_orphan_agent_task(
        self, client_request_id: str, review_bundle_json: str, *, wait: bool = True,
    ) -> bool:
        row = self.get_agent_task_by_request_id(client_request_id)
        return bool(row and not row["boot_epoch"] and self.backfill_orphan_bundle(
            row["client_request_id"], row["revision"], review_bundle_json, row["baseline_status"],
        ))

    def transition_agent_task_review(
        self, task_id: str, to_status: str, *, expected_status: str = "pending_review", wait: bool = True,
    ) -> bool:
        row = self.get_agent_task(task_id)
        return bool(row and not row["boot_epoch"] and self.transition_review(
            row["client_request_id"], row["revision"], to_status, expected_status=expected_status,
        ))

    def delete_agent_task(
        self, task_id: str, *, only_if_state: str, client_request_id: str,
        expected_rev: int, boot_epoch: str, wait: bool = True,
    ) -> bool:
        """Release only the same unlaunched reservation after transient dispatch rejection."""
        if not boot_epoch or not task_id or not client_request_id or only_if_state not in ("queued", "running"):
            return False
        return self._task_write(
            "DELETE FROM agent_tasks WHERE client_request_id = ? AND revision = ? AND boot_epoch = ? "
            "AND state = ? AND task_id = ?",
            (client_request_id, expected_rev, boot_epoch, only_if_state, task_id), wait=wait,
        ) == 1

    def get_agent_task(self, task_id: str) -> dict[str, Any] | None:
        tid = str(task_id or "").strip()
        if not tid:
            return None
        return self._read_one(
            f"SELECT {_AGENT_TASK_FULL_COLUMNS} FROM agent_tasks WHERE task_id = ? ORDER BY created_at DESC LIMIT 1", (tid,),
        )

    def get_agent_tasks_by_ids(
        self,
        task_ids: Sequence[str],
        *,
        include_bundle: bool = False,
    ) -> dict[str, dict[str, Any]]:
        """按 task_id 集合分块批量点查 agent_tasks（500 条分块，消除截断与 N+1）。"""
        ids = list(dict.fromkeys(str(tid or "").strip() for tid in task_ids if str(tid or "").strip()))
        if not ids:
            return {}
        select_cols = _AGENT_TASK_FULL_COLUMNS if include_bundle else _AGENT_TASK_LIGHT_COLUMNS
        result: dict[str, dict[str, Any]] = {}
        with self._read_conn() as conn:
            # 分块避免触及 SQLite 单条语句绑定参数上限
            for i in range(0, len(ids), 500):
                chunk = ids[i : i + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT {select_cols} FROM agent_tasks WHERE task_id IN ({placeholders}) ORDER BY created_at DESC",
                    chunk,
                ).fetchall()
                for row in rows:
                    d = dict(row)
                    rtid = str(d.get("task_id") or "").strip()
                    if rtid and rtid not in result:
                        result[rtid] = d
        return result

    def get_agent_task_by_request_id(self, client_request_id: str) -> dict[str, Any] | None:
        req_id = str(client_request_id or "").strip()
        if not req_id:
            return None
        return self._read_one(f"SELECT {_AGENT_TASK_FULL_COLUMNS} FROM agent_tasks WHERE client_request_id = ?", (req_id,))

    def list_agent_tasks(
        self,
        *,
        limit: int = 50,
        channel: str | None = None,
        project_name: str | None = None,
        review_status: str | None = None,
        include_bundle: bool = True,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 500))
        filters = dict(channel=channel, project_name=project_name, review_status=review_status)
        return self._recent(
            "agent_tasks", lim, columns=_AGENT_TASK_FULL_COLUMNS if include_bundle else _AGENT_TASK_LIGHT_COLUMNS,
            order="created_at DESC",
            **{key: str(value) for key, value in filters.items() if value},
        )

    def mark_orphaned_agent_tasks(
        self, *, finished_at: float | None = None, wait: bool = True,
    ) -> int:
        """Compatibility for pre-epoch records only; never orphan a live command-owned run."""
        now = time.time() if finished_at is None else finished_at
        return self._task_write(
            "UPDATE agent_tasks SET state = 'orphaned', revision = revision + 1, finished_at = ?, updated_at = ? "
            "WHERE boot_epoch = '' AND state IN ('queued', 'running')",
            (now, now), bulk=True, wait=wait,
        )

    def prune_agent_tasks(
        self,
        *,
        max_age_days: float = 30.0,
        max_rows: int = 2000,
        limit: int = 500,
        wait: bool = False,
    ) -> int:
        """单事务 LIMIT 500 清理过期或超出上限的终态 agent_tasks，避免长写事务阻塞。"""
        now = time.time()
        cutoff = now - max(0.0, float(max_age_days)) * 86400.0
        review_cutoff = now - 30 * 86400.0
        lim = max(1, min(int(limit), 500))
        keep_rows = max(1, int(max_rows))
        placeholders = ", ".join("?" for _ in _AGENT_TASK_TERMINAL_STATES)

        res = self._write(
            _affected, f"""
            DELETE FROM agent_tasks
            WHERE rowid IN (
                SELECT rowid FROM agent_tasks
                WHERE state IN ({placeholders})
                  AND (
                      (review_status = 'pending_review'
                       AND COALESCE(finished_at, updated_at, created_at) < ?)
                      OR (review_status != 'pending_review' AND (
                          COALESCE(finished_at, updated_at, created_at) < ?
                          OR rowid NOT IN (
                              SELECT rowid FROM agent_tasks
                              ORDER BY created_at DESC
                              LIMIT ?
                          )
                      ))
                  )
                ORDER BY created_at ASC
                LIMIT ?
            )
            """,
            (*_AGENT_TASK_TERMINAL_STATES, review_cutoff, cutoff, keep_rows, lim),
            immediate=True, wait=wait, priority=PRIORITY_LOW,
        )
        return int(res or 0) if wait else 0

    # ------------------------------------------------------------------
    # Persistent symbol index APIs (Phase 2)
    # ------------------------------------------------------------------

    def upsert_file_symbols_batch(
        self,
        project_key: str,
        file_records: Sequence[Mapping[str, Any]],
        max_files_per_project: int = 20000,
        wait: bool = False,
    ) -> int | Future[int]:
        """批量持久化单项目多文件符号（单写者、PRIORITY_LOW、单批 <=50 文件单事务、无 VACUUM）。

        每条 `file_records` 需包含 `rel_path`、`mtime_ns`、`size`、`parser_ver` 及 `symbols` 列表；
        `wait=False` 时显式挂载异常消费回调防止静默吞错。
        """
        norm_proj = str(project_key or "").strip()
        max_files = max(0, int(max_files_per_project))
        now = time.time()

        prepared = []
        for rec in file_records if norm_proj and file_records else ():
            path = _normalize_symbol_rel_path(str(rec.get("rel_path") or ""))
            if not path:
                continue
            metadata = (
                int(rec.get("mtime_ns") or 0), int(rec.get("size") or 0),
                int(rec.get("parser_ver") or 1), int(bool(rec.get("truncated", 0))),
                float(rec["updated_at"]) if rec.get("updated_at") is not None else now,
            )
            rows = []
            for sym in rec.get("symbols") or ():
                name = _SYMBOL_CTRL_CHAR_RE.sub("", str(sym.get("name") or "")).strip()
                if not name:
                    continue
                norm = _SYMBOL_CTRL_CHAR_RE.sub("", str(sym.get("name_norm") or name).strip()).lower()
                qualified = _SYMBOL_CTRL_CHAR_RE.sub("", str(sym.get("qualified_name") or name).strip())
                kind = _SYMBOL_CTRL_CHAR_RE.sub("", str(sym.get("kind") or "")).strip()
                signature = _SYMBOL_CTRL_CHAR_RE.sub("", str(sym.get("signature_redacted") or "")).strip()
                rows.append((
                    norm_proj, path, name, norm, qualified or name, kind,
                    int(sym.get("start_line") or 0), int(sym.get("end_line") or 0),
                    signature[:_SYMBOL_SIG_MAX_LEN], *metadata,
                ))
            prepared.append((path, rows))  # Empty parses must still delete obsolete rows.
        if not prepared:
            return _zero_write(wait)

        total = 0
        for start in range(0, len(prepared), _SYMBOL_BATCH_MAX_FILES):
            end = start + _SYMBOL_BATCH_MAX_FILES
            result = self._write(
                self._replace_symbols, norm_proj, prepared[start:end], max_files if end >= len(prepared) else 0,
                immediate=True, wait=wait, priority=PRIORITY_LOW,
            )
            if wait:
                total += result
            else:
                self._attach_bg_exception_logger(result, "upsert_file_symbols_batch")
        return total if wait else result

    @staticmethod
    def _replace_symbols(
        conn: sqlite3.Connection, project: str, chunk: list[tuple[str, list[tuple]]], max_files: int,
    ) -> int:
        inserted = 0
        for path, rows in chunk:
            conn.execute("DELETE FROM symbols WHERE project_key = ? AND rel_path = ?", (project, path))
            if rows:
                inserted += _insert_batch(conn, """
                    INSERT INTO symbols (
                        project_key, rel_path, name, name_norm, qualified_name,
                        kind, start_line, end_line, signature_redacted,
                        mtime_ns, size, parser_ver, truncated, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, rows)
        if max_files > 0:
            count = conn.execute(
                "SELECT COUNT(DISTINCT rel_path) FROM symbols WHERE project_key = ?", (project,),
            ).fetchone()[0]
            if count > max_files:
                conn.execute("""
                    DELETE FROM symbols WHERE project_key = ? AND rel_path IN (
                        SELECT rel_path FROM symbols WHERE project_key = ?
                        GROUP BY rel_path ORDER BY MAX(updated_at) ASC, rel_path ASC LIMIT ?
                    )
                """, (project, project, count - max_files))
        return inserted

    def delete_project_symbols(
        self,
        project_key: str,
        rel_paths: Sequence[str] | None = None,
        wait: bool = True,
    ) -> int | Future[int]:
        """按项目或按文件列表清理持久化符号行（不触发 VACUUM）。"""
        norm_proj = str(project_key or "").strip()
        if not norm_proj:
            return _zero_write(wait)
        if rel_paths is None:
            op = (_affected, "DELETE FROM symbols WHERE project_key = ?", (norm_proj,))
        else:
            paths = (_normalize_symbol_rel_path(str(raw)) for raw in rel_paths)
            unique = list(dict.fromkeys(p for p in paths if p))
            if not unique:
                return _zero_write(wait)
            sql = "DELETE FROM symbols WHERE rel_path IN ({keys}) AND project_key = ?"
            op = (_delete_chunks, sql, unique, norm_proj, 200)
        res = self._write(*op, immediate=True, wait=wait, priority=PRIORITY_LOW)
        return res if wait else self._attach_bg_exception_logger(res, "delete_project_symbols")

    def query_symbols(
        self,
        project_key: str,
        pattern: str,
        kind: str = "",
        path_prefix: str = "",
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        """通过有界只读连接池查询持久化符号，按精确命中 > 前缀命中 > rel_path 排序。"""
        norm_proj = str(project_key or "").strip()
        pat = str(pattern or "").strip()
        if not norm_proj or not pat:
            return []

        pat_norm = pat.lower()
        escaped = _escape_like_pattern(pat_norm)
        prefix_like = f"{escaped}%"
        contains_like = f"%{escaped}%"
        lim = max(1, min(int(limit), 200))

        clauses = [
            "project_key = ?",
            "(name_norm LIKE ? ESCAPE '\\' OR LOWER(qualified_name) LIKE ? ESCAPE '\\')",
        ]
        params: list[Any] = [pat_norm, prefix_like, norm_proj, prefix_like, contains_like]

        norm_kind = str(kind or "").strip().lower()
        if norm_kind:
            clauses.append("LOWER(kind) = ?")
            params.append(norm_kind)

        norm_prefix = _normalize_symbol_rel_path(str(path_prefix or ""))
        if norm_prefix:
            if norm_prefix.endswith("/"):
                clauses.append("rel_path LIKE ? ESCAPE '\\'")
                params.append(f"{_escape_like_pattern(norm_prefix)}%")
            else:
                clauses.append("(rel_path = ? OR rel_path LIKE ? ESCAPE '\\')")
                params.append(norm_prefix)
                params.append(f"{_escape_like_pattern(norm_prefix)}/%")

        where_sql = " AND ".join(clauses)
        sql = f"""
            SELECT
                project_key, rel_path, name, name_norm, qualified_name, kind,
                start_line, end_line, signature_redacted, mtime_ns, size,
                parser_ver, truncated, updated_at,
                CASE
                    WHEN name_norm = ? THEN 0
                    WHEN name_norm LIKE ? ESCAPE '\\' THEN 1
                    ELSE 2
                END AS match_rank
            FROM symbols
            WHERE {where_sql}
            ORDER BY match_rank ASC, rel_path ASC, start_line ASC, name ASC
            LIMIT ?
        """
        params.append(lim)

        with self._read_conn() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d.pop("match_rank", None)
                out.append(d)
            return out

    # ------------------------------------------------------------------
    # Graceful shutdown
    # ------------------------------------------------------------------

    def close(self) -> None:
        """先关闭空闲与在途只读连接，再排空写队列、执行 optimize 与 WAL checkpoint(TRUNCATE) 并关闭写连接。"""
        if threading.current_thread() is self._writer_thread:
            raise RuntimeError("StateDB.close() cannot be called from the writer thread")

        # 严格遵循全局锁序：_state_lock -> _read_conns_lock
        with self._state_lock:
            if self._closed:
                already_closed = True
            else:
                with self._read_conns_lock:
                    self._closed = True
                already_closed = False
        if already_closed:
            # 并发调用 close() 时等待写线程与 WAL checkpoint 完成再返回，避免调用方过早删除数据库文件
            self._writer_thread.join(timeout=10.0)
            return

        # 1) 先收集并关闭所有空闲只读连接（绝不持锁调用 conn.close()）
        idle_conns: list[sqlite3.Connection] = []
        with self._read_conns_lock:
            while True:
                try:
                    c = self._read_pool.get_nowait()
                except queue.Empty:
                    break
                idle_conns.append(c)
                self._all_read_conns.discard(c)
            for c in list(self._all_read_conns - self._in_flight_conns):
                idle_conns.append(c)
                self._all_read_conns.discard(c)
        for rconn in idle_conns:
            try:
                rconn.close()
            except Exception:
                pass

        # 2) 等待在途只读连接归还并完成关闭；超时则 interrupt() 后强制清理，确保 wal_checkpoint(TRUNCATE) 前 0 读句柄残留
        deadline = time.monotonic() + self._read_drain_timeout_s
        stuck_conns: list[sqlite3.Connection] = []
        with self._read_drain_cond:
            while self._in_flight_reads > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                self._read_drain_cond.wait(timeout=remaining)
            if self._in_flight_reads > 0 or self._all_read_conns:
                stuck_conns = list(self._in_flight_conns | self._all_read_conns)

        if stuck_conns:
            for sc in stuck_conns:
                try:
                    sc.interrupt()
                except Exception:
                    pass
            grace_deadline = time.monotonic() + min(1.0, self._read_drain_timeout_s)
            with self._read_drain_cond:
                while self._in_flight_reads > 0:
                    remaining = grace_deadline - time.monotonic()
                    if remaining <= 0.0:
                        break
                    self._read_drain_cond.wait(timeout=remaining)
                leftover = list(self._in_flight_conns | self._all_read_conns)
                self._all_read_conns.clear()
            for lc in leftover:
                try:
                    lc.close()
                except Exception:
                    pass

        if not self._writer_thread.is_alive():
            return

        fut: Future[None] = Future()
        with self._state_lock:
            seq = next(self._write_seq)
            self._write_queue.put((_PRIORITY_SHUTDOWN, seq, _SHUTDOWN_SENTINEL, (), fut))

        try:
            fut.result(timeout=10.0)
        finally:
            self._writer_thread.join(timeout=10.0)

    def _close_writer_on_thread(self) -> None:
        conn = self._writer_conn
        if conn is None:
            return
        try:
            try:
                conn.execute("PRAGMA optimize")
            except sqlite3.Error as exc:
                logger.warning("StateDB PRAGMA optimize failed on close: %s", exc)
            row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if row is not None:
                self.last_checkpoint = (int(row[0]), int(row[1]), int(row[2]))
        finally:
            conn.close()
            self._writer_conn = None
            self._dirty_since_checkpoint = False

    def __enter__(self) -> StateDB:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
