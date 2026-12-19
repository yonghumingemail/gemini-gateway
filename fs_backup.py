"""备份索引管理、写操作审计与受控撤回（SQLite WAL + SHA-256 去重，支持编辑/新建/删除/整批还原）。"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from fs_common import _AUDIT_LOG_LOCK, _BACKUP_INDEX_LOCK, _MAX_BACKUP_FILES, _get_file_lock
from path_guard import PathEscapeError, resolve_writable_path

_BATCH_BACKUP_TLS = threading.local()
MAX_BACKUP_BLOB_BYTES = 8 * 1024 * 1024
_MAX_PRE_RESTORE_BACKUPS = 120
_ABSENT_POST_SHA = "__ABSENT__"
_INITIALIZED_DBS_LOCK = threading.Lock()
_INITIALIZED_BACKUP_DBS: dict[str, tuple[int, int]] = {}
_logger = logging.getLogger(__name__)


def _classify_backup_error(exc: BaseException) -> str:
    """将备份写入异常归类为 BACKUP_DB_LOCKED / BACKUP_DISK_FULL / BACKUP_IO_ERROR。"""
    msg = str(exc).lower()
    if isinstance(exc, sqlite3.Error):
        if "locked" in msg or "busy" in msg:
            return "BACKUP_DB_LOCKED"
        if "full" in msg or "no space" in msg:
            return "BACKUP_DISK_FULL"
        return "BACKUP_IO_ERROR"
    if isinstance(exc, OSError):
        err_no = getattr(exc, "errno", None)
        win_err = getattr(exc, "winerror", None)
        if err_no == errno.ENOSPC or win_err in (39, 112) or "no space" in msg or "disk full" in msg:
            return "BACKUP_DISK_FULL"
        return "BACKUP_IO_ERROR"
    return "BACKUP_IO_ERROR"


def _log_backup_failure(op: str, rel_path: str, exc: BaseException) -> str:
    code = _classify_backup_error(exc)
    _logger.warning("%s 失败 [%s]: path=%s err=%s", op, code, rel_path, exc)
    return code


def _large_backup_path(data_dir: Path, backup_id: str) -> Path:
    """超过 MAX_BACKUP_BLOB_BYTES 的软删除文件安全归档路径（避免读入 SQLite 引发 OOM 且支持 undo_edit 复活）。"""
    return Path(data_dir) / "large_backups" / backup_id


def _archive_large_file(target: Path, data_dir: Path, backup_id: str) -> Path:
    """将超大待删除文件安全归档到 <data_dir>/large_backups/<backup_id>（零内存读入）。"""
    archive_path = _large_backup_path(data_dir, backup_id)
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(target), str(archive_path))
    return archive_path


def _cleanup_large_backup_files(data_dir: Path | None, backup_ids: list[str]) -> None:
    if data_dir is None or not backup_ids:
        return
    for bid in backup_ids:
        if not bid:
            continue
        p = _large_backup_path(data_dir, bid)
        try:
            if p.is_file():
                p.unlink()
        except OSError:
            pass


def _filter_recoverable_rows(
    data_path: Path, rows: list[sqlite3.Row], limit: int | None = None
) -> list[dict]:
    """过滤出可恢复的备份条目：create/move、存在 blob、或大文件 delete 且归档文件仍存在。"""
    out: list[dict] = []
    for r in rows:
        entry = _row_to_entry(r)
        action = str(entry.get("action") or "")
        has_blob = bool(r["has_blob"]) if "has_blob" in r.keys() else False
        if has_blob or action in ("create", "move"):
            out.append(entry)
        elif action == "delete" and _large_backup_path(data_path, str(entry.get("id") or "")).is_file():
            entry["archived"] = True
            out.append(entry)
        if limit is not None and len(out) >= limit:
            break
    return out

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS backup_blobs (
    sha256 TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    content BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS backups (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    at TEXT NOT NULL,
    action TEXT NOT NULL,
    project_root TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    bytes INTEGER NOT NULL DEFAULT 0,
    blob_sha256 TEXT,
    batch_id TEXT NOT NULL DEFAULT '',
    batch_size INTEGER NOT NULL DEFAULT 0,
    src_rel_path TEXT NOT NULL DEFAULT '',
    meta_moved INTEGER NOT NULL DEFAULT 0,
    restored INTEGER NOT NULL DEFAULT 0,
    post_sha256 TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'committed'
);
CREATE INDEX IF NOT EXISTS idx_backups_batch_id ON backups(batch_id);
"""


def _ensure_schema_migrations(conn: sqlite3.Connection) -> None:
    """幂等补充老版本 backups 表缺失的增量列，确保原地升级零破坏。"""
    cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(backups)").fetchall()}
    if "state" not in cols:
        conn.execute("ALTER TABLE backups ADD COLUMN state TEXT NOT NULL DEFAULT 'committed'")
    if "post_sha256" not in cols:
        conn.execute("ALTER TABLE backups ADD COLUMN post_sha256 TEXT NOT NULL DEFAULT ''")


def _backup_db_path(data_dir: Path) -> Path:
    """硬红线：backups.sqlite3 必须位于 data_dir/backups.sqlite3，严禁放入 data_dir/backups/。"""
    return Path(data_dir) / "backups.sqlite3"


def _row_to_entry(row: sqlite3.Row) -> dict[str, Any]:
    """将数据库行还原为与历史 index.json 100% 兼容的字典结构。"""
    entry: dict[str, Any] = {
        "id": str(row["id"]),
        "at": str(row["at"]),
        "action": str(row["action"]),
        "project_root": str(row["project_root"]),
        "rel_path": str(row["rel_path"]),
        "bytes": int(row["bytes"]),
    }
    if row["batch_id"]:
        entry["state"] = str(row["state"])
        entry["batch_id"] = str(row["batch_id"])
        if int(row["batch_size"]) > 0:
            entry["batch_size"] = int(row["batch_size"])
    if row["action"] == "move" or row["src_rel_path"]:
        entry["src_rel_path"] = str(row["src_rel_path"])
        entry["meta_moved"] = bool(row["meta_moved"])
    if row["restored"]:
        entry["restored"] = True
    return entry


@contextlib.contextmanager
def _transaction(conn):
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def _store_blob(conn, data: bytes, sha=None):
    digest = sha or hashlib.sha256(data).hexdigest()
    conn.execute(
        "INSERT OR IGNORE INTO backup_blobs (sha256, size, content) VALUES (?, ?, ?)",
        (digest, len(data), sqlite3.Binary(data)),
    )
    return digest


def _store_entry(conn, entry, bid, size, sha, *, legacy=False):
    # 历史导入不得替换已有记录；常规写入沿用相同的字段转换。
    conflict = "IGNORE" if legacy else "REPLACE"
    count = entry.get("batch_size")
    if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
        count = 0
    conn.execute(
        f"""INSERT OR {conflict} INTO backups (
            id, at, action, project_root, rel_path, bytes, blob_sha256,
            batch_id, batch_size, src_rel_path, meta_moved, restored, post_sha256, state
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            bid, str(entry.get("at") or ""), str(entry.get("action") or "edit"),
            str(entry.get("project_root") or ""), str(entry.get("rel_path") or ""),
            size, sha, str(entry.get("batch_id") or ""), count, str(entry.get("src_rel_path") or ""),
            int(bool(entry.get("meta_moved"))), int(bool(entry.get("restored"))),
            str(entry.get("post_sha256") or ""), str(entry.get("state") or "committed"),
        ),
    )


def _collect_unused_blobs(conn):
    conn.execute("""DELETE FROM backup_blobs WHERE sha256 NOT IN (
        SELECT DISTINCT blob_sha256 FROM backups WHERE blob_sha256 IS NOT NULL
    )""")


def _maybe_import_legacy_unlocked(conn: sqlite3.Connection, data_dir: Path) -> bool:
    """首次访问某 data_dir 时，若存在历史 backups/index.json，幂等导入其元数据与快照内容。"""
    legacy_dir = Path(data_dir) / "backups"
    legacy_idx = legacy_dir / "index.json"
    row = conn.execute("SELECT value FROM meta WHERE key = 'legacy_index_imported'").fetchone()
    if row is not None or not legacy_idx.is_file():
        return True

    try:
        raw = json.loads(legacy_idx.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            _logger.warning("历史备份索引格式异常（非列表），保留未导入状态待重试: %s", legacy_idx)
            return False
        items = [x for x in raw if isinstance(x, dict)]
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        # 读取/解析失败时绝不置完成标记，确保下次连接可以重试导入
        _logger.warning("读取历史备份索引失败，保留未导入状态待重试: %s (%s)", legacy_idx, exc)
        return False

    all_imported = True
    with _transaction(conn):
        # 再次确认未被并发线程导入
        if conn.execute("SELECT 1 FROM meta WHERE key = 'legacy_index_imported'").fetchone() is not None:
            return True
        # 历史 index.json 按最新在前存放，逆序插入使 seq 保持新记录更大
        for item in reversed(items):
            bid = str(item.get("id") or "").strip()
            if not bid:
                continue
            action = str(item.get("action") or "edit")
            blob_sha: str | None = None
            raw_bytes_len = item.get("bytes")
            try:
                size_val = int(raw_bytes_len) if raw_bytes_len is not None else 0
            except (TypeError, ValueError):
                size_val = 0

            if action not in ("create", "move"):
                snap_file = legacy_dir / bid
                if not snap_file.is_file():
                    # 快照缺失或读失败时跳过插入（否则后续 INSERT OR IGNORE 无法补写 blob）
                    _logger.warning("历史备份快照缺失，保留未完成状态待重试: %s", snap_file)
                    all_imported = False
                    continue
                try:
                    data = snap_file.read_bytes()
                    blob_sha = _store_blob(conn, data)
                    size_val = len(data)
                except OSError as exc:
                    _logger.warning("读取历史备份快照失败，保留未完成状态待重试: %s (%s)", snap_file, exc)
                    all_imported = False
                    continue

            _store_entry(conn, item, bid, size_val, blob_sha, legacy=True)

        if all_imported:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('legacy_index_imported', '1')"
            )
    return all_imported


def _db_cache_key(db_file: Path) -> str:
    return os.path.normcase(os.path.abspath(str(db_file)))


def _db_fingerprint(db_file: Path) -> tuple[int, int] | None:
    try:
        st = db_file.stat()
    except OSError:
        return None
    if st.st_size <= 0:
        return None
    return (int(st.st_ino), int(st.st_ctime_ns))


@contextlib.contextmanager
def _connect(data_dir: Path, *, create: bool = True):
    """短生命周期 SQLite WAL 连接，退出时可靠关闭以杜绝 Windows 文件占用（WinError 32）。"""
    db_file = _backup_db_path(data_dir)
    if create:
        db_file.parent.mkdir(parents=True, exist_ok=True)
    db_key = _db_cache_key(db_file)
    fp_before = _db_fingerprint(db_file)
    with _INITIALIZED_DBS_LOCK:
        is_initialized = fp_before is not None and _INITIALIZED_BACKUP_DBS.get(db_key) == fp_before

    conn = sqlite3.connect(str(db_file), timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        if not is_initialized:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA_SQL)
            _ensure_schema_migrations(conn)
            legacy_ready = _maybe_import_legacy_unlocked(conn, data_dir)
            fp_after = _db_fingerprint(db_file)
            if legacy_ready and fp_after is not None:
                with _INITIALIZED_DBS_LOCK:
                    _INITIALIZED_BACKUP_DBS[db_key] = fp_after
        yield conn
    finally:
        conn.close()


def _has_backup_store(data_dir: Path) -> bool:
    """检查该 data_dir 是否存在 SQLite 库或待导入的历史 index.json。"""
    return _backup_db_path(data_dir).is_file() or (Path(data_dir) / "backups" / "index.json").is_file()


def _prune_old_backups_in_tx(conn: sqlite3.Connection) -> list[str]:
    """在当前事务内按批次整组裁剪主配额，并独立裁剪 pre_restore 小配额，最后回收孤儿 blob。"""
    deleted_any = False

    # 1) 主配额（action != 'pre_restore'）：按 batch_id 整组淘汰，单条独立成组，绝不撕裂批次
    main_rows = conn.execute(
        "SELECT seq, batch_id FROM backups WHERE action != 'pre_restore' AND state = 'committed' ORDER BY seq DESC"
    ).fetchall()
    if len(main_rows) > _MAX_BACKUP_FILES:
        groups: dict[str, list[int]] = {}
        for seq, batch_id in main_rows:
            key = f"b:{batch_id}" if batch_id else f"s:{seq}"
            groups.setdefault(key, []).append(int(seq))

        delete_seqs: list[int] = []
        kept = 0
        evicting = False
        for grp in groups.values():
            if not evicting and (kept == 0 or kept + len(grp) <= _MAX_BACKUP_FILES):
                kept += len(grp)
            else:
                evicting = True
                delete_seqs.extend(grp)

        evicted_ids: list[str] = []
        for i in range(0, len(delete_seqs), 500):
            chunk = delete_seqs[i : i + 500]
            placeholders = ",".join("?" for _ in chunk)
            ev_rows = conn.execute(
                f"SELECT id FROM backups WHERE seq IN ({placeholders}) AND blob_sha256 IS NULL AND action = 'delete'",
                chunk,
            ).fetchall()
            evicted_ids.extend(str(r["id"]) for r in ev_rows if r["id"])
            conn.execute(f"DELETE FROM backups WHERE seq IN ({placeholders})", chunk)
            deleted_any = True
    else:
        evicted_ids = []

    # 2) pre_restore 不占主配额，按独立小配额（120 条）清理
    pre_total = int(
        conn.execute("SELECT COUNT(*) FROM backups WHERE action = 'pre_restore'").fetchone()[0]
    )
    if pre_total > _MAX_PRE_RESTORE_BACKUPS:
        conn.execute(
            """
            DELETE FROM backups
            WHERE action = 'pre_restore'
              AND seq NOT IN (
                  SELECT seq FROM backups WHERE action = 'pre_restore' ORDER BY seq DESC LIMIT ?
              )
            """,
            (_MAX_PRE_RESTORE_BACKUPS,),
        )
        deleted_any = True

    if deleted_any:
        _collect_unused_blobs(conn)
    return evicted_ids


def _commit_backup_records_unlocked(
    data_dir: Path, records: list[tuple[dict[str, Any], bytes | None, str | None]]
) -> None:
    """在单事务中批量写入备份记录与去重内容块（供单次写入与 _batch_backup_index_session 共用）。"""
    if not records:
        return
    with _connect(data_dir, create=True) as conn:
        if records[0][0].get("state") == "pending":
            # 文件替换前必须先持久化快照，不能只依赖 WAL 的下一次检查点。
            conn.execute("PRAGMA synchronous=FULL")
        with _transaction(conn):
            for entry, blob, sha in records:
                if blob is not None:
                    sha = _store_blob(conn, blob, sha)
                _store_entry(conn, entry, str(entry["id"]), int(entry.get("bytes") or 0), sha)
            evicted_ids = _prune_old_backups_in_tx(conn)
        _cleanup_large_backup_files(data_dir, evicted_ids)


def _file_sha256(path: Path) -> str:
    """流式计算普通文件 SHA-256，避免大文件一次性读入内存。"""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


@contextlib.contextmanager
def _batch_backup_index_session(data_dir: Path | None):
    """在任何文件替换之前，整批持久化原文和计划写入的内容哈希。"""
    if data_dir is None:
        yield []
        return
    buf: list[tuple[dict[str, Any], bytes | None, str | None]] = []
    prev = getattr(_BATCH_BACKUP_TLS, "entries", None)
    _BATCH_BACKUP_TLS.entries = buf
    try:
        yield buf
        for entry, _, _ in buf:
            entry["batch_size"] = len(buf)
            if entry.get("post_sha256"):
                entry["state"] = "pending"
        if buf:
            with _BACKUP_INDEX_LOCK:
                _commit_backup_records_unlocked(Path(data_dir), buf)
    finally:
        _BATCH_BACKUP_TLS.entries = prev


def _finish_batch(data_dir: Path, batch_id: str, written: list) -> None:
    """只保留实际写入的子集，失败时原 pending 事务仍可用于恢复。"""
    with _BACKUP_INDEX_LOCK, _connect(data_dir) as conn:
        with _transaction(conn):
            ids = {bid for _, bid in written}
            rows = conn.execute(
                "SELECT id FROM backups WHERE batch_id=? AND state='pending'", (batch_id,)
            ).fetchall()
            if not ids.issubset({row["id"] for row in rows}):
                raise sqlite3.IntegrityError("批次待提交记录不完整")
            if len(rows) != len(ids):
                conn.executemany("DELETE FROM backups WHERE id=?",
                                 [(r["id"],) for r in rows if r["id"] not in ids])
                _collect_unused_blobs(conn)
            conn.execute("UPDATE backups SET state='committed', batch_size=? WHERE batch_id=?",
                         (len(ids), batch_id))
            evicted = _prune_old_backups_in_tx(conn)
        _cleanup_large_backup_files(data_dir, evicted)


def _record_write_audit(
    data_dir: Path | None, action: str, project_root: Path, rel_path: str, detail: str
) -> None:
    _record_write_audit_batch(data_dir, [(action, project_root, rel_path, detail)])


def _record_write_audit_batch(
    data_dir: Path | None,
    entries: list[tuple[str, Path, str, str]],
) -> None:
    """批量追加多条写操作审计日志，将 batch_edit 的 N 次文件打开合并为 1 次。"""
    if data_dir is None or not entries:
        return
    try:
        log_path = Path(data_dir) / "write_audit.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        payload = "".join(
            f"{ts} {action} root={project_root} path={rel_path} {detail}\n"
            for action, project_root, rel_path, detail in entries
        )
        with _AUDIT_LOG_LOCK:
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(payload)
    except OSError:
        pass


def _record_snapshot(target, project_root, data_dir, action, batch_id, batch_size,
                     size, data=None, sha=None, *, created=False):
    rel = target.relative_to(project_root).as_posix()
    safe_rel = re.sub(r"[^A-Za-z0-9._-]+", "_", rel)[-80:]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    label = "create__" if created else ""
    bid = f"{stamp}_{secrets.token_hex(2)}__{label}{safe_rel}"
    entry = {
        "id": bid, "at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "action": action, "project_root": str(project_root), "rel_path": rel, "bytes": size,
    }
    if batch_id:
        entry["batch_id"] = batch_id
        if batch_size > 0:
            entry["batch_size"] = int(batch_size)
    record = (entry, data, sha)
    batch = getattr(_BATCH_BACKUP_TLS, "entries", None)
    if batch is not None:
        batch.append(record)
    else:
        with _BACKUP_INDEX_LOCK:
            _commit_backup_records_unlocked(Path(data_dir), [record])
    return bid


def _backup_existing(
    target: Path,
    project_root: Path,
    data_dir: Path | None,
    action: str = "edit",
    batch_id: str = "",
    batch_size: int = 0,
    *,
    raw_bytes: bytes | None = None,
    content_sha256: str | None = None,
    meta_out: dict[str, Any] | None = None,
    allow_content_skip: bool = False,
) -> str:
    """覆写/修改已有文件前把旧版本按 SHA-256 去重存入 data_dir/backups.sqlite3。"""
    if data_dir is None:
        return ""
    if raw_bytes is None and not target.is_file():
        return ""
    try:
        size = len(raw_bytes) if raw_bytes is not None else int(target.stat().st_size)
        data = sha = None
        if size > MAX_BACKUP_BLOB_BYTES:
            if meta_out is not None:
                meta_out["backup_content_skipped"] = True
            if not allow_content_skip:
                return ""
        else:
            data = raw_bytes if raw_bytes is not None else target.read_bytes()
            size = len(data)
            sha = content_sha256 or hashlib.sha256(data).hexdigest()
        return _record_snapshot(target, project_root, data_dir, action, batch_id, batch_size, size, data, sha)
    except (OSError, sqlite3.Error) as exc:
        _log_backup_failure("_backup_existing", str(target), exc)
        return ""


def _record_created_backup(
    target: Path,
    project_root: Path,
    data_dir: Path | None,
    batch_id: str = "",
    batch_size: int = 0,
) -> str:
    """新建文件时向 backups.sqlite3 写入 action='create' 记录，使 undo_edit 可撤回删除。"""
    if data_dir is None:
        return ""
    try:
        size = target.stat().st_size if target.is_file() else 0
        return _record_snapshot(target, project_root, data_dir, "create", batch_id, batch_size, size, created=True)
    except (OSError, sqlite3.Error) as exc:
        _log_backup_failure("_record_created_backup", str(target), exc)
        return ""


def _record_move_backup(
    src_rel: str,
    dst_rel: str,
    project_root: Path,
    data_dir: Path | None,
    meta_moved: bool = False,
) -> str:
    """为 move_file 登记一条移动记录（不复制文件内容），供 undo_edit 反向移回原路径。"""
    if data_dir is None:
        return ""
    try:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        backup_id = f"{stamp}_move_{secrets.token_hex(4)}"
        entry: dict[str, Any] = {
            "id": backup_id,
            "at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "action": "move",
            "project_root": str(project_root),
            "rel_path": dst_rel.replace("\\", "/"),
            "src_rel_path": src_rel.replace("\\", "/"),
            "meta_moved": bool(meta_moved),
            "bytes": 0,
        }
        with _BACKUP_INDEX_LOCK:
            _commit_backup_records_unlocked(Path(data_dir), [(entry, None, None)])
        return backup_id
    except (OSError, sqlite3.Error) as exc:
        _log_backup_failure("_record_move_backup", f"{src_rel} -> {dst_rel}", exc)
        return ""


def list_backups(data_dir: Path, limit: int = 10) -> list[dict]:
    """返回最近 N 条文件修改备份元数据（仅保留可恢复的记录：含内容块、create/move 或大文件 delete 归档），供 /admin 展示。"""
    data_path = Path(data_dir)
    if not _has_backup_store(data_path):
        return []
    lim = max(0, int(limit))
    if lim == 0:
        return []
    query_sql = """
        SELECT b.*, (bl.sha256 IS NOT NULL) AS has_blob
        FROM backups b
        LEFT JOIN backup_blobs bl ON b.blob_sha256 = bl.sha256
        WHERE b.action IN ('create', 'move', 'delete') OR bl.sha256 IS NOT NULL
        ORDER BY b.seq DESC
        LIMIT ?
    """
    fetch_lim = max(lim * 2, lim + 16)
    db_file = _backup_db_path(data_path)
    db_key = _db_cache_key(db_file)
    fp = _db_fingerprint(db_file)
    with _INITIALIZED_DBS_LOCK:
        fast_hit = fp is not None and _INITIALIZED_BACKUP_DBS.get(db_key) == fp

    if fast_hit:
        try:
            conn = sqlite3.connect(str(db_file), timeout=5.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA query_only=ON")
                conn.execute("PRAGMA busy_timeout=5000")
                rows = conn.execute(query_sql, (fetch_lim,)).fetchall()
                return _filter_recoverable_rows(data_path, rows, limit=lim)
            finally:
                conn.close()
        except sqlite3.OperationalError:
            with _INITIALIZED_DBS_LOCK:
                _INITIALIZED_BACKUP_DBS.pop(db_key, None)
        except (sqlite3.Error, OSError):
            return []

    try:
        with _BACKUP_INDEX_LOCK:
            with _connect(data_path, create=True) as conn:
                rows = conn.execute(query_sql, (fetch_lim,)).fetchall()
                return _filter_recoverable_rows(data_path, rows, limit=lim)
    except (sqlite3.Error, OSError):
        return []


def _same_root(a: Path | str, b: Path | str) -> bool:
    sa = str(a or "").strip()
    sb = str(b or "").strip()
    if not sa or not sb:
        return False
    try:
        return os.path.normcase(os.path.realpath(sa)) == os.path.normcase(os.path.realpath(sb))
    except OSError:
        return False


def _delete_backup_record(data_dir: Path, bid: str) -> None:
    with _BACKUP_INDEX_LOCK, _connect(data_dir, create=True) as conn, _transaction(conn):
        conn.execute("DELETE FROM backups WHERE id = ?", (bid,))
        _collect_unused_blobs(conn)


def _mark_backup_restored(data_dir: Path, bid: str) -> None:
    with _BACKUP_INDEX_LOCK, _connect(data_dir, create=True) as conn, _transaction(conn):
        conn.execute("UPDATE backups SET restored = 1 WHERE id = ?", (bid,))


def _undo_move(root, rel, target, entry, bid, hold_lock):
    """主文件和联动元数据按固定顺序持锁，并在锁内重新校验路径。"""
    src = str(entry.get("src_rel_path") or "")
    if not src:
        return {"ok": False, "error": f"移动备份记录缺少 src_rel_path：{bid}"}
    try:
        source = resolve_writable_path(root, src)
    except PathEscapeError as exc:
        return {"ok": False, "error": str(exc)}
    paths = [target, source]
    if entry.get("meta_moved"):
        paths.extend([Path(f"{target}.meta"), Path(f"{source}.meta")])
    with contextlib.ExitStack() as stack:
        if hold_lock:
            for key in sorted({os.path.normcase(os.path.realpath(str(p))) for p in paths}):
                stack.enter_context(_get_file_lock(Path(key)))
        try:
            target = resolve_writable_path(root, rel)
            source = resolve_writable_path(root, src)
        except PathEscapeError as exc:
            return {"ok": False, "error": str(exc)}
        if not target.is_file():
            return {"ok": False, "error": f"待撤回移动的文件已不存在：{rel}"}
        if os.path.lexists(str(source)):
            return {"ok": False, "error": f"原路径已存在文件，拒绝覆盖：{src}"}
        meta = None
        if entry.get("meta_moved"):
            try:
                dst_meta = resolve_writable_path(root, target.relative_to(root).as_posix() + ".meta")
                src_meta = resolve_writable_path(root, source.relative_to(root).as_posix() + ".meta")
            except PathEscapeError as exc:
                return {"ok": False, "error": f"联动 .meta 路径校验失败：{exc}"}
            if os.path.lexists(str(dst_meta)):
                if not dst_meta.is_file():
                    return {"ok": False, "error": f"待撤回移动的 .meta 不是普通文件：{rel}.meta"}
                if os.path.lexists(str(src_meta)):
                    return {"ok": False, "error": f"原 .meta 路径已存在，拒绝覆盖：{src}.meta"}
                meta = str(dst_meta), str(src_meta)
        try:
            source.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(target), str(source))
            if meta:
                try:
                    shutil.move(*meta)
                except OSError:
                    with contextlib.suppress(OSError):
                        shutil.move(str(source), str(target))
                    raise
        except OSError as exc:
            return {"ok": False, "error": f"撤回移动失败：{exc}"}
    return {"ok": True, "path": src, "from_path": rel, "action": "undo_move"}


def _restore_content(target: Path, archive: Path | None, snapshot: bytes | None) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if archive is not None:
        try:
            os.replace(str(archive), str(target))
        except OSError:
            shutil.move(str(archive), str(target))
        return
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp")
    try:
        tmp.write_bytes(snapshot if snapshot is not None else b"")
        os.replace(tmp, target)
    except BaseException:
        if tmp.exists():
            with contextlib.suppress(OSError):
                tmp.unlink()
        raise


def restore_backup(
    data_dir: Path,
    backup_id: str,
    expected_root: Path | None = None,
    *,
    _hold_lock: bool = True,
    _pre_restore_batch_id: str = "",
    _keep_create_record: bool = False,
) -> dict:
    """按备份 ID 还原旧版文件内容（或撤回新建文件将其删除）。"""
    bid = (backup_id or "").strip()
    if not bid or "/" in bid or "\\" in bid or ".." in bid:
        return {"ok": False, "error": "非法的备份 ID"}

    data_path = Path(data_dir)
    if not _has_backup_store(data_path):
        return {"ok": False, "error": f"未找到备份记录：{bid}"}

    try:
        with _BACKUP_INDEX_LOCK, _connect(data_path, create=True) as conn:
            row = conn.execute(
                """SELECT b.*, bl.content AS blob_content FROM backups b
                   LEFT JOIN backup_blobs bl ON b.blob_sha256 = bl.sha256 WHERE b.id = ?""",
                (bid,),
            ).fetchone()
            matched = _row_to_entry(row) if row is not None else None
            snap_bytes = bytes(row["blob_content"]) if row is not None and row["blob_content"] is not None else None
    except (sqlite3.Error, OSError) as exc:
        return {"ok": False, "error": f"读取备份库失败：{exc}"}

    if matched is None:
        return {"ok": False, "error": f"未找到备份记录：{bid}"}

    if matched.get("state") == "pending" and _hold_lock:
        return {"ok": False, "error": "中断的批次需按 batch_id 整批校验后撤回"}
    is_create = matched.get("action") == "create"
    is_move = matched.get("action") == "move"
    large_archive = (
        _large_backup_path(data_path, bid)
        if (snap_bytes is None and matched.get("action") == "delete")
        else None
    )
    has_large_archive = bool(large_archive is not None and large_archive.is_file())
    if not is_create and not is_move and snap_bytes is None and not has_large_archive:
        return {"ok": False, "error": f"快照内容已不存在：{bid}"}

    raw_root = str(matched.get("project_root") or "").strip()
    if not raw_root:
        return {"ok": False, "error": f"备份记录缺少 project_root：{bid}"}
    root = Path(os.path.realpath(raw_root))
    rel_path = str(matched.get("rel_path") or "")
    if expected_root is not None and not _same_root(root, expected_root):
        return {"ok": False, "error": "拒绝跨项目撤回：该备份不属于当前主项目"}
    if not root.is_dir():
        return {"ok": False, "error": f"原项目目录不存在：{root}"}
    try:
        target = resolve_writable_path(root, rel_path)
    except PathEscapeError as exc:
        return {"ok": False, "error": str(exc)}

    result = {"ok": True, "project_root": str(root), "restored_from": bid, "path": rel_path}
    if is_move:
        moved = _undo_move(root, rel_path, target, matched, bid, _hold_lock)
        if not moved["ok"]:
            return moved
        _delete_backup_record(data_path, bid)
        _record_write_audit(data_path, "undo_move", root, moved["path"], f"reverted_move={bid} from={rel_path}")
        return {**result, **moved}

    # 删除新建文件与覆盖恢复都要在同一把文件锁内先留下可还原快照。
    lock_key = os.path.normcase(os.path.realpath(str(target)))
    with _get_file_lock(target) if _hold_lock else contextlib.nullcontext():
        try:
            target = resolve_writable_path(root, rel_path)
        except PathEscapeError as exc:
            return {"ok": False, "error": str(exc)}
        if os.path.normcase(os.path.realpath(str(target))) != lock_key:
            return {"ok": False, "error": f"目标路径在加锁期间发生变化，已中止恢复：{rel_path}"}
        if not is_create and target.is_dir():
            return {"ok": False, "error": f"目标路径已是目录，拒绝恢复覆盖：{rel_path}"}
        pre_backup = ""
        if target.is_file():
            meta = {}
            pre_backup = _backup_existing(
                target,
                root,
                data_path,
                action="pre_restore",
                batch_id=_pre_restore_batch_id,
                meta_out=meta,
            )
            operation = "删除新建文件" if is_create else "覆盖"
            if meta.get("backup_content_skipped"):
                if pre_backup:
                    with contextlib.suppress(OSError, sqlite3.Error):
                        _delete_backup_record(data_path, pre_backup)
                return {
                    "ok": False,
                    "error": (f"当前文件体积超过预备份上限（{MAX_BACKUP_BLOB_BYTES} 字节），"
                              f"已清理无效预备份并中止{operation}：{rel_path}"),
                }
            if not pre_backup:
                prefix = "撤回" if is_create else "恢复"
                return {"ok": False, "error": f"{prefix}前预备份失败，已中止{operation}：{rel_path}"}
        try:
            if is_create:
                if target.is_file():
                    target.unlink()
            else:
                _restore_content(target, large_archive if has_large_archive else None, snap_bytes)
        except OSError as exc:
            # 批量撤回写盘失败时撤销刚写入的 pre_restore 记录，避免补偿批次混入未落盘条目。
            if _pre_restore_batch_id and pre_backup:
                with contextlib.suppress(OSError, sqlite3.Error):
                    _delete_backup_record(data_path, pre_backup)
            action = "撤回删除新建文件" if is_create else "恢复"
            return {"ok": False, "error": f"{action}失败：{exc}"}

    if is_create:
        # 批量撤回中保留 create 记录并标记 restored=1，防止半途失败后因 batch_size 残缺无法续修。
        if _keep_create_record:
            _mark_backup_restored(data_path, bid)
        else:
            _delete_backup_record(data_path, bid)
        result["action"] = "delete_created"
        action, label = "undo_create", "deleted_created"
    else:
        # 标记已还原，防止无参 undo_edit 再次命中同一备份。
        _mark_backup_restored(data_path, bid)
        action, label = "restore_backup", "restored_from"
    _record_write_audit(data_path, action, root, rel_path, f"{label}={bid} pre_backup={pre_backup or '-'}")
    result["pre_backup"] = pre_backup or None
    return result


def _load_batch_entries(
    conn: sqlite3.Connection, data_path: Path, bid: str
) -> tuple[list[dict[str, Any]], str | None]:
    """加载指定批次的全部可恢复记录并校验完整性（含跳过正文记录的批次视为不完整）。"""
    records, err = _load_batch_records(conn, data_path, bid)
    if err:
        return [], err
    return [rec["entry"] for rec in records], None


def _load_batch_records(
    conn: sqlite3.Connection, data_path: Path, bid: str
) -> tuple[list[dict[str, Any]], str | None]:
    """加载批次完整内部记录（附带 seq/blob_sha256/post_sha256）并执行完整性校验。"""
    all_rows = conn.execute(
        """
        SELECT b.*, (bl.sha256 IS NOT NULL) AS has_blob
        FROM backups b
        LEFT JOIN backup_blobs bl ON b.blob_sha256 = bl.sha256
        WHERE b.batch_id = ?
        ORDER BY b.seq DESC
        """,
        (bid,),
    ).fetchall()
    matched_records: list[dict[str, Any]] = []
    for r in all_rows:
        entry = _row_to_entry(r)
        action = str(entry.get("action") or "")
        has_blob = bool(r["has_blob"])
        recoverable = False
        if has_blob or action in ("create", "move"):
            recoverable = True
        elif action == "delete" and _large_backup_path(data_path, str(entry.get("id") or "")).is_file():
            entry["archived"] = True
            recoverable = True
        if recoverable:
            matched_records.append(
                {
                    "entry": entry,
                    "seq": int(r["seq"]),
                    "blob_sha256": str(r["blob_sha256"] or ""),
                    "post_sha256": str(r["post_sha256"] or "") if "post_sha256" in r.keys() else "",
                }
            )
    if not matched_records:
        return [], f"未找到批次备份记录或快照已过期：{bid}"

    # 仅当备份记录存在正整数 batch_size 时校验条目完整性（兼容老 index.json 无该字段）
    expected_sizes = {
        int(r["batch_size"])
        for r in all_rows
        if r["batch_size"] is not None and int(r["batch_size"]) > 0
    }
    if len(expected_sizes) > 1:
        return [], f"批次备份元数据不一致（batch_size 冲突）：{bid}"
    if expected_sizes:
        expected_size = next(iter(expected_sizes))
        if len(matched_records) != expected_size:
            return [], f"批次备份不完整（预期 {expected_size} 条，实际仅存 {len(matched_records)} 条），拒绝部分还原：{bid}"
    elif len(matched_records) != len(all_rows):
        return [], f"批次备份不完整（共 {len(all_rows)} 条，实际可恢复 {len(matched_records)} 条），拒绝部分还原：{bid}"

    return matched_records, None


def _find_superseded_record_ids(conn: sqlite3.Connection, records: list[dict[str, Any]]) -> set[str]:
    """为缺失 post_sha256 的历史批次记录补充探测同路径是否已有更新的非 pre_restore 备份。"""
    superseded: set[str] = set()
    for rec in records:
        if rec.get("post_sha256"):
            continue
        entry = rec["entry"]
        rel_path = str(entry.get("rel_path") or "")
        raw_root = str(entry.get("project_root") or "")
        if not rel_path or not raw_root:
            continue
        newer_rows = conn.execute(
            """
            SELECT project_root FROM backups
            WHERE seq > ? AND rel_path = ? AND action != 'pre_restore'
            """,
            (int(rec["seq"]), rel_path),
        ).fetchall()
        if any(_same_root(str(r["project_root"] or ""), raw_root) for r in newer_rows):
            superseded.add(str(entry["id"]))
    return superseded


def _resolve_batch_targets(
    records: list[dict[str, Any]], expected_root: Path | None
) -> tuple[list[dict[str, Any]], list[Path], set[str], str | None]:
    """前置解析批次各条目的项目根、目标路径与排序锁键，便于安全持锁与分项检查。"""
    resolved_items: list[dict[str, Any]] = []
    resolved_roots: list[Path] = []
    lock_keys_set: set[str] = set()
    first_fatal: str | None = None

    for rec in records:
        entry = rec["entry"]
        bid_item = str(entry.get("id") or "")
        rel_path = str(entry.get("rel_path") or "")
        raw_root = str(entry.get("project_root") or "").strip()
        fatal_err: str | None = None
        fatal_reason = ""
        item_root: Path | None = None
        target: Path | None = None

        if not raw_root:
            fatal_err = f"批次备份记录缺少 project_root：{bid_item}"
            fatal_reason = "missing_project_root"
        elif expected_root is not None and not _same_root(raw_root, expected_root):
            fatal_err = "拒绝跨项目撤回：该批次包含非当前主项目文件"
            fatal_reason = "cross_project"
        else:
            item_root = Path(os.path.realpath(raw_root))
            if not item_root.is_dir():
                fatal_err = f"原项目目录不存在：{item_root}"
                fatal_reason = "missing_project_dir"
            else:
                try:
                    target = resolve_writable_path(item_root, rel_path)
                except PathEscapeError as exc:
                    fatal_err = str(exc)
                    fatal_reason = "path_escape"
                else:
                    resolved_roots.append(item_root)
                    lock_keys_set.add(os.path.normcase(os.path.realpath(str(target))))
                    if entry.get("action") == "move":
                        src_rel = str(entry.get("src_rel_path") or "")
                        if src_rel:
                            with contextlib.suppress(PathEscapeError):
                                src_path = resolve_writable_path(item_root, src_rel)
                                lock_keys_set.add(os.path.normcase(os.path.realpath(str(src_path))))

        if fatal_err and first_fatal is None:
            first_fatal = fatal_err
        resolved_items.append(
            {
                "record": rec,
                "entry": entry,
                "root": item_root,
                "target": target,
                "fatal_error": fatal_err,
                "fatal_reason": fatal_reason,
            }
        )
    return resolved_items, resolved_roots, lock_keys_set, first_fatal


def _inspect_resolved_batch(
    resolved_items: list[dict[str, Any]],
    superseded_ids: set[str],
) -> dict[str, Any]:
    """在已持有文件锁时逐项核对目标文件当前哈希与批次落盘后状态，纯只读不落盘。"""
    safe_items: list[dict[str, Any]] = []
    conflict_items: list[dict[str, Any]] = []
    missing_items: list[dict[str, Any]] = []
    anomaly_items: list[dict[str, Any]] = []
    all_items: list[dict[str, Any]] = []

    for ctx in resolved_items:
        rec = ctx["record"]
        entry = ctx["entry"]
        bid_item = str(entry.get("id") or "")
        rel_path = str(entry.get("rel_path") or "")
        action = str(entry.get("action") or "")
        already_restored = bool(entry.get("restored"))
        backup_sha = str(rec.get("blob_sha256") or "")
        raw_post_sha = str(rec.get("post_sha256") or "")
        expected_absent = raw_post_sha == _ABSENT_POST_SHA
        expected_sha_out = None if (not raw_post_sha or expected_absent) else raw_post_sha

        info: dict[str, Any] = {
            "path": rel_path,
            "backup_id": bid_item,
            "action": action,
            "status": "safe",
            "reason": "",
            "detail": "",
            "expected_sha256": expected_sha_out,
            "expected_exists": False if expected_absent else (True if raw_post_sha else None),
            "current_sha256": None,
            "backup_sha256": backup_sha or None,
            "already_restored": already_restored,
        }

        if ctx["fatal_error"]:
            info["status"] = "error"
            info["reason"] = ctx["fatal_reason"] or "invalid_target"
            info["detail"] = ctx["fatal_error"]
            anomaly_items.append(info)
            all_items.append(info)
            continue

        target: Path = ctx["target"]
        root: Path = ctx["root"]

        if action == "move":
            src_rel = str(entry.get("src_rel_path") or "")
            if not src_rel:
                info["status"] = "error"
                info["reason"] = "missing_src_rel_path"
                info["detail"] = f"移动备份记录缺少 src_rel_path：{bid_item}"
                anomaly_items.append(info)
                all_items.append(info)
                continue
            try:
                source = resolve_writable_path(root, src_rel)
            except PathEscapeError as exc:
                info["status"] = "error"
                info["reason"] = "path_escape"
                info["detail"] = str(exc)
                anomaly_items.append(info)
                all_items.append(info)
                continue
            if not target.is_file():
                info["status"] = "missing"
                info["reason"] = "target_missing"
                info["detail"] = f"待撤回移动的文件已不存在：{rel_path}"
                missing_items.append(info)
            elif os.path.lexists(str(source)):
                info["status"] = "conflict"
                info["reason"] = "move_origin_occupied"
                info["detail"] = f"原路径已存在文件，拒绝覆盖：{src_rel}"
                conflict_items.append(info)
            else:
                info["status"] = "safe"
                info["reason"] = "matches_post_batch"
                info["detail"] = "可直接移回原路径"
                safe_items.append(info)
            all_items.append(info)
            continue

        if os.path.lexists(str(target)) and not target.is_file():
            is_dir = target.is_dir()
            info["status"] = "error"
            info["reason"] = "target_is_dir" if is_dir else "target_not_file"
            info["detail"] = (
                f"目标路径已是目录，拒绝恢复覆盖：{rel_path}"
                if is_dir
                else f"目标路径不是普通文件：{rel_path}"
            )
            anomaly_items.append(info)
            all_items.append(info)
            continue

        if not os.path.lexists(str(target)):
            if expected_absent:
                info["status"] = "safe"
                info["reason"] = "matches_post_batch"
                info["detail"] = "当前文件不存在，与批次落盘后状态一致，可直接恢复"
                safe_items.append(info)
            elif action == "create":
                if already_restored or entry.get("state") == "pending":
                    info["status"] = "safe"
                    info["reason"] = "already_restored"
                    info["will_skip"] = True
                    info["detail"] = (
                        "新建文件此前已撤回删除，续修将自动跳过"
                        if already_restored
                        else "文件在批次中断前尚未创建"
                    )
                    safe_items.append(info)
                else:
                    info["status"] = "missing"
                    info["reason"] = "created_file_already_missing"
                    info["detail"] = "批次新建的文件已不存在，撤回时将跳过删除"
                    missing_items.append(info)
            elif action == "delete":
                info["status"] = "safe"
                info["reason"] = "matches_post_batch"
                info["detail"] = "被删文件当前不存在，可直接从备份复活"
                safe_items.append(info)
            else:
                info["status"] = "missing"
                info["reason"] = "target_missing"
                info["detail"] = "目标文件在批次后已缺失（可能被外部删除），默认拒绝静默重建，传 force=True 可强制恢复"
                missing_items.append(info)
            all_items.append(info)
            continue

        # 目标文件存在且为普通文件：先校验体积上限与读取哈希
        try:
            cur_size = int(target.stat().st_size)
        except OSError as exc:
            info["status"] = "error"
            info["reason"] = "stat_failed"
            info["detail"] = f"无法读取目标文件元数据：{exc}"
            anomaly_items.append(info)
            all_items.append(info)
            continue

        if cur_size > MAX_BACKUP_BLOB_BYTES:
            info["status"] = "error"
            info["reason"] = "exceeds_pre_restore_limit"
            info["detail"] = (
                f"当前文件体积（{cur_size} 字节）超过预备份上限（{MAX_BACKUP_BLOB_BYTES} 字节），"
                "还原将被中止"
            )
            anomaly_items.append(info)
            all_items.append(info)
            continue

        try:
            current_sha = _file_sha256(target)
        except OSError as exc:
            info["status"] = "error"
            info["reason"] = "read_failed"
            info["detail"] = f"无法读取目标文件内容：{exc}"
            anomaly_items.append(info)
            all_items.append(info)
            continue
        info["current_sha256"] = current_sha

        if entry.get("state") == "pending" and backup_sha and backup_sha == current_sha:
            # 崩溃前尚未替换的目标无需重新写入。
            info.update(status="safe", reason="already_restored", will_skip=True, detail="文件仍为批次前内容")
            safe_items.append(info)
        elif expected_absent:
            info["status"] = "conflict"
            info["reason"] = "recreated_after_batch"
            info["detail"] = "该路径在批次后本应不存在，但当前已出现新文件（存在二次修改冲突）"
            conflict_items.append(info)
        elif raw_post_sha:
            if current_sha == raw_post_sha:
                if already_restored and backup_sha and current_sha == backup_sha:
                    info["status"] = "safe"
                    info["reason"] = "already_restored"
                    info["will_skip"] = True
                    info["detail"] = "文件已处于还原后状态，续修将自动跳过"
                else:
                    info["status"] = "safe"
                    info["reason"] = "matches_post_batch"
                    info["detail"] = "当前文件哈希与批次落盘后一致，可直接安全还原"
                safe_items.append(info)
            elif already_restored and backup_sha and current_sha == backup_sha:
                info["status"] = "safe"
                info["reason"] = "already_restored"
                info["will_skip"] = True
                info["detail"] = "文件此前已成功还原且未再变更，续修将自动跳过"
                safe_items.append(info)
            else:
                info["status"] = "conflict"
                info["reason"] = "modified_after_batch"
                info["detail"] = "文件在批次落盘后又被二次修改，默认拒绝覆盖（传 force=True 可强制覆盖）"
                conflict_items.append(info)
        else:
            # 历史老记录未保存 post_sha256：先判已还原，再结合后续备份链辅助判冲突，避免误伤老备份
            if already_restored and backup_sha and current_sha == backup_sha:
                info["status"] = "safe"
                info["reason"] = "already_restored"
                info["will_skip"] = True
                info["detail"] = "文件此前已成功还原且未再变更，续修将自动跳过"
                safe_items.append(info)
            elif bid_item in superseded_ids:
                info["status"] = "conflict"
                info["reason"] = "superseded_by_newer_backup"
                info["detail"] = "该文件在该批次之后存在更新的写入备份记录（疑似二次修改冲突）"
                conflict_items.append(info)
            else:
                info["status"] = "safe"
                info["reason"] = "legacy_no_post_hash"
                info["post_hash_unavailable"] = True
                info["detail"] = "历史批次记录无落盘后哈希，未发现更新备份，可按兼容模式还原"
                safe_items.append(info)

        all_items.append(info)

    return {
        "safe": safe_items,
        "conflicts": conflict_items,
        "missing": missing_items,
        "anomalies": anomaly_items,
        "items": all_items,
    }


def _finalize_pre_restore_batch(
    data_dir: Path, pre_batch_id: str, updates: list[tuple[str, str]]
) -> None:
    """补齐本次批量撤回生成的 pre_restore 批次条目数与落盘后状态哈希，支持整批补偿回退。"""
    if not pre_batch_id or not updates:
        return
    batch_size = len(updates)
    with _BACKUP_INDEX_LOCK, _connect(data_dir, create=True) as conn, _transaction(conn):
        for pre_id, post_sha in updates:
            conn.execute(
                "UPDATE backups SET batch_id = ?, batch_size = ?, post_sha256 = ? WHERE id = ?",
                (pre_batch_id, batch_size, post_sha, pre_id),
            )


def preview_batch_undo(
    data_dir: Path,
    batch_id: str,
    expected_root: Path | None = None,
) -> dict:
    """只读预览批量撤回：核对每项当前哈希与批次落盘后状态，列出冲突项、安全项、缺失项与异常项。"""
    bid = (batch_id or "").strip()
    if not bid or "/" in bid or "\\" in bid or ".." in bid:
        return {"ok": False, "error": "非法的批次 ID"}

    data_path = Path(data_dir)
    if not _has_backup_store(data_path):
        return {"ok": False, "error": f"未找到批次备份记录或快照已过期：{bid}"}

    try:
        with _BACKUP_INDEX_LOCK, _connect(data_path, create=True) as conn:
            records, load_err = _load_batch_records(conn, data_path, bid)
            superseded_ids = _find_superseded_record_ids(conn, records) if not load_err else set()
    except (sqlite3.Error, OSError) as exc:
        return {"ok": False, "error": f"读取批次备份失败：{exc}"}

    if load_err or not records:
        return {"ok": False, "error": load_err or f"未找到批次备份记录或快照已过期：{bid}"}

    resolved_items, resolved_roots, lock_keys_set, _ = _resolve_batch_targets(records, expected_root)
    with contextlib.ExitStack() as stack:
        for k in sorted(lock_keys_set):
            stack.enter_context(_get_file_lock(Path(k)))
        # 持文件锁后重新读取数据库，避免看到并发 batch_edit 提交或回滚前的陈旧 pending 状态。
        try:
            with _BACKUP_INDEX_LOCK, _connect(data_path, create=True) as conn:
                records, load_err = _load_batch_records(conn, data_path, bid)
                superseded_ids = _find_superseded_record_ids(conn, records) if not load_err else set()
        except (sqlite3.Error, OSError) as exc:
            return {"ok": False, "error": f"读取批次备份失败：{exc}"}
        if load_err or not records:
            return {"ok": False, "error": load_err or f"未找到批次备份记录或快照已过期：{bid}"}
        resolved_items, resolved_roots, fresh_lock_keys, _ = _resolve_batch_targets(records, expected_root)
        if not fresh_lock_keys.issubset(lock_keys_set):
            return {"ok": False, "error": "批次目标集合在并发操作期间发生变化，请重试预览"}
        report = _inspect_resolved_batch(resolved_items, superseded_ids)

    safe_items = report["safe"]
    conflict_items = report["conflicts"]
    missing_items = report["missing"]
    anomaly_items = report["anomalies"]
    all_items = report["items"]
    blocking_missing = [m for m in missing_items if m.get("reason") != "created_file_already_missing"]

    return {
        "ok": True,
        "batch_id": bid,
        "project_root": str(resolved_roots[0]) if resolved_roots else "",
        "total": len(all_items),
        "can_undo_safely": (
            not conflict_items and not anomaly_items and not blocking_missing
        ),
        "has_conflicts": bool(conflict_items),
        "has_missing": bool(missing_items),
        "has_anomalies": bool(anomaly_items),
        "safe": safe_items,
        "conflicts": conflict_items,
        "missing": missing_items,
        "anomalies": anomaly_items,
        "items": all_items,
        "counts": {
            "total": len(all_items),
            "safe": len(safe_items),
            "conflicts": len(conflict_items),
            "missing": len(missing_items),
            "anomalies": len(anomaly_items),
        },
    }


def restore_batch(
    data_dir: Path,
    batch_id: str,
    expected_root: Path | None = None,
    force: bool = False,
    *,
    skip_conflicts: bool = False,
) -> dict:
    """按 batch_id 整批还原一次 batch_edit 涉及的全部文件（支持冲突拦截/强制覆盖、三态明细与 pre_restore 补偿批次）。"""
    bid = (batch_id or "").strip()
    if not bid or "/" in bid or "\\" in bid or ".." in bid:
        return {"ok": False, "error": "非法的批次 ID"}

    data_path = Path(data_dir)
    if not _has_backup_store(data_path):
        return {"ok": False, "error": f"未找到批次备份记录或快照已过期：{bid}"}

    try:
        with _BACKUP_INDEX_LOCK, _connect(data_path, create=True) as conn:
            records, load_err = _load_batch_records(conn, data_path, bid)
            superseded_ids = _find_superseded_record_ids(conn, records) if not load_err else set()
    except (sqlite3.Error, OSError) as exc:
        return {"ok": False, "error": f"读取批次备份失败：{exc}"}

    if load_err or not records:
        return {"ok": False, "error": load_err or f"未找到批次备份记录或快照已过期：{bid}"}

    # 校验阶段：解析全部目标路径并收集排序锁键，避免跨项目或非法路径导致只还原一半
    resolved_items, resolved_roots, lock_keys_set, first_fatal = _resolve_batch_targets(records, expected_root)
    if first_fatal:
        return {"ok": False, "error": first_fatal}

    project_root_str = str(resolved_roots[0])
    pre_restore_batch_id = f"batch_pre_restore_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}_{secrets.token_hex(2)}"

    # 按排序路径一次性持有整批不可重入文件锁，并在锁内复核二次修改冲突，内部 restore_backup 传 _hold_lock=False 防死锁
    restored: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    pre_restore_ids: list[str] = []
    pre_restore_updates: list[tuple[str, str]] = []
    errors: list[str] = []

    with contextlib.ExitStack() as stack:
        for k in sorted(lock_keys_set):
            stack.enter_context(_get_file_lock(Path(k)))

        # 持文件锁后重新读取批次记录，防止与在途 batch_edit 回滚/裁剪或并发撤回竞态。
        try:
            with _BACKUP_INDEX_LOCK, _connect(data_path, create=True) as conn:
                records, load_err = _load_batch_records(conn, data_path, bid)
                superseded_ids = _find_superseded_record_ids(conn, records) if not load_err else set()
        except (sqlite3.Error, OSError) as exc:
            return {"ok": False, "error": f"读取批次备份失败：{exc}"}
        if load_err or not records:
            return {"ok": False, "error": load_err or f"未找到批次备份记录或快照已过期：{bid}"}
        resolved_items, resolved_roots, fresh_lock_keys, fresh_fatal = _resolve_batch_targets(records, expected_root)
        if fresh_fatal:
            return {"ok": False, "error": fresh_fatal}
        if not fresh_lock_keys.issubset(lock_keys_set):
            return {"ok": False, "error": "批次目标集合在并发操作期间发生变化，请重试撤回"}
        project_root_str = str(resolved_roots[0])

        report = _inspect_resolved_batch(resolved_items, superseded_ids)
        by_bid = {item["backup_id"]: item for item in report["items"]}
        conflict_items = report["conflicts"]
        blocking_missing = [
            item for item in report["missing"] if item.get("reason") != "created_file_already_missing"
        ]
        blocking_items = conflict_items + blocking_missing

        # 默认 force=False 且未开启 skip_conflicts 时，存在二次修改冲突或外部缺失直接拒绝整批覆盖
        if blocking_items and not force and not skip_conflicts:
            blocking_ids = {item["backup_id"] for item in blocking_items}
            aborted_skipped: list[dict[str, Any]] = []
            for item in report["items"]:
                if item["backup_id"] in blocking_ids:
                    aborted_skipped.append(
                        {
                            "path": item["path"],
                            "backup_id": item["backup_id"],
                            "reason": item["reason"],
                            "detail": item["detail"],
                            "expected_sha256": item["expected_sha256"],
                            "current_sha256": item["current_sha256"],
                        }
                    )
                else:
                    aborted_skipped.append(
                        {
                            "path": item["path"],
                            "backup_id": item["backup_id"],
                            "reason": "aborted_due_to_conflict",
                            "detail": "因同批次存在冲突项，默认中止整批撤回",
                        }
                    )
            conflict_paths = ", ".join(item["path"] for item in blocking_items)
            return {
                "ok": False,
                "error_code": "BATCH_UNDO_CONFLICT",
                "batch_id": bid,
                "project_root": project_root_str,
                "count": 0,
                "restored": [],
                "failed": [],
                "skipped": aborted_skipped,
                "conflicts": conflict_items,
                "missing": blocking_missing,
                "pre_restore_batch_id": None,
                "pre_restore_ids": [],
                "partial": False,
                "force_required": True,
                "error": (
                    f"检测到批次落盘后存在二次修改冲突或外部缺失（{conflict_paths}），"
                    "默认拒绝覆盖；请先调用 preview_batch_undo 核对，或传 force=True 强制覆盖"
                ),
            }

        skipped_conflict_paths: list[str] = []
        for ctx in resolved_items:
            entry = ctx["entry"]
            item_bid = str(entry.get("id") or "")
            rel_path = str(entry.get("rel_path") or "")
            target: Path = ctx["target"]
            inspected = by_bid.get(item_bid, {})
            status = inspected.get("status")
            reason = str(inspected.get("reason") or "")

            if reason == "already_restored":
                if entry.get("state") == "pending":
                    with contextlib.suppress(OSError, sqlite3.Error):
                        _mark_backup_restored(data_path, item_bid)
                skipped.append(
                    {
                        "path": rel_path,
                        "backup_id": item_bid,
                        "reason": "already_restored",
                        "detail": inspected.get("detail") or "文件此前已还原，自动跳过",
                    }
                )
                continue

            if status == "missing" and reason == "created_file_already_missing":
                with contextlib.suppress(OSError, sqlite3.Error):
                    _mark_backup_restored(data_path, item_bid)
                skipped.append(
                    {
                        "path": rel_path,
                        "backup_id": item_bid,
                        "reason": "created_file_already_missing",
                        "detail": inspected.get("detail") or "批次新建的文件已不存在，已跳过删除",
                    }
                )
                continue

            if not force and skip_conflicts and (
                status == "conflict" or (status == "missing" and reason != "created_file_already_missing")
            ):
                skipped.append(
                    {
                        "path": rel_path,
                        "backup_id": item_bid,
                        "reason": reason or "conflict",
                        "detail": inspected.get("detail") or "存在冲突，已按 skip_conflicts 跳过",
                        "expected_sha256": inspected.get("expected_sha256"),
                        "current_sha256": inspected.get("current_sha256"),
                    }
                )
                skipped_conflict_paths.append(rel_path)
                continue

            res = restore_backup(
                data_path,
                item_bid,
                expected_root=expected_root,
                _hold_lock=False,
                _pre_restore_batch_id=pre_restore_batch_id,
                _keep_create_record=True,
            )
            if res.get("ok"):
                pre_id = res.get("pre_backup") or None
                restored_entry: dict[str, Any] = {
                    "path": res["path"],
                    "restored_from": res["restored_from"],
                    "action": res.get("action") or "restore_backup",
                    "pre_restore_id": pre_id,
                }
                restored.append(restored_entry)
                if pre_id:
                    pre_restore_ids.append(str(pre_id))
                    after_sha = ""
                    try:
                        if target.is_file():
                            after_sha = _file_sha256(target)
                        elif not os.path.lexists(str(target)):
                            after_sha = _ABSENT_POST_SHA
                    except OSError:
                        after_sha = ""
                    pre_restore_updates.append((str(pre_id), after_sha))
            else:
                err_msg = str(res.get("error") or "恢复失败")
                failed.append(
                    {
                        "path": rel_path,
                        "backup_id": item_bid,
                        "error": err_msg,
                        "reason": reason if status == "error" else "restore_failed",
                    }
                )
                errors.append(f"{rel_path}: {err_msg}")

        if any(rec["entry"].get("state") == "pending" for rec in records):
            with contextlib.suppress(OSError, sqlite3.Error):
                with _BACKUP_INDEX_LOCK, _connect(data_path, create=True) as conn:
                    with _transaction(conn):
                        conn.execute("UPDATE backups SET state='committed' WHERE batch_id=? AND NOT EXISTS "
                                     "(SELECT 1 FROM backups WHERE batch_id=? AND restored=0)", (bid, bid))
        if pre_restore_updates:
            with contextlib.suppress(OSError, sqlite3.Error):
                _finalize_pre_restore_batch(data_path, pre_restore_batch_id, pre_restore_updates)

    effective_pre_batch_id = pre_restore_batch_id if pre_restore_ids else None
    if errors:
        return {
            "ok": False,
            "error_code": "BATCH_UNDO_PARTIAL_FAILURE" if restored else "BATCH_UNDO_FAILED",
            "batch_id": bid,
            "project_root": project_root_str,
            "count": len(restored),
            "restored": restored,
            "failed": failed,
            "skipped": skipped,
            "pre_restore_batch_id": effective_pre_batch_id,
            "pre_restore_ids": pre_restore_ids,
            "partial": bool(restored),
            "error": "；".join(errors),
        }
    if skipped_conflict_paths:
        return {
            "ok": False,
            "error_code": "BATCH_UNDO_CONFLICT_SKIPPED",
            "batch_id": bid,
            "project_root": project_root_str,
            "count": len(restored),
            "restored": restored,
            "failed": failed,
            "skipped": skipped,
            "pre_restore_batch_id": effective_pre_batch_id,
            "pre_restore_ids": pre_restore_ids,
            "partial": bool(restored),
            "error": f"已跳过存在冲突的文件（{', '.join(skipped_conflict_paths)}），其余安全项已处理",
        }
    return {
        "ok": True,
        "batch_id": bid,
        "project_root": project_root_str,
        "count": len(restored),
        "restored": restored,
        "failed": failed,
        "skipped": skipped,
        "pre_restore_batch_id": effective_pre_batch_id,
        "pre_restore_ids": pre_restore_ids,
        "partial": False,
    }


def latest_undo_candidate(data_dir: Path, project_root: Path) -> dict[str, Any] | None:
    """预览与提交使用同一筛选规则，禁止由显示列表的位置决定撤回对象。"""
    data_path = Path(data_dir)
    if not _has_backup_store(data_path):
        return None

    candidates: list[dict[str, Any]] = []
    skipped_batches: set[str] = set()
    try:
        with _BACKUP_INDEX_LOCK:
            with _connect(data_path, create=True) as conn:
                rows = conn.execute(
                    """
                    SELECT b.*, (bl.sha256 IS NOT NULL) AS has_blob
                    FROM backups b
                    LEFT JOIN backup_blobs bl ON b.blob_sha256 = bl.sha256
                    WHERE b.action != 'pre_restore'
                      AND b.restored = 0
                      AND (b.action IN ('create', 'move', 'delete') OR bl.sha256 IS NOT NULL)
                    ORDER BY b.seq DESC
                    """
                ).fetchall()
                candidates = _filter_recoverable_rows(data_path, rows)
                checked_batches: set[str] = set()
                for item in candidates:
                    batch_id = str(item.get("batch_id") or "")
                    if not batch_id or batch_id in checked_batches:
                        continue
                    checked_batches.add(batch_id)
                    batch_entries, batch_err = _load_batch_entries(conn, data_path, batch_id)
                    if batch_err or any(
                        not _same_root(e.get("project_root") or "", project_root)
                        for e in batch_entries
                    ):
                        skipped_batches.add(batch_id)
    except (sqlite3.Error, OSError):
        return None

    for item in candidates:
        if not _same_root(item.get("project_root") or "", project_root):
            continue
        bid = str(item.get("id") or "")
        if not bid:
            continue
        batch_id = str(item.get("batch_id") or "")
        if batch_id:
            if batch_id in skipped_batches:
                continue
        return {**item, "target_id": batch_id or bid}
    return None


def undo_edit(
    data_dir: Path,
    project_root: Path,
    target_id: str = "",
    force: bool = False,
    *, expected_target_id: str | None = None,
) -> dict:
    """受控自撤回：仅允许撤回当前主项目由网关生成的最近一次写入/批次，或指定 backup_id/batch_id。"""
    tid = (target_id or "").strip()
    if tid:
        if tid.startswith("batch_"):
            return restore_batch(data_dir, tid, expected_root=project_root, force=force)
        return restore_backup(data_dir, tid, expected_root=project_root)

    candidate = latest_undo_candidate(data_dir, project_root)
    if expected_target_id is not None and (not candidate or candidate["target_id"] != expected_target_id):
        return {"ok": False, "error_code": "UNDO_STALE", "error": "撤回目标已变化，请重新预览"}
    if candidate is None:
        return {"ok": False, "error": "当前主项目暂无可撤回的备份记录"}
    if candidate.get("batch_id"):
        return restore_batch(data_dir, candidate["batch_id"], expected_root=project_root, force=force)
    return restore_backup(data_dir, candidate["id"], expected_root=project_root)
