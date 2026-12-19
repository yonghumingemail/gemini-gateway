"""Unit tests targeting uncovered guard/rejection branches in v3 modules and oauth_provider."""
from __future__ import annotations

import asyncio
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from mcp.server.auth.provider import TokenError

from oauth_provider import GatewayOAuthProvider
from v3_index.daemon import IndexDaemon
from v3_index.file_index import IndexState, ProjectFileIndex
from v3_index.git_engine import _is_valid_git_dir
from v3_index.symbol_index import SymbolIndex
from v3_state.db import StateDB
from v3_state.oauth_repo import OAuthRepo


class _FailingConnProxy:
    """Thin proxy over sqlite3.Connection that injects an error on matching SQL."""

    def __init__(self, conn: sqlite3.Connection, fail_substring: str) -> None:
        self._conn = conn
        self._fail_substring = fail_substring

    @property
    def in_transaction(self) -> bool:
        return self._conn.in_transaction

    def execute(self, sql: str, *args, **kwargs):
        if self._fail_substring in sql:
            raise sqlite3.OperationalError(f"injected failure on: {self._fail_substring}")
        return self._conn.execute(sql, *args, **kwargs)

    def executemany(self, sql: str, *args, **kwargs):
        if self._fail_substring in sql:
            raise sqlite3.OperationalError(f"injected failure on: {self._fail_substring}")
        return self._conn.executemany(sql, *args, **kwargs)


class TestOAuthProviderTokenErrorReraise(unittest.TestCase):
    """Covers oauth_provider.py:201 and oauth_provider.py:271."""

    def _make_provider(self, store: object) -> GatewayOAuthProvider:
        cfg = SimpleNamespace(
            access_token_ttl_s=3600,
            allowed_redirect_hosts=("localhost",),
        )
        return GatewayOAuthProvider(cfg, store)  # type: ignore[arg-type]

    def test_exchange_authorization_code_reraises_token_error(self) -> None:
        expected = TokenError(error="invalid_grant", error_description="store_auth_code_err")
        store = mock.Mock()
        store.exchange_authorization_code.side_effect = expected
        provider = self._make_provider(store)

        client = SimpleNamespace(client_id="client-1")
        auth_code = SimpleNamespace(
            code="code-123",
            expires_at=time.time() + 300,
            scopes=["mcp:tools"],
            resource=None,
        )

        with self.assertRaises(TokenError) as ctx:
            asyncio.run(provider.exchange_authorization_code(client, auth_code))  # type: ignore[arg-type]
        self.assertIs(ctx.exception, expected)

    def test_exchange_refresh_token_reraises_token_error(self) -> None:
        expected = TokenError(error="invalid_grant", error_description="store_refresh_err")
        store = mock.Mock()
        store.exchange_refresh_token.side_effect = expected
        provider = self._make_provider(store)

        client = SimpleNamespace(client_id="client-1")
        refresh_token = SimpleNamespace(
            token="refresh-123",
            expires_at=time.time() + 300,
            scopes=["mcp:tools"],
            resource=None,
        )

        with self.assertRaises(TokenError) as ctx:
            asyncio.run(provider.exchange_refresh_token(client, refresh_token, ["mcp:tools"]))  # type: ignore[arg-type]
        self.assertIs(ctx.exception, expected)


class TestIndexDaemonBackfillGuards(unittest.TestCase):
    """Covers v3_index/daemon.py:428, 430, 478, 484."""

    def test_schedule_symbol_backfill_disabled_or_stopped_returns_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            daemon_disabled = IndexDaemon(
                enable_watcher=False,
                enable_symbol_backfill=False,
                state_db=object(),
                symbol_index=object(),
            )
            self.assertFalse(daemon_disabled.schedule_symbol_backfill(tmp))

            daemon_stopped = IndexDaemon(
                enable_watcher=False,
                enable_symbol_backfill=True,
                state_db=object(),
                symbol_index=object(),
            )
            daemon_stopped._backfill_stop.set()
            self.assertFalse(daemon_stopped.schedule_symbol_backfill(tmp))

    def test_schedule_symbol_backfill_missing_deps_returns_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            daemon = IndexDaemon(
                enable_watcher=False,
                enable_symbol_backfill=True,
                state_db=None,
                symbol_index=None,
            )
            self.assertFalse(daemon.schedule_symbol_backfill(tmp))

            daemon_only_db = IndexDaemon(
                enable_watcher=False,
                enable_symbol_backfill=True,
                state_db=object(),
                symbol_index=None,
            )
            self.assertFalse(daemon_only_db.schedule_symbol_backfill(tmp))

    def test_run_symbol_backfill_once_not_configured(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            daemon = IndexDaemon(enable_watcher=False, state_db=None, symbol_index=None)
            res = daemon.run_symbol_backfill_once(tmp)
            self.assertEqual(
                res,
                {"ok": False, "reason": "not_configured", "batches": 0, "files": 0, "paused": False},
            )

    def test_run_symbol_backfill_once_inactive_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            daemon = IndexDaemon(
                enable_watcher=False,
                state_db=object(),
                symbol_index=object(),
            )
            res = daemon.run_symbol_backfill_once(tmp)
            self.assertEqual(
                res,
                {"ok": False, "reason": "inactive_project", "batches": 0, "files": 0, "paused": False},
            )


class TestProjectFileIndexSnapshotGuards(unittest.TestCase):
    """Covers v3_index/file_index.py:270 and 273."""

    def test_snapshot_entries_values_not_ready_returns_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            idx = ProjectFileIndex(Path(tmp), enable_watcher=False)
            self.assertEqual(idx.state, IndexState.COLD)
            self.assertIsNone(idx.snapshot_entries_values())

    def test_snapshot_entries_values_degraded_expired_returns_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            idx = ProjectFileIndex(Path(tmp), enable_watcher=False, degraded_ttl_s=1.0)
            idx._state = IndexState.READY
            idx._degraded = True
            idx._last_scan_mono = time.monotonic() - 10.0
            self.assertIsNone(idx.snapshot_entries_values())


class TestGitEngineOSErrorGuard(unittest.TestCase):
    """Covers v3_index/git_engine.py:140."""

    def test_is_valid_git_dir_commondir_oserror_returns_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            git_dir = Path(tmp) / "wt_gitdir"
            git_dir.mkdir()
            (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (git_dir / "commondir").write_text("../..\n", encoding="utf-8")

            with mock.patch.object(Path, "read_text", side_effect=OSError("simulated read error")):
                self.assertFalse(_is_valid_git_dir(git_dir, allow_worktree_commondir=True))


class TestSymbolIndexNormalizeGuard(unittest.TestCase):
    """Covers v3_index/symbol_index.py:874."""

    def test_build_file_symbol_record_falsy_normalized_rel_path_returns_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sym_idx = SymbolIndex()
            self.assertIsNone(sym_idx.build_file_symbol_record(tmp, ""))
            self.assertIsNone(sym_idx.build_file_symbol_record(tmp, "../outside.py"))


class TestStateDBGuards(unittest.TestCase):
    """Covers v3_state/db.py:601, 1807, 1826, 2699, 2788."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "state.db"
        self.db = StateDB(self.db_path)

    def tearDown(self) -> None:
        self.db._closed = False
        self.db.close()
        self._tmpdir.cleanup()

    def test_borrow_read_conn_closed_after_connect_raises_runtime_error(self) -> None:
        real_apply = self.db._apply_pragmas

        def _apply_then_mark_closed(conn: sqlite3.Connection, *, read_only: bool = False) -> None:
            real_apply(conn, read_only=read_only)
            with self.db._read_conns_lock:
                self.db._closed = True

        with mock.patch.object(self.db, "_apply_pragmas", side_effect=_apply_then_mark_closed):
            with self.assertRaisesRegex(RuntimeError, "StateDB is closed"):
                self.db._borrow_read_conn()

        self.assertEqual(self.db._in_flight_reads, 0)

    def test_exchange_oauth_refresh_token_empty_args_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            self.db.exchange_oauth_refresh_token(
                "",
                "refresh_hash",
                "client-1",
                new_access_hash="access_hash",
                new_access_expires_at=int(time.time()) + 3600,
                wait=True,
            )

    def test_exchange_oauth_refresh_token_missing_row_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            self.db.exchange_oauth_refresh_token(
                "gemini",
                "nonexistent_refresh_hash",
                "client-1",
                new_access_hash="access_hash",
                new_access_expires_at=int(time.time()) + 3600,
                wait=True,
            )

    def test_upsert_file_symbols_batch_rollback_and_reraise(self) -> None:
        real_get_writer = self.db._get_writer_conn

        def _failing_writer() -> _FailingConnProxy:
            return _FailingConnProxy(real_get_writer(), "DELETE FROM symbols")

        records = [
            {
                "rel_path": "a.py",
                "mtime_ns": 123,
                "size": 10,
                "parser_ver": 1,
                "symbols": [{"name": "foo", "kind": "function", "start_line": 1, "end_line": 2}],
            }
        ]
        with mock.patch.object(self.db, "_get_writer_conn", side_effect=_failing_writer):
            with self.assertRaises(sqlite3.OperationalError):
                self.db.upsert_file_symbols_batch("proj-1", records, wait=True)

        self.assertFalse(real_get_writer().in_transaction)

    def test_delete_project_symbols_rollback_and_reraise(self) -> None:
        real_get_writer = self.db._get_writer_conn

        def _failing_writer() -> _FailingConnProxy:
            return _FailingConnProxy(real_get_writer(), "DELETE FROM symbols")

        with mock.patch.object(self.db, "_get_writer_conn", side_effect=_failing_writer):
            with self.assertRaises(sqlite3.OperationalError):
                self.db.delete_project_symbols("proj-1", wait=True)

        self.assertFalse(real_get_writer().in_transaction)


class TestOAuthRepoExchangeGuards(unittest.TestCase):
    """Covers v3_state/oauth_repo.py:483 and 486."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db = StateDB(Path(self._tmpdir.name) / "oauth.db")
        self.repo = OAuthRepo(self.db, channel_id="gemini")

    def tearDown(self) -> None:
        self.db.close()
        self._tmpdir.cleanup()

    def test_exchange_refresh_token_invalid_raw_token_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            self.repo.exchange_refresh_token("", "client-1")
        with self.assertRaises(ValueError):
            self.repo.exchange_refresh_token(None, "client-1")  # type: ignore[arg-type]

    def test_exchange_refresh_token_empty_client_id_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            self.repo.exchange_refresh_token("valid-refresh-token", "   ")


if __name__ == "__main__":
    unittest.main()
