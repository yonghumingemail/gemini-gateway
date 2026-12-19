"""Unit tests for v3.1 Phase 1B: SQLite extended schema and OAuthRepo."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp.server.auth.provider import AuthorizationCode
from mcp.shared.auth import OAuthClientInformationFull

from v3_state import OAuthRepo, StateDB, hash_token


def _make_client(client_id: str, redirect_uri: str = "https://gemini.google.com/callback") -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id=client_id,
        client_name=f"Test Client {client_id}",
        redirect_uris=[redirect_uri],
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        token_endpoint_auth_method="none",
    )


class TestPhase1BSchemaAndOAuthRepo(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db = StateDB(data_dir=self.tmp_path / "state")

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_01_schema_phase1b_tables_indexes_and_no_exec_armed(self) -> None:
        """新库只建立仍在使用的表和索引。"""
        conn = sqlite3.connect(str(self.db.db_path))
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            for expected in (
                "jobs",
                "tool_telemetry",
                "sse_connections",
                "audit_events",
                "oauth_clients",
                "oauth_tokens",
                "schema_meta",
            ):
                self.assertIn(expected, tables)

            indexes = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
            for expected_idx in (
                "idx_jobs_ch_time",
                "idx_telemetry_ts",
                "idx_sse_ts",
                "idx_audit_ts",
                "idx_oauth_tokens_exp",
                "idx_oauth_tokens_client",
            ):
                self.assertIn(expected_idx, indexes)

            self.assertFalse({"channels", "projects", "backups"} & tables)
            self.assertNotIn("idx_backups_ch_time", indexes)
        finally:
            conn.close()

    def test_02_oauth_repo_full_lifecycle_and_zero_sql_hot_path(self) -> None:
        """Verify DCR, auth codes, zero-SQL access cache, warm-up, refresh, and revocation."""
        repo = OAuthRepo(self.db, channel_id="gemini", access_token_ttl_s=3600, auth_code_ttl_s=60)
        other_channel_repo = OAuthRepo(self.db, channel_id="chatgpt", access_token_ttl_s=3600)

        # 1) DCR client save/get + channel isolation
        client_a = _make_client("client_a")
        client_b = _make_client("client_b")
        repo.save_client(client_a)
        repo.save_client(client_b)

        loaded_a = repo.get_client("client_a")
        self.assertIsNotNone(loaded_a)
        self.assertEqual(loaded_a.client_id, "client_a")
        self.assertIsNone(other_channel_repo.get_client("client_a"))

        # 2) Auth code peek + single-use consume
        code = AuthorizationCode(
            code="code_abc_123",
            scopes=["mcp:tools"],
            expires_at=int(time.time()) + 60,
            client_id="client_a",
            code_challenge="challenge_xyz",
            redirect_uri="https://gemini.google.com/callback",
            redirect_uri_provided_explicitly=True,
            resource="https://gw.example.com/mcp",
            subject="client_a",
        )
        repo.save_auth_code(code)
        self.assertIsNotNone(repo.peek_auth_code("code_abc_123"))
        consumed = repo.consume_auth_code("code_abc_123")
        self.assertIsNotNone(consumed)
        self.assertEqual(consumed.client_id, "client_a")
        # Replay must fail
        self.assertIsNone(repo.peek_auth_code("code_abc_123"))
        self.assertIsNone(repo.consume_auth_code("code_abc_123"))

        # 3) Issue access + refresh tokens for client_a and client_b
        tok_a = repo.issue_token("client_a", ["mcp:read", "mcp:write"], "https://gw.example.com/mcp")
        ref_a = repo.issue_refresh("client_a", ["mcp:read", "mcp:write"], "https://gw.example.com/mcp")
        tok_b = repo.issue_token("client_b", ["mcp:read"], None)

        # 4) Hot path load_access_token MUST hit memory cache with ZERO SQL reads
        with patch.object(self.db, "_read_conn", side_effect=AssertionError("SQL must not run on hot path")):
            loaded_tok = repo.load_access_token(tok_a.token)
            self.assertIsNotNone(loaded_tok)
            self.assertEqual(loaded_tok.token, tok_a.token)
            self.assertEqual(loaded_tok.client_id, "client_a")
            self.assertEqual(loaded_tok.scopes, ["mcp:read", "mcp:write"])
            self.assertEqual(loaded_tok.resource, "https://gw.example.com/mcp")
            self.assertIsNone(repo.load_access_token("nonexistent_raw_token"))

        # 5) Restart warm-up: fresh OAuthRepo preloads active access metadata from SQLite
        restarted_repo = OAuthRepo(self.db, channel_id="gemini", access_token_ttl_s=3600)
        with patch.object(self.db, "_read_conn", side_effect=AssertionError("SQL must not run after warm-up")):
            warm_loaded = restarted_repo.load_access_token(tok_a.token)
            self.assertIsNotNone(warm_loaded)
            self.assertEqual(warm_loaded.token, tok_a.token)
            self.assertEqual(warm_loaded.client_id, "client_a")

        # 6) Refresh token lookup via SHA-256 in SQLite
        loaded_ref = repo.load_refresh(ref_a.token)
        self.assertIsNotNone(loaded_ref)
        self.assertEqual(loaded_ref.token, ref_a.token)
        self.assertEqual(loaded_ref.client_id, "client_a")
        self.assertIsNone(other_channel_repo.load_refresh(ref_a.token))

        # 7) Revoke token cascades to all tokens of client_a and evicts memory immediately
        self.assertTrue(repo.revoke_token(tok_a.token))
        self.assertIsNone(repo.load_access_token(tok_a.token))
        self.assertIsNone(repo.load_refresh(ref_a.token))
        # Unrelated client_b remains valid
        self.assertIsNotNone(repo.load_access_token(tok_b.token))

        # 8) revoke_client_tokens evicts client_b
        revoked_cnt = repo.revoke_client_tokens("client_b")
        self.assertEqual(revoked_cnt, 1)
        self.assertIsNone(repo.load_access_token(tok_b.token))

    def test_03_zero_plaintext_in_sqlite_and_memory_cache(self) -> None:
        """Assert neither SQLite oauth_tokens, on-disk DB bytes, nor _access_cache hold plaintext."""
        repo = OAuthRepo(self.db, channel_id="gemini", access_token_ttl_s=3600)
        tok = repo.issue_token("client_sec", ["mcp:all"], "https://gw.example.com/mcp")
        ref = repo.issue_refresh("client_sec", ["mcp:all"], "https://gw.example.com/mcp")

        raw_access = tok.token
        raw_refresh = ref.token
        hash_access = hash_token(raw_access)
        hash_refresh = hash_token(raw_refresh)

        # 1) Inspect memory cache keys and values
        self.assertIn(hash_access, repo._access_cache)
        self.assertNotIn(raw_access, repo._access_cache)
        for k, meta in repo._access_cache.items():
            self.assertNotIn(raw_access, k)
            self.assertNotIn(raw_refresh, k)
            meta_repr = repr(meta)
            self.assertNotIn(raw_access, meta_repr)
            self.assertNotIn(raw_refresh, meta_repr)

        # 2) Inspect SQLite oauth_tokens rows
        with self.db._read_conn() as conn:
            rows = [dict(r) for r in conn.execute("SELECT * FROM oauth_tokens").fetchall()]
        self.assertEqual(len(rows), 2)
        hashes_in_db = {r["token_hash"] for r in rows}
        self.assertEqual(hashes_in_db, {hash_access, hash_refresh})
        for r in rows:
            serialized = json.dumps(r, ensure_ascii=False)
            self.assertNotIn(raw_access, serialized)
            self.assertNotIn(raw_refresh, serialized)

        # 3) Close DB (WAL checkpoint TRUNCATE) and scan raw DB file bytes
        db_path = self.db.db_path
        self.db.close()
        raw_bytes = db_path.read_bytes()
        self.assertNotIn(raw_access.encode("utf-8"), raw_bytes)
        self.assertNotIn(raw_refresh.encode("utf-8"), raw_bytes)

    def test_04b_revoke_token_objects_and_expired_cache_eviction(self) -> None:
        """Verify revoke_token accepts AccessToken/RefreshToken objects and expired cache entries are evicted."""
        repo = OAuthRepo(self.db, channel_id="gemini", access_token_ttl_s=60, refresh_token_ttl_s=120)

        # 1) Revoke by AccessToken object cascades to client's refresh token and evicts cache
        tok1 = repo.issue_token("client_obj_a", ["mcp:read"], "https://gw.example.com/mcp")
        ref1 = repo.issue_refresh("client_obj_a", ["mcp:read"], "https://gw.example.com/mcp")
        self.assertIn(hash_token(tok1.token), repo._access_cache)
        self.assertTrue(repo.revoke_token(tok1))
        self.assertNotIn(hash_token(tok1.token), repo._access_cache)
        self.assertIsNone(repo.load_access_token(tok1.token))
        self.assertIsNone(repo.load_refresh(ref1.token))

        # 2) Revoke by RefreshToken object cascades to client's access token and evicts cache
        tok2 = repo.issue_token("client_obj_b", ["mcp:write"], None)
        ref2 = repo.issue_refresh("client_obj_b", ["mcp:write"], None)
        self.assertIn(hash_token(tok2.token), repo._access_cache)
        self.assertTrue(repo.revoke_token(ref2))
        self.assertNotIn(hash_token(tok2.token), repo._access_cache)
        self.assertIsNone(repo.load_access_token(tok2.token))
        self.assertIsNone(repo.load_refresh(ref2.token))

        # 3) Expired access token is rejected and evicted from in-memory cache; expired refresh returns None
        tok3 = repo.issue_token("client_exp", ["mcp:read"], None)
        ref3 = repo.issue_refresh("client_exp", ["mcp:read"], None)
        tok3_hash = hash_token(tok3.token)
        self.assertIn(tok3_hash, repo._access_cache)
        self.assertIsNotNone(repo.load_access_token(tok3.token))

        with patch("v3_state.oauth_repo.time.time", return_value=float(ref3.expires_at + 10)):
            self.assertIsNone(repo.load_access_token(tok3.token))
            self.assertNotIn(tok3_hash, repo._access_cache)
            self.assertIsNone(repo.load_refresh(ref3.token))


if __name__ == "__main__":
    unittest.main()
