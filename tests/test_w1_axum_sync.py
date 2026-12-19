"""Immediate Python-only OAuth issuance, commit and revocation checks."""
from contextlib import closing
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock

from mcp.server.auth.provider import AuthorizationCode

from v3_state.db import StateDB
from v3_state.oauth_repo import OAuthRepo


class TestImmediateIssuance(unittest.TestCase):
    WRITES = {
        "authorization": "upsert_oauth_tokens_batch",
        "direct": "upsert_oauth_token",
        "refresh": "exchange_oauth_refresh_token",
    }

    @staticmethod
    def _issue(repo, flow):
        if flow == "direct":
            return repo.issue_token("demo", [], None)
        if flow == "refresh":
            refresh = repo.issue_refresh("demo", [], None)
            return repo.exchange_refresh_token(refresh.token, "demo")
        code = AuthorizationCode(
            code="fixture", scopes=[], expires_at=time.time() + 60, client_id="demo",
            code_challenge="test", redirect_uri="https://example.invalid/callback",
            redirect_uri_provided_explicitly=True, subject="demo",
        )
        repo.save_auth_code(code)
        return repo.exchange_authorization_code(code.code, "demo")[0]

    def test_all_issuances_publish_before_return_without_polling(self):
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(data_dir=Path(td))
            try:
                first, second = OAuthRepo(db), OAuthRepo(db, channel_id="chatgpt")
                first.issue_token("other", [], None)
                observations = []

                def notify():
                    locked = second._lock.locked()
                    committed = OAuthRepo(db, channel_id="chatgpt")._access_cache
                    observations.append((locked, set(committed) == set(second._access_cache)))

                second.on_tokens_changed = notify
                for count, flow in enumerate(self.WRITES, 1):
                    with self.subTest(flow=flow):
                        token = self._issue(second, flow)
                        self.assertEqual(observations, [(False, True)] * count)
                        self.assertIsNotNone(second.load_access_token(token.token))
                        self.assertIsNone(first.load_access_token(token.token))
                        self.assertEqual(len(second._access_cache), count)
            finally:
                db.close()

    def test_no_publication_on_failed_commit(self):
        for flow, write in self.WRITES.items():
            with self.subTest(flow=flow):
                db, notify = MagicMock(), MagicMock()
                repo = OAuthRepo(db, on_tokens_changed=notify)
                getattr(db, write).side_effect = RuntimeError("fixture write failed")
                with self.assertRaisesRegex(RuntimeError, "fixture write failed"):
                    self._issue(repo, flow)
                self.assertFalse(repo._access_cache)
                notify.assert_not_called()

    def test_no_publication_on_compensated_issuance(self):
        for flow, write in self.WRITES.items():
            with self.subTest(flow=flow), tempfile.TemporaryDirectory() as td, closing(
                StateDB(data_dir=Path(td))
            ) as store:
                db, notify = MagicMock(wraps=store), MagicMock()
                repo = OAuthRepo(db, on_tokens_changed=notify)

                def commit_then_evict(*args, **kwargs):
                    # Use the actual SQLite return contract, then model eviction before publication.
                    committed = getattr(store, write)(*args, **kwargs)
                    with repo._lock:
                        repo._evict_client_locked("demo")
                    return committed

                getattr(db, write).side_effect = commit_then_evict
                with self.assertRaisesRegex(ValueError, "并发吊销"):
                    self._issue(repo, flow)
                self.assertFalse(repo._access_cache)
                self.assertFalse(OAuthRepo(store)._access_cache)
                self.assertEqual(db.revoke_oauth_token.call_count, 2 if flow == "authorization" else 1)
                notify.assert_not_called()


class TestOAuthRevocations(unittest.TestCase):
    def test_both_revokes_notify_after_commit_outside_lock(self):
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(data_dir=Path(td))
            try:
                a, b = OAuthRepo(db), OAuthRepo(db, channel_id="chatgpt")
                events = []

                def notified():
                    events.append((b._lock.locked(), len(OAuthRepo(db, channel_id="chatgpt")._access_cache)))

                b.on_tokens_changed = notified
                a.issue_token("client_a", [], None)
                snapshot_a = set(a._access_cache)
                token = b.issue_token("client_b", [], None)
                self.assertTrue(b.revoke_token(token))
                self.assertTrue(snapshot_a == set(a._access_cache))
                b.issue_token("client_b", [], None)
                self.assertGreater(b.revoke_client_tokens("client_b"), 0)
                self.assertEqual(events, [(False, 1), (False, 0)] * 2)
                self.assertTrue(snapshot_a == set(a._access_cache))
            finally:
                db.close()
