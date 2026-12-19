"""SQLite-backed OAuth repository with zero-plaintext storage and write-through cache.

Phase 1B (v3.1):
- Plaintext access/refresh tokens are NEVER persisted in SQLite or stored in the
  in-memory write-through cache. Both are keyed strictly by SHA-256(raw_token).
- Hot path `load_access_token(raw_token)` hashes the input, looks up immutable
  `_TokenMeta` in memory (zero SQL, zero disk I/O), verifies `expires_at`, and
  reconstructs `AccessToken(token=raw_token, ...)` on the fly.
- Revocation evicts locally first (fail-closed), then reconciles the cache
  with SQLite's committed hashes under the same generation fence.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from mcp.server.auth.provider import AccessToken, AuthorizationCode, RefreshToken
from mcp.shared.auth import OAuthClientInformationFull

from .db import StateDB, _decode_scopes

logger = logging.getLogger("gemini_gateway.v3_state.oauth_repo")

DEFAULT_ACCESS_TOKEN_TTL_S = 7776000  # 90 days (matches config.DEFAULT_ACCESS_TOKEN_TTL_S)
_REFRESH_TOKEN_TTL_S = 24 * 24 * 3600  # 24 days
MAX_OAUTH_CLIENTS = 128
GRANT_REDIRECT_CLAIM = "gateway_grant_redirect_sha256"
GRANT_ID_CLAIM = "gateway_grant_id"


def grant_redirect_digest(channel: str, client_id: str, redirect_uri: str) -> str:
    """Bind the exact callback to this channel and client, without retaining its URL."""
    data = json.dumps([channel, client_id, str(redirect_uri)], separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def hash_token(raw_token: str) -> str:
    """Return hex-encoded SHA-256 digest of a raw OAuth token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class _TokenMeta:
    """Immutable access-token metadata cached in memory (never holds plaintext token)."""

    client_id: str
    scopes: tuple[str, ...]
    resource: str | None
    expires_at: int
    grant_redirect_sha256: str | None = None
    grant_id: str | None = None

    def claims(self) -> dict[str, str] | None:
        if not self.grant_redirect_sha256:
            return None
        claims = {GRANT_REDIRECT_CLAIM: self.grant_redirect_sha256}
        if self.grant_id:
            claims[GRANT_ID_CLAIM] = self.grant_id
        return claims

    def _access(self, raw: str) -> AccessToken:
        return AccessToken(
            token=raw, client_id=self.client_id, scopes=list(self.scopes), expires_at=self.expires_at,
            resource=self.resource, subject=None, claims=self.claims(),
        )

    def _refresh(self, raw: str, expires_at: int) -> RefreshToken:
        return RefreshToken(
            token=raw, client_id=self.client_id, scopes=list(self.scopes), expires_at=expires_at,
            resource=self.resource, subject=None,
        )


class OAuthRepo:
    """SQLite-backed OAuth repository."""

    def __init__(
        self,
        db: StateDB,
        *,
        channel_id: str = "gemini",
        access_token_ttl_s: int = DEFAULT_ACCESS_TOKEN_TTL_S,
        auth_code_ttl_s: int = 60,
        refresh_token_ttl_s: int = _REFRESH_TOKEN_TTL_S,
        max_clients: int = MAX_OAUTH_CLIENTS,
        on_tokens_changed: Callable[[], None] | None = None,
    ) -> None:
        self._db = db
        self.on_tokens_changed = on_tokens_changed
        self._channel_id = str(channel_id or "gemini").strip() or "gemini"
        self._access_token_ttl_s = int(access_token_ttl_s)
        self._auth_code_ttl_s = int(auth_code_ttl_s)
        self._refresh_token_ttl_s = int(refresh_token_ttl_s)
        self._max_clients = max(1, int(max_clients))

        self._lock = threading.Lock()
        # Short-lived authorization codes (60s TTL, single-use): memory only.
        self._auth_codes: dict[str, AuthorizationCode] = {}
        # Write-through cache for active access tokens: token_hash -> _TokenMeta (zero plaintext).
        self._access_cache: dict[str, _TokenMeta] = {}
        # Monotonic per-client revocation generation to prevent issue/revoke TOCTOU races.
        self._revoke_gen: dict[str, int] = {}
        self._global_revoke_gen: int = 0

        self._warm_access_cache()

    @property
    def channel_id(self) -> str:
        return self._channel_id

    def _revoke_gen_snapshot_locked(self, client_id: str) -> tuple[int, int]:
        """在持有 self._lock 时快照 (全局撤销代次, 客户端撤销代次)，消除未知 client_id 并发撤销竞态。"""
        return (self._global_revoke_gen, self._revoke_gen.get(client_id, 0))

    def _evict_client_locked(self, client_id: str) -> None:
        """在持有 self._lock 时递增客户端撤销代次并驱逐其 access 缓存与内存授权码。"""
        self._revoke_gen[client_id] = self._revoke_gen.get(client_id, 0) + 1
        self._purge_client_locked(client_id)

    def _purge_client_locked(self, client_id: str) -> None:
        for cache in (self._access_cache, self._auth_codes):
            stale = [key for key, entry in cache.items() if entry.client_id == client_id]
            for key in stale:
                cache.pop(key, None)

    def _warm_access_cache(self) -> int:
        """Preload non-expired, non-revoked access token metadata from SQLite without clobbering concurrent revokes."""
        with self._lock:
            global_gen_snapshot = self._global_revoke_gen
            gen_snapshot = dict(self._revoke_gen)
        rows = self._db.list_active_oauth_tokens(self._channel_id, token_type="access", now_ts=time.time())
        warmed: dict[str, _TokenMeta] = {}
        for row in rows:
            th = str(row.get("token_hash") or "")
            if not th:
                continue
            scopes = self._parse_scopes(row.get("scopes_json"))
            warmed[th] = _TokenMeta(
                client_id=str(row.get("client_id") or ""),
                scopes=tuple(scopes),
                resource=row.get("resource"),
                expires_at=int(row.get("expires_at") or 0),
                grant_redirect_sha256=row.get("grant_redirect_sha256"),
                grant_id=row.get("grant_id"),
            )
        loaded = 0
        with self._lock:
            for th, meta in warmed.items():
                if self._revoke_gen_snapshot_locked(meta.client_id) != (
                    global_gen_snapshot,
                    gen_snapshot.get(meta.client_id, 0),
                ):
                    continue
                self._access_cache.setdefault(th, meta)
                loaded += 1
        return loaded

    _parse_scopes = staticmethod(_decode_scopes)

    # ------------------------------------------------------------------
    # Clients (DCR)
    # ------------------------------------------------------------------

    def save_client(self, client: OAuthClientInformationFull) -> None:
        payload_json = json.dumps(client.model_dump(mode="json"), ensure_ascii=False)
        self._db.upsert_oauth_client_bounded(
            self._channel_id,
            client.client_id,
            payload_json,
            max_clients=self._max_clients,
            wait=True,
        )

    def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        row = self._db.get_oauth_client(self._channel_id, client_id)
        if row is None:
            return None
        try:
            raw = json.loads(row["payload_json"])
        except (KeyError, TypeError, json.JSONDecodeError):
            return None
        return OAuthClientInformationFull.model_validate(raw)

    # ------------------------------------------------------------------
    # Auth codes (memory-only, 60s TTL, single-use)
    # ------------------------------------------------------------------

    def save_auth_code(self, code: AuthorizationCode) -> None:
        with self._lock:
            now = time.time()
            # Opportunistically purge expired auth codes to bound memory.
            expired = [k for k, v in self._auth_codes.items() if v.expires_at < now]
            for k in expired:
                self._auth_codes.pop(k, None)
            self._auth_codes[code.code] = code

    def _lookup_auth_code(self, code: str, *, consume: bool) -> AuthorizationCode | None:
        with self._lock:
            entry = self._auth_codes.get(code)
            if entry is None:
                return None
            expired = entry.expires_at < time.time()
            if consume or expired:
                self._auth_codes.pop(code, None)
            return None if expired else entry

    def peek_auth_code(self, code: str) -> AuthorizationCode | None:
        return self._lookup_auth_code(code, consume=False)

    def consume_auth_code(self, code: str) -> AuthorizationCode | None:
        return self._lookup_auth_code(code, consume=True)

    def exchange_authorization_code(
        self,
        code: str,
        client_id: str,
        scopes: list[str] | None = None,
        resource: str | None = None,
    ) -> tuple[AccessToken, RefreshToken]:
        """锁内一次性消费授权码，单事务写入两条哈希；提交后凭撤销代次发布缓存。"""
        now_ts = time.time()
        with self._lock:
            entry = self._auth_codes.get(code)
            if entry is None:
                raise ValueError("authorization_code 不存在或已被使用")
            if entry.client_id != client_id:
                # 客户端不匹配时不消费授权码，避免被其他客户端探测耗尽
                raise ValueError("authorization_code 与客户端不匹配")
            if entry.expires_at < now_ts:
                self._auth_codes.pop(code, None)
                raise ValueError("authorization_code 已过期")
            # 换票即废：在锁内原子弹出，并同步读取全局与客户端撤销代次
            self._auth_codes.pop(code, None)
            gen_before = self._revoke_gen_snapshot_locked(client_id)

        resolved_scopes = list(entry.scopes if scopes is None else scopes)
        resolved_resource = getattr(entry, "resource", None) if resource is None else resource
        scopes_json = json.dumps(resolved_scopes, ensure_ascii=False)
        # The provider already matched this callback exactly at /authorize.
        # Take it from the consumed code, not from a request or client-wide list.
        redirect_hash = grant_redirect_digest(self._channel_id, client_id, entry.redirect_uri)
        # Non-secret connection identity, unique even for the same client and callback.
        grant_id = secrets.token_hex(16)

        raw_access = secrets.token_urlsafe(32)
        access_expires_at = int(now_ts) + self._access_token_ttl_s
        access_hash = hash_token(raw_access)

        raw_refresh = secrets.token_urlsafe(32)
        refresh_expires_at = int(now_ts) + self._refresh_token_ttl_s
        refresh_hash = hash_token(raw_refresh)

        shared = dict(
            channel_id=self._channel_id, client_id=str(client_id or ""), scopes_json=scopes_json,
            resource=str(resolved_resource) if resolved_resource is not None else None,
            grant_redirect_sha256=redirect_hash, grant_id=grant_id, revoked_at=None, created_at=float(now_ts),
        )
        self._db.upsert_oauth_tokens_batch([
            dict(shared, token_type="access", token_hash=access_hash, expires_at=access_expires_at),
            dict(shared, token_type="refresh", token_hash=refresh_hash, expires_at=refresh_expires_at),
        ], wait=True)
        meta = _TokenMeta(
            client_id, tuple(resolved_scopes), resolved_resource, access_expires_at, redirect_hash, grant_id,
        )
        access = self._publish_access(
            raw_access, access_hash, meta, gen_before, phase="换票", refresh_hash=refresh_hash,
        )
        return access, meta._refresh(raw_refresh, refresh_expires_at)

    def _publish_access(
        self, raw: str, access_hash: str, meta: _TokenMeta, generation: tuple[int, int] | int,
        *, phase: str, refresh_hash: str | None = None,
    ) -> AccessToken:
        """Publish only after commit. If a revoke won, compensate all newly issued hashes."""
        with self._lock:
            if isinstance(generation, tuple):
                current = self._revoke_gen_snapshot_locked(meta.client_id) == generation
            else:
                current = self._revoke_gen.get(meta.client_id, 0) == generation
            if current:
                self._access_cache[access_hash] = meta

        if not current:
            issued = (access_hash, refresh_hash) if refresh_hash is not None else (access_hash,)
            for digest in issued:
                try:
                    self._db.revoke_oauth_token(self._channel_id, digest, cascade_client=False, wait=True)
                except Exception:
                    label = {"换票": "换票令牌", "签发": " access_token ", "刷新": "刷新签发令牌"}[phase]
                    logger.warning("OAuthRepo 并发吊销补偿作废%s失败", label, exc_info=True)
            raise ValueError(f"客户端令牌在{phase}期间已被并发吊销，拒绝签发")

        self._notify_tokens_changed()
        return meta._access(raw)

    # ------------------------------------------------------------------
    # Access tokens (zero plaintext + <0.05ms in-memory write-through)
    # ------------------------------------------------------------------

    def issue_token(
        self,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        *,
        expected_revoke_gen: tuple[int, int] | int | None = None,
    ) -> AccessToken:
        raw_token = secrets.token_urlsafe(32)
        now_ts = time.time()
        token_hash = hash_token(raw_token)
        meta = _TokenMeta(client_id, tuple(scopes or ()), resource, int(now_ts) + self._access_token_ttl_s)

        with self._lock:
            cur_gen = self._revoke_gen_snapshot_locked(client_id)
            if expected_revoke_gen is not None:
                mismatch = (
                    cur_gen != expected_revoke_gen
                    if isinstance(expected_revoke_gen, tuple)
                    else cur_gen[1] != expected_revoke_gen
                )
                if mismatch:
                    raise ValueError("客户端令牌已被并发吊销，拒绝签发")
            gen_before = cur_gen

        self._store_single("access", token_hash, meta, now_ts)
        return self._publish_access(raw_token, token_hash, meta, gen_before, phase="签发")

    def _store_single(self, kind: str, digest: str, meta: _TokenMeta, created_at: float) -> None:
        self._db.upsert_oauth_token(
            self._channel_id, digest, kind, meta.client_id, json.dumps(meta.scopes, ensure_ascii=False),
            meta.resource, meta.expires_at, revoked_at=None, created_at=created_at, wait=True,
        )

    def load_access_token(self, token: str) -> AccessToken | None:
        """Hot-path verification: SHA-256 -> in-memory dict (zero SQL, zero disk I/O)."""
        if not isinstance(token, str) or not token:
            return None
        token_hash = hash_token(token)
        with self._lock:
            meta = self._access_cache.get(token_hash)
        if meta is None:
            return None
        if meta.expires_at < time.time():
            with self._lock:
                # Re-check under lock before evicting.
                cur = self._access_cache.get(token_hash)
                if cur is meta:
                    self._access_cache.pop(token_hash, None)
            return None
        return meta._access(token)

    # ------------------------------------------------------------------
    # Refresh tokens (zero plaintext, SHA-256 lookup in SQLite)
    # ------------------------------------------------------------------

    def issue_refresh(
        self,
        client_id: str,
        scopes: list[str],
        resource: str | None,
    ) -> RefreshToken:
        raw_token = secrets.token_urlsafe(32)
        now_ts = time.time()
        meta = _TokenMeta(client_id, tuple(scopes or ()), resource, int(now_ts) + self._refresh_token_ttl_s)
        self._store_single("refresh", hash_token(raw_token), meta, now_ts)
        return meta._refresh(raw_token, meta.expires_at)

    def load_refresh(self, token: str) -> RefreshToken | None:
        if not isinstance(token, str) or not token:
            return None
        row = self._db.get_oauth_token(self._channel_id, hash_token(token), token_type="refresh")
        if row is None or row.get("revoked_at") is not None:
            return None
        expires_at = int(row.get("expires_at") or 0)
        if expires_at < time.time():
            return None
        meta = _TokenMeta(
            str(row.get("client_id") or ""), tuple(self._parse_scopes(row.get("scopes_json"))),
            row.get("resource"), expires_at,
        )
        return meta._refresh(token, expires_at)

    def exchange_refresh_token(
        self,
        raw_refresh_token: str,
        client_id: str,
        scopes: list[str] | None = None,
    ) -> AccessToken:
        """单事务原子校验 refresh_token（未吊销/未过期/客户端与 scope 合法）并签发新 access_token。"""
        if not isinstance(raw_refresh_token, str) or not raw_refresh_token:
            raise ValueError("refresh_token 无效")
        clid = str(client_id or "").strip()
        if not clid:
            raise ValueError("client_id 不能为空")

        refresh_hash = hash_token(raw_refresh_token)
        now_ts = time.time()
        raw_access = secrets.token_urlsafe(32)
        access_hash = hash_token(raw_access)
        access_expires_at = int(now_ts) + self._access_token_ttl_s
        req_scopes = list(scopes) if scopes else None

        with self._lock:
            gen_before = self._revoke_gen_snapshot_locked(clid)

        granted_scopes, resource, redirect_hash, grant_id = self._db.exchange_oauth_refresh_token(
            self._channel_id,
            refresh_hash,
            clid,
            new_access_hash=access_hash,
            new_access_expires_at=access_expires_at,
            requested_scopes=req_scopes,
            now_ts=now_ts,
            wait=True,
        )

        meta = _TokenMeta(clid, tuple(granted_scopes), resource, access_expires_at, redirect_hash, grant_id)
        return self._publish_access(raw_access, access_hash, meta, gen_before, phase="刷新")

    # ------------------------------------------------------------------
    # Revocation (fail-closed: local eviction first -> SQLite commit -> reconcile)
    # ------------------------------------------------------------------

    def _notify_tokens_changed(self) -> None:
        # Readers take _lock again to snapshot both channels. Publish successful
        # issuance or revocation only after durable commit and cache reconciliation,
        # outside _lock. Never publish a compensated issuance.
        callback = self.on_tokens_changed
        if callback is not None:
            try:
                callback()
            except Exception:
                logger.warning("Post-commit OAuth cache notification failed")

    def revoke_token(self, token: Any) -> bool:
        """Revoke token (and all tokens of its client per RFC 7009) with fail-closed local eviction."""
        raw_token = getattr(token, "token", token)
        if not isinstance(raw_token, str) or not raw_token:
            return False
        token_hash = hash_token(raw_token)
        hint_client_id = getattr(token, "client_id", None)

        # 1) Fail-closed: 无论 DB 写是否抛错，均先本地驱逐并递增 _revoke_gen
        with self._lock:
            self._global_revoke_gen += 1
            cached_meta = self._access_cache.pop(token_hash, None)
            local_cid = str(
                (cached_meta.client_id if cached_meta is not None else "")
                or (hint_client_id if isinstance(hint_client_id, str) else "")
            ).strip()
            if local_cid:
                self._evict_client_locked(local_cid)

        # 2) Commit revocation transaction in SQLite.
        changed, revoked_hashes, client_id = self._db.revoke_oauth_token(
            self._channel_id,
            token_hash,
            cascade_client=True,
            wait=True,
        )

        # 3) Reconcile any additional hashes/client_id discovered from SQLite.
        with self._lock:
            self._access_cache.pop(token_hash, None)
            for h in revoked_hashes:
                self._access_cache.pop(h, None)
            db_cid = str(client_id or "").strip()
            if db_cid:
                if db_cid != local_cid:
                    self._evict_client_locked(db_cid)
                else:
                    self._purge_client_locked(db_cid)

        self._notify_tokens_changed()
        return bool(changed)

    def revoke_client_tokens(self, client_id: str) -> int:
        """Revoke all access and refresh tokens for `client_id` on this channel (fail-closed)."""
        clid = str(client_id or "").strip()
        if not clid:
            return 0

        # 1) Fail-closed: 先本地驱逐 _access_cache 与 _auth_codes 并递增 _revoke_gen
        with self._lock:
            self._global_revoke_gen += 1
            self._evict_client_locked(clid)

        # 2) Commit in SQLite.
        revoked_hashes = self._db.revoke_oauth_client_tokens(
            self._channel_id,
            clid,
            wait=True,
        )

        # 3) Reconcile returned hashes under lock.
        with self._lock:
            for h in revoked_hashes:
                self._access_cache.pop(h, None)
            self._purge_client_locked(clid)

        self._notify_tokens_changed()
        return len(revoked_hashes)
