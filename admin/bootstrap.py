"""管理入口的单次票和持久化管理会话（仅落盘哈希，口令变更即失效，不接触 OAuth cookie）。"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from pathlib import Path

from starlette.requests import Request
from starlette.responses import Response

from win_platform import atomic_write_text


def _http_authority(host: str, port: int) -> str:
    return host if port == 80 else f"{host}:{port}"


def _session_digest(key: str) -> str:
    return hashlib.sha256(key.encode("ascii")).hexdigest()


def _is_hex_sha256(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def loopback_http_origins(port: int) -> frozenset[str]:
    # Browsers omit the default HTTP port in Origin and Referer.
    return frozenset(f"http://{_http_authority(host, port)}" for host in ("127.0.0.1", "localhost", "[::1]"))


class BootstrapState:
    TICKET_TTL = 180
    SESSION_TTL: int | None = None
    MAX_SESSIONS = 16
    COOKIE = "gw_admin_session"
    _STORE_VERSION = 1

    def __init__(
        self,
        admin_port: int,
        *,
        store_path: Path | str | None = None,
        password_fingerprint: str = "",
    ) -> None:
        self.admin_port = admin_port
        self.boot_generation = secrets.token_hex(16)
        self._lock = threading.Lock()
        self._ticket: tuple[str, str, float] | None = None
        # digest -> (boot_generation, monotonic_stamp, unix_created_at)
        self._sessions: dict[str, tuple[str, float, float]] = {}
        self._store_path = Path(store_path) if store_path else None
        self._password_fingerprint = password_fingerprint
        self._load_sessions()

    def _load_sessions(self) -> None:
        if self._store_path is None or not self._password_fingerprint:
            return
        try:
            raw = self._store_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, ValueError):
            return
        if not isinstance(data, dict) or data.get("version") != self._STORE_VERSION:
            return
        stored_fp = data.get("password_fingerprint")
        if not isinstance(stored_fp, str) or not secrets.compare_digest(stored_fp, self._password_fingerprint):
            return
        items = data.get("sessions")
        if not isinstance(items, list):
            return
        now_mono = time.monotonic()
        now_wall = time.time()
        valid: list[tuple[str, float]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            digest = item.get("digest")
            created_at = item.get("created_at")
            if not _is_hex_sha256(digest) or not isinstance(created_at, (int, float)):
                continue
            if self.SESSION_TTL is not None and (now_wall - float(created_at)) >= self.SESSION_TTL:
                continue
            valid.append((digest, float(created_at)))
        valid.sort(key=lambda pair: pair[1])
        for idx, (digest, created_at) in enumerate(valid[-self.MAX_SESSIONS:]):
            if self.SESSION_TTL is not None:
                remaining = max(0.0, self.SESSION_TTL - (now_wall - created_at))
                stamp = now_mono + remaining
            else:
                stamp = now_mono + idx * 1e-6
            self._sessions[digest] = (self.boot_generation, stamp, created_at)

    def _save_sessions_locked(self) -> None:
        if self._store_path is None or not self._password_fingerprint:
            return
        payload = {
            "version": self._STORE_VERSION,
            "password_fingerprint": self._password_fingerprint,
            "sessions": [
                {"digest": digest, "created_at": entry[2]}
                for digest, entry in sorted(self._sessions.items(), key=lambda kv: kv[1][2])
                if entry[0] == self.boot_generation
            ],
        }
        try:
            self._store_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(self._store_path, json.dumps(payload))
        except OSError:
            pass

    def issue_ticket_file(self, path: Path | str) -> None:
        """仅在两个监听器均已就绪时调用。文件用 Unix 时间展示，核销只看单调时钟。"""
        with self._lock:
            ticket = secrets.token_urlsafe(32)
            deadline = time.monotonic() + self.TICKET_TTL
            payload = {
                "ticket": ticket,
                "expires_at": time.time() + self.TICKET_TTL,
                "url": f"http://127.0.0.1:{self.admin_port}/bootstrap#{ticket}",
            }
            atomic_write_text(path, json.dumps(payload))
            self._ticket = (self.boot_generation, ticket, deadline)

    def redeem(self, ticket: str) -> str | None:
        if not isinstance(ticket, str) or not ticket.isascii():
            return None
        with self._lock:
            if self._ticket is None:
                return None
            generation, expected, deadline = self._ticket
            now = time.monotonic()
            if generation != self.boot_generation or now >= deadline:
                self._ticket = None
                return None
            if not secrets.compare_digest(ticket, expected):
                return None
            self._ticket = None
            return self._new_session_locked(now)

    def _new_session_locked(self, now: float) -> str:
        self._sessions = {
            digest: entry for digest, entry in self._sessions.items()
            if entry[0] == self.boot_generation
            and (self.SESSION_TTL is None or now < entry[1])
        }
        while len(self._sessions) >= self.MAX_SESSIONS:
            oldest = min(self._sessions, key=lambda k: self._sessions[k][1])
            del self._sessions[oldest]
        key = secrets.token_urlsafe(32)
        stamp = now + self.SESSION_TTL if self.SESSION_TTL is not None else now
        self._sessions[_session_digest(key)] = (self.boot_generation, stamp, time.time())
        self._save_sessions_locked()
        return key

    def new_session(self) -> str:
        """管理端密码登录与一次性票共用会话，均不签发 gw_auth。"""
        with self._lock:
            return self._new_session_locked(time.monotonic())

    def is_valid_session(self, key: str | None) -> bool:
        if not isinstance(key, str) or not key or not key.isascii():
            return False
        digest = _session_digest(key)
        with self._lock:
            entry = self._sessions.get(digest)
            if entry is None:
                return False
            expired = self.SESSION_TTL is not None and time.monotonic() >= entry[1]
            if entry[0] != self.boot_generation or expired:
                del self._sessions[digest]
                self._save_sessions_locked()
                return False
            return True

    def set_session_cookie(self, response: Response, session: str) -> None:
        response.set_cookie(
            self.COOKIE, session, httponly=True, samesite="strict",
            path="/admin", max_age=self.SESSION_TTL,
        )

    def is_direct_request(self, request: Request, *, require_origin: bool = False) -> bool:
        """直连管理监听器的浏览器请求，拒绝转发及含歧义的重复头。"""
        if request.client is None or request.client.host != "127.0.0.1":
            return False
        headers = request.headers
        if any(k.lower() == "forwarded" or k.lower().startswith("x-forwarded-") for k in headers):
            return False
        authority = _http_authority("127.0.0.1", self.admin_port)
        if headers.getlist("host") != [authority]:
            return False
        return not require_origin or (
            headers.getlist("origin") == [f"http://{authority}"]
            and headers.getlist("sec-fetch-site") == ["same-origin"]
        )
