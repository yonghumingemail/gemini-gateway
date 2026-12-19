"""Synthetic sender, recipient and handoff for the real Dot MCP event outbox."""
import base64
import json
from types import SimpleNamespace

from admin import mcp_events as events
from v3_state.oauth_repo import GRANT_ID_CLAIM, GRANT_REDIRECT_CLAIM, grant_redirect_digest

_PROJECT = "offline-example"
_KEY = "a" * 32
_ATTEMPT = "dot_" + "1" * 32
_CALLBACK = "https://hooks.chatgpt.com/fixture-only"
_SECRET = "whsec_" + base64.b64encode(b"x" * 32).decode()
_PARAMS = {"name": "dot.review.requested", "arguments": {}, "delivery": {
    "mode": "webhook", "url": _CALLBACK, "secret": _SECRET,
}}
_SENDER = "gemini-app"
_RECIPIENT = "test-app"
_URL = "https://chatgpt.com/callback"
_B_GRANT = "b" * 32
_A_REDIRECT = grant_redirect_digest("gemini", _SENDER, "https://oauth-redirect.googleusercontent.com/r/demo")
_B_REDIRECT = grant_redirect_digest("chatgpt", _RECIPIENT, _URL)
_CLAIMS = {GRANT_ID_CLAIM: _B_GRANT, GRANT_REDIRECT_CLAIM: _B_REDIRECT}


class FakeState:
    def __init__(self):
        self.meta = {}
        self.revoked = False

    def get_meta(self, key):
        return self.meta.get(key)

    def get_meta_json(self, key):
        return json.loads(self.meta.get(key, "null"))

    def set_meta_json(self, key, value):
        self.meta[key] = json.dumps(value)

    def list_oauth_grants(self, channel):
        if channel == "gemini":
            return [dict(grant_id=_KEY, client_id=_SENDER, grant_redirect_sha256=_A_REDIRECT)]
        if channel == "chatgpt" and not self.revoked:
            return [dict(grant_id=_B_GRANT, client_id=_RECIPIENT, grant_redirect_sha256=_B_REDIRECT)]
        return []


class FakeDot:
    """Only OAuth lookup and local task persistence are fake, not event dispatch."""

    def __init__(self):
        self.db = FakeState()
        self.ctx = SimpleNamespace(v3_runtime={"state_db": self.db, "dot_access": self})
        client = SimpleNamespace(client_id=_RECIPIENT, redirect_uris=[_URL])
        self.peer = {
            "config": SimpleNamespace(allowed_redirect_hosts={"chatgpt.com"}),
            "oauth_repo": SimpleNamespace(get_client={_RECIPIENT: client}.get),
        }
        self.allow = True
        self.tasks = {}
        self.failures = {}

    def _writes_on(self):
        return self.allow

    def _authorized(self, client_id, redirect):
        return (client_id, redirect) == (_SENDER, _A_REDIRECT)

    def resolve_project(self, project):
        return (project, "fixture") if project == _PROJECT else None

    def _event_task_matches(self, root, attempt, digest):
        return self.tasks.get((root, attempt)) == digest

    def record_event_delivery_failure(self, attempt, error_code, status_code):
        self.failures[attempt] = (error_code, status_code)

    async def register(self, sink, *, attempt_id=_ATTEMPT, project=_PROJECT, root="fixture",
                       grant_epoch="initial", grant_hash=_A_REDIRECT):
        entry = dict(attempt_id=attempt_id, project=project, root=root, grant_epoch=grant_epoch,
                     payload=json.dumps({"attempt_id": attempt_id}))

        async def prepare():
            self.tasks[root, attempt_id] = events._digest(entry["payload"])
            self.db.set_meta_json(events._DOT_RECORD + attempt_id, {
                "root_hash": events._digest(root), "grant_epoch": grant_epoch,
                "delivery": entry["delivery"], "event_request": entry["event_request"],
            })
            return True

        handoff = SimpleNamespace(entry=entry, grant_id=_KEY, expires_at=None, prepare=prepare)
        # DotAccess joins this durable operation even if the caller is cancelled.
        return await events._commit(sink.register_dot_request(handoff, _SENDER, grant_hash))
