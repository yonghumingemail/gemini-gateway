"""OAuth binding and pinned, channel-scoped writes for registered projects.

Until owner migration, previous connection write lists remain strict upper bounds.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.auth.middleware.auth_context import get_access_token

from admin.projects_store import (
    invalid_name_reason, load_projects, lookup_project_entry, project_write_target_enabled,
    resolve_project_root_path,
)
from v3_state.oauth_repo import GRANT_ID_CLAIM, GRANT_REDIRECT_CLAIM, grant_redirect_digest

_WEB_HOSTS = {
    "gemini": {"oauth-redirect.googleusercontent.com", "gemini.google.com"},
    "chatgpt": {"chatgpt.com"},
}
_ID = re.compile(r"[0-9a-f]{32}")
_LEGACY_FLAG = "read_all"
_ERRORS = {
    "WEB_FS_STALE": "连接、项目或授权已变化，请刷新预览后再确认。",
    "WEB_FS_UNAVAILABLE": "暂时无法核验连接及权限。",
}


def _error(code):
    return {"ok": False, "error_code": code, "error": _ERRORS[code]}


def _real(path):
    if not path:
        return None
    try:
        root = Path(path).resolve(strict=True)
        return root if root.is_dir() else None
    except (OSError, RuntimeError, TypeError, ValueError):
        return None


class ProjectWriteConflict(ValueError):
    """The channel state or physical root no longer matches the owner's choice."""


class _InvalidGrant(ValueError):
    """A single stored web policy is unreadable or belongs to another binding."""


@dataclass(frozen=True, slots=True)
class WebFsGrant:
    channel: str
    connection_id: str
    revision: str
    roots: tuple[Path, ...]

    def allows_root(self, target_root):
        """A selected project includes its entire subtree, including nested projects."""
        target = _real(target_root)
        return target is not None and any(target.is_relative_to(root) for root in self.roots)


def connection_valid(grant):
    """None keeps the existing unscoped path; an invalid binding never falls back to it."""
    return grant is None or (isinstance(grant, WebFsGrant) and bool(grant.connection_id))


def execution_blocked(grant):
    # Compatibility for the separately maintained admin/mcp_events.py consumer.
    return not connection_valid(grant)


_DENIED = WebFsGrant("", "", "", ())


def clean_legacy_settings(data_dir):
    """Use the normal settings lock and atomic writer; never create or repair a file here."""
    from config import _SETTINGS_LOCK, _atomic_write_text

    path = Path(data_dir) / "settings.json"
    try:
        with _SETTINGS_LOCK:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and _LEGACY_FLAG in data:
                del data[_LEGACY_FLAG]
                _atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    except (OSError, ValueError, RecursionError):
        # An obsolete, ignored field must not prevent an owner from revoking a grant.
        return


class WebFsAccess:
    def __init__(self, channel_id, state_db, oauth_repo, config, projects_file):
        self.channel = channel_id
        self._db = state_db
        self.repo = oauth_repo
        self.config = config
        self.projects_file = projects_file
        self._save_lock = threading.RLock()
        self._initial_pins = None

    @property
    def db(self):
        return self._db() if callable(self._db) else self._db

    def _key(self, connection_id):
        return f"web_fs.grant.v1:{self.channel}:{connection_id}"

    def _entries(self):
        return load_projects(self.projects_file)["projects"] if self.projects_file else {}

    def _callback(self, client, digest):
        if not client or not digest or getattr(self.repo, "channel_id", None) != self.channel:
            return None
        for uri in client.redirect_uris or ():
            if grant_redirect_digest(self.channel, client.client_id, uri) == digest:
                return urlsplit(str(uri))
        return None

    def _origin(self, callback):
        if (callback and callback.scheme == "https"
                and callback.netloc in _WEB_HOSTS.get(self.channel, ())
                and callback.netloc in self.config.allowed_redirect_hosts):
            return callback.netloc
        return None

    def _record(self, cid, client_id, digest):
        raw = self.db.get_meta(self._key(cid))
        if raw is None:
            return None
        # A malformed record is never an unconfigured/legacy connection.
        try:
            rec = json.loads(raw)
            valid = (rec["client"] == client_id and rec["redirect"] == digest
                     and _ID.fullmatch(rec["revision"]))
            if "mode" in rec:
                valid = (valid and rec["mode"] == "channel"
                         and "projects" not in rec and "write_enabled" not in rec)
            else:
                valid = (valid and type(rec.get("write_enabled", False)) is bool
                         and isinstance(rec["projects"], dict)
                         and all(isinstance(p, str) for p in rec["projects"].values()))
        except (ValueError, TypeError, KeyError, RecursionError):
            raise _InvalidGrant from None
        if not valid:
            raise _InvalidGrant
        rec.pop(_LEGACY_FLAG, None)
        return rec

    def _proof_key(self):
        return f"web_fs.channel.v1:{self.channel}"

    def _proof(self):
        raw = self.db.get_meta(self._proof_key())
        if raw is None:
            return None
        state = json.loads(raw)
        if (type(state["migrated"]) is not bool or not isinstance(state["pins"], dict)
                or not all(isinstance(v, str) for v in state["pins"].values())):
            raise ValueError("Invalid web project bindings")
        state.pop(_LEGACY_FLAG, None)
        return state

    @staticmethod
    def _pin(root):
        return hashlib.sha256(str(root).encode()).hexdigest()

    def _roots(self, names=None):
        roots = {}
        for name, path in self._entries().items():
            if names is not None and name not in names:
                continue
            if name == "*" or invalid_name_reason(name):
                continue
            root, _ = resolve_project_root_path(path, config=self.config)
            if root is not None:
                roots[name] = root
        return roots

    def _baseline(self, roots=None):
        # Existing channel settings contain explicit aliases but no root proof.
        # Freeze the first snapshot without writing during a read-only call.
        with self._save_lock:
            if self._initial_pins is None:
                names = self.config.writable_projects - {"*"}
                if roots is None:
                    roots = self._roots(names) if names else {}
                self._initial_pins = {n: self._pin(root) for n, root in roots.items() if n in names}
            return {"migrated": False, "pins": dict(self._initial_pins)}

    def _shared(self, roots, state):
        state = state or self._baseline(roots)
        # Only explicit channel members can grant writes. Pins merely veto
        # remapped aliases; they are never a second source of permissions.
        return {name: root for name, root in roots.items()
                if name in self.config.writable_projects
                and state["pins"].get(name) == self._pin(root)}

    @staticmethod
    def _previous(rec, roots):
        if not rec.get("write_enabled", True):
            return {}
        return {name: roots[name] for name, saved in rec["projects"].items()
                if name in roots and roots[name] == Path(saved)}

    def _write_roots(self, rec):
        state = self._proof()
        if state is None and "mode" in rec:
            raise ValueError("Missing channel project bindings")
        pending = "projects" in rec and not (state and state["migrated"])
        names = self.config.writable_projects - {"*"}
        if not names:
            return ()
        roots = self._roots(names.union(rec["projects"]) if pending else names)
        shared = self._shared(roots, state)
        if not pending:
            return tuple(shared.values())
        # Before owner confirmation allow the intersection of physical
        # subtrees, not just equal aliases. No edit can expand the old scope.
        old = self._previous(rec, roots)
        return tuple(dict.fromkeys(
            a if a.is_relative_to(b) else b
            for a in shared.values() for b in old.values()
            if a.is_relative_to(b) or b.is_relative_to(a)
        ))

    def _current(self, actor, *, for_files=False):
        if actor is None:
            return None
        claims = getattr(actor, "claims", None) or {}
        cid = claims.get(GRANT_ID_CLAIM)
        if GRANT_ID_CLAIM not in claims:
            return None
        if not isinstance(cid, str) or not _ID.fullmatch(cid):
            return _DENIED
        digest = claims.get(GRANT_REDIRECT_CLAIM)
        # The SDK verified the request. Re-check the live cache on scoped calls
        # so revocation also takes effect during an in-flight operation.
        live = self.repo.load_access_token(actor.token)
        if (not live or live.client_id != actor.client_id or live.claims != claims
                or "gateway" not in (actor.scopes or ()) or "gateway" not in (live.scopes or ())):
            return _DENIED
        return self.bound_grant(cid, actor.client_id, digest, for_files=for_files)

    def bound_grant(self, cid, client_id, digest, *, for_files=False):
        """Resolve a verified grant for a live tool call or an asynchronous event."""
        if not isinstance(cid, str) or not _ID.fullmatch(cid):
            return _DENIED
        rec = self._record(cid, client_id, digest)
        callback = self._callback(self.repo.get_client(client_id), digest)
        if callback is None:
            return _DENIED
        if not self._origin(callback):
            # Only a still-registered, distinct non-web client can use the legacy path.
            return _DENIED if rec or callback.netloc in _WEB_HOSTS.get(self.channel, ()) else None
        if rec is None and not for_files:
            return None
        rec = rec or {}
        return WebFsGrant(self.channel, cid, rec.get("revision", ""), self._write_roots(rec))

    async def current(self, *, for_files=False):
        try:
            actor = get_access_token()
            if actor is None or GRANT_ID_CLAIM not in (getattr(actor, "claims", None) or {}):
                return None
            return await asyncio.to_thread(self._current, actor, for_files=for_files)
        except Exception:
            return _DENIED

    def _can_write(self, actor, grant, project, target_root, *, direct_only=False):
        if not grant or not self.config.allow_write or not grant.roots:
            return False
        name = (project or "").strip()
        if name:
            if name == "*" or invalid_name_reason(name):
                return False
            canonical, registered, err = lookup_project_entry(name, self._entries(), config=self.config)
        else:
            canonical = None
            registered, err = resolve_project_root_path(str(self.config.project_root or ""), config=self.config)
        target, _ = resolve_project_root_path(str(target_root or ""), config=self.config)
        if err or target is None or target != registered or not grant.allows_root(target):
            return False
        with self._save_lock:
            if not self.config.allow_write or grant != self._current(actor, for_files=True):
                return False
            if direct_only:
                # A parent can authorize files in a nested project, not its
                # verification commands.
                if not connection_valid(grant):
                    return False
                direct = self._shared(self._roots(self.config.writable_projects - {"*"}), self._proof())
                directly_granted = (direct.get(canonical) == target if canonical is not None
                                    else target in direct.values())
                if not directly_granted:
                    return False
            if self._proof() is None:
                # Atomically persist only the original explicit roots, never a migration.
                self.db.claim_meta_once(self._proof_key(), json.dumps(self._baseline()))
                if grant != self._current(actor, for_files=True):
                    return False
            return bool(self.config.allow_write)

    async def can_write(self, grant, project, target_root, *, direct_only=False):
        """Re-check the exact connection, root, policy version and channel master switch."""
        try:
            return await asyncio.to_thread(self._can_write, get_access_token(), grant, project,
                                           target_root, direct_only=direct_only)
        except Exception:
            return False

    def _capabilities(self, name, root, shared, legacy_limits):
        """Display live channel gates only; never use this snapshot to authorize a call."""
        from verify_runner import get_project_profiles

        config = self.config
        readable = root is not None
        writable = (readable and config.allow_write
                    and any(root.is_relative_to(parent) for parent in shared.values())
                    and all(any(root.is_relative_to(old_root) for old_root in limit)
                            for limit in legacy_limits))
        command = (readable and config.is_exec_armed()
                   and project_write_target_enabled(config, name, root))
        dispatch = command and config.allow_write and config.enable_dispatch and bool(config.agent_presets)
        if dispatch and not config.allow_self_dispatch:
            from agent_dispatch import is_gateway_root_overlap

            dispatch = not is_gateway_root_overlap(root)
        return {
            "read": readable, "write": bool(writable), "git": readable, "command": bool(command),
            "verify": readable and bool(get_project_profiles(config.data_dir, root)),
            "dispatch": bool(dispatch),
        }

    def _preview(self):
        db = self.db
        current, _ = resolve_project_root_path(str(self.config.project_root or ""), config=self.config)
        roots = self._roots()
        state = self._proof()
        shared = self._shared(roots, state)
        projects = [{
            "name": name, "root": str(root), "is_current": root == current,
            "legacy_writable": bool(self.config.allow_write and
                                    project_write_target_enabled(self.config, name, root)),
        } for name, root in roots.items()]
        inherited = [name for name, path in roots.items()
                     if any(name != parent and path.is_relative_to(root)
                            for parent, root in shared.items())]
        result = {
            "ok": True, "channel": self.channel, "allow_write": bool(self.config.allow_write),
            "project_write_cas": True,
            "legacy_wildcard": "*" in self.config.writable_projects,
            "current_root": str(current or ""), "current_registered": any(p["is_current"] for p in projects),
            "projects": projects, "writable_projects": list(shared), "inherited_projects": inherited,
            "stale_projects": sorted(self.config.writable_projects - {"*"} - shared.keys()),
        }
        legacy = set()
        connections = []
        invalid = []
        changes = []
        legacy_limits = []
        for row in db.list_oauth_grants(self.channel):
            client_id, cid = row["client_id"], row["grant_id"]
            if not cid or not row["grant_redirect_sha256"]:
                legacy.add(client_id)
                continue
            digest = row["grant_redirect_sha256"]
            client = self.repo.get_client(client_id)
            origin = self._origin(self._callback(client, digest))
            if not origin or not _ID.fullmatch(cid):
                continue
            identity = {
                "connection_id": cid, "client_id": client_id, "client_name": client.client_name or "",
                "origin": origin, "issued_at": row["issued_at"],
            }
            try:
                rec = self._record(cid, client_id, digest)
            except _InvalidGrant:
                invalid.append(identity)
                continue
            if rec and "mode" in rec and state is None:
                raise ValueError("Missing channel project bindings")
            if rec and "projects" in rec and not (state and state["migrated"]):
                old = self._previous(rec, roots)
                legacy_limits.append(tuple(old.values()))
                before = {n for n, path in roots.items()
                          if any(path.is_relative_to(parent) for parent in old.values())}
                after = set(shared).union(inherited)
                changes.append({
                    "connection_id": cid,
                    "added_projects": sorted(after - before), "removed_projects": sorted(before - after),
                    "stale_projects": sorted(n for n, path in rec["projects"].items()
                                             if n not in roots or roots[n] != Path(path)),
                })
            version = hashlib.sha256(json.dumps(
                [result, client_id, cid, digest, rec], sort_keys=True
            ).encode()).hexdigest()
            connections.append({**identity, "configured": rec is not None, "revision": version})
        # A channel-wide write indicator must also respect still-active older bindings.
        result["capabilities"] = self._capabilities("", current, shared, legacy_limits)
        for project in projects:
            name = project["name"]
            project["capabilities"] = self._capabilities(name, roots[name], shared, legacy_limits)
        result.update(connections=connections, invalid_connections=invalid, legacy_clients=len(legacy),
                      migration_changes=changes, migration_required=bool(changes))
        state = state or self._baseline(roots)
        result["migration_revision"] = (hashlib.sha256(json.dumps(
            [result, state], sort_keys=True
        ).encode()).hexdigest() if changes else "")
        return result, state

    async def preview(self):
        """Local management only. Never return tokens, token hashes or callback URLs."""
        try:
            result, _ = await asyncio.to_thread(self._preview)
            return result
        except Exception:
            return _error("WEB_FS_UNAVAILABLE")

    def clean_legacy_fields(self):
        """On owner saves, discard only the obsolete flag, including for dormant grants."""
        clean_legacy_settings(self.config.data_dir)

        def clean(conn):
            prefix = self._key("")
            # Single-writer transaction, no round-trip replacement of a newer binding.
            conn.execute("""
                UPDATE schema_meta SET value = json_remove(value, ?)
                WHERE (key = ? OR substr(key, 1, ?) = ?)
                  AND CASE WHEN json_valid(value) THEN json_type(value, ?) IS NOT NULL ELSE 0 END
            """, ("$." + _LEGACY_FLAG, self._proof_key(), len(prefix), prefix, "$." + _LEGACY_FLAG))

        try:
            db = self.db
            if db is not None:
                db._write(clean)
        except Exception:
            logging.getLogger("gateway.admin").warning("旧版项目权限字段清理暂未完成")

    def _migrate(self, revision):
        with self._save_lock:
            snap, state = self._preview()
            if not snap["migration_required"] or revision != snap["migration_revision"]:
                return _error("WEB_FS_STALE")
            # One atomic switch, no per-connection writes or union of old lists.
            self.db.set_meta_json(self._proof_key(), {**state, "migrated": True})
            self.clean_legacy_fields()
            return self._preview()[0]

    async def migrate(self, revision):
        try:
            return await asyncio.to_thread(self._migrate, revision)
        except Exception:
            return _error("WEB_FS_UNAVAILABLE")

    def toggle_channel_project(self, name, persist, *, expected=None):
        """Check the owner's exact change and root under the same lock as persistence."""
        config = self.config
        with self._save_lock, config._project_write_lock:
            before = name in config.writable_projects
            if expected is not None:
                was_enabled, desired, expected_root = expected
                root = self._roots({name}).get(name)
                if (was_enabled is not before or desired is before
                        or str(root or "") != expected_root or (desired and root is None)):
                    raise ProjectWriteConflict
            elif not before and self.db is not None:
                # Old pages/extensions can remove a grant, but cannot turn a
                # stale removal into an addition on a managed web channel.
                snap, _ = self._preview()
                if snap["connections"] or snap["invalid_connections"]:
                    raise ProjectWriteConflict
            if not before and self.db is not None:
                state = self._proof() or self._baseline()
                if expected is None:
                    root = self._roots({name}).get(name)
                if root is None:
                    raise ProjectWriteConflict
                state["pins"][name] = self._pin(root)
                self.db.set_meta_json(self._proof_key(), state)
            cur_projects = frozenset(config.writable_projects)
            next_projects = (cur_projects - {name}) if before else (cur_projects | {name})
            persist(config.data_dir, next_projects)
            config.writable_projects = next_projects
            self.clean_legacy_fields()
