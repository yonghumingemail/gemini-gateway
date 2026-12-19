"""Offline web-connection grants: synthetic OAuth codes, disposable SQLite and projects."""
import asyncio
from copy import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from mcp.server.auth.provider import AuthorizationCode
from mcp.shared.auth import OAuthClientInformationFull
from starlette.applications import Starlette
from starlette.testclient import TestClient

from admin import web_fs_access as web
from admin.projects_store import save_projects
from admin.router import build_admin_routes
from config import GatewayConfig, load_writable_projects, session_token
from v3_state.db import StateDB
from v3_state.oauth_repo import GRANT_ID_CLAIM, GRANT_REDIRECT_CLAIM, OAuthRepo


class TestWebFsAccess(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.data = self.home / "data"
        self.db = StateDB(data_dir=self.data)
        self.addCleanup(self.db.close)
        self.project_file = self.home / "projects.json"
        self.roots = {
            "main": self.home / "main", "A": self.home / "A",
            "B": self.home / "A" / "B", "C": self.home / "A" / "B" / "C",
            "AB": self.home / "AB",
        }
        for root in self.roots.values():
            root.mkdir(parents=True, exist_ok=True)
        self.register()
        self.config = GatewayConfig(
            public_base_url="http://127.0.0.1:8787", data_dir=self.data,
            project_root=self.roots["main"], login_password="fixture",
            allow_write=True, writable_projects=frozenset({"*"}),
        )
        self.repo = OAuthRepo(self.db)
        self.client = OAuthClientInformationFull(
            client_id="web", client_name="Fixture", token_endpoint_auth_method="none",
            redirect_uris=["https://oauth-redirect.googleusercontent.com/r/mock",
                           "https://oauth-redirect-test.googleusercontent.com/r/mock",
                           "https://chatgpt.com/mock"],
        )
        self.repo.save_client(self.client)
        self.policy = web.WebFsAccess("gemini", lambda: self.db, self.repo, self.config, self.project_file)
        self.actor = self.enterContext(patch.object(web, "get_access_token", return_value=None))

    def register(self):
        save_projects(self.project_file, {"projects": {k: str(v) for k, v in self.roots.items()}})

    def issue(self, repo=None, which=0):
        repo = repo or self.repo
        code = AuthorizationCode(
            code="single-use-fixture", scopes=["gateway"], expires_at=time.time() + 120,
            client_id="web", code_challenge="fixture", redirect_uri=self.client.redirect_uris[which],
            redirect_uri_provided_explicitly=True,
        )
        repo.save_auth_code(code)
        return repo.exchange_authorization_code(code.code, "web")

    def toggle(self, policy, name, persist=lambda *_: None):
        before = name in policy.config.writable_projects
        policy.toggle_channel_project(name, persist, expected=(before, not before, str(self.roots[name])))

    async def configure(self, actor, names, policy=None):
        policy = policy or self.policy
        self.actor.return_value = actor
        for name in sorted(set(names) ^ (policy.config.writable_projects - {"*"})):
            self.toggle(policy, name)
        snapshot = await policy.preview()
        self.assertTrue(snapshot["ok"], snapshot.get("error_code"))
        cid = actor.claims[GRANT_ID_CLAIM]
        self.assertIn(cid, {c["connection_id"] for c in snapshot["connections"]})
        grant = await policy.current(for_files=True)
        self.assertEqual(grant.connection_id, cid)
        return grant

    async def test_distinct_grants_same_client_callback_refresh_and_restart(self):
        a, refresh = self.issue()
        b, other = self.issue()
        self.assertEqual(a.claims[GRANT_REDIRECT_CLAIM], b.claims[GRANT_REDIRECT_CLAIM])
        self.assertNotEqual(a.claims[GRANT_ID_CLAIM], b.claims[GRANT_ID_CLAIM])
        self.assertIsNone(await self.policy.current())
        saved = await self.configure(a, ["A"])
        self.assertEqual(saved.roots, (self.roots["A"],))
        new_a = self.repo.exchange_refresh_token(refresh.token, "web")
        new_b = self.repo.exchange_refresh_token(other.token, "web")
        self.assertEqual(new_a.claims, a.claims)
        self.assertEqual(new_b.claims, b.claims)
        db2 = StateDB(data_dir=self.data)
        self.addCleanup(db2.close)
        repo2 = OAuthRepo(db2)
        policy = web.WebFsAccess("gemini", db2, repo2, self.config, self.project_file)
        for actor in (a, new_a):
            self.actor.return_value = repo2.load_access_token(actor.token)
            self.assertEqual(await policy.current(for_files=True), saved)
            self.assertTrue(await policy.can_write(saved, "A", self.roots["A"]))
        for actor in (b, new_b):
            self.actor.return_value = repo2.load_access_token(actor.token)
            other_grant = await policy.current(for_files=True)
            self.assertNotEqual(other_grant.connection_id, saved.connection_id)
            self.assertTrue(await policy.can_write(other_grant, "A", self.roots["A"]))
            self.assertFalse(await policy.can_write(saved, "A", self.roots["A"]))
        preview = await policy.preview()
        self.assertEqual(len(preview["connections"]), 2)
        exported = json.dumps(preview)
        for private in (a.token, refresh.token, str(self.client.redirect_uris[0]),
                        a.claims[GRANT_REDIRECT_CLAIM], "token_hash"):
            self.assertNotIn(private, exported)

    async def test_public_registration_is_not_a_connection_and_channel_is_explicit(self):
        self.assertEqual((await self.policy.preview())["connections"], [])
        a, _ = self.issue()
        self.issue(which=1)
        self.assertEqual(len((await self.policy.preview())["connections"]), 1)
        b_repo = OAuthRepo(self.db, channel_id="chatgpt")
        b_repo.save_client(self.client)
        b, _ = self.issue(repo=b_repo, which=2)
        bp = web.WebFsAccess("chatgpt", self.db, b_repo, copy(self.config), self.project_file)
        a_grant = await self.configure(a, ["A"])
        self.actor.return_value = b
        self.assertFalse(await bp.can_write(a_grant, "A", self.roots["A"]))
        b_grant = await self.configure(b, ["AB"], policy=bp)
        self.assertEqual(b_grant.channel, "chatgpt")
        self.assertTrue(await bp.can_write(b_grant, "AB", self.roots["AB"]))
        self.assertFalse(await bp.can_write(b_grant, "A", self.roots["A"]))
        self.actor.return_value = a
        self.assertEqual(await self.policy.current(for_files=True), a_grant)

    async def test_selected_subtree_includes_descendants_without_exclusions(self):
        actor, _ = self.issue()
        preview = await self.policy.preview()
        self.assertTrue(preview["legacy_wildcard"])
        self.assertTrue(all(not p["capabilities"]["write"] for p in preview["projects"]))
        self.assertEqual(preview["writable_projects"], [])
        self.assertNotIn("writable_projects", preview["connections"][0])
        grant = await self.configure(actor, ["A"])
        for name in ("A", "B", "C"):
            self.assertTrue(await self.policy.can_write(grant, name, self.roots[name]))
        self.assertFalse(await self.policy.can_write(grant, "AB", self.roots["AB"]))
        self.assertFalse(await self.policy.can_write(grant, "B", self.roots["B"], direct_only=True))
        self.assertTrue(await self.policy.can_write(grant, "A", self.roots["A"], direct_only=True))
        self.assertFalse(await self.policy.can_write(grant, "A", self.roots["AB"]))
        self.assertFalse(await self.policy.can_write(grant, "", self.roots["main"]))
        self.assertFalse(await self.policy.can_write(grant, "main", self.roots["A"]))
        self.config.project_root = self.roots["B"]
        self.assertTrue(await self.policy.can_write(grant, "", self.roots["B"]))
        self.config.project_root = self.roots["AB"]
        self.assertFalse(await self.policy.can_write(grant, "", self.roots["AB"]))
        self.config.allow_write = False
        self.assertFalse(await self.policy.can_write(grant, "A", self.roots["A"]))
        self.assertTrue(all(not row["capabilities"]["write"] for row in (await self.policy.preview())["projects"]))

    async def test_revoking_child_does_not_restore_wildcard_or_primary(self):
        actor, _ = self.issue()
        old = await self.configure(actor, ["B"])
        self.assertFalse(await self.policy.can_write(old, "A", self.roots["A"]))
        self.assertTrue(await self.policy.can_write(old, "C", self.roots["C"]))
        grant = await self.configure(actor, [])
        self.assertEqual(grant.roots, ())
        self.assertFalse(await self.policy.can_write(old, "B", self.roots["B"]))
        self.assertFalse(await self.policy.can_write(grant, "", self.roots["main"]))
        self.assertFalse(await self.policy.can_write(grant, "A", self.roots["A"]))
        self.assertEqual(self.config.writable_projects, frozenset({"*"}))

    async def test_confirmed_alias_cannot_follow_new_root_or_stale_preview(self):
        actor, _ = self.issue()
        old = await self.configure(actor, ["A"])
        original = self.roots["A"]
        pins = self.db.get_meta_json(self.policy._proof_key())["pins"]
        self.assertEqual(pins["A"], hashlib.sha256(str(original.resolve(strict=True)).encode()).hexdigest())
        self.roots["A"] = self.roots["AB"]
        self.register()
        current = await self.policy.current(for_files=True)
        self.assertFalse(await self.policy.can_write(old, "A", self.roots["A"]))
        self.assertFalse(await self.policy.can_write(current, "A", self.roots["A"]))
        self.assertEqual((await self.policy.preview())["stale_projects"], ["A"])
        with self.assertRaises(web.ProjectWriteConflict):
            self.policy.toggle_channel_project("A", self.fail_persist, expected=(True, False, str(original)))
        self.assertIn("A", self.config.writable_projects)
        self.assertEqual(self.db.get_meta_json(self.policy._proof_key())["pins"], pins)
        self.assertFalse(await self.policy.can_write(current, "A", original))

    async def test_competing_channel_updates_apply_only_once(self):
        args = (False, True, str(self.roots["A"]))
        persisted = []

        def enable():
            try:
                self.policy.toggle_channel_project("A", lambda _, names: persisted.append(names), expected=args)
            except web.ProjectWriteConflict:
                return False
            return True

        outcomes = await asyncio.gather(*(asyncio.to_thread(enable) for _ in range(2)))
        self.assertCountEqual(outcomes, [False, True])
        self.assertEqual(persisted, [frozenset({"*", "A"})])

    async def test_callback_change_and_revocation_cannot_fall_back_to_legacy(self):
        actor, _ = self.issue()
        self.legacy(actor, ["A"])
        old = await self.configure(actor, ["A"])
        original = self.client.redirect_uris.pop(0)
        self.repo.save_client(self.client)
        denied = await self.policy.current(for_files=True)
        self.assertIsNotNone(denied)
        self.assertFalse(web.connection_valid(denied))
        self.assertFalse(await self.policy.can_write(old, "A", self.roots["A"]))
        self.client.redirect_uris.insert(0, original)
        self.repo.save_client(self.client)
        self.repo.revoke_client_tokens("web")
        self.assertEqual((await self.policy.preview())["connections"], [])
        self.assertFalse(web.connection_valid(await self.policy.current(for_files=True)))
        self.assertFalse(await self.policy.can_write(old, "A", self.roots["A"]))
        replacement, _ = self.issue()
        self.actor.return_value = replacement
        self.assertNotEqual((await self.policy.current(for_files=True)).connection_id, old.connection_id)

    async def test_corrupt_record_does_not_block_other_connections_or_restore_legacy(self):
        bad, _ = self.issue()
        good, _ = self.issue()
        self.legacy(bad, ["A"])
        old_bad = await self.configure(bad, ["A"])
        old_good = await self.configure(good, ["A"])
        before = {c["connection_id"]: c for c in (await self.policy.preview())["connections"]}
        bad_row = before[old_bad.connection_id]
        good_row = before[old_good.connection_id]
        key = self.policy._key(old_bad.connection_id)
        stored = self.db.get_meta_json(key)
        self.actor.return_value = bad
        for raw in ("{", "null", "{}", json.dumps({**stored, "revision": None}),
                    json.dumps({**stored, "client": "wrong-client"}),
                    json.dumps({**stored, "redirect": "wrong-redirect"}),
                    json.dumps({**stored, "projects": {"A": []}})):
            with self.subTest(kind=raw[:1]):
                self.db.set_meta(key, raw)
                denied = await self.policy.current(for_files=True)
                self.assertIsNotNone(denied)
                self.assertFalse(web.connection_valid(denied))
                self.assertFalse(await self.policy.can_write(old_bad, "A", self.roots["A"]))
                snap = await self.policy.preview()
                self.assertTrue(snap["ok"], snap.get("error_code"))
                self.assertEqual(snap["connections"], [good_row])
                self.assertEqual(snap["invalid_connections"], [
                    {k: bad_row[k] for k in ("connection_id", "client_id", "client_name", "origin", "issued_at")}
                ])
                self.assertEqual(self.db.get_meta(key), raw)
        self.actor.return_value = good
        self.assertEqual(await self.policy.current(for_files=True), old_good)
        self.assertTrue(await self.policy.can_write(old_good, "A", self.roots["A"]))
        self.assertFalse(await self.policy.can_write(old_good, "AB", self.roots["AB"]))
        self.assertEqual(self.db.get_meta(key), raw)

    async def test_database_read_failures_are_not_per_connection_corruption(self):
        actor, _ = self.issue()
        old = await self.configure(actor, ["A"])
        for error in (ValueError, sqlite3.OperationalError):
            with self.subTest(error=error), patch.object(self.db, "get_meta", side_effect=error("private")):
                denied = await self.policy.current(for_files=True)
                self.assertIsNotNone(denied)
                self.assertFalse(web.connection_valid(denied))
                self.assertFalse(await self.policy.can_write(old, "A", self.roots["A"]))
                for result in (await self.policy.preview(), await self.policy.migrate("x")):
                    self.assertEqual(result["error_code"], "WEB_FS_UNAVAILABLE")
                    self.assertNotIn("private", json.dumps(result))
        self.assertEqual(await self.policy.current(for_files=True), old)

    def legacy(self, actor, names, *, enabled=None):
        cid = actor.claims[GRANT_ID_CLAIM]
        row = {
            "client": actor.client_id, "redirect": actor.claims[GRANT_REDIRECT_CLAIM],
            "read_all": True, "revision": "b" * 32,
            "projects": {name: str(self.roots[name]) for name in names},
        }
        if enabled is not None:
            row["write_enabled"] = enabled
        self.db.set_meta_json(self.policy._key(cid), row)
        return cid

    async def test_shared_channel_has_one_list_without_per_connection_writes(self):
        a, _ = self.issue()
        b, _ = self.issue()
        self.config.writable_projects = frozenset({"*", "A"})
        first = await self.configure(a, ["A"])
        second = await self.configure(b, ["A"])
        self.assertNotEqual(first.connection_id, second.connection_id)
        self.assertEqual(first.roots, second.roots)
        snap = await self.policy.preview()
        self.assertFalse(snap["migration_required"])
        self.assertEqual(snap["writable_projects"], ["A"])
        self.assertCountEqual(snap["inherited_projects"], ["B", "C"])
        for actor in (a, b):
            self.actor.return_value = actor
            grant = await self.policy.current(for_files=True)
            self.assertTrue(await self.policy.can_write(grant, "C", self.roots["C"]))
            self.assertFalse(await self.policy.can_write(grant, "AB", self.roots["AB"]))
            self.assertFalse(await self.policy.can_write(grant, "", self.roots["main"]))
            self.assertIsNone(self.db.get_meta(self.policy._key(grant.connection_id)))
        self.toggle(self.policy, "A")
        self.toggle(self.policy, "AB")
        for actor in (a, b):
            self.actor.return_value = actor
            grant = await self.policy.current(for_files=True)
            self.assertFalse(await self.policy.can_write(grant, "A", self.roots["A"]))
            self.assertTrue(await self.policy.can_write(grant, "AB", self.roots["AB"]))

    async def test_obsolete_read_field_is_ignored_then_removed_without_widening_legacy_writes(self):
        actor, _ = self.issue()
        cid = self.legacy(actor, ["B"])
        self.actor.return_value = actor
        key = self.policy._key(cid)
        record = self.db.get_meta_json(key)
        self.db.set_meta_json(key, {**record, "read_all": "obsolete"})
        self.config.writable_projects = frozenset({"A"})
        before = await self.policy.preview()
        self.assertTrue(before["ok"])
        self.assertNotIn("read_all", json.dumps(before))
        grant = await self.policy.current(for_files=True)
        self.assertEqual(grant.roots, (self.roots["B"],))
        self.assertEqual(self.db.get_meta_json(key)["read_all"], "obsolete")
        self.toggle(self.policy, "AB")
        fresh = self.db.get_meta_json(key)
        self.assertNotIn("read_all", fresh)
        self.assertEqual(fresh["projects"], record["projects"])
        self.assertEqual((await self.policy.current(for_files=True)).roots, (self.roots["B"],))

    async def test_channel_migration_is_explicit_atomic_and_does_not_union_old_lists(self):
        a, _ = self.issue()
        b, _ = self.issue()
        first = self.legacy(a, ["B", "AB"])
        second = self.legacy(b, ["AB"], enabled=False)
        self.config.writable_projects = frozenset({"*", "A"})
        snap = await self.policy.preview()
        self.assertTrue(snap["migration_required"])
        self.assertIsNone(self.db.get_meta(self.policy._proof_key()))
        changes = {c["connection_id"]: c for c in snap["migration_changes"]}
        self.assertEqual(changes[first]["added_projects"], ["A"])
        self.assertEqual(changes[first]["removed_projects"], ["AB"])
        self.assertEqual(changes[second]["added_projects"], ["A", "B", "C"])
        self.actor.return_value = a
        old = await self.policy.current(for_files=True)
        for name in ("A", "AB", "main"):
            self.assertFalse(await self.policy.can_write(old, name, self.roots[name]))
        self.assertTrue(await self.policy.can_write(old, "C", self.roots["C"]))
        self.actor.return_value = b
        self.assertEqual((await self.policy.current(for_files=True)).roots, ())
        # A concurrent owner changed the old connection scope before confirmation.
        key = self.policy._key(second)
        self.db.set_meta_json(key, {**self.db.get_meta_json(key), "revision": "c" * 32, "write_enabled": True})
        after = await self.policy.preview()
        self.assertNotEqual(after["migration_revision"], snap["migration_revision"])
        self.assertEqual((await self.policy.current(for_files=True)).roots, ())
        stale = await self.policy.migrate(snap["migration_revision"])
        self.assertEqual(stale["error_code"], "WEB_FS_STALE")
        self.assertFalse(self.db.get_meta_json(self.policy._proof_key())["migrated"])
        with patch.object(self.db, "set_meta_json", side_effect=sqlite3.OperationalError("offline")):
            self.assertFalse((await self.policy.migrate(after["migration_revision"]))["ok"])
        self.assertEqual((await self.policy.current(for_files=True)).roots, ())
        results = await asyncio.gather(*(self.policy.migrate(after["migration_revision"]) for _ in range(2)))
        self.assertEqual(sum(r["ok"] for r in results), 1)
        migrated = next(r for r in results if r["ok"])
        self.assertFalse(migrated["migration_required"])
        self.assertEqual(migrated["migration_changes"], [])
        self.assertEqual(self.config.writable_projects, frozenset({"*", "A"}))
        for actor in (a, b):
            self.actor.return_value = actor
            current = await self.policy.current(for_files=True)
            self.assertEqual(current.connection_id, actor.claims[GRANT_ID_CLAIM])
            self.assertTrue(await self.policy.can_write(current, "A", self.roots["A"]))
            self.assertFalse(await self.policy.can_write(current, "AB", self.roots["AB"]))

    async def test_subtree_intersection_and_migration_revision_include_physical_roots(self):
        actor, _ = self.issue()
        self.legacy(actor, ["A"])
        self.actor.return_value = actor
        self.config.writable_projects = frozenset({"B"})
        snap = await self.policy.preview()
        old = await self.policy.current(for_files=True)
        self.assertFalse(await self.policy.can_write(old, "A", self.roots["A"]))
        self.assertTrue(await self.policy.can_write(old, "C", self.roots["C"]))
        self.roots["B"] = self.roots["AB"]
        self.register()
        result = await self.policy.migrate(snap["migration_revision"])
        self.assertEqual(result["error_code"], "WEB_FS_STALE")
        self.assertEqual((await self.policy.current(for_files=True)).roots, ())

    async def test_admin_project_cas_two_removals_cannot_reauthorize_a_changed_root(self):
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        routes = build_admin_routes(self.config, self.project_file, v3_runtime={"web_fs_access": self.policy})
        base = "http://127.0.0.1:8787"
        client = self.enterContext(TestClient(Starlette(routes=routes), base_url=base,
                                              client=("127.0.0.1", 54001),
                                              headers={"Origin": base, "X-Gateway-CSRF": "1"}))
        client.cookies.set(self.config.session_cookie, session_token(self.config.login_password))
        legacy = {"op": "toggle_project_write", "channel": "gemini", "name": "A"}

        def post(body):
            return client.post("/admin/api/action", json=body)

        settings = self.data / "settings.json"
        settings.write_text(json.dumps({"read_all": True, "fixture": "kept"}), encoding="utf-8")
        root = str(self.roots["A"])
        # 对外提供的 CAS 根必须和实际授权时完全一致。
        manifest = json.loads(self.project_file.read_text(encoding="utf-8"))
        manifest["projects"]["A"] = self.roots["A"].as_posix() + "/."
        self.project_file.write_text(json.dumps(manifest), encoding="utf-8")
        snap = client.get("/admin/live_state").json()
        self.assertEqual(snap["project_paths"]["A"], root)
        enable = {**legacy, "expected_enabled": False, "enabled": True, "expected_root": root}
        self.assertEqual(post(legacy).status_code, 400)
        self.assertEqual(post(enable).status_code, 200)
        persisted = json.loads(settings.read_text(encoding="utf-8"))
        self.assertNotIn("read_all", persisted)
        self.assertEqual(persisted["fixture"], "kept")
        self.assertIn("A", self.config.writable_projects)
        self.assertEqual(post({**enable, "enabled": False, "expected_enabled": True}).status_code, 200)
        self.assertNotIn("A", self.config.writable_projects)
        actor, _ = self.issue()
        self.actor.return_value = actor
        self.assertEqual(post(legacy).status_code, 400)
        self.assertEqual(post({**legacy, "enabled": True}).status_code, 400)
        self.assertEqual(post(enable).status_code, 200)
        self.assertEqual(post(enable).status_code, 409)
        self.roots["A"] = self.roots["AB"]
        self.register()
        snap = await self.policy.preview()
        self.assertTrue(snap["project_write_cas"])
        self.assertEqual(snap["stale_projects"], ["A"])
        remove = {**legacy, "expected_enabled": True, "enabled": False, "expected_root": str(self.roots["A"])}
        replies = await asyncio.gather(*(asyncio.to_thread(post, remove) for _ in range(2)))
        self.assertCountEqual([r.status_code for r in replies], [200, 409])
        self.assertEqual(next(r for r in replies if r.status_code == 409).json()["code"], "WEB_FS_STALE")
        self.assertEqual(post(enable).status_code, 409)
        self.assertEqual(post(legacy).status_code, 400)
        self.assertNotIn("A", self.config.writable_projects)
        self.assertNotIn("A", load_writable_projects(self.data))
        grant = await self.policy.current(for_files=True)
        self.assertFalse(await self.policy.can_write(grant, "A", self.roots["AB"]))
        self.assertEqual(post({**enable, "expected_root": str(self.roots["AB"])}).status_code, 200)
        self.assertEqual(post(legacy).status_code, 400)
        self.assertEqual(post(remove).status_code, 200)
        self.assertEqual(post(legacy).status_code, 400)
        self.assertNotIn("A", self.config.writable_projects)

    async def test_switch_rollback_preserves_channel_membership_and_never_grants_via_pins(self):
        actor, _ = self.issue()
        await self.configure(actor, [])
        with self.assertRaises(OSError):
            self.toggle(self.policy, "A", lambda *_: self.fail_persist())
        self.assertEqual(self.config.writable_projects, frozenset({"*"}))
        self.assertEqual((await self.policy.current(for_files=True)).roots, ())
        self.assertEqual((await self.policy.preview())["writable_projects"], [])

    @staticmethod
    def fail_persist():
        raise OSError("Synthetic save failure")

    async def test_preexisting_explicit_roots_are_pinned_at_first_write(self):
        actor, _ = self.issue()
        self.actor.return_value = actor
        self.config.writable_projects = frozenset({"A"})
        baseline = await self.policy.current(for_files=True)
        self.assertTrue(web.connection_valid(baseline))
        self.assertIsNone(self.db.get_meta(self.policy._proof_key()))
        original = self.roots["A"]
        self.roots["A"] = self.roots["AB"]
        self.register()
        self.assertEqual((await self.policy.current(for_files=True)).roots, ())
        self.roots["A"] = original
        self.register()
        self.assertTrue(await self.policy.can_write(baseline, "C", self.roots["C"]))
        self.assertFalse(self.db.get_meta_json(self.policy._proof_key())["migrated"])
        self.assertIsNone(self.db.get_meta(self.policy._key(baseline.connection_id)))
        self.roots["A"] = self.roots["AB"]
        self.register()
        restarted = web.WebFsAccess("gemini", self.db, self.repo, self.config, self.project_file)
        self.assertEqual((await restarted.current(for_files=True)).roots, ())
        self.actor.return_value = self.issue(which=1)[0]
        self.assertIsNone(await restarted.current(for_files=True))

    async def test_existing_grant_without_lineage_keeps_project_access_only(self):
        actor, refresh = self.issue()
        path = self.db.db_path
        self.db.close()
        with sqlite3.connect(path) as conn:
            conn.execute("ALTER TABLE oauth_tokens DROP COLUMN grant_id")
        conn.close()
        self.db = StateDB(data_dir=self.data)
        self.addCleanup(self.db.close)
        self.repo = OAuthRepo(self.db)
        policy = web.WebFsAccess("gemini", self.db, self.repo, self.config, self.project_file)
        for token in (self.repo.load_access_token(actor.token), self.repo.exchange_refresh_token(refresh.token, "web")):
            self.actor.return_value = token
            self.assertIn(GRANT_REDIRECT_CLAIM, token.claims)
            self.assertNotIn(GRANT_ID_CLAIM, token.claims)
            self.assertIsNone(await policy.current())
            self.assertIsNone(await policy.current(for_files=True))
        snap = await policy.preview()
        self.assertEqual((snap["legacy_clients"], snap["connections"]), (1, []))
        renewed, _ = self.issue()
        grant = await self.configure(renewed, [], policy=policy)
        self.assertTrue(web.connection_valid(grant))
        self.assertEqual(grant.roots, ())
