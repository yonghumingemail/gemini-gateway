"""Real dual-channel FastMCP registrations with synthetic OAuth and temporary projects."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AuthorizationCode
from mcp.shared.auth import OAuthClientInformationFull

import server
from gateway_host import build_v3_host_app
from tests.helpers.gateway_test_env import _make_config
from v3_state.oauth_repo import GRANT_ID_CLAIM

UNKNOWN_PROJECT = "drive:Z"
SAMPLE = "def fixture_marker():\n    return 7\n"
FILES = {
    "list_files": {},
    "search_files": {"pattern": "fixture_marker"},
    "read_file": {"rel_path": "fixture.py"},
    "read_files": {"files": [{"path": "fixture.py"}]},
    "outline_file": {"rel_path": "fixture.py"},
}


class WebFsTools(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(Path, "home", return_value=home))
        self.a, self.b = _make_config(home), _make_config(home / "b")
        self.b.public_base_url += "/gpt"
        for cfg in (self.a, self.b):
            cfg.writable_projects = frozenset({"*"})
            cfg.enable_dispatch = cfg.exec_armed = True
        self.folder = home / "selected"
        self.child = self.folder / "sub"
        self.child.mkdir(parents=True)
        self.sibling = home / "selected-other"
        self.sibling.mkdir()
        for root in (self.a.project_root, self.folder, self.sibling):
            (root / "fixture.py").write_text(SAMPLE, encoding="utf8")
        self.projects = projects = home / "projects.json"
        projects.write_text(json.dumps({"projects": {
            "main": str(self.a.project_root), "allowed": str(self.folder), "nested": str(self.child),
            "sibling": str(self.sibling),
        }}), encoding="utf8")
        self.host = host = build_v3_host_app(self.a, self.b, projects_file=projects)
        self.addCleanup(host.state.close_v3_resources)
        self.addCleanup(server.flush_diag_logs)
        self.app, self.peer = host.state.app_a.state, host.state.app_b.state
        self.actor = self.issue(self.app, "first")
        self.other = self.issue(self.app, "second")
        self.remote = self.issue(self.peer, "first")

    @staticmethod
    def issue(app, label):
        origin = "oauth-redirect.googleusercontent.com" if app.channel_id == "gemini" else "chatgpt.com"
        client = OAuthClientInformationFull(client_id="fixture", token_endpoint_auth_method="none",
                                            redirect_uris=[f"https://{origin}/fixture"])
        repo = app.oauth_store
        repo.save_client(client)
        code = AuthorizationCode(code=label, scopes=["gateway"], expires_at=time.time() + 60,
                                 client_id=client.client_id, code_challenge="fixture",
                                 redirect_uri=client.redirect_uris[0], redirect_uri_provided_explicitly=True)
        repo.save_auth_code(code)
        return repo.exchange_authorization_code(label, client.client_id)[0]

    async def select(self, writes=()):
        policy = self.app.web_fs_access
        for name in sorted(set(writes) ^ (policy.config.writable_projects - {"*"})):
            before = name in policy.config.writable_projects
            policy.toggle_channel_project(name, lambda *_: None, expected=(before, not before, str(self.folder)))
        snap = await policy.preview()
        self.assertTrue(snap["ok"])
        self.assertEqual(set(snap["writable_projects"]), set(writes))

    async def call(self, name, *, actor=None, peer=False, **kwargs):
        app = self.peer if peer else self.app
        active = actor or (self.remote if peer else self.actor)
        reset = auth_context_var.set(AuthenticatedUser(active))
        try:
            result = await app.mcp.call_tool(name, kwargs)
            return result[1] if isinstance(result, tuple) else json.loads(result[0].text)
        finally:
            auth_context_var.reset(reset)

    async def test_both_channels_expose_project_tools_only(self):
        for app in (self.app, self.peer):
            tools = {t.name: t for t in await app.mcp.list_tools()}
            self.assertNotIn("list_local_drives", tools)
            self.assertNotIn("list_local_drives", app.mcp.instructions or "")
            for name in FILES:
                schema = tools[name].inputSchema["properties"]
                self.assertIn("project", schema)
                self.assertNotIn("local_drive", schema)
                self.assertNotIn("allow_subprocess", schema)

    async def test_unknown_project_never_falls_back_to_primary_on_either_channel(self):
        await self.select(writes=("allowed",))
        for peer in (False, True):
            for name, args in FILES.items():
                with self.subTest(peer=peer, tool=name):
                    result = await self.call(name, peer=peer, project=UNKNOWN_PROJECT, **args)
                    self.assertFalse(result["ok"])
                    self.assertIn(f"未知项目：{UNKNOWN_PROJECT!r}", result["error"])
                    self.assertIn("list_projects", result["error"])
                    self.assertNotIn("fixture_marker", json.dumps(result))
                    registered = await self.call(name, peer=peer, project="allowed", **args)
                    self.assertTrue(registered["ok"], registered)
                    self.assertIn("fixture" if name == "list_files" else "fixture_marker",
                                  json.dumps(registered))

    async def test_invalid_alias_in_edited_registry_is_not_a_project(self):
        entries = json.loads(self.projects.read_text(encoding="utf8"))
        entries["projects"][UNKNOWN_PROJECT] = str(self.sibling)
        self.projects.write_text(json.dumps(entries), encoding="utf8")
        result = await self.call("read_file", project=UNKNOWN_PROJECT, rel_path="fixture.py")
        self.assertFalse(result["ok"])
        self.assertIn("未知项目", result["error"])
        self.assertNotIn("fixture_marker", json.dumps(result))

    async def test_authorized_subtree_excludes_primary_wildcard_and_sibling(self):
        await self.select(writes=("allowed",))
        items = (await self.call("list_projects"))["projects"]
        self.assertEqual({p["name"] for p in items if p["writable"]}, {"allowed", "nested"})
        self.assertTrue((await self.call("read_file", rel_path="fixture.py"))["ok"])
        for name in ("", "main", "sibling", UNKNOWN_PROJECT):
            result = await self.call("write_file", rel_path="denied.txt", content="no", project=name)
            self.assertFalse(result["ok"])
        self.assertFalse((self.a.project_root / "denied.txt").exists())
        self.assertFalse((self.sibling / "denied.txt").exists())
        for project, rel in (("allowed", "sub/first.txt"), ("nested", "second.txt")):
            self.assertTrue((await self.call("write_file", project=project, rel_path=rel, content="ok"))["ok"])
        self.assertEqual((self.child / "first.txt").read_text(), "ok")
        self.assertEqual((self.child / "second.txt").read_text(), "ok")
        await self.select()
        self.assertFalse((await self.call("write_note", content="no", project="allowed"))["ok"])
        legacy_actor = self.app.oauth_store.issue_token("fixture", ["gateway"], None)
        legacy = await self.call("write_file", actor=legacy_actor, project="allowed", rel_path="legacy.txt", content="ok")
        self.assertTrue(legacy["ok"])
        self.assertEqual(self.a.writable_projects, frozenset({"*"}))

    async def test_verified_web_actors_share_channel_writes_not_inherited_execution(self):
        policy = self.app.web_fs_access
        cid = self.actor.claims[GRANT_ID_CLAIM]
        self.assertIsNone(self.app.state_db.get_meta(policy._key(cid)))
        items = (await self.call("list_projects"))["projects"]
        self.assertFalse(any(item["writable"] for item in items))  # Neither primary nor "*".
        self.assertFalse((await self.call("write_file", rel_path="main.txt", content="no"))["ok"])
        self.a.writable_projects = frozenset()
        policy.toggle_channel_project("allowed", lambda *_: None, expected=(False, True, str(self.folder)))
        self.assertIsNotNone(self.app.state_db.get_meta(policy._proof_key()))
        for actor in (self.actor, self.other):
            items = (await self.call("list_projects", actor=actor))["projects"]
            self.assertEqual({p["name"] for p in items if p["writable"]}, {"allowed", "nested"})
        with patch.object(server.verify_runner, "run_verify_with_jobs", new_callable=AsyncMock) as verify:
            saved = await self.call("write_file", project="nested", rel_path="new.txt", content="ok",
                                    verify_profile="fixture")
            self.assertTrue(saved["ok"])
            self.assertEqual(saved["verify_skipped"], "WEB_FS_EXEC_DISABLED")
            verify.assert_not_called()
            verify.return_value = {"ok": True}
            explicit = await self.call("write_file", project="allowed", rel_path="direct.txt", content="ok",
                                       verify_profile="fixture")
            self.assertEqual(explicit["verify"], {"ok": True})
            verify.assert_awaited_once()
            self.assertEqual(verify.await_args.args[2], self.folder)
        self.assertEqual((self.child / "new.txt").read_text(), "ok")
        with patch.object(server.fs_tools, "workspace_snapshot",
                          side_effect=lambda *a, **kw: {"ok": True, "permissions": kw["permissions"]}):
            view = (await self.call("workspace_snapshot", project="nested"))["permissions"]
            self.assertTrue(view["writable"])
            self.assertFalse(view["enable_dispatch"] or view["exec_armed"])
            self.assertFalse((await self.call("workspace_snapshot"))["permissions"]["writable"])
        with patch.object(self.app.agent_dispatcher, "dispatch_task", return_value={"ok": True}) as mock:
            nested = await self.call("dispatch_task", project="nested", prompt="fixture")
            self.assertEqual(nested["error_code"], "PROJECT_WRITE_DISABLED")
            mock.assert_not_called()
            self.assertTrue((await self.call("dispatch_task", project="allowed", prompt="fixture"))["ok"])
            mock.assert_called_once()
        self.assertFalse((await self.call("write_file", project="allowed", rel_path="peer.txt",
                                          content="no", peer=True))["ok"])
        self.assertIsNone(self.app.state_db.get_meta(policy._key(cid)))
        policy.toggle_channel_project("allowed", lambda *_: None, expected=(True, False, str(self.folder)))
        self.assertFalse((await self.call("write_file", project="nested", rel_path="newer.txt", content="no"))["ok"])

    async def test_every_mutation_uses_selected_project_and_channel_master_switch(self):
        await self.select(writes=("allowed",))
        checks = {
            "write_file": {"rel_path": "a.py", "content": SAMPLE},
            "write_note": {"content": "example"},
            "edit_file": {"rel_path": "fixture.py", "old_text": "7", "new_text": "9"},
            "batch_edit": {"files": [{"path": "fixture.py", "old_text": "7", "new_text": "9"}]},
            "move_file": {"src_path": "fixture.py", "dst_path": "moved.py"},
            "delete_file": {"rel_path": "fixture.py"},
            "undo_edit": {},
        }
        for name, args in checks.items():
            with patch.object(server.fs_tools, name) as writer:
                for project in ("main", "drive:z"):
                    self.assertFalse((await self.call(name, project=project, **args))["ok"])
                writer.assert_not_called()
        self.a.allow_write = False
        self.assertFalse((await self.call("write_file", project="allowed", **checks["write_file"]))["ok"])
        self.assertTrue((await self.call("read_file", project="allowed", rel_path="fixture.py"))["ok"])

    async def test_project_file_permission_does_not_require_separate_connection_settings(self):
        await self.select(writes=("allowed",))
        with patch.object(
                self.app.dot_access, "_new_handoff", new=AsyncMock(return_value={"ok": True, "probe": "fixture"})
        ) as handoff:
            res = await self.call("wake_dot_review", project="allowed", idempotency_key="a" * 32,
                                  peer=False, review_kind="review", task_text="fixture")
            self.assertEqual(res, {"ok": True, "probe": "fixture"})
            handoff.assert_awaited_once()

    async def test_disappeared_primary_returns_a_structured_error(self):
        await self.select(writes=("allowed",))
        self.a.project_root = self.folder / "no-longer-here"
        result = await self.call("write_file", rel_path="example.txt", content="fixture")
        self.assertEqual(result["error_code"], "PROJECT_UNAVAILABLE")
        self.assertFalse(self.a.project_root.exists())

    async def test_git_tools_require_a_live_connection_not_a_write_grant(self):
        git_tools = (
            ("git_status", server.fs_tools, "git_status", {}),
            ("git_diff", server.fs_tools, "git_diff", {}),
            ("git_history", server.fs_tools, "git_history", {}),
            ("git_inspect", server, "v3_git_inspect", {}),
        )
        for writes in ((), ("allowed",)):
            await self.select(writes=writes)
            for name, target_obj, attr, args in git_tools:
                with patch.object(target_obj, attr, return_value={"ok": True, "tool": name}) as backend:
                    allowed = await self.call(name, project="allowed", **args)
                    self.assertTrue(allowed["ok"], (name, writes, allowed))
                    self.assertEqual(allowed["tool"], name)
                    backend.assert_called_once()
                    self.assertEqual(backend.call_args.args[0], self.folder)

        self.assertTrue(self.app.oauth_store.revoke_token(self.other))
        with patch("subprocess.run", side_effect=AssertionError("unexpected git subprocess")) as subproc:
            for name, target_obj, attr, args in git_tools:
                with patch.object(target_obj, attr, return_value={"ok": True, "tool": name}) as backend:
                    denied = await self.call(name, actor=self.other, project="allowed", **args)
                    self.assertFalse(denied["ok"], (name, denied))
                    self.assertEqual(denied["error_code"], "WEB_FS_EXEC_DISABLED", (name, denied))
                    backend.assert_not_called()
            subproc.assert_not_called()
