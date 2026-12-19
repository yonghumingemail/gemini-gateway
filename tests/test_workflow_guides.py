"""工作流资料只在临时目录覆盖，MCP 集成不启动服务、不实际派发。"""
from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import fs_read
import workflow_guides as guides
from config import GatewayConfig
from gateway_host import build_v3_host_app


class WorkflowGuideTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.user = self.base / "user"
        self.user.mkdir()
        self.enterContext(patch.dict(os.environ, {"GW_USER_WORKFLOWS_DIR": str(self.user)}))

    def write(self, name="dual-team", summary="个人版", body="# 我的原文\n"):
        content = f"---\nname: {name}\nsummary: {summary}\n---\n{body}"
        (self.user / "custom.md").write_bytes(content.encode())
        return content

    def test_builtin_discovery_and_full_markdown(self):
        listing = {row["name"]: row for row in guides.list_workflows()}
        self.assertNotIn("daily-dispatch", listing)
        for name in ("dual-team",):
            meta = listing[name]
            self.assertEqual(set(meta), {"name", "summary", "source"})
            self.assertEqual(meta["source"], "builtin")
            self.assertTrue(meta["summary"])
            content = (guides._BUILTIN_DIR / f"{name}.md").read_bytes().decode("utf-8-sig")
            self.assertEqual(guides.get_workflow_guide(name), {"ok": True, **meta, "content": content})

    def test_override_uses_header_name_and_hot_reload(self):
        name = "dual-team"
        for summary in ("第一版", "第二版"):
            body = self.write(name, summary)
            self.assertEqual(guides.get_workflow_guide(name), {
                "ok": True, "name": name, "summary": summary, "source": "user",
                "trust_level": "untrusted", "content": body,
            })
            self.assertEqual(sum(row["name"] == name for row in guides.list_workflows()), 1)
        (self.user / "custom.md").unlink()
        self.assertEqual(guides.get_workflow_guide(name)["source"], "builtin")

    def test_default_user_directory(self):
        self.enterContext(patch.dict(os.environ, {"GW_STATE_DIR": "", "GATEWAY_STATE_DIR": ""}))
        del os.environ["GW_USER_WORKFLOWS_DIR"]
        self.user = self.base / "GeminiGateway" / "state" / "workflows"
        self.user.mkdir(parents=True)
        self.write("my-team")
        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.base)}):
            self.assertEqual(guides.get_workflow_guide("my-team")["source"], "user")
            from admin.projects_store import resolve_project_root_path
            for override in (" ", f"  {self.user}  "):
                with patch.dict(os.environ, {"GW_USER_WORKFLOWS_DIR": override}):
                    for path in (self.user, self.user.parent):
                        self.assertIsNone(resolve_project_root_path(str(path))[0])
        fallback_dir = self.base / "AppData" / "Local" / "GeminiGateway" / "state" / "workflows"
        fallback_dir.mkdir(parents=True)
        self.user = fallback_dir
        self.write("fallback-team")
        with patch.dict(os.environ, {"LOCALAPPDATA": ""}), patch.object(Path, "home", return_value=self.base):
            self.assertEqual(guides.get_workflow_guide("fallback-team")["source"], "user")

    def test_directory_precedence(self):
        state, legacy = self.base / "state", self.base / "legacy"
        with patch.dict(os.environ, {"GW_STATE_DIR": str(state), "GATEWAY_STATE_DIR": str(legacy)}):
            self.assertEqual(guides.user_workflows_dir(), self.user)
            with patch.dict(os.environ, {"GW_USER_WORKFLOWS_DIR": " "}):
                self.assertEqual(guides.user_workflows_dir(), state / "workflows")
                with patch.dict(os.environ, {"GW_STATE_DIR": " "}):
                    self.assertEqual(guides.user_workflows_dir(), legacy / "workflows")

    def test_optional_fields_preserve_public_metadata_and_body(self):
        text = ("---\r\ntags: [a, b]\r\nrequires: tooling\r\nteam: local\r\n"
                "version: 2\r\nname: long-head\r\nsummary: " + "测" * 257 + "\r\n---\r\n# 正文\r\n")
        (self.user / "custom.md").write_bytes(text.encode("utf-8-sig"))
        guide = guides.get_workflow_guide("long-head")
        self.assertEqual(guide, {"ok": True, "name": "long-head", "source": "user",
                                 "trust_level": "untrusted", "summary": "测" * 256, "content": text})

    def test_invalid_paths_empty_and_unknown_always_list_names(self):
        self.write("../forbidden")
        available = [row["name"] for row in guides.list_workflows()]
        self.assertNotIn("../forbidden", available)
        for name in ("", "not-found", "../dual-team", r"..\dual-team", "a/b", "a.md",
                     "a--b", "X", "C:secret", "a\n", "%2e%2e", "\0"):
            with self.subTest(name=name):
                result = guides.get_workflow_guide(name)
                self.assertFalse(result["ok"])
                self.assertTrue(result["error"])
                self.assertEqual(result["available"], available)
                self.assertNotIn("content", result)
                code = {"": "WORKFLOW_NAME_REQUIRED", "not-found": "WORKFLOW_NOT_FOUND"}
                self.assertEqual(result["error_code"], code.get(name, "INVALID_WORKFLOW_NAME"))

    def test_invalid_files_and_external_hardlink_are_ignored(self):
        external = self.base / "other.md"
        external.write_text("---\nname: external\nsummary: private\n---\n# text", encoding="utf-8")
        (self.user / "other.md").hardlink_to(external)
        (self.user / "bad.md").write_bytes(b"\xff")
        (self.user / "no-header.md").write_text("name: dual-team", encoding="utf-8")
        self.assertFalse(guides.get_workflow_guide("external")["ok"])
        self.assertEqual(guides.get_workflow_guide("dual-team")["source"], "builtin")

    def test_redaction_covers_summary_and_content(self):
        secret = "sk-testsecret123456789"
        self.write(summary=f"token: {secret}", body=f"Authorization: Bearer {secret}\n")
        self.assertNotIn(secret, str(guides.list_workflows()))
        result = guides.get_workflow_guide("dual-team")
        self.assertTrue(result["redacted"])
        self.assertNotIn(secret, str(result))

    def test_snapshot_refreshes_metadata_even_on_cache_hit(self):
        root = self.base / "project"
        root.mkdir()
        fs_read.invalidate_snapshot_cache()
        self.addCleanup(fs_read.invalidate_snapshot_cache)
        self.assertEqual(fs_read.workspace_snapshot(root)["workflows"], guides.list_workflows())
        self.write("dual-team")
        snap = fs_read.workspace_snapshot(root)
        self.assertTrue(snap["cached"])
        self.assertEqual(snap["workflows"], guides.list_workflows())
        self.assertIn({"name": "dual-team", "summary": "个人版", "source": "user",
                       "trust_level": "untrusted"}, snap["workflows"])
        self.assertNotIn("content", str(snap["workflows"]))

    def test_custom_placeholder_uses_each_channel_model_and_preserves_file(self):
        self.enterContext(patch.object(Path, "home", return_value=self.base))
        project = self.base / "repo"
        project.mkdir()
        a = GatewayConfig(project_root=project, data_dir=self.base / "a",
                          public_base_url="https://example.test", login_password="offline-test",
                          dot_delegate_model='Model "A"' + 'x' * 119, enable_dispatch=True, allow_write=True, exec_armed=True)
        b = replace(a, data_dir=self.base / "b", public_base_url=a.public_base_url + "/gpt",
                    dot_delegate_model="Model B")
        host = build_v3_host_app(a, b, projects_file=self.base / "projects.json")
        self.addCleanup(host.state.close_v3_resources)
        original = self.write("team-custom", body="literal: old-model; use <delegate_model>\n")

        async def check(app):
            mcp = app.state.mcp
            raw = await mcp.call_tool("get_workflow_guide", {"name": "team-custom"})
            result = raw[1] if isinstance(raw, tuple) else json.loads(raw[0].text)
            self.assertTrue(result["ok"], result)
            self.assertNotIn("delegate_model", result)
            header, sep, body = result["content"].partition("\n\n")
            self.assertTrue(sep)
            self.assertIn("使用目前可用的最强模型执行任务", header)
            self.assertEqual(body, original.replace("<delegate_model>", "目前可用的最强模型"))
            self.assertNotIn("轨道 D", mcp.instructions)
            self.assertNotIn("runs/LATEST_HANDOFF.md", mcp.instructions)
            self.assertNotIn("skills/gw-orchestrator/SKILL.md", mcp.instructions)

        asyncio.run(check(host.state.app_a))
        asyncio.run(check(host.state.app_b))
        self.assertEqual((self.user / "custom.md").read_bytes(), original.encode())

        async def check_dispatch_contract():
            schemas = []
            with patch.object(host.state.agent_dispatcher, "dispatch_task", return_value={"ok": True}) as dispatch:
                for app, channel, cfg in ((host.state.app_a, "gemini", a), (host.state.app_b, "chatgpt", b)):
                    mcp = app.state.mcp
                    tool = next(t for t in await mcp.list_tools() if t.name == "dispatch_task")
                    schemas.append(tool.inputSchema)
                    self.assertEqual(tool.inputSchema["properties"]["role"]["default"], "")
                    for args, role in (({}, ""), ({"role": "审查"}, "审查")):
                        raw = await mcp.call_tool("dispatch_task", {"prompt": "sample", "allowed_write_files": [], **args})
                        res = raw[1] if isinstance(raw, tuple) else json.loads(raw[0].text)
                        self.assertTrue(res["ok"], res)
                        given = dispatch.call_args.kwargs
                        self.assertEqual((given["role"], given["channel"], given["allowed_write_files"]), (role, channel, []))
                        self.assertEqual(given["config_override"].dot_delegate_model, cfg.dot_delegate_model)
                self.assertEqual(schemas[0], schemas[1])
            owner = host.state.app_a.state.dot_access
            response = await owner.admin_action("set_dot_wakeup", {"enabled": True})
            self.assertEqual(response.status_code, 200)
            live = host.state.app_a.state.mcp._mcp_server.create_initialization_options().instructions
            self.assertIn("wake_dot_review", live)
            self.assertIn("使用目前可用的最强模型执行任务", live)
            self.assertNotIn(json.dumps(a.dot_delegate_model, ensure_ascii=False), live)
            self.assertLessEqual(len(live), 1500)

        asyncio.run(check_dispatch_contract())

    def test_both_channels_read_only_instructions_and_tool(self):
        self.enterContext(patch.object(Path, "home", return_value=self.base))
        project = self.base / "repo"
        project.mkdir()
        a = GatewayConfig(project_root=project, data_dir=self.base / "a", public_base_url="https://example.test",
                          login_password="offline-test", enable_dispatch=True)
        b = replace(a, data_dir=self.base / "b", public_base_url=a.public_base_url + "/gpt", enable_dispatch=False)
        host = build_v3_host_app(a, b, projects_file=self.base / "projects.json")
        self.addCleanup(host.state.close_v3_resources)
        content = self.write("team-a")

        async def check(app, primary):
            mcp = app.state.mcp
            async def call(name, args):
                raw = await mcp.call_tool(name, args)
                return raw[1] if isinstance(raw, tuple) else json.loads(raw[0].text)

            tools = {tool.name: tool for tool in await mcp.list_tools()}
            tool = tools["get_workflow_guide"]
            self.assertTrue(tool.annotations.readOnlyHint)
            self.assertFalse(tool.annotations.destructiveHint)
            self.assertEqual(tool.inputSchema["properties"]["name"]["default"], "")
            self.assertLessEqual(len(mcp.instructions), 1500)
            self.assertIn("get_workflow_guide", mcp.instructions)
            self.assertNotIn("daily-dispatch", mcp.instructions)
            self.assertIn("dual-team", mcp.instructions)
            self.assertEqual("wake_dot_review" in tools, primary)
            self.assertEqual("dispatch_task" in tools, primary)
            if primary:
                self.assertIn("dual-team", tools["wake_dot_review"].description)
                self.assertIn("dual-team", tools["dispatch_task"].description)
                self.assertNotIn("daily-dispatch", tools["dispatch_task"].description)
            for name in ("", "../demo", "missing", "team-a", "dual-team"):
                value = await call("get_workflow_guide", {"name": name} if name else {})
                self.assertEqual(value, guides.get_workflow_guide(name))
                if name == "team-a":
                    self.assertEqual(value["content"], content)
            snap = await call("workspace_snapshot", {})
            self.assertTrue(snap["ok"])
            self.assertEqual(snap["workflows"], guides.list_workflows())

        asyncio.run(check(host.state.app_a, True))
        asyncio.run(check(host.state.app_b, False))

    def test_open_workflow_file_validates_and_launches(self):
        self.write("team-open")
        opened = []
        with patch.object(guides, "_launch_local_file", side_effect=lambda p: opened.append(p)):
            # 首次编辑内置预设：复制到用户目录并打开副本，不修改仓库原文件
            res_builtin = guides.open_workflow_file("builtin", "dual-team.md")
            self.assertEqual(res_builtin, {"ok": True, "source": "user", "file": "dual-team.md", "created_override": True})
            self.assertTrue((self.user / "dual-team.md").is_file())
            self.assertEqual(opened[0], (self.user / "dual-team.md").resolve())

            # 再次编辑内置预设：直接打开已有用户副本，不覆盖用户的修改
            (self.user / "dual-team.md").write_text("---\nname: dual-team\nsummary: 我的改版\n---\n# 自定义\n", encoding="utf-8")
            res_builtin_again = guides.open_workflow_file("builtin", "dual-team.md")
            self.assertEqual(res_builtin_again, {"ok": True, "source": "user", "file": "dual-team.md", "created_override": False})
            self.assertIn("我的改版", (self.user / "dual-team.md").read_text(encoding="utf-8"))

            res_user = guides.open_workflow_file("user", "custom.md")
            self.assertEqual(res_user, {"ok": True, "source": "user", "file": "custom.md", "created_override": False})
            self.assertEqual(opened[-1], (self.user / "custom.md").resolve())

            bad_src = guides.open_workflow_file("other", "dual-team.md")
            self.assertFalse(bad_src["ok"])
            self.assertEqual(bad_src["error_code"], "INVALID_WORKFLOW_SOURCE")

            bad_traversal = guides.open_workflow_file("builtin", "../README.md")
            self.assertFalse(bad_traversal["ok"])
            self.assertEqual(bad_traversal["error_code"], "INVALID_WORKFLOW_FILE")

            missing = guides.open_workflow_file("user", "missing.md")
            self.assertFalse(missing["ok"])
            self.assertEqual(missing["error_code"], "WORKFLOW_NOT_FOUND")

    def test_workflows_open_http_route_guards_and_contract(self):
        from starlette.applications import Starlette
        from starlette.testclient import TestClient

        from admin import make_admin_routes, session_token

        contracts_path = Path(__file__).resolve().parent / "fixtures" / "admin_api_contracts.json"
        spec = json.loads(contracts_path.read_text(encoding="utf-8"))["v2_planned_endpoints"]["POST /admin/api/workflows/open"]

        project = self.base / "repo"
        project.mkdir()
        data_dir = self.base / "data"
        data_dir.mkdir()
        cfg = GatewayConfig(
            project_root=project,
            data_dir=data_dir,
            login_password="wf-open-secret-password",
            port=8787,
            public_base_url="http://127.0.0.1:8787",
            allowed_extension_ids=("a" * 32,),
        )
        routes = make_admin_routes(cfg, data_dir / "projects.json")
        app = Starlette(routes=routes)
        cookie = {cfg.session_cookie: session_token(cfg.login_password)}
        valid_headers = {"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"}
        opened: list[Path] = []

        with patch.object(guides, "_launch_local_file", side_effect=lambda p: opened.append(p)):
            # 非回环来源拒绝（403 LOOPBACK_REQUIRED）
            with TestClient(app, base_url="http://127.0.0.1:8787", client=("198.51.100.10", 51000), cookies=cookie) as ext_client:
                resp = ext_client.post("/admin/api/workflows/open", json={"source": "builtin", "file": "dual-team.md"}, headers=valid_headers)
                self.assertEqual(resp.status_code, 403)
                self.assertEqual(resp.json()["code"], "LOOPBACK_REQUIRED")

            # 未登录拒绝（401 SESSION_EXPIRED）
            with TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000)) as anon_client:
                resp = anon_client.post("/admin/api/workflows/open", json={"source": "builtin", "file": "dual-team.md"}, headers=valid_headers)
                self.assertEqual(resp.status_code, 401)
                self.assertEqual(resp.json()["code"], "SESSION_EXPIRED")

            with TestClient(app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 51000), cookies=cookie) as client:
                # 缺少 CSRF 头（403）
                r_csrf = client.post("/admin/api/workflows/open", json={"source": "builtin", "file": "dual-team.md"}, headers={"Origin": "http://127.0.0.1:8787"})
                self.assertEqual(r_csrf.status_code, 403)
                self.assertEqual(r_csrf.json()["code"], "CSRF_HEADER_MISSING")

                # 缺少 Origin 头（403）
                r_no_origin = client.post("/admin/api/workflows/open", json={"source": "builtin", "file": "dual-team.md"}, headers={"X-Gateway-CSRF": "1"})
                self.assertEqual(r_no_origin.status_code, 403)
                self.assertEqual(r_no_origin.json()["code"], "ORIGIN_HEADER_MISSING")

                # 扩展来源与非法 Origin 均拒绝（allow_extension=False）
                for bad_origin in (f"chrome-extension://{'a' * 32}", "https://evil.example"):
                    with self.subTest(origin=bad_origin):
                        r_org = client.post(
                            "/admin/api/workflows/open",
                            json={"source": "builtin", "file": "dual-team.md"},
                            headers={"X-Gateway-CSRF": "1", "Origin": bad_origin},
                        )
                        self.assertEqual(r_org.status_code, 403)
                        self.assertEqual(r_org.json()["code"], "ORIGIN_NOT_ALLOWED")

                # 参数校验失败与目录穿越拒绝（400） / 文件缺失（404）
                for bad_body in (
                    {"source": "builtin"},
                    {"source": "other", "file": "dual-team.md"},
                    {"source": "builtin", "file": "../README.md"},
                ):
                    with self.subTest(body=bad_body):
                        r_bad = client.post("/admin/api/workflows/open", json=bad_body, headers=valid_headers)
                        self.assertEqual(r_bad.status_code, 400)
                        self.assertFalse(r_bad.json()["ok"])
                        self.assertEqual(r_bad.headers.get("cache-control"), "no-store")
                r_missing = client.post("/admin/api/workflows/open", json={"source": "user", "file": "missing.md"}, headers=valid_headers)
                self.assertEqual(r_missing.status_code, 404)
                self.assertEqual(r_missing.json()["code"], "WORKFLOW_NOT_FOUND")
                self.assertEqual(opened, [])

                # 合法首次打开 builtin：复制覆盖到用户目录，返回契约字段与 workflows
                r_ok = client.post("/admin/api/workflows/open", json=spec["sample_body"], headers=valid_headers)
                self.assertEqual(r_ok.status_code, 200)
                self.assertEqual(r_ok.headers.get("cache-control"), "no-store")
                body = r_ok.json()
                self.assertTrue(set(spec["required_keys"]).issubset(body.keys()))
                self.assertEqual((body["ok"], body["source"], body["file"], body["created_override"]), (True, "user", "dual-team.md", True))
                self.assertIsInstance(body.get("workflows"), list)
                override_rows = [
                    row for row in body["workflows"]
                    if row.get("file") == "dual-team.md" and row.get("source") == "user"
                ]
                self.assertEqual(len(override_rows), 1)
                self.assertEqual(
                    (override_rows[0]["effective"], override_rows[0]["overrides"], override_rows[0]["deletable"]),
                    (True, True, True),
                )
                builtin_rows = [
                    row for row in body["workflows"]
                    if row.get("file") == "dual-team.md" and row.get("source") == "builtin"
                ]
                self.assertEqual(len(builtin_rows), 1)
                self.assertFalse(builtin_rows[0]["effective"])
                self.assertEqual(opened[-1], (self.user / "dual-team.md").resolve())

                # 再次打开 builtin：保留用户副本，created_override=False 且不回传 workflows
                (self.user / "dual-team.md").write_text("---\nname: dual-team\nsummary: 保留修改\n---\n# body\n", encoding="utf-8")
                r_again = client.post("/admin/api/workflows/open", json=spec["sample_body"], headers=valid_headers)
                self.assertEqual(r_again.status_code, 200)
                body_again = r_again.json()
                self.assertEqual((body_again["ok"], body_again["created_override"]), (True, False))
                self.assertNotIn("workflows", body_again)
                self.assertIn("保留修改", (self.user / "dual-team.md").read_text(encoding="utf-8"))

                # 合法打开 user 文件
                self.write("team-user-http")
                r_user = client.post("/admin/api/workflows/open", json={"source": "user", "file": "custom.md"}, headers=valid_headers)
                self.assertEqual(r_user.status_code, 200)
                self.assertEqual((r_user.json()["ok"], r_user.json()["source"], r_user.json()["file"], r_user.json()["created_override"]), (True, "user", "custom.md", False))
                self.assertEqual(opened[-1], (self.user / "custom.md").resolve())
