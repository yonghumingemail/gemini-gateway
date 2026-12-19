"""常用项目独立写权限开关单元测试。

覆盖：
1. settings.json 中 writable_projects 持久化与 GatewayConfig 辅助方法；
2. 非主项目默认只读拦截（PROJECT_WRITE_DISABLED）及 list_projects/workspace_snapshot 状态；
3. 开启独立写权限后跨项目 edit_file / write_file / batch_edit / write_note / move_file / delete_file / undo_edit 与 verify 联动；
4. 全局 allow_write=False 急停覆盖所有项目（含主项目与已开独立写权限的非主项目）；
5. 跨项目 run_command 权限校验（exec_armed + writable_projects）；
6. /admin 管理页独立开关、remove_project 清理、/admin/api/cockpit 与 /admin/api/action(toggle_project_write) 契约。
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from tests.helpers.gateway_test_env import admin_client

from admin import save_projects
from config import (
    GatewayConfig,
    load_config,
    load_writable_projects,
    save_allow_write,
    save_exec_armed,
    save_writable_projects,
)
from server import build_app
from v3_state.db import StateDB
import verify_runner


def _extract_tool_result(raw_res) -> dict:
    """兼容 FastMCP call_tool 返回 (content_list, structured_dict) 或 list[TextContent]。"""
    if isinstance(raw_res, tuple) and len(raw_res) == 2 and isinstance(raw_res[1], dict):
        return raw_res[1]
    if isinstance(raw_res, dict):
        return raw_res
    if isinstance(raw_res, list) and raw_res:
        txt = getattr(raw_res[0], "text", None)
        if txt:
            return json.loads(txt)
    raise AssertionError(f"无法解析 call_tool 返回值: {raw_res!r}")


def _py_cmd(args: str) -> str:
    prefix = f'& "{sys.executable}"' if os.name == "nt" else f'"{sys.executable}"'
    return f"{prefix} {args}"


class ProjectWritePermissionsTests(unittest.TestCase):
    def _make_workspace(self, td: str, db=None) -> tuple[Path, Path, Path, Path, GatewayConfig, object]:
        base = Path(td)
        main_proj = base / "main_proj"
        sub_proj = base / "sub_proj"
        data_dir = base / "_gw_data"
        projects_file = base / "projects.json"

        main_proj.mkdir(parents=True, exist_ok=True)
        sub_proj.mkdir(parents=True, exist_ok=True)
        (main_proj / "main.py").write_text("MAIN_VAL = 1\n", encoding="utf-8")
        (sub_proj / "sub.py").write_text("SUB_VAL = 10\n", encoding="utf-8")

        save_projects(
            projects_file,
            {
                "projects": {
                    "main": str(main_proj.resolve()),
                    "sub": str(sub_proj.resolve()),
                },
                "active": "main",
                "recent": [],
                "default": str(main_proj.resolve()),
            },
        )
        cfg = GatewayConfig(
            public_base_url="http://127.0.0.1:8787",
            project_root=main_proj.resolve(),
            data_dir=data_dir,
            login_password="secret-pw",
            allow_write=True,
        )
        app = build_app(cfg, projects_file=projects_file, shared_state_db=db)
        return main_proj.resolve(), sub_proj.resolve(), data_dir, projects_file, cfg, app

    def test_settings_persistence_and_config_loading(self) -> None:
        """settings.json 持久化 writable_projects，不影响其它开关且 load_config 可正确读回。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            proj.mkdir()

            self.assertEqual(load_writable_projects(data_dir), set())

            save_allow_write(data_dir, True)
            save_exec_armed(data_dir, True)
            save_writable_projects(data_dir, ["beta", "alpha", "alpha", "  "])

            self.assertEqual(load_writable_projects(data_dir), {"alpha", "beta"})
            raw = json.loads((data_dir / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(raw["writable_projects"], ["alpha", "beta"])
            self.assertIs(raw["allow_write"], True)
            self.assertIs(raw["exec_armed"], True)

            cfg = load_config(
                [
                    "--public-base-url",
                    "http://127.0.0.1:8787",
                    "--project-dir",
                    str(proj),
                    "--data-dir",
                    str(data_dir),
                ]
            )
            self.assertEqual(cfg.writable_projects, {"alpha", "beta"})
            self.assertTrue(cfg.is_project_write_enabled("alpha"))
            self.assertFalse(cfg.is_project_write_enabled("gamma"))
            self.assertFalse(cfg.toggle_project_write("alpha"))
            self.assertFalse(cfg.is_project_write_enabled("alpha"))
            self.assertTrue(cfg.toggle_project_write("gamma"))
            self.assertTrue(cfg.is_project_write_enabled("gamma"))

            # 损坏文件兜底为空集合
            (data_dir / "settings.json").write_text("{broken json", encoding="utf-8")
            self.assertEqual(load_writable_projects(data_dir), set())

    def test_default_readonly_blocks_cross_project_writes(self) -> None:
        """非主项目默认只读：写工具与跨项目 run_verify 均返回 PROJECT_WRITE_DISABLED，只读工具放行。"""
        with tempfile.TemporaryDirectory() as td:
            _main, sub, data_dir, _pf, _cfg, app = self._make_workspace(td)
            mcp = app.state.mcp

            # list_projects 与 workspace_snapshot 正确返回 writable / write_enabled
            lp = _extract_tool_result(asyncio.run(mcp.call_tool("list_projects", {})))
            by_name = {item["name"]: item for item in lp["projects"]}
            self.assertTrue(by_name["main"]["writable"])
            self.assertFalse(by_name["main"]["write_enabled"])
            self.assertFalse(by_name["sub"]["writable"])
            self.assertFalse(by_name["sub"]["write_enabled"])

            snap = _extract_tool_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
            snap_by_name = {item["name"]: item for item in snap["projects"]}
            self.assertTrue(snap_by_name["main"]["writable"])
            self.assertFalse(snap_by_name["sub"]["writable"])

            # 只读查询跨项目放行
            rd = _extract_tool_result(
                asyncio.run(mcp.call_tool("read_file", {"rel_path": "sub.py", "project": "sub"}))
            )
            self.assertTrue(rd["ok"], rd)
            self.assertIn("SUB_VAL = 10", rd["content"])

            verify_runner.add_project_profile(
                data_dir, sub, "check", _py_cmd('-c "print(123)"')
            )
            lvp = _extract_tool_result(
                asyncio.run(mcp.call_tool("list_verify_profiles", {"project": "sub"}))
            )
            self.assertTrue(lvp["ok"], lvp)
            self.assertEqual(lvp["profiles"], ["check"])

            # 非主项目未开启独立写权限时，所有写工具与 run_verify 均被拦截
            blocked_calls = [
                ("edit_file", {"rel_path": "sub.py", "old_text": "10", "new_text": "20", "project": "sub"}),
                ("write_file", {"rel_path": "new.py", "content": "X = 1\n", "project": "sub"}),
                (
                    "batch_edit",
                    {
                        "files": [{"path": "sub.py", "old_text": "10", "new_text": "20"}],
                        "project": "sub",
                    },
                ),
                ("move_file", {"src_path": "sub.py", "dst_path": "sub2.py", "project": "sub"}),
                ("delete_file", {"rel_path": "sub.py", "project": "sub"}),
                ("write_note", {"content": "hello", "project": "sub"}),
                ("undo_edit", {"project": "sub"}),
            ]
            for tool_name, args in blocked_calls:
                res = _extract_tool_result(asyncio.run(mcp.call_tool(tool_name, args)))
                self.assertFalse(res["ok"], f"{tool_name} 应被拒绝: {res}")
                self.assertEqual(res.get("error_code"), "PROJECT_WRITE_DISABLED", f"{tool_name}: {res}")
                self.assertIs(res.get("retryable"), False, f"{tool_name}: {res}")

            # 跨项目 run_verify 免独立写权限：已登记项目配过验收预设即可直接执行
            res_verify = _extract_tool_result(
                asyncio.run(mcp.call_tool("run_verify", {"profile": "check", "project": "sub"}))
            )
            self.assertTrue(res_verify["ok"], f"跨项目 run_verify 应放行: {res_verify}")
            self.assertIn("123", res_verify.get("output", ""))

            # 确认磁盘未被修改
            self.assertEqual((sub / "sub.py").read_text(encoding="utf-8"), "SUB_VAL = 10\n")
            self.assertFalse((sub / "new.py").exists())

    def test_cross_project_writes_and_verify_when_enabled(self) -> None:
        """开启独立写权限后，跨项目 edit_file/write_file/batch_edit/undo_edit/run_verify 正常工作且不污染主项目。"""
        with tempfile.TemporaryDirectory() as td:
            main, sub, data_dir, _pf, cfg, app = self._make_workspace(td)
            mcp = app.state.mcp

            cfg.toggle_project_write("sub")

            lp = _extract_tool_result(asyncio.run(mcp.call_tool("list_projects", {})))
            by_name = {item["name"]: item for item in lp["projects"]}
            self.assertTrue(by_name["sub"]["writable"])
            self.assertTrue(by_name["sub"]["write_enabled"])

            # 在 sub_proj 上配置专属验收预设，验证 _maybe_run_verify 跑在 sub_proj 而非主项目
            verify_runner.add_project_profile(
                data_dir,
                sub,
                "where",
                _py_cmd('-c "import os; print(os.getcwd())"'),
            )

            # 1. edit_file + verify_profile
            ed = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "edit_file",
                        {
                            "rel_path": "sub.py",
                            "old_text": "SUB_VAL = 10",
                            "new_text": "SUB_VAL = 99",
                            "verify_profile": "where",
                            "project": "sub",
                        },
                    )
                )
            )
            self.assertTrue(ed["ok"], ed)
            self.assertEqual((sub / "sub.py").read_text(encoding="utf-8"), "SUB_VAL = 99\n")
            self.assertEqual((main / "main.py").read_text(encoding="utf-8"), "MAIN_VAL = 1\n")
            self.assertIn("verify", ed)
            self.assertTrue(ed["verify"]["ok"], ed["verify"])
            self.assertIn("sub_proj", ed["verify"].get("output", ""))

            # 2. write_file
            wf = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "write_file",
                        {"rel_path": "added.py", "content": "A = 1\n", "project": "sub"},
                    )
                )
            )
            self.assertTrue(wf["ok"], wf)
            self.assertTrue((sub / "added.py").is_file())
            self.assertFalse((main / "added.py").exists())

            # 3. batch_edit
            be = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "batch_edit",
                        {
                            "files": [
                                {"path": "sub.py", "old_text": "SUB_VAL = 99", "new_text": "SUB_VAL = 100"},
                                {"path": "added.py", "old_text": "A = 1", "new_text": "A = 2"},
                            ],
                            "project": "sub",
                        },
                    )
                )
            )
            self.assertTrue(be["ok"], be)
            self.assertEqual((sub / "sub.py").read_text(encoding="utf-8"), "SUB_VAL = 100\n")
            self.assertEqual((sub / "added.py").read_text(encoding="utf-8"), "A = 2\n")

            # 4. undo_edit(project="sub") 整批撤回 sub_proj 的 batch_edit
            undone = _extract_tool_result(
                asyncio.run(mcp.call_tool("undo_edit", {"project": "sub"}))
            )
            self.assertTrue(undone["ok"], undone)
            self.assertEqual((sub / "sub.py").read_text(encoding="utf-8"), "SUB_VAL = 99\n")
            self.assertEqual((sub / "added.py").read_text(encoding="utf-8"), "A = 1\n")

            # 5. run_verify(project="sub")
            rv = _extract_tool_result(
                asyncio.run(mcp.call_tool("run_verify", {"profile": "where", "project": "sub"}))
            )
            self.assertTrue(rv["ok"], rv)
            self.assertIn("sub_proj", rv.get("output", ""))

    def test_global_allow_write_false_overrides_all_projects(self) -> None:
        """全局 allow_write=False 急停开关生效时，主项目与已开独立写权限的非主项目一律禁写。"""
        with tempfile.TemporaryDirectory() as td:
            _main, _sub, _dd, _pf, cfg, app = self._make_workspace(td)
            mcp = app.state.mcp

            cfg.toggle_project_write("sub")
            cfg.allow_write = False

            lp = _extract_tool_result(asyncio.run(mcp.call_tool("list_projects", {})))
            by_name = {item["name"]: item for item in lp["projects"]}
            self.assertFalse(by_name["main"]["writable"])
            self.assertFalse(by_name["sub"]["writable"])
            self.assertTrue(by_name["sub"]["write_enabled"])

            for args in (
                {"rel_path": "main.py", "old_text": "1", "new_text": "2"},
                {"rel_path": "sub.py", "old_text": "10", "new_text": "20", "project": "sub"},
            ):
                res = _extract_tool_result(asyncio.run(mcp.call_tool("edit_file", args)))
                self.assertFalse(res["ok"], res)
                self.assertIn("只读模式", res.get("error", ""))

    def test_cross_project_run_command_permissions(self) -> None:
        """跨项目 run_command 受 exec_armed 与 writable_projects 双重约束。"""
        with tempfile.TemporaryDirectory() as td:
            _main, _sub, _dd, _pf, cfg, app = self._make_workspace(td)
            mcp = app.state.mcp

            # 1. exec_armed=False 时优先返回 EXEC_NOT_ARMED
            res_unarmed = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "run_command",
                        {"command": _py_cmd('-c "print(1)"'), "project": "sub"},
                    )
                )
            )
            self.assertFalse(res_unarmed["ok"])
            self.assertEqual(res_unarmed["error_code"], "EXEC_NOT_ARMED")

            # 2. exec_armed=True，但 sub 未开独立写权限 -> PROJECT_WRITE_DISABLED
            cfg.arm_exec()
            res_ro = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "run_command",
                        {"command": _py_cmd('-c "print(1)"'), "project": "sub"},
                    )
                )
            )
            self.assertFalse(res_ro["ok"])
            self.assertEqual(res_ro["error_code"], "PROJECT_WRITE_DISABLED")
            self.assertIs(res_ro["retryable"], False)

            # 3. 主项目（空或显式传 main）直接放行
            res_main = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "run_command",
                        {
                            "command": _py_cmd('-c "import os; print(os.getcwd())"'),
                            "project": "main",
                        },
                    )
                )
            )
            self.assertTrue(res_main["ok"], res_main)
            self.assertIn("main_proj", res_main.get("output", ""))

            # 4. 开启 sub 独立写权限后，在 sub_proj 内执行成功
            cfg.toggle_project_write("sub")
            res_sub = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "run_command",
                        {
                            "command": _py_cmd('-c "import os; print(os.getcwd())"'),
                            "project": "sub",
                        },
                    )
                )
            )
            self.assertTrue(res_sub["ok"], res_sub)
            self.assertEqual(res_sub["exit_code"], 0)
            self.assertIn("sub_proj", res_sub.get("output", ""))

    def test_admin_page_cockpit_api_and_remove_cleanup(self) -> None:
        """验证 /admin 开关按钮、/admin/api/cockpit、toggle_project_write 与 remove_project 清理。"""
        with tempfile.TemporaryDirectory() as td, StateDB(data_dir=Path(td) / "_gw_data") as db:
            _main, _sub, data_dir, _pf, cfg, app = self._make_workspace(td, db)
            client = admin_client(app)

            # 1. /admin 返回 v2 SPA 壳，初始状态由 /admin/live_state 提供
            r_page = client.get("/admin")
            self.assertEqual(r_page.status_code, 200)
            self.assertIn("/admin/static/v2/main.js", r_page.text)
            r_init_state = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_init_state.status_code, 200)
            self.assertEqual(r_init_state.json()["writable_projects"], [])

            # 2. POST /admin/api/action(toggle_project_write) 开启 sub 写权限并持久化
            headers = {"Origin": "http://127.0.0.1:8788", "X-Gateway-CSRF": "1"}
            r_init_on = client.post(
                "/admin/api/action",
                json={"op": "toggle_project_write", "name": "sub", "channel": "gemini",
                      "expected_enabled": False, "enabled": True, "expected_root": str(_sub.resolve())},
                headers=headers,
            )
            self.assertEqual(r_init_on.status_code, 200)
            self.assertIn("sub", cfg.writable_projects)
            self.assertEqual(load_writable_projects(data_dir), {"sub"})

            r_page2 = client.get("/admin")
            self.assertEqual(r_page2.status_code, 200)
            self.assertIn("/admin/static/v2/main.js", r_page2.text)

            # 3. GET /admin/live_state 返回 writable_projects
            r_cp = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_cp.status_code, 200)
            body = r_cp.json()
            self.assertTrue(body["ok"])
            self.assertEqual(body["writable_projects"], ["sub"])
            self.assertIn("projects", body)
            self.assertIn("allow_write", body)
            self.assertIn("exec_armed", body)

            # 4. POST /admin/api/action op=toggle_project_write 严格契约校验
            r_off = client.post(
                "/admin/api/action",
                json={"op": "toggle_project_write", "name": "sub", "channel": "gemini",
                      "expected_enabled": True, "enabled": False, "expected_root": str(_sub.resolve())},
                headers=headers,
            )
            self.assertEqual(r_off.status_code, 200)
            body_off = r_off.json()
            self.assertIn("snapshot", body_off)
            self.assertEqual(body_off["snapshot"]["writable_projects"], [])
            body_off_core = {k: v for k, v in body_off.items() if k != "snapshot"}
            self.assertEqual(
                body_off_core,
                {
                    "ok": True,
                    "op": "toggle_project_write", "channel": "gemini",
                    "name": "sub",
                    "writable": False,
                    "writable_projects": [],
                },
            )
            self.assertEqual(load_writable_projects(data_dir), set())

            r_on = client.post(
                "/admin/api/action",
                json={"op": "toggle_project_write", "name": "sub", "channel": "gemini",
                      "expected_enabled": False, "enabled": True, "expected_root": str(_sub.resolve())},
                headers=headers,
            )
            self.assertEqual(r_on.status_code, 200)
            body_on = r_on.json()
            self.assertIn("snapshot", body_on)
            self.assertEqual(body_on["snapshot"]["writable_projects"], ["sub"])
            body_on_core = {k: v for k, v in body_on.items() if k != "snapshot"}
            self.assertEqual(
                body_on_core,
                {
                    "ok": True,
                    "op": "toggle_project_write", "channel": "gemini",
                    "name": "sub",
                    "writable": True,
                    "writable_projects": ["sub"],
                },
            )
            self.assertEqual(load_writable_projects(data_dir), {"sub"})

            # 未知项目返回 400
            r_unknown = client.post(
                "/admin/api/action",
                json={"op": "toggle_project_write", "name": "nonexistent"},
                headers=headers,
            )
            self.assertEqual(r_unknown.status_code, 400)
            self.assertFalse(r_unknown.json()["ok"])

            # 5. remove_project 删除项目时同步从 writable_projects 移除并落盘
            r_rm = client.post(
                "/admin/api/action",
                json={"op": "remove_project", "name": "sub"},
                headers=headers,
            )
            self.assertEqual(r_rm.status_code, 200)
            self.assertNotIn("sub", cfg.writable_projects)
            self.assertEqual(load_writable_projects(data_dir), set())

    def test_wildcard_writable_projects_and_persistence(self) -> None:
        """writable_projects=['*'] 持久化且放行所有已登记项目的跨项目写与命令执行，同时仍受全局 allow_write 约束。"""
        with tempfile.TemporaryDirectory() as td:
            _main, sub, data_dir, _pf, cfg, app = self._make_workspace(td)
            mcp = app.state.mcp

            save_writable_projects(data_dir, ["*"])
            self.assertEqual(load_writable_projects(data_dir), frozenset({"*"}))

            cfg.writable_projects = frozenset({"*"})
            self.assertTrue(cfg.is_project_write_enabled("sub"))
            self.assertFalse(cfg.is_project_write_enabled(""))

            listed = _extract_tool_result(asyncio.run(mcp.call_tool("list_projects", {})))
            sub_item = next(p for p in listed["projects"] if p["name"] == "sub")
            self.assertTrue(sub_item["writable"])
            self.assertTrue(sub_item["write_enabled"])

            res_edit = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "edit_file",
                        {
                            "rel_path": "sub.py",
                            "old_text": "SUB_VAL = 10",
                            "new_text": "SUB_VAL = 99",
                            "project": "sub",
                        },
                    )
                )
            )
            self.assertTrue(res_edit["ok"], res_edit)
            self.assertEqual((sub / "sub.py").read_text(encoding="utf-8"), "SUB_VAL = 99\n")

            cfg.arm_exec()
            res_cmd = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "run_command",
                        {"command": _py_cmd('-c "print(42)"'), "project": "sub"},
                    )
                )
            )
            self.assertTrue(res_cmd["ok"], res_cmd)
            self.assertIn("42", res_cmd.get("output", ""))

            # 全局 allow_write=False 仍拦截写操作
            cfg.allow_write = False
            res_blocked = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "edit_file",
                        {
                            "rel_path": "sub.py",
                            "old_text": "SUB_VAL = 99",
                            "new_text": "SUB_VAL = 100",
                            "project": "sub",
                        },
                    )
                )
            )
            self.assertFalse(res_blocked["ok"])
            self.assertEqual(res_blocked.get("error_code"), "WRITE_DISABLED")


if __name__ == "__main__":
    unittest.main()
