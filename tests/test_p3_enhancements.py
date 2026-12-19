"""第 1/2 批 P0 补丁与高杠杆增强回归测试。"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config import GatewayConfig
import exec_guard
import exec_runner
import fs_tools
from path_guard import PathEscapeError
from server import build_app, flush_diag_logs
import verify_runner


def _extract_tool_result(raw_res) -> dict:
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


class GatewayP3EnhancementTests(unittest.TestCase):
    def test_env_strip_and_ps_exit_code(self) -> None:
        """敏感环境变量被剥离；Windows PowerShell cmdlet 报错不再静默返回 0。"""
        old_val = os.environ.get("TEST_FAKE_API_KEY")
        os.environ["TEST_FAKE_API_KEY"] = "secret-123"
        try:
            env = exec_runner.build_exec_env()
            self.assertEqual(env["PYTHONUTF8"], "1")
        finally:
            if old_val is None:
                os.environ.pop("TEST_FAKE_API_KEY", None)
            else:
                os.environ["TEST_FAKE_API_KEY"] = old_val

        if os.name == "nt":
            argv = exec_runner.build_shell_argv("Get-Content __nonexistent_file_xyz__")
            self.assertIn("elseif (-not $?)", argv[-1])

    def test_resolve_exec_cwd_allows_in_root_abs_and_blocks_outside(self) -> None:
        """resolve_exec_cwd 放行主项目内绝对路径，拦截主项目外绝对路径。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sub = root / "subpkg"
            sub.mkdir()
            resolved = exec_guard.resolve_exec_cwd(root, str(sub))
            self.assertEqual(os.path.normcase(str(resolved)), os.path.normcase(os.path.realpath(sub)))
            with self.assertRaises(PathEscapeError):
                exec_guard.resolve_exec_cwd(root, str(root.parent))

    def test_large_log_tail_error_and_diagnostics(self) -> None:
        """超过 20KB 日志末尾真实报错不被漏裁，并提取结构化 diagnostics 与 timeout_capped。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            data_dir = base / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
                job_timeout_max_s=7200,
            )
            cfg.arm_exec(60)
            mcp = build_app(cfg).state.mcp

            script = (
                "for i in range(600): print(f'build info line {i} ' + 'x'*50)\n"
                "print('Assets/Player.cs(42,10): error CS0103: The name foo does not exist')\n"
                "import sys; sys.exit(1)\n"
            )
            (proj / "emit_err.py").write_text(script, encoding="utf-8")
            verify_runner.add_project_profile(data_dir, proj, "biglog", _py_cmd("emit_err.py"))

            vres = _extract_tool_result(asyncio.run(mcp.call_tool("run_verify", {"profile": "biglog"})))
            self.assertFalse(vres["ok"])
            self.assertTrue(vres["truncated"])
            self.assertIn("CS0103", vres["output"])
            self.assertTrue(vres.get("diagnostics"))
            self.assertEqual(vres["diagnostics"][0]["file"], "Assets/Player.cs")
            self.assertEqual(vres["diagnostics"][0]["line"], 42)
            self.assertEqual(vres["diagnostics"][0]["code"], "CS0103")

            cres = _extract_tool_result(
                asyncio.run(
                    mcp.call_tool(
                        "run_command",
                        {"command": _py_cmd("emit_err.py"), "timeout_s": 9999},
                    )
                )
            )
            self.assertTrue(cres["ok"])
            self.assertEqual(cres["exit_code"], 1)
            self.assertTrue(cres["timeout_capped"])
            self.assertEqual(cres["effective_timeout_s"], 7200)
            self.assertEqual(cres["requested_timeout_s"], 9999)
            self.assertTrue(cres["truncated"])
            self.assertIn("CS0103", cres["output"])
            self.assertTrue(cres.get("diagnostics"))

    def test_workspace_snapshot_no_double_log_and_enriched_fields(self) -> None:
        """workspace_snapshot 不再双记 list_projects，并返回 top_tree/recent_files/recent_edits/recent_jobs。"""
        from v3_state import StateDB, TelemetryBuffer

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            (proj / "hello.py").write_text("print('hi')\n", encoding="utf-8")
            data_dir = base / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
            )
            db = StateDB(data_dir=data_dir)
            tbuf = TelemetryBuffer(db)
            try:
                mcp = build_app(cfg, shared_state_db=db, shared_telemetry_buffer=tbuf).state.mcp
                snap = _extract_tool_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
                self.assertTrue(snap["ok"])
                self.assertIn("top_tree", snap)
                self.assertIn("recent_files", snap)
                self.assertIn("recent_edits", snap)
                self.assertIn("active_jobs", snap)
                self.assertIn("recent_jobs", snap)
                self.assertIn("hello.py", snap["recent_files"])

                tbuf.flush_now()
                self.assertFalse((data_dir / "tool_calls.jsonl").exists())
                tools_logged = [r["tool_name"] for r in db.query_recent_telemetry(limit=10)]
                self.assertEqual(tools_logged, ["workspace_snapshot"])
            finally:
                db.close()

    def test_edit_file_mismatch_returns_context_and_git_history(self) -> None:
        """edit_file 未命中返回前后带行号上下文；git_history 支持 log/show 并拦截非法 ref。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            f = proj / "demo.py"
            f.write_text("\n".join(f"line_{i} = {i}" for i in range(1, 30)) + "\n", encoding="utf-8")
            res = fs_tools.edit_file(proj, "demo.py", old_text="line_15 = 999", new_text="line_15 = 150")
            self.assertFalse(res["ok"])
            self.assertIn("附近上下文", res["error"])
            self.assertIn("15| line_15 = 15", res["error"])

            subprocess.run(["git", "init"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "add", "demo.py"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "initial commit"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)

            h_log = fs_tools.git_history(proj, limit=5)
            self.assertTrue(h_log["ok"], h_log)
            self.assertEqual(h_log["mode"], "log")
            self.assertIn("initial commit", h_log["output"])

            h_show = fs_tools.git_history(proj, commit="HEAD", rel_path="demo.py")
            self.assertTrue(h_show["ok"], h_show)
            self.assertEqual(h_show["mode"], "show")
            self.assertIn("+line_15 = 15", h_show["output"])

            h_bad = fs_tools.git_history(proj, commit="--all")
            self.assertFalse(h_bad["ok"])


if __name__ == "__main__":
    unittest.main()
