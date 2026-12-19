"""P0 阶段能力回归与安全测试（覆盖 T01 / T02 / P0-5 / P0-6）。"""
from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import admin
import fs_tools
import path_guard
from config import GatewayConfig
from redact import redact_secrets
from server import build_app, flush_diag_logs


def _mp_update_projects_worker(projects_file_str: str, worker_id: int, count: int) -> None:
    p = Path(projects_file_str)
    for i in range(count):
        key = f"w{worker_id}_{i}"

        def _mutate(data: dict, k: str = key, wid: int = worker_id) -> dict:
            data.setdefault("projects", {})[k] = f"C:/example/proj/{wid}/{k}"
            return data

        admin.update_projects(p, _mutate)


class GatewayP0Tests(unittest.TestCase):
    def test_t01_sensitive_paths_500_line_limit_and_undo_create(self) -> None:
        """T01：敏感路径补盲、write_file >500 行拒绝覆写、新建文件 undo_edit 可撤回删除。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            data_dir = base / "data"

            (proj / ".git").mkdir()
            sensitive_files = [
                ".git/config",
                ".npmrc",
                ".pypirc",
                "release.keystore",
                "AuthKey_ABC.p8",
                ".netrc",
            ]
            for rel in sensitive_files:
                fp = proj / rel
                fp.write_text("secret=123456\n", encoding="utf-8")
                self.assertTrue(path_guard.is_sensitive_path(proj, fp), f"应拦截敏感路径: {rel}")
                res = fs_tools.read_file(proj, rel)
                self.assertFalse(res["ok"], f"read_file 应拒绝: {rel}")

            # 501 行文件禁止 write_file(overwrite=True)
            big_file = proj / "big.py"
            big_file.write_text("\n".join(f"x_{i} = {i}" for i in range(501)) + "\n", encoding="utf-8")
            ow_fail = fs_tools.write_file(
                proj, "big.py", "x_0 = 999\n", overwrite=True, data_dir=data_dir
            )
            self.assertFalse(ow_fail["ok"])
            self.assertIn("500", ow_fail["error"])

            # 新建文件后 undo_edit 可将其删除
            created = fs_tools.write_file(
                proj, "new_mod.py", "def hello():\n    return 1\n", overwrite=False, data_dir=data_dir
            )
            self.assertTrue(created["ok"], created)
            self.assertTrue((proj / "new_mod.py").is_file())

            undone = fs_tools.undo_edit(data_dir, proj)
            self.assertTrue(undone["ok"], undone)
            self.assertFalse((proj / "new_mod.py").exists())

    def test_t02_multiprocess_projects_lock_and_workspace_snapshot(self) -> None:
        """T02：双进程并发写 projects.json 零坏 JSON；workspace_snapshot 脱敏与不可信标记。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            projects_file = proj / "projects.json"
            admin.save_projects(projects_file, {"projects": {}, "active": "", "recent": [], "default": ""})

            ctx = multiprocessing.get_context("spawn")
            p1 = ctx.Process(target=_mp_update_projects_worker, args=(str(projects_file), 1, 15))
            p2 = ctx.Process(target=_mp_update_projects_worker, args=(str(projects_file), 2, 15))
            p1.start()
            p2.start()
            p1.join(timeout=20)
            p2.join(timeout=20)
            self.assertEqual(p1.exitcode, 0)
            self.assertEqual(p2.exitcode, 0)

            loaded = admin.load_projects(projects_file)
            self.assertEqual(len(loaded["projects"]), 30)

            # 初始化 git 仓库与指令文件，验证 workspace_snapshot
            subprocess.run(["git", "init"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            (proj / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            (proj / "AGENTS.md").write_text(
                "Rules\nOPENAI_API_KEY=sk-testsecret123456789\nAuthorization: Bearer mysecrettoken99\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "pyproject.toml", "AGENTS.md"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "init"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)

            snap = fs_tools.workspace_snapshot(
                proj,
                permissions={"allow_write": True, "enable_dispatch": False},
                verify_profiles=["pytest"],
                projects=[],
                current_project="demo",
            )
            self.assertTrue(snap["ok"])
            self.assertIn("pyproject.toml", snap["manifests"])
            self.assertTrue(snap["git"]["is_git_repo"])
            self.assertEqual(len(snap["git"]["recent_log"]), 1)
            self.assertEqual(len(snap["instruction_files"]), 1)
            instr = snap["instruction_files"][0]
            self.assertEqual(instr["trust_level"], "untrusted_project_data")
            self.assertNotIn("sk-testsecret123456789", instr["content"])
            self.assertNotIn("mysecrettoken99", instr["content"])
            self.assertIn("[REDACTED]", instr["content"])

    def test_p05_search_list_and_python_outline_enhancements(self) -> None:
        """P0-5：search_files(context_lines/files_only/case_sensitive)、list_files(glob/sort_by)、outline_file(Class.method)。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            f1 = proj / "a.py"
            f2 = proj / "b.txt"
            f1.write_text(
                "line1\n"
                "class Outer:\n"
                "    class Inner:\n"
                "        def deep_method(self):\n"
                "            return 'TargetToken'\n"
                "    def outer_method(self):\n"
                "        return 'targettoken'\n",
                encoding="utf-8",
            )
            f2.write_text("TargetToken in txt\n", encoding="utf-8")
            os.utime(f1, (1000, 1000))
            os.utime(f2, (2000, 2000))

            # list_files glob + mtime
            lf = fs_tools.list_files(proj, glob="*.py")
            self.assertTrue(lf["ok"])
            self.assertEqual([e["path"] for e in lf["entries"]], ["a.py"])

            lf_mtime = fs_tools.list_files(proj, sort_by="mtime")
            self.assertTrue(lf_mtime["ok"])
            self.assertEqual(lf_mtime["entries"][0]["path"], "b.txt")

            # search_files case_sensitive + context_lines + files_only
            sf_cs = fs_tools.search_files(proj, "TargetToken", case_sensitive=True, context_lines=1)
            self.assertTrue(sf_cs["ok"])
            self.assertEqual(sf_cs["count"], 2)
            a_hit = next(m for m in sf_cs["matches"] if m["path"] == "a.py")
            self.assertEqual(a_hit["line"], 5)
            self.assertIn("context_before", a_hit)
            self.assertIn("context_after", a_hit)

            sf_files = fs_tools.search_files(proj, "TargetToken", case_sensitive=False, files_only=True)
            self.assertTrue(sf_files["ok"])
            self.assertEqual(set(sf_files["files"]), {"a.py", "b.txt"})

            # outline_file Python ClassName.method
            out = fs_tools.outline_file(proj, "a.py")
            self.assertTrue(out["ok"])
            names = [s["name"] for s in out["symbols"]]
            self.assertEqual(names, ["Outer", "Outer.Inner", "Outer.Inner.deep_method", "Outer.outer_method"])

    def test_p06_tool_calls_telemetry_and_redact(self) -> None:
        """P0-6：StateDB.tool_telemetry 埋点落库与统一凭据脱敏覆盖（不再写 tool_calls.jsonl）。"""
        from v3_state import StateDB, TelemetryBuffer

        sample = "https://alice:s3cr3t@example.com ghp_1234567890abcdef AIzaSyDummyKey123456"
        redacted = redact_secrets(sample)
        self.assertNotIn("s3cr3t", redacted)
        self.assertNotIn("ghp_1234567890abcdef", redacted)
        self.assertNotIn("AIzaSyDummyKey123456", redacted)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            data_dir = base / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="test-password",
                allow_write=True,
                enable_dispatch=False,
            )
            db = StateDB(data_dir=data_dir)
            tbuf = TelemetryBuffer(db)
            try:
                app = build_app(cfg, shared_state_db=db, shared_telemetry_buffer=tbuf)
                mcp = app.state.mcp
                asyncio.run(mcp.call_tool("workspace_snapshot", {}))
                tbuf.flush_now()

                self.assertFalse((data_dir / "tool_calls.jsonl").exists())
                rows = db.query_recent_telemetry(limit=10)
                self.assertGreaterEqual(len(rows), 1)
                last = rows[0]
                self.assertEqual(last["tool_name"], "workspace_snapshot")
                self.assertEqual(last["ok"], 1)
                for field in ("ts", "tool_name", "tool_ms", "ok", "error_code", "req_chars", "resp_chars"):
                    self.assertIn(field, last)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
