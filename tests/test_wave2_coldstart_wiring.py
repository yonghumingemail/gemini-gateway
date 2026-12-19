"""Wave 2 冷启动与符号索引网关接线集成测试（模块 C）。"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import fs_read
import fs_tools
import verify_runner
from config import GatewayConfig
from server import build_app, flush_diag_logs
from v3_index import IndexDaemon, SymbolIndex
from v3_state.db import StateDB


def _parse_mcp_result(raw: object) -> dict:
    """兼容 FastMCP call_tool 返回 (content_list, structured_dict) 或 list[TextContent]。"""
    if isinstance(raw, tuple) and len(raw) == 2:
        if isinstance(raw[1], dict):
            return raw[1]
        raw = raw[0]
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, list) and raw:
        first = raw[0]
        text = getattr(first, "text", None)
        if isinstance(text, str):
            return json.loads(text)
    raise AssertionError(f"无法解析 MCP 工具返回值: {raw!r}")


def _write_projects_json(projects_file: Path, projects: dict[str, Path], default: str) -> None:
    payload = {
        "default": default,
        "active": default,
        "projects": {k: str(v) for k, v in projects.items()},
    }
    projects_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


class Wave2ColdstartWiringTests(unittest.TestCase):
    def tearDown(self) -> None:
        fs_read.invalidate_snapshot_cache()
        flush_diag_logs()

    def test_1_cross_project_workspace_snapshot_strict_isolation(self) -> None:
        """跨项目 workspace_snapshot(project=...)：verify_profiles / recent_edits / recent_jobs / permissions 严格零交集隔离。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj_a = base / "proj_a"
            proj_b = base / "proj_b"
            data_dir = base / "data"
            projects_file = base / "projects.json"
            (proj_a / "src").mkdir(parents=True)
            (proj_b / "lib").mkdir(parents=True)
            data_dir.mkdir(parents=True)

            (proj_a / "src" / "alpha.py").write_text("def alpha_fn():\n    return 1\n", encoding="utf-8")
            (proj_b / "lib" / "beta.py").write_text("def beta_fn():\n    return 2\n", encoding="utf-8")
            _write_projects_json(projects_file, {"projA": proj_a, "projB": proj_b}, default="projA")

            # 为 A 与 B 分别配置互不相交的 verify_profiles
            self.assertIsNone(verify_runner.add_project_profile(data_dir, proj_a, "lint_a", "echo a1"))
            self.assertIsNone(verify_runner.add_project_profile(data_dir, proj_a, "unit_a", "echo a2"))
            self.assertIsNone(verify_runner.add_project_profile(data_dir, proj_b, "build_b", "echo b1"))

            # 为 A 与 B 分别写入备份记录（recent_edits）
            fs_tools.write_file(proj_a, "src/edit_a.py", "x = 1\n", data_dir=data_dir)
            fs_tools.write_file(proj_b, "lib/edit_b.py", "y = 2\n", data_dir=data_dir)

            cfg = GatewayConfig(
                project_root=proj_a,
                data_dir=data_dir,
                allow_write=True,
                enable_dispatch=True,
                public_base_url="http://127.0.0.1:8787",
            )
            cfg.arm_exec()

            state_db = StateDB(data_dir=data_dir)
            daemon = IndexDaemon(enable_watcher=False)
            sym_idx = SymbolIndex()
            try:
                app = build_app(
                    cfg,
                    projects_file=projects_file,
                    shared_state_db=state_db,
                    shared_index_daemon=daemon,
                    shared_symbol_index=sym_idx,
                )
                mcp = app.state.mcp
                jm = app.state.job_manager

                # 构造归属不同 project_root 的作业记录（验证即使落盘 meta 也严格按 project_root 隔离）
                now = time.time()
                for jid, root_dir, proj_label, cmd in (
                    ("job_a_1", proj_a, "projA", "pytest tests/a"),
                    ("job_b_1", proj_b, "projB", "cargo test b"),
                ):
                    jdir = jm.jobs_dir / jid
                    jdir.mkdir(parents=True, exist_ok=True)
                    meta = {
                        "job_id": jid,
                        "kind": "verify",
                        "profile": "p",
                        "project_root": str(Path(os.path.realpath(root_dir))),
                        "project_name": proj_label,
                        "command": cmd,
                        "state": "completed",
                        "exit_code": 0,
                        "duration_ms": 12,
                        "created_at": now,
                    }
                    (jdir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
                    if jm._state_db is not None:
                        jm._state_db.record_job(
                            {
                                "job_id": jid,
                                "channel_id": "gemini",
                                "project_name": proj_label,
                                "kind": "verify",
                                "profile": "p",
                                "command": cmd,
                                "exec_mode": "verify",
                                "project_root": str(Path(os.path.realpath(root_dir))),
                                "cwd": str(Path(os.path.realpath(root_dir))),
                                "state": "completed",
                                "exit_code": 0,
                                "created_at": now,
                                "finished_at": now + 0.01,
                                "duration_ms": 12,
                            },
                            wait=True,
                        )

                with mock.patch.object(daemon, "schedule_symbol_backfill", wraps=daemon.schedule_symbol_backfill) as spy_backfill:
                    snap_a = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
                    snap_b = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {"project": "projB"})))
                    snap_bad = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {"project": "unknown_proj"})))

                self.assertTrue(snap_a["ok"])
                self.assertTrue(snap_b["ok"])
                self.assertFalse(snap_bad["ok"])

                # 确认触发了后台符号回填预约
                called_roots = [os.path.normcase(os.path.realpath(c.args[0])) for c in spy_backfill.call_args_list]
                self.assertIn(os.path.normcase(os.path.realpath(proj_a)), called_roots)
                self.assertIn(os.path.normcase(os.path.realpath(proj_b)), called_roots)

                # 目标项目名严格区分
                self.assertEqual(snap_a["current_project"], "projA")
                self.assertEqual(snap_b["current_project"], "projB")

                # verify_profiles 零交集
                self.assertEqual(snap_a["verify_profiles"], ["lint_a", "unit_a"])
                self.assertEqual(snap_b["verify_profiles"], ["build_b"])
                self.assertEqual(set(snap_a["verify_profiles"]) & set(snap_b["verify_profiles"]), set())

                # recent_edits 零交集
                edits_a = {e["rel_path"] for e in snap_a["recent_edits"]}
                edits_b = {e["rel_path"] for e in snap_b["recent_edits"]}
                self.assertEqual(edits_a, {"src/edit_a.py"})
                self.assertEqual(edits_b, {"lib/edit_b.py"})
                self.assertEqual(edits_a & edits_b, set())

                # recent_jobs 零交集
                jobs_a = {j["job_id"] for j in snap_a["recent_jobs"]}
                jobs_b = {j["job_id"] for j in snap_b["recent_jobs"]}
                self.assertEqual(jobs_a, {"job_a_1"})
                self.assertEqual(jobs_b, {"job_b_1"})
                self.assertEqual(jobs_a & jobs_b, set())

                # permissions 严格按目标项目隔离（projB 未开独立写权限）
                self.assertTrue(snap_a["permissions"]["allow_write"])
                self.assertTrue(snap_a["permissions"]["exec_armed"])
                self.assertTrue(snap_a["permissions"]["enable_dispatch"])

                self.assertFalse(snap_b["permissions"]["allow_write"])
                self.assertFalse(snap_b["permissions"]["writable"])
                self.assertFalse(snap_b["permissions"]["write_enabled"])
                self.assertFalse(snap_b["permissions"]["exec_armed"])
                self.assertFalse(snap_b["permissions"]["enable_dispatch"])
            finally:
                daemon.shutdown()
                state_db.close()

    def test_2_find_symbol_wiring_runtime_binding_and_empty_hint(self) -> None:
        """find_symbol MCP 工具注册、Runtime 绑定、跨项目隔离、空命中 hint 与回填触发。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj_a = base / "proj_a"
            proj_b = base / "proj_b"
            data_dir = base / "data"
            projects_file = base / "projects.json"
            proj_a.mkdir(parents=True)
            proj_b.mkdir(parents=True)
            data_dir.mkdir(parents=True)

            (proj_a / "service.py").write_text(
                "class OrderService:\n    def create_order(self):\n        return True\n",
                encoding="utf-8",
            )
            (proj_b / "worker.py").write_text(
                "class PaymentWorker:\n    def settle_payment(self):\n        return True\n",
                encoding="utf-8",
            )
            _write_projects_json(projects_file, {"projA": proj_a, "projB": proj_b}, default="projA")

            cfg = GatewayConfig(
                project_root=proj_a,
                data_dir=data_dir,
                allow_write=True,
                enable_dispatch=False,
                public_base_url="http://127.0.0.1:8787",
            )

            state_db = StateDB(data_dir=data_dir)
            daemon = IndexDaemon(enable_watcher=False)
            sym_idx = SymbolIndex()
            try:
                app = build_app(
                    cfg,
                    projects_file=projects_file,
                    shared_state_db=state_db,
                    shared_index_daemon=daemon,
                    shared_symbol_index=sym_idx,
                )
                mcp = app.state.mcp

                # 1) 默认工具集保留项目范围内的文件工具和工作流指南
                tools = asyncio.run(mcp.list_tools())
                tool_names = {t.name for t in tools}
                self.assertIn("find_symbol", tool_names)
                self.assertNotIn("list_local_drives", tool_names)
                self.assertTrue({"list_files", "search_files", "read_file", "read_files", "outline_file"} <= tool_names)
                self.assertIn("get_workflow_guide", tool_names)
                self.assertEqual(len(tool_names), 26)

                # 2) 验证 Runtime 已自动绑定 StateDB 与符号回填
                self.assertIs(sym_idx._state_db, state_db)
                self.assertIs(daemon._state_db, state_db)
                self.assertIs(daemon._symbol_index, sym_idx)
                self.assertTrue(daemon._enable_symbol_backfill)

                # 3) 未入库前空命中应返回规范 hint，并触发后台回填
                with mock.patch.object(daemon, "schedule_symbol_backfill", wraps=daemon.schedule_symbol_backfill) as spy_bf:
                    miss = _parse_mcp_result(asyncio.run(mcp.call_tool("find_symbol", {"pattern": "NoSuchSymbol"})))
                self.assertEqual(
                    miss,
                    {
                        "ok": True,
                        "count": 0,
                        "symbols": [],
                        "hint": "未命中已索引符号，请改用 search_files(pattern=...)",
                    },
                )
                self.assertGreaterEqual(spy_bf.call_count, 1)

                # 4) 持久化符号后，按项目隔离检索命中
                sym_idx.persist_file_symbols(proj_a, ["service.py"], wait=True)
                sym_idx.persist_file_symbols(proj_b, ["worker.py"], wait=True)

                hit_a = _parse_mcp_result(asyncio.run(mcp.call_tool("find_symbol", {"pattern": "OrderService"})))
                self.assertTrue(hit_a["ok"])
                self.assertGreaterEqual(hit_a["count"], 1)
                self.assertEqual(hit_a["symbols"][0]["name"], "OrderService")
                self.assertEqual(hit_a["symbols"][0]["_freshness"], "fresh")

                # projA 中查不到 projB 的符号
                cross_miss = _parse_mcp_result(asyncio.run(mcp.call_tool("find_symbol", {"pattern": "PaymentWorker"})))
                self.assertEqual(cross_miss["count"], 0)
                self.assertEqual(cross_miss["hint"], "未命中已索引符号，请改用 search_files(pattern=...)")

                # 传 project="projB" 精准命中 projB 符号
                hit_b = _parse_mcp_result(
                    asyncio.run(mcp.call_tool("find_symbol", {"pattern": "PaymentWorker", "project": "projB"}))
                )
                self.assertTrue(hit_b["ok"])
                self.assertGreaterEqual(hit_b["count"], 1)
                self.assertEqual(hit_b["symbols"][0]["name"], "PaymentWorker")

                # 未知项目返回 ok=False
                bad_proj = _parse_mcp_result(
                    asyncio.run(mcp.call_tool("find_symbol", {"pattern": "OrderService", "project": "ghost"}))
                )
                self.assertFalse(bad_proj["ok"])
            finally:
                daemon.shutdown()
                state_db.close()

    def test_3_write_operations_invalidate_snapshot_cache(self) -> None:
        """写操作（write_file / edit_file / delete_file）成功执行后必须联动失效 snapshot 缓存。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            projects_file = base / "projects.json"
            proj.mkdir(parents=True)
            data_dir.mkdir(parents=True)
            (proj / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            _write_projects_json(projects_file, {"proj": proj}, default="proj")

            cfg = GatewayConfig(
                project_root=proj,
                data_dir=data_dir,
                allow_write=True,
                public_base_url="http://127.0.0.1:8787",
            )
            app = build_app(cfg, projects_file=projects_file)
            mcp = app.state.mcp

            # 确认 fs_tools 已 re-export invalidate_snapshot_cache
            self.assertIs(fs_tools.invalidate_snapshot_cache, fs_read.invalidate_snapshot_cache)

            # 首次快照冷生成，二次快照命中缓存
            s1 = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
            self.assertTrue(s1["ok"])
            self.assertFalse(s1.get("cached", False))

            s2 = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
            self.assertTrue(s2["ok"])
            self.assertTrue(s2.get("cached", False))

            # edit_file 后应自动失效缓存
            ed = _parse_mcp_result(
                asyncio.run(
                    mcp.call_tool(
                        "edit_file",
                        {"rel_path": "app.py", "old_text": "VALUE = 1", "new_text": "VALUE = 2"},
                    )
                )
            )
            self.assertTrue(ed["ok"])

            s3 = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
            self.assertTrue(s3["ok"])
            self.assertFalse(s3.get("cached", False))

            # 再次命中缓存后，write_file 新建文件也应自动失效缓存
            s4 = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
            self.assertTrue(s4.get("cached", False))

            wf = _parse_mcp_result(
                asyncio.run(
                    mcp.call_tool(
                        "write_file",
                        {"rel_path": "new_mod.py", "content": "def f():\n    return 0\n"},
                    )
                )
            )
            self.assertTrue(wf["ok"])

            s5 = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
            self.assertTrue(s5["ok"])
            self.assertFalse(s5.get("cached", False))

            # delete_file 后也应自动失效缓存
            s6 = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
            self.assertTrue(s6.get("cached", False))

            df = _parse_mcp_result(asyncio.run(mcp.call_tool("delete_file", {"rel_path": "new_mod.py"})))
            self.assertTrue(df["ok"])

            s7 = _parse_mcp_result(asyncio.run(mcp.call_tool("workspace_snapshot", {})))
            self.assertTrue(s7["ok"])
            self.assertFalse(s7.get("cached", False))


if __name__ == "__main__":
    unittest.main()
