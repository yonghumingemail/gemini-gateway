"""Phase 2-D 全链路接线回归测试（IndexDaemon / SymbolIndex / RYOW / git_inspect / Host 共享）。"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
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
import v3_index
from config import GatewayConfig
from gateway_host import build_v3_host_app
from server import build_app, flush_diag_logs
from v3_index import IndexDaemon, IndexState, SymbolIndex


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


def _wait_index_ready(daemon: IndexDaemon, project_root: Path, timeout_s: float = 5.0) -> None:
    """触发预热并等待指定项目索引进入 READY 态。"""
    daemon.query_list_files(project_root)
    idx = daemon.get_index(project_root, create=False)
    assert idx is not None, "IndexDaemon 未创建项目索引"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if idx.state == IndexState.READY:
            return
        time.sleep(0.02)
    raise AssertionError(f"IndexDaemon 预热超时，当前状态: {idx.state}")


class Phase2WiringTests(unittest.TestCase):
    def test_0_v3_index_public_exports(self) -> None:
        expected = {
            "IndexState",
            "FileEntry",
            "ProjectFileIndex",
            "IndexDaemon",
            "is_index_daemon_enabled",
            "SymbolRecord",
            "SymbolIndex",
            "is_treesitter_enabled",
            "git_inspect",
            "get_git_status_fast",
        }
        self.assertTrue(expected.issubset(set(v3_index.__all__)))
        for name in expected:
            self.assertTrue(hasattr(v3_index, name), f"v3_index 缺少导出 {name}")

    def test_1_list_files_and_workspace_snapshot_index_hit_and_fallback(self) -> None:
        """① list_files / workspace_snapshot 命中 IndexDaemon 与 GW_ENABLE_INDEX_DAEMON=0 无感降级。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            (proj / "src").mkdir()
            (proj / "src" / "main.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
            (proj / "README.md").write_text("# Demo\n", encoding="utf-8")
            (proj / "ignored.meta").write_text("guid: 123\n", encoding="utf-8")

            daemon = IndexDaemon(enable_watcher=False)
            try:
                _wait_index_ready(daemon, proj)

                # list_files 命中 IndexDaemon
                res = fs_read.list_files(proj, index_daemon=daemon)
                self.assertTrue(res["ok"])
                self.assertEqual(res.get("engine"), "index_daemon")
                paths = {e["path"] for e in res["entries"]}
                self.assertIn("src/main.py", paths)
                self.assertIn("README.md", paths)

                # workspace_snapshot 命中 IndexDaemon
                snap = fs_read.workspace_snapshot(proj, index_daemon=daemon)
                self.assertTrue(snap["ok"])
                self.assertEqual(snap["recent_files_scope"], "index_complete")
                self.assertFalse(snap["recent_files_truncated"])
                self.assertIn("src/main.py", snap["recent_files"])
                self.assertNotIn("ignored.meta", snap["recent_files"])

                # GW_ENABLE_INDEX_DAEMON=0 时无感降级回落原逻辑
                with mock.patch.dict(os.environ, {"GW_ENABLE_INDEX_DAEMON": "0"}):
                    fb_list = fs_read.list_files(proj, index_daemon=daemon)
                    self.assertTrue(fb_list["ok"])
                    self.assertIsNone(fb_list.get("engine"))
                    self.assertIn("src/main.py", {e["path"] for e in fb_list["entries"]})

                    fb_snap = fs_read.workspace_snapshot(proj, index_daemon=daemon)
                    self.assertTrue(fb_snap["ok"])
                    self.assertNotEqual(fb_snap["recent_files_scope"], "index_complete")
                    self.assertIn("depth<=6", fb_snap["recent_files_scope"])
            finally:
                daemon.shutdown()

    def test_2_ryow_end_to_end_edit_write_delete_and_symbol_invalidation(self) -> None:
        """② RYOW 端到端：write_file / edit_file / delete_file 后立即 list_files 与 read_file(symbol=...) 一致。"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            proj = td_path / "proj"
            proj.mkdir()
            (proj / "Player.cs").write_text(
                "public class Player\n"
                "{\n"
                "    public int TakeDamage(int amount)\n"
                "    {\n"
                "        return amount;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=td_path / "data",
                login_password="test-password",
                allow_write=True,
                enable_dispatch=False,
            )

            async def _run() -> None:
                app = build_app(cfg)
                mcp = app.state.mcp
                async with app.router.lifespan_context(app):
                    daemon = app.state.index_daemon
                    sym_index = app.state.symbol_index
                    self.assertIsInstance(daemon, IndexDaemon)
                    self.assertIsInstance(sym_index, SymbolIndex)

                    _wait_index_ready(daemon, proj)

                    # 先通过 read_file(symbol="Player.TakeDamage") 预热 SymbolIndex 缓存
                    r1 = _parse_mcp_result(
                        await mcp.call_tool(
                            "read_file",
                            {"rel_path": "Player.cs", "symbol": "Player.TakeDamage"},
                        )
                    )
                    self.assertTrue(r1["ok"])
                    self.assertTrue(r1["symbol_found"])
                    self.assertIn("return amount;", r1["content"])
                    self.assertEqual(sym_index.stats()["cached_files"], 1)

                    # edit_file 后 SymbolIndex 缓存应被立即失效，且 read_file 立刻读到最新内容
                    e1 = _parse_mcp_result(
                        await mcp.call_tool(
                            "edit_file",
                            {
                                "rel_path": "Player.cs",
                                "old_text": "return amount;",
                                "new_text": "return amount * 2;",
                            },
                        )
                    )
                    self.assertTrue(e1["ok"])
                    self.assertEqual(sym_index.stats()["cached_files"], 0)

                    r2 = _parse_mcp_result(
                        await mcp.call_tool(
                            "read_file",
                            {"rel_path": "Player.cs", "symbol": "Player.TakeDamage"},
                        )
                    )
                    self.assertTrue(r2["ok"])
                    self.assertTrue(r2["symbol_found"])
                    self.assertIn("return amount * 2;", r2["content"])

                    # write_file 新建文件后立即 list_files（走 index_daemon）可见
                    w1 = _parse_mcp_result(
                        await mcp.call_tool(
                            "write_file",
                            {
                                "rel_path": "fresh.py",
                                "content": "def ping():\n    return 'pong'\n",
                            },
                        )
                    )
                    self.assertTrue(w1["ok"])

                    l1 = _parse_mcp_result(await mcp.call_tool("list_files", {}))
                    self.assertTrue(l1["ok"])
                    self.assertEqual(l1.get("engine"), "index_daemon")
                    self.assertIn("fresh.py", {e["path"] for e in l1["entries"]})

                    # delete_file 后立即 list_files（走 index_daemon）不可见
                    d1 = _parse_mcp_result(
                        await mcp.call_tool("delete_file", {"rel_path": "fresh.py"})
                    )
                    self.assertTrue(d1["ok"])

                    l2 = _parse_mcp_result(await mcp.call_tool("list_files", {}))
                    self.assertTrue(l2["ok"])
                    self.assertEqual(l2.get("engine"), "index_daemon")
                    self.assertNotIn("fresh.py", {e["path"] for e in l2["entries"]})

                # 退出 lifespan 后释放目录句柄，项目索引进入 EVICTED
                idx = daemon.get_index(proj, create=False)
                self.assertIsNotNone(idx)
                self.assertEqual(idx.state, IndexState.EVICTED)

            asyncio.run(_run())

    def test_3_git_inspect_mcp_registration_schema_and_execution(self) -> None:
        """③ git_inspect MCP 工具注册、只读注解、零 $defs/$ref Schema 校验与实测调用。"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            proj = td_path / "repo"
            proj.mkdir()
            subprocess.run(["git", "init"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            (proj / "app.py").write_text("print('v1')\n", encoding="utf-8")
            subprocess.run(["git", "add", "app.py"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "init"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            (proj / "app.py").write_text("print('v2')\n", encoding="utf-8")

            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=td_path / "data",
                login_password="test-password",
                allow_write=False,
                enable_dispatch=False,
            )
            app = build_app(cfg)
            mcp = app.state.mcp
            tools = asyncio.run(mcp.list_tools())
            by_name = {t.name: t for t in tools}

            # 灰度期保留既有 git_status / git_diff / git_history，同时注册 git_inspect
            for legacy_name in ("git_status", "git_diff", "git_history", "git_inspect"):
                self.assertIn(legacy_name, by_name)

            gi = by_name["git_inspect"]
            self.assertIsNotNone(gi.annotations)
            self.assertIs(gi.annotations.readOnlyHint, True)
            self.assertIs(gi.annotations.destructiveHint, False)
            self.assertIs(gi.annotations.idempotentHint, True)
            self.assertIs(gi.annotations.openWorldHint, False)

            dumped = json.dumps([t.model_dump() for t in tools], ensure_ascii=False)
            self.assertNotIn('"$defs"', dumped)
            self.assertNotIn('"$ref"', dumped)

            res = _parse_mcp_result(
                asyncio.run(
                    mcp.call_tool(
                        "git_inspect",
                        {"sections": ["status", "diff_stat", "log"], "log_limit": 5},
                    )
                )
            )
            self.assertTrue(res["ok"])
            self.assertIn("status", res)
            self.assertIn("diff_stat", res)
            self.assertIn("log", res)
            self.assertFalse(res["status"]["clean"])
            flush_diag_logs()

    def test_4_host_app_shared_index_daemon_and_lifespan_eviction(self) -> None:
        """④ build_v3_host_app 双通道共享同一 IndexDaemon/SymbolIndex 且退出 lifespan 后全部 EVICTED。"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            proj = td_path / "proj"
            proj.mkdir()
            (proj / "hello.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")

            cfg_a = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=td_path / "data_a",
                login_password="test-password",
                allow_write=True,
                enable_dispatch=False,
            )
            cfg_b = GatewayConfig(
                public_base_url="http://127.0.0.1:8787/gpt",
                project_root=proj,
                data_dir=td_path / "data_b",
                login_password="test-password",
                allow_write=True,
                enable_dispatch=False,
            )

            async def _run() -> None:
                host_app = build_v3_host_app(cfg_a, cfg_b)
                shared_daemon = host_app.state.index_daemon
                shared_sym = host_app.state.symbol_index
                self.assertIsInstance(shared_daemon, IndexDaemon)
                self.assertIsInstance(shared_sym, SymbolIndex)
                self.assertIs(host_app.state.app_a.state.index_daemon, shared_daemon)
                self.assertIs(host_app.state.app_b.state.index_daemon, shared_daemon)
                self.assertIs(host_app.state.app_a.state.symbol_index, shared_sym)
                self.assertIs(host_app.state.app_b.state.symbol_index, shared_sym)

                async with host_app.router.lifespan_context(host_app):
                    _wait_index_ready(shared_daemon, proj)
                    idx = shared_daemon.get_index(proj, create=False)
                    self.assertIsNotNone(idx)
                    self.assertEqual(idx.state, IndexState.READY)

                    # 通道 A / B 均直接命中同一份共享内存索引
                    res_a = _parse_mcp_result(
                        await host_app.state.app_a.state.mcp.call_tool("list_files", {})
                    )
                    res_b = _parse_mcp_result(
                        await host_app.state.app_b.state.mcp.call_tool("list_files", {})
                    )
                    self.assertEqual(res_a.get("engine"), "index_daemon")
                    self.assertEqual(res_b.get("engine"), "index_daemon")

                # 退出宿主 lifespan 后，所有项目索引统一进入 EVICTED
                idx_after = shared_daemon.get_index(proj, create=False)
                self.assertIsNotNone(idx_after)
                self.assertEqual(idx_after.state, IndexState.EVICTED)

            asyncio.run(_run())

    def test_5_ryow_batch_edit_move_file_meta_and_partial_undo_edit(self) -> None:
        """⑤ batch_edit / move_file（含 .meta）/ undo_edit 部分失败还原均立即触发 RYOW 刷新。"""
        self._check_ryow_batch_edit_move_and_partial_undo()

    def test_6_ryow_contents_survive_late_watcher_batch(self) -> None:
        self._check_ryow_batch_edit_move_and_partial_undo(late_watcher_batch=True)

    def _check_ryow_batch_edit_move_and_partial_undo(self, *, late_watcher_batch: bool = False) -> None:
        import server as server_mod

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            proj = td_path / "proj"
            proj.mkdir()
            (proj / "a.py").write_text("def alpha():\n    return 'a_v1'\n", encoding="utf-8")
            (proj / "b.py").write_text("def beta():\n    return 'b_v1'\n", encoding="utf-8")
            (proj / "Assets").mkdir()
            (proj / "Assets" / "Old.cs").write_text("public class Old {}\n", encoding="utf-8")
            (proj / "Assets" / "Old.cs.meta").write_text("fileFormatVersion: 2\nguid: abc\n", encoding="utf-8")

            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=td_path / "data",
                login_password="test-password",
                allow_write=True,
                enable_dispatch=False,
            )

            async def _run() -> None:
                app = build_app(cfg)
                mcp = app.state.mcp
                async with app.router.lifespan_context(app):
                    daemon = app.state.index_daemon
                    sym_index = app.state.symbol_index
                    _wait_index_ready(daemon, proj)

                    # 1) 预热 a.py 与 b.py 的 SymbolIndex 缓存后执行 batch_edit
                    ra0 = _parse_mcp_result(
                        await mcp.call_tool("read_file", {"rel_path": "a.py", "symbol": "alpha"})
                    )
                    rb0 = _parse_mcp_result(
                        await mcp.call_tool("read_file", {"rel_path": "b.py", "symbol": "beta"})
                    )
                    self.assertIn("a_v1", ra0["content"])
                    self.assertIn("b_v1", rb0["content"])
                    self.assertEqual(sym_index.stats()["cached_files"], 2)

                    be = _parse_mcp_result(
                        await mcp.call_tool(
                            "batch_edit",
                            {
                                "files": [
                                    {"path": "a.py", "old_text": "'a_v1'", "new_text": "'a_v2'"},
                                    {"path": "b.py", "old_text": "'b_v1'", "new_text": "'b_v2'"},
                                ]
                            },
                        )
                    )
                    self.assertTrue(be["ok"])
                    self.assertEqual(sym_index.stats()["cached_files"], 0)

                    ra1 = _parse_mcp_result(
                        await mcp.call_tool("read_file", {"rel_path": "a.py", "symbol": "alpha"})
                    )
                    rb1 = _parse_mcp_result(
                        await mcp.call_tool("read_file", {"rel_path": "b.py", "symbol": "beta"})
                    )
                    self.assertIn("a_v2", ra1["content"])
                    self.assertIn("b_v2", rb1["content"])

                    # 2) move_file（含 .meta 同步迁移）立即刷新 IndexDaemon
                    mv = _parse_mcp_result(
                        await mcp.call_tool(
                            "move_file",
                            {
                                "src_path": "Assets/Old.cs",
                                "dst_path": "Assets/New.cs",
                                "sync_unity_meta": True,
                            },
                        )
                    )
                    self.assertTrue(mv["ok"])
                    self.assertTrue(mv.get("meta_moved"))

                    lf = _parse_mcp_result(await mcp.call_tool("list_files", {}))
                    self.assertTrue(lf["ok"])
                    self.assertEqual(lf.get("engine"), "index_daemon")
                    paths = {e["path"] for e in lf["entries"]}
                    self.assertIn("Assets/New.cs", paths)
                    self.assertIn("Assets/New.cs.meta", paths)
                    self.assertNotIn("Assets/Old.cs", paths)
                    self.assertNotIn("Assets/Old.cs.meta", paths)

                    # 3) undo_edit 部分失败还原（ok=False 但 restored 非空）仍须触发 RYOW 刷新
                    if late_watcher_batch:
                        # Replay a real watch handler batch after synchronous invalidation and re-read.
                        # Cache occupancy is not a contract when another invalidation can arrive.
                        idx = daemon.get_index(proj, create=False)
                        self.assertIsNotNone(idx)
                        replayed = []
                        daemon.register_symbol_invalidator(lambda _root, changed: replayed.extend(changed))
                        idx._handle_watch_batch(["a.py", "b.py"])
                        self.assertCountEqual(replayed, ["a.py", "b.py"])
                        for rel, symbol, expected in (("a.py", "alpha", "a_v2"), ("b.py", "beta", "b_v2")):
                            read = _parse_mcp_result(
                                await mcp.call_tool("read_file", {"rel_path": rel, "symbol": symbol})
                            )
                            self.assertTrue(read["ok"])
                            self.assertIn(expected, read["content"])
                    else:
                        self.assertGreaterEqual(sym_index.stats()["cached_files"], 1)

                    def _partial_undo_stub(_data_dir: Path, target_root: Path, target_id: str = "") -> dict:
                        # 模拟 a.py 已写回旧内容，但 b.py 还原失败导致整体 ok=False
                        (target_root / "a.py").write_text(
                            "def alpha():\n    return 'a_v1'\n", encoding="utf-8"
                        )
                        return {
                            "ok": False,
                            "error": "部分文件还原失败",
                            "restored": [{"path": "a.py", "action": "restored"}],
                            "failed": [{"path": "b.py", "error": "mock permission denied"}],
                        }

                    with mock.patch.object(server_mod.fs_tools, "undo_edit", side_effect=_partial_undo_stub):
                        u_res = _parse_mcp_result(await mcp.call_tool("undo_edit", {}))
                    self.assertFalse(u_res["ok"])
                    self.assertEqual(len(u_res.get("restored", [])), 1)
                    if not late_watcher_batch:
                        # a.py has been evicted immediately; b.py remains cached.
                        self.assertEqual(sym_index.stats()["cached_files"], 1)

                    ra2 = _parse_mcp_result(
                        await mcp.call_tool("read_file", {"rel_path": "a.py", "symbol": "alpha"})
                    )
                    self.assertTrue(ra2["ok"])
                    self.assertIn("a_v1", ra2["content"])

                    rb2 = _parse_mcp_result(
                        await mcp.call_tool("read_file", {"rel_path": "b.py", "symbol": "beta"})
                    )
                    self.assertTrue(rb2["ok"])
                    self.assertIn("b_v2", rb2["content"])

            # Only this app gets a test-controlled watcher; its lifespan still owns the daemon.
            with mock.patch.object(server_mod, "IndexDaemon", side_effect=lambda: IndexDaemon(enable_watcher=False)):
                asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
