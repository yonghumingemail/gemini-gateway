# === FILE: tests/test_wave1_hotpath_cache.py ===
"""Wave 1-3 定向单测：projects.json 只读快照与无变更跳过写盘、/health 热路径缓存、
verify_profiles / shutil.which / build_exec_env 缓存与失效。"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import admin as admin_mod
import exec_runner as exec_runner_mod
import server as server_mod
import verify_runner as verify_runner_mod
from config import GatewayConfig


def _extract_tool_result(raw):
    if isinstance(raw, tuple) and len(raw) == 2 and isinstance(raw[1], dict):
        return raw[1]
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, list) and raw and hasattr(raw[0], "text"):
        return json.loads(raw[0].text)
    raise AssertionError(f"无法解析工具返回: {raw!r}")


class Wave1HotpathCacheTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. projects.json 内存只读快照：命中、只读防污染、外部修改自动失效
    # ------------------------------------------------------------------
    def test_projects_snapshot_cache_hit_readonly_and_external_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pfile = root / "projects.json"
            admin_mod.save_projects(
                pfile,
                {"projects": {"alpha": str(root)}, "active": "alpha", "recent": [], "default": "alpha"},
            )

            # save_projects 后已主动刷新快照，直接命中缓存无需再读盘
            with mock.patch.object(
                admin_mod, "_read_projects_unlocked", side_effect=AssertionError("应命中内存只读快照")
            ):
                snap = admin_mod.get_projects_snapshot_if_fresh(pfile)
                self.assertIsNotNone(snap)
                assert snap is not None
                self.assertEqual(snap["projects"]["alpha"], str(root))
                self.assertEqual(snap["active"], "alpha")

                snap2 = admin_mod.load_projects_snapshot(pfile)
                self.assertIs(snap2, snap)

            # 快照应为只读视图，禁止调用方原地污染
            with self.assertRaises(TypeError):
                snap["active"] = "mutated"  # type: ignore[index]
            with self.assertRaises(TypeError):
                snap["projects"]["alpha"] = "mutated"  # type: ignore[index]

            # 模拟外部进程/手工修改 projects.json，按 (mtime_ns, size) 自动失效刷新
            ext_payload = {
                "projects": {"alpha": str(root), "beta": str(root / "beta_dir")},
                "active": "beta",
                "recent": [],
                "default": "beta",
            }
            pfile.write_text(json.dumps(ext_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            self.assertIsNone(admin_mod.get_projects_snapshot_if_fresh(pfile))
            refreshed = admin_mod.load_projects_snapshot(pfile)
            self.assertEqual(refreshed["active"], "beta")
            self.assertIn("beta", refreshed["projects"])

    # ------------------------------------------------------------------
    # 2. update_projects 在内容无实质变更时跳过写盘
    # ------------------------------------------------------------------
    def test_update_projects_skips_disk_write_when_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pfile = root / "projects.json"
            admin_mod.save_projects(
                pfile,
                {"projects": {"alpha": str(root)}, "active": "alpha", "recent": [], "default": "alpha"},
            )
            st_before = pfile.stat()

            with mock.patch.object(
                admin_mod, "_write_projects_unlocked", wraps=admin_mod._write_projects_unlocked
            ) as spy_write:
                res_same = admin_mod.update_projects(pfile, lambda d: d)
                self.assertEqual(res_same["active"], "alpha")
                self.assertEqual(spy_write.call_count, 0)
                self.assertEqual(pfile.stat().st_mtime_ns, st_before.st_mtime_ns)

                # 发生实质变更时正常写盘并刷新快照
                def _mutate(d: dict) -> dict:
                    d["active"] = "changed"
                    return d

                res_changed = admin_mod.update_projects(pfile, _mutate)
                self.assertEqual(res_changed["active"], "changed")
                self.assertEqual(spy_write.call_count, 1)

            # 写后缓存已刷新，无需读盘即可命中
            with mock.patch.object(
                admin_mod, "_read_projects_unlocked", side_effect=AssertionError("写后应已主动刷新快照")
            ):
                snap = admin_mod.load_projects_snapshot(pfile)
                self.assertEqual(snap["active"], "changed")

    # ------------------------------------------------------------------
    # 3. server.py 跨项目解析在事件循环 O(1) 命中内存快照，消除双重 to_thread
    # ------------------------------------------------------------------
    def test_server_cross_project_resolve_hits_snapshot_without_double_to_thread(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            main_dir = root / "main_proj"
            sub_dir = root / "sub_proj"
            data_dir = root / "data"
            main_dir.mkdir()
            sub_dir.mkdir()
            (sub_dir / "hello.py").write_text("VALUE = 123\n", encoding="utf-8")

            pfile = root / "projects.json"
            admin_mod.save_projects(
                pfile,
                {
                    "projects": {"main": str(main_dir), "sub": str(sub_dir)},
                    "active": "main",
                    "recent": [],
                    "default": "main",
                },
            )
            cfg = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=main_dir,
                data_dir=data_dir,
                login_password="pw",
            )
            app = server_mod.build_app(cfg, projects_file=pfile)
            mcp = app.state.mcp

            # 此时 save_projects 已预热快照，跨项目 read_file 应仅调用 1 次 asyncio.to_thread（即 fs_tools.read_file）
            to_thread_calls: list[str] = []
            orig_to_thread = asyncio.to_thread

            async def _spy_to_thread(func, /, *args, **kwargs):
                to_thread_calls.append(getattr(func, "__name__", repr(func)))
                return await orig_to_thread(func, *args, **kwargs)

            async def _run():
                with mock.patch.object(server_mod.asyncio, "to_thread", side_effect=_spy_to_thread):
                    return _extract_tool_result(
                        await mcp.call_tool("read_file", {"rel_path": "hello.py", "project": "sub"})
                    )

            res = asyncio.run(_run())
            server_mod.flush_diag_logs()
            self.assertTrue(res.get("ok"), res)
            self.assertIn("VALUE = 123", res.get("content", ""))
            self.assertEqual(to_thread_calls, ["read_file"])

    # ------------------------------------------------------------------
    # 4. /health 热路径：_read_extension_stamp mtime 缓存 + 预计算 allowed_ext_ids
    # ------------------------------------------------------------------
    def test_health_extension_stamp_mtime_cache_and_precomputed_ext_ids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stamp_file = root / "ext_stamp"
            stamp_file.write_text("v1-stamp\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"GATEWAY_EXT_STAMP_PATH": str(stamp_file)}):
                first = server_mod._read_extension_stamp()
                self.assertEqual(first, "v1-stamp")

                # 文件未变化时命中 mtime_ns/size 缓存，不再触发 read_text
                with mock.patch.object(
                    Path, "read_text", side_effect=AssertionError("印记文件未变，应命中缓存")
                ):
                    second = server_mod._read_extension_stamp()
                    self.assertEqual(second, "v1-stamp")

                # 文件更新后自动失效并读取新值
                stamp_file.write_text("v2-stamp-updated\n", encoding="utf-8")
                third = server_mod._read_extension_stamp()
                self.assertEqual(third, "v2-stamp-updated")

                stamp_file.write_bytes(b"\xff")
                self.assertEqual(server_mod._read_extension_stamp(), "")

                # 文件删除后返回空串并清理缓存
                stamp_file.unlink()
                self.assertEqual(server_mod._read_extension_stamp(), "")

            # /health 使用初始化期预计算的 frozenset allowed_ext_ids 校验 CORS
            cfg = GatewayConfig(
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=root,
                data_dir=root / "data",
                login_password="pw",
                allowed_extension_ids=["  AbCdEfGhIjKlMnOp  "],
            )
            app = server_mod.build_app(cfg)
            with TestClient(
                app, base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000)
            ) as client:
                r_ok = client.get(
                    "/health",
                    headers={"Origin": "chrome-extension://abcdefghijklmnop"},
                )
                self.assertEqual(r_ok.status_code, 200)
                self.assertEqual(
                    r_ok.headers.get("access-control-allow-origin"),
                    "chrome-extension://abcdefghijklmnop",
                )

                r_deny = client.get(
                    "/health",
                    headers={"Origin": "chrome-extension://zzzzzzzzzzzzzzzz"},
                )
                self.assertEqual(r_deny.status_code, 200)
                self.assertNotIn("access-control-allow-origin", r_deny.headers)

    # ------------------------------------------------------------------
    # 5. verify_profiles.json 进程内缓存：命中、隔离防污染、写后与外改失效
    # ------------------------------------------------------------------
    def test_verify_profiles_cache_hit_isolation_and_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "data"
            proj = root / "proj"
            proj.mkdir()

            err = verify_runner_mod.add_project_profile(data_dir, proj, "test", "pytest -q")
            self.assertIsNone(err)

            # add_project_profile 写盘后已主动刷新缓存，首次读取直接命中不读盘
            with mock.patch.object(
                Path, "read_text", side_effect=AssertionError("verify_profiles 应命中缓存")
            ):
                p1 = verify_runner_mod.load_verify_profiles(data_dir, proj)
                self.assertEqual(p1["test"]["command"], "pytest -q")

            # 调用方原地篡改返回值不得污染缓存
            p1["test"]["command"] = "CORRUPTED"
            p1["injected"] = {"command": "bad", "argv": None}
            p2 = verify_runner_mod.load_verify_profiles(data_dir, proj)
            self.assertEqual(p2["test"]["command"], "pytest -q")
            self.assertNotIn("injected", p2)

            # 外部直接改写 verify_profiles.json 时按 (mtime_ns, size) 失效刷新
            store = data_dir / "verify_profiles.json"
            store.write_text(
                json.dumps(
                    {
                        str(proj): {
                            "lint": {"command": "ruff check .", "argv": ["ruff", "check", "."]}
                        }
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            p3 = verify_runner_mod.load_verify_profiles(data_dir, proj)
            self.assertIn("lint", p3)
            self.assertEqual(p3["lint"]["argv"], ["ruff", "check", "."])

    # ------------------------------------------------------------------
    # 7. exec_runner：shutil.which 与 build_exec_env 进程内缓存及环境变更失效
    # ------------------------------------------------------------------
    def test_exec_runner_which_and_env_cache_and_invalidation(self) -> None:
        exec_runner_mod.clear_exec_caches()
        try:
            # 7a. _cached_which 命中与 PATH 变更失效
            with mock.patch.dict(os.environ, {"PATH": r"C:\example\bin_a", "PATHEXT": ".EXE;.CMD"}):
                with mock.patch.object(
                    exec_runner_mod.shutil, "which", return_value=r"C:\example\bin_a\demo.exe"
                ) as spy_which:
                    self.assertEqual(exec_runner_mod._cached_which("demo"), r"C:\example\bin_a\demo.exe")
                    self.assertEqual(exec_runner_mod._cached_which("demo"), r"C:\example\bin_a\demo.exe")
                    self.assertEqual(spy_which.call_count, 1)

            with mock.patch.dict(os.environ, {"PATH": r"C:\example\bin_b", "PATHEXT": ".EXE;.CMD"}):
                with mock.patch.object(
                    exec_runner_mod.shutil, "which", return_value=r"C:\example\bin_b\demo.exe"
                ) as spy_which2:
                    self.assertEqual(exec_runner_mod._cached_which("demo"), r"C:\example\bin_b\demo.exe")
                    self.assertEqual(spy_which2.call_count, 1)

            # 7b. build_exec_env 命中、防原地污染与环境变量变更自动失效
            base_env = {
                "PATH": r"C:\Windows" + r"\System32",
                "NORMAL_VAR": "ok",
                "OPENAI_API_KEY": "sk-secret-1",
            }
            with mock.patch.dict(os.environ, base_env, clear=True):
                exec_runner_mod.clear_exec_caches()
                env1 = exec_runner_mod.build_exec_env()
                self.assertEqual(env1["NORMAL_VAR"], "ok")
                self.assertEqual(env1["PYTHONUTF8"], "1")

                # 环境未变时命中缓存，不重跑 _is_sensitive_env 正则过滤
                with mock.patch.object(
                    exec_runner_mod,
                    "_is_sensitive_env",
                    side_effect=AssertionError("环境变量未变，应命中 build_exec_env 缓存"),
                ):
                    env2 = exec_runner_mod.build_exec_env()
                    self.assertEqual(env2["NORMAL_VAR"], "ok")

                # 原地修改返回值不得污染缓存
                env2["NORMAL_VAR"] = "polluted"
                env3 = exec_runner_mod.build_exec_env()
                self.assertEqual(env3["NORMAL_VAR"], "ok")

                # 修改环境变量后立即失效并重新过滤
                os.environ["EXTRA_FLAG"] = "enabled"
                os.environ["GITHUB_TOKEN"] = "ghp_secret_2"
                env4 = exec_runner_mod.build_exec_env()
                self.assertEqual(env4["EXTRA_FLAG"], "enabled")
        finally:
            exec_runner_mod.clear_exec_caches()


if __name__ == "__main__":
    unittest.main()
