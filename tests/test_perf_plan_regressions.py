"""性能优化精简执行方案（Batch 1 & Batch 2）确定性行为回归单测。"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import httpx

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config as config_mod
import fs_backup
import redact as redact_mod
import server as server_mod
from gateway_host import build_v3_host_app
from v3_index import git_engine
from v3_index.file_index import ProjectFileIndex
from v3_index.symbol_index import SymbolIndex, _strip_cs_comments_and_strings
from v3_state.telemetry import LoopLagProbe


class TestPerfPlanRegressions(unittest.TestCase):
    def test_01_health_v3_single_port_matrix_and_access_filter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "proj"
            proj.mkdir()
            cfg_a = config_mod.GatewayConfig(
                project_root=proj,
                data_dir=root / "data-a",
                public_base_url="https://demo.ts.net",
                login_password="pw",
            )
            cfg_b = config_mod.GatewayConfig(
                project_root=proj,
                data_dir=root / "data-b",
                public_base_url="https://demo.ts.net/gpt",
                login_password="pw",
            )
            v3_app = build_v3_host_app(cfg_a, cfg_b)
            single_app = server_mod.build_app(cfg_a)

            async def _run():
                async with v3_app.router.lifespan_context(v3_app):
                    transport_v3 = httpx.ASGITransport(app=v3_app, client=("127.0.0.1", 50000))
                    async with httpx.AsyncClient(transport=transport_v3, base_url="http://127.0.0.1:8787") as cli:
                        with server_mod._MCP_BUSY_LOCK:
                            server_mod._MCP_IN_FLIGHT_COUNT = 0
                            server_mod._MCP_LAST_ACTIVITY_MONO = 0.0
                        r_a = await cli.get("/health")
                        r_b = await cli.get("/gpt/health")
                        self.assertEqual(r_a.status_code, 200)
                        body_a = r_a.json()
                        self.assertTrue(body_a.get("v3_single_port"))
                        self.assertIs(body_a.get("mcp_busy"), False)
                        self.assertEqual(body_a.get("pid"), os.getpid())
                        self.assertTrue(bool(body_a.get("started_at")))
                        self.assertEqual(r_b.status_code, 200)
                        body_b = r_b.json()
                        self.assertIs(body_b.get("v3_single_port"), True)
                        self.assertEqual(body_b.get("pid"), os.getpid())
                        self.assertTrue(bool(body_b.get("started_at")))

                        # 双通道 /gpt/mcp 活跃后，回环 /health 的 mcp_busy 应立即可见为 True
                        await cli.post("/gpt/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
                        r_busy = await cli.get("/health")
                        self.assertEqual(r_busy.status_code, 200)
                        self.assertIs(r_busy.json().get("mcp_busy"), True)

                    transport_pub = httpx.ASGITransport(app=v3_app, client=("203.0.113.10", 50000))
                    async with httpx.AsyncClient(transport=transport_pub, base_url="https://demo.ts.net") as cli:
                        for path in ("/health", "/gpt/health"):
                            response = await cli.get(path)
                            self.assertEqual(response.status_code, 200)
                            self.assertEqual(response.json(), {"ok": True})

                async with single_app.router.lifespan_context(single_app):
                    transport_single = httpx.ASGITransport(app=single_app, client=("127.0.0.1", 50000))
                    async with httpx.AsyncClient(transport=transport_single, base_url="http://127.0.0.1:8787") as cli:
                        r_single = await cli.get("/health")
                        self.assertEqual(r_single.status_code, 200)
                        self.assertTrue(r_single.json().get("v3_single_port"))
                        self.assertEqual(r_single.json()["admin_port"], cfg_a.admin_port)
                        self.assertIn("mcp_busy", r_single.json())
                        self.assertEqual(r_single.json().get("pid"), os.getpid())
                        self.assertTrue(bool(r_single.json().get("started_at")))

            asyncio.run(_run())

    def test_02_writable_projects_frozenset_concurrency_and_loop_lag_latest(self) -> None:
        probe = LoopLagProbe()
        self.assertEqual(probe.latest_ms, 0.0)
        probe._samples.append(1.2346)
        self.assertEqual(probe.latest_ms, 1.235)

        cfg = config_mod.GatewayConfig(writable_projects={"p1"})
        self.assertIsInstance(cfg.writable_projects, frozenset)
        errors: list[Exception] = []

        def _writer():
            try:
                for i in range(200):
                    cfg.toggle_project_write(f"p{i % 5}")
                    cfg.discard_project_write(f"p{(i + 1) % 5}")
            except Exception as exc:
                errors.append(exc)

        def _reader():
            try:
                for _ in range(300):
                    _ = sorted(cfg.writable_projects)
                    _ = "p1" in cfg.writable_projects
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_writer) for _ in range(2)] + [
            threading.Thread(target=_reader) for _ in range(4)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_04_redact_zero_fn_and_cross_boundary_pem_prefix(self) -> None:
        samples = [
            "Authorization: bEaReR AbCdEf123456",
            "export my_password=SuperSecretValue123",
            "api_key: my_inline_secret_value",
            "https://alice:hunter2@example.com/repo",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature1234",
            "token=ghp_" + "1234567890abcdef1234567890",
        ]
        for s in samples:
            out = redact_mod.redact_secrets(s)
            self.assertIn("[REDACTED]", out, f"missed redaction for: {s}")

        # 跨边界 PEM：BEGIN 在 max_chars 内，END 在截断线之后，必须 0 字节私钥明文泄露
        prefix = "A" * 500 + "\n-----BEGIN " + "RSA PRIVATE KEY-----\n"
        secret_body = "MIIEOWIBAAKCAQEASuperSecretKeyLine" * 20
        suffix = "\n-----END RSA PRIVATE KEY-----\n" + ("Z" * 1000)
        raw = prefix + secret_body + suffix
        out, truncated = redact_mod.redact_prefix(raw, max_chars=700, margin=100)
        self.assertTrue(truncated)
        self.assertLessEqual(len(out), 700)
        self.assertNotIn("SuperSecretKeyLine", out)
        self.assertIn("[REDACTED_PRIVATE_KEY]", out)

    def test_05_git_trim_binary_search_and_status_dedup(self) -> None:
        entries = [{"path": f"Assets/Scripts/File_{i:04d}.cs", "code": " M"} for i in range(3000)]
        section_data = {"status": {"entries": entries, "text": ""}}
        calls = 0
        orig_payload_size = git_engine._payload_size

        def _counting_size(data):
            nonlocal calls
            calls += 1
            return orig_payload_size(data)

        with mock.patch.object(git_engine, "_payload_size", side_effect=_counting_size):
            trimmed = git_engine._trim_sections_to_budget(section_data, budget=4000)
        self.assertTrue(trimmed)
        self.assertTrue(section_data["status"]["truncated"])
        self.assertLessEqual(orig_payload_size(section_data), 4000)
        self.assertLessEqual(calls, 40)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            (repo / "a.txt").write_text("v1\n", encoding="utf-8")
            subprocess.run(["git", "add", "a.txt"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            (repo / "a.txt").write_text("v2\n", encoding="utf-8")

            status_calls = 0
            opt_lock_seen = False
            orig_run = subprocess.run

            def _spy_run(cmd, *args, **kwargs):
                nonlocal status_calls, opt_lock_seen
                if isinstance(cmd, list) and "status" in cmd:
                    status_calls += 1
                env = kwargs.get("env") or {}
                if env.get("GIT_OPTIONAL_LOCKS") == "0":
                    opt_lock_seen = True
                return orig_run(cmd, *args, **kwargs)

            with mock.patch("subprocess.run", side_effect=_spy_run):
                res = git_engine.git_inspect(repo, sections=["status", "diff_stat", "diff"])
            self.assertTrue(res["ok"])
            self.assertEqual(status_calls, 1)
            self.assertTrue(opt_lock_seen)
            self.assertNotIn("_sensitive_rels", json.dumps(res, ensure_ascii=False))

    def test_06_csharp_fast_path_and_symbol_invalidate_and_backup_prune(self) -> None:
        # C# 跨行块注释与逐字字符串状态机安全验证
        lines = [
            "/* block start",
            "public class FakeInComment {}",
            "end */",
            'string s = @"multiline',
            "public void FakeInString() {}",
            '";',
            "public class RealClass {",
            "    public void RealMethod() {}",
            "}",
        ]
        in_bc = False
        in_vs = False
        skeletons = []
        for ln in lines:
            sk, in_bc, in_vs = _strip_cs_comments_and_strings(ln, in_bc, in_vs)
            skeletons.append(sk)
        joined = "\n".join(skeletons)
        self.assertNotIn("FakeInComment", joined)
        self.assertNotIn("FakeInString", joined)
        self.assertIn("RealClass", joined)
        self.assertIn("RealMethod", joined)

        # SymbolIndex 空缓存 invalidate 早退且不触发 realpath
        sym = SymbolIndex()
        with mock.patch("os.path.realpath") as m_rp:
            self.assertEqual(sym.invalidate(Path("."), ["a.py", "b.py"]), 0)
            self.assertEqual(m_rp.call_count, 0)

        # fs_backup 已升级为 SQLite 事务裁剪：未超过上限不触发目录 iterdir 扫描且保留记录
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "proj"
            proj.mkdir()
            data_dir = root / "data"
            target = proj / "demo.txt"
            target.write_text("hello", encoding="utf-8")
            with mock.patch.object(Path, "iterdir", side_effect=AssertionError("不应触发目录 iterdir 扫描")):
                bid = fs_backup._backup_existing(target, proj, data_dir)
            self.assertTrue(bid)
            self.assertEqual(len(fs_backup.list_backups(data_dir)), 1)


if __name__ == "__main__":
    unittest.main()
