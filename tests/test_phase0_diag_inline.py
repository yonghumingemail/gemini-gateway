"""Phase 0-B 单元测试：诊断源码上下文自动内联、5 道安全防线与 run_verify_with_jobs 异步隔离。"""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

GATEWAY_ROOT = Path(__file__).resolve().parent.parent
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

import path_guard
import verify_runner


class TestAttachDiagnosticContexts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gw_phase0_diag_")
        self.base = Path(self._tmp.name)
        self.project_root = self.base / "proj"
        self.project_root.mkdir(parents=True, exist_ok=True)
        self.outside_dir = self.base / "outside"
        self.outside_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, rel: str, content: str) -> Path:
        p = self.project_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def test_normal_inline_relative_and_absolute_paths(self) -> None:
        lines = [f"line_{i} = {i}" for i in range(1, 61)]
        target = self._write("src/app.py", "\n".join(lines) + "\n")

        # 相对路径
        res_rel = verify_runner.attach_diagnostic_contexts(
            self.project_root,
            [{"file": "src/app.py", "line": 30, "message": "boom"}],
            context_lines=5,
        )
        self.assertEqual(len(res_rel), 1)
        item = res_rel[0]
        self.assertEqual(item["path"], "src/app.py")
        self.assertEqual(item["lines"], [30])
        self.assertEqual(item["start_line"], 25)
        self.assertEqual(item["end_line"], 35)
        self.assertIn("25| line_25 = 25", item["snippet"])
        self.assertIn("30| line_30 = 30", item["snippet"])
        self.assertIn("35| line_35 = 35", item["snippet"])
        self.assertNotIn("24| ", item["snippet"])
        self.assertNotIn("36| ", item["snippet"])

        # 项目内绝对路径（如 Python Traceback 输出）
        res_abs = verify_runner.attach_diagnostic_contexts(
            self.project_root,
            [{"file": str(target), "line": 2, "message": "err"}],
            context_lines=3,
        )
        self.assertEqual(len(res_abs), 1)
        self.assertEqual(res_abs[0]["path"], "src/app.py")
        self.assertEqual(res_abs[0]["start_line"], 1)
        self.assertEqual(res_abs[0]["end_line"], 5)

    def test_window_merging_for_nearby_lines_and_split_for_far_lines(self) -> None:
        lines = [f"x_{i} = {i}" for i in range(1, 151)]
        self._write("src/calc.py", "\n".join(lines) + "\n")

        diags = [
            {"file": "src/calc.py", "line": 20},
            {"file": "src/calc.py", "line": 10},
            {"file": "src/calc.py", "line": 10},  # 重复行应去重
            {"file": "src/calc.py", "line": 100},
        ]
        res = verify_runner.attach_diagnostic_contexts(
            self.project_root, diags, context_lines=15
        )
        # 10±15 => [1, 25], 20±15 => [5, 35] 合并为 [1, 35]；100±15 => [85, 115] 独立窗口
        self.assertEqual(len(res), 2)
        self.assertEqual(res[0]["lines"], [10, 20])
        self.assertEqual(res[0]["start_line"], 1)
        self.assertEqual(res[0]["end_line"], 35)
        self.assertEqual(res[1]["lines"], [100])
        self.assertEqual(res[1]["start_line"], 85)
        self.assertEqual(res[1]["end_line"], 115)

    def test_max_items_and_max_total_chars_limits(self) -> None:
        diags = []
        for idx in range(6):
            rel = f"src/mod_{idx}.py"
            self._write(rel, "\n".join(f"val_{idx}_{ln} = '{'a' * 80}'" for ln in range(1, 50)) + "\n")
            diags.append({"file": rel, "line": 20})

        # 默认 max_items=4
        res_default = verify_runner.attach_diagnostic_contexts(self.project_root, diags)
        self.assertEqual(len(res_default), 4)
        self.assertEqual([r["path"] for r in res_default], [f"src/mod_{i}.py" for i in range(4)])
        self.assertLessEqual(sum(len(r["snippet"]) for r in res_default), 12000)

        # 严格总字符上限裁剪
        res_capped = verify_runner.attach_diagnostic_contexts(
            self.project_root, diags, max_items=4, max_total_chars=400
        )
        self.assertGreaterEqual(len(res_capped), 1)
        total_chars = sum(len(r["snippet"]) for r in res_capped)
        self.assertLessEqual(total_chars, 400)

    def test_defense1_root_boundary_and_traversal_blocked(self) -> None:
        outside_file = self.outside_dir / "secret.py"
        outside_file.write_text("SECRET_OUTSIDE = 1\n", encoding="utf-8")
        self._write("src/ok.py", "ok = True\n")

        diags = [
            {"file": str(outside_file), "line": 1},
            {"file": "../outside/secret.py", "line": 1},
            {"file": "src/../../outside/secret.py", "line": 1},
            {"file": "src/ok.py", "line": 1},
        ]
        res = verify_runner.attach_diagnostic_contexts(self.project_root, diags)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["path"], "src/ok.py")

    def test_defense2_symlink_and_ntfs_junction_blocked(self) -> None:
        self._write("real_dir/inside.py", "x = 1\n")
        self._write("src/normal.py", "y = 2\n")

        # 1) 确定性 mock 验证：任意路径片段命中 _is_link_or_junction 必须拒绝
        real_check = path_guard._is_link_or_junction

        def fake_is_link(p: Path) -> bool:
            if p.name == "real_dir":
                return True
            return real_check(p)

        with mock.patch.object(path_guard, "_is_link_or_junction", side_effect=fake_is_link):
            res = verify_runner.attach_diagnostic_contexts(
                self.project_root,
                [
                    {"file": "real_dir/inside.py", "line": 1},
                    {"file": "src/normal.py", "line": 1},
                ],
            )
        self.assertEqual([r["path"] for r in res], ["src/normal.py"])

        # 2) Windows 真实 NTFS Junction 实测（无需管理员权限）
        if os.name == "nt":
            junc = self.project_root / "junc_dir"
            target_dir = self.project_root / "real_dir"
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc), str(target_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                res_junc = verify_runner.attach_diagnostic_contexts(
                    self.project_root,
                    [
                        {"file": "junc_dir/inside.py", "line": 1},
                        {"file": str(junc / "inside.py"), "line": 1},
                    ],
                )
                self.assertEqual(res_junc, [])

    def test_defense3_sensitive_paths_blocked(self) -> None:
        self._write(".env", "API_KEY=plain_value\n")
        self._write(".env.production", "DB_PASSWORD=plain_value\n")
        self._write("certs/server.key", "key_data\n")
        self._write("certs/ca.pem", "pem_data\n")
        self._write("credentials.json", '{"token": "abc"}\n')
        self._write(".git/config", "[core]\n\trepositoryformatversion = 0\n")
        self._write("src/safe.py", "safe = 1\n")

        diags = [
            {"file": ".env", "line": 1},
            {"file": ".env.production", "line": 1},
            {"file": "certs/server.key", "line": 1},
            {"file": "certs/ca.pem", "line": 1},
            {"file": "credentials.json", "line": 1},
            {"file": ".git/config", "line": 1},
            {"file": "src/safe.py", "line": 1},
        ]
        res = verify_runner.attach_diagnostic_contexts(self.project_root, diags)
        self.assertEqual([r["path"] for r in res], ["src/safe.py"])

    def test_defense4_noise_dirs_and_binary_files_blocked(self) -> None:
        self._write(".venv/Lib/site-packages/pkg.py", "a = 1\n")
        self._write("venv/pkg.py", "a = 1\n")
        self._write("node_modules/foo/index.js", "const a = 1;\n")
        self._write("Library/PackageCache/a.cs", "class A {}\n")
        self._write("Temp/gen.cs", "class B {}\n")
        self._write("Obj/Debug/gen.cs", "class C {}\n")
        self._write("__pycache__/mod.py", "a = 1\n")
        self._write(".git/hooks/pre-commit", "echo hi\n")

        bin_path = self.project_root / "src/data.bin"
        bin_path.parent.mkdir(parents=True, exist_ok=True)
        bin_path.write_bytes(b"ELF\x00\x01\x02binary_payload\nline2\n")

        self._write("src/valid.py", "valid = 42\n")

        diags = [
            {"file": ".venv/Lib/site-packages/pkg.py", "line": 1},
            {"file": "venv/pkg.py", "line": 1},
            {"file": "node_modules/foo/index.js", "line": 1},
            {"file": "Library/PackageCache/a.cs", "line": 1},
            {"file": "Temp/gen.cs", "line": 1},
            {"file": "Obj/Debug/gen.cs", "line": 1},
            {"file": "__pycache__/mod.py", "line": 1},
            {"file": ".git/hooks/pre-commit", "line": 1},
            {"file": "src/data.bin", "line": 1},
            {"file": "src/valid.py", "line": 1},
        ]
        res = verify_runner.attach_diagnostic_contexts(self.project_root, diags)
        self.assertEqual([r["path"] for r in res], ["src/valid.py"])

    def test_defense5_output_secret_redaction(self) -> None:
        content = "\n".join(
            [
                'OPENAI_KEY = "sk-' + 'proj1234567890abcdef"',
                'GH_TOKEN = "ghp_' + '1234567890abcdefghij"',
                'AUTH_HEADER = "Bearer super_secret_token_999"',
                'DB_URL = "postgres://admin:SuperPass123@db.internal:5432/app"',
                'MY_PASSWORD = "MySecretPassword!"',
                "-----BEGIN " + "RSA PRIVATE KEY-----",
                "MIIEowIBAAKCAQEAtestprivatekeybody",
                "-----END RSA PRIVATE KEY-----",
                "x = 1 / 0",
            ]
        )
        self._write("src/leaky.py", content + "\n")

        res = verify_runner.attach_diagnostic_contexts(
            self.project_root, [{"file": "src/leaky.py", "line": 9}], context_lines=15
        )
        self.assertEqual(len(res), 1)
        snippet = res[0]["snippet"]
        self.assertNotIn("sk-" + "proj1234567890abcdef", snippet)
        self.assertNotIn("ghp_" + "1234567890abcdefghij", snippet)
        self.assertNotIn("super_secret_token_999", snippet)
        self.assertNotIn("SuperPass123", snippet)
        self.assertNotIn("MySecretPassword!", snippet)
        self.assertNotIn("MIIEowIBAAKCAQEAtestprivatekeybody", snippet)
        self.assertIn("[REDACTED]", snippet)
        self.assertIn("[REDACTED_PRIVATE_KEY]", snippet)

    def test_defense3_protected_data_dir_blocked(self) -> None:
        self._write("data/tokens_backup.txt", "SECRET_DATA = 1\n")
        self._write("src/ok.py", "ok = True\n")
        protected_data = Path(os.path.realpath(self.project_root / "data"))

        with mock.patch.object(path_guard, "_PROTECTED_GATEWAY_DIRS", (protected_data,)):
            res = verify_runner.attach_diagnostic_contexts(
                self.project_root,
                [
                    {"file": "data/tokens_backup.txt", "line": 1},
                    {"file": "src/ok.py", "line": 1},
                ],
            )
        self.assertEqual([r["path"] for r in res], ["src/ok.py"])

    def test_defense5_truncated_pem_and_private_key_comment_bypass(self) -> None:
        # 1) 截断 PEM：窗口内仅有 BEGIN 无 END，必须从 BEGIN 起至窗口末尾全部脱敏
        lines = [
            "safe_top = 1",
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_1",
            "MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_2",
            "MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_3",
            "MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_4",
            "MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_5",
            "MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_6",
            "-----END RSA PRIVATE KEY-----",
            "safe_bottom = 2",
        ]
        self._write("src/trunc_pem.py", "\n".join(lines) + "\n")

        res_head = verify_runner.attach_diagnostic_contexts(
            self.project_root,
            [{"file": "src/trunc_pem.py", "line": 1}],
            context_lines=3,
        )
        self.assertEqual(len(res_head), 1)
        snip_head = res_head[0]["snippet"]
        self.assertIn("1| safe_top = 1", snip_head)
        self.assertIn("[REDACTED_PRIVATE_KEY]", snip_head)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", snip_head)
        self.assertNotIn("MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_1", snip_head)
        self.assertNotIn("MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_2", snip_head)

        # 2) 截断 PEM：窗口顶部存在孤立 END（缺前序 BEGIN），必须从窗口开头至 END 行全部脱敏
        res_tail = verify_runner.attach_diagnostic_contexts(
            self.project_root,
            [{"file": "src/trunc_pem.py", "line": 10}],
            context_lines=3,
        )
        self.assertEqual(len(res_tail), 1)
        snip_tail = res_tail[0]["snippet"]
        self.assertIn("10| safe_bottom = 2", snip_tail)
        self.assertIn("[REDACTED_PRIVATE_KEY]", snip_tail)
        self.assertNotIn("END RSA PRIVATE KEY", snip_tail)
        self.assertNotIn("MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_5", snip_tail)
        self.assertNotIn("MIIEowIBAAKCAQEA_TRUNCATED_BODY_LINE_6", snip_tail)

        # 3) 注释含 PRIVATE KEY 字样的行仍须正常脱敏环境变量密钥，不得绕过
        self._write(
            "src/comment_key.py",
            'API_KEY = "sk-commentbypass123456"  # not a PRIVATE KEY\n'
            'MY_PASSWORD = "SuperSecretPass!99"  # private key note\n'
            "x = 1 / 0\n",
        )
        res_comment = verify_runner.attach_diagnostic_contexts(
            self.project_root,
            [{"file": "src/comment_key.py", "line": 3}],
            context_lines=5,
        )
        self.assertEqual(len(res_comment), 1)
        snip_comment = res_comment[0]["snippet"]
        self.assertNotIn("sk-commentbypass123456", snip_comment)
        self.assertNotIn("SuperSecretPass!99", snip_comment)
        self.assertIn("[REDACTED]", snip_comment)

    def test_env_toggle_disables_inline(self) -> None:
        self._write("src/app.py", "a = 1\n")
        for val in ("0", "false", "FALSE"):
            with mock.patch.dict(os.environ, {"GW_ENABLE_DIAG_INLINE": val}):
                res = verify_runner.attach_diagnostic_contexts(
                    self.project_root, [{"file": "src/app.py", "line": 1}]
                )
                self.assertEqual(res, [])


class TestRunVerifyWithJobsAsyncIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gw_phase0_verify_async_")
        self.base = Path(self._tmp.name)
        self.data_dir = self.base / "data"
        self.project_root = self.base / "proj"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.project_root.mkdir(parents=True, exist_ok=True)
        err = verify_runner.add_project_profile(
            self.data_dir, self.project_root, "unit", "python -m unittest"
        )
        self.assertIsNone(err)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sync_steps_offloaded_off_event_loop_and_attaches_contexts_on_failure(self) -> None:
        app_py = self.project_root / "src" / "broken.py"
        app_py.parent.mkdir(parents=True, exist_ok=True)
        app_py.write_text(
            'API_KEY = "sk-secret1234567890"\n'
            "def boom():\n"
            "    return 1 / 0\n",
            encoding="utf-8",
        )

        observed_threads: dict[str, int] = {}

        class FakeJobManager:
            def start_job(self, **kwargs):
                observed_threads["start_job"] = threading.get_ident()
                return SimpleNamespace(job_id="job_test_1"), None

            async def wait_for_initial(self, live, budget):
                await asyncio.sleep(0)

            async def get_job_output(self, job_id, **kwargs):
                return {
                    "state": "completed",
                    "exit_code": 1,
                    "duration_ms": 12,
                    "total_bytes": 128,
                    "output": "",
                }

            def read_log_text(self, job_id):
                observed_threads["read_log_text"] = threading.get_ident()
                log = (
                    'Traceback (most recent call last):\n'
                    f'  File "{app_py}", line 3, in boom\n'
                    '    return 1 / 0\n'
                    'ZeroDivisionError: division by zero\n'
                )
                return log, len(log.encode("utf-8")), False

        orig_resolve = verify_runner._resolve_verify_command

        def wrapped_resolve(*args, **kwargs):
            observed_threads["resolve"] = threading.get_ident()
            return orig_resolve(*args, **kwargs)

        async def _run() -> tuple[int, dict]:
            loop_tid = threading.get_ident()
            with mock.patch.object(
                verify_runner, "_resolve_verify_command", side_effect=wrapped_resolve
            ):
                res = await verify_runner.run_verify_with_jobs(
                    FakeJobManager(),
                    self.data_dir,
                    self.project_root,
                    profile="unit",
                )
            return loop_tid, res

        loop_tid, res = asyncio.run(_run())

        # 关键同步操作全部在工作线程执行，未阻塞事件循环线程
        self.assertIn("resolve", observed_threads)
        self.assertIn("start_job", observed_threads)
        self.assertIn("read_log_text", observed_threads)
        self.assertNotEqual(observed_threads["resolve"], loop_tid)
        self.assertNotEqual(observed_threads["start_job"], loop_tid)
        self.assertNotEqual(observed_threads["read_log_text"], loop_tid)

        # 失败终态自动附加脱敏后的 diagnostic_contexts
        self.assertFalse(res["ok"])
        self.assertIn("diagnostics", res)
        self.assertIn("diagnostic_contexts", res)
        self.assertEqual(len(res["diagnostic_contexts"]), 1)
        ctx = res["diagnostic_contexts"][0]
        self.assertEqual(ctx["path"], "src/broken.py")
        self.assertEqual(ctx["lines"], [3])
        self.assertIn("3|     return 1 / 0", ctx["snippet"])
        self.assertNotIn("sk-secret1234567890", ctx["snippet"])
        self.assertIn("[REDACTED]", ctx["snippet"])

    def test_no_diagnostic_contexts_attached_when_verify_succeeds(self) -> None:
        warn_cs = self.project_root / "Assets" / "Foo.cs"
        warn_cs.parent.mkdir(parents=True, exist_ok=True)
        warn_cs.write_text("class Foo { int unused; }\n", encoding="utf-8")

        class FakePassJobManager:
            def start_job(self, **kwargs):
                return SimpleNamespace(job_id="job_pass_1"), None

            async def wait_for_initial(self, live, budget):
                await asyncio.sleep(0)

            async def get_job_output(self, job_id, **kwargs):
                return {
                    "state": "completed",
                    "exit_code": 0,
                    "duration_ms": 5,
                    "total_bytes": 64,
                    "output": "",
                }

            def read_log_text(self, job_id):
                log = "Assets/Foo.cs(1,17): warning CS0169: The field is never used\n"
                return log, len(log.encode("utf-8")), False

        res = asyncio.run(
            verify_runner.run_verify_with_jobs(
                FakePassJobManager(),
                self.data_dir,
                self.project_root,
                profile="unit",
            )
        )
        self.assertTrue(res["ok"])
        self.assertIn("diagnostics", res)
        self.assertNotIn("diagnostic_contexts", res)


if __name__ == "__main__":
    unittest.main()
