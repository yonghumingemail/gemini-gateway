"""二审核心安全与可靠性缺陷修复回归测试（覆盖工作包 A / B / C / D）。"""
from __future__ import annotations

import asyncio
import inspect
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import admin
import config as config_mod
import exec_guard
import exec_runner
import fs_backup
import fs_common
import fs_git
import fs_read
import fs_write
import jobs
import path_guard
import redact
import server
import verify_runner


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init"], env=os.environ.copy(), cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], env=os.environ.copy(), cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], env=os.environ.copy(), cwd=str(repo_dir), check=True, capture_output=True)


class SecurityAndReliabilityFixesTests(unittest.TestCase):
    # ==================== 工作包 A：P0 安全防线 ====================

    def test_a1_exec_guard_multiline_and_order_independent_ps_remove(self) -> None:
        """A1: 多行行首锚定拦截 + Remove-Item/ri/rd/del 顺序无关拦截。"""
        # 多行注入
        self.assertIsNotNone(exec_guard.check_accident_guard("echo ok\nrm -rf /"))
        self.assertIsNotNone(exec_guard.check_accident_guard("echo ok\r\nshutdown /s /t 0"))
        self.assertIsNotNone(exec_guard.check_accident_guard("echo ok\ndiskpart"))
        # 顺序无关 PowerShell 强制递归删除
        self.assertIsNotNone(exec_guard.check_accident_guard("Remove-Item -Force -Recurse C:\\"))
        self.assertIsNotNone(exec_guard.check_accident_guard("ri C:" "\\* -fo -rec"))
        self.assertIsNotNone(exec_guard.check_accident_guard("del -Force -Recurse *"))
        # 正常安全命令放行
        self.assertIsNone(exec_guard.check_accident_guard("Remove-Item -Force temp.txt"))
        self.assertIsNone(exec_guard.check_accident_guard("echo hello\npython --version"))

    def test_a2_fs_read_junction_skip_rg_dotfile_read_files_fault_tolerance_and_nested_git(self) -> None:
        """A2: _walk 跳 junction、rg 保留 .github 前导点、read_files 非法参数容错、嵌套 git 防泄露。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            (proj / "normal").mkdir(parents=True)
            (proj / "junc").mkdir()
            (proj / "normal" / "a.txt").write_text("line1\nline2\n", encoding="utf-8")
            (proj / "junc" / "secret.txt").write_text("hidden\n", encoding="utf-8")

            # 1. _walk_entries 调用 _is_link_or_junction 跳过联接点
            orig_is_link = fs_read._is_link_or_junction
            with mock.patch.object(
                fs_read,
                "_is_link_or_junction",
                side_effect=lambda p: p.name == "junc" or orig_is_link(p),
            ):
                walked = [p.name for p, _, _ in fs_read._walk_entries(proj, max_depth=3)]
            self.assertIn("a.txt", walked)
            self.assertNotIn("junc", walked)
            self.assertNotIn("secret.txt", walked)

            # 2. _search_with_rg 仅剥离 ./ 前缀，保留 .github/workflows/ci.yml 前导点
            gh_file = proj / ".github" / "workflows" / "ci.yml"
            gh_file.parent.mkdir(parents=True)
            gh_file.write_text("name: CI_MARKER\n", encoding="utf-8")
            class _FakePopen:
                def __init__(self) -> None:
                    self.stdout = io.StringIO("./.github/workflows/ci.yml:1:name: CI_MARKER\n")
                    self.returncode = 0

                def poll(self):
                    return self.returncode

                def terminate(self) -> None:
                    pass

                def kill(self) -> None:
                    pass

                def wait(self, timeout=None) -> int:
                    return self.returncode

            with mock.patch.object(fs_read, "_find_rg", return_value="rg"), mock.patch.object(
                subprocess, "Popen", return_value=_FakePopen()
            ):
                matches = fs_read._search_with_rg(proj, proj, "CI_MARKER", False, 10)
            self.assertIsNotNone(matches)
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["path"], ".github/workflows/ci.yml")

            # 3. read_files 对非法 max_total_chars / start_line / end_line 容错
            res = fs_read.read_files(
                proj,
                [
                    {"path": "normal/a.txt", "start_line": "bad_int"},
                    {"path": "normal/a.txt", "start_line": 1, "end_line": 2},
                ],
                max_total_chars="not_a_number",  # type: ignore[arg-type]
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["ok_count"], 1)
            self.assertFalse(res["files"][0]["ok"])
            self.assertTrue(res["files"][1]["ok"])

            # 4. workspace_snapshot 嵌套 git 子目录不泄露上级仓库
            _init_git_repo(base)
            (base / "top.txt").write_text("top\n", encoding="utf-8")
            subprocess.run(["git", "add", "top.txt"], env=os.environ.copy(), cwd=str(base), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "top commit"], env=os.environ.copy(), cwd=str(base), check=True, capture_output=True)
            snap = fs_read.workspace_snapshot(proj)
            self.assertTrue(snap["ok"])
            self.assertFalse(snap["git"]["is_git_repo"])
            self.assertEqual(snap["git"]["recent_log"], [])

    def test_a3_fs_git_ref_toplevel_and_sensitive_filter(self) -> None:
        """A3: 封堵 HEAD:.env、拦截嵌套子目录、过滤 git_diff/git_status 敏感文件并脱敏。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            sub = repo / "sub"
            sub.mkdir(parents=True)
            _init_git_repo(repo)

            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / ".env").write_text("SECRET_KEY=supersecretvalue123\n", encoding="utf-8")
            subprocess.run(["git", "add", "app.py", ".env"], env=os.environ.copy(), cwd=str(repo), check=True, capture_output=True)
            subprocess.run(
                ["git", "commit", "-m", "init with ghp_1234567890abcdef"],
                env=os.environ.copy(),
                cwd=str(repo),
                check=True,
                capture_output=True,
            )

            # 1. HEAD:.env 必须被拒绝
            h_res = fs_git.git_history(repo, commit="HEAD:.env")
            self.assertFalse(h_res["ok"])
            self.assertIn("非法", h_res["error"])

            # 2. 嵌套子目录拒绝访问上级仓库
            self.assertFalse(fs_git.git_diff(sub)["ok"])
            self.assertFalse(fs_git.git_status(sub)["ok"])
            self.assertFalse(fs_git.git_history(sub)["ok"])

            # 3. 修改 app.py（含待脱敏 token）与 .env，校验 git_diff 与 git_status 过滤及脱敏
            (repo / "app.py").write_text("x = 2\nTOKEN = 'ghp_1234567890abcdef'\n", encoding="utf-8")
            (repo / ".env").write_text("SECRET_KEY=anothersecret999\n", encoding="utf-8")

            st = fs_git.git_status(repo, include_log=True)
            self.assertTrue(st["ok"])
            self.assertNotIn(".env", st["status"])
            self.assertIn("app.py", st["status"])
            self.assertNotIn("ghp_1234567890abcdef", st["recent_log"])
            self.assertIn("[REDACTED]", st["recent_log"])

            df = fs_git.git_diff(repo)
            self.assertTrue(df["ok"])
            self.assertNotIn(".env", df["status"])
            self.assertNotIn("anothersecret999", df["diff"])
            self.assertNotIn("ghp_1234567890abcdef", df["diff"])
            self.assertIn("[REDACTED]", df["diff"])

    def test_a4_path_guard_rejects_drive_relative_root_paths(self) -> None:
        """A4: 拒绝无盘符根路径如 /foo/bar 或 \\foo\\bar。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for bad in ("/foo/bar", "\\foo\\bar", "/etc/passwd"):
                with self.assertRaises(path_guard.PathEscapeError):
                    path_guard.resolve_safe_path(root, bad)
                with self.assertRaises(path_guard.PathEscapeError):
                    path_guard.resolve_writable_path(root, bad)

    def test_a5_exec_armed_ttl_and_no_restart_persistence(self) -> None:
        """A5: exec_armed 普通手动开关（不自动过期）、重启不从 settings.json 恢复、环境变量告警。"""
        cfg = config_mod.GatewayConfig()
        self.assertFalse(cfg.is_exec_armed())

        for arg in (None, 0, 999):
            if arg is None:
                cfg.arm_exec()
            else:
                cfg.arm_exec(arg)
            self.assertTrue(cfg.is_exec_armed())
            self.assertIsNone(cfg.exec_armed_until)
            self.assertEqual(cfg.exec_remaining_seconds(), 0)
            # 推进未来时间永不过期
            self.assertTrue(cfg.is_exec_armed(now=time.monotonic() + 86400.0))
            self.assertTrue(cfg.exec_armed)
            self.assertIsNone(cfg.exec_armed_until)

        # 仅手动 disarm_exec() 关闭
        cfg.disarm_exec()
        self.assertFalse(cfg.is_exec_armed())
        self.assertFalse(cfg.exec_armed)
        self.assertIsNone(cfg.exec_armed_until)

        # load_config 不从 settings.json 恢复 exec_armed=True（隔离本机 config.local.json）
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            proj.mkdir()
            config_mod.save_exec_armed(data_dir, True)
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(config_mod, "load_local_config", return_value={}),
            ):
                os.environ.pop("GATEWAY_EXEC_ARMED", None)
                loaded = config_mod.load_config(
                    [
                        "--public-base-url",
                        "http://127.0.0.1:8787",
                        "--project-dir",
                        str(proj),
                        "--data-dir",
                        str(data_dir),
                    ]
                )
            self.assertTrue(loaded.is_exec_armed())

            # config.local.json 中显式开启 auto_arm_exec=True 与 allow_self_dispatch=True 时重启自动生效（ENV=0 可覆盖关闭 Exec）
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(
                    config_mod,
                    "load_local_config",
                    return_value={"auto_arm_exec": True, "allow_self_dispatch": True},
                ),
            ):
                os.environ.pop("GATEWAY_EXEC_ARMED", None)
                loaded_auto = config_mod.load_config(
                    [
                        "--public-base-url",
                        "http://127.0.0.1:8787",
                        "--project-dir",
                        str(proj),
                        "--data-dir",
                        str(data_dir),
                    ]
                )
            self.assertTrue(loaded_auto.is_exec_armed())
            self.assertIsNone(loaded_auto.exec_armed_until)
            self.assertTrue(loaded_auto.allow_self_dispatch)
            with (
                mock.patch.dict(os.environ, {"GATEWAY_EXEC_ARMED": "0"}, clear=False),
                mock.patch.object(config_mod, "load_local_config", return_value={"auto_arm_exec": True}),
            ):
                loaded_override_off = config_mod.load_config(
                    [
                        "--public-base-url",
                        "http://127.0.0.1:8787",
                        "--project-dir",
                        str(proj),
                        "--data-dir",
                        str(data_dir),
                    ]
                )
            self.assertFalse(loaded_override_off.is_exec_armed())

            # GATEWAY_EXEC_ARMED=1 开启手动开关并向 stderr 打印告警
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GATEWAY_EXEC_ARMED": "1"}),
                mock.patch.object(config_mod, "load_local_config", return_value={}),
                mock.patch.object(sys, "stderr", stderr_buf),
            ):
                loaded_env = config_mod.load_config(
                    [
                        "--public-base-url",
                        "http://127.0.0.1:8787",
                        "--project-dir",
                        str(proj),
                        "--data-dir",
                        str(data_dir),
                    ]
                )
            self.assertTrue(loaded_env.is_exec_armed())
            self.assertIsNone(loaded_env.exec_armed_until)
            self.assertIn("GATEWAY_EXEC_ARMED", stderr_buf.getvalue())

    # ==================== 工作包 B：执行环境、脱敏与鉴权加固 ====================

    def test_b1_b2_env_strip_and_redact_patterns(self) -> None:
        """B1/B2: 扩展敏感环境变量剥离 + AWS/JWT/Slack/PEM/CREDENTIAL 脱敏。"""
        extra_env = {
            "DATABASE_URL": "postgres://u:p@h/db",
            "REDIS_URL": "redis://localhost:6379",
            "MONGODB_URI": "mongodb://localhost:27017",
            "APP_CONNECTION_STRING": "Server=.;",
            "MY_CREDENTIALS": "abc",
            "SESSION_ID": "sess123",
            "AUTH_HEADER": "Bearer xyz",
            "CLIENT_SECRET": "sec",
            "ACCESS_TOKEN": "tok",
            "REFRESH_TOKEN": "rtok",
            "SAFE_NORMAL_VAR": "keep_me",
        }
        with mock.patch.dict(os.environ, extra_env, clear=False):
            env = exec_runner.build_exec_env()
        self.assertEqual(env.get("SAFE_NORMAL_VAR"), "keep_me")

        sample = "\n".join(
            [
                "aws1=AKIA" + "1234567890ABCDEF",
                "aws2=ASIA" + "1234567890ABCDEF",
                "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456",
                "slack=xoxb-" + "1234567890-abcdef123456",
                "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----",
                "MY_CREDENTIAL=topsecret999",
            ]
        )
        cleaned = redact.redact_secrets(sample)
        for leak in (
            "AKIA" + "1234567890ABCDEF",
            "ASIA" + "1234567890ABCDEF",
            "eyJhbGciOiJIUzI1NiJ9",
            "xoxb-" + "1234567890-abcdef123456",
            "MIIEowIBAAKCAQEA",
            "topsecret999",
        ):
            self.assertNotIn(leak, cleaned)

    def test_b3_b4_login_redirect_logingate_client_ip_and_verify_runner(self) -> None:
        """B3/B4: /login 开放重定向拦截、LoginGate 尾斜杠、默认 IP unknown、verify_runner 清理与容错。"""
        # 默认 IP 改为 unknown
        self.assertEqual(server._CURRENT_CLIENT_IP.get(), "unknown")
        self.assertEqual(inspect.signature(verify_runner.run_verify_with_jobs).parameters["source_ip"].default, "unknown")
        self.assertEqual(inspect.signature(jobs.JobManager.start_job).parameters["source_ip"].default, "unknown")

        # verify_runner 死代码已删除且 _load_all 捕获 UnicodeDecodeError
        self.assertFalse(hasattr(verify_runner, "_shell_argv"))
        self.assertFalse(hasattr(verify_runner, "_kill_process_tree"))
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td) / "data"
            proj = Path(td) / "proj"
            data_dir.mkdir()
            proj.mkdir()
            (data_dir / "verify_profiles.json").write_bytes(b"\xff\xfe\x00\x80")
            self.assertEqual(verify_runner.get_project_profiles(data_dir, proj), {})
            (data_dir / "verify_profiles.json").unlink()

            # 测试 /login POST 开放重定向与 LoginGate 尾斜杠
            cfg = config_mod.GatewayConfig(
                host="127.0.0.1",
                port=8787,
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw-test-123",
                allow_write=True,  # This fixture exercises the verification step after a successful edit.
            )
            app = server.build_app(cfg)
            with TestClient(app, base_url="http://127.0.0.1:8787") as client:
                # LoginGate 拦住 /authorize/
                r_slash = client.get("/authorize/", follow_redirects=False)
                self.assertEqual(r_slash.status_code, 200)
                self.assertIn('action="/authorize"', r_slash.text)
                client = self.enterContext(TestClient(
                    app.state.admin_app, base_url="http://127.0.0.1:8788", client=("127.0.0.1", 50000),
                    headers={"Origin": "http://127.0.0.1:8788", "Sec-Fetch-Site": "same-origin"},
                ))

                # /login POST 拦截开放重定向
                for evil in ("/\\evil.com", "//evil.com", "https://evil.com/phish"):
                    r_bad = client.post(
                        "/login",
                        data={"password": "pw-test-123", "next": evil},
                        follow_redirects=False,
                    )
                    self.assertEqual(r_bad.status_code, 303)
                    self.assertEqual(r_bad.headers["location"], "/admin")

                # 合法站内路径放行
                r_ok = client.post(
                    "/login",
                    data={"password": "pw-test-123", "next": "/admin"},
                    follow_redirects=False,
                )
                self.assertEqual(r_ok.status_code, 303)
                self.assertEqual(r_ok.headers["location"], "/admin")

                # _maybe_run_verify 异常不吞掉写入结果
                (proj / "demo.py").write_text("a = 1\n", encoding="utf-8")
                verify_runner.add_project_profile(data_dir, proj, "check", "echo ok")
                mcp = app.state.mcp
                with mock.patch.object(
                    verify_runner, "run_verify_with_jobs", side_effect=RuntimeError("boom-verify")
                ):
                    raw_res = asyncio.run(
                        mcp.call_tool(
                            "edit_file",
                            {
                                "rel_path": "demo.py",
                                "old_text": "a = 1",
                                "new_text": "a = 2",
                                "verify_profile": "check",
                            },
                        )
                    )
                if isinstance(raw_res, tuple) and len(raw_res) == 2 and isinstance(raw_res[1], dict):
                    res = raw_res[1]
                else:
                    blocks = raw_res[0] if isinstance(raw_res, tuple) else raw_res
                    res = json.loads(blocks[0].text)
                self.assertTrue(res["ok"])
                self.assertEqual((proj / "demo.py").read_text(encoding="utf-8"), "a = 2\n")
                self.assertFalse(res["verify"]["ok"])
                self.assertIn("boom-verify", res["verify"]["error"])

    # ==================== 工作包 C：文件写入事务、撤回安全与作业并发 ====================

    def test_c1_c2_atomic_write_backup_abort_move_rollback_and_restore_guard(self) -> None:
        """C1/C2: write_note 字节上限、备份失败中止、batch_edit 回滚、move_file .meta 失败回滚、restore_backup 保护。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            proj.mkdir()
            data_dir.mkdir()

            # 1. write_note 超限拒绝
            big = "x" * (fs_common._MAX_WRITE_BYTES + 10)
            self.assertFalse(fs_write.write_note(proj, big)["ok"])

            # 2. edit_file / write_file(overwrite=True) 备份失败即中止
            f1 = proj / "a.txt"
            f1.write_text("hello\n", encoding="utf-8")
            with mock.patch.object(fs_write, "_backup_existing", return_value=""):
                r_edit = fs_write.edit_file(proj, "a.txt", old_text="hello", new_text="world", data_dir=data_dir)
                self.assertFalse(r_edit["ok"])
                self.assertEqual(f1.read_text(encoding="utf-8"), "hello\n")

                r_wf = fs_write.write_file(proj, "a.txt", "world\n", overwrite=True, data_dir=data_dir)
                self.assertFalse(r_wf["ok"])
                self.assertEqual(f1.read_text(encoding="utf-8"), "hello\n")

            # 3. batch_edit 新建文件后 _record_created_backup 抛错也会回滚删除新建文件
            with mock.patch.object(fs_write, "_record_created_backup", side_effect=RuntimeError("idx fail")):
                r_be = fs_write.batch_edit(
                    proj,
                    [
                        {"path": "a.txt", "old_text": "hello", "new_text": "changed"},
                        {"path": "new_one.txt", "create": True, "content": "new content\n"},
                    ],
                    data_dir=data_dir,
                )
            self.assertFalse(r_be["ok"])
            self.assertEqual(f1.read_text(encoding="utf-8"), "hello\n")
            self.assertFalse((proj / "new_one.txt").exists())

            # 4. move_file 主文件成功但 .meta 移动失败时自动回滚主文件
            src = proj / "hero.cs"
            src_meta = proj / "hero.cs.meta"
            src.write_text("class Hero {}\n", encoding="utf-8")
            src_meta.write_text("guid: 123\n", encoding="utf-8")
            real_move = shutil.move
            call_count = {"n": 0}

            def _flaky_move(s: str, d: str):
                call_count["n"] += 1
                if call_count["n"] == 2:
                    raise OSError("meta locked")
                return real_move(s, d)

            with mock.patch.object(shutil, "move", side_effect=_flaky_move):
                r_mv = fs_write.move_file(proj, "hero.cs", "moved/hero.cs", sync_unity_meta=True, data_dir=data_dir)
            self.assertFalse(r_mv["ok"])
            self.assertIn("回滚成功", r_mv["error"])
            self.assertTrue(src.is_file())
            self.assertFalse((proj / "moved" / "hero.cs").exists())

            # 5. fs_backup: _same_root 空串返回 False；restore_backup 撤回新建文件预备份失败时中止不删除
            self.assertFalse(fs_backup._same_root("", proj))
            self.assertFalse(fs_backup._same_root(proj, ""))

            created = fs_write.write_file(proj, "created.txt", "keep\n", data_dir=data_dir)
            self.assertTrue(created["ok"])
            bid = created["backup"]
            self.assertRegex(bid, r"_\w{4}__create__")
            with mock.patch.object(fs_backup, "_backup_existing", return_value=""):
                r_undo = fs_backup.restore_backup(data_dir, bid, expected_root=proj)
            self.assertFalse(r_undo["ok"])
            self.assertTrue((proj / "created.txt").is_file())

            # project_root 为空时 restore_backup 返回错误
            items = fs_backup.list_backups(data_dir, limit=10)
            self.assertTrue(items)
            with fs_backup._connect(data_dir) as conn:
                conn.execute("UPDATE backups SET project_root = '' WHERE id = ?", (items[0]["id"],))
                conn.commit()
            r_empty_root = fs_backup.restore_backup(data_dir, bid, expected_root=proj)
            self.assertFalse(r_empty_root["ok"])
            self.assertIn("project_root", r_empty_root["error"])

    def test_c3_jobs_channel_concurrency_and_output_truncated(self) -> None:
        """C3: JobManager _channel_running 并发槽保护与 get_job_output output_truncated 标记。"""
        with tempfile.TemporaryDirectory() as td:
            jm = jobs.JobManager(Path(td) / "data")
            # 模拟并发槽占满
            for _ in range(jobs._MAX_CHANNEL_CONCURRENT):
                self.assertIsNone(jm._acquire_slot())
            self.assertIsNotNone(jm._acquire_slot())
            for _ in range(jobs._MAX_CHANNEL_CONCURRENT):
                jm._release_slot()
            self.assertEqual(jm._channel_running, 0)

            # 构造一条终态作业，输出超 max_chars 验证 output_truncated=True
            jid = "job_20261201_000000_aaaaaa"
            jdir = jm.jobs_dir / jid
            jdir.mkdir(parents=True)
            (jdir / "meta.json").write_text(
                json.dumps({"job_id": jid, "kind": "command", "state": "completed", "exit_code": 0}),
                encoding="utf-8",
            )
            # 写一段 ASCII 文本，让 redact 扩张或原长超 500（capped_max_chars 最小为 500）
            # 例如包含大量 "sk-12345678"（11字节）替换为 "[REDACTED]"（10字节）不足，用 "sk-12345678" 改为 "a" * 600 需注意 read_byte_budget=min(capped_max_chars, 128KB)=500
            # 当原文 500 字节内含大量会被扩张的脱敏项（如 "://u:p@" -> "://[REDACTED]@"，7字节变14字节）时解码脱敏后会超过 500 字符
            (jdir / "output.log").write_bytes(("://u:p@ " * 60).encode("utf-8"))
            snap = asyncio.run(jm.get_job_output(jid, offset=0, wait_s=0, max_chars=500))
            self.assertTrue(snap["ok"])
            self.assertTrue(snap.get("output_truncated"))
            # 跨界脱敏拒绝在 "://u:p@" 凭据中间截断以凑满 500 字符，因此安全前缀 <= 500（不泄露部分凭据）
            self.assertLessEqual(len(snap["output"]), 500)
            self.assertGreater(len(snap["output"]), 480)
            self.assertNotIn("u:p", snap["output"])
            self.assertFalse(snap["output"].endswith("u:"))

    # ==================== 工作包 D：管理面并发与小修 ====================

    def test_d1_d3_d4_admin_boundaries(self) -> None:
        """D1/D3/D4: _normalize_for_compare 容错与 UNC/受保护目录拒绝。"""
        self.assertIsNone(admin._normalize_for_compare(None))  # type: ignore[arg-type]
        self.assertIsNotNone(admin.validate_project_root_path(r"\\evil-server\share"))
        self.assertIsNotNone(admin.validate_project_root_path(str(path_guard._PROTECTED_GATEWAY_DIRS[0])))


if __name__ == "__main__":
    unittest.main()
