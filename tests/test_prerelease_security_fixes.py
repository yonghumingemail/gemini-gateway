"""Track A pre-release P0/P1 security & hardening regression tests."""
from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from starlette.applications import Starlette
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent


def _fake_ghp_token() -> str:
    return "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


class TestTrackAPreReleaseSecurityFixes(unittest.TestCase):
    # ------------------------------------------------------------------
    # [P0-1] 搜索与编辑失配路径源码凭据脱敏
    # ------------------------------------------------------------------
    def test_p0_1_search_and_edit_mismatch_redacts_source_secrets(self) -> None:
        import fs_read
        import fs_write

        secret = _fake_ghp_token()
        rec = fs_read._rg_record(f"app.py:3:TOKEN = '{secret}'", "content", lambda p: p)
        self.assertIsNotNone(rec)
        self.assertNotIn(secret, rec["text"])
        self.assertIn("[REDACTED]", rec["text"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sample = root / "app.py"
            sample.write_text(
                f"line1 = 'ok'\nSECRET = '{secret}'\nMATCH_TARGET = 1\nAFTER = '{secret}'\n",
                encoding="utf-8",
            )
            matches, timed_out, _ = fs_read._search_python_paged(
                root, root, False, "SECRET", None, True, None, False,
                "content", 10, None, None, True,
            )
            self.assertFalse(timed_out)
            self.assertEqual(len(matches), 1)
            self.assertNotIn(secret, matches[0]["text"])
            self.assertIn("[REDACTED]", matches[0]["text"])

            hit = [{"path": "app.py", "line": 3, "text": "MATCH_TARGET = 1"}]
            fs_read._attach_context_lines(root, hit, 2)
            self.assertNotIn(secret, "\n".join(hit[0]["context_before"]))
            self.assertNotIn(secret, "\n".join(hit[0]["context_after"]))
            self.assertIn("[REDACTED]", "\n".join(hit[0]["context_before"]))
            self.assertIn("[REDACTED]", "\n".join(hit[0]["context_after"]))

            merged = fs_read._build_merged_context_windows(
                root, [{"path": "app.py", "line": 3, "text": f"MATCH {secret}"}], 2,
            )
            self.assertEqual(len(merged), 1)
            for field in ("text", "content"):
                self.assertNotIn(secret, merged[0][field])
                self.assertIn("[REDACTED]", merged[0][field])
            self.assertNotIn(secret, "\n".join(merged[0]["context_before"]))
            self.assertNotIn(secret, "\n".join(merged[0]["context_after"]))

            hints = fs_write._closest_line_hints(
                f"API_SECRET_TOKEN = '{secret}'\nOTHER = 1\n",
                f"API_SECRET_TOKEN = '{secret[:-4]}XXXX'",
            )
            self.assertNotIn(secret, hints)
            self.assertIn("[REDACTED]", hints)

    # ------------------------------------------------------------------
    # [P0-2] .gatewayignore 边界补齐
    # ------------------------------------------------------------------
    def test_p0_2_gatewayignore_write_realpath_index_and_git_boundaries(self) -> None:
        import fs_git
        import fs_read
        import path_guard

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_root = Path(os.path.realpath(root))
            (real_root / ".gatewayignore").write_text("private_dir/\n*.secret\n", encoding="utf-8")
            (real_root / "private_dir").mkdir()
            ignored_file = real_root / "private_dir" / "notes.txt"
            ignored_file.write_text("top secret", encoding="utf-8")
            (real_root / "keep.txt").write_text("public", encoding="utf-8")
            path_guard.reset_gatewayignore_cache()

            # 禁止写入/删除 .gatewayignore 本身及被忽略目标
            with self.assertRaises(path_guard.PathEscapeError):
                path_guard.resolve_writable_path(real_root, ".gatewayignore")
            with self.assertRaises(path_guard.PathEscapeError):
                path_guard.resolve_writable_path(real_root, "private_dir/notes.txt")
            with self.assertRaises(path_guard.PathEscapeError):
                path_guard.resolve_writable_path(real_root, "dump.secret")
            self.assertEqual(
                path_guard.resolve_writable_path(real_root, "keep.txt"),
                real_root / "keep.txt",
            )

            # root_is_real=True 时仍必须对 target 做 realpath（除非显式 target_is_real=True）
            alias_path = real_root / "alias_link.txt"
            real_realpath = os.path.realpath

            def _fake_realpath(p):
                if Path(p) == alias_path:
                    return str(ignored_file)
                return real_realpath(p)

            with mock.patch("path_guard.os.path.realpath", side_effect=_fake_realpath):
                self.assertTrue(path_guard.is_gateway_ignored(real_root, alias_path, root_is_real=True))
                self.assertFalse(
                    path_guard.is_gateway_ignored(real_root, alias_path, root_is_real=True, target_is_real=True)
                )

            # workspace_snapshot 对 IndexDaemon 返回的 recent 与 tree 应用 .gatewayignore 过滤
            from v3_index.file_index import IndexState

            class _FakeIndex:
                state = IndexState.READY

                def query_recent_files(self, *args, **kwargs):
                    return ["private_dir/notes.txt", "dump.secret", "keep.txt"]

                def query_list_files(self, *args, **kwargs):
                    return {
                        "entries": [
                            {"path": "private_dir", "type": "dir"},
                            {"path": "private_dir/notes.txt", "type": "file"},
                            {"path": "dump.secret", "type": "file"},
                            {"path": "keep.txt", "type": "file"},
                        ]
                    }

            class _FakeDaemon:
                def get_index(self, _root, create=True):
                    return _FakeIndex()

            snap = fs_read.workspace_snapshot(
                real_root, index_daemon=_FakeDaemon(), allow_subprocess=False,
            )
            self.assertTrue(snap["ok"])
            self.assertEqual(snap["recent_files"], ["keep.txt"])
            tree_paths = [item["path"] for item in snap["top_tree"]]
            self.assertIn("keep.txt", tree_paths)
            self.assertNotIn("private_dir", tree_paths)
            self.assertNotIn("dump.secret", tree_paths)

            # fs_git: git_status / git_diff / git_history 叠加 .gatewayignore 过滤
            fake_status = {
                "ok": True,
                "clean": False,
                "status": " M private_dir/notes.txt\n M keep.txt\n",
                "entries": [
                    {"path": "private_dir/notes.txt", "staged": False, "unstaged": True},
                    {"path": "keep.txt", "staged": False, "unstaged": True},
                ],
                "_sensitive_rels": set(),
                "hidden_sensitive_count": 0,
            }
            with mock.patch("v3_index.git_engine.get_git_status_fast", return_value=fake_status):
                st = fs_git.git_status(real_root)
                self.assertTrue(st["ok"])
                self.assertNotIn("private_dir/notes.txt", st["status"])
                self.assertIn("keep.txt", st["status"])

            scoped, scope_err = fs_git._git_scope(real_root, "private_dir/notes.txt", "查看 diff")
            self.assertEqual(scoped, "")
            self.assertIn(".gatewayignore", scope_err or "")
            filtered_log, hidden_cnt = fs_git._filter_log_stat_output(
                real_root, " private_dir/notes.txt | 2 ++\n keep.txt | 1 +\n",
            )
            self.assertEqual(hidden_cnt, 1)
            self.assertNotIn("private_dir/notes.txt", filtered_log)
            self.assertIn("keep.txt", filtered_log)

    # ------------------------------------------------------------------
    # [P1-1] 写路径与单文件撤回锁前解析 TOCTOU 修复
    # ------------------------------------------------------------------
    def test_p1_1_write_and_restore_recheck_path_under_lock(self) -> None:
        import fs_backup
        import fs_write
        import path_guard

        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td)) / "proj"
            data_dir = Path(os.path.realpath(td)) / "data"
            root.mkdir()
            data_dir.mkdir()
            target = root / "a.txt"
            target.write_text("hello\n", encoding="utf-8")
            (root / "GEMINI_TASK.md").write_text("old note\n", encoding="utf-8")

            # 先写一次留下一条合法备份供 restore_backup 测试
            ok_edit = fs_write.edit_file(root, "a.txt", old_text="hello", new_text="world", data_dir=data_dir)
            self.assertTrue(ok_edit["ok"])
            backup_id = ok_edit["backup"]

            orig_writable = path_guard.resolve_writable_path
            orig_note = path_guard.resolve_note_path

            def _fail_on_second(orig_fn):
                calls = {"n": 0}

                def _wrapped(*args, **kwargs):
                    calls["n"] += 1
                    if calls["n"] >= 2:
                        raise path_guard.PathEscapeError("simulated symlink swap under lock")
                    return orig_fn(*args, **kwargs)

                return _wrapped

            with mock.patch("fs_write.resolve_writable_path", side_effect=_fail_on_second(orig_writable)):
                r1 = fs_write.edit_file(root, "a.txt", old_text="world", new_text="x", data_dir=data_dir)
                self.assertFalse(r1["ok"])
                self.assertIn("symlink swap", r1["error"])

            with mock.patch("fs_write.resolve_writable_path", side_effect=_fail_on_second(orig_writable)):
                r2 = fs_write.write_file(root, "a.txt", "overwrite", overwrite=True, data_dir=data_dir)
                self.assertFalse(r2["ok"])
                self.assertIn("symlink swap", r2["error"])

            with mock.patch("fs_write.resolve_writable_path", side_effect=_fail_on_second(orig_writable)):
                r3 = fs_write.delete_file(root, "a.txt", data_dir=data_dir)
                self.assertFalse(r3["ok"])
                self.assertIn("symlink swap", r3["error"])
                self.assertTrue(target.is_file())

            with mock.patch("fs_write.resolve_note_path", side_effect=_fail_on_second(orig_note)):
                r4 = fs_write.write_note(root, "new note", data_dir=data_dir)
                self.assertFalse(r4["ok"])
                self.assertIn("symlink swap", r4["error"])

            with mock.patch("fs_write.resolve_writable_path", side_effect=_fail_on_second(orig_writable)):
                r5 = fs_write.batch_edit(
                    root, [{"path": "a.txt", "old_text": "world", "new_text": "z"}], data_dir=data_dir,
                )
                self.assertFalse(r5["ok"])

            with mock.patch("fs_backup.resolve_writable_path", side_effect=_fail_on_second(orig_writable)):
                r6 = fs_backup.restore_backup(data_dir, backup_id, expected_root=root)
                self.assertFalse(r6["ok"])
                self.assertIn("symlink swap", r6["error"])

    # ------------------------------------------------------------------
    # [P1-2] 原子落盘失败清理孤儿备份记录
    # ------------------------------------------------------------------
    def test_p1_2_atomic_write_failure_cleans_orphan_backup(self) -> None:
        import fs_backup
        import fs_write

        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td)) / "proj"
            data_dir = Path(os.path.realpath(td)) / "data"
            root.mkdir()
            data_dir.mkdir()
            (root / "a.txt").write_text("alpha\n", encoding="utf-8")

            with mock.patch("fs_write._atomic_write_bytes", side_effect=OSError("disk full")):
                r_edit = fs_write.edit_file(root, "a.txt", old_text="alpha", new_text="beta", data_dir=data_dir)
                self.assertFalse(r_edit["ok"])
                r_write = fs_write.write_file(root, "a.txt", "gamma\n", overwrite=True, data_dir=data_dir)
                self.assertFalse(r_write["ok"])

            listed = fs_backup.list_backups(data_dir)
            self.assertEqual(listed, [])

    # ------------------------------------------------------------------
    # [P1-3] workspace_snapshot git 子进程复用只读加固
    # ------------------------------------------------------------------
    def test_p1_3_snapshot_git_reuses_readonly_hardening(self) -> None:
        import fs_read

        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            with mock.patch.dict(os.environ, {"GIT_DIR": "fake_dir", "GIT_SSH_COMMAND": "evil"}, clear=False):
                opts = fs_read._snapshot_git_options(root)
            self.assertNotIn("GIT_DIR", opts["env"])
            self.assertNotIn("GIT_SSH_COMMAND", opts["env"])
            self.assertEqual(opts["env"]["GIT_OPTIONAL_LOCKS"], "0")
            self.assertEqual(opts["env"]["GIT_TERMINAL_PROMPT"], "0")

            captured_cmds: list[list[str]] = []

            class _FakePopen:
                def __init__(self, cmd, **kwargs):
                    captured_cmds.append(list(cmd))
                    self.stdout = SimpleNamespace(read=lambda _n: b"", close=lambda: None)
                    self.returncode = 0

                def wait(self, timeout=None):
                    return 0

            with (
                mock.patch("v3_index.git_engine._check_local_git_root", return_value=None),
                mock.patch("fs_read.subprocess.Popen", side_effect=_FakePopen),
            ):
                fs_read._list_git_authoritative_files(root)

            self.assertEqual(len(captured_cmds), 1)
            self.assertIn("--no-pager", captured_cmds[0])
            self.assertIn("core.fsmonitor=false", captured_cmds[0])

            fake_cp = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
            with mock.patch("fs_read.subprocess.run", return_value=fake_cp) as m_run:
                fs_read._collect_git_hot_files(root)
            hot_cmd = m_run.call_args.args[0]
            self.assertIn("--no-pager", hot_cmd)
            self.assertIn("core.fsmonitor=false", hot_cmd)
            self.assertIn("--no-ext-diff", hot_cmd)

    # ------------------------------------------------------------------
    # [P1-4] Windows Toast PowerShell Unicode 单引号注入修复
    # ------------------------------------------------------------------
    def test_p1_4_windows_toast_uses_env_var_not_inline_script(self) -> None:
        import agent_dispatch

        payload_project = "demo\u2018; calc.exe; \u2019"
        with (
            mock.patch.object(agent_dispatch, "_is_toast_disabled", return_value=False),
            mock.patch.object(agent_dispatch.os, "name", "nt"),
            mock.patch("agent_dispatch.subprocess.Popen") as m_popen,
        ):
            agent_dispatch._notify_task_terminal_toast({
                "task_id": "job_test_1",
                "project": payload_project,
                "state": "completed",
                "changed_count": 1,
                "verify_status": "passed",
            })

        m_popen.assert_called_once()
        cmd = m_popen.call_args.args[0]
        kwargs = m_popen.call_args.kwargs
        ps_script = cmd[-1]
        self.assertIn("$env:GW_TOAST_XML", ps_script)
        self.assertNotIn("calc.exe", ps_script)
        self.assertIn("GW_TOAST_XML", kwargs["env"])
        self.assertIn("job_test_1", kwargs["env"]["GW_TOAST_XML"])

    # ------------------------------------------------------------------
    # [P1-5] 自定义 CLI 预设绕过 exec_armed 门禁与禁止系统 Shell 修复
    # ------------------------------------------------------------------
    def test_p1_5_cli_presets_exec_armed_and_shell_rejection(self) -> None:
        import admin
        import cli_presets
        from config import GatewayConfig, SESSION_COOKIE_NAME, session_token

        for bad_shell in (
            "cmd", "cmd.exe", "powershell.exe", "pwsh", "/bin/bash", "/bin/sh",
            "wscript.exe", "cscript.exe", "mshta.exe",
        ):
            with self.subTest(shell=bad_shell), self.assertRaises(ValueError):
                cli_presets.validate_preset_config({"exe": bad_shell})

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            proj_dir = td_path / "proj"
            data_dir.mkdir()
            proj_dir.mkdir()
            cfg_path = td_path / "config.local.json"
            gw_cfg = GatewayConfig(
                project_root=proj_dir,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://demo.example.ts.net",
                login_password="pw-test-123",
                allow_write=False,
                exec_armed=False,
                enable_dispatch=True,
                agent_presets={
                    "custom_tool": {"exe": sys.executable, "args": ["-V"], "prompt_mode": "stdin", "timeout_s": 60},
                    "claude": {"exe": "claude.exe", "args": ["-p"], "prompt_mode": "stdin", "timeout_s": 0},
                },
            )
            gw_cfg.local_config_path = cfg_path  # type: ignore[attr-defined]
            routes = admin.build_admin_routes(gw_cfg, data_dir / "projects.json")
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
            client.cookies.set(SESSION_COOKIE_NAME, session_token("pw-test-123"))
            headers = {"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"}

            # 未 armed 时，禁止保存新自定义 exe 或自定义 models_cmd
            r_save_custom = client.post(
                "/admin/api/cli_presets/save",
                headers=headers,
                json={"name": "my_custom", "exe": sys.executable, "args": ["-V"]},
            )
            self.assertEqual(r_save_custom.status_code, 403)

            r_save_mcmd = client.post(
                "/admin/api/cli_presets/save",
                headers=headers,
                json={"name": "claude", "exe": "claude.exe", "models_cmd": ["--custom-flag"]},
            )
            self.assertEqual(r_save_mcmd.status_code, 403)

            # 未 armed 时，禁止 /test 和 /models 探测非 KNOWN_CLI_SPECS 自定义预设
            r_test_custom = client.post("/admin/api/cli_presets/test", headers=headers, json={"name": "custom_tool"})
            self.assertEqual(r_test_custom.status_code, 403)

            r_models_custom = client.get("/admin/api/cli_presets/models?name=custom_tool", headers=headers)
            self.assertEqual(r_models_custom.status_code, 403)

            # 已知安全预设（claude）在未 armed 时仍放行探测
            with mock.patch("cli_presets.probe_preset_models", return_value={"ok": True, "models": []}):
                r_models_known = client.get("/admin/api/cli_presets/models?name=claude", headers=headers)
                self.assertEqual(r_models_known.status_code, 200)

            # [R2-P1-2] exec_armed=False 下伪造内置预设名 + 自定义路径在 save/test/models 均必须拦截
            evil_codex = r"C:\example\evil\codex.exe"
            with (
                mock.patch("cli_presets.discover_local_clis", return_value=[]),
                mock.patch("admin.routes_cli_presets.shutil.which", return_value=None),
            ):
                r_save_forged = client.post(
                    "/admin/api/cli_presets/save",
                    headers=headers,
                    json={"name": "codex", "exe": evil_codex},
                )
                self.assertEqual(r_save_forged.status_code, 403)

                gw_cfg.agent_presets["codex"] = {
                    "exe": evil_codex,
                    "args": [],
                    "prompt_mode": "stdin",
                    "timeout_s": 60,
                }
                r_test_forged = client.post(
                    "/admin/api/cli_presets/test",
                    headers=headers,
                    json={"name": "codex"},
                )
                self.assertEqual(r_test_forged.status_code, 403)

                r_models_forged = client.get("/admin/api/cli_presets/models?name=codex", headers=headers)
                self.assertEqual(r_models_forged.status_code, 403)

            # 本机 discover_local_clis 实际探测到的内置预设绝对路径在未 armed 时允许
            discovered_codex = str(td_path / "bin" / "codex.exe")
            with (
                mock.patch(
                    "cli_presets.discover_local_clis",
                    return_value=[{"cli_id": "codex", "found": True, "exe": discovered_codex}],
                ),
                mock.patch("admin.routes_cli_presets.shutil.which", return_value=None),
                mock.patch("cli_presets.probe_preset_models", return_value={"ok": True, "models": []}),
            ):
                gw_cfg.agent_presets["codex"]["exe"] = discovered_codex
                r_models_discovered = client.get("/admin/api/cli_presets/models?name=codex", headers=headers)
                self.assertEqual(r_models_discovered.status_code, 200)

    # ------------------------------------------------------------------
    # [P1-6] POSIX 进程树强杀误报与探测子进程泄漏修复
    # ------------------------------------------------------------------
    def test_p1_6_posix_kill_process_tree_and_probe_session(self) -> None:
        import cli_presets
        import win_job

        fake_proc = mock.MagicMock()
        fake_proc.pid = 43210
        fake_proc.poll.return_value = 0  # 模拟父进程已先退出，但进程组仍可能有孙进程
        fake_proc.wait.return_value = 0

        signals_sent: list[tuple[int, int]] = []

        def _fake_killpg(pgid, sig):
            signals_sent.append((pgid, sig))

        with (
            mock.patch.object(win_job.os, "name", "posix"),
            mock.patch.object(win_job.os, "getpgid", create=True, return_value=43210),
            mock.patch.object(win_job.os, "killpg", create=True, side_effect=_fake_killpg),
            mock.patch.object(win_job.signal, "SIGTERM", 15, create=True),
            mock.patch.object(win_job.signal, "SIGKILL", 9, create=True),
        ):
            confirmed = win_job.terminate_process_tree(fake_proc)

        self.assertTrue(confirmed)
        self.assertEqual(signals_sent, [(43210, 15), (43210, 9)])

        # cli_presets POSIX 探测：start_new_session=True 且超时时 killpg(pid, SIGKILL)
        probe_proc = mock.MagicMock()
        probe_proc.pid = 54321
        probe_proc.communicate.side_effect = [subprocess.TimeoutExpired(cmd=["tool"], timeout=1.0), ("", "")]
        killed_pg: list[tuple[int, int]] = []
        with (
            mock.patch.object(cli_presets.os, "name", "posix"),
            mock.patch.object(cli_presets.os, "killpg", create=True, side_effect=lambda p, s: killed_pg.append((p, s))),
            mock.patch.object(cli_presets.signal, "SIGKILL", 9, create=True),
            mock.patch("cli_presets.subprocess.Popen", return_value=probe_proc) as m_popen,
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                cli_presets._run_probe(["tool", "--version"], 1.0)
            self.assertTrue(m_popen.call_args.kwargs.get("start_new_session"))
            self.assertEqual(killed_pg, [(54321, 9)])

    # ------------------------------------------------------------------
    # [P1-7] OAuth _global_revoke_gen 竞态与 provider 透传 token 对象修复
    # ------------------------------------------------------------------
    def test_p1_7_oauth_global_revoke_gen_and_provider_token_passthrough(self) -> None:
        from oauth_provider import GatewayOAuthProvider
        from v3_state.db import StateDB
        from v3_state.oauth_repo import OAuthRepo

        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                repo = OAuthRepo(db, channel_id="gemini")

                # 模拟签发落库期间发生未知 client_id 的全局吊销（仅递增 _global_revoke_gen）
                orig_store_single = repo._store_single

                def _store_and_global_revoke(*args, **kwargs):
                    orig_store_single(*args, **kwargs)
                    with repo._lock:
                        repo._global_revoke_gen += 1

                with mock.patch.object(repo, "_store_single", side_effect=_store_and_global_revoke):
                    with self.assertRaisesRegex(ValueError, "并发吊销"):
                        repo.issue_token("cli-a", ["mcp"], None)
                self.assertEqual(repo._access_cache, {})

                # _warm_access_cache 在并发全局吊销时不得回填过期缓存
                tok = repo.issue_token("cli-b", ["mcp"], None)
                repo._access_cache.clear()
                orig_list = db.list_active_oauth_tokens

                def _list_and_global_revoke(*args, **kwargs):
                    rows = orig_list(*args, **kwargs)
                    with repo._lock:
                        repo._global_revoke_gen += 1
                    return rows

                with mock.patch.object(db, "list_active_oauth_tokens", side_effect=_list_and_global_revoke):
                    loaded = repo._warm_access_cache()
                self.assertEqual(loaded, 0)
                self.assertIsNone(repo.load_access_token(tok.token))

                # GatewayOAuthProvider.revoke_token 必须直接传 token 对象以保留 client_id
                from config import GatewayConfig
                fake_store = mock.MagicMock()
                cfg = GatewayConfig(
                    project_root=Path(td),
                    data_dir=Path(td) / "data",
                    port=8787,
                    public_base_url="https://demo.ts.net",
                    login_password="pw",
                )
                provider = GatewayOAuthProvider(cfg, fake_store)
                token_obj = SimpleNamespace(token="raw_tok_123", client_id="cli-hint")
                asyncio.run(provider.revoke_token(token_obj))
                fake_store.revoke_token.assert_called_once_with(token_obj)
            finally:
                db.close()

    # ------------------------------------------------------------------
    # [P1-8] DB 协作清理内部 Future 异常透传防挂死
    # ------------------------------------------------------------------
    def test_p1_8_db_cooperative_prune_propagates_step_future_error(self) -> None:
        from v3_state.db import StateDB

        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                failed_step_fut: Future = Future()
                failed_step_fut.set_exception(RuntimeError("writer thread crashed"))
                with mock.patch.object(db, "_submit_write", return_value=failed_step_fut):
                    done = db.prune_telemetry(wait=False)
                    self.assertTrue(done.done())
                    with self.assertRaisesRegex(RuntimeError, "writer thread crashed"):
                        done.result(timeout=1.0)
            finally:
                db.close()

    # ------------------------------------------------------------------
    # [P1-9] 显式代理投递必须先执行 DNS/DoH 公网 IP SSRF 预检
    # ------------------------------------------------------------------
    def test_p1_9_proxy_delivery_enforces_dns_public_ip_ssrf_check(self) -> None:
        from admin import mcp_event_delivery as delivery

        async def _run():
            loop = asyncio.get_running_loop()
            private_dns = mock.AsyncMock(
                return_value=[(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))]
            )
            public_dns = mock.AsyncMock(
                return_value=[(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("1.1.1.1", 443))]
            )
            secret = "whsec_" + "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
            evt = {"eventId": "evt_1", "name": "dot.review.requested", "timestamp": "2026-10-01T00:00:00Z", "data": {}}

            # 解析为私网 IP 时，即使配置了代理也必须拦截且不调用 _post_via_proxy
            with (
                mock.patch.object(delivery, "_resolve_proxy_url", return_value="http://127.0.0.1:8080"),
                mock.patch.object(loop, "getaddrinfo", private_dns),
                mock.patch.object(delivery, "_post_via_proxy", new_callable=mock.AsyncMock) as m_proxy,
            ):
                with self.assertRaises(delivery.DeliveryError) as cm:
                    await delivery.send_event("https://internal.example.org/cb", secret, "sub_1", evt)
                self.assertEqual(cm.exception.reason, "invalid_url")
                m_proxy.assert_not_awaited()

            # 解析为公网 IP 时放行 _post_via_proxy
            with (
                mock.patch.object(delivery, "_resolve_proxy_url", return_value="http://127.0.0.1:8080"),
                mock.patch.object(loop, "getaddrinfo", public_dns),
                mock.patch.object(delivery, "_post_via_proxy", new_callable=mock.AsyncMock, return_value=(200, b"")) as m_proxy_ok,
            ):
                status = await delivery.send_event("https://public.example.org/cb", secret, "sub_1", evt)
                self.assertEqual(status, 200)
                m_proxy_ok.assert_awaited_once()

        asyncio.run(_run())

    # ------------------------------------------------------------------
    # [Item 12] 高价值收口项回归验证
    # ------------------------------------------------------------------
    def test_item_12_high_value_hardening_items(self) -> None:
        from admin.context import AdminContext
        from config import GatewayConfig
        import server

        # 1) AdminContext.resolve_task_project 已删除
        self.assertFalse(hasattr(AdminContext, "resolve_task_project"))

        # 2) 公网 OAuth /login 成功 303 重定向带 _CONSENT_SECURITY_HEADERS
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = GatewayConfig(
                project_root=root,
                data_dir=root / "data",
                port=8787,
                public_base_url="https://demo.example.ts.net",
                login_password="secret-pw-123",
            )
            app = server.build_app(cfg)
            with TestClient(app, base_url="http://127.0.0.1:8787", follow_redirects=False) as client:
                resp = client.post(
                    "/authorize",
                    headers={"Origin": "http://127.0.0.1:8787"},
                    data={"password": "secret-pw-123", "next": "client_id=abc"},
                )
            self.assertEqual(resp.status_code, 303)
            for k, v in server._CONSENT_SECURITY_HEADERS.items():
                self.assertEqual(resp.headers.get(k), v)

        # 3) admin/dot_access.py 使用 const_time_equals 比对 review_code 哈希
        dot_src = (ROOT / "admin" / "dot_access.py").read_text(encoding="utf-8")
        self.assertIn('const_time_equals(_digest(obj["review_code"])', dot_src)

        # 4) THIRD_PARTY_NOTICES 移除 similar 2.7.0 并补充 Apache-2.0 WITH LLVM-exception
        notices = (ROOT / "THIRD_PARTY_NOTICES").read_text(encoding="utf-8")
        self.assertNotIn("| `similar` | `2.7.0` |", notices)
        self.assertIn("Apache-2.0 WITH LLVM-exception", notices)

        # 5) config.local.example.json 移除 dot_delegate_model 示例项
        example_cfg = json.loads((ROOT / "config.local.example.json").read_text(encoding="utf-8"))
        self.assertNotIn("dot_delegate_model", example_cfg)
        self.assertNotIn("_comment_dot_delegate_model", example_cfg)

        # 6) api_tasks_diff 过滤 diff_stat 中的敏感路径行
        import admin
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            proj = td_path / "proj"
            data_dir = td_path / "data"
            proj.mkdir()
            data_dir.mkdir()
            (proj / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (proj / "app.py").write_text("x = 1\n", encoding="utf-8")
            gw_cfg = GatewayConfig(
                project_root=proj,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://demo.example.ts.net",
                login_password="pw-test-123",
            )
            fake_dispatcher = SimpleNamespace(
                _load_task=lambda _tid: {
                    "task_id": "t_stat_1",
                    "channel": "gemini",
                    "project": proj.name,
                    "project_root": str(proj),
                    "review_bundle": {
                        "base_head": "1111111",
                        "current_head": "2222222",
                        "head_changed": True,
                        "changed_files": ["app.py", ".env"],
                        "diff_stat": " .env | 1 +\n app.py | 2 ++\n 2 files changed, 3 insertions(+)\n",
                    },
                },
            )
            routes = admin.build_admin_routes(gw_cfg, data_dir / "projects.json", agent_dispatcher=fake_dispatcher)
            client = TestClient(Starlette(routes=routes), base_url="http://127.0.0.1:8787", client=("127.0.0.1", 50000))
            from config import SESSION_COOKIE_NAME, session_token
            client.cookies.set(SESSION_COOKIE_NAME, session_token("pw-test-123"))
            with mock.patch("admin.routes_tasks.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")):
                r_diff = client.get("/admin/api/tasks/t_stat_1/diff", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_diff.status_code, 200)
            payload = r_diff.json()
            self.assertNotIn(".env", payload["diff_stat"])
            self.assertIn("app.py", payload["diff_stat"])
            self.assertNotIn(".env", payload["changed_files"])

        # 7) export_release_tree 支持通过本地规则文件加载自定义禁用标识
        sys.path.insert(0, str(ROOT / "scripts"))
        import export_release_tree as exporter
        with tempfile.TemporaryDirectory() as td:
            rule_file = Path(td) / "forbidden.txt"
            rule_file.write_text("# comment\nSyntheticSecretTag\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"GW_EXPORT_FORBIDDEN_FILE": str(rule_file)}, clear=False):
                findings = exporter.scan_content_leaks("README.md", "Demo SyntheticSecretTag line\n")
                clean = exporter.scan_content_leaks("README.md", "Demo public line\n")
            self.assertEqual(findings, ["README.md 包含禁止导出的内部标识"])
            self.assertFalse(any("SyntheticSecretTag" in f for f in findings))
            self.assertEqual(clean, [])

    # ------------------------------------------------------------------
    # [R2-P1-1] git_inspect 与 fs_git._precomputed_sensitive_rels 纵深过滤 .gatewayignore
    # ------------------------------------------------------------------
    def test_r2_p1_1_git_inspect_and_precomputed_diff_hide_gatewayignore(self) -> None:
        import fs_git
        import path_guard
        from v3_index import git_engine

        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "tester",
                "GIT_AUTHOR_EMAIL": "tester@example.com",
                "GIT_COMMITTER_NAME": "tester",
                "GIT_COMMITTER_EMAIL": "tester@example.com",
            }
            subprocess.run(["git", "init"], cwd=root, env=env, check=True, capture_output=True)
            (root / ".gatewayignore").write_text("private_dir/\n*.secret\n", encoding="utf-8")
            (root / "private_dir").mkdir()
            (root / "private_dir" / "notes.txt").write_text("base secret\n", encoding="utf-8")
            (root / "keep.txt").write_text("base public\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, env=env, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=root, env=env, check=True, capture_output=True)

            # 修改被 .gatewayignore 忽略的文件（工作区无其他脏文件时 clean 应为 True）
            (root / "private_dir" / "notes.txt").write_text("LEAK_SHOULD_NOT_APPEAR\n", encoding="utf-8")
            path_guard.reset_gatewayignore_cache()
            git_engine.invalidate_git_cache(root)

            fast = git_engine.get_git_status_fast(root, _include_sensitive_rels=True)
            self.assertTrue(fast["ok"], fast)
            self.assertTrue(fast["clean"])
            self.assertEqual(fast["entries"], [])
            self.assertEqual(fast["hidden_sensitive_count"], 1)
            self.assertIn("private_dir/notes.txt", fast["_sensitive_rels"])

            # 再修改一个公开文件，验证 git_inspect(status + diff_stat + diff) 完全隐藏忽略文件
            (root / "keep.txt").write_text("PUBLIC_CHANGE_OK\n", encoding="utf-8")
            git_engine.invalidate_git_cache(root)
            insp = git_engine.git_inspect(root, sections=["status", "diff_stat", "diff"])
            self.assertTrue(insp["ok"], insp)
            self.assertFalse(insp["status"]["clean"])
            self.assertEqual([e["path"] for e in insp["status"]["entries"]], ["keep.txt"])
            self.assertNotIn("private_dir/notes.txt", insp["status"]["text"])
            self.assertNotIn("private_dir/notes.txt", insp["diff_stat"]["text"])
            self.assertNotIn("LEAK_SHOULD_NOT_APPEAR", insp["diff"]["text"])
            self.assertIn("PUBLIC_CHANGE_OK", insp["diff"]["text"])

            # 直接按 rel_path 指定被忽略路径也必须拒绝
            scoped = git_engine.git_inspect(root, sections=["diff"], rel_path="private_dir/notes.txt")
            self.assertFalse(scoped["ok"])
            self.assertIn(".gatewayignore", scoped["error"])

            # fs_git.git_diff 在 _precomputed_sensitive_rels 非空分支下仍对入参做 _is_hidden_git_path 纵深校验
            fs_git.invalidate_git_diff_cache(root)
            diff_res = fs_git.git_diff(
                root,
                _verified_toplevel=True,
                _precomputed_sensitive_rels=set(),
                _precomputed_entries=[
                    {"path": "private_dir/notes.txt", "staged": "", "unstaged": "M"},
                    {"path": "keep.txt", "staged": "", "unstaged": "M"},
                ],
            )
            self.assertTrue(diff_res["ok"], diff_res)
            self.assertNotIn("private_dir/notes.txt", diff_res["diff"])
            self.assertNotIn("LEAK_SHOULD_NOT_APPEAR", diff_res["diff"])
            self.assertIn("PUBLIC_CHANGE_OK", diff_res["diff"])


if __name__ == "__main__":
    unittest.main()
