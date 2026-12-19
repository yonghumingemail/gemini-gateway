# === FILE: tests/test_wave_opt_security_fs.py ===
"""Wave 4 安全与正确性收口专项单测（W4-1 / W4-2 / W4-3 / W4-4 / W4-6）。"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import agent_dispatch
import exec_guard
import exec_runner
import fs_backup
import fs_read
import fs_write


class TestW41AuditListRedaction(unittest.TestCase):
    """W4-1: write_exec_audit 支持 list / tuple 命令逐项脱敏。"""

    def test_write_exec_audit_redacts_list_and_tuple_commands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            gh_tok = "ghp_" + "AbCdEf1234567890SecretVal"
            sk_tok = "sk-proj-" + "9999888877776666SecretKey"
            exec_runner.write_exec_audit(
                data_dir,
                {
                    "action": "run_command",
                    "command": [
                        "curl",
                        "-H",
                        f"Authorization: Bearer {gh_tok}",
                        f"--api-key={sk_tok}",
                        "https://example.com/health",
                    ],
                },
            )
            exec_runner.write_exec_audit(
                data_dir,
                {
                    "action": "run_command",
                    "command": ("python", "-c", f"api_key='{sk_tok}'"),
                },
            )

            log_text = (data_dir / "exec_audit.log").read_text(encoding="utf-8")
            self.assertNotIn(gh_tok, log_text)
            self.assertNotIn(sk_tok, log_text)
            lines = [json.loads(line) for line in log_text.splitlines() if line.strip()]
            self.assertEqual(len(lines), 2)
            self.assertIsInstance(lines[0]["command"], list)
            self.assertEqual(lines[0]["command"][0], "curl")
            self.assertIn("[REDACTED]", lines[0]["command"][2])
            self.assertIn("[REDACTED]", lines[0]["command"][3])
            self.assertEqual(lines[0]["command"][4], "https://example.com/health")
            self.assertIn("[REDACTED]", lines[1]["command"][2])


class TestW42SensitiveEnvNoUnderscore(unittest.TestCase):
    """W4-2: _SENSITIVE_ENV_RE 覆盖无下划线密钥变量且不误伤常规构建变量。"""

    def test_strips_no_underscore_secrets_and_preserves_normal_vars(self) -> None:
        fake_env = {
            "PATH": "/usr/bin",
            "PYTHONPATH": "/repo/src",
            "AUTHOR": "dev",
            "GIT_AUTHOR_NAME": "dev",
            "TOKENIZER": "cl100k_base",
            "HF_TOKENIZER_PATH": "/models/tok",
            "PUBLIC_KEY": "ssh-ed25519 AAAA",
            "SECRETARY_URL": "https://internal.local",
            "BYPASS_CACHE": "1",
            # 无下划线敏感变量
            "APIKEY": "k1",
            "OPENAIAPIKEY": "k2",
            "AUTHTOKEN": "t1",
            "DBPASSWORD": "p1",
            "APPSECRET": "s1",
            "CLIENTSECRET": "s2",
            "PRIVATEKEY": "pk1",
            "DATABASEURL": "postgres://u:p@h/db",
            "REDISURL": "redis://:pass@h:6379",
            "SESSIONID": "sid123",
            "AUTHHEADER": "Bearer xyz",
            "MY_APIKEY_PROD": "k3",
        }
        exec_runner.clear_exec_caches()
        with mock.patch.dict(os.environ, fake_env, clear=True):
            env = exec_runner.build_exec_env()

        for kept in (
            "PATH",
            "PYTHONPATH",
            "AUTHOR",
            "GIT_AUTHOR_NAME",
            "TOKENIZER",
            "HF_TOKENIZER_PATH",
            "PUBLIC_KEY",
            "SECRETARY_URL",
            "BYPASS_CACHE",
        ):
            self.assertEqual(env.get(kept), fake_env[kept], f"不应误伤常规变量：{kept}")


class TestW43ExecGuardHardening(unittest.TestCase):
    """W4-3: argv[0] basename 归一 + 高危绕过样本全拒 + 合法开发命令零误杀。"""

    def test_bypass_samples_all_rejected(self) -> None:
        blocked = [
            # argv[0] 路径 / 引号 / .exe 归一
            r"'/bin/rm' -rf /",
            # rm --recursive 与裸 rm -rf .
            "rm --recursive --force /",
            "rm --recursive -f ..",
            "rm -rf .",
            "rm -rf ./",
            "rm -rf $HOME",
            # rd / rmdir /s /q
            "rmdir /s /q .",
            "rd /q /s ..",
            # PowerShell Remove-Item 相对穿越与家目录
            "Remove-Item -Recurse -Force ..",
            r"Remove-Item -Recurse ..\secret",
            "Remove-Item -Recurse ~",
            "Remove-Item -Recurse $HOME",
            "ri -Recurse -Force .",
            # PowerShell -Command / -c 内层包装展开
            r'powershell -Command "Remove-Item -Recurse -Force C:\"',
            'pwsh -c "rm -rf /"',
        ]
        for cmd in blocked:
            self.assertIsNotNone(
                exec_guard.check_accident_guard(cmd),
                f"应拦截高危命令：{cmd}",
            )

    def test_legitimate_dev_commands_allowed(self) -> None:
        allowed = [
            "git status",
            "git -c core.quotepath=false status",
            "pytest -q tests/test_wave1_security_guard.py",
            r"Remove-Item .\build\tmp.txt",
            r"Remove-Item -Recurse -Force .\build\cache",
            "rm -rf ./build/tmp",
            "rd /q /s build",
            'echo "git push"',
            'powershell -Command "Get-ChildItem"',
            "python -m unittest discover -s tests",
        ]
        for cmd in allowed:
            self.assertIsNone(
                exec_guard.check_accident_guard(cmd),
                f"不应误杀合法命令：{cmd}",
            )


class TestW44InterruptTaskTerminalSse(unittest.TestCase):
    """W4-4: interrupt_task 取消后立即通过事件总线推送 agent_task_terminal。"""

    def test_interrupt_task_emits_terminal_sse_immediately(self) -> None:
        class _FakeBus:
            def __init__(self) -> None:
                self.events: list[tuple[str, str, dict]] = []

            def publish(self, topic: str, event: str, payload: dict) -> None:
                self.events.append((topic, event, payload))

        class _FakeJobMgr:
            def kill_job(self, job_id: str) -> dict:
                return {"ok": True, "job_id": job_id, "already_finished": False}

            def read_log_text(self, job_id: str, max_bytes: int = 65536) -> tuple[str, int, bool]:
                return ("partial log", 11, False)

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            bus = _FakeBus()
            fake_jm = _FakeJobMgr()
            fake_cfg = mock.MagicMock()
            fake_cfg.project_root = proj
            fake_cfg.data_dir = data_dir
            mgr = agent_dispatch.AgentDispatcher(
                fake_cfg,
                job_manager=fake_jm,  # type: ignore[arg-type]
                channel_id="gemini",
            )
            mgr._event_bus = bus
            tid = "task_cancel_sse_001"
            req_id = "req_cancel_sse_001"
            mgr._mem_by_req_id[req_id] = tid
            mgr._mem_by_task_id[tid] = {
                "client_request_id": req_id,
                "task_id": tid,
                "revision": 1,
                "boot_epoch": mgr._boot_epoch,
                "agent": "codex",
                "channel": "gemini",
                "project_root": str(proj),
                "project_name": "proj",
                "state": "running",
                "source": "admin",
                "created_at": 1000.0,
            }

            with mock.patch.object(agent_dispatch, "_notify_task_terminal_toast"):
                res = mgr.interrupt_task(task_id=tid, project_root=proj)

            self.assertTrue(res["ok"], res)
            self.assertEqual(res["state"], "cancelled")
            terminal_events = [e for e in bus.events if e[0] == "core" and e[1] == "agent_task_terminal"]
            self.assertEqual(len(terminal_events), 1, f"应立即推送 1 条 agent_task_terminal，实际：{bus.events}")
            payload = terminal_events[0][2]
            self.assertEqual(payload.get("task_id"), tid)
            self.assertEqual(payload.get("state"), "cancelled")


class TestW46FsBackupEncodingAndWriteNote(unittest.TestCase):
    """W4-6: 10MB 删除安全归档与恢复、GBK/GB18030 读写回环、write_note 支持 undo_edit。"""

    def test_10mb_delete_archives_and_restores_via_undo_edit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            payload = b"0123456789ABCDEF" * (10 * 1024 * 1024 // 16)  # 10MB
            big = proj / "large_asset.bin"
            big.write_bytes(payload)

            del_res = fs_write.delete_file(proj, "large_asset.bin", data_dir)
            self.assertTrue(del_res["ok"], del_res)
            self.assertTrue(del_res["deleted"])
            self.assertTrue(del_res.get("archived"))
            self.assertFalse(big.exists())

            # 未写入 SQLite blob，但归档文件存在且 list_backups 可见
            conn = sqlite3.connect(str(data_dir / "backups.sqlite3"))
            try:
                blob_cnt = conn.execute("SELECT COUNT(*) FROM backup_blobs").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(blob_cnt, 0)

            backups = fs_backup.list_backups(data_dir, limit=10)
            self.assertTrue(any(b["id"] == del_res["backup"] for b in backups))

            # undo_edit 完整恢复 10MB 文件
            undo_res = fs_backup.undo_edit(data_dir, proj)
            self.assertTrue(undo_res["ok"], undo_res)
            self.assertTrue(big.is_file())
            self.assertEqual(big.stat().st_size, len(payload))
            self.assertEqual(big.read_bytes(), payload)

    def test_gbk_read_and_write_roundtrip_preserves_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            gbk_file = proj / "legacy_gbk.txt"
            orig_text = "第一行：中文配置\n第二行：旧值\n"
            gbk_file.write_bytes(orig_text.encode("gb18030"))

            # 1) read_file 回落 gb18030 并回报 encoding
            read_res = fs_read.read_file(proj, "legacy_gbk.txt")
            self.assertTrue(read_res["ok"], read_res)
            self.assertEqual(read_res.get("encoding"), "gb18030")
            self.assertIn("中文配置", read_res["content"])
            self.assertNotIn("\ufffd", read_res["content"])

            # 2) edit_file 保持 gb18030 编码写回
            edit_res = fs_write.edit_file(
                proj,
                "legacy_gbk.txt",
                old_text="第二行：旧值",
                new_text="第二行：新值测试",
                data_dir=data_dir,
            )
            self.assertTrue(edit_res["ok"], edit_res)
            raw_after_edit = gbk_file.read_bytes()
            with self.assertRaises(UnicodeDecodeError):
                raw_after_edit.decode("utf-8", errors="strict")
            self.assertEqual(raw_after_edit.decode("gb18030"), "第一行：中文配置\n第二行：新值测试\n")

            # 3) write_file(overwrite=True) 也保持原 gb18030 编码
            wf_res = fs_write.write_file(
                proj,
                "legacy_gbk.txt",
                "覆写中文内容\n",
                overwrite=True,
                data_dir=data_dir,
            )
            self.assertTrue(wf_res["ok"], wf_res)
            raw_after_wf = gbk_file.read_bytes()
            with self.assertRaises(UnicodeDecodeError):
                raw_after_wf.decode("utf-8", errors="strict")
            self.assertEqual(raw_after_wf.decode("gb18030"), "覆写中文内容\n")

    def test_write_note_supports_undo_edit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            note_path = proj / "GEMINI_TASK.md"
            # 1) 首次新建 -> undo_edit 可撤回删除
            r1 = fs_write.write_note(proj, "# 任务一\n初始内容\n", data_dir=data_dir)
            self.assertTrue(r1["ok"], r1)
            self.assertTrue(r1.get("backup"))
            self.assertTrue(note_path.is_file())

            # 2) 覆盖写入 -> undo_edit 可恢复到上一版内容
            r2 = fs_write.write_note(proj, "# 任务二\n覆盖后的内容\n", data_dir=data_dir)
            self.assertTrue(r2["ok"], r2)
            self.assertTrue(r2.get("backup"))
            self.assertIn("覆盖后的内容", note_path.read_text(encoding="utf-8"))

            u1 = fs_backup.undo_edit(data_dir, proj)
            self.assertTrue(u1["ok"], u1)
            self.assertEqual(note_path.read_text(encoding="utf-8"), "# 任务一\n初始内容\n")

            # 3) 再次 undo_edit 撤回首次新建，删除 GEMINI_TASK.md
            u2 = fs_backup.undo_edit(data_dir, proj)
            self.assertTrue(u2["ok"], u2)
            self.assertFalse(note_path.exists())


if __name__ == "__main__":
    unittest.main()
