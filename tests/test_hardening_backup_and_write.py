"""回归测试：fs_backup.py 与 fs_write.py 大文件备份、.meta 锁校验、脱敏与事务安全加固。"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import fs_backup
import fs_write
from path_guard import PathEscapeError


class TestHardeningBackupAndWrite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = self.base / "proj"
        self.data = self.base / "data"
        self.root.mkdir(parents=True, exist_ok=True)
        self.data.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_interrupted_batch_can_be_undone_after_process_exit(self):
        import subprocess
        import sys

        for name in ("one.txt", "two.txt"):
            (self.root / name).write_bytes(b"before")
        # 真正结束子进程，确保不会通过异常补偿或 finally 偷跑提交。
        code = """
import os, sys, fs_write
from pathlib import Path
write = fs_write._atomic_write_bytes
def interrupt(*args, **kwargs):
    write(*args, **kwargs)
    os._exit(27)
fs_write._atomic_write_bytes = interrupt
fs_write.batch_edit(Path(sys.argv[1]), [
    {"path": name, "old_text": "before", "new_text": "after"}
    for name in ("one.txt", "two.txt")
], data_dir=Path(sys.argv[2]))
"""
        child = subprocess.run([sys.executable, "-B", "-c", code, str(self.root), str(self.data)],
                               cwd=Path(fs_write.__file__).parent, timeout=30)
        self.assertEqual(child.returncode, 27)
        self.assertEqual((self.root / "one.txt").read_bytes(), b"after")
        rows = fs_backup.list_backups(self.data)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["state"] == "pending" for r in rows))
        (self.root / "one.txt").write_bytes(b"later")
        self.assertFalse(fs_backup.undo_edit(self.data, self.root)["ok"])
        self.assertEqual((self.root / "one.txt").read_bytes(), b"later")
        (self.root / "one.txt").write_bytes(b"after")
        result = fs_backup.undo_edit(self.data, self.root)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["count"], 1)
        for name in ("one.txt", "two.txt"):
            self.assertEqual((self.root / name).read_bytes(), b"before")
        self.assertFalse(fs_backup.undo_edit(self.data, self.root)["ok"])

    def test_interrupted_create_batch_undo_skips_uncreated_file_cleanly(self):
        import subprocess
        import sys

        code = """
import os, sys, fs_write
from pathlib import Path
write = fs_write._atomic_write_bytes
def interrupt(*args, **kwargs):
    write(*args, **kwargs)
    os._exit(29)
fs_write._atomic_write_bytes = interrupt
fs_write.batch_edit(Path(sys.argv[1]), [
    {"path": "new_one.txt", "create": True, "content": "alpha"},
    {"path": "new_two.txt", "create": True, "content": "beta"},
], data_dir=Path(sys.argv[2]))
"""
        child = subprocess.run([sys.executable, "-B", "-c", code, str(self.root), str(self.data)],
                               cwd=Path(fs_write.__file__).parent, timeout=30)
        self.assertEqual(child.returncode, 29)
        self.assertTrue((self.root / "new_one.txt").is_file())
        self.assertFalse((self.root / "new_two.txt").exists())

        candidate = fs_backup.latest_undo_candidate(self.data, self.root)
        self.assertIsNotNone(candidate)
        preview = fs_backup.preview_batch_undo(self.data, candidate["target_id"], expected_root=self.root)
        self.assertTrue(preview["ok"], preview)
        self.assertTrue(preview["can_undo_safely"], preview)
        self.assertEqual(preview["missing"], [])

        undone = fs_backup.undo_edit(self.data, self.root)
        self.assertTrue(undone["ok"], undone)
        self.assertEqual(undone["count"], 1)
        self.assertFalse((self.root / "new_one.txt").exists())
        self.assertFalse((self.root / "new_two.txt").exists())
        batch_rows = [r for r in self._query_backup_rows() if r["batch_id"] == candidate["target_id"]]
        self.assertEqual(len(batch_rows), 2)
        self.assertTrue(all(r["state"] == "committed" and r["restored"] == 1 for r in batch_rows))

    def test_concurrent_restore_batch_reloads_under_file_lock_after_rollback(self):
        import threading

        f1 = self.root / "race_1.txt"
        f2 = self.root / "race_2.txt"
        f1.write_text("orig-1\n", encoding="utf-8")
        f2.write_text("orig-2\n", encoding="utf-8")

        entered_write = threading.Event()
        allow_fail = threading.Event()
        orig_write = fs_write._atomic_write_bytes
        calls = {"n": 0}

        def gated_write(target, data, *args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                orig_write(target, data, *args, **kwargs)
                entered_write.set()
                allow_fail.wait(timeout=5.0)
                return
            if calls["n"] == 2:
                raise OSError("disk full on second file")
            return orig_write(target, data, *args, **kwargs)

        edit_result: dict = {}

        def run_edit():
            with mock.patch.object(fs_write, "_atomic_write_bytes", side_effect=gated_write):
                edit_result.update(fs_write.batch_edit(
                    self.root,
                    [
                        {"path": "race_1.txt", "old_text": "orig-1", "new_text": "new-1"},
                        {"path": "race_2.txt", "old_text": "orig-2", "new_text": "new-2"},
                    ],
                    data_dir=self.data,
                    best_effort=False,
                ))

        t_edit = threading.Thread(target=run_edit)
        t_edit.start()
        self.assertTrue(entered_write.wait(timeout=5.0))

        # 此时 pending 批次已可见，但 batch_edit 仍持有文件锁；并发发起 restore_batch 应排队等待并在拿锁后重载。
        cand = fs_backup.latest_undo_candidate(self.data, self.root)
        self.assertIsNotNone(cand)
        pending_bid = cand["target_id"]
        undo_result: dict = {}

        def run_undo():
            undo_result.update(fs_backup.restore_batch(self.data, pending_bid, expected_root=self.root))

        t_undo = threading.Thread(target=run_undo)
        t_undo.start()
        allow_fail.set()
        t_edit.join(timeout=5.0)
        t_undo.join(timeout=5.0)

        self.assertFalse(edit_result.get("ok"))
        # batch_edit 回滚并清空 pending 批次后，并发 restore_batch 拿锁重载应发现批次已消失，绝不拿陈旧快照覆盖文件。
        self.assertFalse(undo_result.get("ok"), undo_result)
        self.assertEqual(f1.read_text(encoding="utf-8"), "orig-1\n")
        self.assertEqual(f2.read_text(encoding="utf-8"), "orig-2\n")

    def _query_backup_rows(self) -> list[sqlite3.Row]:
        db = fs_backup._backup_db_path(self.data)
        if not db.is_file():
            return []
        conn = sqlite3.connect(str(db))
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute("SELECT * FROM backups ORDER BY seq ASC").fetchall()
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # M4-P1-11: _MAX_PRE_RESTORE_BACKUPS == 120
    # ------------------------------------------------------------------
    def test_max_pre_restore_backups_is_120(self) -> None:
        self.assertEqual(fs_backup._MAX_PRE_RESTORE_BACKUPS, 120)

    # ------------------------------------------------------------------
    # M4-P1-02 & M4-P1-03: move_file / undo_move 联动 .meta 纳入 lock_keys 与持锁校验
    # ------------------------------------------------------------------
    def test_move_file_and_undo_move_lock_meta_paths_sorted(self) -> None:
        src = self.root / "Assets" / "a.cs"
        src_meta = self.root / "Assets" / "a.cs.meta"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text("class A {}\n", encoding="utf-8")
        src_meta.write_text("guid: 123\n", encoding="utf-8")

        move_locked: list[str] = []
        orig_write_lock = fs_write._get_file_lock

        def _capture_move_lock(p: Path):
            move_locked.append(os.path.normcase(os.path.realpath(str(p))))
            return orig_write_lock(p)

        with mock.patch.object(fs_write, "_get_file_lock", side_effect=_capture_move_lock):
            res = fs_write.move_file(
                self.root, "Assets/a.cs", "Assets/b.cs", sync_unity_meta=True, data_dir=self.data
            )
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["meta_moved"])
        self.assertEqual(move_locked, sorted(move_locked))
        self.assertEqual(len(move_locked), 4)
        self.assertTrue(any(k.endswith("a.cs.meta") for k in move_locked))
        self.assertTrue(any(k.endswith("b.cs.meta") for k in move_locked))

        undo_locked: list[str] = []
        orig_backup_lock = fs_backup._get_file_lock

        def _capture_undo_lock(p: Path):
            undo_locked.append(os.path.normcase(os.path.realpath(str(p))))
            return orig_backup_lock(p)

        with mock.patch.object(fs_backup, "_get_file_lock", side_effect=_capture_undo_lock):
            undo_res = fs_backup.undo_edit(self.data, self.root)
        self.assertTrue(undo_res["ok"], undo_res)
        self.assertEqual(undo_res["action"], "undo_move")
        self.assertEqual(undo_locked, sorted(undo_locked))
        self.assertEqual(len(undo_locked), 4)
        self.assertTrue(any(k.endswith("a.cs.meta") for k in undo_locked))
        self.assertTrue(any(k.endswith("b.cs.meta") for k in undo_locked))
        self.assertTrue(src.is_file())
        self.assertTrue(src_meta.is_file())

    def test_move_file_meta_escape_rejected_under_lock(self) -> None:
        src = self.root / "a.cs"
        src_meta = self.root / "a.cs.meta"
        src.write_text("class A {}\n", encoding="utf-8")
        src_meta.write_text("guid: 123\n", encoding="utf-8")

        orig_resolve = fs_write.resolve_writable_path

        def _reject_meta(root: Path, rel_path: str) -> Path:
            if rel_path.endswith(".meta"):
                raise PathEscapeError("路径包含符号链接或联接点，拒绝写入")
            return orig_resolve(root, rel_path)

        with mock.patch.object(fs_write, "resolve_writable_path", side_effect=_reject_meta):
            res = fs_write.move_file(
                self.root, "a.cs", "b.cs", sync_unity_meta=True, data_dir=self.data
            )
        self.assertFalse(res["ok"])
        self.assertIn(".meta", res["error"])
        self.assertTrue(src.is_file())
        self.assertFalse((self.root / "b.cs").exists())

    def test_undo_move_meta_escape_and_lexists_rejected(self) -> None:
        src = self.root / "a.cs"
        src_meta = self.root / "a.cs.meta"
        src.write_text("class A {}\n", encoding="utf-8")
        src_meta.write_text("guid: 123\n", encoding="utf-8")

        mv = fs_write.move_file(
            self.root, "a.cs", "b.cs", sync_unity_meta=True, data_dir=self.data
        )
        self.assertTrue(mv["ok"], mv)

        # 1) 持锁后 .meta 路径被 resolve_writable_path 拦截
        orig_resolve = fs_backup.resolve_writable_path

        def _reject_meta(root: Path, rel_path: str) -> Path:
            if rel_path.endswith(".meta"):
                raise PathEscapeError("路径包含符号链接或联接点，拒绝写入")
            return orig_resolve(root, rel_path)

        with mock.patch.object(fs_backup, "resolve_writable_path", side_effect=_reject_meta):
            res = fs_backup.undo_edit(self.data, self.root)
        self.assertFalse(res["ok"])
        self.assertIn(".meta", res["error"])
        self.assertTrue((self.root / "b.cs").is_file())

        # 2) 原 .meta 路径已存在（lexists 拦截），主文件与备份记录都不应被破坏
        src_meta.write_text("conflict\n", encoding="utf-8")
        res2 = fs_backup.undo_edit(self.data, self.root)
        self.assertFalse(res2["ok"])
        self.assertIn("拒绝覆盖", res2["error"])
        self.assertTrue((self.root / "b.cs").is_file())

    # ------------------------------------------------------------------
    # M4-P1-05: 大文件软删复活拦截 target.is_dir()
    # ------------------------------------------------------------------
    def test_large_delete_restore_rejects_existing_directory(self) -> None:
        target = self.root / "big.bin"
        payload = b"X" * 2048
        target.write_bytes(payload)

        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            del_res = fs_write.delete_file(self.root, "big.bin", data_dir=self.data)
        self.assertTrue(del_res["ok"], del_res)
        self.assertTrue(del_res.get("archived"))
        bid = str(del_res["backup"])
        archive_path = fs_backup._large_backup_path(self.data, bid)
        self.assertTrue(archive_path.is_file())

        # 在原路径建同名目录
        target.mkdir()
        res = fs_backup.restore_backup(self.data, bid, expected_root=self.root)
        self.assertFalse(res["ok"])
        self.assertIn("目录", res["error"])
        # 归档文件必须仍在原位，绝不能被移进同名目录内部，且 restored 仍为 0
        self.assertTrue(archive_path.is_file())
        self.assertEqual(list(target.iterdir()), [])
        rows = self._query_backup_rows()
        matched = [r for r in rows if r["id"] == bid]
        self.assertEqual(len(matched), 1)
        self.assertEqual(int(matched[0]["restored"]), 0)

    # ------------------------------------------------------------------
    # M4-P1-06: delete_file 归档/删除 OSError 回滚备份记录与残留归档文件
    # ------------------------------------------------------------------
    def test_delete_file_unlink_oserror_rolls_back_backup_record(self) -> None:
        target = self.root / "locked.txt"
        target.write_text("keep me\n", encoding="utf-8")

        with mock.patch.object(Path, "unlink", side_effect=PermissionError("locked")):
            res = fs_write.delete_file(self.root, "locked.txt", data_dir=self.data)
        self.assertFalse(res["ok"])
        self.assertIn("删除文件失败", res["error"])
        self.assertTrue(target.is_file())
        self.assertEqual(self._query_backup_rows(), [])

    def test_delete_file_archive_oserror_rolls_back_record_and_residual_file(self) -> None:
        target = self.root / "big_fail.bin"
        target.write_bytes(b"Z" * 2048)

        def _partial_archive_fail(t: Path, data_dir: Path, bid: str) -> Path:
            arch = fs_backup._large_backup_path(data_dir, bid)
            arch.parent.mkdir(parents=True, exist_ok=True)
            arch.write_bytes(b"partial")
            raise OSError("disk full during move")

        with (
            mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024),
            mock.patch.object(fs_write, "_archive_large_file", side_effect=_partial_archive_fail),
        ):
            res = fs_write.delete_file(self.root, "big_fail.bin", data_dir=self.data)

        self.assertFalse(res["ok"])
        self.assertIn("删除文件失败", res["error"])
        self.assertTrue(target.is_file())
        self.assertEqual(self._query_backup_rows(), [])
        large_dir = self.data / "large_backups"
        remaining = list(large_dir.iterdir()) if large_dir.is_dir() else []
        self.assertEqual(remaining, [])

    # ------------------------------------------------------------------
    # M4-P1-07: restore_backup pre_restore 跳过正文时清理无效记录并中止
    # ------------------------------------------------------------------
    def test_restore_backup_aborts_and_cleans_pre_restore_when_target_too_large(self) -> None:
        target = self.root / "doc.txt"
        target.write_text("v1\n", encoding="utf-8")
        edit_res = fs_write.edit_file(
            self.root, "doc.txt", old_text="v1", new_text="v2", data_dir=self.data
        )
        self.assertTrue(edit_res["ok"], edit_res)
        bid = str(edit_res["backup"])

        # 外部把目标文件写大到超过阈值
        big_content = "A" * 2048
        target.write_text(big_content, encoding="utf-8")

        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            res = fs_backup.restore_backup(self.data, bid, expected_root=self.root)
        self.assertFalse(res["ok"])
        self.assertIn("预备份上限", res["error"])
        self.assertEqual(target.read_text(encoding="utf-8"), big_content)
        pre_rows = [r for r in self._query_backup_rows() if r["action"] == "pre_restore"]
        self.assertEqual(pre_rows, [])

    def test_undo_create_aborts_and_cleans_pre_restore_when_created_file_grew_too_large(self) -> None:
        wr = fs_write.write_file(self.root, "new.txt", "small\n", data_dir=self.data)
        self.assertTrue(wr["ok"], wr)
        bid = str(wr["backup"])

        target = self.root / "new.txt"
        big_content = "B" * 2048
        target.write_text(big_content, encoding="utf-8")

        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            res = fs_backup.restore_backup(self.data, bid, expected_root=self.root)
        self.assertFalse(res["ok"])
        self.assertIn("预备份上限", res["error"])
        self.assertTrue(target.is_file())
        self.assertEqual(target.read_text(encoding="utf-8"), big_content)
        pre_rows = [r for r in self._query_backup_rows() if r["action"] == "pre_restore"]
        self.assertEqual(pre_rows, [])

    # ------------------------------------------------------------------
    # M4-P1-08 & M4-P1-12: write_file / batch_edit 拒绝大文件无备份覆写 + undo_edit 不被脏批次卡死
    # ------------------------------------------------------------------
    def test_write_file_overwrite_rejects_oversized_existing_without_leaving_ghost_backup(self) -> None:
        target = self.root / "large.txt"
        orig = "L" * 2048 + "\n"
        target.write_text(orig, encoding="utf-8")

        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            res = fs_write.write_file(
                self.root, "large.txt", "short\n", overwrite=True, data_dir=self.data
            )
        self.assertFalse(res["ok"])
        self.assertEqual(res.get("error_code"), "BACKUP_TOO_LARGE")
        self.assertEqual(target.read_text(encoding="utf-8"), orig)
        self.assertEqual(self._query_backup_rows(), [])

    def test_batch_edit_rejects_oversized_existing_atomic_and_best_effort(self) -> None:
        f_small = self.root / "small.txt"
        f_big = self.root / "big.txt"
        f_small.write_text("hello world\n", encoding="utf-8")
        big_orig = "header\n" + ("M" * 2048) + "\n"
        f_big.write_text(big_orig, encoding="utf-8")

        # 1) 非 best_effort：全量回滚，零备份记录落库
        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            res_atomic = fs_write.batch_edit(
                self.root,
                [
                    {"path": "small.txt", "old_text": "hello", "new_text": "hi"},
                    {"path": "big.txt", "old_text": "header", "new_text": "HEADER"},
                ],
                data_dir=self.data,
                best_effort=False,
            )
        self.assertFalse(res_atomic["ok"])
        self.assertEqual(f_small.read_text(encoding="utf-8"), "hello world\n")
        self.assertEqual(f_big.read_text(encoding="utf-8"), big_orig)
        self.assertEqual(self._query_backup_rows(), [])

        # 2) best_effort=True：仅落盘 small.txt，跳过 big.txt，且无参 undo_edit 可正常撤回 small.txt
        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            res_partial = fs_write.batch_edit(
                self.root,
                [
                    {"path": "small.txt", "old_text": "hello", "new_text": "hi"},
                    {"path": "big.txt", "old_text": "header", "new_text": "HEADER"},
                ],
                data_dir=self.data,
                best_effort=True,
            )
        self.assertFalse(res_partial["ok"])
        self.assertTrue(res_partial.get("partial"))
        self.assertEqual(f_small.read_text(encoding="utf-8"), "hi world\n")
        self.assertEqual(f_big.read_text(encoding="utf-8"), big_orig)

        undo_res = fs_backup.undo_edit(self.data, self.root)
        self.assertTrue(undo_res["ok"], undo_res)
        self.assertEqual(f_small.read_text(encoding="utf-8"), "hello world\n")

    def test_undo_edit_skips_incomplete_batch_with_skipped_content_record(self) -> None:
        # 先产生一条正常可撤回的旧编辑记录
        f_ok = self.root / "ok.txt"
        f_ok.write_text("v1\n", encoding="utf-8")
        edit_ok = fs_write.edit_file(
            self.root, "ok.txt", old_text="v1", new_text="v2", data_dir=self.data
        )
        self.assertTrue(edit_ok["ok"], edit_ok)

        # 手工注入一个历史“含跳过正文记录”的不完整批次（1 条有 blob，1 条 blob_sha256=NULL）
        broken_batch = "batch_20261211_000001_000001"
        f_a = self.root / "a.txt"
        f_a.write_text("after_a\n", encoding="utf-8")
        fs_backup._commit_backup_records_unlocked(
            self.data,
            [
                (
                    {
                        "id": "b_broken_1",
                        "at": "2026-12-11 12:00:00",
                        "action": "batch_edit",
                        "project_root": str(self.root),
                        "rel_path": "a.txt",
                        "bytes": 8,
                        "batch_id": broken_batch,
                        "batch_size": 2,
                    },
                    b"before_a",
                    None,
                ),
                (
                    {
                        "id": "b_broken_2",
                        "at": "2026-12-11 12:00:00",
                        "action": "batch_edit",
                        "project_root": str(self.root),
                        "rel_path": "huge.txt",
                        "bytes": 10_000_000,
                        "batch_id": broken_batch,
                        "batch_size": 2,
                    },
                    None,
                    None,
                ),
            ],
        )

        # 指定该批次仍明确拒绝部分还原
        direct = fs_backup.restore_batch(self.data, broken_batch, expected_root=self.root)
        self.assertFalse(direct["ok"])
        self.assertIn("不完整", direct["error"])

        # 无参 undo_edit 不应被该不完整批次永久卡死，应跳过并成功撤回 ok.txt
        undo_res = fs_backup.undo_edit(self.data, self.root)
        self.assertTrue(undo_res["ok"], undo_res)
        self.assertEqual(undo_res["path"], "ok.txt")
        self.assertEqual(f_ok.read_text(encoding="utf-8"), "v1\n")

    # ------------------------------------------------------------------
    # M4-P1-01: _make_unified_diff 与 _closest_line_hints 均脱敏源码凭据
    # ------------------------------------------------------------------
    def test_unified_diff_redacts_secrets_while_closest_line_hints_preserves_raw(self) -> None:
        secret_tok = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz1234"
        old_text = f"TOKEN = '{secret_tok}'\nvalue = 1\n"
        new_text = f"TOKEN = '{secret_tok}'\nvalue = 2\n"

        diff = fs_write._make_unified_diff("cfg.py", old_text, new_text)
        self.assertNotIn(secret_tok, diff)
        self.assertIn("value = 2", diff)

        # _closest_line_hints 与 unified_diff 保持一致，同样必须脱敏源码凭据
        hint = fs_write._closest_line_hints(old_text, f"TOKEN = '{secret_tok}' # typo")
        self.assertNotIn(secret_tok, hint)
        self.assertIn("[REDACTED]", hint)

    # ------------------------------------------------------------------
    # M4-P2-04: Windows 下 _atomic_write_bytes 对 os.replace 瞬态 PermissionError 重试
    # ------------------------------------------------------------------
    def test_atomic_write_bytes_retries_transient_permission_error_on_nt(self) -> None:
        target = self.root / "retry.txt"
        real_replace = os.replace
        calls = {"n": 0}

        def _flaky_replace(src, dst):
            calls["n"] += 1
            if calls["n"] <= 3:
                raise PermissionError(13, "WinError 5 transient lock")
            return real_replace(src, dst)

        with (
            mock.patch.object(fs_write.os, "name", "nt"),
            mock.patch.object(fs_write.os, "replace", side_effect=_flaky_replace),
            mock.patch.object(fs_write.time, "sleep") as mock_sleep,
        ):
            fs_write._atomic_write_bytes(target, b"ok-data\n")

        self.assertEqual(calls["n"], 4)
        self.assertEqual(mock_sleep.call_count, 3)
        self.assertEqual(target.read_bytes(), b"ok-data\n")
        tmp_leftovers = [p for p in self.root.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(tmp_leftovers, [])

    def test_atomic_write_bytes_exhausts_retries_and_cleans_tmp_on_nt(self) -> None:
        target = self.root / "always_locked.txt"
        calls = {"n": 0}

        def _always_fail(src, dst):
            calls["n"] += 1
            raise PermissionError(13, "persistent lock")

        with (
            mock.patch.object(fs_write.os, "name", "nt"),
            mock.patch.object(fs_write.os, "replace", side_effect=_always_fail),
            mock.patch.object(fs_write.time, "sleep") as mock_sleep,
        ):
            with self.assertRaises(PermissionError):
                fs_write._atomic_write_bytes(target, b"fail-data\n")

        self.assertEqual(calls["n"], 5)
        self.assertEqual(mock_sleep.call_count, 4)
        self.assertFalse(target.exists())
        tmp_leftovers = [p for p in self.root.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(tmp_leftovers, [])

    # ------------------------------------------------------------------
    # M1: edit_file / write_note 写前可还原快照阈值两端回归测试
    # ------------------------------------------------------------------
    def test_edit_file_threshold_boundary_allows_exact_limit_and_rejects_oversized_shrink(self) -> None:
        # 1) 恰好等于阈值（1024 字节）：允许编辑，且可完整按编号撤回
        exact = self.root / "exact.txt"
        exact_orig = "HEAD\n" + ("E" * (1024 - 6)) + "\n"
        self.assertEqual(len(exact_orig.encode("utf-8")), 1024)
        exact.write_bytes(exact_orig.encode("utf-8"))

        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            ok_res = fs_write.edit_file(
                self.root, "exact.txt", old_text="HEAD", new_text="DONE", data_dir=self.data
            )
        self.assertTrue(ok_res["ok"], ok_res)
        self.assertTrue(ok_res.get("backup"))
        self.assertTrue(exact.read_text(encoding="utf-8").startswith("DONE\n"))

        undo_res = fs_backup.undo_edit(self.data, self.root, target_id=str(ok_res["backup"]))
        self.assertTrue(undo_res["ok"], undo_res)
        self.assertEqual(exact.read_text(encoding="utf-8"), exact_orig)

        # 2) 超出阈值 1 字节（1025 字节），即使编辑后大幅缩小原件，也必须拒绝且不落空壳备份
        rows_before = len(self._query_backup_rows())
        oversized = self.root / "oversized_edit.txt"
        oversized_orig = "SHRINK_ME\n" + ("X" * (1025 - 11)) + "\n"
        self.assertEqual(len(oversized_orig.encode("utf-8")), 1025)
        oversized.write_bytes(oversized_orig.encode("utf-8"))

        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            rej = fs_write.edit_file(
                self.root,
                "oversized_edit.txt",
                old_text=oversized_orig,
                new_text="tiny\n",
                data_dir=self.data,
            )
        self.assertFalse(rej["ok"])
        self.assertEqual(rej.get("error_code"), "BACKUP_TOO_LARGE")
        self.assertEqual(oversized.read_text(encoding="utf-8"), oversized_orig)
        self.assertEqual(len(self._query_backup_rows()), rows_before)

    def test_write_note_threshold_boundary_allows_exact_limit_and_rejects_oversized_overwrite(self) -> None:
        note = self.root / "GEMINI_TASK.md"

        # 1) 恰好等于阈值（1024 字节）：允许覆写，且可完整按编号撤回
        exact_orig = "N" * 1023 + "\n"
        self.assertEqual(len(exact_orig.encode("utf-8")), 1024)
        note.write_bytes(exact_orig.encode("utf-8"))

        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            ok_res = fs_write.write_note(self.root, "updated note\n", data_dir=self.data)
        self.assertTrue(ok_res["ok"], ok_res)
        self.assertTrue(ok_res.get("backup"))
        self.assertEqual(note.read_text(encoding="utf-8"), "updated note\n")

        undo_res = fs_backup.undo_edit(self.data, self.root, target_id=str(ok_res["backup"]))
        self.assertTrue(undo_res["ok"], undo_res)
        self.assertEqual(note.read_text(encoding="utf-8"), exact_orig)

        # 2) 超出阈值 1 字节（1025 字节）：拒绝覆写，原件不变，不遗留空壳备份记录
        rows_before = len(self._query_backup_rows())
        oversized_orig = "O" * 1024 + "\n"
        self.assertEqual(len(oversized_orig.encode("utf-8")), 1025)
        note.write_bytes(oversized_orig.encode("utf-8"))

        with mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024):
            rej = fs_write.write_note(self.root, "short note\n", data_dir=self.data)
        self.assertFalse(rej["ok"])
        self.assertEqual(rej.get("error_code"), "BACKUP_TOO_LARGE")
        self.assertEqual(note.read_text(encoding="utf-8"), oversized_orig)
        self.assertEqual(len(self._query_backup_rows()), rows_before)

    # ------------------------------------------------------------------
    # M2: 新建文件备份登记失败 + 补偿删除同时失败，必须显式上报 rollback_incomplete
    # ------------------------------------------------------------------
    def test_write_file_create_backup_and_compensating_delete_both_fail_reports_rollback_incomplete(self) -> None:
        with (
            mock.patch.object(fs_write, "_record_created_backup", return_value=""),
            mock.patch.object(fs_write, "_remove_created", side_effect=PermissionError("locked on cleanup")),
            self.assertLogs(fs_write._logger.name, level="ERROR") as cm,
        ):
            res = fs_write.write_file(self.root, "orphan.txt", "hello\n", data_dir=self.data)

        self.assertFalse(res["ok"])
        self.assertEqual(res.get("error_code"), "ROLLBACK_INCOMPLETE")
        self.assertTrue(res.get("rollback_incomplete"))
        self.assertEqual(res.get("affected_paths"), ["orphan.txt"])
        self.assertIs(res.get("recoverable"), False)
        self.assertEqual(len(res.get("rollback_errors", [])), 1)
        self.assertEqual(res["rollback_errors"][0]["path"], "orphan.txt")
        self.assertNotIn("已中止写入并清理", res["error"])
        self.assertTrue((self.root / "orphan.txt").is_file())
        self.assertTrue(any("locked on cleanup" in m for m in cm.output))

    def test_write_note_create_backup_and_compensating_delete_both_fail_reports_rollback_incomplete(self) -> None:
        with (
            mock.patch.object(fs_write, "_record_created_backup", return_value=""),
            mock.patch.object(fs_write, "_remove_created", side_effect=PermissionError("note locked")),
            self.assertLogs(fs_write._logger.name, level="ERROR") as cm,
        ):
            res = fs_write.write_note(self.root, "task body\n", data_dir=self.data)

        self.assertFalse(res["ok"])
        self.assertEqual(res.get("error_code"), "ROLLBACK_INCOMPLETE")
        self.assertTrue(res.get("rollback_incomplete"))
        self.assertEqual(res.get("affected_paths"), ["GEMINI_TASK.md"])
        self.assertIs(res.get("recoverable"), False)
        self.assertEqual(len(res.get("rollback_errors", [])), 1)
        self.assertNotIn("已中止写入并清理", res["error"])
        self.assertTrue((self.root / "GEMINI_TASK.md").is_file())
        self.assertTrue(any("note locked" in m for m in cm.output))

    def test_batch_edit_best_effort_never_creates_without_a_backup(self) -> None:
        new = {"path": "orphan.txt", "create": True, "content": "new"}
        ok_file = self.root / "ok.txt"
        ok_file.write_bytes(b"before")
        with mock.patch.object(fs_write, "_record_created_backup", return_value=""):
            single = fs_write.batch_edit(self.root, [new], data_dir=self.data, best_effort=True)
            self.assertFalse(single["ok"])
            self.assertFalse(single["partial"])
            self.assertFalse((self.root / "orphan.txt").exists())
            mixed = fs_write.batch_edit(self.root, [
                {"path": "ok.txt", "old_text": "before", "new_text": "after"}, new,
            ], data_dir=self.data, best_effort=True)
        self.assertFalse(mixed["ok"])
        self.assertTrue(mixed["partial"])
        self.assertFalse((self.root / "orphan.txt").exists())
        self.assertEqual(ok_file.read_bytes(), b"after")
        self.assertTrue(fs_backup.undo_edit(self.data, self.root, mixed["batch_id"])["ok"])
        self.assertEqual(ok_file.read_bytes(), b"before")

    def test_move_file_backup_registration_runs_under_lock_and_rolls_back_on_failure(self) -> None:
        import contextlib

        src = self.root / "Assets" / "m6.cs"
        src_meta = self.root / "Assets" / "m6.cs.meta"
        dst = self.root / "Assets" / "m6_moved.cs"
        dst_meta = self.root / "Assets" / "m6_moved.cs.meta"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text("class M6 {}\n", encoding="utf-8")
        src_meta.write_text("guid: m6\n", encoding="utf-8")

        lock_depth = 0
        observed_depths: list[int] = []
        orig_lock = fs_write._get_file_lock

        @contextlib.contextmanager
        def _tracking_lock(p: Path):
            nonlocal lock_depth
            with orig_lock(p):
                lock_depth += 1
                try:
                    yield
                finally:
                    lock_depth -= 1

        def _fail_record(*args, **kwargs) -> str:
            observed_depths.append(lock_depth)
            return ""

        with (
            mock.patch.object(fs_write, "_get_file_lock", side_effect=_tracking_lock),
            mock.patch.object(fs_write, "_record_move_backup", side_effect=_fail_record),
            self.assertLogs(fs_write._logger.name, level="WARNING"),
        ):
            res = fs_write.move_file(
                self.root, "Assets/m6.cs", "Assets/m6_moved.cs", sync_unity_meta=True, data_dir=self.data
            )

        self.assertEqual(observed_depths, [4])
        self.assertFalse(res["ok"])
        self.assertEqual(res.get("error_code"), "MOVE_BACKUP_FAILED")
        self.assertTrue(res.get("backup_failed"))
        self.assertIs(res.get("undoable"), False)
        self.assertTrue(res.get("rolled_back"))
        self.assertTrue(src.is_file())
        self.assertTrue(src_meta.is_file())
        self.assertFalse(dst.exists())
        self.assertFalse(dst_meta.exists())

    def test_move_file_backup_and_rollback_both_fail_reports_non_undoable(self) -> None:
        src = self.root / "m6_stuck.cs"
        dst = self.root / "m6_stuck_dst.cs"
        src.write_text("class Stuck {}\n", encoding="utf-8")

        orig_move = fs_write.shutil.move
        move_calls = 0

        def _move_then_fail_rollback(a: str, b: str):
            nonlocal move_calls
            move_calls += 1
            if move_calls == 1:
                return orig_move(a, b)
            raise PermissionError("rollback move denied")

        with (
            mock.patch.object(fs_write, "_record_move_backup", return_value=""),
            mock.patch.object(fs_write.shutil, "move", side_effect=_move_then_fail_rollback),
            self.assertLogs(fs_write._logger.name, level="ERROR") as cm,
        ):
            res = fs_write.move_file(
                self.root, "m6_stuck.cs", "m6_stuck_dst.cs", sync_unity_meta=False, data_dir=self.data
            )

        self.assertFalse(res["ok"])
        self.assertEqual(res.get("error_code"), "MOVE_BACKUP_ROLLBACK_FAILED")
        self.assertTrue(res.get("backup_failed"))
        self.assertIs(res.get("undoable"), False)
        self.assertIs(res.get("rolled_back"), False)
        self.assertTrue(res.get("rollback_incomplete"))
        self.assertTrue(dst.is_file())
        self.assertFalse(src.exists())
        self.assertTrue(any("rollback move denied" in m for m in cm.output))

    def test_move_file_without_data_dir_explicitly_marks_undoable_false(self) -> None:
        src = self.root / "no_data_src.txt"
        src.write_text("hi\n", encoding="utf-8")
        res = fs_write.move_file(self.root, "no_data_src.txt", "no_data_dst.txt", sync_unity_meta=False, data_dir=None)
        self.assertTrue(res["ok"], res)
        self.assertIs(res.get("undoable"), False)
        self.assertNotIn("backup_id", res)

    def test_batch_edit_best_effort_commit_err_preserves_pending_batch_undo(self) -> None:
        ok_file = self.root / "commit_err_ok.txt"
        ok_file.write_text("a\n", encoding="utf-8")

        with mock.patch.object(fs_backup, "_finish_batch", side_effect=OSError("index locked")):
            res = fs_write.batch_edit(
                self.root,
                [
                    {"path": "commit_err_ok.txt", "old_text": "a", "new_text": "b"},
                    {"path": "missing_file.txt", "old_text": "x", "new_text": "y"},
                ],
                data_dir=self.data,
                best_effort=True,
            )
        self.assertFalse(res["ok"])
        self.assertTrue(res.get("partial"))
        self.assertTrue(res.get("batch_id"))
        self.assertTrue(res.get("backup_pending"))
        self.assertEqual(res.get("files_modified"), 1)
        self.assertIn("pending", res.get("backup_warning", ""))
        self.assertIn("index locked", res.get("backup_warning", ""))
        self.assertIn("整批校验后撤回", res.get("error", ""))
        # 写前 pending 快照已持久化，可按返回的 batch_id 真实撤回。
        undone = fs_backup.undo_edit(self.data, self.root, target_id=str(res["batch_id"]))
        self.assertTrue(undone["ok"], undone)
        self.assertEqual(ok_file.read_text(encoding="utf-8"), "a\n")

    def test_move_file_meta_and_rollback_dual_failure_reports_affected_paths(self) -> None:
        src = self.root / "dual_fail.cs"
        src_meta = self.root / "dual_fail.cs.meta"
        src.write_text("class A {}\n", encoding="utf-8")
        src_meta.write_text("guid: abc\n", encoding="utf-8")

        orig_move = fs_write.shutil.move
        calls = {"n": 0}

        def _move_side_effect(a: str, b: str):
            calls["n"] += 1
            if calls["n"] == 1:
                return orig_move(a, b)
            if calls["n"] == 2:
                raise PermissionError("meta move denied")
            raise PermissionError("primary rollback denied")

        with mock.patch.object(fs_write.shutil, "move", side_effect=_move_side_effect):
            res = fs_write.move_file(
                self.root, "dual_fail.cs", "dual_fail_dst.cs", sync_unity_meta=True, data_dir=self.data
            )

        self.assertFalse(res["ok"])
        self.assertEqual(res.get("error_code"), "MOVE_META_ROLLBACK_FAILED")
        self.assertIs(res.get("undoable"), False)
        self.assertIs(res.get("rolled_back"), False)
        self.assertTrue(res.get("rollback_incomplete"))
        affected = set(res.get("affected_paths") or [])
        self.assertTrue({"dual_fail.cs", "dual_fail_dst.cs", "dual_fail.cs.meta", "dual_fail_dst.cs.meta"}.issubset(affected))

    def test_batch_edit_without_data_dir_never_claims_batch_id_undo(self) -> None:
        f = self.root / "no_dd.txt"
        f.write_text("v1\n", encoding="utf-8")
        res = fs_write.batch_edit(
            self.root,
            [
                {"path": "no_dd.txt", "old_text": "v1", "new_text": "v2"},
                {"path": "missing_no_dd.txt", "old_text": "x", "new_text": "y"},
            ],
            data_dir=None,
            best_effort=True,
        )
        self.assertFalse(res["ok"])
        self.assertTrue(res.get("partial"))
        self.assertIsNone(res.get("batch_id"))
        self.assertIs(res.get("undoable"), False)
        self.assertNotIn("可按 batch_id 撤回", res.get("error", ""))

    def test_batch_edit_empty_message_commit_err_includes_exception_classname(self) -> None:
        f = self.root / "empty_err.txt"
        f.write_text("alpha\n", encoding="utf-8")

        with mock.patch.object(fs_backup, "_finish_batch", side_effect=OSError()):
            res = fs_write.batch_edit(
                self.root,
                [{"path": "empty_err.txt", "old_text": "alpha", "new_text": "beta"}],
                data_dir=self.data,
                best_effort=True,
            )
        self.assertTrue(res["ok"], res)
        self.assertTrue(res.get("batch_id"))
        self.assertTrue(res.get("backup_pending"))
        self.assertIn("OSError", res.get("backup_warning", ""))
        undone = fs_backup.undo_edit(self.data, self.root, target_id=str(res["batch_id"]))
        self.assertTrue(undone["ok"], undone)
        self.assertEqual(f.read_text(encoding="utf-8"), "alpha\n")

    def test_move_file_partial_meta_copy_reports_incomplete_rollback(self) -> None:
        src = self.root / "partial.cs"
        dst = self.root / "target.cs"
        src_meta = self.root / "partial.cs.meta"
        dst_meta = self.root / "target.cs.meta"
        src.write_text("class C {}", encoding="utf-8")
        src_meta.write_text("guid: abc", encoding="utf-8")
        orig_move = fs_write.shutil.move

        def copy_then_fail(a, b):
            if Path(a) == src_meta:
                fs_write.shutil.copy2(a, b)
                raise PermissionError("source unlink failed")
            return orig_move(a, b)

        with mock.patch.object(fs_write.shutil, "move", side_effect=copy_then_fail):
            res = fs_write.move_file(self.root, src.name, dst.name, data_dir=self.data)
        self.assertFalse(res["ok"])
        self.assertTrue(src.exists() and not dst.exists())
        self.assertTrue(src_meta.exists() and dst_meta.exists())
        self.assertEqual(set(res["affected_paths"]), {src.name, dst.name, src_meta.name, dst_meta.name})
        self.assertTrue(res["rollback_incomplete"])
        self.assertIs(res["rolled_back"], False)
        self.assertIs(res["undoable"], False)

    def test_move_file_meta_failure_with_rollback_emits_affected_paths(self) -> None:
        src = self.root / "rb_ok.cs"
        src_meta = self.root / "rb_ok.cs.meta"
        src.write_text("class B {}\n", encoding="utf-8")
        src_meta.write_text("guid: def\n", encoding="utf-8")

        orig_move = fs_write.shutil.move
        calls = {"n": 0}

        def _move_side_effect(a: str, b: str):
            calls["n"] += 1
            if calls["n"] == 2:
                raise PermissionError("meta move denied")
            return orig_move(a, b)

        with mock.patch.object(fs_write.shutil, "move", side_effect=_move_side_effect):
            res = fs_write.move_file(
                self.root, "rb_ok.cs", "rb_ok_dst.cs", sync_unity_meta=True, data_dir=self.data
            )
        self.assertFalse(res["ok"])
        self.assertEqual(set(res.get("affected_paths") or []), {"rb_ok.cs", "rb_ok_dst.cs"})
        self.assertTrue(src.is_file())
        self.assertFalse((self.root / "rb_ok_dst.cs").exists())

    def test_batch_edit_rollback_preserves_external_modification_and_returns_batch_id(self) -> None:
        # 1) 已改文件在普通异常回滚前被外部修改：绝不覆盖用户新内容，保留 pending 备份并返回 batch_id
        f1 = self.root / "first.txt"
        f2 = self.root / "second.txt"
        f1.write_text("orig-1\n", encoding="utf-8")
        f2.write_text("orig-2\n", encoding="utf-8")

        orig_atomic = fs_write._atomic_write_bytes
        calls = {"n": 0}

        def _edit_then_external_modify_and_fail(path: Path, data: bytes) -> None:
            calls["n"] += 1
            if calls["n"] == 1:
                orig_atomic(path, data)
                # 模拟外部用户在第二项失败前修改第一项
                f1.write_text("external-user-content\n", encoding="utf-8")
                return
            if calls["n"] == 2:
                raise OSError("disk full on second file")
            orig_atomic(path, data)

        with mock.patch.object(fs_write, "_atomic_write_bytes", side_effect=_edit_then_external_modify_and_fail):
            res = fs_write.batch_edit(
                self.root,
                [
                    {"path": "first.txt", "old_text": "orig-1", "new_text": "batch-1"},
                    {"path": "second.txt", "old_text": "orig-2", "new_text": "batch-2"},
                ],
                data_dir=self.data,
                best_effort=False,
            )

        self.assertFalse(res["ok"])
        self.assertEqual(res.get("error_code"), "BATCH_ROLLBACK_INCOMPLETE")
        self.assertTrue(res.get("rollback_incomplete"))
        batch_id = res.get("batch_id")
        self.assertTrue(isinstance(batch_id, str) and batch_id.startswith("batch_"), res)
        self.assertEqual(f1.read_text(encoding="utf-8"), "external-user-content\n")
        self.assertEqual(f2.read_text(encoding="utf-8"), "orig-2\n")
        pending_rows = [r for r in self._query_backup_rows() if r["batch_id"] == batch_id]
        self.assertEqual(len(pending_rows), 2)
        self.assertTrue(all(r["state"] == "pending" for r in pending_rows))

        # 2) 新建文件在回滚前被外部修改：绝不删除用户新内容，同样保留 pending 并返回 batch_id
        c1 = self.root / "created_first.txt"
        c2 = self.root / "created_second.txt"
        calls["n"] = 0

        def _create_then_external_modify_and_fail(path: Path, data: bytes) -> None:
            calls["n"] += 1
            if calls["n"] == 1:
                orig_atomic(path, data)
                c1.write_text("user-edited-created\n", encoding="utf-8")
                return
            if calls["n"] == 2:
                raise OSError("disk full on second create")
            orig_atomic(path, data)

        with mock.patch.object(fs_write, "_atomic_write_bytes", side_effect=_create_then_external_modify_and_fail):
            res_create = fs_write.batch_edit(
                self.root,
                [
                    {"path": "created_first.txt", "create": True, "content": "init-1\n"},
                    {"path": "created_second.txt", "create": True, "content": "init-2\n"},
                ],
                data_dir=self.data,
                best_effort=False,
            )
        self.assertFalse(res_create["ok"])
        self.assertTrue(res_create.get("rollback_incomplete"))
        self.assertTrue(isinstance(res_create.get("batch_id"), str) and res_create["batch_id"].startswith("batch_"))
        self.assertTrue(c1.is_file())
        self.assertEqual(c1.read_text(encoding="utf-8"), "user-edited-created\n")
        self.assertFalse(c2.exists())

        # 3) 无冲突批次（含已改文件未动、新建文件已被删）仍正常回滚并清理 pending 记录
        ok1 = self.root / "clean_1.txt"
        ok2 = self.root / "clean_2.txt"
        ok1.write_text("v0\n", encoding="utf-8")
        ok2.write_text("v0\n", encoding="utf-8")
        calls["n"] = 0

        def _clean_rollback_fail(path: Path, data: bytes) -> None:
            calls["n"] += 1
            if calls["n"] == 1:
                orig_atomic(path, data)
                return
            if calls["n"] == 2:
                orig_atomic(path, data)
                # 新建文件在回滚前已不存在 -> 按已还原跳过
                path.unlink()
                return
            if calls["n"] == 3:
                raise OSError("third write failed")
            orig_atomic(path, data)

        with mock.patch.object(fs_write, "_atomic_write_bytes", side_effect=_clean_rollback_fail):
            res_ok = fs_write.batch_edit(
                self.root,
                [
                    {"path": "clean_1.txt", "old_text": "v0", "new_text": "v1"},
                    {"path": "clean_new.txt", "create": True, "content": "temp\n"},
                    {"path": "clean_2.txt", "old_text": "v0", "new_text": "v1"},
                ],
                data_dir=self.data,
                best_effort=False,
            )
        self.assertFalse(res_ok["ok"])
        self.assertFalse(res_ok.get("rollback_incomplete"))
        self.assertEqual(ok1.read_text(encoding="utf-8"), "v0\n")
        self.assertFalse((self.root / "clean_new.txt").exists())
        self.assertEqual(ok2.read_text(encoding="utf-8"), "v0\n")

    def test_cleanup_created_file_preserves_external_modification(self) -> None:
        """P1-1: 新建文件/任务单备份失败后补偿删除前校验内容 hash，外部已改则保留文件并上报冲突。"""
        orig_atomic = fs_write._atomic_write_bytes

        def _write_then_external_modify(path: Path, data: bytes) -> None:
            orig_atomic(path, data)
            path.write_text("external-new-content\n", encoding="utf-8")

        with (
            mock.patch.object(fs_write, "_record_created_backup", return_value=""),
            mock.patch.object(fs_write, "_atomic_write_bytes", side_effect=_write_then_external_modify),
            self.assertLogs(fs_write._logger.name, level="ERROR"),
        ):
            res_file = fs_write.write_file(self.root, "race.txt", "init\n", data_dir=self.data)
            res_note = fs_write.write_note(self.root, "note-init\n", data_dir=self.data)

        for res, rel in ((res_file, "race.txt"), (res_note, "GEMINI_TASK.md")):
            self.assertFalse(res["ok"])
            self.assertEqual(res.get("error_code"), "ROLLBACK_INCOMPLETE")
            self.assertTrue(res.get("rollback_incomplete"))
            self.assertEqual(res.get("affected_paths"), [rel])
            self.assertIs(res.get("recoverable"), False)
            target = self.root / rel
            self.assertTrue(target.is_file())
            self.assertEqual(target.read_text(encoding="utf-8"), "external-new-content\n")

    def test_legacy_import_does_not_mark_done_on_corrupt_index_or_missing_snapshot(self) -> None:
        """P1-2: 旧备份索引损坏/读异常或快照缺失时不得置 legacy_index_imported='1'，下次连接可重试补齐。"""
        import json

        # A) index.json 损坏 -> 不置完成、不缓存初始化状态；修复后重试导入成功
        data_corrupt = self.base / "legacy_corrupt"
        legacy_a = data_corrupt / "backups"
        legacy_a.mkdir(parents=True)
        idx_a = legacy_a / "index.json"
        idx_a.write_text("{broken-json", encoding="utf-8")

        with fs_backup._connect(data_corrupt) as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'legacy_index_imported'").fetchone()
            self.assertIsNone(row)
        db_key_a = fs_backup._db_cache_key(fs_backup._backup_db_path(data_corrupt))
        self.assertNotIn(db_key_a, fs_backup._INITIALIZED_BACKUP_DBS)

        (legacy_a / "snap_a").write_bytes(b"payload-a")
        idx_a.write_text(
            json.dumps([{"id": "snap_a", "action": "edit", "rel_path": "a.txt", "bytes": 9}]),
            encoding="utf-8",
        )
        with fs_backup._connect(data_corrupt) as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'legacy_index_imported'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["value"], "1")
            b_row = conn.execute("SELECT id, blob_sha256 FROM backups WHERE id = 'snap_a'").fetchone()
            self.assertIsNotNone(b_row)
            self.assertTrue(bool(b_row["blob_sha256"]))
        self.assertIn(db_key_a, fs_backup._INITIALIZED_BACKUP_DBS)

        # B) 快照缺失 -> 跳过该项且不置完成；快照恢复后重试可补齐 blob 并置完成
        data_miss = self.base / "legacy_missing"
        legacy_b = data_miss / "backups"
        legacy_b.mkdir(parents=True)
        (legacy_b / "index.json").write_text(
            json.dumps([{"id": "snap_b", "action": "edit", "rel_path": "b.txt", "bytes": 9}]),
            encoding="utf-8",
        )
        with fs_backup._connect(data_miss) as conn:
            self.assertIsNone(conn.execute("SELECT value FROM meta WHERE key = 'legacy_index_imported'").fetchone())
            self.assertIsNone(conn.execute("SELECT id FROM backups WHERE id = 'snap_b'").fetchone())
        db_key_b = fs_backup._db_cache_key(fs_backup._backup_db_path(data_miss))
        self.assertNotIn(db_key_b, fs_backup._INITIALIZED_BACKUP_DBS)

        (legacy_b / "snap_b").write_bytes(b"payload-b")
        with fs_backup._connect(data_miss) as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'legacy_index_imported'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["value"], "1")
            b_row = conn.execute(
                "SELECT b.id, bl.content FROM backups b JOIN backup_blobs bl ON b.blob_sha256 = bl.sha256 WHERE b.id = 'snap_b'"
            ).fetchone()
            self.assertIsNotNone(b_row)
            self.assertEqual(bytes(b_row["content"]), b"payload-b")
        self.assertIn(db_key_b, fs_backup._INITIALIZED_BACKUP_DBS)


if __name__ == "__main__":
    unittest.main()
