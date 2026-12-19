"""Wave 2 W2-A 定向回归测试：备份撤回防死循环、批次整批锁与孤儿快照清理、单次读取、rg 超时不回落、git log stat 敏感路径过滤。"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import fs_backup
import fs_git
import fs_read
import fs_write


class TestWave2FsAndBackup(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. P1-7 & P2-5: 连续无参 undo_edit 不死循环 + 显式 target_id 可重放 + project_root
    # ------------------------------------------------------------------
    def test_consecutive_no_arg_undo_edit_and_explicit_target_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            target = proj / "a.txt"
            target.write_text("v0\n", encoding="utf-8")

            r1 = fs_write.edit_file(proj, "a.txt", old_text="v0", new_text="v1", data_dir=data_dir)
            self.assertTrue(r1["ok"])
            self.assertEqual(target.read_text(encoding="utf-8"), "v1\n")

            r2 = fs_write.edit_file(proj, "a.txt", old_text="v1", new_text="v2", data_dir=data_dir)
            self.assertTrue(r2["ok"])
            self.assertEqual(target.read_text(encoding="utf-8"), "v2\n")

            # 第 1 次无参撤回：v2 -> v1
            u1 = fs_backup.undo_edit(data_dir, proj)
            self.assertTrue(u1["ok"], u1)
            self.assertEqual(target.read_text(encoding="utf-8"), "v1\n")
            self.assertEqual(
                os.path.normcase(os.path.realpath(u1["project_root"])),
                os.path.normcase(os.path.realpath(str(proj))),
            )

            # 第 2 次无参撤回：跳过已标记 restored=True 的最新备份，依次回退 v1 -> v0
            u2 = fs_backup.undo_edit(data_dir, proj)
            self.assertTrue(u2["ok"], u2)
            self.assertEqual(target.read_text(encoding="utf-8"), "v0\n")
            self.assertNotEqual(u1["restored_from"], u2["restored_from"])

            # 第 3 次无参撤回：所有非 pre_restore 备份均已 restored，返回无更多可撤回记录
            u3 = fs_backup.undo_edit(data_dir, proj)
            self.assertFalse(u3["ok"])
            self.assertIn("暂无可撤回", u3["error"])

            # 显式传入已 restored 的 target_id 时不拦截，允许按 ID 再次恢复到 v1
            u_explicit = fs_backup.undo_edit(data_dir, proj, target_id=u1["restored_from"])
            self.assertTrue(u_explicit["ok"], u_explicit)
            self.assertEqual(target.read_text(encoding="utf-8"), "v1\n")
            self.assertIn("project_root", u_explicit)

    # ------------------------------------------------------------------
    # 2. P1-7 & P2-5: restore_batch 整批锁不死锁 + project_root + batch_size 校验与老备份兼容
    # ------------------------------------------------------------------
    def test_restore_batch_no_deadlock_project_root_and_batch_size_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            f1 = proj / "f1.txt"
            f2 = proj / "f2.txt"
            f1.write_text("old1\n", encoding="utf-8")
            f2.write_text("old2\n", encoding="utf-8")

            br = fs_write.batch_edit(
                proj,
                [
                    {"path": "f1.txt", "old_text": "old1", "new_text": "new1"},
                    {"path": "f2.txt", "old_text": "old2", "new_text": "new2"},
                    {"path": "f3.txt", "create": True, "content": "created3\n"},
                ],
                data_dir=data_dir,
            )
            self.assertTrue(br["ok"], br)
            batch_id = br["batch_id"]

            # 检查备份存储已写入 batch_size == 3，且 backups.sqlite3 位于 data_dir 根目录
            self.assertTrue((data_dir / "backups.sqlite3").is_file())
            self.assertFalse((data_dir / "backups" / "backups.sqlite3").exists())
            items = fs_backup.list_backups(data_dir, limit=20)
            batch_items = [x for x in items if x.get("batch_id") == batch_id]
            self.assertEqual(len(batch_items), 3)
            self.assertTrue(all(x.get("batch_size") == 3 for x in batch_items))

            # 正常整批还原：按排序路径持整批不可重入锁，内部传 _hold_lock=False，绝不死锁
            rb = fs_backup.restore_batch(data_dir, batch_id, expected_root=proj)
            self.assertTrue(rb["ok"], rb)
            self.assertEqual(rb["count"], 3)
            self.assertEqual(
                os.path.normcase(os.path.realpath(rb["project_root"])),
                os.path.normcase(os.path.realpath(str(proj))),
            )
            self.assertEqual(f1.read_text(encoding="utf-8"), "old1\n")
            self.assertEqual(f2.read_text(encoding="utf-8"), "old2\n")
            self.assertFalse((proj / "f3.txt").exists())

            # 模拟批次条目缺失（有正整数 batch_size=2 但只剩 1 条）-> 报错拒绝
            f1.write_text("a1\n", encoding="utf-8")
            f2.write_text("a2\n", encoding="utf-8")
            br2 = fs_write.batch_edit(
                proj,
                [
                    {"path": "f1.txt", "old_text": "a1", "new_text": "b1"},
                    {"path": "f2.txt", "old_text": "a2", "new_text": "b2"},
                ],
                data_dir=data_dir,
            )
            self.assertTrue(br2["ok"])
            bid2 = br2["batch_id"]
            items2 = fs_backup.list_backups(data_dir, limit=20)
            # 删掉其中一条模拟部分过期/缺失
            target_item = next(x for x in items2 if x.get("batch_id") == bid2)
            with fs_backup._connect(data_dir) as conn:
                conn.execute("DELETE FROM backups WHERE id = ?", (target_item["id"],))
                conn.commit()

            rb_incomplete = fs_backup.restore_batch(data_dir, bid2, expected_root=proj)
            self.assertFalse(rb_incomplete["ok"])
            self.assertIn("不完整", rb_incomplete["error"])
            # 确认未被部分还原
            self.assertEqual(f1.read_text(encoding="utf-8"), "b1\n")
            self.assertEqual(f2.read_text(encoding="utf-8"), "b2\n")

            # 兼容老备份（无 batch_size 字段）-> 即使只有 1 条也正常放行
            with fs_backup._connect(data_dir) as conn:
                conn.execute("UPDATE backups SET batch_size = 0 WHERE batch_id = ?", (bid2,))
                conn.commit()

            rb_legacy = fs_backup.restore_batch(data_dir, bid2, expected_root=proj)
            self.assertTrue(rb_legacy["ok"], rb_legacy)
            self.assertEqual(rb_legacy["count"], 1)
            self.assertIn("project_root", rb_legacy)

    # ------------------------------------------------------------------
    # 3. P1-7: 失败的 batch_edit 清理孤儿快照文件且无脏索引残留
    # ------------------------------------------------------------------
    def test_failed_batch_edit_cleans_orphan_snapshots_and_leaves_no_dirty_index(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            f1 = proj / "one.txt"
            f2 = proj / "two.txt"
            f1.write_text("orig_one\n", encoding="utf-8")
            f2.write_text("orig_two\n", encoding="utf-8")

            orig_atomic = fs_write._atomic_write_bytes
            call_count = 0

            def _fail_on_second(path: Path, data: bytes) -> None:
                nonlocal call_count
                call_count += 1
                if call_count == 2:
                    raise OSError("模拟第 2 个文件落盘失败")
                orig_atomic(path, data)

            with mock.patch.object(fs_write, "_atomic_write_bytes", side_effect=_fail_on_second):
                res = fs_write.batch_edit(
                    proj,
                    [
                        {"path": "one.txt", "old_text": "orig_one", "new_text": "mod_one"},
                        {"path": "two.txt", "old_text": "orig_two", "new_text": "mod_two"},
                    ],
                    data_dir=data_dir,
                )

            self.assertFalse(res["ok"])
            # 两个文件均保持原始内容
            self.assertEqual(f1.read_text(encoding="utf-8"), "orig_one\n")
            self.assertEqual(f2.read_text(encoding="utf-8"), "orig_two\n")

            # backups 目录下无任何孤儿快照文件，且无脏 index.json 条目
            backup_dir = data_dir / "backups"
            if backup_dir.is_dir():
                snap_files = [
                    p.name for p in backup_dir.iterdir()
                    if p.is_file() and p.name != "index.json"
                ]
                self.assertEqual(snap_files, [], f"残留孤儿快照: {snap_files}")
            self.assertEqual(fs_backup.list_backups(data_dir), [])

    # ------------------------------------------------------------------
    # 4. P2-6: _plan_file_edit 复用单次 read_bytes()
    # ------------------------------------------------------------------
    def test_plan_file_edit_reads_file_only_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            target = proj / "sample.py"
            target.write_text("x = 1\ny = 2\n", encoding="utf-8")

            real_read_bytes = Path.read_bytes
            read_count = 0

            def _counting_read_bytes(self_path: Path) -> bytes:
                nonlocal read_count
                if os.path.normcase(os.path.realpath(str(self_path))) == os.path.normcase(
                    os.path.realpath(str(target))
                ):
                    read_count += 1
                return real_read_bytes(self_path)

            with mock.patch.object(Path, "read_bytes", _counting_read_bytes):
                plan, err = fs_write._plan_file_edit(
                    proj, "sample.py", [{"old_text": "x = 1", "new_text": "x = 42"}]
                )

            self.assertIsNone(err)
            self.assertIsNotNone(plan)
            self.assertEqual(read_count, 1)

    # ------------------------------------------------------------------
    # 5. P2-6: _search_with_rg 超时返回 (matches, True) 且 search_files 不回落 Python
    # ------------------------------------------------------------------
    def test_search_with_rg_timeout_returns_truncated_tuple_without_python_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            (proj / "hit.py").write_text("MATCH_ME = 1\n", encoding="utf-8")

            class _SlowStdout:
                def __init__(self) -> None:
                    self._lines = ["./hit.py:1:MATCH_ME = 1\n", "./hit.py:2:MATCH_ME = 2\n"]
                    self._idx = 0
                    self.closed = False

                def __iter__(self):
                    return self

                def __next__(self) -> str:
                    if self._idx >= len(self._lines):
                        raise StopIteration
                    line = self._lines[self._idx]
                    self._idx += 1
                    return line

                def close(self) -> None:
                    self.closed = True

            class _FakeProc:
                def __init__(self) -> None:
                    self.stdout = _SlowStdout()
                    self.returncode = -15
                    self.terminated = False

                def poll(self):
                    return None if not self.terminated else self.returncode

                def terminate(self) -> None:
                    self.terminated = True

                def kill(self) -> None:
                    self.terminated = True

                def wait(self, timeout=None) -> int:
                    return self.returncode

            # 令 _RG_SEARCH_TIMEOUT_S = 0.0 触发 deadline 超时
            with (
                mock.patch.object(fs_read, "_find_rg", return_value="rg"),
                mock.patch.object(fs_read, "_RG_SEARCH_TIMEOUT_S", 0.0),
                mock.patch.object(fs_read.subprocess, "Popen", return_value=_FakeProc()),
            ):
                rg_out = fs_read._search_with_rg(proj, proj, "MATCH_ME", False, max_results=50)

            self.assertIsInstance(rg_out, tuple)
            matches, is_truncated = rg_out
            self.assertTrue(is_truncated)
            self.assertIsInstance(matches, list)

            # 验证 search_files 收到 (matches, True) 后直接以 engine="rg", truncated=True 返回，绝不调用 _walk_entries
            with (
                mock.patch.object(
                    fs_read,
                    "_search_with_rg",
                    return_value=([{"path": "hit.py", "line": 1, "text": "MATCH_ME = 1"}], True),
                ),
                mock.patch.object(
                    fs_read,
                    "_walk_entries",
                    side_effect=AssertionError("rg 超时后不应回落到 Python 遍历"),
                ),
            ):
                res = fs_read.search_files(proj, "MATCH_ME")
                self.assertTrue(res["ok"])
                self.assertEqual(res["engine"], "rg")
                self.assertTrue(res["truncated"])
                self.assertEqual(res["count"], 1)

                res_files = fs_read.search_files(proj, "MATCH_ME", files_only=True)
                self.assertTrue(res_files["ok"])
                self.assertEqual(res_files["engine"], "rg")
                self.assertTrue(res_files["truncated"])
                self.assertEqual(res_files["files"], ["hit.py"])

    # ------------------------------------------------------------------
    # 6. P2-7: git_history(log) 过滤 --stat 中的敏感文件名
    # ------------------------------------------------------------------
    def test_git_history_log_filters_sensitive_stat_filenames(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)

            (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
            (repo / ".env").write_text("SECRET_KEY=12345\n", encoding="utf-8")
            (repo / "id_rsa").write_text("PRIVATE KEY DATA\n", encoding="utf-8")
            (repo / ".env.example").write_text("SECRET_KEY=\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "initial commit"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)

            res = fs_git.git_history(repo, limit=5)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["mode"], "log")
            out = res["output"]
            self.assertIn("app.py", out)
            self.assertIn(".env.example", out)
            self.assertNotIn(" .env ", out)
            self.assertNotIn(" id_rsa ", out)
            self.assertIn("已过滤 2 个敏感文件", out)

            # 额外验证 rename 语法过滤：{a => b} 与 plain rename
            sample_stat = (
                "commit abc1234 2026-12-03 Tester rename secrets\n\n"
                " config/{.env => .env.prod} | 1 +\n"
                " old.pem => new.pem         | 0\n"
                " src/normal.py              | 3 +++\n"
                " 3 files changed, 4 insertions(+)\n"
            )
            filtered, hidden = fs_git._filter_log_stat_output(repo, sample_stat)
            self.assertEqual(hidden, 2)
            self.assertIn("src/normal.py", filtered)
            self.assertNotIn(".env.prod", filtered)
            self.assertNotIn("old.pem", filtered)

    # ------------------------------------------------------------------
    # 7. W4-1 C7: 按 batch_id 整组淘汰 + pre_restore 独立小配额
    # ------------------------------------------------------------------
    def test_c7_batch_group_pruning_and_pre_restore_independent_quota(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            with (
                mock.patch.object(fs_backup, "_MAX_BACKUP_FILES", 5),
                mock.patch.object(fs_backup, "_MAX_PRE_RESTORE_BACKUPS", 2),
            ):
                # 批次 B1（3 条）
                with fs_backup._batch_backup_index_session(data_dir):
                    for i in range(3):
                        p = proj / f"b1_{i}.txt"
                        p.write_text(f"b1-{i}\n", encoding="utf-8")
                        fs_backup._backup_existing(
                            p, proj, data_dir, action="batch_edit", batch_id="batch_1", batch_size=3
                        )
                # 批次 B2（3 条）
                with fs_backup._batch_backup_index_session(data_dir):
                    for i in range(3):
                        p = proj / f"b2_{i}.txt"
                        p.write_text(f"b2-{i}\n", encoding="utf-8")
                        fs_backup._backup_existing(
                            p, proj, data_dir, action="batch_edit", batch_id="batch_2", batch_size=3
                        )
                # 单条 S1（1 条） -> 总计 7 > 5：应保留 S1(1)+B2(3)=4，整组淘汰 B1(3)，绝不撕裂 B1
                s1 = proj / "s1.txt"
                s1.write_text("single\n", encoding="utf-8")
                fs_backup._backup_existing(s1, proj, data_dir, action="edit_file")

                # 再写入 4 条 pre_restore -> 不应挤占主配额，且 pre_restore 独立裁剪为 2 条
                for i in range(4):
                    pr = proj / f"pre_{i}.txt"
                    pr.write_text(f"pre-{i}\n", encoding="utf-8")
                    fs_backup._backup_existing(pr, proj, data_dir, action="pre_restore")

            import sqlite3 as _sqlite3

            conn = _sqlite3.connect(str(data_dir / "backups.sqlite3"))
            try:
                b1_cnt = conn.execute("SELECT COUNT(*) FROM backups WHERE batch_id = 'batch_1'").fetchone()[0]
                b2_cnt = conn.execute("SELECT COUNT(*) FROM backups WHERE batch_id = 'batch_2'").fetchone()[0]
                s1_cnt = conn.execute("SELECT COUNT(*) FROM backups WHERE rel_path = 's1.txt'").fetchone()[0]
                pre_cnt = conn.execute("SELECT COUNT(*) FROM backups WHERE action = 'pre_restore'").fetchone()[0]
            finally:
                conn.close()

            self.assertEqual(b1_cnt, 0, "旧批次 B1 应整组淘汰，不可残留撕裂条目")
            self.assertEqual(b2_cnt, 3, "新批次 B2 应完整保留全部 3 条")
            self.assertEqual(s1_cnt, 1, "最新单条记录 S1 应保留")
            self.assertEqual(pre_cnt, 2, "pre_restore 应按独立小配额裁剪为 2 条且不挤占主配额")

    # ------------------------------------------------------------------
    # 8. W4-1 C8: 超大文件跳过 read_bytes/blob 写入 + delete_file 透传标记
    # ------------------------------------------------------------------
    def test_c8_large_file_skips_blob_and_delete_file_reports_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            big = proj / "big.dat"
            big.write_bytes(b"X" * 2048)

            with (
                mock.patch.object(fs_backup, "MAX_BACKUP_BLOB_BYTES", 1024),
                mock.patch.object(
                    Path, "read_bytes", side_effect=AssertionError("超限文件不应触发 read_bytes()")
                ),
            ):
                res = fs_write.delete_file(proj, "big.dat", data_dir)

            self.assertTrue(res["ok"], res)
            self.assertTrue(res["deleted"])
            self.assertTrue(res.get("backup"))
            self.assertTrue(res.get("backup_content_skipped"))
            self.assertFalse(big.exists())

            import sqlite3 as _sqlite3

            conn = _sqlite3.connect(str(data_dir / "backups.sqlite3"))
            try:
                row = conn.execute(
                    "SELECT bytes, blob_sha256 FROM backups WHERE id = ?", (res["backup"],)
                ).fetchone()
                blob_cnt = conn.execute("SELECT COUNT(*) FROM backup_blobs").fetchone()[0]
            finally:
                conn.close()

            self.assertIsNotNone(row)
            self.assertEqual(row[0], 2048)
            self.assertIsNone(row[1])
            self.assertEqual(blob_cnt, 0)

    # ------------------------------------------------------------------
    # 9. W4-1 C5 & fsync: list_backups 无锁快路径、异常回退与 GW_FSYNC_ON_WRITE 开关
    # ------------------------------------------------------------------
    def test_c5_list_backups_fast_path_and_fsync_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            target = proj / "note.txt"
            target.write_text("v1\n", encoding="utf-8")
            bid = fs_backup._backup_existing(target, proj, data_dir, action="edit_file")
            self.assertTrue(bid)

            # C5: 已初始化指纹命中后，list_backups 走无锁只读快路径（不触发 _connect）
            with mock.patch.object(
                fs_backup, "_connect", side_effect=AssertionError("快路径不应调用 _connect")
            ):
                items = fs_backup.list_backups(data_dir, limit=5)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["id"], bid)

            # fsync 默认开启，GW_FSYNC_ON_WRITE=0/false 关闭
            out_file = proj / "atomic.txt"
            with mock.patch("fs_write.os.fsync") as mock_fsync:
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("GW_FSYNC_ON_WRITE", None)
                    fs_write._atomic_write_bytes(out_file, b"hello\n")
                self.assertEqual(mock_fsync.call_count, 1)

                mock_fsync.reset_mock()
                with mock.patch.dict(os.environ, {"GW_FSYNC_ON_WRITE": "0"}):
                    fs_write._atomic_write_bytes(out_file, b"hello2\n")
                self.assertEqual(mock_fsync.call_count, 0)

                with mock.patch.dict(os.environ, {"GW_FSYNC_ON_WRITE": "false"}):
                    fs_write._atomic_write_bytes(out_file, b"hello3\n")
                self.assertEqual(mock_fsync.call_count, 0)

    # ------------------------------------------------------------------
    # 10. W1.1: 写入漂移恢复（±50 行唯一恢复 / 重复拒绝 / 短单行拒绝 / >50 拒绝 / 多块重叠拦截）
    # ------------------------------------------------------------------
    def test_w1_1_drift_recovery_unique_block_edit_and_batch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            # 构造 40 行文件，唯一目标块位于第 25 行（调用方误传 L10..L12，偏移 +15 行 <= 50）
            lines = [f"filler_line_{i:03d} = {i}\n" for i in range(1, 41)]
            lines[24] = "unique_target_identifier = 'before_edit'\n"
            target = proj / "mod.py"
            target.write_text("".join(lines), encoding="utf-8")

            # expected_hash 乐观锁正交：哈希不匹配直接报 HASH_MISMATCH，不触发写入
            r_bad_hash = fs_write.edit_file(
                proj,
                "mod.py",
                old_text="unique_target_identifier = 'before_edit'",
                new_text="unique_target_identifier = 'after_edit'",
                start_line=10,
                end_line=12,
                data_dir=data_dir,
                expected_hash="000000000000",
            )
            self.assertFalse(r_bad_hash["ok"])
            self.assertEqual(r_bad_hash.get("error_code"), "HASH_MISMATCH")

            # batch_edit dry_run=True 回传 drifted_hunks 与 match_note
            r_dry = fs_write.batch_edit(
                proj,
                [
                    {
                        "path": "mod.py",
                        "old_text": "unique_target_identifier = 'before_edit'",
                        "new_text": "unique_target_identifier = 'dry_check'",
                        "start_line": 10,
                        "end_line": 12,
                    }
                ],
                data_dir=data_dir,
                dry_run=True,
            )
            self.assertTrue(r_dry["ok"], r_dry)
            self.assertEqual(
                r_dry["results"][0]["drifted_hunks"],
                [{"drifted_from": [10, 12], "actual_line": 25, "delta": 15}],
            )
            self.assertIn("L10->L25 (+15)", r_dry["results"][0]["match_note"])
            self.assertEqual(len(r_dry["drifted_hunks"]), 1)

            # edit_file 正式写入：自动恢复并显式回报 drifted_hunks 与 match_note
            r_edit = fs_write.edit_file(
                proj,
                "mod.py",
                old_text="unique_target_identifier = 'before_edit'",
                new_text="unique_target_identifier = 'after_edit'",
                start_line=10,
                end_line=12,
                data_dir=data_dir,
            )
            self.assertTrue(r_edit["ok"], r_edit)
            self.assertEqual(
                r_edit["drifted_hunks"],
                [{"drifted_from": [10, 12], "actual_line": 25, "delta": 15}],
            )
            self.assertIn("L10->L25 (+15)", r_edit["match_note"])
            self.assertIn("unique_target_identifier = 'after_edit'", target.read_text(encoding="utf-8"))

            # 轻微越界窗口（文件共 40 行，传入 L45..L48）应钳位后进入漂移探测并自动恢复（delta=-20）
            r_batch = fs_write.batch_edit(
                proj,
                [
                    {
                        "path": "mod.py",
                        "old_text": "unique_target_identifier = 'after_edit'",
                        "new_text": "unique_target_identifier = 'clamped_ok'",
                        "start_line": 45,
                        "end_line": 48,
                    }
                ],
                data_dir=data_dir,
                dry_run=False,
            )
            self.assertTrue(r_batch["ok"], r_batch)
            self.assertEqual(
                r_batch["results"][0]["drifted_hunks"],
                [{"drifted_from": [45, 48], "actual_line": 25, "delta": -20}],
            )
            self.assertIn("L45->L25 (-20)", r_batch["results"][0]["match_note"])
            self.assertIn("unique_target_identifier = 'clamped_ok'", target.read_text(encoding="utf-8"))

    def test_w1_1_drift_recovery_rejects_duplicate_in_full_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            # 扩展窗口内仅命中 1 处（L20），但全文件 L120 处还存在完全相同的重复块
            lines = [f"pad_{i:03d} = {i}\n" for i in range(1, 141)]
            dup_line = "shared_configuration_value = 'duplicate_entry'\n"
            lines[19] = dup_line
            lines[119] = dup_line
            target = proj / "dup.py"
            target.write_text("".join(lines), encoding="utf-8")

            res = fs_write.edit_file(
                proj,
                "dup.py",
                old_text=dup_line.strip(),
                new_text="shared_configuration_value = 'mutated'",
                start_line=10,
                end_line=12,
                data_dir=data_dir,
            )
            self.assertFalse(res["ok"])
            self.assertIn("L20", res["error"])
            self.assertIn("L120", res["error"])
            self.assertEqual(target.read_text(encoding="utf-8").count(dup_line), 2)

    def test_w1_1_drift_recovery_rejects_short_single_line(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            lines = [f"step_{i:03d} = {i}\n" for i in range(1, 31)]
            lines[19] = "return None\n"  # len("return None") == 11 < 16 且为单行
            target = proj / "short.py"
            target.write_text("".join(lines), encoding="utf-8")

            res = fs_write.edit_file(
                proj,
                "short.py",
                old_text="return None",
                new_text="return False",
                start_line=5,
                end_line=8,
                data_dir=data_dir,
            )
            self.assertFalse(res["ok"])
            self.assertIn("未在文件中找到匹配内容", res["error"])
            self.assertIn("return None\n", target.read_text(encoding="utf-8"))

    def test_w1_1_drift_recovery_rejects_over_50_lines_and_invalid_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            # 唯一块位于第 80 行，调用方传 L10..L15（距 end_line 偏移 65 > 50）
            lines = [f"row_{i:03d} = {i}\n" for i in range(1, 101)]
            lines[79] = "far_away_unique_symbol_marker = 80\n"
            target = proj / "far.py"
            target.write_text("".join(lines), encoding="utf-8")

            r_far = fs_write.edit_file(
                proj,
                "far.py",
                old_text="far_away_unique_symbol_marker = 80",
                new_text="far_away_unique_symbol_marker = 81",
                start_line=10,
                end_line=15,
                data_dir=data_dir,
            )
            self.assertFalse(r_far["ok"])
            self.assertIn("未在文件中找到匹配内容", r_far["error"])
            self.assertIn("L80", r_far["error"])  # 走原有 _closest_line_hints

            # 非法参数（start_line <= 0 或 start_line > end_line）仍直接报错
            r_zero = fs_write.edit_file(
                proj,
                "far.py",
                old_text="far_away_unique_symbol_marker = 80",
                new_text="far_away_unique_symbol_marker = 81",
                start_line=0,
                end_line=10,
                data_dir=data_dir,
            )
            self.assertFalse(r_zero["ok"])
            self.assertIn("非法", r_zero["error"])

            r_inv = fs_write.edit_file(
                proj,
                "far.py",
                old_text="far_away_unique_symbol_marker = 80",
                new_text="far_away_unique_symbol_marker = 81",
                start_line=20,
                end_line=10,
                data_dir=data_dir,
            )
            self.assertFalse(r_inv["ok"])
            self.assertIn("非法", r_inv["error"])

    def test_w1_1_drift_recovery_multi_hunk_overlap_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            lines = [f"item_{i:03d} = {i}\n" for i in range(1, 51)]
            lines[29] = "alpha_unique_block_line = 30\n"
            lines[30] = "beta_unique_block_line = 31\n"
            lines[31] = "gamma_unique_block_line = 32\n"
            target = proj / "overlap.py"
            orig_content = "".join(lines)
            target.write_text(orig_content, encoding="utf-8")

            # 两个块各自通过漂移恢复，但解析后的实际区间在 beta 行重叠，应被现有重叠检测拦截
            res = fs_write.edit_file(
                proj,
                "overlap.py",
                edits=[
                    {
                        "old_text": "alpha_unique_block_line = 30\nbeta_unique_block_line = 31",
                        "new_text": "alpha_replaced = 30\nbeta_replaced = 31",
                        "start_line": 10,
                        "end_line": 12,
                    },
                    {
                        "old_text": "beta_unique_block_line = 31\ngamma_unique_block_line = 32",
                        "new_text": "beta_other = 31\ngamma_replaced = 32",
                        "start_line": 15,
                        "end_line": 18,
                    },
                ],
                data_dir=data_dir,
            )
            self.assertFalse(res["ok"])
            self.assertIn("重叠", res["error"])
            self.assertEqual(target.read_text(encoding="utf-8"), orig_content)

    # ------------------------------------------------------------------
    # 11. Wave 1 P2 + W2.1: 极短多行漂移拦截、batch_edit(best_effort) 三态/回滚/RYOW
    # ------------------------------------------------------------------
    def test_w1_1_drift_recovery_rejects_short_multiline_noise(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            lines = [f"line_{i:03d} = {i}\n" for i in range(1, 31)]
            lines[19] = "}\n"
            lines[20] = "}\n"
            target = proj / "braces.js"
            target.write_text("".join(lines), encoding="utf-8")

            # len("}\n}".strip()) == 3 < 4，即使 2 行也应拒绝漂移恢复
            res = fs_write.edit_file(
                proj,
                "braces.js",
                old_text="}\n}",
                new_text="}\n};",
                start_line=5,
                end_line=8,
                data_dir=data_dir,
            )
            self.assertFalse(res["ok"])
            self.assertIn("未在文件中找到匹配内容", res["error"])

    def test_w2_1_batch_edit_best_effort_partial_verify_skipped_and_undo(self) -> None:
        import asyncio
        from admin import save_projects
        from config import GatewayConfig
        from server import build_app
        import verify_runner

        def _extract_res(raw_res) -> dict:
            if isinstance(raw_res, tuple) and len(raw_res) == 2 and isinstance(raw_res[1], dict):
                return raw_res[1]
            if isinstance(raw_res, dict):
                return raw_res
            if isinstance(raw_res, list) and raw_res:
                txt = getattr(raw_res[0], "text", None)
                if txt:
                    return json.loads(txt)
            raise AssertionError(f"无法解析 call_tool 返回值: {raw_res!r}")

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            projects_file = base / "projects.json"
            proj.mkdir()
            data_dir.mkdir()

            for i in range(1, 6):
                (proj / f"f{i}.py").write_text(f"VAL_{i} = 'orig_{i}'\n", encoding="utf-8")

            save_projects(
                projects_file,
                {
                    "projects": {"main": str(proj.resolve())},
                    "active": "main",
                    "recent": [],
                    "default": str(proj.resolve()),
                },
            )
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
            )
            app = build_app(cfg, projects_file=projects_file)
            mcp = app.state.mcp

            # 5 文件：3 成功 + 2 预检失败 -> ok=False, partial=True, verify_skipped="partial_batch_edit"
            with mock.patch.object(
                verify_runner,
                "run_verify_with_jobs",
                side_effect=AssertionError("partial batch_edit 不应触发验收"),
            ):
                res = _extract_res(
                    asyncio.run(
                        mcp.call_tool(
                            "batch_edit",
                            {
                                "files": [
                                    {"path": "f1.py", "old_text": "orig_1", "new_text": "new_1"},
                                    {"path": "f2.py", "old_text": "NOT_FOUND_2", "new_text": "new_2"},
                                    {"path": "f3.py", "old_text": "orig_3", "new_text": "new_3"},
                                    {"path": "f4.py", "old_text": "NOT_FOUND_4", "new_text": "new_4"},
                                    {"path": "f5.py", "old_text": "orig_5", "new_text": "new_5"},
                                ],
                                "verify_profile": "smoke",
                                "best_effort": True,
                            },
                        )
                    )
                )

            self.assertFalse(res["ok"])
            self.assertTrue(res["partial"])
            self.assertEqual(res["files_modified"], 3)
            self.assertEqual(res["failed_count"], 2)
            self.assertEqual(res.get("verify_skipped"), "partial_batch_edit")
            self.assertTrue(res.get("batch_id"))
            self.assertEqual((proj / "f1.py").read_text(encoding="utf-8"), "VAL_1 = 'new_1'\n")
            self.assertEqual((proj / "f2.py").read_text(encoding="utf-8"), "VAL_2 = 'orig_2'\n")
            self.assertEqual((proj / "f3.py").read_text(encoding="utf-8"), "VAL_3 = 'new_3'\n")
            self.assertEqual((proj / "f4.py").read_text(encoding="utf-8"), "VAL_4 = 'orig_4'\n")
            self.assertEqual((proj / "f5.py").read_text(encoding="utf-8"), "VAL_5 = 'new_5'\n")

            # undo_edit(batch_id) 100% 原子还原实际落盘的 3 个文件
            undo_res = fs_backup.undo_edit(data_dir, proj, target_id=res["batch_id"])
            self.assertTrue(undo_res["ok"], undo_res)
            self.assertEqual(undo_res["count"], 3)
            for i in range(1, 6):
                self.assertEqual((proj / f"f{i}.py").read_text(encoding="utf-8"), f"VAL_{i} = 'orig_{i}'\n")

            # 全失败：ok=False, partial=False, 不生成 batch_id
            all_fail = fs_write.batch_edit(
                proj,
                [
                    {"path": "f1.py", "old_text": "MISSING_1", "new_text": "x"},
                    {"path": "f2.py", "old_text": "MISSING_2", "new_text": "y"},
                ],
                data_dir=data_dir,
                best_effort=True,
            )
            self.assertFalse(all_fail["ok"])
            self.assertFalse(all_fail["partial"])
            self.assertEqual(all_fail["failed_count"], 2)
            self.assertNotIn("batch_id", all_fail)

            # 全成功：ok=True, partial=False
            all_ok = fs_write.batch_edit(
                proj,
                [{"path": "f1.py", "old_text": "orig_1", "new_text": "ok_1"}],
                data_dir=data_dir,
                best_effort=True,
            )
            self.assertTrue(all_ok["ok"], all_ok)
            self.assertFalse(all_ok["partial"])
            self.assertEqual(all_ok["files_modified"], 1)

    def test_w2_1_batch_edit_best_effort_stage2_oserror_pops_backup_and_undo_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            for i in (1, 2, 3):
                (proj / f"s{i}.txt").write_text(f"old_{i}\n", encoding="utf-8")

            orig_atomic = fs_write._atomic_write_bytes

            def _fail_second(path: Path, data: bytes) -> None:
                if path.name == "s2.txt":
                    raise OSError("disk busy on s2.txt")
                orig_atomic(path, data)

            with mock.patch.object(fs_write, "_atomic_write_bytes", side_effect=_fail_second):
                res = fs_write.batch_edit(
                    proj,
                    [
                        {"path": "s1.txt", "old_text": "old_1", "new_text": "new_1"},
                        {"path": "s2.txt", "old_text": "old_2", "new_text": "new_2"},
                        {"path": "s3.txt", "old_text": "old_3", "new_text": "new_3"},
                    ],
                    data_dir=data_dir,
                    best_effort=True,
                )

            self.assertFalse(res["ok"])
            self.assertTrue(res["partial"])
            self.assertEqual(res["files_modified"], 2)
            self.assertEqual(res["failed_count"], 1)
            self.assertEqual((proj / "s1.txt").read_text(encoding="utf-8"), "new_1\n")
            self.assertEqual((proj / "s2.txt").read_text(encoding="utf-8"), "old_2\n")
            self.assertEqual((proj / "s3.txt").read_text(encoding="utf-8"), "new_3\n")

            # s2.txt 对应的待提交备份条目已被 pop，batch_size 回填为 2，undo_edit 可 100% 撤回 s1/s3
            undo_res = fs_backup.undo_edit(data_dir, proj, target_id=res["batch_id"])
            self.assertTrue(undo_res["ok"], undo_res)
            self.assertEqual(undo_res["count"], 2)
            self.assertEqual((proj / "s1.txt").read_text(encoding="utf-8"), "old_1\n")
            self.assertEqual((proj / "s2.txt").read_text(encoding="utf-8"), "old_2\n")
            self.assertEqual((proj / "s3.txt").read_text(encoding="utf-8"), "old_3\n")

    def test_w2_1_notify_local_write_without_daemon_invalidates_symbol_and_git_cache(self) -> None:
        import asyncio
        from admin import save_projects
        from config import GatewayConfig
        from server import build_app

        def _extract_res(raw_res) -> dict:
            if isinstance(raw_res, tuple) and len(raw_res) == 2 and isinstance(raw_res[1], dict):
                return raw_res[1]
            if isinstance(raw_res, dict):
                return raw_res
            if isinstance(raw_res, list) and raw_res:
                txt = getattr(raw_res[0], "text", None)
                if txt:
                    return json.loads(txt)
            raise AssertionError(f"无法解析 call_tool 返回值: {raw_res!r}")

        class _FakeSymbolIndex:
            def __init__(self) -> None:
                self.calls: list[tuple[Path, list[str]]] = []

            def invalidate(self, project_root: Path, rel_paths) -> int:
                self.calls.append((project_root, list(rel_paths)))
                return len(rel_paths)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_dir = base / "data"
            projects_file = base / "projects.json"
            proj.mkdir()
            data_dir.mkdir()
            (proj / "a.py").write_text("A = 1\n", encoding="utf-8")
            (proj / "b.py").write_text("B = 2\n", encoding="utf-8")
            (proj / "c.py").write_text("C = 3\n", encoding="utf-8")

            save_projects(
                projects_file,
                {
                    "projects": {"main": str(proj.resolve())},
                    "active": "main",
                    "recent": [],
                    "default": str(proj.resolve()),
                },
            )
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj.resolve(),
                data_dir=data_dir,
                login_password="pw",
                allow_write=True,
            )
            fake_sym = _FakeSymbolIndex()
            app = build_app(
                cfg,
                projects_file=projects_file,
                shared_index_daemon=None,
                shared_symbol_index=fake_sym,
            )
            mcp = app.state.mcp

            with mock.patch("v3_index.git_engine.invalidate_git_cache") as mock_inv_git:
                res = _extract_res(
                    asyncio.run(
                        mcp.call_tool(
                            "batch_edit",
                            {
                                "files": [
                                    {"path": "a.py", "old_text": "A = 1", "new_text": "A = 10"},
                                    {"path": "b.py", "old_text": "NO_SUCH", "new_text": "B = 20"},
                                    {"path": "c.py", "old_text": "C = 3", "new_text": "C = 30"},
                                ],
                                "best_effort": True,
                            },
                        )
                    )
                )

            self.assertFalse(res["ok"])
            self.assertTrue(res["partial"])
            self.assertEqual(len(fake_sym.calls), 1)
            self.assertEqual(sorted(fake_sym.calls[0][1]), ["a.py", "c.py"])
            self.assertEqual(mock_inv_git.call_count, 1)

    # ------------------------------------------------------------------
    # 12. P2-3 & P2-4a: best_effort 备份索引提交异常兜底 & 严重越界明确报错
    # ------------------------------------------------------------------
    def test_p2_3_best_effort_failed_precommit_prevents_disk_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            (proj / "a.txt").write_text("old_a\n", encoding="utf-8")
            (proj / "b.txt").write_text("old_b\n", encoding="utf-8")

            with mock.patch.object(
                fs_backup,
                "_commit_backup_records_unlocked",
                side_effect=RuntimeError("disk full"),
            ):
                res = fs_write.batch_edit(
                    proj,
                    [
                        {"path": "a.txt", "old_text": "old_a", "new_text": "new_a"},
                        {"path": "b.txt", "old_text": "old_b", "new_text": "new_b"},
                    ],
                    data_dir=data_dir,
                    best_effort=True,
                )

            self.assertFalse(res["ok"], res)
            self.assertFalse(res["partial"])
            self.assertIn("disk full", res["error"])
            self.assertEqual((proj / "a.txt").read_text(encoding="utf-8"), "old_a\n")
            self.assertEqual((proj / "b.txt").read_text(encoding="utf-8"), "old_b\n")

    def test_p2_4a_severe_out_of_bounds_window_reports_explicit_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            lines = [f"row_{i:03d} = {i}\n" for i in range(1, 41)]
            lines[19] = "unique_target_marker = 'hello'\n"
            (proj / "mod.py").write_text("".join(lines), encoding="utf-8")

            res = fs_write.edit_file(
                proj,
                "mod.py",
                old_text="unique_target_marker = 'hello'",
                new_text="unique_target_marker = 'world'",
                start_line=500,
                end_line=505,
                data_dir=data_dir,
            )
            self.assertFalse(res["ok"])
            self.assertIn("超出文件行数", res["error"])
            self.assertIn("40", res["error"])

    # ------------------------------------------------------------------
    # 13. W0-8 FS 边界修复：3 行递增行号检测、actual_hash 复用、回滚残缺、备份错误分类、git_diff 失败透传
    # ------------------------------------------------------------------
    def test_w0_8_incrementing_line_numbers_requires_three_consecutive_lines(self) -> None:
        # 2 行递增不误拦（降低 Markdown 表格/单测文本误报）
        self.assertFalse(fs_write._has_incrementing_line_numbers("1| alpha\n2| beta\n"))
        self.assertFalse(fs_write._has_incrementing_line_numbers("1| alpha\n2| beta\n10| gamma\n11| delta\n"))
        # 连续 3 行递增必拦（保留对带 read_file 行号粘贴的防护）
        self.assertTrue(fs_write._has_incrementing_line_numbers("1| alpha\n2| beta\n3| gamma\n"))
        self.assertTrue(fs_write._has_incrementing_line_numbers("header\n10| a\n11| b\n12| c\nfooter"))

    def test_w0_8_expected_hash_required_guides_actual_hash_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            big = proj / "big.txt"
            big.write_text("".join(f"line {i}\n" for i in range(520)), encoding="utf-8")

            res = fs_write.write_file(
                proj,
                "big.txt",
                "".join(f"new {i}\n" for i in range(520)),
                overwrite=True,
                data_dir=data_dir,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res.get("error_code"), "EXPECTED_HASH_REQUIRED")
            actual_hash = res.get("actual_hash", "")
            self.assertEqual(len(actual_hash), 12)
            self.assertIn("actual_hash", res["error"])
            self.assertIn(actual_hash, res["error"])

            # 直接复用错误响应返回的 actual_hash 解除大文件自锁
            res2 = fs_write.write_file(
                proj,
                "big.txt",
                "".join(f"new {i}\n" for i in range(520)),
                overwrite=True,
                expected_hash=actual_hash,
                data_dir=data_dir,
            )
            self.assertTrue(res2["ok"], res2)

    def test_batch_edit_restores_first_file_if_second_write_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj, data_dir = Path(td) / "proj", Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            a, b = proj / "a.txt", proj / "b.txt"
            a.write_bytes(b"a0\n")
            b.write_bytes(b"b0\n")
            observed = []
            atomic_write = fs_write._atomic_write_bytes

            def fail_second(path: Path, data: bytes) -> None:
                if path.name == "b.txt":
                    observed.append(a.read_bytes())
                    raise OSError("simulated second write failure")
                atomic_write(path, data)

            with mock.patch.object(fs_write, "_atomic_write_bytes", side_effect=fail_second):
                result = fs_write.batch_edit(proj, [
                    {"path": "a.txt", "old_text": "a0", "new_text": "a1"},
                    {"path": "b.txt", "old_text": "b0", "new_text": "b1"},
                ], data_dir=data_dir)
            self.assertEqual(observed, [b"a1\n"])
            self.assertFalse(result["ok"], result)
            self.assertFalse(result.get("rollback_incomplete"))
            self.assertEqual((a.read_bytes(), b.read_bytes()), (b"a0\n", b"b0\n"))

    def test_batch_undo_reports_only_files_actually_restored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj, data_dir = Path(td) / "proj", Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            a, b = proj / "a.txt", proj / "b.txt"
            a.write_bytes(b"a0\n")
            b.write_bytes(b"b0\n")
            batch = fs_write.batch_edit(proj, [
                {"path": "a.txt", "old_text": "a0", "new_text": "a1"},
                {"path": "b.txt", "old_text": "b0", "new_text": "b1"},
            ], data_dir=data_dir)
            self.assertTrue(batch["ok"], batch)
            failed_backup = next(item["backup"] for item in batch["results"] if item["path"] == "b.txt")
            restore_backup = fs_backup.restore_backup

            def fail_one(data: Path, backup: str, **kwargs):
                if backup == failed_backup:
                    return {"ok": False, "error": "simulated restore failure"}
                return restore_backup(data, backup, **kwargs)

            with mock.patch.object(fs_backup, "restore_backup", side_effect=fail_one):
                result = fs_backup.undo_edit(data_dir, proj, target_id=batch["batch_id"])
            self.assertFalse(result["ok"], result)
            self.assertIn("b.txt: simulated restore failure", result["error"])
            self.assertEqual([entry["path"] for entry in result["restored"]], ["a.txt"])
            self.assertEqual((a.read_bytes(), b.read_bytes()), (b"a0\n", b"b1\n"))

    def test_w0_8_batch_edit_rollback_oserror_reports_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            (proj / "a.txt").write_text("a0\n", encoding="utf-8")
            (proj / "b.txt").write_text("b0\n", encoding="utf-8")

            orig_atomic = fs_write._atomic_write_bytes
            calls = 0

            def _fail_write_and_rollback(path: Path, data: bytes) -> None:
                nonlocal calls
                calls += 1
                if calls == 1:
                    orig_atomic(path, data)
                elif calls == 2:
                    raise OSError("write b failed")
                else:
                    raise OSError("rollback a failed")

            with (
                mock.patch.object(fs_write, "_atomic_write_bytes", side_effect=_fail_write_and_rollback),
                self.assertLogs(fs_write._logger.name, level="ERROR") as cm,
            ):
                res = fs_write.batch_edit(
                    proj,
                    [
                        {"path": "a.txt", "old_text": "a0", "new_text": "a1"},
                        {"path": "b.txt", "old_text": "b0", "new_text": "b1"},
                    ],
                    data_dir=data_dir,
                )

            self.assertFalse(res["ok"])
            self.assertEqual(res.get("error_code"), "BATCH_ROLLBACK_INCOMPLETE")
            self.assertTrue(res.get("rollback_incomplete"))
            self.assertEqual(len(res.get("rollback_errors", [])), 1)
            self.assertTrue(any("rollback a failed" in m for m in cm.output))

    def test_w0_8_backup_error_classification_and_logging(self) -> None:
        import errno
        import sqlite3

        self.assertEqual(
            fs_backup._classify_backup_error(sqlite3.OperationalError("database is locked")),
            "BACKUP_DB_LOCKED",
        )
        self.assertEqual(
            fs_backup._classify_backup_error(OSError(errno.ENOSPC, "No space left on device")),
            "BACKUP_DISK_FULL",
        )
        self.assertEqual(
            fs_backup._classify_backup_error(OSError("permission denied")),
            "BACKUP_IO_ERROR",
        )

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()
            target = proj / "x.txt"
            target.write_text("hello\n", encoding="utf-8")

            with (
                mock.patch.object(
                    fs_backup,
                    "_commit_backup_records_unlocked",
                    side_effect=sqlite3.OperationalError("database is locked"),
                ),
                self.assertLogs(fs_backup._logger.name, level="WARNING") as cm,
            ):
                bid = fs_backup._backup_existing(target, proj, data_dir)

            self.assertEqual(bid, "")
            self.assertTrue(any("BACKUP_DB_LOCKED" in m for m in cm.output))

    def test_w0_8_git_diff_nonzero_exit_returns_git_diff_failed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            (repo / "a.txt").write_text("v1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], env=os.environ.copy(), cwd=repo, check=True, capture_output=True)
            (repo / "a.txt").write_text("v2\n", encoding="utf-8")

            real_run = fs_git.subprocess.run

            def _fake_run(cmd, *args, **kwargs):
                if isinstance(cmd, list) and "diff" in cmd:
                    return subprocess.CompletedProcess(
                        cmd, returncode=128, stdout="", stderr="fatal: bad object HEAD"
                    )
                return real_run(cmd, *args, **kwargs)

            with (
                mock.patch.object(fs_git, "_gw_core", None),
                mock.patch.object(fs_git.subprocess, "run", side_effect=_fake_run),
            ):
                res = fs_git.git_diff(repo)

            self.assertFalse(res["ok"])
            self.assertEqual(res.get("error_code"), "GIT_DIFF_FAILED")
            self.assertEqual(res.get("returncode"), 128)
            self.assertIn("bad object HEAD", res.get("stderr", ""))
            self.assertIn("bad object HEAD", res.get("error", ""))

    # ------------------------------------------------------------------
    # 14. W4.1: 批量撤回冲突预览、三态明细、冲突拦截/强制覆盖与 pre_restore 补偿/续修
    # ------------------------------------------------------------------
    def test_w4_1_preview_batch_undo_classifies_safe_conflict_missing_and_anomaly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            (proj / "safe.txt").write_text("safe_0\n", encoding="utf-8")
            (proj / "conflict.txt").write_text("conf_0\n", encoding="utf-8")
            (proj / "missing.txt").write_text("miss_0\n", encoding="utf-8")
            (proj / "dir_anomaly.txt").write_text("anom_0\n", encoding="utf-8")

            br = fs_write.batch_edit(
                proj,
                [
                    {"path": "safe.txt", "old_text": "safe_0", "new_text": "safe_1"},
                    {"path": "conflict.txt", "old_text": "conf_0", "new_text": "conf_1"},
                    {"path": "missing.txt", "old_text": "miss_0", "new_text": "miss_1"},
                    {"path": "dir_anomaly.txt", "old_text": "anom_0", "new_text": "anom_1"},
                    {"path": "created.txt", "create": True, "content": "created_1\n"},
                    {"path": "created_gone.txt", "create": True, "content": "gone_1\n"},
                ],
                data_dir=data_dir,
            )
            self.assertTrue(br["ok"], br)
            bid = br["batch_id"]

            # 批次落盘后制造不同现场状态
            (proj / "conflict.txt").write_text("conf_external_edit\n", encoding="utf-8")
            (proj / "missing.txt").unlink()
            (proj / "dir_anomaly.txt").unlink()
            (proj / "dir_anomaly.txt").mkdir()
            (proj / "created.txt").write_text("created_external_edit\n", encoding="utf-8")
            (proj / "created_gone.txt").unlink()

            audit_before = (data_dir / "write_audit.log").read_text(encoding="utf-8")
            with fs_backup._connect(data_dir) as conn:
                rows_before = conn.execute("SELECT COUNT(*) FROM backups").fetchone()[0]

            preview = fs_backup.preview_batch_undo(data_dir, bid, expected_root=proj)
            self.assertTrue(preview["ok"], preview)
            self.assertEqual(preview["batch_id"], bid)
            self.assertEqual(preview["total"], 6)
            self.assertFalse(preview["can_undo_safely"])
            self.assertTrue(preview["has_conflicts"])
            self.assertTrue(preview["has_missing"])
            self.assertTrue(preview["has_anomalies"])

            self.assertEqual([x["path"] for x in preview["safe"]], ["safe.txt"])
            self.assertEqual(preview["safe"][0]["reason"], "matches_post_batch")
            self.assertEqual(
                {x["path"] for x in preview["conflicts"]},
                {"conflict.txt", "created.txt"},
            )
            for item in preview["conflicts"]:
                self.assertEqual(item["reason"], "modified_after_batch")
                self.assertTrue(item["expected_sha256"])
                self.assertTrue(item["current_sha256"])
                self.assertNotEqual(item["expected_sha256"], item["current_sha256"])

            missing_by_path = {x["path"]: x for x in preview["missing"]}
            self.assertEqual(set(missing_by_path), {"missing.txt", "created_gone.txt"})
            self.assertEqual(missing_by_path["missing.txt"]["reason"], "target_missing")
            self.assertEqual(missing_by_path["created_gone.txt"]["reason"], "created_file_already_missing")

            self.assertEqual([x["path"] for x in preview["anomalies"]], ["dir_anomaly.txt"])
            self.assertEqual(preview["anomalies"][0]["reason"], "target_is_dir")

            counts = preview["counts"]
            self.assertEqual(
                counts["safe"] + counts["conflicts"] + counts["missing"] + counts["anomalies"],
                counts["total"],
            )

            # 验证只读：磁盘、备份表行数和审计日志均无任何副作用
            self.assertEqual((proj / "safe.txt").read_text(encoding="utf-8"), "safe_1\n")
            self.assertEqual((proj / "conflict.txt").read_text(encoding="utf-8"), "conf_external_edit\n")
            self.assertEqual((data_dir / "write_audit.log").read_text(encoding="utf-8"), audit_before)
            with fs_backup._connect(data_dir) as conn:
                rows_after = conn.execute("SELECT COUNT(*) FROM backups").fetchone()[0]
            self.assertEqual(rows_after, rows_before)

    def test_w4_1_restore_batch_conflict_reject_skip_and_force_with_pre_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            fa = proj / "a.txt"
            fb = proj / "b.txt"
            fa.write_text("a0\n", encoding="utf-8")
            fb.write_text("b0\n", encoding="utf-8")

            br = fs_write.batch_edit(
                proj,
                [
                    {"path": "a.txt", "old_text": "a0", "new_text": "a1"},
                    {"path": "b.txt", "old_text": "b0", "new_text": "b1"},
                ],
                data_dir=data_dir,
            )
            self.assertTrue(br["ok"], br)
            bid = br["batch_id"]

            # 批次后对 b.txt 进行二次修改
            fb.write_text("b2_manual\n", encoding="utf-8")

            # 1) 默认 force=False：整批拒绝，不修改任何文件，并返回 conflicts/skipped 明细
            blocked = fs_backup.restore_batch(data_dir, bid, expected_root=proj)
            self.assertFalse(blocked["ok"])
            self.assertEqual(blocked.get("error_code"), "BATCH_UNDO_CONFLICT")
            self.assertTrue(blocked.get("force_required"))
            self.assertEqual(blocked["restored"], [])
            self.assertEqual(blocked["failed"], [])
            self.assertIsNone(blocked["pre_restore_batch_id"])
            self.assertEqual([x["path"] for x in blocked["conflicts"]], ["b.txt"])
            skipped_reasons = {x["path"]: x["reason"] for x in blocked["skipped"]}
            self.assertEqual(skipped_reasons, {"b.txt": "modified_after_batch", "a.txt": "aborted_due_to_conflict"})
            self.assertEqual(fa.read_text(encoding="utf-8"), "a1\n")
            self.assertEqual(fb.read_text(encoding="utf-8"), "b2_manual\n")

            # 2) skip_conflicts=True：仅还原安全项 a.txt，跳过冲突项 b.txt
            partial_skip = fs_backup.restore_batch(data_dir, bid, expected_root=proj, skip_conflicts=True)
            self.assertFalse(partial_skip["ok"])
            self.assertTrue(partial_skip["partial"])
            self.assertEqual(partial_skip.get("error_code"), "BATCH_UNDO_CONFLICT_SKIPPED")
            self.assertEqual([x["path"] for x in partial_skip["restored"]], ["a.txt"])
            self.assertTrue(partial_skip["restored"][0].get("pre_restore_id"))
            self.assertTrue(partial_skip.get("pre_restore_batch_id"))
            self.assertEqual([x["path"] for x in partial_skip["skipped"]], ["b.txt"])
            self.assertEqual(partial_skip["failed"], [])
            self.assertEqual(fa.read_text(encoding="utf-8"), "a0\n")
            self.assertEqual(fb.read_text(encoding="utf-8"), "b2_manual\n")

            # 3) 显式 force=True（经由 undo_edit 透传）：已还原的 a.txt 自动跳过，冲突项 b.txt 强制覆盖并留 pre_restore
            forced = fs_backup.undo_edit(data_dir, proj, target_id=bid, force=True)
            self.assertTrue(forced["ok"], forced)
            self.assertEqual([x["path"] for x in forced["restored"]], ["b.txt"])
            self.assertEqual([x["path"] for x in forced["skipped"]], ["a.txt"])
            self.assertEqual(forced["skipped"][0]["reason"], "already_restored")
            self.assertEqual(forced["failed"], [])
            self.assertEqual(fb.read_text(encoding="utf-8"), "b0\n")
            pre_b_id = forced["restored"][0]["pre_restore_id"]
            self.assertTrue(pre_b_id)

            # 4) 利用 pre_restore_id 可完整找回被覆盖的二次修改内容 b2_manual
            comp = fs_backup.restore_backup(data_dir, pre_b_id, expected_root=proj)
            self.assertTrue(comp["ok"], comp)
            self.assertEqual(fb.read_text(encoding="utf-8"), "b2_manual\n")

    def test_w4_1_restore_batch_partial_failure_compensation_and_resume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            fa = proj / "a.txt"
            fb = proj / "b.txt"
            fc = proj / "c.txt"
            fa.write_text("a0\n", encoding="utf-8")
            fb.write_text("b0\n", encoding="utf-8")

            br = fs_write.batch_edit(
                proj,
                [
                    {"path": "a.txt", "old_text": "a0", "new_text": "a1"},
                    {"path": "b.txt", "old_text": "b0", "new_text": "b1"},
                    {"path": "c.txt", "create": True, "content": "c1\n"},
                ],
                data_dir=data_dir,
            )
            self.assertTrue(br["ok"], br)
            bid = br["batch_id"]
            failed_bid = next(item["backup"] for item in br["results"] if item["path"] == "b.txt")

            real_restore_backup = fs_backup.restore_backup

            def _fail_b(data: Path, backup_id: str, **kwargs):
                if backup_id == failed_bid:
                    return {"ok": False, "error": "simulated io error on b.txt"}
                return real_restore_backup(data, backup_id, **kwargs)

            # 第 1 轮：半途失败（a.txt 与新建 c.txt 成功撤回，b.txt 失败）
            with mock.patch.object(fs_backup, "restore_backup", side_effect=_fail_b):
                r1 = fs_backup.restore_batch(data_dir, bid, expected_root=proj)

            self.assertFalse(r1["ok"])
            self.assertTrue(r1["partial"])
            self.assertEqual(r1.get("error_code"), "BATCH_UNDO_PARTIAL_FAILURE")
            self.assertEqual({x["path"] for x in r1["restored"]}, {"a.txt", "c.txt"})
            self.assertTrue(all(x.get("pre_restore_id") for x in r1["restored"]))
            self.assertEqual(len(r1["failed"]), 1)
            self.assertEqual(r1["failed"][0]["path"], "b.txt")
            self.assertEqual(r1["failed"][0]["backup_id"], failed_bid)
            self.assertIn("simulated io error", r1["failed"][0]["error"])
            self.assertEqual(r1["skipped"], [])
            pre_batch_id = r1["pre_restore_batch_id"]
            self.assertTrue(pre_batch_id and pre_batch_id.startswith("batch_pre_restore_"))
            self.assertEqual(len(r1["pre_restore_ids"]), 2)
            self.assertEqual(fa.read_text(encoding="utf-8"), "a0\n")
            self.assertEqual(fb.read_text(encoding="utf-8"), "b1\n")
            self.assertFalse(fc.exists())

            # 补偿回退路径：先预览 pre_restore_batch_id，再一键补偿回退已恢复项（a.txt 回 a1、c.txt 复活为 c1）
            comp_preview = fs_backup.preview_batch_undo(data_dir, pre_batch_id, expected_root=proj)
            self.assertTrue(comp_preview["ok"], comp_preview)
            self.assertTrue(comp_preview["can_undo_safely"], comp_preview)
            self.assertEqual({x["path"] for x in comp_preview["safe"]}, {"a.txt", "c.txt"})

            comp_res = fs_backup.undo_edit(data_dir, proj, target_id=pre_batch_id)
            self.assertTrue(comp_res["ok"], comp_res)
            self.assertEqual(comp_res["count"], 2)
            self.assertEqual(fa.read_text(encoding="utf-8"), "a1\n")
            self.assertEqual(fb.read_text(encoding="utf-8"), "b1\n")
            self.assertEqual(fc.read_text(encoding="utf-8"), "c1\n")

            # 续修路径：再次模拟 b.txt 失败，随后解除故障并直接重跑 restore_batch(bid) 续修剩余失败项
            with mock.patch.object(fs_backup, "restore_backup", side_effect=_fail_b):
                r2 = fs_backup.restore_batch(data_dir, bid, expected_root=proj)
            self.assertFalse(r2["ok"])
            self.assertEqual({x["path"] for x in r2["restored"]}, {"a.txt", "c.txt"})
            self.assertEqual(fa.read_text(encoding="utf-8"), "a0\n")
            self.assertFalse(fc.exists())

            resume_preview = fs_backup.preview_batch_undo(data_dir, bid, expected_root=proj)
            self.assertTrue(resume_preview["ok"], resume_preview)
            self.assertTrue(resume_preview["can_undo_safely"], resume_preview)
            reason_by_path = {x["path"]: x["reason"] for x in resume_preview["safe"]}
            self.assertEqual(
                reason_by_path,
                {
                    "a.txt": "already_restored",
                    "c.txt": "already_restored",
                    "b.txt": "matches_post_batch",
                },
            )

            resumed = fs_backup.restore_batch(data_dir, bid, expected_root=proj)
            self.assertTrue(resumed["ok"], resumed)
            self.assertEqual(resumed["count"], 1)
            self.assertEqual([x["path"] for x in resumed["restored"]], ["b.txt"])
            self.assertEqual({x["path"] for x in resumed["skipped"]}, {"a.txt", "c.txt"})
            self.assertTrue(all(x["reason"] == "already_restored" for x in resumed["skipped"]))
            self.assertEqual(resumed["failed"], [])
            self.assertEqual(fa.read_text(encoding="utf-8"), "a0\n")
            self.assertEqual(fb.read_text(encoding="utf-8"), "b0\n")
            self.assertFalse(fc.exists())

    def test_w4_1_legacy_schema_migration_and_superseded_conflict_detection(self) -> None:
        import hashlib
        import sqlite3

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            data_dir = Path(td) / "data"
            proj.mkdir()
            data_dir.mkdir()

            target = proj / "legacy.txt"
            target.write_text("v1\n", encoding="utf-8")
            db_file = data_dir / "backups.sqlite3"
            old_bytes = b"v0\n"
            old_sha = hashlib.sha256(old_bytes).hexdigest()

            # 构造缺少 post_sha256 列的历史版本 backups.sqlite3
            conn = sqlite3.connect(str(db_file))
            try:
                conn.executescript(
                    """
                    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    CREATE TABLE backup_blobs (sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, content BLOB NOT NULL);
                    CREATE TABLE backups (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        id TEXT NOT NULL UNIQUE,
                        at TEXT NOT NULL,
                        action TEXT NOT NULL,
                        project_root TEXT NOT NULL,
                        rel_path TEXT NOT NULL,
                        bytes INTEGER NOT NULL DEFAULT 0,
                        blob_sha256 TEXT,
                        batch_id TEXT NOT NULL DEFAULT '',
                        batch_size INTEGER NOT NULL DEFAULT 0,
                        src_rel_path TEXT NOT NULL DEFAULT '',
                        meta_moved INTEGER NOT NULL DEFAULT 0,
                        restored INTEGER NOT NULL DEFAULT 0
                    );
                    """
                )
                conn.execute(
                    "INSERT INTO backup_blobs (sha256, size, content) VALUES (?, ?, ?)",
                    (old_sha, len(old_bytes), sqlite3.Binary(old_bytes)),
                )
                conn.execute(
                    """
                    INSERT INTO backups (id, at, action, project_root, rel_path, bytes, blob_sha256, batch_id, batch_size)
                    VALUES (?, ?, 'batch_edit', ?, 'legacy.txt', ?, ?, 'batch_legacy_1', 1)
                    """,
                    ("legacy_rec_1", "2026-12-01 00:00:00", str(proj), len(old_bytes), old_sha),
                )
                conn.commit()
            finally:
                conn.close()

            # 无更新备份时：自动迁移列并兼容识别为 safe(legacy_no_post_hash)
            p1 = fs_backup.preview_batch_undo(data_dir, "batch_legacy_1", expected_root=proj)
            self.assertTrue(p1["ok"], p1)
            self.assertTrue(p1["can_undo_safely"])
            self.assertEqual(p1["safe"][0]["reason"], "legacy_no_post_hash")
            self.assertTrue(p1["safe"][0].get("post_hash_unavailable"))

            # 对同一文件再做一次新写入（生成更新备份）：老批次预览应识别出 superseded_by_newer_backup 冲突
            e2 = fs_write.edit_file(proj, "legacy.txt", old_text="v1", new_text="v2", data_dir=data_dir)
            self.assertTrue(e2["ok"], e2)
            p2 = fs_backup.preview_batch_undo(data_dir, "batch_legacy_1", expected_root=proj)
            self.assertTrue(p2["ok"], p2)
            self.assertFalse(p2["can_undo_safely"])
            self.assertEqual(p2["conflicts"][0]["path"], "legacy.txt")
            self.assertEqual(p2["conflicts"][0]["reason"], "superseded_by_newer_backup")


if __name__ == "__main__":
    unittest.main()
