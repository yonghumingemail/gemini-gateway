"""Phase 2 持久化符号表与限流回填单测（模块 B）。"""
from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from v3_index.daemon import IndexDaemon, _normalize_project_key
from v3_index.symbol_index import PARSER_VER, SymbolIndex
from v3_state.db import PRIORITY_HIGH, StateDB


class TestPersistentSymbolIndex(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.proj_a = self.root / "proj_a"
        self.proj_b = self.root / "proj_b"
        self.proj_a.mkdir()
        self.proj_b.mkdir()
        self.db_path = self.root / "v3_state.db"
        self.db = StateDB(db_path=self.db_path, idle_checkpoint_s=0.0)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. 批量写入、排序、过滤与单项目上限裁剪
    # ------------------------------------------------------------------

    def test_batch_upsert_and_query_ranking_and_filters(self) -> None:
        pk_a, _ = _normalize_project_key(self.proj_a)
        now = time.time()
        records = [
            {
                "rel_path": "src/b.py",
                "mtime_ns": 100,
                "size": 10,
                "parser_ver": PARSER_VER,
                "truncated": 0,
                "updated_at": now,
                "symbols": [
                    {
                        "name": "HandleOrder",
                        "qualified_name": "OrderService.HandleOrder",
                        "kind": "method",
                        "start_line": 10,
                        "end_line": 20,
                    },
                    {
                        "name": "execute",
                        "qualified_name": "HandleRoot.execute",
                        "kind": "method",
                        "start_line": 25,
                        "end_line": 30,
                    },
                ],
            },
            {
                "rel_path": "src/a.py",
                "mtime_ns": 100,
                "size": 10,
                "parser_ver": PARSER_VER,
                "truncated": 0,
                "updated_at": now,
                "symbols": [
                    {
                        "name": "handle",
                        "qualified_name": "handle",
                        "kind": "func",
                        "start_line": 1,
                        "end_line": 5,
                    },
                    {
                        "name": "HandleAlpha",
                        "qualified_name": "HandleAlpha",
                        "kind": "class",
                        "start_line": 8,
                        "end_line": 18,
                    },
                ],
            },
            {
                "rel_path": "src2/other.py",
                "mtime_ns": 100,
                "size": 10,
                "parser_ver": PARSER_VER,
                "truncated": 0,
                "updated_at": now,
                "symbols": [
                    {
                        "name": "handle",
                        "qualified_name": "handle",
                        "kind": "func",
                        "start_line": 1,
                        "end_line": 3,
                    },
                ],
            },
        ]

        inserted = self.db.upsert_file_symbols_batch(pk_a, records, wait=True)
        self.assertEqual(inserted, 5)

        # 精确命中 (handle) > 前缀命中 (HandleAlpha/HandleOrder) > qualified_name 子串 (HandleRoot.execute)
        rows = self.db.query_symbols(pk_a, "handle", limit=20)
        names_and_paths = [(r["name"], r["rel_path"]) for r in rows]
        self.assertEqual(
            names_and_paths,
            [
                ("handle", "src/a.py"),
                ("handle", "src2/other.py"),
                ("HandleAlpha", "src/a.py"),
                ("HandleOrder", "src/b.py"),
                ("execute", "src/b.py"),
            ],
        )

        # path_prefix 边界严格隔离 src 与 src2
        src_only = self.db.query_symbols(pk_a, "handle", path_prefix="src", limit=20)
        self.assertTrue(all(r["rel_path"].startswith("src/") for r in src_only))
        self.assertEqual(len(src_only), 4)

        # kind 过滤
        classes_only = self.db.query_symbols(pk_a, "handle", kind="class", limit=20)
        self.assertEqual([(r["name"], r["kind"]) for r in classes_only], [("HandleAlpha", "class")])

    def test_batch_chunking_over_50_and_max_files_lru_trim(self) -> None:
        pk_a, _ = _normalize_project_key(self.proj_a)
        base_ts = 1_700_000_000.0
        records = [
            {
                "rel_path": f"pkg/mod_{i:03d}.py",
                "mtime_ns": 1000 + i,
                "size": 50,
                "parser_ver": PARSER_VER,
                "updated_at": base_ts + i,
                "symbols": [
                    {
                        "name": f"fn_{i:03d}",
                        "qualified_name": f"fn_{i:03d}",
                        "kind": "func",
                        "start_line": 1,
                        "end_line": 3,
                    }
                ],
            }
            for i in range(65)
        ]

        # 超过 50 文件自动分批事务落盘，并按 updated_at 裁剪至 10 个最新文件
        inserted = self.db.upsert_file_symbols_batch(
            pk_a,
            records,
            max_files_per_project=10,
            wait=True,
        )
        self.assertEqual(inserted, 65)

        remaining = self.db.query_symbols(pk_a, "fn_", limit=100)
        remaining_paths = sorted(r["rel_path"] for r in remaining)
        expected_paths = [f"pkg/mod_{i:03d}.py" for i in range(55, 65)]
        self.assertEqual(remaining_paths, expected_paths)

    # ------------------------------------------------------------------
    # 2. 实时新鲜度（fresh / stale / missing）与安全过滤
    # ------------------------------------------------------------------

    def test_find_symbols_freshness_and_security_filters(self) -> None:
        f_fresh = self.proj_a / "fresh.py"
        f_fresh.write_text("def alpha_fresh():\n    return 1\n", encoding="utf-8")

        f_stale_mtime = self.proj_a / "stale_mtime.py"
        f_stale_mtime.write_text("def alpha_mtime():\n    return 2\n", encoding="utf-8")

        f_stale_ver = self.proj_a / "stale_ver.py"
        f_stale_ver.write_text("def alpha_ver():\n    return 3\n", encoding="utf-8")

        f_missing = self.proj_a / "gone.py"
        f_missing.write_text("def alpha_gone():\n    return 4\n", encoding="utf-8")

        env_file = self.proj_a / ".env"
        env_file.write_text("SECRET=123\n", encoding="utf-8")

        sym_idx = SymbolIndex(state_db=self.db)
        sym_idx.persist_file_symbols(
            self.proj_a,
            ["fresh.py", "stale_mtime.py", "stale_ver.py", "gone.py"],
            wait=True,
        )

        # 修改 stale_mtime.py（改变 size / mtime_ns）
        f_stale_mtime.write_text(
            "def alpha_mtime():\n    return 222222222\n", encoding="utf-8"
        )
        # 删除 gone.py
        f_missing.unlink()

        # 注入旧 parser_ver 记录、敏感 .env 路径、路径逃逸记录与控制字符符号
        pk_a, _ = _normalize_project_key(self.proj_a)
        st_ver = f_stale_ver.stat()
        self.db.upsert_file_symbols_batch(
            pk_a,
            [
                {
                    "rel_path": "stale_ver.py",
                    "mtime_ns": st_ver.st_mtime_ns,
                    "size": st_ver.st_size,
                    "parser_ver": PARSER_VER + 99,
                    "symbols": [
                        {
                            "name": "alpha_ver\x07\x1b",
                            "qualified_name": "alpha_ver",
                            "kind": "func",
                            "start_line": 1,
                            "end_line": 2,
                        }
                    ],
                },
                {
                    "rel_path": ".env",
                    "mtime_ns": env_file.stat().st_mtime_ns,
                    "size": env_file.stat().st_size,
                    "parser_ver": PARSER_VER,
                    "symbols": [
                        {
                            "name": "alpha_secret",
                            "qualified_name": "alpha_secret",
                            "kind": "var",
                            "start_line": 1,
                            "end_line": 1,
                        }
                    ],
                },
                {
                    "rel_path": "../escape.py",
                    "mtime_ns": 1,
                    "size": 1,
                    "parser_ver": PARSER_VER,
                    "symbols": [
                        {
                            "name": "alpha_escape",
                            "qualified_name": "alpha_escape",
                            "kind": "func",
                            "start_line": 1,
                            "end_line": 1,
                        }
                    ],
                },
            ],
            wait=True,
        )

        hits = sym_idx.find_symbols(self.proj_a, "alpha", limit=20)
        by_name = {h["name"]: h for h in hits}

        self.assertIn("alpha_fresh", by_name)
        self.assertEqual(by_name["alpha_fresh"]["_freshness"], "fresh")
        self.assertEqual(by_name["alpha_fresh"]["trust_level"], "untrusted_project_data")

        self.assertIn("alpha_mtime", by_name)
        self.assertEqual(by_name["alpha_mtime"]["_freshness"], "stale")

        self.assertIn("alpha_ver", by_name)
        self.assertEqual(by_name["alpha_ver"]["_freshness"], "stale")
        self.assertNotIn("\x07", by_name["alpha_ver"]["name"])
        self.assertNotIn("\x1b", by_name["alpha_ver"]["name"])

        self.assertIn("alpha_gone", by_name)
        self.assertEqual(by_name["alpha_gone"]["_freshness"], "missing")

        # 敏感文件与逃逸路径必须被拦截
        self.assertNotIn("alpha_secret", by_name)
        self.assertNotIn("alpha_escape", by_name)

    # ------------------------------------------------------------------
    # 3. 无原始长 signature 落盘、脱敏与 >max_file_bytes truncated=1
    # ------------------------------------------------------------------

    def test_no_raw_long_signature_and_redaction_and_truncated_flag(self) -> None:
        secret_token = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyzABCD"
        long_param = "x" * 120
        src_file = self.proj_a / "auth.py"
        src_file.write_text(
            f"def connect_api(token='{secret_token}', pad='{long_param}'):\n    return token\n",
            encoding="utf-8",
        )

        # 默认配置：不存 signature（signature_redacted 为空）
        sym_default = SymbolIndex(state_db=self.db)
        sym_default.persist_file_symbols(self.proj_a, ["auth.py"], wait=True)
        pk_a, _ = _normalize_project_key(self.proj_a)
        rows_default = self.db.query_symbols(pk_a, "connect_api")
        self.assertEqual(len(rows_default), 1)
        self.assertEqual(rows_default[0]["signature_redacted"], "")

        # 开启 persist_signatures=True：必须脱敏且截断 <=80 字符
        sym_sig = SymbolIndex(state_db=self.db, persist_signatures=True)
        sym_sig.persist_file_symbols(self.proj_a, ["auth.py"], wait=True)
        rows_sig = self.db.query_symbols(pk_a, "connect_api")
        self.assertEqual(len(rows_sig), 1)
        sig_val = rows_sig[0]["signature_redacted"]
        self.assertLessEqual(len(sig_val), 80)
        self.assertNotIn(secret_token, sig_val)
        self.assertNotIn(long_param, sig_val)

        # > max_file_bytes 走流式正则回退并标记 truncated=1
        big_file = self.proj_a / "huge.py"
        big_file.write_text(
            "def big_handler():\n    pass\n" + ("# padding\n" * 60),
            encoding="utf-8",
        )
        sym_small_cap = SymbolIndex(state_db=self.db, max_file_bytes=128)
        sym_small_cap.persist_file_symbols(self.proj_a, ["huge.py"], wait=True)
        rows_big = self.db.query_symbols(pk_a, "big_handler")
        self.assertEqual(len(rows_big), 1)
        self.assertEqual(rows_big[0]["truncated"], 1)

    # ------------------------------------------------------------------
    # 4. 项目注销删行与安全红线（get_file_symbols / lookup_symbol 不读表）
    # ------------------------------------------------------------------

    def test_delete_project_symbols_and_live_parse_redline(self) -> None:
        pk_a, _ = _normalize_project_key(self.proj_a)
        pk_b, _ = _normalize_project_key(self.proj_b)

        f_live = self.proj_a / "live.py"
        f_live.write_text("def real_fn():\n    return 42\n", encoding="utf-8")

        # 故意向 symbols 表写入错误行号（999），验证 live parse 绝不读 symbols 表
        self.db.upsert_file_symbols_batch(
            pk_a,
            [
                {
                    "rel_path": "live.py",
                    "mtime_ns": f_live.stat().st_mtime_ns,
                    "size": f_live.stat().st_size,
                    "parser_ver": PARSER_VER,
                    "symbols": [
                        {
                            "name": "real_fn",
                            "qualified_name": "real_fn",
                            "kind": "func",
                            "start_line": 999,
                            "end_line": 1005,
                        }
                    ],
                },
                {
                    "rel_path": "other.py",
                    "mtime_ns": 1,
                    "size": 1,
                    "parser_ver": PARSER_VER,
                    "symbols": [
                        {
                            "name": "other_fn",
                            "qualified_name": "other_fn",
                            "kind": "func",
                            "start_line": 1,
                            "end_line": 2,
                        }
                    ],
                },
            ],
            wait=True,
        )
        self.db.upsert_file_symbols_batch(
            pk_b,
            [
                {
                    "rel_path": "b.py",
                    "mtime_ns": 1,
                    "size": 1,
                    "parser_ver": PARSER_VER,
                    "symbols": [
                        {
                            "name": "b_fn",
                            "qualified_name": "b_fn",
                            "kind": "func",
                            "start_line": 1,
                            "end_line": 2,
                        }
                    ],
                }
            ],
            wait=True,
        )

        sym_idx = SymbolIndex(state_db=self.db)
        with mock.patch.object(
            self.db, "query_symbols", side_effect=AssertionError("live parse must not query symbols table")
        ):
            recs, _engine = sym_idx.get_file_symbols(self.proj_a, "live.py")
            self.assertEqual(recs[0].start_line, 1)
            matches, _all, _eng = sym_idx.lookup_symbol(self.proj_a, "live.py", "real_fn")
            self.assertEqual(matches[0].start_line, 1)

        # 按文件列表删除
        deleted_part = self.db.delete_project_symbols(pk_a, rel_paths=["other.py"], wait=True)
        self.assertEqual(deleted_part, 1)
        self.assertEqual(self.db.query_symbols(pk_a, "other_fn"), [])
        self.assertEqual(len(self.db.query_symbols(pk_a, "real_fn")), 1)

        # 按项目整库删除，不影响 proj_b
        deleted_all = self.db.delete_project_symbols(pk_a, wait=True)
        self.assertEqual(deleted_all, 1)
        self.assertEqual(self.db.query_symbols(pk_a, "real_fn"), [])
        self.assertEqual(len(self.db.query_symbols(pk_b, "b_fn")), 1)

    # ------------------------------------------------------------------
    # 5. 受控回填：背压暂停、Future 异常消费与高优写不饿死
    # ------------------------------------------------------------------

    def test_daemon_backfill_backpressure_and_high_priority_not_starved(self) -> None:
        for i in range(60):
            (self.proj_a / f"m_{i:02d}.py").write_text(
                f"def worker_{i:02d}():\n    return {i}\n",
                encoding="utf-8",
            )

        sym_idx = SymbolIndex(state_db=self.db)
        daemon = IndexDaemon(
            enable_watcher=False,
            cold_start_wait_s=5.0,
            state_db=self.db,
            symbol_index=sym_idx,
            enable_symbol_backfill=True,
            backfill_batch_size=25,
            backfill_queue_high_watermark=4,
            backfill_yield_s=0.0,
            backfill_pause_s=0.01,
        )
        try:
            # 先让 proj_a 进入 READY
            listed = daemon.query_list_files(self.proj_a)
            self.assertIsNotNone(listed)

            # 1) 背压暂停验证：模拟写队列深度超过高水位
            with mock.patch.object(self.db, "get_write_queue_depth", return_value=99):
                res_paused = daemon.run_symbol_backfill_once(self.proj_a)
            self.assertTrue(res_paused["paused"])
            self.assertGreaterEqual(daemon.backfill_stats()["backpressure_pauses"], 1)

            # 2) 正常回填 60 文件并验证全部落盘可查
            res_ok = daemon.run_symbol_backfill_once(self.proj_a)
            self.assertTrue(res_ok["ok"])
            self.assertFalse(res_ok["paused"])
            # 同步等待单写者队列排空（通过一次低优/高优同步点或轮询）
            self.db.record_job(job_id="sync_barrier", state="done", wait=True)
            # 再等低优批落盘
            deadline = time.monotonic() + 5.0
            found = []
            while time.monotonic() < deadline:
                found = sym_idx.find_symbols(self.proj_a, "worker_", limit=100)
                if len(found) == 60:
                    break
                time.sleep(0.02)
            self.assertEqual(len(found), 60)

            # 3) 高优写不饿死：先阻塞写线程，塞入大量 PRIORITY_LOW 符号写 + 1 个 PRIORITY_HIGH 写
            gate = threading.Event()
            started = threading.Event()
            order: list[str] = []

            def _blocker() -> None:
                started.set()
                gate.wait(timeout=3.0)

            self.db._submit_write(_blocker, wait=False, priority=PRIORITY_HIGH)
            self.assertTrue(started.wait(timeout=2.0))

            pk_a, _ = _normalize_project_key(self.proj_a)
            low_futs = []
            for idx in range(20):
                fut = self.db.upsert_file_symbols_batch(
                    pk_a,
                    [
                        {
                            "rel_path": f"m_{idx:02d}.py",
                            "mtime_ns": 1,
                            "size": 1,
                            "parser_ver": PARSER_VER,
                            "symbols": [
                                {
                                    "name": f"worker_{idx:02d}",
                                    "qualified_name": f"worker_{idx:02d}",
                                    "kind": "func",
                                    "start_line": 1,
                                    "end_line": 2,
                                }
                            ],
                        }
                    ],
                    wait=False,
                )
                fut.add_done_callback(lambda _f, i=idx: order.append(f"low_{i}"))
                low_futs.append(fut)

            self.assertGreaterEqual(self.db.get_write_queue_depth(), 20)

            hi_fut = self.db._submit_write(
                lambda: order.append("high"),
                wait=False,
                priority=PRIORITY_HIGH,
            )
            gate.set()
            hi_fut.result(timeout=3.0)
            for f in low_futs:
                f.result(timeout=3.0)

            # 高优任务必须排在积压的低优任务之前执行
            self.assertEqual(order[0], "high")
        finally:
            daemon.shutdown()

    def test_async_write_future_exception_is_consumed_and_logged(self) -> None:
        pk_a, _ = _normalize_project_key(self.proj_a)
        with mock.patch.object(
            self.db, "_get_writer_conn", side_effect=RuntimeError("simulated disk error")
        ), self.assertLogs("gemini_gateway.v3_state.db", level="WARNING") as cm:
            fut = self.db.upsert_file_symbols_batch(
                pk_a,
                [
                    {
                        "rel_path": "err.py",
                        "mtime_ns": 1,
                        "size": 1,
                        "parser_ver": PARSER_VER,
                        "symbols": [
                            {
                                "name": "boom",
                                "qualified_name": "boom",
                                "kind": "func",
                                "start_line": 1,
                                "end_line": 2,
                            }
                        ],
                    }
                ],
                wait=False,
            )
            with self.assertRaises(RuntimeError):
                fut.result(timeout=3.0)
            # 等待 done_callback 记录日志
            deadline = time.monotonic() + 2.0
            while not cm.output and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(any("simulated disk error" in line for line in cm.output))


if __name__ == "__main__":
    unittest.main()
