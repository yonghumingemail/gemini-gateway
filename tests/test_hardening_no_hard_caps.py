# === FILE: tests/test_hardening_no_hard_caps.py ===
"""无硬上限算法根治回归测试：显式栈迭代、原子 buffer swap、单调收缩 shell 解包。"""
from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import exec_guard
import redact
from v3_state.db import StateDB
from v3_state.telemetry import TelemetryBuffer


class TestNoHardCaps(unittest.TestCase):
    def test_redact_object_deep_400_layers_without_truncation_and_cycle_safe(self) -> None:
        # 1) 400 层合法深嵌套 dict/list/tuple 完整脱敏，绝不出现 [REDACTED_MAX_DEPTH]
        leaf: object = {"password": "deep_secret_value", "note": "ghp_" + "1234567890abcdef1234567890"}
        nested: object = leaf
        for i in range(400):
            if i % 3 == 0:
                nested = {"layer": i, "child": nested}
            elif i % 3 == 1:
                nested = [nested]
            else:
                nested = (nested,)

        with mock.patch.object(redact, "_gw_core", None):
            out = redact.redact_object(nested)

        cur: object = out
        for i in range(399, -1, -1):
            if i % 3 == 0:
                assert isinstance(cur, dict)
                self.assertEqual(cur["layer"], i)
                cur = cur["child"]
            elif i % 3 == 1:
                assert isinstance(cur, list)
                cur = cur[0]
            else:
                assert isinstance(cur, tuple)
                cur = cur[0]
        assert isinstance(cur, dict)
        self.assertEqual(cur["password"], "[REDACTED]")
        self.assertEqual(cur["note"], "[REDACTED]")

        # 2) 自引用环与共享非环 DAG + None 键字典
        cyclic: dict[object, object] = {"token": "tok_123", None: ["ghp_" + "1234567890abcdef1234567890"]}
        cyclic["self"] = cyclic
        shared = {"secret": "s_val"}
        wrapper = {"cyc": cyclic, "a": shared, "b": shared}
        with mock.patch.object(redact, "_gw_core", None):
            res = redact.redact_object(wrapper)
        assert isinstance(res, dict)
        self.assertEqual(res["cyc"]["token"], "[REDACTED]")
        self.assertEqual(res["cyc"]["self"], "[REDACTED_CYCLE]")
        self.assertEqual(res["cyc"][None], ["[REDACTED]"])
        self.assertEqual(res["a"], {"secret": "[REDACTED]"})
        self.assertEqual(res["b"], {"secret": "[REDACTED]"})

    def test_exec_guard_unwraps_7_layer_nested_shell_and_blocks_danger(self) -> None:
        # 7 层嵌套 shell 包裹高危命令（超过原先硬上限 4 层），必须完整解包并拦截
        cmd = 'cmd /c cmd /c cmd /c cmd /c cmd /c cmd /c bash -c "rm -rf /"'
        reason = exec_guard.check_accident_guard(cmd)
        self.assertIsNotNone(reason, f"应拦截 7 层嵌套高危命令: {cmd}")

        # 混合嵌套（cmd / powershell / sh / bash）7 层同样完整解包拦截
        mixed_cmd = (
            'cmd /c powershell -Command '
            '"cmd /c cmd /c cmd /c sh -c \'bash -c \\"rm -rf /\\"\'"'
        )
        # 合法 7 层嵌套安全命令应正常放行且不死循环
        safe_cmd = 'cmd /c cmd /c cmd /c cmd /c cmd /c cmd /c bash -c "echo hello"'
        self.assertIsNone(exec_guard.check_accident_guard(safe_cmd))
        # 验证无死循环（即使含重复/未完全引号包裹的混合命令也能有限步终止）
        self.assertIsNotNone(exec_guard.check_accident_guard(mixed_cmd))

    def test_telemetry_atomic_swap_flushes_over_100_batches_with_concurrent_enqueues(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(Path(td) / "state.db")
            try:
                # 250 条记录、batch_size=2 => 125 批（超过原 max_batches=100 硬上限）
                buf = TelemetryBuffer(db, maxsize=1000, batch_size=2, prune_on_start=False)
                for i in range(250):
                    self.assertTrue(buf.enqueue({"ts": time.time(), "tool_name": f"t{i}"}))

                orig_flush = db.flush_telemetry_batch
                concurrent_added = 0
                lock = threading.Lock()

                def _slow_flush_with_concurrent_enqueue(batch: list[dict]) -> int:
                    nonlocal concurrent_added
                    # 模拟 flush 期间持续有新事件写入新缓冲区
                    if concurrent_added < 5:
                        with lock:
                            if concurrent_added < 5:
                                buf.enqueue({"ts": time.time(), "tool_name": f"live_{concurrent_added}"})
                                concurrent_added += 1
                    return orig_flush(batch)

                with mock.patch.object(db, "flush_telemetry_batch", side_effect=_slow_flush_with_concurrent_enqueue):
                    flushed = buf.flush_now()

                # 原子 swap 一次性排空快照内全部 250 条（125 批），并发新写入的 5 条进入新缓冲区不干扰终止
                self.assertEqual(flushed, 250)
                self.assertEqual(buf.flushed_count, 250)
                self.assertEqual(buf.pending_count, 5)
                self.assertEqual(buf.dropped_count, 0)

                # 第二次 flush_now 排空新缓冲区中的 5 条
                self.assertEqual(buf.flush_now(), 5)
                self.assertEqual(buf.pending_count, 0)
            finally:
                db.close()

    def test_symbols_deep_nested_ast_no_stack_overflow(self) -> None:
        # 若 gw_core 已重编为显式栈迭代，300+ 层嵌套源码提取不得栈溢出且不截断深层符号
        try:
            import gw_core
        except Exception:
            self.skipTest("gw_core 未安装")

        # 1) 300 层嵌套 C# 类 + 叶子方法（超出原先 MAX_AST_DEPTH=256 硬上限，精确提取全部 301 个符号）
        cs_src = ("\n".join(f"class C{i} {{" for i in range(300)) + "\nvoid leaf() {}\n" + "}\n" * 300).encode("utf-8")
        cs_res = gw_core.extract_symbols(cs_src, ".cs", "deep.cs")
        self.assertIsNotNone(cs_res)
        cs_syms, _ = cs_res
        self.assertEqual(len(cs_syms), 301)
        self.assertEqual(cs_syms[0]["name"], "C0")
        self.assertEqual(cs_syms[-2]["name"], "C299")
        self.assertEqual(cs_syms[-1]["name"], "leaf")

        # 2) 300 层嵌套 Rust mod + 叶子函数（精确提取全部 301 个符号，无栈溢出无截断）
        rs_src = ("\n".join(f"mod m{i} {{" for i in range(300)) + "\nfn leaf() {}\n" + "}\n" * 300).encode("utf-8")
        rs_res = gw_core.extract_symbols(rs_src, ".rs", "deep.rs")
        self.assertIsNotNone(rs_res)
        rs_syms, _ = rs_res
        self.assertEqual(len(rs_syms), 301)
        self.assertEqual(rs_syms[0]["name"], "m0")
        self.assertEqual(rs_syms[-1]["name"], "leaf")

        # 3) 300 层嵌套 Python 缩进函数同样不崩溃、不栈溢出（受 tree-sitter-python 外部缩进扫描器缓冲限制）
        py_lines = [f"{'  ' * i}def fn_{i}():" for i in range(300)]
        py_lines.append(f"{'  ' * 300}return 1")
        py_res = gw_core.extract_symbols(("\n".join(py_lines) + "\n").encode("utf-8"), ".py", "deep.py")
        self.assertIsNotNone(py_res)
        py_syms, _ = py_res
        self.assertGreaterEqual(len(py_syms), 1)
        self.assertEqual(py_syms[-1]["name"], "fn_299")


if __name__ == "__main__":
    unittest.main()
