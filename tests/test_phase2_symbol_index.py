"""Phase 2-B 单元测试：v3_index.symbol_index 按需懒解析符号索引。"""
from __future__ import annotations

import dataclasses
import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

# 确保以任意工作目录运行均可导入 tools/gemini-gateway 下的模块
_GATEWAY_ROOT = Path(__file__).resolve().parents[1]
if str(_GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(_GATEWAY_ROOT))

import fs_read
from v3_index import symbol_index as sym_mod
from v3_index.symbol_index import SymbolIndex, SymbolRecord, is_treesitter_enabled


class TestPhase2SymbolIndex(unittest.TestCase):
    def test_1_lru_cache_hit_mtime_invalidation_explicit_invalidate_and_eviction(self) -> None:
        """① 懒解析 LRU 缓存命中、mtime/size 变更自动失效、invalidate 驱逐与超 max_files LRU 淘汰。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f1 = root / "a.py"
            f2 = root / "b.py"
            f3 = root / "c.py"
            f1.write_text("def alpha():\n    return 1\n", encoding="utf-8")
            f2.write_text("def beta():\n    return 2\n", encoding="utf-8")
            f3.write_text("def gamma():\n    return 3\n", encoding="utf-8")

            idx = SymbolIndex(max_files=2)
            # 冷启动零解析
            self.assertEqual(idx.stats(), {"cached_files": 0, "hits": 0, "misses": 0})

            # 首次读取 a.py -> miss
            recs1, engine1 = idx.get_file_symbols(root, "a.py")
            self.assertEqual(len(recs1), 1)
            self.assertEqual(recs1[0].name, "alpha")
            self.assertIn(engine1, ("python_ast", "tree_sitter"))
            self.assertEqual(idx.stats(), {"cached_files": 1, "hits": 0, "misses": 1})

            # 二次读取 a.py -> hit（hits 递增，misses 不变）
            recs1_hit, _ = idx.get_file_symbols(root, "a.py")
            self.assertEqual(recs1_hit, recs1)
            self.assertEqual(idx.stats(), {"cached_files": 1, "hits": 1, "misses": 1})

            # 修改 a.py（改变内容大小与 mtime_ns）-> 自动失效重解析
            f1.write_text("def alpha_v2():\n    return 100\n", encoding="utf-8")
            st = f1.stat()
            os.utime(f1, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
            recs1_v2, _ = idx.get_file_symbols(root, "a.py")
            self.assertEqual([r.name for r in recs1_v2], ["alpha_v2"])
            self.assertEqual(idx.stats(), {"cached_files": 1, "hits": 1, "misses": 2})

            # 显式 invalidate() 立即驱逐
            evicted = idx.invalidate(root, ["a.py", "not_cached.py"])
            self.assertEqual(evicted, 1)
            self.assertEqual(idx.stats()["cached_files"], 0)

            # LRU 淘汰测试（max_files=2）：加载 a.py, b.py -> 访问 a.py 刷新热度 -> 加载 c.py 应淘汰 b.py
            idx.get_file_symbols(root, "a.py")  # miss (3)
            idx.get_file_symbols(root, "b.py")  # miss (4)
            idx.get_file_symbols(root, "a.py")  # hit  (2) -> a.py 变为最新
            idx.get_file_symbols(root, "c.py")  # miss (5) -> 淘汰最久未用的 b.py
            self.assertEqual(idx.stats()["cached_files"], 2)

            hits_before = idx.stats()["hits"]
            misses_before = idx.stats()["misses"]
            # a.py 仍在缓存中 -> hit
            idx.get_file_symbols(root, "a.py")
            self.assertEqual(idx.stats()["hits"], hits_before + 1)
            self.assertEqual(idx.stats()["misses"], misses_before)

            # b.py 已被淘汰 -> miss
            idx.get_file_symbols(root, "b.py")
            self.assertEqual(idx.stats()["misses"], misses_before + 1)

            # clear() 清空缓存
            idx.clear()
            self.assertEqual(idx.stats()["cached_files"], 0)

    def test_2_python_ast_exact_ranges_and_qualified_lookup(self) -> None:
        """② Python 类与方法精确 start_line/end_line 与 Class.method / 后缀匹配。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            py_file = root / "pkg" / "service.py"
            py_file.parent.mkdir(parents=True, exist_ok=True)
            py_file.write_text(
                "\n".join(
                    [
                        "class Worker:",
                        "    def start(self):",
                        "        return True",
                        "",
                        "    async def fetch(self, url: str) -> str:",
                        "        return url",
                        "",
                        "    class Inner:",
                        "        def ping(self):",
                        "            return 'pong'",
                        "",
                        "def helper():",
                        "    return 42",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "0"}):
                idx = SymbolIndex()
                records, engine = idx.get_file_symbols(root, "pkg/service.py")
                self.assertEqual(engine, "python_ast")

                by_qname = {r.qualified_name: r for r in records}
                self.assertIn("Worker", by_qname)
                self.assertEqual((by_qname["Worker"].start_line, by_qname["Worker"].end_line), (1, 10))
                self.assertEqual(by_qname["Worker"].kind, "class")

                self.assertIn("Worker.start", by_qname)
                self.assertEqual((by_qname["Worker.start"].start_line, by_qname["Worker.start"].end_line), (2, 3))

                self.assertIn("Worker.fetch", by_qname)
                self.assertEqual((by_qname["Worker.fetch"].start_line, by_qname["Worker.fetch"].end_line), (5, 6))

                self.assertIn("Worker.Inner.ping", by_qname)
                self.assertEqual(
                    (by_qname["Worker.Inner.ping"].start_line, by_qname["Worker.Inner.ping"].end_line),
                    (9, 10),
                )

                self.assertIn("helper", by_qname)
                self.assertEqual((by_qname["helper"].start_line, by_qname["helper"].end_line), (12, 13))

                # 精确 qualified_name 查找
                matches, all_syms, _ = idx.lookup_symbol(root, "pkg/service.py", "Worker.fetch")
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0].qualified_name, "Worker.fetch")
                self.assertEqual(len(all_syms), len(records))

                # 精确 name 查找
                matches_name, _, _ = idx.lookup_symbol(root, "pkg/service.py", "ping")
                self.assertEqual(len(matches_name), 1)
                self.assertEqual(matches_name[0].qualified_name, "Worker.Inner.ping")

                # 后缀匹配（.Inner.ping）
                matches_suffix, _, _ = idx.lookup_symbol(root, "pkg/service.py", "Inner.ping")
                self.assertEqual(len(matches_suffix), 1)
                self.assertEqual(matches_suffix[0].qualified_name, "Worker.Inner.ping")

                # 不可变 dataclass 与 to_dict()
                rec = matches[0]
                with self.assertRaises(dataclasses.FrozenInstanceError):
                    rec.name = "mutated"  # type: ignore[misc]
                d = rec.to_dict()
                self.assertEqual(
                    set(d.keys()),
                    {"rel_path", "name", "qualified_name", "kind", "start_line", "end_line", "signature"},
                )
                self.assertEqual(d["rel_path"], "pkg/service.py")

    def test_3_csharp_unity_partial_overloads_generics_and_zero_false_positives(self) -> None:
        """③ C#/Unity partial class、重载方法、泛型方法全部保留且支持 ClassName.Method 精确查找。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cs_file = root / "Assets" / "Scripts" / "PlayerController.cs"
            cs_file.parent.mkdir(parents=True, exist_ok=True)
            cs_file.write_text(
                "\n".join(
                    [
                        "using UnityEngine;",
                        "using System.Collections.Generic;",
                        "",
                        "namespace Game.Combat",
                        "{",
                        "    public partial class PlayerController : MonoBehaviour",
                        "    {",
                        "        private int _hp;",
                        "",
                        "        void Awake()",
                        "        {",
                        "            if (_hp <= 0) { return; }",
                        "            while (false) { break; }",
                        '            var msg = "fake { brace }";',
                        "            var f = new Foo();",
                        "        }",
                        "",
                        "        public void Attack(int dmg)",
                        "        {",
                        "            _hp -= dmg;",
                        "        }",
                        "",
                        "        public void Attack(int dmg, float crit)",
                        "        {",
                        "            _hp -= (int)(dmg * crit);",
                        "        }",
                        "",
                        "        public T Spawn<T>(string key) where T : Component",
                        "        {",
                        "            return default(T);",
                        "        }",
                        "",
                        "        Dictionary<string, int> GetStats()",
                        "        {",
                        "            return new Dictionary<string, int>();",
                        "        }",
                        "",
                        "        int Hp => _hp;",
                        "    }",
                        "",
                        "    public partial class PlayerController",
                        "    {",
                        "        public void TakeDamage(int amount)",
                        "        {",
                        "            _hp -= amount;",
                        "        }",
                        "    }",
                        "",
                        "    public class Pool<T>",
                        "    {",
                        "        public T Rent()",
                        "        {",
                        "            return default(T);",
                        "        }",
                        "    }",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "0"}):
                idx = SymbolIndex()
                records, engine = idx.get_file_symbols(root, "Assets/Scripts/PlayerController.cs")
                self.assertEqual(engine, "regex_fallback")

                # partial class PlayerController 两段均保留，不互相覆盖
                pc_classes, _, _ = idx.lookup_symbol(
                    root, "Assets/Scripts/PlayerController.cs", "PlayerController"
                )
                self.assertEqual(len(pc_classes), 2)
                self.assertEqual([(c.start_line, c.end_line) for c in pc_classes], [(6, 39), (41, 47)])

                # 重载方法 Attack(int) 与 Attack(int, float) 均保留且 signature 完整区分
                attacks, _, _ = idx.lookup_symbol(
                    root, "Assets/Scripts/PlayerController.cs", "PlayerController.Attack"
                )
                self.assertEqual(len(attacks), 2)
                self.assertTrue(all(a.qualified_name == "PlayerController.Attack" for a in attacks))
                self.assertIn("Attack(int dmg)", attacks[0].signature)
                self.assertIn("Attack(int dmg, float crit)", attacks[1].signature)
                self.assertEqual((attacks[0].start_line, attacks[0].end_line), (18, 21))
                self.assertEqual((attacks[1].start_line, attacks[1].end_line), (23, 26))

                # 泛型方法 Spawn<T>、第二段 partial 内 TakeDamage、泛型类 Pool<T>.Rent
                spawns, _, _ = idx.lookup_symbol(
                    root, "Assets/Scripts/PlayerController.cs", "PlayerController.Spawn"
                )
                self.assertEqual(len(spawns), 1)
                self.assertIn("Spawn<T>", spawns[0].signature)

                dmg, _, _ = idx.lookup_symbol(
                    root, "Assets/Scripts/PlayerController.cs", "PlayerController.TakeDamage"
                )
                self.assertEqual(len(dmg), 1)
                self.assertEqual((dmg[0].start_line, dmg[0].end_line), (43, 46))

                rent, _, _ = idx.lookup_symbol(
                    root, "Assets/Scripts/PlayerController.cs", "Pool.Rent"
                )
                self.assertEqual(len(rent), 1)
                self.assertEqual(rent[0].qualified_name, "Pool.Rent")

                # 无修饰符 Awake、泛型返回 GetStats、表达式体 Hp 均命中，且控制流与 new 零误报
                all_qnames = [r.qualified_name for r in records]
                self.assertIn("PlayerController.Awake", all_qnames)
                self.assertIn("PlayerController.GetStats", all_qnames)
                self.assertIn("PlayerController.Hp", all_qnames)
                for forbidden in ("if", "while", "Foo", "return"):
                    self.assertFalse(any(r.name == forbidden for r in records), f"误报符号: {forbidden}")

    def test_4_large_file_skips_ast_and_falls_back_to_streaming_regex(self) -> None:
        """④ >1MB 大文件跳过 AST / Tree-sitter，直接走流式轻量正则回退。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            big_py = root / "huge.py"
            # 生成 > 1MB（约 1.1MB）的合法 Python 文件
            padding = "# " + ("x" * 100) + "\n"
            content = "def head_func():\n    return 1\n" + (padding * 11_000) + "def tail_func():\n    return 2\n"
            big_py.write_text(content, encoding="utf-8")
            self.assertGreater(big_py.stat().st_size, 1_048_576)

            idx = SymbolIndex()
            with mock.patch.object(sym_mod.ast, "parse", side_effect=AssertionError("不应调用 ast.parse")):
                records, engine = idx.get_file_symbols(root, "huge.py")
            self.assertEqual(engine, "regex_fallback")
            names = [r.name for r in records]
            self.assertIn("head_func", names)
            self.assertIn("tail_func", names)

    def test_5_treesitter_toggle_env_and_graceful_fallback(self) -> None:
        """⑤ GW_ENABLE_TREESITTER=0（及 false/no/off）优雅回退，且开启时优先 Tree-sitter。"""
        for off_val in ("0", "false", "FALSE", "no", "off", " off "):
            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": off_val}):
                self.assertFalse(is_treesitter_enabled(), f"期望关闭: {off_val!r}")
        for on_val in ("1", "true", "yes", "on"):
            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": on_val}):
                self.assertTrue(is_treesitter_enabled(), f"期望开启: {on_val!r}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            py_file = root / "toggle.py"
            py_file.write_text("def demo():\n    return 1\n", encoding="utf-8")

            fake_rec = SymbolRecord(
                rel_path="toggle.py",
                name="demo",
                qualified_name="demo",
                kind="func",
                start_line=1,
                end_line=2,
                signature="def demo():",
            )

            idx = SymbolIndex()

            class _FakeGwCore:
                def __init__(self, fail_on_call: bool = False) -> None:
                    self._fail = fail_on_call

                def extract_symbols(self, raw_bytes: bytes, ext: str, norm_rel: str):
                    if self._fail:
                        raise AssertionError("关闭时不应调用 gw_core.extract_symbols")
                    return ([fake_rec.to_dict()], 2)

            # 关闭 GW_ENABLE_TREESITTER=0 时绝不调用 gw_core.extract_symbols
            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "0"}):
                with mock.patch.object(sym_mod, "_gw_core", _FakeGwCore(fail_on_call=True)):
                    recs, engine = idx.get_file_symbols(root, "toggle.py")
            self.assertEqual(engine, "python_ast")
            self.assertEqual([r.name for r in recs], ["demo"])

            # 开启 GW_ENABLE_TREESITTER=1 且 gw_core 可用时优先走 tree_sitter
            idx.clear()
            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "1"}):
                with mock.patch.object(sym_mod, "_gw_core", _FakeGwCore()):
                    recs_ts, engine_ts = idx.get_file_symbols(root, "toggle.py")
            self.assertEqual(engine_ts, "tree_sitter")
            self.assertEqual(recs_ts, [fake_rec])

            # 运行时再次关闭 GW_ENABLE_TREESITTER=0 时不会误命中旧 tree_sitter 缓存，优雅回退
            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "0"}):
                recs_fb, engine_fb = idx.get_file_symbols(root, "toggle.py")
            self.assertEqual(engine_fb, "python_ast")
            self.assertEqual([r.name for r in recs_fb], ["demo"])

    def test_6_treesitter_multithread_concurrent_extract(self) -> None:
        """⑥ 4 线程并发通过 gw_core.extract_symbols 解析符号，零竞态且结果一致。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for i in range(4):
                (root / f"worker_{i}.py").write_text(f"def fn_{i}():\n    return {i}\n", encoding="utf-8")
                (root / f"extra_{i}.py").write_text(f"def ex_{i}():\n    return {i}\n", encoding="utf-8")

            barrier = threading.Barrier(4, timeout=5.0)
            lock = threading.Lock()
            seen_threads: set[int] = set()

            class _FakeConcurrentGwCore:
                def extract_symbols(self, raw_bytes: bytes, ext: str, norm_rel: str):
                    with lock:
                        seen_threads.add(threading.get_ident())
                    if raw_bytes.startswith(b"def fn_"):
                        barrier.wait()
                    name_start = raw_bytes.index(b" ") + 1
                    name_end = raw_bytes.index(b"(")
                    sym_name = raw_bytes[name_start:name_end].decode("utf-8")
                    return (
                        [
                            {
                                "rel_path": norm_rel,
                                "name": sym_name,
                                "qualified_name": sym_name,
                                "kind": "func",
                                "start_line": 1,
                                "end_line": 2,
                                "signature": f"def {sym_name}():",
                            }
                        ],
                        2,
                    )

            idx = SymbolIndex()

            def _worker(i: int) -> tuple[str, str]:
                recs1, eng1 = idx.get_file_symbols(root, f"worker_{i}.py")
                matches2, _, eng2 = idx.lookup_symbol(root, f"extra_{i}.py", f"ex_{i}")
                self.assertEqual(eng1, "tree_sitter")
                self.assertEqual(eng2, "tree_sitter")
                self.assertEqual([r.name for r in recs1], [f"fn_{i}"])
                self.assertEqual([r.name for r in matches2], [f"ex_{i}"])
                return eng1, eng2

            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "1"}):
                with mock.patch.object(sym_mod, "_gw_core", _FakeConcurrentGwCore()):
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        results = list(pool.map(_worker, range(4)))

            self.assertEqual(len(results), 4)
            self.assertEqual(len(seen_threads), 4)

    def test_7_invalidation_gen_prevents_stale_reinsert(self) -> None:
        """⑦ 锁外解析期间若发生 invalidate()，回写前检测到代数变化应放弃回写旧结果。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            py_file = root / "race.py"
            py_file.write_text("def v1():\n    return 1\n", encoding="utf-8")

            idx = SymbolIndex()
            orig_parse = idx._parse_file
            invalidated_once = False

            def _parse_with_concurrent_invalidate(
                target: Path, rel_path: str, file_size: int
            ) -> tuple[list[SymbolRecord], str]:
                nonlocal invalidated_once
                res = orig_parse(target, rel_path, file_size)
                if not invalidated_once:
                    invalidated_once = True
                    # 模拟锁外解析期间发生写入触发 invalidate()
                    idx.invalidate(root, ["race.py"])
                return res

            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "0"}):
                with mock.patch.object(idx, "_parse_file", side_effect=_parse_with_concurrent_invalidate):
                    recs, engine = idx.get_file_symbols(root, "race.py")
            self.assertEqual(engine, "python_ast")
            self.assertEqual([r.name for r in recs], ["v1"])
            # 由于解析期间触发了 invalidate()，旧结果不得回写进缓存
            self.assertEqual(idx.stats()["cached_files"], 0)

    def test_8_non_py_cs_and_large_file_read_file_symbol_returns_full_body(self) -> None:
        """⑧ 非 .py/.cs（如 .ts）与 >1MB 大文件经 read_file(symbol=...) 返回完整符号体而非仅 1 行。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ts_file = root / "score.ts"
            ts_file.write_text(
                "\n".join(
                    [
                        "export function computeScore(base: number): number {",
                        "    const bonus = base * 2;",
                        "    const total = bonus + 1;",
                        "    return total;",
                        "}",
                        "",
                        "export function resetScore(): number {",
                        "    const zero = 0;",
                        "    return zero;",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "0"}):
                idx = SymbolIndex()
                recs, engine = idx.get_file_symbols(root, "score.ts")
                self.assertEqual(engine, "regex_fallback")
                self.assertTrue(all(r.end_line == 0 for r in recs))

                # read_file(symbol="computeScore") 应估算至下一符号前一行，返回完整函数体
                r1 = fs_read.read_file(root, "score.ts", symbol="computeScore", symbol_index=idx)
                self.assertTrue(r1["ok"])
                self.assertTrue(r1["symbol_found"])
                self.assertEqual(r1["start_line"], 1)
                self.assertGreater(r1["end_line"], 1)
                self.assertIn("const bonus = base * 2;", r1["content"])
                self.assertIn("return total;", r1["content"])
                self.assertNotIn("resetScore", r1["content"])

                # 末尾符号 resetScore 也应返回完整函数体而非仅 1 行
                r2 = fs_read.read_file(root, "score.ts", symbol="resetScore", symbol_index=idx)
                self.assertTrue(r2["ok"])
                self.assertTrue(r2["symbol_found"])
                self.assertEqual(r2["start_line"], 7)
                self.assertEqual(r2["end_line"], 10)
                self.assertIn("return zero;", r2["content"])

                # >1MB 大文件走流式正则回退（end_line=0），经 read_file(symbol=...) 同样返回完整函数体
                big_py = root / "huge.py"
                padding = "# " + ("x" * 100) + "\n"
                big_py.write_text(
                    "def head_func():\n    val = 123\n    return val\n"
                    + (padding * 11_000)
                    + "def tail_func():\n    return 456\n",
                    encoding="utf-8",
                )
                r_big = fs_read.read_file(root, "huge.py", symbol="head_func", symbol_index=idx)
                self.assertTrue(r_big["ok"])
                self.assertTrue(r_big["symbol_found"])
                self.assertEqual(r_big["start_line"], 1)
                self.assertGreater(r_big["end_line"], 1)
                self.assertIn("return val", r_big["content"])

    def test_9_gw_core_priority_and_fallback(self) -> None:
        """⑨ GW_ENABLE_TREESITTER=1 时优先走 gw_core.extract_symbols，失败/不支持再回退 python_ast。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "demo.py").write_text("def alpha():\n    return 1\n", encoding="utf-8")

            calls: list[tuple[str, str]] = []

            class _FakeGwCore:
                def extract_symbols(self, raw_bytes: bytes, ext: str, norm_rel: str):
                    calls.append((ext, norm_rel))
                    return (
                        [
                            {
                                "rel_path": norm_rel,
                                "name": "alpha_native",
                                "qualified_name": "alpha_native",
                                "kind": "func",
                                "start_line": 1,
                                "end_line": 2,
                                "signature": "def alpha():",
                            }
                        ],
                        2,
                    )

            idx = SymbolIndex()
            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "1"}):
                with mock.patch.object(sym_mod, "_gw_core", _FakeGwCore()):
                    recs, engine, total_lines = idx.get_file_symbols_with_meta(root, "demo.py")
            self.assertEqual(engine, "tree_sitter")
            self.assertEqual(total_lines, 2)
            self.assertEqual([r.name for r in recs], ["alpha_native"])
            self.assertEqual(calls, [(".py", "demo.py")])

            # gw_core 返回 None（不支持该语言）时平滑回退 python_ast
            class _UnsupportedGwCore:
                def extract_symbols(self, raw_bytes: bytes, ext: str, norm_rel: str):
                    return None

            idx.clear()
            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "1"}):
                with mock.patch.object(sym_mod, "_gw_core", _UnsupportedGwCore()):
                    recs_fb, engine_fb, total_fb = idx.get_file_symbols_with_meta(root, "demo.py")
            self.assertEqual(engine_fb, "python_ast")
            self.assertEqual(total_fb, 2)
            self.assertEqual([r.name for r in recs_fb], ["alpha"])

    def test_10_outline_file_verified_dedupes_realpath_and_stat(self) -> None:
        """⑩ outline_file 透传 _verified 跳过内部重复 realpath/stat；公开调用未传 _verified 保持全量校验。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod_file = root / "mod.py"
            mod_file.write_text("class Box:\n    def open(self):\n        return True\n", encoding="utf-8")

            idx = SymbolIndex()
            orig_realpath = os.path.realpath
            orig_stat = Path.stat
            realpath_calls = 0
            stat_calls = 0

            def _counting_realpath(*args, **kwargs):
                nonlocal realpath_calls
                realpath_calls += 1
                return orig_realpath(*args, **kwargs)

            def _counting_stat(self_path, *args, **kwargs):
                nonlocal stat_calls
                stat_calls += 1
                return orig_stat(self_path, *args, **kwargs)

            with (
                mock.patch("os.path.realpath", side_effect=_counting_realpath),
                mock.patch.object(Path, "stat", autospec=True, side_effect=_counting_stat),
            ):
                res = fs_read.outline_file(root, "mod.py", symbol_index=idx)

            self.assertTrue(res["ok"], res)
            self.assertEqual(res["total_lines"], 3)
            self.assertEqual([s["name"] for s in res["symbols"]], ["Box", "Box.open"])
            self.assertEqual(realpath_calls, 2, f"单次 outline_file 仅应调用 2 次 realpath，实际 {realpath_calls}")
            self.assertEqual(stat_calls, 1, f"单次 outline_file 仅应调用 1 次 stat，实际 {stat_calls}")

            # 公开直接调用（未传 _verified）仍保持完整路径安全校验
            with self.assertRaises(sym_mod.PathEscapeError):
                idx.get_file_symbols_with_meta(root, "../escape.py")


if __name__ == "__main__":
    unittest.main()
