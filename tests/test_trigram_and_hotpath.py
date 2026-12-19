"""Rust Trigram 倒排索引、Python 热路径缓存与 Zstd 压缩器池化定向测试。"""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

import asgi_compression
import fs_read
import gw_core
from v3_index import IndexDaemon, SymbolIndex


class TestTrigramIndexAndHotpath(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gw_tri_test_"))
        (self.tmp / "src").mkdir(parents=True, exist_ok=True)
        (self.tmp / "src" / "alpha.py").write_text(
            "def compute_alpha_score(x):\n    return x * 42\n",
            encoding="utf-8",
        )
        (self.tmp / "src" / "beta.py").write_text(
            "def compute_beta_score(y):\n    # secret_token = ghp_" + "123456789012345678901234567890123456\n    return y + 7\n",
            encoding="utf-8",
        )
        (self.tmp / "README.md").write_text(
            "# Demo\nUse compute_alpha_score for scoring.\n",
            encoding="utf-8",
        )
        (self.tmp / ".env").write_text(
            "API_KEY=compute_alpha_score_secret\n",
            encoding="utf-8",
        )
        fs_read.reset_hot_caches()

    def tearDown(self) -> None:
        gw_core.trigram_evict(str(self.tmp))
        fs_read.reset_hot_caches()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_trigram_search_modes_filters_and_ryow(self) -> None:
        rels = ["src/alpha.py", "src/beta.py", "README.md", ".env"]
        res = gw_core.trigram_search_v2(
            str(self.tmp),
            "compute_alpha_score",
            None,
            False,
            False,
            False,
            None,
            50,
            2 * 1024 * 1024,
            "content",
            rels,
            True,
            None,
        )
        res = res["data"]
        self.assertIsInstance(res, dict)
        self.assertEqual(res["engine"], "trigram")
        paths = [m["path"] for m in res["matches"]]
        self.assertEqual(paths, ["README.md", "src/alpha.py"])
        # .env 必须被敏感路径拦截
        self.assertNotIn(".env", paths)

        # files_only 与 count 模式 + glob / subpath 过滤
        res_glob = gw_core.trigram_search_v2(
            str(self.tmp),
            "compute_alpha_score",
            "src",
            False,
            False,
            False,
            "*.py",
            50,
            2 * 1024 * 1024,
            "files_only",
            rels,
            True,
            None,
        )
        self.assertEqual([m["path"] for m in res_glob["data"]["matches"]], ["src/alpha.py"])

        # 正则带字面量锚点走 trigram 加速
        res_re = gw_core.trigram_search_v2(
            str(self.tmp),
            r"compute_(alpha|beta)_score",
            None,
            True,
            False,
            False,
            None,
            50,
            2 * 1024 * 1024,
            "count",
            rels,
            True,
            None,
        )
        self.assertIsInstance(res_re, dict)
        self.assertEqual(len(res_re["data"]["matches"]), 3)

        # 短于 3 字节与顶层分支正则显式返回 unsupported
        self.assertEqual(
            gw_core.trigram_search_v2(
                str(self.tmp), "ab", None, False, False, False, None, 50, 2 * 1024 * 1024, "content", rels, True, None
            )["kind"], "unsupported",
        )
        self.assertEqual(
            gw_core.trigram_search_v2(
                str(self.tmp), "alpha|beta", None, True, False, False, None, 50, 2 * 1024 * 1024, "content", rels, True, None
            )["kind"], "unsupported",
        )

        # RYOW 增量更新：新增、修改、删除立即生效
        (self.tmp / "src" / "gamma.py").write_text("def unique_gamma_fn():\n    pass\n", encoding="utf-8")
        self.assertTrue(gw_core.trigram_update(str(self.tmp), ["src/gamma.py"], ["src/alpha.py"]))
        res_gamma = gw_core.trigram_search_v2(
            str(self.tmp), "unique_gamma_fn", None, False, False, False, None, 50, 2 * 1024 * 1024, "files_only", None, True, None
        )
        self.assertEqual([m["path"] for m in res_gamma["data"]["matches"]], ["src/gamma.py"])
        res_alpha_after = gw_core.trigram_search_v2(
            str(self.tmp), "compute_alpha_score", None, False, False, False, None, 50, 2 * 1024 * 1024, "files_only", None, True, None
        )
        self.assertEqual([m["path"] for m in res_alpha_after["data"]["matches"]], ["README.md"])

        # 驱逐彻底释放
        self.assertTrue(gw_core.trigram_evict(str(self.tmp)))
        self.assertFalse(gw_core.trigram_evict(str(self.tmp)))

    def test_hot_file_and_outline_cache_invalidation(self) -> None:
        sym = SymbolIndex()
        r1 = fs_read.read_file(self.tmp, "src/alpha.py")
        r2 = fs_read.read_file(self.tmp, "src/alpha.py")
        self.assertTrue(r1["ok"] and r2["ok"])
        self.assertEqual(r1["content"], r2["content"])

        o1 = fs_read.outline_file(self.tmp, "src/alpha.py", symbol_index=sym)
        o2 = fs_read.outline_file(self.tmp, "src/alpha.py", symbol_index=sym)
        self.assertTrue(o1["ok"] and o2["ok"])
        self.assertEqual(o1["symbols"], o2["symbols"])

        # 修改文件后缓存自动按 (mtime_ns, size) 失效
        new_src = "def compute_alpha_v2(x):\n    return x * 999\n"
        (self.tmp / "src" / "alpha.py").write_text(new_src, encoding="utf-8")
        # 确保 mtime_ns 或 size 有变化
        st = (self.tmp / "src" / "alpha.py").stat()
        os.utime(self.tmp / "src" / "alpha.py", ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

        r3 = fs_read.read_file(self.tmp, "src/alpha.py")
        self.assertIn("compute_alpha_v2", r3["content"])
        o3 = fs_read.outline_file(self.tmp, "src/alpha.py", symbol_index=sym)
        self.assertEqual(o3["symbols"][0]["name"], "compute_alpha_v2")

    def test_daemon_shutdown_evicts_trigram(self) -> None:
        daemon = IndexDaemon(enable_watcher=False)
        try:
            daemon.get_index(self.tmp, create=True)
            fs_read.list_files(self.tmp, index_daemon=daemon)
            gw_core.trigram_search_v2(
                str(self.tmp),
                "compute_alpha_score",
                None,
                False,
                False,
                False,
                None,
                50,
                2 * 1024 * 1024,
                "files_only",
                ["src/alpha.py"],
                True,
                None,
            )
            stats_before = gw_core.trigram_stats()
            self.assertGreaterEqual(stats_before["projects"], 1)
        finally:
            daemon.shutdown()
        self.assertFalse(gw_core.trigram_evict(str(self.tmp)))

    def test_zstd_pool_exclusive_checkout_and_reuse(self) -> None:
        if not asgi_compression.HAS_ZSTD:
            self.skipTest("zstandard unavailable")
        import zstandard as zstd

        # 并发流必须独占不同 ZSTD_CCtx，归还后才能复用
        c1 = asgi_compression._acquire_zstd_compressor(3)
        c2 = asgi_compression._acquire_zstd_compressor(3)
        self.assertIsNot(c1, c2)
        asgi_compression._release_zstd_compressor(3, c1)
        asgi_compression._release_zstd_compressor(3, c2)
        c3 = asgi_compression._acquire_zstd_compressor(3)
        self.assertIn(c3, (c1, c2))
        asgi_compression._release_zstd_compressor(3, c3)

        # 同线程交错两条 _StreamCompressor 流，验证无帧损坏
        s1 = asgi_compression._StreamCompressor("zstd", zstd_level=3, gzip_level=5)
        s2 = asgi_compression._StreamCompressor("zstd", zstd_level=3, gzip_level=5)
        p1_a, p1_b = b"stream-one-chunk-a " * 80, b"stream-one-chunk-b " * 80
        p2_a, p2_b = b"stream-two-chunk-a " * 80, b"stream-two-chunk-b " * 80
        out1 = s1.compress_and_flush(p1_a)
        out2 = s2.compress_and_flush(p2_a)
        out1 += s1.finish(p1_b)
        out2 += s2.finish(p2_b)
        dctx = zstd.ZstdDecompressor()
        self.assertEqual(dctx.stream_reader(out1).read(), p1_a + p1_b)
        self.assertEqual(dctx.stream_reader(out2).read(), p2_a + p2_b)

        payload = b"hello gemini gateway " * 200
        out = asgi_compression._compress_once(payload, "zstd", zstd_level=3, gzip_level=5)
        self.assertTrue(len(out) < len(payload))
        self.assertEqual(dctx.decompress(out), payload)


if __name__ == "__main__":
    unittest.main()
