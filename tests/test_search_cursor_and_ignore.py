"""Wave 3.1 + 3.3 单元测试：搜索续页游标、正文强特征脱敏一致性与项目级 .gatewayignore。"""
from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import fs_read
import path_guard
import redact


class TestSearchCursorPagination(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ggw_w3_cursor_"))
        fs_read.reset_hot_caches()
        path_guard.reset_gatewayignore_cache()

    def tearDown(self) -> None:
        fs_read.reset_hot_caches()
        path_guard.reset_gatewayignore_cache()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _create_large_hit_dataset(self, file_count: int = 12, lines_per_file: int = 25) -> list[tuple[str, int]]:
        expected: list[tuple[str, int]] = []
        for fidx in range(file_count):
            subdir = self.tmp / ("pkg_a" if fidx % 2 == 0 else "pkg_b")
            subdir.mkdir(parents=True, exist_ok=True)
            rel = f"{subdir.name}/mod_{fidx:02d}.py"
            lines: list[str] = []
            for lidx in range(1, lines_per_file + 1):
                lines.append(f"val_{lidx} = 'PAGINATE_NEEDLE_{fidx:02d}_{lidx:02d}'")
                expected.append((rel, lidx))
            (self.tmp / rel).write_text("\n".join(lines) + "\n", encoding="utf-8")
        expected.sort()
        return expected

    def _drain_content_pages(self, **kwargs) -> tuple[list[dict], list[tuple[str, int]]]:
        pages: list[dict] = []
        collected: list[tuple[str, int]] = []
        cursor: str | None = None
        for _ in range(50):
            res = fs_read.search_files(self.tmp, "PAGINATE_NEEDLE", cursor=cursor, **kwargs)
            self.assertTrue(res["ok"], res)
            pages.append(res)
            self.assertEqual(res["page_matches"], len(res["matches"]))
            self.assertEqual(res["count"], len(res["matches"]))
            for row in res["matches"]:
                collected.append((row["path"], int(row["line"])))
            cursor = res["next_cursor"]
            if res["exhausted"]:
                self.assertIsNone(cursor)
                self.assertFalse(res["truncated"])
                break
            self.assertIsNotNone(cursor)
            self.assertTrue(res["truncated"])
        else:
            self.fail("分页未在预期轮次内耗尽，疑似游标未推进")
        return pages, collected

    def test_over_limit_dataset_paginates_completely_without_duplicates_or_gaps(self) -> None:
        # 12 * 25 = 300 条命中，超过单页硬上限 200
        expected = self._create_large_hit_dataset(12, 25)

        # 1) Python 有序流式引擎：首/中页早停 total_matches_exact=False，末页扫尽为 True
        with patch.object(fs_read, "_find_rg", return_value=None):
            py_pages, py_collected = self._drain_content_pages(max_results=50)
        self.assertEqual(len(py_pages), 6)
        self.assertFalse(py_pages[0]["total_matches_exact"])
        self.assertTrue(py_pages[-1]["total_matches_exact"])
        self.assertEqual(py_collected, expected)
        self.assertEqual(len(set(py_collected)), len(expected))

        # 2) 默认引擎（若本机存在 rg 则覆盖 rg + 排序缓存；并测非整除页大小 37）
        fs_read.reset_search_cursor_cache()
        _, default_collected = self._drain_content_pages(max_results=37)
        self.assertEqual(default_collected, expected)
        self.assertEqual(len(set(default_collected)), len(expected))

        # 3) 超出 _SEARCH_COLLECT_CAP 时自动切换有序流式并锁定后续页引擎，不重不漏
        fs_read.reset_search_cursor_cache()
        with patch.object(fs_read, "_SEARCH_COLLECT_CAP", 40):
            cap_pages, cap_collected = self._drain_content_pages(max_results=35)
        self.assertEqual(cap_collected, expected)
        self.assertFalse(cap_pages[0]["total_matches_exact"])
        self.assertTrue(cap_pages[-1]["exhausted"])
        self.assertIsNone(cap_pages[-1]["next_cursor"])

    def test_cursor_pagination_files_only_count_char_budget_and_merged_windows(self) -> None:
        for idx in range(15):
            content = "\n".join(f"line {k} MULTI_MODE_HIT" for k in range(1, idx + 2)) + "\n"
            (self.tmp / f"f_{idx:02d}.py").write_text(content, encoding="utf-8")

        # files_only 翻页到底
        with patch.object(fs_read, "_find_rg", return_value=None):
            got_files: list[str] = []
            cur = None
            while True:
                r = fs_read.search_files(
                    self.tmp, "MULTI_MODE_HIT", output_mode="files_only", max_results=4, cursor=cur
                )
                self.assertTrue(r["ok"], r)
                self.assertEqual(r["page_matches"], len(r["files"]))
                got_files.extend(r["files"])
                if r["exhausted"]:
                    self.assertIsNone(r["next_cursor"])
                    break
                cur = r["next_cursor"]
        self.assertEqual(got_files, [f"f_{idx:02d}.py" for idx in range(15)])

        # count 翻页到底（按命中数降序、路径升序）
        with patch.object(fs_read, "_find_rg", return_value=None):
            got_counts: list[dict] = []
            cur = None
            while True:
                r = fs_read.search_files(
                    self.tmp, "MULTI_MODE_HIT", output_mode="count", max_results=4, cursor=cur
                )
                self.assertTrue(r["ok"], r)
                self.assertEqual(r["page_matches"], sum(x["count"] for x in r["counts"]))
                self.assertTrue(r["total_matches_exact"])
                got_counts.extend(r["counts"])
                if r["exhausted"]:
                    self.assertIsNone(r["next_cursor"])
                    break
                cur = r["next_cursor"]
        self.assertEqual(
            got_counts,
            [{"path": f"f_{idx:02d}.py", "count": idx + 1} for idx in reversed(range(15))],
        )

        # 小字符预算截断时按实际返回条数推进游标，不丢失被裁掉的命中
        with patch.object(fs_read, "_find_rg", return_value=None):
            budget_hits: list[tuple[str, int]] = []
            cur = None
            pages = 0
            while True:
                pages += 1
                r = fs_read.search_files(
                    self.tmp,
                    "MULTI_MODE_HIT",
                    subpath="f_09.py",
                    max_results=50,
                    max_total_chars=90,
                    cursor=cur,
                )
                self.assertTrue(r["ok"], r)
                budget_hits.extend((m["path"], m["line"]) for m in r["matches"])
                if r["exhausted"]:
                    self.assertIsNone(r["next_cursor"])
                    break
                cur = r["next_cursor"]
                self.assertLess(pages, 20)
        self.assertGreater(pages, 1)
        self.assertEqual(budget_hits, [("f_09.py", ln) for ln in range(1, 11)])

        # 上下文合并窗口翻页
        win_file = self.tmp / "windows.py"
        win_lines = []
        for idx in range(1, 41):
            win_lines.append(f"WIN_TOKEN_{idx}" if idx % 5 == 1 else f"filler_{idx}")
        win_file.write_text("\n".join(win_lines) + "\n", encoding="utf-8")
        got_win_starts: list[int] = []
        cur = None
        while True:
            r = fs_read.search_files(
                self.tmp,
                "WIN_TOKEN_",
                subpath="windows.py",
                context_lines=1,
                merge_windows=True,
                max_results=3,
                cursor=cur,
            )
            self.assertTrue(r["ok"], r)
            got_win_starts.extend(m["line"] for m in r["matches"])
            if r["exhausted"]:
                self.assertIsNone(r["next_cursor"])
                break
            cur = r["next_cursor"]
        self.assertEqual(got_win_starts, [1, 6, 11, 16, 21, 26, 31, 36])

        # queries 批量模式与 cursor 互斥
        bad_batch = fs_read.search_files(self.tmp, queries=[{"pattern": "MULTI_MODE_HIT"}], cursor="gwsc1:abc")
        self.assertFalse(bad_batch["ok"])
        self.assertEqual(bad_batch["error_code"], "INVALID_ARGS")

    def test_cursor_stale_mismatch_and_invalid_errors(self) -> None:
        self._create_large_hit_dataset(4, 10)

        # 1) index_daemon anchor_token 变化 -> CURSOR_STALE
        anchor_state = {"tok": 100}
        daemon = SimpleNamespace(get_anchor_token=lambda _root: anchor_state["tok"])
        with patch.object(fs_read, "_find_rg", return_value=None):
            p1 = fs_read.search_files(self.tmp, "PAGINATE_NEEDLE", max_results=10, index_daemon=daemon)
            self.assertTrue(p1["ok"])
            self.assertFalse(p1["exhausted"])
            cur = p1["next_cursor"]
            self.assertIsNotNone(cur)

            # 同代次续页成功
            p2 = fs_read.search_files(self.tmp, "PAGINATE_NEEDLE", max_results=10, index_daemon=daemon, cursor=cur)
            self.assertTrue(p2["ok"])
            self.assertEqual(p2["page_matches"], 10)

            # 代次变更 -> 明确 CURSOR_STALE，不返回错位页
            anchor_state["tok"] = 101
            stale = fs_read.search_files(self.tmp, "PAGINATE_NEEDLE", max_results=10, index_daemon=daemon, cursor=cur)
            self.assertFalse(stale["ok"])
            self.assertEqual(stale["error_code"], "CURSOR_STALE")
            self.assertIn("重新搜索", stale["error"])

        # 2) 无 index_daemon 时磁盘文件变更 -> CURSOR_STALE
        with patch.object(fs_read, "_find_rg", return_value=None):
            cold1 = fs_read.search_files(self.tmp, "PAGINATE_NEEDLE", max_results=10)
            self.assertTrue(cold1["ok"])
            cold_cur = cold1["next_cursor"]
            self.assertIsNotNone(cold_cur)

            # 修改其中一个文件的内容与大小
            target = self.tmp / "pkg_a" / "mod_00.py"
            target.write_text(target.read_text(encoding="utf-8") + "extra = 'PAGINATE_NEEDLE_NEW'\n", encoding="utf-8")

            cold_stale = fs_read.search_files(self.tmp, "PAGINATE_NEEDLE", max_results=10, cursor=cold_cur)
            self.assertFalse(cold_stale["ok"])
            self.assertEqual(cold_stale["error_code"], "CURSOR_STALE")

        # 3) 查询条件不匹配 -> CURSOR_MISMATCH；格式损坏 -> INVALID_CURSOR
        mismatch = fs_read.search_files(self.tmp, "OTHER_PATTERN", max_results=10, cursor=cold_cur)
        self.assertFalse(mismatch["ok"])
        self.assertEqual(mismatch["error_code"], "CURSOR_MISMATCH")

        invalid = fs_read.search_files(self.tmp, "PAGINATE_NEEDLE", max_results=10, cursor="bad-cursor")
        self.assertFalse(invalid["ok"])
        self.assertEqual(invalid["error_code"], "INVALID_CURSOR")


class TestReadFileSourceSecretRedaction(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ggw_w3_redact_"))
        fs_read.reset_hot_caches()
        fs_read.reset_large_file_index_cache()

    def tearDown(self) -> None:
        fs_read.reset_hot_caches()
        fs_read.reset_large_file_index_cache()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _sample_source_lines(self) -> list[str]:
        return [
            'password = "normal_demo_password_value"',
            'api_key = os.getenv("MY_API_KEY")',
            'secret = compute_user_secret(input_val)',
            'gh_token = "ghp_' + '1234567890abcdef1234567890"',
            'openai_key = "sk-' + 'proj1234567890abcdef"',
            'aws_id = "AKIA' + 'IOSFODNN7EXAMPLE"',
            'dsn = "https://admin:SuperSecret99@db.internal:5432/app"',
            'auth_hdr = "Authorization: Bearer tok_super_secret_123456"',
            'pem = """',
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            "MIIEpAIBAAKCAQEAtokenBodySecretLine1",
            "MIIEpAIBAAKCAQEAtokenBodySecretLine2",
            "-----END RSA PRIVATE KEY-----",
            '"""',
            'after_pem = "line_number_must_stay_15"',
        ]

    def test_read_file_and_read_files_redact_strong_secrets_preserving_line_numbers_and_hash(self) -> None:
        src = "\n".join(self._sample_source_lines()) + "\n"
        fp = self.tmp / "config_loader.py"
        fp.write_text(src, encoding="utf-8")
        expected_hash = hashlib.sha256(fp.read_bytes()).hexdigest()[:12]

        res = fs_read.read_file(self.tmp, "config_loader.py", start_line=1, end_line=20)
        self.assertTrue(res["ok"], res)
        content = res["content"]

        # 强特征密钥/私钥全部被脱敏，原文绝不出现
        for leaked in (
            "ghp_" + "1234567890abcdef1234567890",
            "sk-" + "proj1234567890abcdef",
            "AKIA" + "IOSFODNN7EXAMPLE",
            "SuperSecret99",
            "tok_super_secret_123456",
            "MIIEpAIBAAKCAQEAtokenBodySecretLine1",
            "MIIEpAIBAAKCAQEAtokenBodySecretLine2",
        ):
            self.assertNotIn(leaked, content)
        self.assertIn("[REDACTED]", content)
        self.assertIn("[REDACTED_PRIVATE_KEY]", content)

        # 正常变量赋值绝不误伤
        self.assertIn('1| password = "normal_demo_password_value"', content)
        self.assertIn('2| api_key = os.getenv("MY_API_KEY")', content)
        self.assertIn("3| secret = compute_user_secret(input_val)", content)

        # 多行 PEM 脱敏后，后续行号仍准确为第 15 行
        self.assertIn('15| after_pem = "line_number_must_stay_15"', content)

        # content_hash 严格基于磁盘原文（与脱敏无关），保障乐观锁稳定
        self.assertEqual(res["content_hash"], expected_hash)

        # 与 redact_source_secrets 输出一致
        expected_chunk = redact.redact_source_secrets(
            "\n".join(f"{i}| {ln}" for i, ln in enumerate(self._sample_source_lines(), 1))
        )
        self.assertEqual(content, expected_chunk)

        # read_files 批量正文同样走一致脱敏并保留磁盘 hash
        batch = fs_read.read_files(self.tmp, [{"path": "config_loader.py", "start_line": 1, "end_line": 20}])
        self.assertTrue(batch["ok"], batch)
        item = batch["files"][0]
        self.assertEqual(item["content"], expected_chunk)
        self.assertEqual(item["content_hash"], expected_hash)

    def test_char_offset_pagination_preserves_redaction_markers_and_reconstructs_exact_text(self) -> None:
        line = 'token = "ghp_' + '1234567890abcdef1234567890" # tail'
        fp = self.tmp / "short_secret.py"
        fp.write_text(line + "\n", encoding="utf-8")

        full = fs_read.read_file(self.tmp, "short_secret.py")
        self.assertTrue(full["ok"])
        expected_full = full["content"]
        self.assertIn("[REDACTED]", expected_full)

        # 用会落入 [REDACTED] 内部的步长分页续读，验证既不切穿标记也能完整拼回
        pieces: list[str] = []
        offset = 0
        for _ in range(20):
            page = fs_read.read_file(self.tmp, "short_secret.py", char_offset=offset, max_chars=16)
            self.assertTrue(page["ok"])
            chunk = page["content"]
            # 不能出现被切半截的脱敏标记
            self.assertFalse(chunk.endswith("[REDAC"))
            self.assertFalse(chunk.startswith("TED]"))
            pieces.append(chunk)
            if page["next_char_offset"] is None:
                break
            self.assertGreater(page["next_char_offset"], offset)
            offset = page["next_char_offset"]
        self.assertEqual("".join(pieces), expected_full)

    def test_streaming_read_path_also_redacts_strong_secrets_and_keeps_disk_hash(self) -> None:
        lines = [
            'password = "safe_var_value"',
            'gh = "ghp_' + 'stream1234567890abcdef"',
            "padding = '" + ("x" * 300) + "'",
        ]
        fp = self.tmp / "big_like.py"
        fp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        expected_hash = hashlib.sha256(fp.read_bytes()).hexdigest()[:12]

        with patch.object(fs_read, "_STREAM_READ_THRESHOLD_BYTES", 64):
            res = fs_read.read_file(self.tmp, "big_like.py", start_line=1, end_line=3)
        self.assertTrue(res["ok"], res)
        self.assertIn('1| password = "safe_var_value"', res["content"])
        self.assertIn('2| gh = "[REDACTED]"', res["content"])
        self.assertNotIn("ghp_" + "stream1234567890abcdef", res["content"])
        self.assertEqual(res["content_hash"], expected_hash)


class TestGatewayIgnoreRules(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ggw_w3_ignore_"))
        fs_read.reset_hot_caches()
        path_guard.reset_gatewayignore_cache()

    def tearDown(self) -> None:
        fs_read.reset_hot_caches()
        path_guard.reset_gatewayignore_cache()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _populate_workspace(self) -> None:
        (self.tmp / ".gatewayignore").write_text(
            "# 注释行应被忽略\n"
            "\n"
            "private_dir/\n"
            "*.secret\n"
            "/root_only.txt\n"
            "docs/internal/*.md\n"
            "**/generated/**\n",
            encoding="utf-8",
        )
        files = {
            "public.py": "TOKEN_FINDME public\n",
            "private_dir/hidden.py": "TOKEN_FINDME hidden_dir\n",
            "nested/private_dir/deep.py": "TOKEN_FINDME deep_dir\n",
            "leak.secret": "TOKEN_FINDME secret_ext\n",
            "sub/nested.secret": "TOKEN_FINDME nested_secret\n",
            "root_only.txt": "TOKEN_FINDME root_only\n",
            "sub/root_only.txt": "TOKEN_FINDME sub_root_only_allowed\n",
            "docs/internal/plan.md": "TOKEN_FINDME internal_doc\n",
            "docs/public/guide.md": "TOKEN_FINDME public_doc\n",
            "src/pkg/generated/auto.py": "TOKEN_FINDME generated_code\n",
        }
        for rel, body in files.items():
            p = self.tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")

    def test_gatewayignore_applies_to_list_search_read_and_outline(self) -> None:
        self._populate_workspace()

        # 1) list_files 目录列举排除所有命中规则的目录与文件
        listed = fs_read.list_files(self.tmp, max_depth=8)
        self.assertTrue(listed["ok"], listed)
        listed_paths = {e["path"] for e in listed["entries"]}
        for allowed in ("public.py", "sub/root_only.txt", "docs/public/guide.md"):
            self.assertIn(allowed, listed_paths)
        for blocked in (
            "private_dir",
            "private_dir/hidden.py",
            "nested/private_dir",
            "nested/private_dir/deep.py",
            "leak.secret",
            "sub/nested.secret",
            "root_only.txt",
            "docs/internal/plan.md",
            "src/pkg/generated/auto.py",
        ):
            self.assertNotIn(blocked, listed_paths)

        # 显式 subpath 指向被忽略目录被拦截
        sub_blocked = fs_read.list_files(self.tmp, subpath="private_dir")
        self.assertFalse(sub_blocked["ok"])
        self.assertEqual(sub_blocked["error_code"], "GATEWAY_IGNORED")

        # 2) search_files（Python 与默认引擎、content/files_only/count）均排除命中路径
        expected_hits = {"docs/public/guide.md", "public.py", "sub/root_only.txt"}
        with patch.object(fs_read, "_find_rg", return_value=None):
            for mode in ("content", "files_only", "count"):
                r = fs_read.search_files(self.tmp, "TOKEN_FINDME", output_mode=mode)
                self.assertTrue(r["ok"], r)
                if mode == "count":
                    got = {c["path"] for c in r["counts"]}
                elif mode == "files_only":
                    got = set(r["files"])
                else:
                    got = {m["path"] for m in r["matches"]}
                self.assertEqual(got, expected_hits, f"python mode={mode}")

        # 若系统有 rg，同样验证 rg 引擎严格遵守 .gatewayignore
        rg_res = fs_read.search_files(self.tmp, "TOKEN_FINDME", output_mode="files_only")
        self.assertTrue(rg_res["ok"], rg_res)
        self.assertEqual(set(rg_res["files"]), expected_hits)

        # 显式 subpath 搜索被忽略文件或目录返回 GATEWAY_IGNORED
        s_dir = fs_read.search_files(self.tmp, "TOKEN_FINDME", subpath="private_dir")
        self.assertFalse(s_dir["ok"])
        self.assertEqual(s_dir["error_code"], "GATEWAY_IGNORED")
        s_file = fs_read.search_files(self.tmp, "TOKEN_FINDME", subpath="leak.secret")
        self.assertFalse(s_file["ok"])
        self.assertEqual(s_file["error_code"], "GATEWAY_IGNORED")

        # 3) read_file / read_files / outline_file 拦截被忽略文件，放行未忽略文件
        for rel in ("private_dir/hidden.py", "leak.secret", "root_only.txt", "docs/internal/plan.md", "src/pkg/generated/auto.py"):
            rd = fs_read.read_file(self.tmp, rel)
            self.assertFalse(rd["ok"], f"read_file 应拦截 {rel}")
            self.assertIn(".gatewayignore", rd["error"])
            ol = fs_read.outline_file(self.tmp, rel)
            self.assertFalse(ol["ok"], f"outline_file 应拦截 {rel}")

        ok_rd = fs_read.read_file(self.tmp, "sub/root_only.txt")
        self.assertTrue(ok_rd["ok"], ok_rd)
        self.assertIn("sub_root_only_allowed", ok_rd["content"])

        batch = fs_read.read_files(
            self.tmp,
            [{"path": "public.py"}, {"path": "private_dir/hidden.py"}],
        )
        self.assertTrue(batch["ok"])
        self.assertTrue(batch["files"][0]["ok"])
        self.assertFalse(batch["files"][1]["ok"])
        self.assertIn(".gatewayignore", batch["files"][1]["error"])

    def test_gatewayignore_cannot_unblock_core_sensitive_files(self) -> None:
        # 即使 .gatewayignore 企图用否定规则放行敏感文件，核心红线绝不可绕过
        (self.tmp / ".gatewayignore").write_text(
            "!*\n!.env\n!credentials.json\n!id_rsa\n!*.pem\n",
            encoding="utf-8",
        )
        for name in (".env", "credentials.json", "id_rsa", "server.pem"):
            (self.tmp / name).write_text("CORE_REDLINE_MARKER=1\n", encoding="utf-8")
        (self.tmp / "normal.py").write_text("CORE_REDLINE_MARKER = 2\n", encoding="utf-8")

        for name in (".env", "credentials.json", "id_rsa", "server.pem"):
            rd = fs_read.read_file(self.tmp, name)
            self.assertFalse(rd["ok"], f"核心敏感文件 {name} 不可被 .gatewayignore 放行")

        listed = fs_read.list_files(self.tmp)
        listed_paths = {e["path"] for e in listed["entries"]}
        for name in (".env", "credentials.json", "id_rsa", "server.pem"):
            self.assertNotIn(name, listed_paths)
        self.assertIn("normal.py", listed_paths)

        with patch.object(fs_read, "_find_rg", return_value=None):
            searched = fs_read.search_files(self.tmp, "CORE_REDLINE_MARKER", output_mode="files_only")
        self.assertTrue(searched["ok"])
        self.assertEqual(searched["files"], ["normal.py"])

    def test_gatewayignore_mtime_cache_and_invalidation(self) -> None:
        ig = self.tmp / ".gatewayignore"
        ig.write_text("blocked_a.txt\n", encoding="utf-8")
        (self.tmp / "blocked_a.txt").write_text("A\n", encoding="utf-8")
        (self.tmp / "blocked_b.txt").write_text("B\n", encoding="utf-8")

        real_read_text = Path.read_text
        reads = 0

        def counting_read_text(p: Path, *args, **kwargs):
            nonlocal reads
            if p.name == ".gatewayignore":
                reads += 1
            return real_read_text(p, *args, **kwargs)

        with patch.object(Path, "read_text", autospec=True, side_effect=counting_read_text):
            self.assertTrue(path_guard.is_gateway_ignored(self.tmp, self.tmp / "blocked_a.txt"))
            self.assertFalse(path_guard.is_gateway_ignored(self.tmp, self.tmp / "blocked_b.txt"))
            # 命中 mtime 缓存，不应再次读取磁盘
            self.assertTrue(path_guard.is_gateway_ignored(self.tmp, self.tmp / "blocked_a.txt"))
            self.assertEqual(reads, 1)

            # 更新 .gatewayignore 并推进 mtime，缓存应自动失效重读
            ig.write_text("blocked_b.txt\n# updated rule\n", encoding="utf-8")
            st = ig.stat()
            os.utime(ig, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
            self.assertFalse(path_guard.is_gateway_ignored(self.tmp, self.tmp / "blocked_a.txt"))
            self.assertTrue(path_guard.is_gateway_ignored(self.tmp, self.tmp / "blocked_b.txt"))
            self.assertEqual(reads, 2)

            # 删除 .gatewayignore 后规则立即清空
            ig.unlink()
            self.assertFalse(path_guard.is_gateway_ignored(self.tmp, self.tmp / "blocked_b.txt"))
            self.assertEqual(reads, 2)

    def test_gatewayignore_overrides_unaware_index_daemon_in_list_files(self) -> None:
        (self.tmp / ".gatewayignore").write_text("secret_out/\n", encoding="utf-8")
        (self.tmp / "secret_out").mkdir()
        (self.tmp / "secret_out" / "dump.txt").write_text("x\n", encoding="utf-8")
        (self.tmp / "keep.py").write_text("y\n", encoding="utf-8")

        fake_daemon = SimpleNamespace(
            query_list_files=lambda *_a, **_kw: {
                "ok": True,
                "root": str(self.tmp),
                "count": 2,
                "truncated": False,
                "entries": [
                    {"path": "keep.py", "type": "file", "size": 2},
                    {"path": "secret_out/dump.txt", "type": "file", "size": 2},
                ],
            }
        )
        res = fs_read.list_files(self.tmp, index_daemon=fake_daemon)
        self.assertTrue(res["ok"])
        paths = [e["path"] for e in res["entries"]]
        self.assertIn("keep.py", paths)
        self.assertNotIn("secret_out/dump.txt", paths)
        self.assertNotIn("secret_out", paths)


if __name__ == "__main__":
    unittest.main()
