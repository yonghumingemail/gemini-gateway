"""Same-snapshot public contract checks, synthetic files and native receipts only."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import fs_git
import fs_read
import gw_core
import path_guard
from native_ops import invoke, OperatorError


class TestOperators(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)

    def test_native_exports_required(self):
        for name in ("read_file_fast", "trigram_search_v2", "is_reparse_point_v2"):
            self.assertTrue(callable(getattr(gw_core, name)), name)
        self.assertIs(invoke(gw_core.is_reparse_point_v2, bool, str(self.root)), False)
        self.assertFalse(path_guard._is_link_or_junction(self.root))
        self.assertFalse(path_guard._is_link_or_junction(self.root / "new-file"))

    def test_failed_and_malformed_are_not_unsupported(self):
        for reply in (None, {"kind": "result", "data": None}, {"kind": "unknown"},
                      {"kind": "failed", "code": "STOP"}, {"kind": "unsupported"}):
            with self.assertRaises(OperatorError):
                invoke(lambda reply=reply: reply, bytes)
        with self.assertRaisesRegex(OperatorError, "NATIVE_TIMEOUT"):
            invoke(lambda: (_ for _ in ()).throw(TimeoutError()), bytes)

    def test_bytes_decode_and_pagination_match(self):
        for codec in ("utf-8", "gb18030"):
            file = self.root / (codec + ".txt")
            file.write_bytes(("alpha\n" + "\u6c49\u5b57" * 1500).encode(codec))
            with patch.object(gw_core, "read_file_fast", wraps=gw_core.read_file_fast) as op:
                live = fs_read.read_file(self.root, file.name, char_offset=3)
                op.assert_called_once()
            with patch.object(fs_read, "_gw_core", None), patch.object(fs_read, "_hot_file_cache_get", return_value=None):
                ref = fs_read.read_file(self.root, file.name, char_offset=3)
            self.assertTrue(live["ok"])
            self.assertEqual(live, ref)

    def test_read_failure_and_change_are_terminal(self):
        p = self.root / "sample.txt"
        p.write_bytes(b"short")
        def drift(*args):
            p.write_bytes(b"new contents")
            return {"kind": "unsupported", "reason": "changed"}
        with patch.object(gw_core, "read_file_fast", side_effect=drift):
            self.assertEqual(fs_read.read_file(self.root, p.name)["error_code"], "READ_SNAPSHOT_CHANGED")
        with patch.object(gw_core, "read_file_fast", return_value={"kind":"failed", "code":"READ_IO"}):
            self.assertEqual(fs_read.read_file(self.root, p.name)["error_code"], "READ_IO")

    def test_search_no_ripgrep_and_no_failure_downgrade(self):
        (self.root / "a.txt").write_text("needle\n", encoding="utf8")
        self.addCleanup(gw_core.trigram_evict, str(self.root))
        gw_core.trigram_update(str(self.root), ["a.txt"])
        daemon = SimpleNamespace(get_ready_entries_ref=lambda _: {"a.txt": SimpleNamespace(kind="file")},
                                 get_anchor_token=lambda _: 123)
        def run():
            return fs_read._search_files_single(self.root, "needle", index_daemon=daemon)
        with patch.object(fs_read, "_find_rg", return_value=None), \
                patch.object(gw_core, "trigram_search_v2", wraps=gw_core.trigram_search_v2) as op:
            r = run()
            self.assertTrue(r["ok"], r)
            self.assertEqual(r["engine"], "trigram")
            self.assertEqual(r["matches"][0]["path"], "a.txt")
            op.assert_called_once()
        with patch.object(gw_core, "trigram_search_v2", return_value={"kind":"failed","code":"SCAN_IO"}), \
                patch.object(gw_core, "search_files_native") as other:
            self.assertEqual(run()["error_code"], "SCAN_IO")
            other.assert_not_called()

    def test_search_integer_counts_and_unicode_fields_match_reference(self):
        p = self.root / "sample.txt"
        self.addCleanup(gw_core.trigram_evict, str(self.root))
        p.write_text("example \u6d4b\u8bd5\U0001f600\nsecond example\n", encoding="utf8")
        gw_core.trigram_update(str(self.root), [p.name])
        daemon = SimpleNamespace(get_ready_entries_ref=lambda _: {p.name: SimpleNamespace(kind="file")},
                                 get_anchor_token=lambda _: 1)
        for mode in ("content", "count", "files_only"):
            with patch.object(fs_read, "_find_rg", return_value=None):
                accelerated = fs_read._search_files_single(self.root, "example", index_daemon=daemon, output_mode=mode)
                with patch.object(fs_read, "_gw_core", None):
                    ref = fs_read._search_files_single(self.root, "example", output_mode=mode)
            self.assertEqual(ref["engine"], "python")
            self.assertEqual(accelerated["engine"], "trigram")
            self.assertEqual(accelerated, {**ref, "engine": "trigram"})

    def test_search_drift_and_cancel_do_not_retry(self):
        import threading
        p = self.root / "sample.txt"
        p.write_text("sample", encoding="utf8")
        flag = threading.Event()
        daemon = SimpleNamespace(get_ready_entries_ref=lambda _: {p.name: SimpleNamespace(kind="file")},
                                 get_anchor_token=lambda _: 1)
        def stop(*args):
            flag.set()
            return {"kind": "unsupported", "reason": "short_query"}
        with patch.object(gw_core, "trigram_search_v2", side_effect=stop), \
                patch.object(gw_core, "search_files_native") as other:
            r = fs_read._search_files_single(self.root, "sample", cancel_event=flag, index_daemon=daemon)
            self.assertEqual(r["error_code"], "NATIVE_CANCELLED")
            other.assert_not_called()
        with patch.object(daemon, "get_anchor_token", side_effect=[1, 2]):
            r = fs_read._search_files_single(self.root, "sample", index_daemon=daemon)
            self.assertEqual(r["error_code"], "SEARCH_SNAPSHOT_CHANGED")

    def test_metadata_and_unsupported_read(self):
        p = self.root / "sample.txt"
        p.write_text("ordinary", encoding="utf8")
        for path in (p, self.root):
            with patch.object(path_guard, "_gw_core", None):
                expected = path_guard._is_link_or_junction(path)
            self.assertEqual(path_guard._is_link_or_junction(path), expected)
        with patch.object(gw_core, "read_file_fast", return_value={"kind":"unsupported", "reason":"fixture"}):
            self.assertEqual(fs_read.read_file(self.root, p.name)["content"], "1| ordinary")

    def test_git_public_contract(self):
        def git(*args):
            return subprocess.run(["git", *args], env=os.environ.copy(), cwd=self.root, check=True, capture_output=True,
                                  encoding="utf8", timeout=12).stdout
        git("init", "-q")
        git("config", "user.name", "Fixture")
        git("config", "user.email", "fixture@example.invalid")
        git("config", "core.autocrlf", "false")
        a, b = self.root / "alpha.txt", self.root / "beta.txt"
        a.write_bytes(b"one\n")
        b.write_bytes(b"two\n")
        git("add", ".")
        git("commit", "-qm", "before")
        b.write_bytes(b"staged change\n")
        git("add", "beta.txt")
        a.write_bytes(("\u6c49\u5b57\U0001f600\n" * 18000).encode("utf8"))
        reference = git("diff", "--", "alpha.txt")
        staged = git("diff", "--staged", "--", "beta.txt")
        self.assertGreater(len(reference), 65536)
        self.assertIn("staged change", staged)
        status = fs_git.git_diff(self.root)["status"]
        self.assertIn(a.name, status)
        self.assertIn(b.name, status)
        for scoped, include, expected in [
            ("", True, reference + staged), ("", False, reference),
            ("alpha.txt", True, reference), ("beta.txt", True, staged), ("beta.txt", False, ""),
        ]:
            for offset in (0, 65536, len(expected)):
                page = fs_git.git_diff(self.root, include_staged=include, rel_path=scoped, char_offset=offset)
                truncated = len(expected) > offset + 65536
                self.assertEqual(page, {"ok":True, "status":status, "diff":expected[offset:offset+65536],
                    "truncated":truncated, "total_chars":len(expected),
                    "next_char_offset":offset + 65536 if truncated else None})
