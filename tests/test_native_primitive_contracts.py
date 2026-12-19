"""Offline contract checks for the native operators; uses only synthetic files."""
from pathlib import Path
import tempfile
import unittest

import gw_core


class TestNativePrimitives(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "sample.txt"
        self.file.write_bytes("first\nsecond\n".encode())

    def assertKind(self, result, kind):
        self.assertEqual(result["kind"], kind)
        self.assertEqual(result["engine"], "rust_native")
        if kind == "result":
            self.assertIn("data", result)
            return result["data"]
        self.assertNotIn("data", result)
        if kind == "failed":
            self.assertTrue(result["code"] and result["message"])
        else:
            self.assertTrue(result["reason"])

    def test_relative_credentials_and_mixed_cookies(self):
        from redact import _redact_secrets_py
        for key in ("code", "code_verifier", "token", "password"):
            raw = f"/cb?{key}=sample_value"
            with self.subTest(key=key):
                native_strict = gw_core.redact_source_secrets(raw)
                self.assertEqual(native_strict, f"/cb?{key}=[REDACTED]")
                self.assertEqual(_redact_secrets_py(raw, strict_source_mode=True), native_strict)
        combo = "/cb?code=oauth_code_12345&state=ok&code_verifier=verif_987654321"
        self.assertEqual(
            _redact_secrets_py(combo, strict_source_mode=True),
            gw_core.redact_source_secrets(combo),
        )
        for header in ("Cookie", "Set-Cookie"):
            raw = f'{header}: first=foo; gw_auth=sample_value; sid="sample_value"; other=leaked'
            self.assertEqual(
                _redact_secrets_py(raw, strict_source_mode=True),
                gw_core.redact_source_secrets(raw),
            )
            for redact in (_redact_secrets_py, gw_core.redact_secrets, gw_core.redact_source_secrets):
                with self.subTest(header=header, redact=redact):
                    out = redact(raw)
                    self.assertIn("gw_auth=[REDACTED]", out)
                    self.assertNotIn("foo", out)
                    self.assertNotIn("sample_value", out)
                    self.assertNotIn("leaked", out)
                    self.assertEqual(redact(out), out)
        plain_cookie = "Cookie: theme=dark"
        self.assertEqual(
            _redact_secrets_py(plain_cookie, strict_source_mode=True),
            gw_core.redact_source_secrets(plain_cookie),
        )

    def test_obsolete_interfaces_removed(self):
        for symbol in ("is_reparse_point", "git_diff_fast", "git_diff_fast_v2", "trigram_search"):
            self.assertFalse(hasattr(gw_core, symbol))

    def test_file_bytes_are_not_encoded_or_clipped(self):
        raw = "\ufeff\u8bfb\u53d6\U0001f642\r\n".encode()
        self.file.write_bytes(raw)
        path = str(self.file)
        self.assertEqual(self.assertKind(gw_core.read_file_fast(path, len(raw)), "result"), raw)
        self.assertKind(gw_core.read_file_fast(path, len(raw) - 1), "unsupported")
        self.assertKind(gw_core.read_file_fast(str(self.root / "new.txt"), 10), "failed")

    def test_metadata_failure_is_not_false(self):
        regular = gw_core.is_reparse_point_v2(str(self.file))
        self.assertIs(self.assertKind(regular, "result"), False)
        self.assertKind(gw_core.is_reparse_point_v2(str(self.root / "new.txt")), "failed")

    def test_trigram_matches_with_ready_index(self):
        root = str(self.root)
        self.addCleanup(gw_core.trigram_evict, root)
        self.assertKind(gw_core.trigram_search_v2(root, "fi"), "unsupported")
        gw_core.trigram_update(root, [self.file.name])
        result = gw_core.trigram_search_v2(root, "second", candidate_rel_paths=[self.file.name])
        data = self.assertKind(result, "result")
        self.assertEqual(data["matches"][0]["line"], 2)
        self.assertEqual(data["matches"][0]["path"], self.file.name)

    def test_pruning_never_drops_matches(self):
        import random
        root = str(self.root)
        self.addCleanup(gw_core.trigram_evict, root)
        names = [self.file.name]
        # 超过 65536 个不同三元组，尾部标记在排序后会被截断。
        data = bytes(random.Random(4).choices(range(33, 123), k=180000))
        self.file.write_bytes(data + "\n~~~\nAA\nÉCOLE\n".encode())
        for pattern, regex in (("~~~", False), ("^A{1,3}$", True), ("école", False)):
            with self.subTest(pattern=pattern):
                result = gw_core.trigram_search_v2(root, pattern, is_regex=regex, candidate_rel_paths=names)
                if result["kind"] == "unsupported":
                    data = gw_core.search_files_native(root, pattern, is_regex=regex, candidate_rel_paths=names)
                else:
                    data = self.assertKind(result, "result")
                self.assertTrue(data["matches"])

    def test_policy_skips_are_distinct_from_read_errors(self):
        root = str(self.root)
        self.addCleanup(gw_core.trigram_evict, root)
        self.file.write_bytes(b"binary\x00")
        for engine in (gw_core.search_files_native, gw_core.trigram_search_v2):
            with self.subTest(engine=engine):
                result = engine(root, "needle", candidate_rel_paths=["absent.txt", self.file.name])
                data = result.get("data", result)
                self.assertTrue(data["incomplete"])
                self.assertEqual(data["read_errors"], 1)
                (self.root / "absent.txt").write_bytes(b"needle")
                result = engine(root, "needle", candidate_rel_paths=["absent.txt", self.file.name])
                data = result.get("data", result)
                self.assertFalse(data["incomplete"])
                self.assertEqual([m["path"] for m in data["matches"]], ["absent.txt"])
                (self.root / "absent.txt").unlink()

    def test_search_files_native_single_file_subpath_with_candidates(self):
        sub = self.root / "pkg"
        sub.mkdir()
        (sub / "target.txt").write_bytes(b"single_subpath_needle\n")
        (sub / "other.txt").write_bytes(b"single_subpath_needle\n")
        root = str(self.root)
        self.addCleanup(gw_core.trigram_evict, root)
        candidates = ["pkg\\target.txt", "./pkg/other.txt"]
        for glob in (None, "*.txt", "pkg/*.txt"):
            with self.subTest(glob=glob):
                res_native = gw_core.search_files_native(
                    root,
                    "single_subpath_needle",
                    subpath="pkg/target.txt",
                    glob=glob,
                    candidate_rel_paths=candidates,
                )
                res_tri = gw_core.trigram_search_v2(
                    root,
                    "single_subpath_needle",
                    subpath="pkg/target.txt",
                    glob=glob,
                    candidate_rel_paths=candidates,
                )
                tri_data = self.assertKind(res_tri, "result")
                self.assertEqual([m["path"] for m in res_native["matches"]], ["pkg/target.txt"])
                self.assertEqual([m["path"] for m in tri_data["matches"]], ["pkg/target.txt"])
