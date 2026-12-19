# === FILE: tests/test_hardening_redact_and_path.py ===
"""脱敏（redact.py）与路径守卫（path_guard.py）加固回归测试（纯 Python 路径）。"""
from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import path_guard
import redact
from path_guard import PathEscapeError


class TestRedactHardening(unittest.TestCase):
    """覆盖 M3-P1-01 / M3-P1-02 / M5-P1-03 / M3-P2-04 / M6-P1-7 纯 Python 侧逻辑。"""

    def test_capped_extends_to_newline_within_2048(self) -> None:
        # cap + margin 恰好落在敏感 token 中间，但 2048 字符内存在换行符 -> 延伸至换行后再脱敏
        secret = "ghp_" + "1234567890abcdef1234567890"
        text = "prefix " + secret + " tail\n" + ("X" * 300)
        with mock.patch.object(redact, "_gw_core", None):
            out, truncated = redact.normalize_and_redact_capped(text, max_chars=20, margin=5)
        self.assertTrue(truncated)
        self.assertLessEqual(len(out), 20)
        self.assertNotIn("ghp_123456", out)
        self.assertEqual(out, "prefix [REDACTED] ta")

    def test_capped_strips_incomplete_trailing_token_when_no_newline(self) -> None:
        # 2048 字符内无换行符，且 cap + margin 截断在长 token 中间 -> 剥离末尾空白后不完整 token
        text = "ok " + ("secret_chunk_" * 300)
        with mock.patch.object(redact, "_gw_core", None):
            out, truncated = redact.normalize_and_redact_capped(text, max_chars=12, margin=8)
        self.assertTrue(truncated)
        self.assertLessEqual(len(out), 12)
        self.assertEqual(out, "ok ")

    def test_inline_secret_no_redos(self) -> None:
        # 构造极端长前缀无匹配字符串，确保线性耗时（无灾难性回溯）
        payload = "x=" + ("a" * 8000) + "_password_not_matching "
        t0 = time.perf_counter()
        out = redact._redact_secrets_py(payload)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.25, f"疑似 ReDoS，耗时 {elapsed:.3f}s")
        self.assertEqual(out, payload)

    def test_ascii_token_boundaries_with_cjk(self) -> None:
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature_part_1234"
        s = f"中文{'ghp_' + '1234567890abcdef1234567890'}说明 以及{jwt}结束"
        out = redact._redact_secrets_py(s)
        self.assertEqual(out, "中文[REDACTED]说明 以及[REDACTED]结束")
        self.assertEqual(redact._redact_secrets_py(out), out)

    def test_url_empty_username_and_query_params(self) -> None:
        cases = [
            ("redis://:SuperSecretPass99@127.0.0.1:6379/0", "redis://[REDACTED]@127.0.0.1:6379/0"),
            (
                "https://example.com/cb?code=oauth_code_12345&state=ok&code_verifier=verif_987654321",
                "https://example.com/cb?code=[REDACTED]&state=ok&code_verifier=[REDACTED]",
            ),
            (
                "https://example.com/api?token=tok_secret_999&password=my_pass_123#frag",
                "https://example.com/api?token=[REDACTED]&password=[REDACTED]#frag",
            ),
        ]
        for raw, expected in cases:
            out = redact._redact_secrets_py(raw)
            self.assertEqual(out, expected)
            self.assertNotIn("[REDACTED]]", out)
            self.assertEqual(redact._redact_secrets_py(out), out)

    def test_line_anchored_unquoted_headers_and_preserve_rules(self) -> None:
        cases = [
            ("Cookie: session_id=abc123456; theme=dark", "Cookie: [REDACTED]"),
            ("Set-Cookie: sid=secret_sid_value_123; HttpOnly", "Set-Cookie: [REDACTED]"),
            ("Authorization: custom_opaque_cred_99", "Authorization: [REDACTED]"),
            ("Proxy-Authorization: custom_proxy_cred_99", "Proxy-Authorization: [REDACTED]"),
            # 既有精细规则保持不变
            ("Authorization: Bearer abcdef1234567890_xyz", "Authorization: Bearer [REDACTED]"),
            ("Authorization: Basic dXNlcjpwYXNzMTIzNDU=", "Authorization: Basic [REDACTED]"),
            ("Authorization: Token tok_custom_8899", "Authorization: Token [REDACTED]"),
            (
                "Cookie: theme=dark; gw_auth=session_token_987654; path=/",
                "Cookie: [REDACTED]; gw_auth=[REDACTED]; [REDACTED]",
            ),
            (
                "Cookie: theme=dark; gw_gpt_auth=session_token_987654; path=/",
                "Cookie: [REDACTED]; gw_gpt_auth=[REDACTED]; [REDACTED]",
            ),
            (
                "gw_admin_session=admin_sess_987654",
                "gw_admin_session=[REDACTED]",
            ),
            (
                "GW_ADMIN_SESSION = AbCdEf123456",
                "GW_ADMIN_SESSION = [REDACTED]",
            ),
            (
                "Cookie: theme=dark; gw_admin_session=admin_sess_987654; path=/",
                "Cookie: [REDACTED]; gw_admin_session=[REDACTED]; [REDACTED]",
            ),
            (
                "Cookie: gw_auth=oauth_tok_1234; gw_admin_session=admin_sess_987654; theme=dark",
                "Cookie: gw_auth=[REDACTED]; gw_admin_session=[REDACTED]; [REDACTED]",
            ),
            (
                "Set-Cookie: gw_admin_session=admin_sess_987654; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=900",
                "Set-Cookie: gw_admin_session=[REDACTED]; [REDACTED]; [REDACTED]; [REDACTED]; [REDACTED]",
            ),
        ]
        for raw, expected in cases:
            out = redact._redact_secrets_py(raw)
            self.assertEqual(out, expected, f"raw={raw!r}")
            self.assertEqual(redact._redact_secrets_py(out), out, f"not idempotent: {out!r}")

    def test_unclosed_pem_fast_path(self) -> None:
        raw = "header\n-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA_UNCLOSED_BODY_SECRET\nLINE2"
        out = redact._redact_secrets_py(raw)
        self.assertEqual(out, "header\n[REDACTED_PRIVATE_KEY]")
        self.assertNotIn("UNCLOSED_BODY_SECRET", out)
        self.assertEqual(redact._redact_secrets_py(out), out)

    def test_redact_object_cycle_depth_and_sensitive_keys(self) -> None:
        # 1) 环保护
        cyclic: dict[str, object] = {"password": "p1", "ok": "hello"}
        cyclic["self"] = cyclic
        with mock.patch.object(redact, "_gw_core", None):
            res = redact.redact_object(cyclic)
        assert isinstance(res, dict)
        self.assertEqual(res["password"], "[REDACTED]")
        self.assertEqual(res["ok"], "hello")
        self.assertEqual(res["self"], "[REDACTED_CYCLE]")

        # 2) 深嵌套完整脱敏（显式栈迭代，40+ 层不截断、不出现 [REDACTED_MAX_DEPTH]）
        deep: object = {"secret": "deep_leaf_secret", "ok": "leaf"}
        for _ in range(45):
            deep = [deep]
        with mock.patch.object(redact, "_gw_core", None):
            deep_res = redact.redact_object(deep)
        cur: object = deep_res
        for _ in range(45):
            self.assertNotEqual(cur, "[REDACTED_MAX_DEPTH]")
            self.assertIsInstance(cur, list)
            assert isinstance(cur, list)
            cur = cur[0]
        self.assertEqual(cur, {"secret": "[REDACTED]", "ok": "leaf"})

        # 3) 共享 DAG 非环对象正常脱敏 + 新增敏感键覆盖
        shared = {"secret": "s_val", "token": "t_val", "private_key": "pk_val", "cookie": "sid=abc123"}
        payload = {
            "a": shared,
            "b": shared,
            "gw_cookie": {"cookie": "Cookie: gw_auth=abcdef1234567890; Path=/"},
            "primary_key": "id_col",
        }
        with mock.patch.object(redact, "_gw_core", None):
            out = redact.redact_object(payload)
        assert isinstance(out, dict)
        self.assertEqual(out["a"], {"secret": "[REDACTED]", "token": "[REDACTED]", "private_key": "[REDACTED]", "cookie": "[REDACTED]"})
        self.assertEqual(out["b"], out["a"])
        self.assertIn("gw_auth=[REDACTED]", out["gw_cookie"]["cookie"])
        self.assertEqual(out["primary_key"], "id_col")

    def test_gw_admin_session_strict_mode_and_object_redaction(self) -> None:
        cases = [
            ("gw_admin_session=admin_sess_987654", "gw_admin_session=[REDACTED]"),
            ("GW_ADMIN_SESSION = AbCdEf123456", "GW_ADMIN_SESSION = [REDACTED]"),
            (
                "Cookie: theme=dark; gw_admin_session=admin_sess_987654; path=/",
                "Cookie: [REDACTED]; gw_admin_session=[REDACTED]; [REDACTED]",
            ),
            (
                "Cookie: gw_auth=oauth_tok_1234; gw_admin_session=admin_sess_987654; theme=dark",
                "Cookie: gw_auth=[REDACTED]; gw_admin_session=[REDACTED]; [REDACTED]",
            ),
            (
                "Set-Cookie: gw_admin_session=admin_sess_987654; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=900",
                "Set-Cookie: gw_admin_session=[REDACTED]; [REDACTED]; [REDACTED]; [REDACTED]; [REDACTED]",
            ),
        ]
        with mock.patch.object(redact, "_gw_core", None):
            for raw, expected in cases:
                strict_out = redact.redact_source_secrets(raw)
                self.assertEqual(strict_out, expected, f"strict raw={raw!r}")
                self.assertEqual(redact.redact_source_secrets(strict_out), strict_out)
                self.assertNotIn("admin_sess_987654", strict_out)
                self.assertNotIn("AbCdEf123456", strict_out)
                self.assertNotIn("oauth_tok_1234", strict_out)

            # 合法源码中的常量声明不得被误伤
            code_line = '    COOKIE = "gw_admin_session"\n'
            self.assertEqual(redact.redact_source_secrets(code_line), code_line)

            # 跨 cap 边界脱敏不得泄露管理台会话明文
            capped_out, truncated = redact.normalize_and_redact_capped(
                "hdr; gw_admin_session=admin_sess_secret_val; end", max_chars=26, margin=64
            )
            self.assertTrue(truncated)
            self.assertLessEqual(len(capped_out), 26)
            self.assertNotIn("admin_sess_secret", capped_out)

            # 精确键与子串键均识别 gw_admin_session
            self.assertTrue(redact.is_sensitive_key("gw_admin_session"))
            self.assertTrue(redact.is_sensitive_key("GW_ADMIN_SESSION", match_substrings=True))
            self.assertTrue(redact.is_sensitive_key("x_gw_admin_session", match_substrings=True))
            obj_out = redact.redact_object(
                {
                    "gw_admin_session": "admin_sess_987654",
                    "admin_cookie": {"cookie": "Cookie: gw_admin_session=admin_sess_987654; Path=/admin"},
                    "admin_set_cookie": {
                        "Set-Cookie": "gw_admin_session=admin_sess_987654; HttpOnly; SameSite=Strict; Path=/admin"
                    },
                }
            )
        assert isinstance(obj_out, dict)
        self.assertEqual(obj_out["gw_admin_session"], "[REDACTED]")
        self.assertEqual(obj_out["admin_cookie"]["cookie"], "Cookie: gw_admin_session=[REDACTED]; Path=[REDACTED]")
        self.assertEqual(obj_out["admin_set_cookie"]["Set-Cookie"], "[REDACTED]")


class TestPathGuardHardening(unittest.TestCase):
    """覆盖 M3-P2-02 / M3-P2-03 路径守卫加固。"""

    def test_null_byte_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(PathEscapeError):
                path_guard.resolve_safe_path(root, "foo\x00bar.py")
            with self.assertRaises(PathEscapeError):
                path_guard.resolve_writable_path(root, "foo\x00bar.py")

    def test_windows_reserved_device_names_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            if os.name == "nt":
                for bad in ("CON", "prn", "AUX.txt", "nul.json", "sub/COM1.log", "COM9", "LPT1", "lpt9.py"):
                    with self.assertRaises(PathEscapeError, msg=f"resolve_safe_path 应拦截 {bad}"):
                        path_guard.resolve_safe_path(root, bad)
                    with self.assertRaises(PathEscapeError, msg=f"resolve_writable_path 应拦截 {bad}"):
                        path_guard.resolve_writable_path(root, bad)
            # 合法前缀相似文件名应放行
            for ok in ("console.py", "null.txt", "com10.txt", "config.py"):
                resolved = path_guard.resolve_writable_path(root, ok)
                self.assertEqual(resolved.name, ok)

    def test_resolve_writable_path_rejects_root_itself(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for root_alias in (".", "./", "./.", ".\\."):
                with self.assertRaises(PathEscapeError, msg=f"应拒绝写入根目录本身: {root_alias!r}"):
                    path_guard.resolve_writable_path(root, root_alias)

    def test_expanded_sensitive_blacklist(self) -> None:
        blocked = [
            Path("/repo/.git/modules/sub/config"),
            Path("/repo/.git/modules/a/modules/b/config"),
            Path("/" + "home/u/.ssh/id_ecdsa"),
            Path("/" + "home/u/.ssh/id_dsa"),
            Path("/" + "home/u/.ssh/id_ed25519_sk"),
            Path("/" + "home/u/keys/deploy.ppk"),
            Path("/" + "home/u/certs/truststore.jks"),
            Path("/" + "home/u/.aws/credentials"),
            Path("/" + "home/u/.kube/config"),
            Path("/" + "home/u/.docker/config.json"),
        ]
        for p in blocked:
            self.assertTrue(path_guard.is_sensitive_walk_path(p), f"应拦截敏感路径: {p}")

        allowed = [
            Path("/" + "home/u/.ssh/id_ecdsa.pub"),
            Path("/" + "home/u/.ssh/id_dsa.pub"),
            Path("/" + "home/u/.ssh/id_ed25519_sk.pub"),
            Path("/repo/.env.example"),
            Path("/repo/config.json"),
        ]
        for p in allowed:
            self.assertFalse(path_guard.is_sensitive_walk_path(p), f"不应误拦: {p}")


if __name__ == "__main__":
    unittest.main()
