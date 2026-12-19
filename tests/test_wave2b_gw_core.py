# === FILE: tests/test_wave2b_gw_core.py ===
"""Wave 2B-1 综合验收测试：统一 Rust 原生核心 gw_core + Python 适配层接入。"""
from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_GATEWAY_DIR = Path(__file__).resolve().parent.parent
if str(_GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(_GATEWAY_DIR))

import fs_common
import gw_core
import path_guard
import redact
from path_guard import PathEscapeError
from v3_index.daemon import IndexDaemon
from v3_index.file_index import IndexState, ProjectFileIndex
from v3_index.git_engine import (
    _trim_sections_to_budget,
    get_git_status_fast,
    invalidate_git_cache,
)
from v3_index.symbol_index import SymbolIndex


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        env=os.environ.copy(),
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


class TestWave2BGwCore(unittest.TestCase):
    """覆盖 gw_core 原生扩展与 Python 适配层的全部 Wave 2B-1 核心能力。"""

    def test_01_import_and_gil_release_concurrency(self) -> None:
        """① gw_core 可直接导入，且多线程并发执行重计算时正确释放 GIL、零死锁零竞态。"""
        self.assertTrue(hasattr(gw_core, "__version__"))
        big_py = ("\n".join(f"def fn_{i}(x):\n    return x + {i}\n" for i in range(400))).encode("utf-8")
        big_text = ("Authorization: Bearer secret_token_value_123456\n" * 600)

        py_ticks = 0
        stop_flag = threading.Event()

        def _ticker() -> None:
            nonlocal py_ticks
            while not stop_flag.is_set():
                py_ticks += 1

        t = threading.Thread(target=_ticker, daemon=True)
        t.start()
        try:
            def _worker(idx: int) -> tuple[int, int]:
                res = gw_core.extract_symbols(big_py, ".py", f"mod_{idx}.py")
                assert res is not None
                syms, total_lines = res
                red = gw_core.redact_secrets(big_text)
                assert "secret_token_value_123456" not in red
                return len(syms), total_lines

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                futs = [pool.submit(_worker, i) for i in range(12)]
                results = [f.result(timeout=15) for f in futs]
        finally:
            stop_flag.set()
            t.join(timeout=2.0)

        expected_lines = len(big_py.decode("utf-8").splitlines())
        self.assertEqual(len(results), 12)
        for sym_cnt, total_lines in results:
            self.assertEqual(sym_cnt, 400)
            self.assertEqual(total_lines, expected_lines)
        self.assertGreater(py_ticks, 0)

    def test_02_treesitter_multilang_symbols_and_python_method_kind(self) -> None:
        """② tree-sitter 多语言符号提取：Python method kind、TS/JS/C#/Rust/Go 与 total_lines。"""
        py_src = (
            "class Service:\n"
            "    def run(self, x):\n"
            "        return x\n\n"
            "    async def fetch(self):\n"
            "        return 1\n\n"
            "def top_helper():\n"
            "    return 0\n"
        ).encode("utf-8")
        py_res = gw_core.extract_symbols(py_src, ".py", "svc.py")
        self.assertIsNotNone(py_res)
        py_syms, py_lines = py_res
        self.assertEqual(py_lines, 9)
        by_qname = {s["qualified_name"]: s for s in py_syms}
        self.assertEqual(by_qname["Service"]["kind"], "class")
        # 已拍板决策：Python 类内方法 kind 零转换直出 "method"
        self.assertEqual(by_qname["Service.run"]["kind"], "method")
        self.assertEqual(by_qname["Service.fetch"]["kind"], "method")
        self.assertEqual(by_qname["top_helper"]["kind"], "func")

        ts_src = (
            "export interface User { id: string; }\n"
            "export class AuthClient {\n"
            "  login(u: string): boolean { return true; }\n"
            "}\n"
            "export function boot(): void {}\n"
        ).encode("utf-8")
        ts_syms, ts_lines = gw_core.extract_symbols(ts_src, ".ts", "auth.ts")
        self.assertEqual(ts_lines, 5)
        ts_map = {s["qualified_name"]: s["kind"] for s in ts_syms}
        self.assertEqual(ts_map["User"], "interface")
        self.assertEqual(ts_map["AuthClient"], "class")
        self.assertEqual(ts_map["AuthClient.login"], "method")
        self.assertEqual(ts_map["boot"], "func")

        js_src = b"class Box {\n  open() { return 1; }\n}\nfunction ping() { return 2; }\n"
        js_syms, js_lines = gw_core.extract_symbols(js_src, ".js", "box.js")
        self.assertEqual(js_lines, 4)
        self.assertIn(("Box.open", "method"), {(s["qualified_name"], s["kind"]) for s in js_syms})
        self.assertIn(("ping", "func"), {(s["qualified_name"], s["kind"]) for s in js_syms})

        cs_src = (
            "public partial class Player {\n"
            "    public void Attack(int dmg) {}\n"
            "    public void Attack(int dmg, float crit) {}\n"
            "}\n"
        ).encode("utf-8")
        cs_syms, cs_lines = gw_core.extract_symbols(cs_src, ".cs", "Player.cs")
        self.assertEqual(cs_lines, 4)
        attacks = [s for s in cs_syms if s["qualified_name"] == "Player.Attack"]
        self.assertEqual(len(attacks), 2)

        rs_src = (
            "pub struct Engine;\n"
            "impl Engine {\n"
            "    pub fn start(&self) {}\n"
            "}\n"
            "pub fn helper() {}\n"
        ).encode("utf-8")
        rs_syms, rs_lines = gw_core.extract_symbols(rs_src, ".rs", "engine.rs")
        self.assertEqual(rs_lines, 5)
        rs_map = {s["qualified_name"]: s["kind"] for s in rs_syms}
        self.assertEqual(rs_map["Engine"], "struct")
        self.assertEqual(rs_map["Engine::start"], "method")
        self.assertEqual(rs_map["helper"], "func")

        # 验证 SymbolIndex 缓存补存 total_lines 并默认命中原生 tree_sitter
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "svc.py").write_bytes(py_src)
            idx = SymbolIndex()
            with mock.patch.dict(os.environ, {"GW_ENABLE_TREESITTER": "1"}):
                recs, engine, total_lines = idx.get_file_symbols_with_meta(root, "svc.py")
                self.assertEqual(engine, "tree_sitter")
                self.assertEqual(total_lines, 9)
                self.assertEqual(
                    {r.qualified_name: r.kind for r in recs}["Service.run"],
                    "method",
                )
                # 第二次命中缓存仍返回一致的 total_lines
                recs2, engine2, total_lines2 = idx.get_file_symbols_with_meta(root, "svc.py")
                self.assertEqual(engine2, "tree_sitter")
                self.assertEqual(total_lines2, 9)
                self.assertEqual(len(recs2), len(recs))
                self.assertEqual(idx.stats()["hits"], 1)

    def test_04_file_index_scan_tree_snapshot_and_cloud_placeholder(self) -> None:
        """④ scan_tree 无状态扫描、ProjectFileIndex 快照持久化与云占位符跳过。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.py").write_text("a = 1\n", encoding="utf-8")

            # 1) 无状态 scan_tree 并行扫描
            entries, truncated = gw_core.scan_tree(str(root), max_depth=8, max_entries=1000)
            self.assertFalse(truncated)
            paths = [row[0] for row in entries]
            self.assertIn("a.py", paths)

            # 2) ProjectFileIndex 预热与 RYOW 写序号递增
            pidx = ProjectFileIndex(root, enable_watcher=False)
            self.assertTrue(pidx.warm_sync())
            pidx.notify_local_write(["a.py"])
            self.assertGreaterEqual(pidx.write_seq, 2)
            self.assertEqual(pidx.state, IndexState.READY)

            # 3) 云占位符检测：普通本地文件为 False；模拟 Win32 OFFLINE 位时跳过
            self.assertFalse(path_guard.is_cloud_placeholder(root / "a.py"))
            with mock.patch("v3_index.file_index.is_cloud_placeholder", return_value=True):
                self.assertIsNone(pidx._inspect_path("a.py"))

            # 4) IndexDaemon 异步安全 evict_idle
            daemon = IndexDaemon(idle_ttl_s=0.0, enable_watcher=False, cold_start_wait_s=2.0)
            res = daemon.query_list_files(root)
            self.assertIsNotNone(res)
            evicted = daemon.evict_idle()
            self.assertEqual(len(evicted), 1)
            self.assertEqual(daemon.get_index(root).state, IndexState.EVICTED)

    def test_05_redact_equivalence_and_safe_capped_boundary(self) -> None:
        """⑤ redact_secrets 与 Python 正则等价性 + normalize_and_redact_capped 不切穿 PEM/凭据。"""
        samples = [
            "plain safe text without secrets",
            "Authorization: Bearer abcdef1234567890_xyz",
            "Authorization: Basic dXNlcjpwYXNzMTIzNDU=",
            "Basic configuration guide",
            "token ghp_" + "1234567890abcdef1234567890 and AKIA" + "1234567890ABCDEF",
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature_part_1234",
            "https://alice:supersecret@example.com/repo.git",
            'API_KEY="my_double_quoted_secret"\n',
            "API_KEY='my_single_quoted_secret'\n",
            "API_KEY=secret123",
            "export DB_PASSWORD=plain_unquoted_secret\n",
            '{"accessToken": "tok_json_secret_999", "client_secret": \'cs_single_888\'}',
            "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
            "orphan -----END PRIVATE KEY----- marker",
            "google oauth ya29.a0AfB_byC1234567890_secret_val end",
            "tailscale key tskey-auth-k1234567890-abcdef end",
            "Cookie: theme=dark; gw_auth=session_token_987654; path=/",
            "GW_AUTH = AbCdEf123456",
            "Cookie: theme=dark; gw_gpt_auth=session_token_987654; path=/",
            "GW_GPT_AUTH = AbCdEf123456",
            "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\nSECRET_PGP_BODY\n-----END PGP PRIVATE KEY BLOCK-----",
            'DB_PASSWORD="my \'secret\' pass"\n',
            "API_KEY='my \"secret\" key'\n",
            '{"password": "my secret pass", "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "login_password": "login_sec_99"}',
            "x-api-key: raw_header_secret_1234",
            "api-key: k_val_987654",
            "Proxy-Authorization: custom_proxy_cred_99",
            "Authorization: Token tok_custom_8899",
            "Set-Cookie: sid=secret_sid_value_123; HttpOnly",
            "tokens hf_1234567890abcdef npm_1234567890abcdef pypi-AgEIcHlwaS5vcmc123456 sk_live_1234567890abcdef rk_live_1234567890abcdef",
            # W1-1 红线：全角空格 \u3000 与 NBSP \u00a0 必须作为 inline_val_uq 与 url_creds_re 的空白分隔，不吞中文注释
            "x-api-key: sec123456\u3000中文注释正文保留",
            "cfg api_key=sec123456\u00a0中文注释正文保留",
            "https://alice\u3000说明:pass123@example.com/repo",
            "https://alice:pass\u00a0中文@example.com/repo",
            "https://alice:supersecret@example.com/repo\u3000中文注释",
        ]
        for s in samples:
            py_out = redact._redact_secrets_py(s)
            rs_out = gw_core.redact_secrets(s)
            self.assertEqual(rs_out, py_out, f"脱敏结果不一致: {s!r}")
            self.assertEqual(redact.redact_secrets(s), py_out)
            # 幂等性校验：无引号凭据不得被二次破坏为 [REDACTED]]
            self.assertNotIn("[REDACTED]]", py_out, f"出现损坏标记: {s!r} -> {py_out!r}")
            self.assertEqual(redact._redact_secrets_py(py_out), py_out, f"Python 脱敏不幂等: {s!r}")
            self.assertEqual(gw_core.redact_secrets(rs_out), rs_out, f"Rust 脱敏不幂等: {s!r}")
        self.assertEqual(redact._redact_secrets_py("API_KEY=secret123"), "API_KEY=[REDACTED]")
        self.assertEqual(gw_core.redact_secrets("API_KEY=secret123"), "API_KEY=[REDACTED]")

        # 跨边界未闭合 PEM 私钥必须被封闭，绝不泄露明文体
        prefix = "A" * 60 + "\n"
        pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nSUPER_SECRET_KEY_BODY_LINE_1234567890\n"
        out, truncated = redact.normalize_and_redact_capped(prefix + pem, max_chars=90, margin=512)
        self.assertTrue(truncated)
        self.assertNotIn("SUPER_SECRET_KEY_BODY", out)
        self.assertLessEqual(len(out), 90)

        # 截断点恰好落在 [REDACTED] 中间时向前收口，不输出半截 "[REDAC"
        tok_text = "prefix_" + "ghp_" + "1234567890abcdef123456" + "_suffix_tail"
        out2, trunc2 = redact.normalize_and_redact_capped(tok_text, max_chars=12, margin=64)
        self.assertTrue(trunc2)
        self.assertNotIn("ghp_1234567890", out2)
        self.assertFalse(out2.endswith("[REDA"))
        self.assertLessEqual(len(out2), 12)

        # W1-4 / W3-4 规则跨 cap 边界：Rust 与纯 Python 100% 等价且 len(out) <= cap
        capped_cases = [
            ("pfx " + "ya29.a0AfB_byC1234567890_secret" + " tail", 10),
            ("pfx " + "tskey-auth-k1234567890-abcdef" + " tail", 10),
            ("hdr; gw_auth=secret_cookie_val; end", 18),
            ("hdr; gw_gpt_auth=secret_cookie_val; end", 22),
            ("gw_auth=abcd", 14),  # len(text) <= cap 但脱敏后变长触发标记保护截断
        ]
        for sample, cap in capped_cases:
            rs_res = redact.normalize_and_redact_capped(sample, max_chars=cap, margin=64)
            with mock.patch.object(redact, "_gw_core", None):
                py_res = redact.normalize_and_redact_capped(sample, max_chars=cap, margin=64)
            self.assertEqual(rs_res, py_res, f"capped 脱敏不一致: {sample!r}, cap={cap}")
            self.assertLessEqual(len(rs_res[0]), cap)
            self.assertNotIn("secret", rs_res[0].lower())
            self.assertNotIn("ya29.", rs_res[0])
            self.assertNotIn("tskey-", rs_res[0])

    def test_05b_sensitive_filenames_sync_with_path_guard(self) -> None:
        """⑤b path_guard 敏感文件与网关根保护 + .pub 公钥放行校验。"""
        gw_root = path_guard._GATEWAY_ROOT
        for protected_rel in (
            "config.local.json",
            "projects.json",
            "native-host/com.gemini_gateway.host.json", "native-host/com.example.gemini_gateway.json",
        ):
            target = gw_root / protected_rel
            self.assertTrue(path_guard.is_sensitive_walk_path(target), f"path_guard 漏拦截 {protected_rel}")
        for pub_name in ("id_rsa.pub", "id_ed25519.pub", ".ssh/id_ed25519.pub"):
            self.assertFalse(path_guard.is_sensitive_walk_path(Path(pub_name)), f"path_guard 误拦 {pub_name}")
        for priv_name in ("id_rsa", "id_ed25519", "server.pem", "server.key"):
            self.assertTrue(path_guard.is_sensitive_walk_path(Path(priv_name)), f"path_guard 漏拦 {priv_name}")

    def test_06_symbol_index_path_escape_and_invalidate_consistency(self) -> None:
        """⑥ symbol_index 拦截路径逃逸与敏感文件，且 invalidate 键与缓存键严格一致。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            outside = base / "outside.py"
            outside.write_text("def leak(): pass\n", encoding="utf-8")
            (proj / ".env").write_text("API_KEY=secret123456\n", encoding="utf-8")
            (proj / "src").mkdir()
            (proj / "src" / "app.py").write_text("def hello():\n    return 1\n", encoding="utf-8")

            idx = SymbolIndex()
            with self.assertRaises(PathEscapeError):
                idx.get_file_symbols(proj, "../outside.py")
            with self.assertRaises(PathEscapeError):
                idx.get_file_symbols(proj, str(outside))
            with self.assertRaises(PathEscapeError):
                idx.get_file_symbols(proj, "outside.py", target=outside)
            with self.assertRaises(PathEscapeError):
                idx.get_file_symbols(proj, ".env")

            recs, _ = idx.get_file_symbols(proj, "src/app.py")
            self.assertEqual([r.name for r in recs], ["hello"])
            self.assertEqual(idx.stats()["cached_files"], 1)

            # 带 "./" 和反斜杠的相对路径应精确驱逐对应缓存键
            evicted = idx.invalidate(proj, ["./src\\app.py"])
            self.assertEqual(evicted, 1)
            self.assertEqual(idx.stats()["cached_files"], 0)

    def test_07_git_engine_anchor_cache_lfs_fallback_and_unicode_trim(self) -> None:
        """⑦ git_engine 禁止向上发现父仓库、LFS/submodule 回退、锚点缓存与 Unicode 字符预算裁剪。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            _run_git(repo, "init")
            _run_git(repo, "config", "user.email", "test@example.com")
            _run_git(repo, "config", "user.name", "Tester")
            readme = repo / "README.md"
            readme.write_text("hello\n", encoding="utf-8")
            # 避开 M5-P1-02 racy-git 同秒守卫窗口，确保后续可验证干净工作区命中锚点缓存
            past = time.time() - 5.0
            os.utime(readme, (past, past))
            _run_git(repo, "add", "README.md")
            _run_git(repo, "commit", "-m", "init commit")

            # 1) 子目录无本地 .git 时，gw_core.git_status_fast 严禁向上发现父仓库
            sub = repo / "nested"
            sub.mkdir()
            sub_res = gw_core.git_status_fast(str(sub), include_log=True, log_limit=5)
            self.assertFalse(sub_res["ok"])
            self.assertTrue(sub_res["fallback"])
            self.assertEqual(sub_res["fallback_reason"], "not_local_git_repo")

            # 2) 干净仓库命中 gw_core 原生引擎或首次冷查回退 git CLI，并写入锚点缓存
            invalidate_git_cache(repo)
            st1 = get_git_status_fast(repo, include_log=True, log_limit=5)
            self.assertTrue(st1["ok"], st1)
            self.assertIn(st1["engine"], ("gw_core_git", "git_cli_fallback"))
            self.assertEqual(len(st1["commits"]), 1)

            # 二次调用命中锚点缓存（即使 CLI 被禁用也可返回）
            with mock.patch("v3_index.git_engine._get_status_via_cli", side_effect=AssertionError("应命中锚点缓存")):
                st2 = get_git_status_fast(repo, include_log=True, log_limit=5)
            self.assertEqual(st2["head"], st1["head"])

            # 3) 检测到 .gitattributes 含 filter=lfs 时返回回退标记并由 git CLI 接管
            (repo / ".gitattributes").write_text("*.bin filter=lfs diff=lfs merge=lfs -text\n", encoding="utf-8")
            lfs_native = gw_core.git_status_fast(str(repo), include_log=True, log_limit=5)
            self.assertTrue(lfs_native["fallback"])
            self.assertEqual(lfs_native["fallback_reason"], "lfs_filter")

            st_lfs = get_git_status_fast(repo, include_log=True, log_limit=5)
            self.assertTrue(st_lfs["ok"])
            self.assertEqual(st_lfs["engine"], "git_cli_fallback")

            # 4) _trim_sections_to_budget 按 Unicode 字符数严格裁剪（含多字节中文）
            sections = {
                "diff": {"text": "中文修改内容_" * 200, "truncated": False},
                "status": {"text": "M README.md", "entries": [{"path": "README.md"}], "truncated": False},
            }
            did_trim = _trim_sections_to_budget(sections, budget=180, wrapper_overhead=20)
            self.assertTrue(did_trim)
            self.assertTrue(sections["diff"]["truncated"])
            self.assertLessEqual(len(json.dumps(sections, ensure_ascii=False)), 160)

    def test_08_shared_rules_ssot_sync(self) -> None:
        """⑧ 单一事实源 gw_core/shared_rules.json 与 fs_common / path_guard 100% 对齐。"""
        rules_path = _GATEWAY_DIR / "gw_core" / "shared_rules.json"
        rules = json.loads(rules_path.read_text(encoding="utf-8"))

        self.assertEqual(fs_common._SKIP_DIRS, set(rules["skip_dirs"]))
        self.assertEqual(path_guard._SENSITIVE_FILENAMES, set(rules["sensitive_exact_names"]))
        self.assertEqual(set(path_guard._SSH_PRIVATE_KEY_PREFIXES), set(rules["sensitive_prefixes"]))
        self.assertEqual(set(path_guard._SENSITIVE_SUFFIXES), set(rules["sensitive_suffixes"]))
        self.assertEqual(
            path_guard._SENSITIVE_SUBPATHS,
            {tuple(p.split("/", 1)) for p in rules["sensitive_subpaths"]},
        )

        for name in rules["sensitive_exact_names"]:
            self.assertTrue(path_guard.is_sensitive_walk_path(Path(f"/repo/{name}")), name)
        for prefix in rules["sensitive_prefixes"]:
            self.assertTrue(path_guard.is_sensitive_walk_path(Path(f"/repo/.ssh/{prefix}")), prefix)
            self.assertFalse(path_guard.is_sensitive_walk_path(Path(f"/repo/.ssh/{prefix}.pub")), f"{prefix}.pub")
        for suffix in rules["sensitive_suffixes"]:
            self.assertTrue(path_guard.is_sensitive_walk_path(Path(f"/repo/cert{suffix}")), suffix)
        for subpath in rules["sensitive_subpaths"]:
            self.assertTrue(path_guard.is_sensitive_walk_path(Path(f"/repo/{subpath}")), subpath)

        # Rust 侧交叉断言：验证编译后的 gw_core.scan_tree 实际跳过 shared_rules.json 的 skip_dirs 并屏蔽敏感路径
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            for skip_dir in (".bridge_logs", "target"):
                (root / skip_dir).mkdir()
                (root / skip_dir / "ignored.txt").write_text("x", encoding="utf-8")
            (root / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (root / ".aws").mkdir()
            (root / ".aws" / "credentials").write_text("[default]\n", encoding="utf-8")

            entries, truncated = gw_core.scan_tree(str(root), max_depth=8, max_entries=1000)
            self.assertFalse(truncated)
            scanned = {row[0].replace("\\", "/") for row in entries}
            self.assertIn("src/app.py", scanned)
            self.assertFalse(any(p == ".bridge_logs" or p.startswith(".bridge_logs/") for p in scanned), scanned)
            self.assertFalse(any(p == "target" or p.startswith("target/") for p in scanned), scanned)
            self.assertNotIn(".env", scanned)
            self.assertNotIn(".aws/credentials", scanned)

    def test_09_redact_dual_track_hardening_parity(self) -> None:
        """⑨ Python redact.py 与 Rust gw_core 在加固规则与截断窗口上 1:1 等价。"""
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature_part_1234"
        samples = [
            f"中文{'ghp_' + '1234567890abcdef1234567890'}说明 以及{jwt}结束",
            "redis://:SuperSecretPass99@127.0.0.1:6379/0",
            "https://example.com/cb?code=oauth_code_12345&state=ok&code_verifier=verif_987654321",
            "https://example.com/api?token=tok_secret_999&password=my_pass_123#frag",
            "Cookie: session_id=abc123456; theme=dark",
            "Set-Cookie: sid=secret_sid_value_123; HttpOnly",
            "Authorization: custom_opaque_cred_99",
            "Proxy-Authorization: custom_proxy_cred_99",
            "Authorization: Bearer abcdef1234567890_xyz",
            "Cookie: theme=dark; gw_auth=session_token_987654; path=/",
            "header\n-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA_UNCLOSED_BODY_SECRET\nLINE2",
        ]
        for s in samples:
            py_out = redact._redact_secrets_py(s)
            rs_out = gw_core.redact_secrets(s)
            self.assertEqual(rs_out, py_out, f"双轨脱敏不一致: {s!r}")
            self.assertEqual(gw_core.redact_secrets(rs_out), rs_out, f"Rust 脱敏不幂等: {s!r}")

        capped_samples = [
            ("prefix ghp_" + "1234567890abcdef1234567890 tail\n" + ("X" * 300), 20, 5),
            ("ok " + ("secret_chunk_" * 300), 12, 8),
            ("A" * 40 + "\n-----BEGIN " + "RSA PRIVATE KEY-----\nUNCLOSED_BODY_123456\n", 50, 32),
        ]
        for text, cap, margin in capped_samples:
            rs_res = gw_core.normalize_and_redact_capped(text, cap, margin)
            with mock.patch.object(redact, "_gw_core", None):
                py_res = redact.normalize_and_redact_capped(text, cap, margin=margin)
            self.assertEqual(rs_res, py_res, f"capped 双轨不一致: cap={cap}, margin={margin}")
            self.assertLessEqual(len(rs_res[0]), cap)

    def test_10_search_files_native_modes_and_security(self) -> None:
        """⑩ search_files_native 支持 content/files_only/count、candidate_rel_paths 加速与敏感路径过滤。"""
        with tempfile.TemporaryDirectory(prefix="gw_core_search_") as td:
            root = Path(td)
            (root / "a.py").write_text("alpha beta alpha\nghp_1234567890abcdef1234567890 alpha\n", encoding="utf-8")
            (root / "b.py").write_text("alpha once\n", encoding="utf-8")
            (root / ".env").write_text("SECRET=alpha\n", encoding="utf-8")

            # 1) content 模式脱敏 + 过滤 .env
            res_c = gw_core.search_files_native(
                str(root),
                "alpha",
                output_mode="content",
                candidate_rel_paths=["a.py", "b.py", ".env"],
            )
            self.assertIsInstance(res_c, dict, res_c)
            paths_c = {m["path"] for m in res_c["matches"]}
            self.assertEqual(paths_c, {"a.py", "b.py"})
            self.assertTrue(all("ghp_123456" not in m["text"] for m in res_c["matches"]))

            # 2) count 模式按总命中次数计数（a.py 同行 2 次 + 第 2 行 1 次 = 3）
            res_cnt = gw_core.search_files_native(
                str(root),
                "alpha",
                output_mode="count",
            )
            self.assertIsInstance(res_cnt, dict, res_cnt)
            counts = {m["path"]: m["count"] for m in res_cnt["matches"]}
            self.assertEqual(counts, {"a.py": 3, "b.py": 1})

            # 3) files_only 模式
            res_fo = gw_core.search_files_native(
                str(root),
                "alpha",
                output_mode="files_only",
            )
            self.assertIsInstance(res_fo, dict, res_fo)
            self.assertEqual({m["path"] for m in res_fo["matches"]}, {"a.py", "b.py"})

            # 4) 无 candidate_rel_paths 且存在 .gitignore 时返回 None 回退 rg.exe
            (root / ".gitignore").write_text("*.log\n", encoding="utf-8")
            res_fb = gw_core.search_files_native(
                str(root),
                "alpha",
                output_mode="content",
                respect_gitignore=True,
            )
            self.assertIsNone(res_fb)

    def test_11_wave1c_invalid_subpath_and_cross_boundary_redact(self) -> None:
        """⑪ 非法 subpath fail-closed 拒绝，且跨 4096 边界密钥先脱敏再截断。"""
        with tempfile.TemporaryDirectory(prefix="gw_core_wave1c_") as td:
            root = Path(td)
            secret = "ghp_" + "1234567890abcdef1234567890"
            (root / "safe.py").write_text(
                f"WAVE1C_NEEDLE = '{'A' * 4069} {secret}'\n",
                encoding="utf-8",
            )

            for bad in ("../escape", "sub/../../escape", "/etc/passwd", "/", "C:" + "\\work", "src\x00a"):
                res_bad = gw_core.search_files_native(
                    str(root),
                    "WAVE1C_NEEDLE",
                    subpath=bad,
                    candidate_rel_paths=["safe.py"],
                    respect_gitignore=False,
                )
                self.assertIsNone(res_bad, f"非法 subpath 应拒绝: {bad!r}")

                tri_bad = gw_core.trigram_search_v2(
                    str(root),
                    "WAVE1C_NEEDLE",
                    subpath=bad,
                    candidate_rel_paths=["safe.py"],
                    respect_gitignore=False,
                )
                self.assertEqual(tri_bad.get("kind"), "failed", f"trigram 非法 subpath 应失败: {bad!r}")
                self.assertEqual(tri_bad.get("code"), "TRIGRAM_SEARCH_FAILED")
                self.assertEqual(tri_bad.get("message"), "invalid_subpath")

            res_ok = gw_core.search_files_native(
                str(root),
                "WAVE1C_NEEDLE",
                subpath="./",
                candidate_rel_paths=["safe.py"],
                respect_gitignore=False,
            )
            self.assertIsInstance(res_ok, dict, res_ok)
            self.assertEqual(len(res_ok["matches"]), 1)
            line = res_ok["matches"][0]["text"]
            self.assertLessEqual(len(line), 4096)
            self.assertNotIn("ghp_123456", line)

            self.assertEqual(gw_core.is_reparse_point_v2(str(root / "missing_file.txt")).get("kind"), "failed")


if __name__ == "__main__":
    unittest.main()
