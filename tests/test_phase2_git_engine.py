"""Phase 2-C 单元测试：原生 Git 锚点加速引擎与 git_inspect 复合原语。"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from v3_index import git_engine
from v3_index.git_engine import (
    get_git_status_fast,
    git_inspect,
)


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", *args],
        env=os.environ.copy(),
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
    )
    return proc


def _init_repo(root: Path) -> None:
    _git(root, "init")
    _git(root, "config", "user.name", "Test Bot")
    _git(root, "config", "user.email", "test@example.com")
    (root / "app.py").write_text("print('hello v1')\n", encoding="utf-8")
    (root / "README.md").write_text("# Demo Repo\n", encoding="utf-8")
    _git(root, "add", "app.py", "README.md")
    _git(root, "commit", "-m", "Initial commit")


class TestPhase2GitEngine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.repo = Path(self._tmpdir.name) / "demo_repo"
        self.repo.mkdir(parents=True, exist_ok=True)
        _init_repo(self.repo)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_01_default_and_custom_sections(self) -> None:
        """① git_inspect 默认组合（status + diff_stat + log）与自定义组合（diff、commit）返回结构完整。"""
        (self.repo / "app.py").write_text("print('hello v2')\n", encoding="utf-8")
        (self.repo / "new_file.txt").write_text("untracked\n", encoding="utf-8")

        # 默认组合
        res_default = git_inspect(self.repo)
        self.assertTrue(res_default["ok"], res_default)
        self.assertEqual(res_default["sections"], ["status", "diff_stat", "log"])
        self.assertIn(res_default["engine"], ("gw_core_git", "git_cli_fallback"))
        self.assertIsInstance(res_default["truncated"], bool)
        self.assertIn("status", res_default)
        self.assertIn("diff_stat", res_default)
        self.assertIn("log", res_default)
        self.assertFalse(res_default["status"]["clean"])
        self.assertIn("app.py", res_default["status"]["text"])
        self.assertIn("app.py", res_default["diff_stat"]["text"])
        self.assertGreaterEqual(len(res_default["log"]["commits"]), 1)
        first_commit = res_default["log"]["commits"][0]
        for key in ("hash", "summary", "author", "time"):
            self.assertIn(key, first_commit)
            self.assertTrue(first_commit[key])

        # 自定义组合：diff + commit
        res_custom = git_inspect(self.repo, sections=["diff", "commit"], commit="HEAD")
        self.assertTrue(res_custom["ok"], res_custom)
        self.assertEqual(res_custom["sections"], ["diff", "commit"])
        self.assertNotIn("status", res_custom)
        self.assertIn("hello v2", res_custom["diff"]["text"])
        self.assertIn("Initial commit", res_custom["commit"]["text"])

        # 传 commit 且未显式指定 sections 时自动包含 commit
        res_auto_commit = git_inspect(self.repo, commit="HEAD")
        self.assertTrue(res_auto_commit["ok"], res_auto_commit)
        self.assertEqual(res_auto_commit["sections"], ["status", "diff_stat", "log", "commit"])
        self.assertIn("commit", res_auto_commit)
        self.assertIn("Initial commit", res_auto_commit["commit"]["text"])

    def test_02_sensitive_files_filtered_in_status_diff_and_commit(self) -> None:
        """② 敏感文件（.env、.pem）在 status、diff、commit 中 100% 被过滤且不泄露凭据。"""
        env_secret = "SUPER_SECRET_TOKEN_XYZ_987654321"
        pem_secret = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE_FAKE_KEY_BODY\n-----END RSA PRIVATE KEY-----\n"

        # 1) 提交包含 .env + .pem + 正常文件 safe.py 的 commit
        (self.repo / ".env").write_text(f"API_KEY={env_secret}\n", encoding="utf-8")
        (self.repo / "cert.pem").write_text(pem_secret, encoding="utf-8")
        (self.repo / "safe.py").write_text("x = 1\n", encoding="utf-8")
        _git(self.repo, "add", ".env", "cert.pem", "safe.py")
        _git(self.repo, "commit", "-m", "add config and safe module")
        commit_hash = _git(self.repo, "rev-parse", "HEAD").stdout.strip()

        # 2) 继续修改 .env、cert.pem 与 safe.py（同时制造工作区与暂存区变更）
        (self.repo / ".env").write_text(f"API_KEY={env_secret}_MOD\n", encoding="utf-8")
        (self.repo / "cert.pem").write_text(pem_secret + "# extra\n", encoding="utf-8")
        (self.repo / "safe.py").write_text("x = 2\n", encoding="utf-8")

        res = git_inspect(
            self.repo,
            sections=["status", "diff_stat", "diff", "commit"],
            commit=commit_hash,
        )
        self.assertTrue(res["ok"], res)
        serialized = json.dumps(res, ensure_ascii=False)
        self.assertNotIn(".env", serialized)
        self.assertNotIn("cert.pem", serialized)
        self.assertNotIn(env_secret, serialized)
        self.assertNotIn("MIIE_FAKE_KEY_BODY", serialized)
        self.assertIn("safe.py", res["status"]["text"])
        self.assertIn("safe.py", res["diff"]["text"])
        self.assertIn("safe.py", res["commit"]["text"])
        self.assertGreaterEqual(res["status"]["hidden_sensitive_count"], 2)

        # 非法 ref（HEAD:.env、前导 '-'）与敏感 rel_path 拦截
        bad_ref = git_inspect(self.repo, sections=["commit"], commit="HEAD:.env")
        self.assertFalse(bad_ref["ok"])
        bad_flag_ref = git_inspect(self.repo, sections=["commit"], commit="--all")
        self.assertFalse(bad_flag_ref["ok"])
        bad_rel = git_inspect(self.repo, sections=["diff"], rel_path=".env")
        self.assertFalse(bad_rel["ok"])

    def test_03_gw_core_unavailable_graceful_fallback(self) -> None:
        """③ gw_core 不可用或抛异常时自动无感回退 git_cli_fallback。"""
        git_engine.invalidate_git_cache(self.repo)
        with mock.patch.object(git_engine, "_gw_core", None):
            res1 = git_inspect(self.repo, sections=["status", "log"])
        self.assertTrue(res1["ok"], res1)
        self.assertEqual(res1["engine"], "git_cli_fallback")
        self.assertGreaterEqual(len(res1["log"]["commits"]), 1)

        class _BrokenGwCore:
            def git_anchor_fingerprint(self, _root: str):
                raise RuntimeError("simulated anchor error")

            def git_status_fast(self, _root: str, **_kwargs):
                raise OSError("simulated native status error")

        git_engine.invalidate_git_cache(self.repo)
        with mock.patch.object(git_engine, "_gw_core", _BrokenGwCore()):
            res2 = get_git_status_fast(self.repo, include_log=True)
        self.assertTrue(res2["ok"], res2)
        self.assertEqual(res2["engine"], "git_cli_fallback")

    def test_05_concurrent_four_threads_zero_race(self) -> None:
        """⑤ 4 线程并发调用 git_inspect 零崩溃/零竞态。"""
        (self.repo / "app.py").write_text("print('concurrent')\n", encoding="utf-8")

        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(git_inspect, self.repo, sections=["status", "diff_stat", "log"])
                for _ in range(12)
            ]
            results = [f.result() for f in futs]
        self.assertEqual(len(results), 12)
        for r in results:
            self.assertTrue(r["ok"], r)
            self.assertEqual(r["engine"], "git_cli_fallback")
            self.assertIn("app.py", r["status"]["text"])

    def test_06_max_chars_truncation_and_invalid_inputs(self) -> None:
        """⑥ max_chars 总预算裁剪与非法 sections / 非 git 目录 / 嵌套子目录越界拦截。"""
        # 构造较大 diff 以触发 max_chars 裁剪
        big_lines = "\n".join(f"line_{i} = 'value_{i:04d}'" for i in range(200)) + "\n"
        (self.repo / "app.py").write_text(big_lines, encoding="utf-8")

        res_trim = git_inspect(self.repo, sections=["status", "diff_stat", "diff", "log"], max_chars=400)
        self.assertTrue(res_trim["ok"], res_trim)
        self.assertTrue(res_trim["truncated"])
        payload_only = {k: res_trim[k] for k in res_trim["sections"]}
        self.assertLessEqual(len(json.dumps(payload_only, ensure_ascii=False)), 400)

        # 非法 sections
        res_bad_sec = git_inspect(self.repo, sections=["status", "bogus_section"])
        self.assertFalse(res_bad_sec["ok"])
        self.assertIn("非法的 sections", res_bad_sec["error"])

        res_empty_sec = git_inspect(self.repo, sections=[])
        self.assertFalse(res_empty_sec["ok"])

        # 非 git 目录拦截
        non_git_dir = Path(self._tmpdir.name) / "not_a_repo"
        non_git_dir.mkdir(parents=True, exist_ok=True)
        res_non_git = git_inspect(non_git_dir)
        self.assertFalse(res_non_git["ok"])
        self.assertIn("不是 git 仓库", res_non_git["error"])

        # 嵌套子目录越界拦截（不能泄露上级仓库信息）
        sub_dir = self.repo / "nested" / "sub"
        sub_dir.mkdir(parents=True, exist_ok=True)
        res_sub = git_inspect(sub_dir)
        self.assertFalse(res_sub["ok"])
        self.assertIn("不是 git 仓库根目录", res_sub["error"])

    def test_07_tiny_max_chars_strictly_within_budget(self) -> None:
        """⑦ P1-6: 极小 max_chars 预算（如 500）下完整序列化结果严格不超标。"""
        # 含大量换行/引号字符以覆盖 JSON 转义膨胀与新增 truncated 键的开销
        big_lines = "\n".join(f'line_{i} = "val\\n_{i:04d}"' for i in range(150)) + "\n"
        (self.repo / "app.py").write_text(big_lines, encoding="utf-8")

        for budget in (500, 600, 800):
            res = git_inspect(
                self.repo,
                sections=["status", "diff_stat", "diff", "log"],
                max_chars=budget,
            )
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["truncated"])
            total_serialized_len = len(json.dumps(res, ensure_ascii=False))
            self.assertLessEqual(
                total_serialized_len,
                budget,
                f"budget={budget} 实际序列化长度={total_serialized_len} 超标",
            )

        # 直接测试 _trim_sections_to_budget：原本无 truncated 键的 section 在裁剪后仍严格 <= budget
        section_data = {
            "log": {
                "commits": [{"hash": "a" * 40, "summary": "s" * 40, "author": "bot", "time": "2026-01-01"}],
                "text": "a\n" * 120,
            }
        }
        trimmed = git_engine._trim_sections_to_budget(section_data, budget=220, wrapper_overhead=120)
        self.assertTrue(trimmed)
        self.assertTrue(section_data["log"].get("truncated"))
        self.assertLessEqual(
            len(json.dumps(section_data, ensure_ascii=False)) + 120,
            220,
        )

    def test_08_clean_repo_short_circuit_and_gitignore_anchor(self) -> None:
        """⑧ W3-2: 干净仓 git_diff / git_inspect 短路零 git diff 调用，且纯 Python anchor 感知 .gitignore 与 exclude。"""
        import fs_git

        # 确认当前 self.repo 为干净仓
        clean_diff_calls: list[list[str]] = []
        orig_run = fs_git.subprocess.run

        def _spy_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and "diff" in cmd:
                clean_diff_calls.append(cmd)
            return orig_run(cmd, *args, **kwargs)

        with mock.patch.object(fs_git.subprocess, "run", side_effect=_spy_run):
            d_res = fs_git.git_diff(self.repo)
            self.assertTrue(d_res["ok"], d_res)
            self.assertEqual(d_res["diff"], "")
            i_res = git_inspect(self.repo, sections=["status", "diff_stat", "diff"])
            self.assertTrue(i_res["ok"], i_res)
            self.assertEqual(i_res["diff_stat"]["text"], "")
            self.assertEqual(i_res["diff"]["text"], "")
        self.assertEqual(clean_diff_calls, [], f"干净仓不应触发 git diff 子进程：{clean_diff_calls}")

        # 纯 Python anchor 回退路径应纳入 .gitignore 与 .git/info/exclude
        with mock.patch.object(git_engine, "_gw_core", None):
            fp0 = git_engine._compute_anchor_fingerprint(self.repo)
            self.assertTrue(fp0)
            (self.repo / ".gitignore").write_text("*.tmp\n", encoding="utf-8")
            fp1 = git_engine._compute_anchor_fingerprint(self.repo)
            self.assertNotEqual(fp0, fp1)
            exclude_file = self.repo / ".git" / "info" / "exclude"
            exclude_file.parent.mkdir(parents=True, exist_ok=True)
            exclude_file.write_text("# local exclude\n*.bak\n", encoding="utf-8")
            fp2 = git_engine._compute_anchor_fingerprint(self.repo)
            self.assertNotEqual(fp1, fp2)

    def test_09_w1_2_subprocess_budget_status_and_diff(self) -> None:
        """⑨ W1-2: CLI status 压至 1 个 git.exe，仅工作区/仅暂存区 git_diff 压至 2 个 git.exe。"""
        import fs_git

        # 先准备一个已追踪文件并提交
        (self.repo / "tracked.txt").write_text("hello v1\n", encoding="utf-8")
        _git(self.repo, "add", "tracked.txt")
        _git(self.repo, "commit", "-m", "add tracked")

        # 1) 工作区仅修改已追踪文件（无 staged 改动）
        (self.repo / "tracked.txt").write_text("hello modified\n", encoding="utf-8")
        git_engine.invalidate_git_cache(self.repo)

        calls: list[list[str]] = []
        orig_run = subprocess.run

        def _spy_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "git":
                calls.append(list(cmd))
            return orig_run(cmd, *args, **kwargs)

        with mock.patch.object(subprocess, "run", side_effect=_spy_run):
            calls.clear()
            st = fs_git.git_status(self.repo, include_log=False)
            self.assertTrue(st["ok"], st)
            self.assertFalse(st["clean"])
            self.assertIn(" M tracked.txt", st["status"])
            self.assertEqual(len(calls), 1, f"git_status(include_log=False) 应仅启动 1 个 git 进程：{calls}")

            calls.clear()
            df = fs_git.git_diff(self.repo, include_staged=True)
            self.assertTrue(df["ok"], df)
            self.assertIn("hello modified", df["diff"])
            self.assertLessEqual(len(calls), 2, f"仅工作区修改 git_diff 应最多启动 2 个 git 进程（Phase 3 Rust 快路径为 1 个）：{calls}")
            self.assertFalse(any("--staged" in c for c in calls), f"无 staged 改动不应调用 --staged：{calls}")

            # 2) 仅暂存区改动（无 unstaged 改动）
            _git(self.repo, "add", "tracked.txt")
            calls.clear()
            df_staged = fs_git.git_diff(self.repo, include_staged=True)
            self.assertTrue(df_staged["ok"], df_staged)
            self.assertIn("hello modified", df_staged["diff"])
            self.assertEqual(len(calls), 2, f"仅暂存区修改 git_diff 应仅启动 2 个 git 进程：{calls}")
            self.assertTrue(any("--staged" in c for c in calls), f"应调用 --staged：{calls}")

            # 3) 上级仓库子目录与非 git 目录本地校验直接拦截（0 个 git.exe）
            sub = self.repo / "subdir"
            sub.mkdir(exist_ok=True)
            calls.clear()
            sub_res = fs_git.git_status(sub, include_log=False)
            self.assertFalse(sub_res["ok"])
            self.assertIn("上级仓库", sub_res["error"])
            self.assertEqual(len(calls), 0, f"子目录越界拦截不应启动 git 进程：{calls}")

    def test_10_non_ascii_rel_path_diff_and_escape_fallback(self) -> None:
        """⑩ Review P1: 中文文件名 git_diff(rel_path=...) 不漏判，且反斜杠转义路径保守回退。"""
        import fs_git

        cn_dir = self.repo / "中文目录"
        cn_dir.mkdir(exist_ok=True)
        cn_file = cn_dir / "中文文件.txt"
        cn_file.write_text("初始内容\n", encoding="utf-8")
        _git(self.repo, "add", "中文目录/中文文件.txt")
        _git(self.repo, "commit", "-m", "add non-ascii file")

        cn_file.write_text("修改后的中文内容\n", encoding="utf-8")
        git_engine.invalidate_git_cache(self.repo)

        res = fs_git.git_diff(self.repo, include_staged=True, rel_path="中文目录/中文文件.txt")
        self.assertTrue(res["ok"], res)
        self.assertIn("修改后的中文内容", res["diff"])

        # 反斜杠转义路径（如 git quotepath 八进制转义）应保守回退全量 diff
        need_u, need_s = fs_git._classify_diff_needs(
            [{"path": r'"\344\270\255\346\226\207.txt"', "staged": "", "unstaged": "M"}],
            include_staged=True,
            scoped_rel="中文.txt",
        )
        self.assertEqual((need_u, need_s), (True, True))

        # normcase 大小写兼容（Windows 大小写不敏感路径不漏判）
        if os.name == "nt":
            need_u2, need_s2 = fs_git._classify_diff_needs(
                [{"path": "Dir/Sub/File.PY", "staged": "", "unstaged": "M"}],
                include_staged=True,
                scoped_rel="dir/sub/file.py",
            )
            self.assertEqual((need_u2, need_s2), (True, False))

    def test_11_dirty_diff_cache_key_safety_and_shallow_sig(self) -> None:
        """⑪ Phase 2 Track B: dirty diff cache 守卫（越界/子模块/删除哨兵/敏感集）与 shallow_sig。"""
        import fs_git

        # 1) 路径穿越或引用前缀必须旁路缓存
        k_trav = fs_git._compute_dirty_diff_cache_key(
            self.repo,
            [{"path": "../outside.py", "staged": "", "unstaged": "M"}],
            "",
            False,
            True,
        )
        self.assertIsNone(k_trav)

        # 2) 删除文件（D）生成 MISSING 哨兵，目录（如子模块）返回 None
        sub = self.repo / "sub_mod_dir"
        sub.mkdir(exist_ok=True)
        k_dir = fs_git._compute_dirty_diff_cache_key(
            self.repo,
            [{"path": "sub_mod_dir", "staged": "", "unstaged": "M"}],
            "",
            False,
            True,
        )
        self.assertIsNone(k_dir)

        k_del = fs_git._compute_dirty_diff_cache_key(
            self.repo,
            [{"path": "deleted_file.py", "staged": "", "unstaged": "D"}],
            "",
            False,
            True,
            sensitive_rels={"secret.env"},
        )
        if k_del is not None:
            self.assertEqual(k_del[-1], ("secret.env",))

        # 3) _compute_shallow_sig 兼容普通仓与 linked worktree .git 文件
        sig = git_engine._compute_shallow_sig(self.repo)
        self.assertIn(":", sig)


if __name__ == "__main__":
    unittest.main()
