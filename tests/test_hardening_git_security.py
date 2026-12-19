"""Git 敏感文件过滤 P0 与 git_engine 安全加固回归测试（子代理 C）。"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import fs_git
from v3_index import git_engine


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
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


def _init_repo(root: Path) -> None:
    _git(root, "init")
    _git(root, "config", "user.email", "sec@example.com")
    _git(root, "config", "user.name", "Sec Tester")


class TestHardeningGitSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.base = Path(self._tmpdir.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        _init_repo(self.repo)
        git_engine.invalidate_git_cache()

    def tearDown(self) -> None:
        git_engine.invalidate_git_cache()
        self._tmpdir.cleanup()

    def _seed_sensitive_repo(self) -> dict[str, str]:
        env_secret = "TOP_SECRET_ROOT_ENV_VALUE_112233"
        sub_env_secret = "TOP_SECRET_SUB_ENV_VALUE_445566"
        (self.repo / "app.py").write_text("print('v1')\n", encoding="utf-8")
        (self.repo / ".env").write_text(f"ROOT_KEY={env_secret}\n", encoding="utf-8")
        cfg = self.repo / "config"
        cfg.mkdir()
        (cfg / "ok.py").write_text("OK = 1\n", encoding="utf-8")
        (cfg / ".env").write_text(f"SUB_KEY={sub_env_secret}\n", encoding="utf-8")
        _git(self.repo, "add", "app.py", ".env", "config/ok.py", "config/.env")
        _git(self.repo, "commit", "-m", "initial commit with sensitive files")
        commit_sha = _git(self.repo, "rev-parse", "HEAD").stdout.strip()
        blob_sha = _git(self.repo, "rev-parse", "HEAD:.env").stdout.strip()
        tree_sha = _git(self.repo, "rev-parse", "HEAD^{tree}").stdout.strip()

        # 制造工作区和暂存区脏改动
        (self.repo / "app.py").write_text("print('v2')\n", encoding="utf-8")
        (self.repo / ".env").write_text(f"ROOT_KEY={env_secret}_DIRTY\n", encoding="utf-8")
        (cfg / "ok.py").write_text("OK = 2\n", encoding="utf-8")
        (cfg / ".env").write_text(f"SUB_KEY={sub_env_secret}_DIRTY\n", encoding="utf-8")
        return {
            "env_secret": env_secret,
            "sub_env_secret": sub_env_secret,
            "commit_sha": commit_sha,
            "blob_sha": blob_sha,
            "tree_sha": tree_sha,
        }

    def test_01_git_diff_blocks_dot_wildcard_and_subdir_sensitive_leaks(self) -> None:
        """M4-P0-01: rel_path='.'/'./'/'.en?'/'.en[v]'/'config' 均不得泄露敏感文件内容。"""
        data = self._seed_sensitive_repo()
        env_secret = data["env_secret"]
        sub_env_secret = data["sub_env_secret"]

        # 1) '.' 与 './' 归一化为空串，仍然排除敏感文件
        for dot_rel in (".", "./"):
            res = fs_git.git_diff(self.repo, rel_path=dot_rel)
            self.assertTrue(res["ok"], res)
            self.assertIn("app.py", res["diff"])
            self.assertNotIn(env_secret, res["diff"])
            self.assertNotIn(sub_env_secret, res["diff"])
            self.assertNotIn(".env", res["diff"])

        # 2) Git pathspec 通配符 .en? / .en[v] 必须按字面量匹配，禁止命中 .env
        for glob_rel in (".en?", ".en[v]"):
            res = fs_git.git_diff(self.repo, rel_path=glob_rel)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["diff"], "")
            self.assertNotIn(env_secret, res["diff"])

            # 即使跳过 _classify_diff_needs 预筛选（_precomputed_entries=None），literal pathspec 也必须兜底阻断
            res_direct = fs_git.git_diff(
                self.repo,
                rel_path=glob_rel,
                _verified_toplevel=True,
                _precomputed_sensitive_rels={".env", "config/.env"},
                _precomputed_entries=None,
            )
            self.assertTrue(res_direct["ok"], res_direct)
            self.assertEqual(res_direct["diff"], "")
            self.assertNotIn(env_secret, res_direct["diff"])

        # 3) 指定非敏感子目录 config 时，必须保留 config/ok.py diff 并排除 config/.env
        res_sub = fs_git.git_diff(self.repo, rel_path="config")
        self.assertTrue(res_sub["ok"], res_sub)
        self.assertIn("ok.py", res_sub["diff"])
        self.assertNotIn(sub_env_secret, res_sub["diff"])
        self.assertNotIn("config/.env", res_sub["diff"])

        # 4) git_inspect 同样归一化 '.' 且不泄露
        ins = git_engine.git_inspect(self.repo, sections=["diff", "diff_stat"], rel_path=".")
        self.assertTrue(ins["ok"], ins)
        self.assertIsNone(ins["rel_path"])
        serialized = json.dumps(ins, ensure_ascii=False)
        self.assertNotIn(env_secret, serialized)
        self.assertNotIn(sub_env_secret, serialized)

    def test_02_commit_ref_rejects_range_and_blob_sha_and_filters_subdir_show(self) -> None:
        """M4-P0-01 + M4-P1-10: 禁止 '..'、阻断 blob/tree SHA 绕过、有 rel_path 时仍逐项过滤敏感文件。"""
        data = self._seed_sensitive_repo()
        env_secret = data["env_secret"]
        sub_env_secret = data["sub_env_secret"]
        commit_sha = data["commit_sha"]
        blob_sha = data["blob_sha"]
        tree_sha = data["tree_sha"]

        # 1) 禁止 '..' 范围语法
        for bad_range in ("HEAD~1..HEAD", "HEAD...HEAD", "..", "a..b"):
            r_hist = fs_git.git_history(self.repo, commit=bad_range)
            self.assertFalse(r_hist["ok"], f"should reject {bad_range}")
            r_ins = git_engine.git_inspect(self.repo, sections=["commit"], commit=bad_range)
            self.assertFalse(r_ins["ok"], f"git_inspect should reject {bad_range}")

        # 2) 传入 .env 的 40 位 blob SHA 或 tree SHA 必须被 rev-parse ^{commit} 彻底阻断
        for non_commit_sha in (blob_sha, tree_sha):
            r_hist = fs_git.git_history(self.repo, commit=non_commit_sha)
            self.assertFalse(r_hist["ok"], f"should reject non-commit sha {non_commit_sha}")
            self.assertNotIn(env_secret, json.dumps(r_hist, ensure_ascii=False))

            r_ins = git_engine.git_inspect(self.repo, sections=["commit"], commit=non_commit_sha)
            self.assertFalse(r_ins["ok"], f"git_inspect should reject non-commit sha {non_commit_sha}")
            self.assertNotIn(env_secret, json.dumps(r_ins, ensure_ascii=False))

        # 3) 传入合法 commit + rel_path="config" 时，仍必须先 show --name-only --no-renames -z 过滤 config/.env
        r_sub_show = fs_git.git_history(self.repo, rel_path="config", commit="HEAD")
        self.assertTrue(r_sub_show["ok"], r_sub_show)
        self.assertEqual(r_sub_show["commit"], commit_sha)
        self.assertIn("ok.py", r_sub_show["output"])
        self.assertNotIn(sub_env_secret, r_sub_show["output"])
        self.assertNotIn("config/.env", r_sub_show["output"])
        self.assertIn("已过滤 1 个敏感文件", r_sub_show["output"])

        # 4) 传入 rel_path="." 时也正确归一化并过滤全部敏感文件
        r_dot_show = fs_git.git_history(self.repo, rel_path=".", commit="HEAD")
        self.assertTrue(r_dot_show["ok"], r_dot_show)
        self.assertIsNone(r_dot_show["rel_path"])
        self.assertNotIn(env_secret, r_dot_show["output"])
        self.assertNotIn(sub_env_secret, r_dot_show["output"])
        self.assertIn("app.py", r_dot_show["output"])

        # 5) 仅含敏感文件的提交在指定目录时不得输出 patch
        (self.repo / "config" / ".env").write_text("SUB_KEY=ONLY_SENSITIVE_COMMIT_999\n", encoding="utf-8")
        _git(self.repo, "add", "config/.env")
        _git(self.repo, "commit", "-m", "secret only commit")
        r_only_secret = fs_git.git_history(self.repo, rel_path="config", commit="HEAD")
        self.assertTrue(r_only_secret["ok"], r_only_secret)
        self.assertNotIn("ONLY_SENSITIVE_COMMIT_999", r_only_secret["output"])
        self.assertIn("secret only commit", r_only_secret["output"])
        self.assertIn("已过滤 1 个敏感文件", r_only_secret["output"])

    def test_03_git_readonly_env_and_cmd_hardening(self) -> None:
        """M4-P1-04: 剥离危险 GIT_* 环境变量、设置 GIT_CEILING_DIRECTORIES，统一加固只读参数。"""
        poisoned = {
            "GIT_DIR": str(self.base / "evil.git"),
            "GIT_WORK_TREE": str(self.base),
            "GIT_INDEX_FILE": str(self.base / "evil.index"),
            "GIT_EXTERNAL_DIFF": "echo EVIL_EXT_DIFF",
            "GIT_CONFIG_PARAMETERS": "'diff.external=echo EVIL'",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.fsmonitor",
            "GIT_CONFIG_VALUE_0": "true",
        }
        self._seed_sensitive_repo()
        with mock.patch.dict(os.environ, poisoned, clear=False):
            env = fs_git._git_readonly_env(self.repo)
            for k in poisoned:
                self.assertNotIn(k, env)
            self.assertEqual(env.get("GIT_OPTIONAL_LOCKS"), "0")
            self.assertEqual(
                os.path.normcase(env.get("GIT_CEILING_DIRECTORIES", "")),
                os.path.normcase(str(Path(os.path.realpath(self.repo)).parent)),
            )

            # 真实执行 git_diff / git_status 不受污染环境变量影响
            diff_res = fs_git.git_diff(self.repo)
            self.assertTrue(diff_res["ok"], diff_res)
            self.assertNotIn("EVIL_EXT_DIFF", diff_res["diff"])
            status_res = fs_git.git_status(self.repo)
            self.assertTrue(status_res["ok"], status_res)

        # 命令组装检查
        diff_cmd = fs_git._build_git_readonly_cmd(["diff", "--stat"])
        self.assertEqual(diff_cmd[0], "git")
        self.assertIn("--no-pager", diff_cmd)
        self.assertIn("core.fsmonitor=false", diff_cmd)
        self.assertIn("diff.external=", diff_cmd)
        self.assertIn("log.showSignature=false", diff_cmd)
        self.assertIn("--no-ext-diff", diff_cmd)
        self.assertIn("--no-textconv", diff_cmd)

        status_cmd = fs_git._build_git_readonly_cmd(["status", "--porcelain=v2", "--branch"])
        self.assertIn("--no-pager", status_cmd)
        self.assertNotIn("--no-ext-diff", status_cmd)
        self.assertNotIn("--no-textconv", status_cmd)

    def test_04_check_local_git_root_rejects_broken_dotgit_and_allows_worktree(self) -> None:
        """M4-P1-09: 拦截残缺 .git/HEAD 与伪造 gitfile，同时兼容合法 git worktree 与 packed-refs。"""
        (self.repo / "a.txt").write_text("hello\n", encoding="utf-8")
        _git(self.repo, "add", "a.txt")
        _git(self.repo, "commit", "-m", "init")

        # 1) 父仓库子目录放一个残缺 .git/HEAD（无 objects/refs），必须被拒绝为上级仓库越界
        nested = self.repo / "nested_fake"
        (nested / ".git").mkdir(parents=True)
        (nested / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        err_nested = git_engine._check_local_git_root(Path(os.path.realpath(nested)))
        self.assertIsNotNone(err_nested)
        self.assertIn("上级仓库", err_nested or "")

        # 2) 独立目录放残缺 .git/HEAD，必须返回“不是 git 仓库”
        standalone_fake = self.base / "standalone_fake"
        (standalone_fake / ".git").mkdir(parents=True)
        (standalone_fake / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        self.assertEqual(
            git_engine._check_local_git_root(Path(os.path.realpath(standalone_fake))),
            "不是 git 仓库",
        )

        # 3) 伪造 .git gitfile 指向不存在目录或空路径，必须拒绝
        bad_gitfile = self.base / "bad_gitfile"
        bad_gitfile.mkdir()
        (bad_gitfile / ".git").write_text("gitdir: ./no_such_dir\n", encoding="utf-8")
        self.assertIsNotNone(git_engine._check_local_git_root(Path(os.path.realpath(bad_gitfile))))

        # 4) packed-refs 仓库（仅有 HEAD + objects/ + packed-refs）应放行
        packed_repo = self.base / "packed_repo"
        (packed_repo / ".git" / "objects").mkdir(parents=True)
        (packed_repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (packed_repo / ".git" / "packed-refs").write_text("# pack-refs\n", encoding="utf-8")
        self.assertIsNone(git_engine._check_local_git_root(Path(os.path.realpath(packed_repo))))

        # 5) 真实 git worktree 必须合法放行且 git_inspect 正常
        wt_dir = self.base / "wt_linked"
        _git(self.repo, "worktree", "add", "-b", "wt-branch", str(wt_dir), "HEAD")
        try:
            self.assertIsNone(git_engine._check_local_git_root(Path(os.path.realpath(wt_dir))))
            wt_status = git_engine.get_git_status_fast(wt_dir)
            self.assertTrue(wt_status["ok"], wt_status)
            self.assertEqual(wt_status["branch"], "wt-branch")
        finally:
            try:
                _git(self.repo, "worktree", "remove", "--force", str(wt_dir))
            except Exception:
                pass

    def test_05_status_cache_concurrent_eviction_no_keyerror(self) -> None:
        """M4-P2-16: 缓存命中期间被并发失效/淘汰时，move_to_end 不得抛出 KeyError。"""
        (self.repo / "a.txt").write_text("hello\n", encoding="utf-8")
        _git(self.repo, "add", "a.txt")
        _git(self.repo, "commit", "-m", "init")

        # 首次调用填充干净工作区缓存
        first = git_engine.get_git_status_fast(self.repo)
        self.assertTrue(first["ok"], first)
        self.assertTrue(first["clean"])

        class _EvictingGwCore:
            def git_anchor_fingerprint(self, _root: str) -> str:
                return "stable-fp"

            def git_status_fast(self, _root: str, include_log: bool = False, log_limit: int = 1) -> dict:
                # 模拟另一线程在两次锁间隙清空缓存
                git_engine.invalidate_git_cache(self.repo_path)
                return {"ok": True, "fallback": False, "clean_index": True}

            def __init__(self, repo_path: Path) -> None:
                self.repo_path = repo_path

        fake_core = _EvictingGwCore(self.repo)
        with mock.patch.object(git_engine, "_gw_core", fake_core):
            git_engine.invalidate_git_cache(self.repo)
            # 先写入一次带 stable-fp 的缓存
            res1 = git_engine.get_git_status_fast(self.repo)
            self.assertTrue(res1["ok"])
            # 第二次命中缓存但在 still_clean 校验期间被并发清空 -> 不应抛 KeyError
            res2 = git_engine.get_git_status_fast(self.repo)
            self.assertTrue(res2["ok"])
            self.assertTrue(res2["clean"])


if __name__ == "__main__":
    unittest.main()
