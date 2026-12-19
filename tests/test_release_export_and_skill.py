"""轨道 C 回归测试：开源合规文件、薄 Skill、零散脱敏、白名单导出审计与 CI/Release 契约。"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import export_release_tree as exporter  # noqa: E402
import native_build  # noqa: E402


def _make_dummy_wheel(directory: Path, dist: str, version: str, tag: str) -> Path:
    """生成最小合法 PEP 427 wheel（含 .dist-info/METADATA）供离线锁与 manifest 单测使用。"""
    norm_file = dist.replace("-", "_")
    wheel_path = directory / f"{norm_file}-{version}-{tag}.whl"
    dist_info = f"{norm_file}-{version}.dist-info"
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{dist_info}/METADATA", f"Metadata-Version: 2.1\nName: {dist}\nVersion: {version}\n")
        zf.writestr(f"{dist_info}/WHEEL", f"Wheel-Version: 1.0\nTag: {tag}\n")
        zf.writestr(f"{norm_file}/__init__.py", "# test stub\n")
    return wheel_path


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        env=os.environ.copy(),
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout


class OpenSourceComplianceAndSkillTests(unittest.TestCase):
    def test_compliance_documents_exist_and_cover_distributed_components(self):
        required = {
            "LICENSE": ("MIT License",),
            "SECURITY.md": ("GitHub Security Advisories", "SHA256SUMS.txt", "release-manifest.json"),
            "CONTRIBUTING.md": ("3.12", "export_release_tree.py"),
            "THIRD_PARTY_NOTICES": (
                "uv", "CPython 3.12", "PSF-2.0", "requirements.txt", "gw_core/Cargo.lock",
                "pyo3", "tree-sitter", "certifi", "cryptography", "pywin32",
            ),
        }
        for filename, markers in required.items():
            text = (ROOT / filename).read_text(encoding="utf-8")
            for marker in markers:
                with self.subTest(filename=filename, marker=marker):
                    self.assertIn(marker, text)

    def test_thin_skill_two_stage_contract_and_no_workflow_duplication(self):
        skill_path = ROOT / "skills" / "gemini-gateway" / "SKILL.md"
        text = skill_path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\n"))
        for marker in (
            "name: gemini-gateway", "description:",
            # 安装阶段指向发行包与安装文档；连接后只指向网关提供的入口。
            "Release ZIP", "Install.cmd", "README.md", "workspace_snapshot", "get_workflow_guide",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, text)
        # 绝不复制 workflows/ 正文或维护第二份路由表
        for forbidden in ("daily-dispatch", "dual-team", "Pure Poller", "wake_dot_review", "dispatch_task"):
            self.assertNotIn(forbidden, text)
        self.assertLessEqual(len(text), 3000)

    def test_desensitization_and_python_alignment(self):
        pyproject = (ROOT / "gw_core" / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('requires-python = ">=3.12,<3.13"', pyproject)

        projects_raw = (ROOT / "projects.example.json").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"(?i)[A-Z]:[/\\]", projects_raw))
        parsed = json.loads(projects_raw)
        self.assertIn("my-project", parsed["projects"])
        self.assertEqual(parsed["active"], "my-project")

        wf_guides_src = (ROOT / "workflow_guides.py").read_text(encoding="utf-8")
        self.assertNotIn(".gemini", wf_guides_src)
        self.assertIn("LOCALAPPDATA", wf_guides_src)
        self.assertIn("GeminiGateway", wf_guides_src)
        self.assertIn("GW_USER_WORKFLOWS_DIR", wf_guides_src)

        dual_team = (ROOT / "workflows" / "dual-team.md").read_text(encoding="utf-8")
        self.assertIn("name: dual-team", dual_team)
        for stage in ("## 阶段一：", "## 阶段二：", "## 阶段三：", "## 阶段四：", "## 每次交接的 Pure Poller 规则"):
            self.assertIn(stage, dual_team)
        self.assertIn("使用目前可用的最强模型执行任务", dual_team)
        self.assertNotIn("<delegate_model>", dual_team)


class ReleaseExportAndAuditTests(unittest.TestCase):
    def test_public_inventory_denies_unlisted_and_private_assets(self):
        for rel in (
            "scratch.py", "check.bat", "check.ps1", "switch.ps1", "scripts/new_util.py",
            "scripts/benchmark_v3.py", "scripts/benchmark_phase3_proof.py", "scripts/stage1_report.py",
            "scripts/analyze_tool_calls.py", "scripts/audit_rust_worktree.ps1",
            "native-host/com.gemini_gateway.host.json",
            "native-host/gw_host.exe",
            *(f"tests/{name}.py" for name in exporter.PRIVATE_ONLY_MODULES),
        ):
            with self.subTest(rel=rel):
                self.assertFalse(exporter.is_whitelisted(rel))
        for rel in (
            "README_EN.md", "workflows/gemini-team.md", "CODE_OF_CONDUCT.md",
            ".github/PULL_REQUEST_TEMPLATE.md", ".github/ISSUE_TEMPLATE/bug_report.md",
            ".github/ISSUE_TEMPLATE/feature_request.md",
        ):
            self.assertTrue(exporter.is_whitelisted(rel))
            self.assertIn(rel, exporter.REQUIRED_EXPORT_PATHS)

    def test_credentials_and_unix_homes_block_without_echoing_values(self):
        for value in (
            "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
            "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----",
            "ghp_" + "a" * 36, "github_pat_" + "a" * 32, "glpat-" + "x" * 24,
            "sk-proj-" + "a" * 40, "xoxb-" + "1" * 24, "AKIA" + "X" * 16,
            "/home/" + "fixture-person/private", "/Users/" + "fixture-person/code",
        ):
            found = exporter.scan_content_leaks("README.md", value, extra_forbidden_terms=())
            self.assertTrue(found)
            self.assertNotIn(value, str(found))
        self.assertEqual(exporter.scan_content_leaks("README.md", "ghp_ (prefix); ~/Documents"), [])

    def test_empty_git_overrides_survive_environment_restore(self):
        from unittest.mock import patch

        overrides = {
            "GIT_CONFIG_COUNT": "2",
            "GIT_CONFIG_KEY_0": "gatewaytest.empty",
            "GIT_CONFIG_VALUE_0": "",
            "GIT_CONFIG_KEY_1": "gatewaytest.label",
            "GIT_CONFIG_VALUE_1": "中文测试",
        }
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, overrides):
            # Windows 恢复空字符串后，默认继承的原生环境可能丢失该键。
            with patch.dict(os.environ, {"GATEWAY_TEST": "1"}):
                pass
            repo, raw = self._create_sample_repo(Path(tmp))
            for key, value in (("empty", ""), ("label", "中文测试")):
                result = exporter._run_git(repo, ["config", "--get", f"gatewaytest.{key}"])
                self.assertEqual(result.stdout.rstrip("\r\n"), value)
            out = Path(tmp) / "out"
            exporter.export_release_tree(repo, out)
            self.assertEqual((out / "gw_core/build.rs").read_bytes(), raw["gw_core/build.rs"])

    def _create_sample_repo(self, base: Path) -> tuple[Path, dict[str, bytes]]:
        repo = base / "repo"
        repo.mkdir()
        _git(repo, "init")
        _git(repo, "config", "user.email", "ci@example.test")
        _git(repo, "config", "user.name", "CI Test")
        _git(repo, "config", "core.autocrlf", "false")

        # 刻意包含 LF 与 CRLF 混合原始字节，验证导出逐字节保留不做行尾转换
        gw_core_raw = {
            "gw_core/Cargo.toml": b'[package]\nname = "gw_core"\nversion = "0.1.0"\n',
            "gw_core/Cargo.lock": b"# lock\nversion = 4\n",
            "gw_core/build.rs": b"fn main() {\r\n    println!(\"cargo:rerun-if-changed=src\");\r\n}\r\n",
            "gw_core/shared_rules.json": b'{"rules": []}\n',
            "gw_core/src/lib.rs": b"pub fn build_info() {}\n",
            "gw_core/src/sub/extra.rs": b"pub fn helper() {}\n",
        }
        def team_fixture(name: str, roles: tuple[str, ...]) -> bytes:
            stages = [
                {"role": role, "readonly": role != "executor",
                 "parallel": name == "large_task" and role in {"executor", "reviewer"}}
                for role in roles
            ]
            return json.dumps({"name": name, "description": "sample", "stages": stages}).encode("utf-8")

        all_roles = ("macro_planner", "planner", "executor", "reviewer")
        allowed_files: dict[str, bytes] = {
            **gw_core_raw,
            ".gitignore": b"data/\n.venv/\n",
            ".github/ISSUE_TEMPLATE/bug_report.md": b"# public\n",
            ".github/ISSUE_TEMPLATE/feature_request.md": b"# public\n",
            ".github/PULL_REQUEST_TEMPLATE.md": b"# public\n",
            "CODE_OF_CONDUCT.md": b"# public\n",
            "README_EN.md": b"# public\n",
            "workflows/gemini-team.md": b"# public\n",
            "LICENSE": b"MIT License\n",
            "SECURITY.md": b"# Security\n",
            "CONTRIBUTING.md": b"# Contributing\n",
            "THIRD_PARTY_NOTICES": b"# Notices\n",
            "README.md": b"# Gemini Gateway\n",
            "config.local.example.json": b"{}\n",
            "projects.example.json": b'{"projects": {"demo": "<WORKSPACE>/demo"}}\n',
            "requirements.in": b"uvicorn>=0.30.0\n",
            "requirements.txt": b"uvicorn==0.55.0\n",
            "gw_core/pyproject.toml": b'[project]\nname = "gw_core"\nrequires-python = ">=3.12,<3.13"\n',
            "native_build.py": b"# gate\n",
            "workflow_guides.py": b'DEFAULT = "GeminiGateway"\n',
            "workflows/dual-team.md": b"---\nname: dual-team\nsummary: ok\n---\n# ok\n",
            "skills/gemini-gateway/SKILL.md": b"---\nname: gemini-gateway\ndescription: thin\n---\n",
            "skills/gw-orchestrator/SKILL.md": b"---\nname: gw-orchestrator\ndescription: sample\n---\n",
            "skills/gw-orchestrator/templates/roles_catalog.json": json.dumps({"roles": {
                role: {"adapter": "auto", "reference": f"skills/gw-orchestrator/references/{role}.md",
                       "description": role}
                for role in all_roles
            }}).encode("utf-8"),
            **{f"skills/gw-orchestrator/references/{role}.md": f"# {role}\n".encode("utf-8") for role in all_roles},
            "skills/gw-orchestrator/templates/teams/daily_lite.yaml": team_fixture("daily_lite", all_roles[1:]),
            "skills/gw-orchestrator/templates/teams/large_task.yaml": team_fixture("large_task", all_roles),
            "docs/DEV_QUALITY_GATE.md": b"# Gate\n",
            "Install.cmd": b"@echo off\r\n",
            "Uninstall.cmd": b"@echo off\r\n",
            "setup.ps1": b"# setup\n",
            "launch-v3.ps1": b"# launch\n",
            "scripts/upgrade_state_backup.py": b"# lifecycle\n",
        }
        # 这些禁止文件即便误入 git commit 或滞留在工作区，也绝不能进入导出树
        forbidden_in_commit = {
            "docs/OPTIMIZATION_DECISION_LOG.md": b"# internal decision log\n",
            "config.local.json": b'{"secret": "x"}\n',
            "projects.json": b'{"active": "real"}\n',
            "projects.json.lock": b"",
            "data/oauth.json": b"{}\n",
            "data-gpt/oauth.json": b"{}\n",
            "runtime/state.json": b"{}\n",
            ".gateway_state.db": b"sqlite",
            ".venv/Scripts/python.exe": b"MZ",
            "native-host/gw_host.exe": b"MZ",
            "docs/baselines/wave1.json": b"{}\n",
            "scripts/sync-to-runtime.cmd": b"@echo off\r\necho C:\\example\\gateway\r\n",
            "scripts/sync-to-runtime.ps1": b"# local runtime sync\n",
            "scripts/sync-to-runtime.py": b"# local runtime sync alias\n",
            "scripts/sync_to_runtime.py": b"# local runtime sync\n",
            "tests/test_runtime_sync.py": b"# local runtime sync test\n",
        }
        for rel, content in {**allowed_files, **forbidden_in_commit}.items():
            path = repo / Path(*rel.split("/"))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)

        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "initial fixture")
        return repo, gw_core_raw

    def test_overwrite_guards_and_staging(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, _ = self._create_sample_repo(base)
            other = base / "other"
            other.mkdir()
            sentinel = other / "user.txt"
            sentinel.write_text("keep")
            # 即使保护回归，也绝不真的删除测试源仓或覆盖用户目录。
            with patch.object(exporter.shutil, "rmtree", side_effect=AssertionError("unsafe delete")):
                for path in (base, repo, repo / "child", other):
                    with self.subTest(path=path), self.assertRaises(exporter.ExportAuditError):
                        exporter.export_release_tree(repo, path, overwrite=True)
            self.assertEqual(sentinel.read_text(), "keep")
            out = base / "tree"
            exporter.export_release_tree(repo, out)
            (out / "README.md").write_text("previous")
            with patch.object(exporter, "audit_exported_tree", side_effect=exporter.ExportAuditError("audit")):
                with self.assertRaisesRegex(exporter.ExportAuditError, "audit"):
                    exporter.export_release_tree(repo, out, overwrite=True)
            self.assertEqual((out / "README.md").read_text(), "previous")
            exporter.export_release_tree(repo, out, overwrite=True)
            self.assertNotEqual((out / "README.md").read_text(), "previous")

    def test_nested_secrets_and_unmigrated_components_never_ship(self):
        for name in ("CONFIG.local.json", "Projects.json", "credentials.json", ".env", ".env.dev",
                     "secret.db", "data.sqlite", "data.sqlite3-wal", "cache.sqlite.old.json"):
            with self.subTest(name=name):
                self.assertIsNotNone(exporter.forbidden_reason(f"tests/fixtures/{name}"))
        for path in ("extension/manifest.json", "native-host/register.ps1", "native-host/gw_host_rs/src/main.rs"):
            self.assertTrue(exporter.is_whitelisted(path))
        for path in ("native-host/gw_host.exe", "native-host/com.gemini_gateway.host.json", "native-host/gw_host_rs/target/release/gw_host.exe"):
            self.assertFalse(exporter.is_whitelisted(path))

    def test_shared_sensitive_paths_apply_at_every_depth(self):
        rules = json.loads((ROOT / "gw_core/shared_rules.json").read_text(encoding="utf-8"))
        samples = [
            *rules["sensitive_exact_names"], *rules["sensitive_subpaths"],
            *(prefix + ".json" for prefix in rules["sensitive_prefixes"]),
            *("sample" + suffix for suffix in rules["sensitive_suffixes"]),
        ]
        for name in samples:
            with self.subTest(name=name):
                rel = "tests/fixtures/" + name
                self.assertIsNotNone(exporter.forbidden_reason(rel))
                self.assertIsNotNone(exporter.forbidden_reason(rel.upper().replace("/", "\\")))
        for rel in ("config.local.example.json", "projects.example.json", "tests/fixtures/config.json",
                    "tests/not.docker/config.json", "skills/test/id_rsa_notes.json"):
            with self.subTest(safe=rel):
                self.assertTrue(exporter.is_whitelisted(rel))

    def test_git_export_excludes_shared_secrets_and_audit_cli_rejects_reinjection(self):
        paths = (
            "tests/fixtures/auth.json", "skills/example/oauth_creds.json",
            "admin_static/demo/refresh_tokens.json", "tests/a/b/tokens.json",
            "tests/uppercase/AUTH.JSON",
            "tests/fixtures/.docker/config.json", "skills/example/id_ed25519.json",
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo, _ = self._create_sample_repo(Path(tmp))
            for rel in paths:
                path = repo / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"{}\n")
            _git(repo, "add", "-f", "--", *paths)
            _git(repo, "commit", "-m", "synthetic sensitive basenames and subpaths")
            out = Path(tmp) / "exported"
            report = exporter.export_release_tree(repo, out)
            self.assertTrue((out / "config.local.example.json").is_file())
            self.assertTrue((out / "projects.example.json").is_file())
            for rel in paths:
                with self.subTest(excluded=rel):
                    self.assertIn(rel, report["excluded_paths"])
                    self.assertFalse((out / rel).exists())

            cmd = [sys.executable, "-B", str(ROOT / "scripts/export_release_tree.py"), "--audit-only", str(out)]
            clean = subprocess.run(cmd, env=os.environ.copy(), capture_output=True)
            self.assertEqual(clean.returncode, 0, clean.stderr)
            for rel in paths:
                path = out / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"{}\n")
            audited = subprocess.run(cmd, env=os.environ.copy(), capture_output=True)
            self.assertEqual(audited.returncode, 1, audited.stderr)
            for rel in paths:
                with self.subTest(rejected=rel):
                    self.assertIn(rel.encode("ascii"), audited.stderr)

    def test_clean_commit_export_preserves_gw_core_raw_bytes_and_excludes_forbidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, gw_core_raw = self._create_sample_repo(base)
            out = base / "exported"

            # 工作区脏时默认拒绝导出（fail-closed）
            (repo / "dirty_untracked.tmp").write_text("dirty", encoding="utf-8")
            with self.assertRaises(exporter.ExportAuditError):
                exporter.export_release_tree(repo, out)
            (repo / "dirty_untracked.tmp").unlink()

            report = exporter.export_release_tree(repo, out, ref="HEAD", overwrite=True)
            self.assertTrue(report["ok"])

            # 验证 gw_core 所有构建输入逐字节一致，且 src_hash 与 native_build.py 完全一致
            for rel, raw_bytes in gw_core_raw.items():
                exported_file = out / Path(*rel.split("/"))
                self.assertEqual(exported_file.read_bytes(), raw_bytes, f"raw bytes changed: {rel}")

            expected_hash = native_build.expected_gw_core_src_hash(repo / "gw_core")
            self.assertEqual(report["gw_core_src_hash"], expected_hash)
            self.assertEqual(native_build.expected_gw_core_src_hash(out / "gw_core"), expected_hash)

            # 断言全部强制禁止项均不存在于导出树（含仅限本机开发仓的同步脚本与测试）
            must_not_exist = (
                "docs/OPTIMIZATION_DECISION_LOG.md",
                "config.local.json",
                "projects.json",
                "projects.json.lock",
                "data",
                "data-gpt",
                "runtime",
                ".gateway_state.db",
                ".venv",
                "native-host/gw_host.exe",
                ".git",
                "scripts/sync-to-runtime.cmd",
                "scripts/sync-to-runtime.ps1",
                "scripts/sync-to-runtime.py",
                "scripts/sync_to_runtime.py",
                "tests/test_runtime_sync.py",
            )
            for rel in must_not_exist:
                self.assertFalse((out / Path(*rel.split("/"))).exists(), f"should be excluded: {rel}")

            # 独立包体审计同样通过
            audit = exporter.audit_exported_tree(out)
            self.assertTrue(audit["ok"])

    def test_audit_rejects_every_forbidden_artifact_when_injected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, _ = self._create_sample_repo(base)
            out = base / "exported"
            exporter.export_release_tree(repo, out, ref="HEAD", overwrite=True)

            forbidden_samples = (
                "docs/OPTIMIZATION_DECISION_LOG.md",
                "config.local.json",
                "projects.json",
                "projects.json.lock",
                "data/leak.txt",
                "data-gpt/leak.txt",
                "runtime/run.pid",
                ".gateway_state.db",
                ".venv/pyvenv.cfg",
                "native-host/gw_host.exe",
                ".git/HEAD",
                "tests/__PYCACHE__/cached.py",
                "Config.Local.Json",
                "scripts/sync-to-runtime.cmd",
                "scripts/sync-to-runtime.ps1",
                "scripts/sync-to-runtime.py",
                "scripts/sync_to_runtime.py",
                "tests/test_runtime_sync.py",
            )
            for rel in forbidden_samples:
                with self.subTest(injected=rel):
                    injected = out / Path(*rel.split("/"))
                    injected.parent.mkdir(parents=True, exist_ok=True)
                    injected.write_bytes(b"leak")
                    try:
                        with self.assertRaises(exporter.ExportAuditError):
                            exporter.audit_exported_tree(out)
                    finally:
                        injected.unlink()
                        parent = injected.parent
                        while parent != out and not any(parent.iterdir()):
                            parent.rmdir()
                            parent = parent.parent

    def test_required_workflow_and_orchestrator_assets_must_exist_in_export(self):
        required_assets = (
            "workflows/dual-team.md",
            "skills/gw-orchestrator/SKILL.md",
            "skills/gw-orchestrator/references/macro_planner.md",
            "skills/gw-orchestrator/references/planner.md",
            "skills/gw-orchestrator/references/executor.md",
            "skills/gw-orchestrator/references/reviewer.md",
            "skills/gw-orchestrator/templates/roles_catalog.json",
            "skills/gw-orchestrator/templates/teams/daily_lite.yaml",
            "skills/gw-orchestrator/templates/teams/large_task.yaml",
        )
        for rel in required_assets:
            with self.subTest(whitelist=rel):
                self.assertIn(rel, exporter.REQUIRED_EXPORT_PATHS)
                self.assertIsNone(exporter.forbidden_reason(rel))
                self.assertTrue(exporter.is_whitelisted(rel))

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, _ = self._create_sample_repo(base)
            out = base / "exported"
            exporter.export_release_tree(repo, out, ref="HEAD", overwrite=True)

            # 缺失任一必需工作流或编排资源，包体审计须精确报告该路径
            for rel in required_assets:
                with self.subTest(missing_in_audit=rel):
                    target = out / Path(*rel.split("/"))
                    backup = target.read_bytes()
                    target.unlink()
                    try:
                        with self.assertRaisesRegex(exporter.ExportAuditError, re.escape(rel)):
                            exporter.audit_exported_tree(out)
                    finally:
                        target.write_bytes(backup)

            # 源提交缺少必需资源时，导出门禁也必须阻断
            missing = "skills/gw-orchestrator/templates/teams/daily_lite.yaml"
            _git(repo, "rm", missing)
            _git(repo, "commit", "-m", "drop daily_lite template")
            with self.assertRaisesRegex(exporter.ExportAuditError, re.escape(missing)):
                exporter.export_release_tree(repo, base / "exported_missing", ref="HEAD")

    def test_full_tree_content_desensitization_scan_and_allowlist(self):
        # 导出脚本自身经过全树内容扫描必须零误报
        exporter_src = (ROOT / "scripts" / "export_release_tree.py").read_text(encoding="utf-8")
        self.assertEqual(exporter.scan_content_leaks("scripts/export_release_tree.py", exporter_src), [])

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, _ = self._create_sample_repo(base)
            out = base / "exported"
            exporter.export_release_tree(repo, out, ref="HEAD", overwrite=True)

            # 合法占位符、系统保护目录常量、第三方厂商名及 tests/ 夹具必须被精准放行
            safe_injections = {
                "README.md": (
                    "# Guide\n"
                    'Use "C:\\path\\to\\your-project" or C:\\Work\\demo-app.\n'
                    "Demo host: https://demo.ts.net and https://node.example.ts.net\n"
                    "Contact: bench@example.com or ci@example.invalid\n"
                    "Tooling: uv by Astral Software Inc. (https://docs.astral.sh/uv/)\n"
                ),
                "admin/system_guard.py": (
                    'SYSTEM_DIRS = (r"C:\\Users", r"C:\\Windows", '
                    'r"C:\\Program Files", r"C:\\Program Files (x86)", r"C:\\ProgramData")\n'
                ),
                "tests/test_fixture.py": 'HOST = "demo.ts.net"',
            }
            for rel, content in safe_injections.items():
                path = out / Path(*rel.split("/"))
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            self.assertTrue(exporter.audit_exported_tree(out)["ok"])

            # 全树测试夹具、脚本、文档/配置模板/源码中任何真实泄露都必须被拦截（使用纯虚拟内部标识验证外置黑名单规则）
            from unittest.mock import patch

            leak_cases = (
                ("tests/test_fixture.py", "host = 'private.tail123." + "ts.net'", r"\.ts\.net"),
                ("tests/fixtures/sample.json", '{"email":"user@' + 'mail.corp.com"}', "个人邮箱"),
                ("scripts/find_tailscale.ps1", 'Write-Host "Z\x3a\\sample\\project"\n', "本机盘符路径"),
                ("config.py", 'USER_HOME = r"Z\x3a\\Users\\sample\\secrets"\n', "本机盘符路径"),
                ("config.local.example.json", '{"custom_model": "ACME-9.9 ProjectZephyr"}\n', "内部标识"),
                ("config.py", 'DEMO_INTERNAL_TAG = "ProjectZephyr-Next"\n', "内部标识"),
                ("README.md", "Public URL: https://sample.tail8a9b.\x74s.net\n", r"\.ts\.net"),
                ("docs/DEV_QUALITY_GATE.md", "Owner: owner@\x6dail.corp.com\n", "个人邮箱"),
                ("projects.example.json", '{"projects": {"demo": "C:\\\\path\\\\to\\\\your-project"}}\n', "具体盘符路径"),
            )
            with patch.dict(os.environ, {"GW_EXPORT_FORBIDDEN_TERMS": "ACME-9.9,ProjectZephyr"}):
                for rel, payload, expected_pattern in leak_cases:
                    with self.subTest(leak_file=rel, expected=expected_pattern):
                        target = out / Path(*rel.split("/"))
                        existed = target.exists()
                        backup = target.read_bytes() if existed else None
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_text(payload, encoding="utf-8")
                        try:
                            with self.assertRaisesRegex(exporter.ExportAuditError, expected_pattern):
                                exporter.audit_exported_tree(out)
                        finally:
                            if existed and backup is not None:
                                target.write_bytes(backup)
                            else:
                                target.unlink(missing_ok=True)

    def test_release_lockfile_manifest_zip_and_sha256sums(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, _ = self._create_sample_repo(base)
            out = base / "exported"
            exporter.export_release_tree(repo, out, ref="HEAD", overwrite=True)

            wheelhouse = out / "wheelhouse"
            wheelhouse.mkdir()
            gw_whl = _make_dummy_wheel(wheelhouse, "gw_core", "0.1.0", "cp312-cp312-win_amd64")
            _make_dummy_wheel(wheelhouse, "uvicorn", "0.55.0", "py3-none-any")

            manifest = exporter.build_release_manifest(
                out,
                version="1.3.0",
                tag="v1.3.0",
                commit="abcdef1234567890",
            )
            self.assertEqual(manifest["version"], "1.3.0")
            self.assertEqual(manifest["tag"], "v1.3.0")
            self.assertEqual(manifest["gw_core"]["wheel_filename"], gw_whl.name)
            self.assertEqual(manifest["gw_core"]["wheel_tag"], "cp312-cp312-win_amd64")
            self.assertEqual(manifest["gw_core"]["py_abi"], "cp312")
            self.assertEqual(manifest["gw_core"]["profile"], "release")
            self.assertEqual(manifest["gw_core"]["protocol_version"], 1)
            self.assertEqual(
                manifest["gw_core"]["src_hash"],
                native_build.expected_gw_core_src_hash(out / "gw_core"),
            )
            expected_whl_sha = hashlib.sha256(gw_whl.read_bytes()).hexdigest()
            self.assertEqual(manifest["gw_core"]["wheel_sha256"], expected_whl_sha)

            lock_text = (out / "requirements-win-amd64.lock.txt").read_text(encoding="utf-8")
            self.assertIn("gw-core==0.1.0", lock_text)
            self.assertIn(f"--hash=sha256:{expected_whl_sha}", lock_text)
            self.assertIn("uvicorn==0.55.0", lock_text)

            tools = out / "tools"
            tools.mkdir()
            uv, sha = tools / "uv.exe", tools / "uv.exe.sha256"
            for binary, checksum in ((False, False), (True, False), (False, True), (True, True)):
                if binary:
                    uv.write_bytes(b"uv")
                else:
                    uv.unlink(missing_ok=True)
                if checksum:
                    sha.write_text("0" * 64)
                with self.subTest(binary=binary, checksum=checksum), self.assertRaisesRegex(
                        exporter.ExportAuditError, "uv.exe"):
                    exporter.audit_exported_tree(out, allow_release_artifacts=True)
            sha.write_text(hashlib.sha256(b"uv").hexdigest() + "  uv.exe")
            # 带 release 产物标志位审计应通过，不带时则拒绝意外产物
            self.assertTrue(exporter.audit_exported_tree(out, allow_release_artifacts=True)["ok"])
            with self.assertRaises(exporter.ExportAuditError):
                exporter.audit_exported_tree(out, allow_release_artifacts=False)

            zip_path = base / "dist" / "gemini-gateway-v1.3.0-win-x64.zip"
            zip_info = exporter.create_release_zip(out, zip_path)
            self.assertTrue(zip_info["ok"])
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn(".gitignore", names)
                self.assertIn("release-manifest.json", names)
                self.assertIn("requirements-win-amd64.lock.txt", names)
                self.assertIn(f"wheelhouse/{gw_whl.name}", names)

            sums_path = base / "dist" / "SHA256SUMS.txt"
            entries = exporter.write_sha256sums([zip_path, out / "release-manifest.json", gw_whl], sums_path)
            self.assertEqual(len(entries), 3)
            self.assertIn(f"{zip_info['sha256']}  {zip_path.name}", sums_path.read_text(encoding="utf-8"))

            # ZIP 输出路径不可落入待打包目录内部，冲突多版本 wheel 必须被拦截
            with self.assertRaises(exporter.ExportAuditError):
                exporter.create_release_zip(out, out / "nested.zip")
            _make_dummy_wheel(wheelhouse, "uvicorn", "0.56.0", "py3-none-any")
            with self.assertRaises(exporter.ExportAuditError):
                exporter.build_win_x64_lockfile(wheelhouse, out / "conflict.lock.txt")

    def test_export_non_head_ref_succeeds_even_when_head_gw_core_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, gw_core_raw = self._create_sample_repo(base)
            old_sha = _git(repo, "rev-parse", "HEAD").strip()
            # 在新提交里改动 gw_core，验证导出旧 ref 不会误与当前 HEAD 工作区比对
            (repo / "gw_core" / "src" / "lib.rs").write_bytes(b"pub fn build_info() { /* v2 */ }\n")
            _git(repo, "add", "gw_core/src/lib.rs")
            _git(repo, "commit", "-m", "bump gw_core")

            out = base / "exported_old"
            report = exporter.export_release_tree(repo, out, ref=old_sha, overwrite=True)
            self.assertTrue(report["ok"])
            self.assertEqual((out / "gw_core" / "src" / "lib.rs").read_bytes(), gw_core_raw["gw_core/src/lib.rs"])

    def test_ci_and_release_workflows_define_required_gates(self):
        import run_public_tests

        # 新增公开模块/脚本/原生源码必须被白名单规则覆盖，且 gw_core/src/git_log.rs 走原字节保留
        for rel in (
            "admin_static/v2/features/settings/workflows_panel.js",
            "gw_core/src/git_log.rs",
            "scripts/run_public_tests.py",
            "scripts/ruff_diff_gate.py",
            "tests/test_run_coverage.py",
        ):
            with self.subTest(whitelisted=rel):
                self.assertIsNone(exporter.forbidden_reason(rel))
                self.assertTrue(exporter.is_whitelisted(rel))
        self.assertTrue(exporter.is_gw_core_raw_input("gw_core/src/git_log.rs"))

        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        contrib_text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        for token in (
            "windows-latest",
            "$PSNativeCommandUseErrorActionPreference = $true",
            "core.autocrlf false",
            "uv python install 3.12",
            "native_build.py --check",
            "export_release_tree.py",
            "scripts\\run_public_tests.py",
            "Push-Location $exportDir",
            "New-Item -ItemType Junction -Path $exportVenv -Target $workspaceVenv",
            "[IO.Directory]::Delete($exportVenv)",
            "cargo test --manifest-path gw_core\\Cargo.toml --locked",
            "cargo clippy --manifest-path gw_core\\Cargo.toml --locked --all-targets -- -D warnings",
            "native-host\\gw_host_rs\\Cargo.toml",
            "node --check",
            "scripts/ruff_diff_gate.py",
            "ubuntu-latest",
            "Swatinem/rust-cache@v2",
            "timeout-minutes:",
            '"ruff>=0.8,<1.0"',
            "core.quotepath=false",
            "'HEAD~1'",
        ):
            self.assertIn(token, ci_text)
        # CI 与 CONTRIBUTING 共用单源公开测试入口，不再各自维护易漂移的手写清单
        self.assertIn("scripts\\run_public_tests.py", contrib_text)

        # P2-4: ci.yml 与 release.yml 的 4 处导出/审计步骤均注入 GW_EXPORT_FORBIDDEN_TERMS，
        # 且导出 --output 调用行不含 --json（以免破坏 stdout/CI 日志或误导解析）。
        release_text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        forbidden_env_token = "GW_EXPORT_FORBIDDEN_TERMS: ${{ secrets.GW_EXPORT_FORBIDDEN_TERMS }}"
        self.assertEqual(ci_text.count(forbidden_env_token), 2)
        self.assertEqual(release_text.count(forbidden_env_token), 2)
        for wf_name, wf_text in (("ci.yml", ci_text), ("release.yml", release_text)):
            lines = wf_text.splitlines()
            for idx, line in enumerate(lines):
                if "export_release_tree.py" in line:
                    block = "\n".join(lines[idx:idx + 5])
                    if "--output" in block:
                        # 仅检查该命令自身的续行（直到不以反斜杠/反引号结尾）
                        cmd_lines = [line]
                        j = idx + 1
                        while j < len(lines) and cmd_lines[-1].rstrip().endswith(("`", "\\")):
                            cmd_lines.append(lines[j])
                            j += 1
                        cmd = "\n".join(cmd_lines)
                        with self.subTest(workflow=wf_name, cmd=cmd):
                            self.assertNotIn("--json", cmd)
        # P1-D & P2-3: release.yml 显式固定 uv 版本并校验发布版本号与 config.py GATEWAY_VERSION 一致
        self.assertIn('version: "0.13.9"', release_text)
        self.assertIn("GATEWAY_VERSION", release_text)

        # 验证单源公开测试发现：保留核心公开回归与混合模块中的公开用例，只剔除私有资产用例
        _, included, excluded = run_public_tests.discover_public_suite(ROOT)
        included_modules = {tid.split(".", 1)[0] for tid in included}
        for mod in (
            "test_dual_port_and_bootstrap",
            "test_hardening_bootstrap_origin",
            "test_hardening_config_and_migration",
            "test_hardening_oauth_and_auth",
            "test_personal_gateway_update",
            "test_perf_plan_regressions",
            "test_dot_wakeup",
            "test_workflow_guides",
            "test_admin_workflow_checks",
            "test_release_export_and_skill",
            "test_installer_and_lifecycle",
            "test_architecture_guards",
            "test_doc_consistency",
            "test_quality_gates",
            "test_deferred_auto_restart",
            "test_full_audit_track_a",
            "test_phase3_cockpit_single_port",
        ):
            self.assertIn(mod, included_modules)
        for priv_mod in run_public_tests.PRIVATE_ONLY_MODULES:
            self.assertNotIn(priv_mod, included_modules)
        for priv_tid in run_public_tests.PRIVATE_ONLY_TESTS:
            self.assertNotIn(priv_tid, included)
        self.assertTrue(excluded)

        rel_text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_call:", ci_text)
        self.assertIn("uses: ./.github/workflows/ci.yml", rel_text)
        self.assertIn("needs: regression", rel_text)
        self.assertIn("if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')", rel_text)
        for token in (
            "windows-latest",
            "$PSNativeCommandUseErrorActionPreference = $true",
            "INPUT_VERSION",
            "id-token: write",
            "attestations: write",
            "core.autocrlf false",
            "uv python install 3.12",
            "export_release_tree.py",
            "CARGO_TARGET_DIR",
            "Swatinem/rust-cache@v2",
            "LICENSE-THIRD-PARTY",
            "timeout-minutes:",
            "--release",
            "--locked",
            "cp312-cp312-win_amd64",
            "--require-hashes",
            "release-manifest.json",
            "SHA256SUMS.txt",
            "actions/attest-build-provenance@v2",
            "fail_on_unmatched_files: true",
            "native_build.py",
            "Expand-Archive -LiteralPath $env:ZIP_PATH",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $setup -ProjectDir $project -SkipFunnel",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $setup -Uninstall",
            "mcp_busy_30s",
            "update_busy",
            "project_root",
            "--expected-project $project",
            "--expected-file sample.py",
            "--expected-contains $marker",
            "Get-Process -Id $instancePid",
            "verify_all.py",
            "-Uninstall",
            "GW_NO_BROWSER: \"1\"",
            "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\GeminiGateway-<id>",
        ):
            self.assertIn(token, rel_text)
        # 隔离冒烟必须经由 Windows PowerShell 5.1 调用 setup.ps1，禁止回退到 pwsh 7
        self.assertNotIn("pwsh -NoProfile -File $setup", rel_text)

    def test_verify_all_expected_project_file_and_marker_checks(self):
        import contextlib
        import io
        import verify_all

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj_ok = root / "proj_ok"
            proj_wrong = root / "proj_wrong"
            proj_ok.mkdir()
            proj_wrong.mkdir()
            marker = "GW_SMOKE_MARKER_TEST_99"

            def _run_case(argv, listed_resp, read_resp):
                args = verify_all.parse_args(argv)
                verify_all.ok_count = 0
                verify_all.fail_count = 0
                called_reads = []

                def fake_call(_idx, name, tool_args):
                    if name == "list_files":
                        return listed_resp
                    if name == "read_file":
                        called_reads.append(tool_args)
                        return read_resp
                    raise AssertionError(f"unexpected tool call: {name}")

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    sample = verify_all._verify_project_and_sample(fake_call, args)
                return sample, verify_all.ok_count, verify_all.fail_count, called_reads, buf.getvalue()

            ok_listed = {
                "ok": True,
                "root": str(proj_ok),
                "count": 2,
                "entries": [
                    {"type": "file", "path": "empty.txt", "size": 0},
                    {"type": "file", "path": "sample.py", "size": 48},
                ],
            }
            ok_read = {"ok": True, "content": f"MARKER = '{marker}'\ndef sample():\n    return 42\n", "total_lines": 3}

            # 1) 完全匹配：项目路径、目标文件与唯一标记均通过
            sample, ok_c, fail_c, reads, out = _run_case(
                ["--expected-project", str(proj_ok), "--expected-file", "sample.py", "--expected-contains", marker],
                ok_listed,
                ok_read,
            )
            self.assertEqual(sample, "sample.py")
            self.assertGreater(ok_c, 0)
            self.assertEqual(fail_c, 0, out)
            self.assertEqual(reads[0]["rel_path"], "sample.py")

            for rel, expected in ((".gitignore", ".gitignore"), ("././.gitignore", ".gitignore"),
                                  (r".\.github\workflows\ci.yml", ".github/workflows/ci.yml")):
                listing = {**ok_listed, "count": 1, "entries": [{"type": "file", "path": rel, "size": 8}]}
                for argv in ([], ["--expected-file", rel]):
                    with self.subTest(rel=rel, argv=argv):
                        sample, _, failures, reads, out = _run_case(argv, listing, ok_read)
                        self.assertEqual(failures, 0, out)
                        self.assertEqual(sample, expected)
                        self.assertEqual([call["rel_path"] for call in reads], [expected])

            # 2) 指向错误项目：--expected-project 不匹配必须失败
            _, _, fail_wrong_proj, _, out_proj = _run_case(
                ["--expected-project", str(proj_ok), "--expected-file", "sample.py", "--expected-contains", marker],
                {**ok_listed, "root": str(proj_wrong)},
                ok_read,
            )
            self.assertGreater(fail_wrong_proj, 0, out_proj)

            # 3) 缺少目标文件：不得静默回退到其他文件，必须失败
            _, _, fail_missing_file, reads_missing, out_file = _run_case(
                ["--expected-project", str(proj_ok), "--expected-file", "sample.py", "--expected-contains", marker],
                {"ok": True, "root": str(proj_ok), "count": 1, "entries": [{"type": "file", "path": "other.py", "size": 20}]},
                {"ok": False, "error": "not found"},
            )
            self.assertGreater(fail_missing_file, 0, out_file)
            self.assertEqual(reads_missing[0]["rel_path"], "sample.py")

            # 4) 缺少唯一标记：read_file 成功但内容不含标记必须失败
            _, _, fail_missing_marker, _, out_marker = _run_case(
                ["--expected-project", str(proj_ok), "--expected-file", "sample.py", "--expected-contains", marker],
                ok_listed,
                {"ok": True, "content": "def sample():\n    return 42\n", "total_lines": 2},
            )
            self.assertGreater(fail_missing_marker, 0, out_marker)

            # 5) 默认兼容模式（未传 --expected-*）：跳过 0 字节文件，优先选非空文件
            sample_def, _, fail_def, reads_def, out_def = _run_case([], ok_listed, ok_read)
            self.assertEqual(sample_def, "sample.py")
            self.assertEqual(fail_def, 0, out_def)
            self.assertEqual(reads_def[0]["rel_path"], "sample.py")

    def test_ruff_diff_gate_parsing_and_filtering(self):
        import ruff_diff_gate as gate

        self.assertEqual(gate.parse_unified_diff_lines(""), {})
        diff_text = (
            "--- /dev/null\n"
            "+++ b/scripts/added.py\n"
            "@@ -0,0 +1,3 @@\n"
            "+a = 1\n+b = 2\n+c = 3\n"
            "--- a/admin/mod.py\n"
            "+++ b/admin/mod.py\n"
            "@@ -5,2 +5,0 @@\n"
            "-old1\n-old2\n"
            "@@ -20 +18,2 @@\n"
            "+x = 1\n+y = 2\n"
            "--- a/obsolete.py\n"
            "+++ /dev/null\n"
            "@@ -1,4 +0,0 @@\n"
            "-gone\n"
            "--- a/old_name.py\n"
            "+++ b/pkg/renamed_模块.py\n"
            "@@ -10 +10 @@\n"
            "+val = 1\n"
            "--- a/win.py\n"
            '+++ "b/sub\\win path.py"\t2026-12-18\n'
            "@@ -1 +1 @@\n"
            "+z = 1\n"
            "--- a/delete_only.py\n"
            "+++ b/delete_only.py\n"
            "@@ -1,2 +0,0 @@\n"
            "-del1\n-del2\n"
        )
        parsed = gate.parse_unified_diff_lines(diff_text)
        self.assertEqual(
            parsed,
            {
                "scripts/added.py": {1, 2, 3},
                "admin/mod.py": {18, 19},
                "pkg/renamed_模块.py": {10},
                "sub/win path.py": {1},
            },
        )

        diags = [
            {"filename": str(ROOT / "admin/mod.py"), "code": "F401", "location": {"row": 18, "column": 1}},
            {"filename": str(ROOT / "admin/mod.py"), "code": "F841", "location": {"row": 12, "column": 1}},
            {"filename": str(ROOT / "admin/mod.py"), "code": "B023", "location": {"row": 17}, "end_location": {"row": 19}},
            {"filename": str(ROOT / "untouched.py"), "code": "F401", "location": {"row": 1, "column": 1}},
        ]
        hits = gate.filter_diff_violations(diags, parsed, ROOT)
        self.assertEqual([h["code"] for h in hits], ["F401", "B023"])
        self.assertTrue(all(h["_rel"] == "admin/mod.py" for h in hits))

    def test_r2_p1_4_forbidden_terms_file_comments_fail_closed_and_gitignore(self):
        from unittest.mock import patch

        # 1) .release_forbidden_terms 同时存在于 .gitignore 与 FORBIDDEN_EXACT_PATHS
        gitignore_lines = [
            line.strip()
            for line in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertIn(".release_forbidden_terms", gitignore_lines)
        self.assertIn(".release_forbidden_terms", exporter.FORBIDDEN_EXACT_PATHS)

        # 2) # 注释行含逗号不会产生脏词条
        with tempfile.TemporaryDirectory() as tmp:
            rule_file = Path(tmp) / "terms.txt"
            rule_file.write_text(
                "# comment with, commas, should_not_match\n"
                "  # indented, comment, also_ignored\n"
                "RealSecretOne, RealSecretTwo\n",
                encoding="utf-8",
            )
            with patch.dict(
                os.environ,
                {"GW_EXPORT_FORBIDDEN_FILE": str(rule_file), "GW_EXPORT_FORBIDDEN_TERMS": ""},
                clear=False,
            ):
                loaded = exporter._load_extra_forbidden_terms()
                self.assertEqual(loaded, ("RealSecretOne", "RealSecretTwo"))
                self.assertEqual(exporter.scan_content_leaks("README.md", "commas should_not_match also_ignored\n"), [])
                hits = exporter.scan_content_leaks("README.md", "found RealSecretTwo here\n")
                self.assertTrue(any("内部标识" in h for h in hits))
                self.assertNotIn("RealSecretTwo", str(hits))

            # 3) 显式设置 GW_EXPORT_FORBIDDEN_FILE 且文件不存在时 fail-closed 抛出 ExportAuditError
            missing_file = Path(tmp) / "does_not_exist.txt"
            with patch.dict(
                os.environ,
                {"GW_EXPORT_FORBIDDEN_FILE": str(missing_file), "GW_EXPORT_FORBIDDEN_TERMS": ""},
                clear=False,
            ):
                with self.assertRaises(exporter.ExportAuditError):
                    exporter._load_extra_forbidden_terms()


if __name__ == "__main__":
    unittest.main()
