"""从干净 Git 提交按显式白名单导出开源发布树，并执行包体审计与发版元数据生成。

仅使用 Python 标准库，确保在最小 Windows Runner / 离线环境下无需预装业务依赖即可运行。
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Iterable
from email.parser import Parser as EmailParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# 必须原字节保留的 gw_core 构建输入（与 gw_core/build.rs 及 native_build.py 完全对齐）
GW_CORE_FIXED_RAW_PATHS = (
    "gw_core/Cargo.lock",
    "gw_core/Cargo.toml",
    "gw_core/build.rs",
    "gw_core/shared_rules.json",
)

# 显式白名单：精确文件路径
ALLOWED_EXACT_PATHS = frozenset({
    ".gitignore",
    "AGENTS.md",
    ".github/ISSUE_TEMPLATE/bug_report.md",
    ".github/ISSUE_TEMPLATE/feature_request.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    "CODE_OF_CONDUCT.md",
    "README_EN.md",
    "workflows/gemini-team.md",
    "Install.cmd",
    "Uninstall.cmd",
    "agent_dispatch.py",
    "agent_monitor.py",
    "asgi_compression.py",
    "autostart.ps1",
    "autostart_launcher.py",
    "backend_fingerprint.py",
    "cli_presets.py",
    "config.py",
    "exec_guard.py",
    "exec_runner.py",
    "folder_picker.py",
    "fs_backup.py",
    "fs_common.py",
    "fs_git.py",
    "fs_read.py",
    "fs_tools.py",
    "fs_write.py",
    "gateway_host.py",
    "gw_logging.py",
    "jobs.py",
    "launch-v3.ps1",
    "login_throttle.py",
    "main_v3.py",
    "native_build.py",
    "native_ops.py",
    "oauth_provider.py",
    "path_guard.py",
    "process_monitor.py",
    "public_url.py",
    "redact.py",
    "server.py",
    "setup.ps1",
    "verify_all.py",
    "verify_runner.py",
    "win_job.py",
    "win_platform.py",
    "workflow_guides.py",
    "workflow_parser.py",
    "scripts/build_gw_core.ps1",
    "scripts/check_diff_guard_coverage.py",
    "scripts/export_release_tree.py",
    "scripts/find_tailscale.ps1",
    "scripts/ruff_diff_gate.py",
    "scripts/run_coverage.py",
    "scripts/run_public_tests.py",
    "scripts/upgrade_state_backup.py",
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES",
    "config.local.example.json",
    "docs/DEV_QUALITY_GATE.md",
    "docs/INSTALL.md",
    "gw_core/Cargo.lock",
    "gw_core/Cargo.toml",
    "gw_core/build.rs",
    "gw_core/pyproject.toml",
    "gw_core/shared_rules.json",
    "projects.example.json",
    "requirements.in",
    "requirements.txt",
})

# 显式白名单：允许导出的目录前缀及其允许的文件后缀
ALLOWED_PREFIX_SUFFIXES: tuple[tuple[str, frozenset[str]], ...] = (
    (".github/workflows/", frozenset({".yml", ".yaml"})),
    ("admin/", frozenset({".py"})),
    ("admin_static/", frozenset({".html", ".js", ".css", ".svg", ".png", ".json"})),
    ("gw_core/src/", frozenset({".rs"})),
    ("skills/", frozenset({".md", ".json", ".yaml", ".yml", ".txt"})),
    ("tests/", frozenset({".py", ".js", ".mjs", ".json", ".md", ".txt"})),
    ("v3_index/", frozenset({".py"})),
    ("v3_state/", frozenset({".py"})),
    ("workflows/", frozenset({".md"})),
)

# Shared with the public unittest runner: a private-only module has no public cases.
PRIVATE_ONLY_MODULES = {
    "test_check_quick": "Exercises the private check.ps1 development entrypoint",
    "test_phase3_benchmark": "Exercises the private benchmark and its regression budgets",
    "test_tool_latency_report": "Exercises the private analyze_tool_calls report",
    "test_wave1_benchmark_tools": "Exercises the private benchmark and analysis scripts",
    "test_runtime_sync": "依赖私有脚本 scripts/sync_to_runtime.py（未随公开树导出）",
    "test_extension_cockpit_tasks": "依赖私有扩展目录 extension/",
    "test_extension_e1_v2": "依赖私有扩展目录 extension/",
    "test_wave1_extension_origin": "依赖私有扩展目录 extension/",
    "test_wave3_extension": "依赖私有扩展目录 extension/",
    "test_wave3_native_host_rust": "依赖私有二进制 native-host/gw_host.exe",
    "test_wave4_extension_sse": "依赖私有扩展目录 extension/",
    "test_wave_opt_extension": "依赖私有扩展目录 extension/",
}

# 强制禁止清单（双重保险：白名单之外 + 显式黑名单硬阻断）
FORBIDDEN_EXACT_PATHS = frozenset({
    ".env",
    ".gateway_state.db",
    ".release_forbidden_terms",
    "config.local.json",
    "credentials.json",
    "docs/OPTIMIZATION_DECISION_LOG.md",
    "native-host/com.gemini_gateway.host.json",
    "native-host/gw_host.exe",
    "projects.json",
    "projects.json.lock",
    # 仅限作者本机开发仓使用的双仓同步工具与测试，不进入开源发布包
    "scripts/sync-to-runtime.cmd",
    "scripts/sync-to-runtime.ps1",
    "scripts/sync-to-runtime.py",
    "scripts/sync_to_runtime.py",
    *(f"tests/{name}.py" for name in PRIVATE_ONLY_MODULES),
    "tests/test_auto_reload_extension.js",
    "tests/test_project_panel_extension.js",
})

FORBIDDEN_DIR_PREFIXES = (
    ".agent_workspace",
    ".codewhale",
    ".git",
    ".prompts",
    ".pytest_cache",
    ".smart-orchestration",
    ".venv",
    "__pycache__",
    "data",
    "data-gpt",
    "docs/baselines",
    "gw_core/target",
    "extension",
    "native-host",
    "runtime",
    "teams",
    "venv",
)

FORBIDDEN_FILENAME_GLOBS = (
    ".env.*",
    "config.local.json.*",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.sqlite*",
    "*.db-journal",
    "projects.json.*",
    "credentials.json.*",
    "*.exe",
    "*.pyd",
    "*.pyc",
    "*.pyo",
    "*.log",
    "*.bak",
    "*.tmp",
)

# 导出树必须存在的核心开源与构建文件
REQUIRED_EXPORT_PATHS = (
    ".github/ISSUE_TEMPLATE/bug_report.md",
    ".github/ISSUE_TEMPLATE/feature_request.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    "CODE_OF_CONDUCT.md",
    "README_EN.md",
    "workflows/gemini-team.md",
    "CONTRIBUTING.md",
    "Install.cmd",
    "LICENSE",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES",
    "Uninstall.cmd",
    "config.local.example.json",
    "gw_core/Cargo.lock",
    "gw_core/Cargo.toml",
    "gw_core/build.rs",
    "gw_core/pyproject.toml",
    "gw_core/shared_rules.json",
    "gw_core/src/lib.rs",
    "launch-v3.ps1",
    "native_build.py",
    "projects.example.json",
    "requirements.in",
    "requirements.txt",
    "scripts/upgrade_state_backup.py",
    "setup.ps1",
    "skills/gemini-gateway/SKILL.md",
    "skills/gw-orchestrator/SKILL.md",
    "skills/gw-orchestrator/references/macro_planner.md",
    "skills/gw-orchestrator/references/planner.md",
    "skills/gw-orchestrator/references/executor.md",
    "skills/gw-orchestrator/references/reviewer.md",
    "skills/gw-orchestrator/templates/roles_catalog.json",
    "skills/gw-orchestrator/templates/teams/daily_lite.yaml",
    "skills/gw-orchestrator/templates/teams/large_task.yaml",
    "workflow_guides.py",
    "workflows/dual-team.md",
)

RELEASE_ARTIFACT_EXACT_PATHS = frozenset({
    "release-manifest.json",
    "requirements-win-amd64.lock.txt",
    "tools/uv.exe",
    "tools/uv.exe.sha256",
})

_DRIVE_PATH_RE = re.compile(r"(?i)(?:^|[\"' \t\r\n=`(,;（])([A-Z]:[/\\])")
_DRIVE_PATH_INLINE_RE = re.compile(r"(?i)(?:^|(?<=[\"' \t\r\n=`(,;（]))([A-Z]:[/\\])")
_TS_NET_DOMAIN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9-])([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.ts\.net)\b"
)
_EMAIL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}))(?![A-Za-z0-9.-])"
)
# 非分发环境变量与本地规则文件：用于按需注入私有/内部标识黑名单，源码本身不保留任何可还原字面量
_FORBIDDEN_TERMS_ENV = "GW_EXPORT_FORBIDDEN_TERMS"
_FORBIDDEN_TERMS_FILE_ENV = "GW_EXPORT_FORBIDDEN_FILE"
_DEFAULT_LOCAL_FORBIDDEN_FILE = ".release_forbidden_terms"


def _load_extra_forbidden_terms() -> tuple[str, ...]:
    """从非分发环境变量或本地规则文件加载额外禁止导出的内部标识词条。"""
    terms: list[str] = []
    seen: set[str] = set()

    def _add_raw(raw: str) -> None:
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for piece in re.split(r"[,;]+", stripped):
                item = piece.strip()
                if not item or item.startswith("#"):
                    continue
                key = item.lower()
                if key not in seen:
                    seen.add(key)
                    terms.append(item)

    env_val = os.environ.get(_FORBIDDEN_TERMS_ENV, "")
    if env_val.strip():
        _add_raw(env_val)

    file_env = os.environ.get(_FORBIDDEN_TERMS_FILE_ENV, "").strip()
    if file_env:
        rule_path = Path(file_env)
        if not rule_path.is_file():
            raise ExportAuditError(f"{_FORBIDDEN_TERMS_FILE_ENV} 指定的规则文件不存在或不可读: {rule_path}")
        try:
            _add_raw(rule_path.read_text(encoding="utf-8", errors="ignore"))
        except OSError as exc:
            raise ExportAuditError(f"{_FORBIDDEN_TERMS_FILE_ENV} 读取失败 ({rule_path}): {exc}") from exc
    else:
        rule_path = ROOT / _DEFAULT_LOCAL_FORBIDDEN_FILE
        try:
            if rule_path.is_file():
                _add_raw(rule_path.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            pass
    return tuple(terms)


def _compile_forbidden_term_re(terms: Iterable[str]) -> re.Pattern[str] | None:
    cleaned = [str(t).strip() for t in terms if str(t).strip()]
    if not cleaned:
        return None
    joined = "|".join(re.escape(t) for t in cleaned)
    return re.compile(rf"(?i)(?<![A-Za-z0-9_])(?:{joined})(?![A-Za-z0-9_])")

_TEXT_SCAN_SUFFIXES = frozenset({
    ".py", ".ps1", ".cmd", ".bat", ".sh",
    ".js", ".mjs", ".css", ".html", ".svg",
    ".json", ".yaml", ".yml", ".md", ".txt",
    ".toml", ".rs", ".in", ".lock",
})
_TEXT_SCAN_EXACT_NAMES = frozenset({".gitignore", "LICENSE", "THIRD_PARTY_NOTICES"})

# 合法示例占位符路径与系统保护目录常量（统一规范化为小写 POSIX 风格，绝不放行具体用户目录）
_ALLOWED_DRIVE_PATH_EXACT = frozenset({
    "c:/",
    "c:/foo",
    "c:/users",
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
})
_ALLOWED_DRIVE_PATH_PREFIXES = (
    "c:/path/to/",
    "c:/work/",
    "c:/example/",
    "c:/demo/",
    "c:/foo/",
)

# 合法示例与占位符 .ts.net 域名
_ALLOWED_TS_NET_EXACT = frozenset({
    "demo.ts.net",
    "example.ts.net",
    "invalid.ts.net",
    "test.ts.net",
    "node.ts.net",
    "host.ts.net",
})
_ALLOWED_TS_NET_SUFFIXES = (
    ".example.ts.net",
    ".demo.ts.net",
    ".test.ts.net",
    ".invalid.ts.net",
)

# 合法示例与测试占位符邮箱域名（RFC 2606 保留域与内部占位域）
_ALLOWED_EMAIL_DOMAINS = frozenset({
    "example.com",
    "example.org",
    "example.net",
    "example.test",
    "example.invalid",
    "localhost.localdomain",
})
_ALLOWED_EMAIL_DOMAIN_SUFFIXES = (
    ".example",
    ".example.com",
    ".example.org",
    ".example.net",
    ".test",
    ".invalid",
    ".localhost",
    ".local",
    ".internal",
)

# Report only the category and file, never matched credentials or private paths.
_SECRET_OR_HOME_PATTERNS = (
    ("私钥标记", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----")),
    ("访问令牌", re.compile(
        r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
        r"|glpat-[A-Za-z0-9_-]{16,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}"
        r"|xox[baprs]-[A-Za-z0-9-]{12,}|AIza[A-Za-z0-9_-]{35}"
        r"|(?:AKIA|ASIA)[A-Z0-9]{16})"
    )),
    ("Unix 用户目录", re.compile(r"(?<![\w./-])/(?:home|Users)/[\w.-]+")),
)

_WHEEL_TAG_EXPECTED = "cp312-cp312-win_amd64"
_EXPECTED_PROTOCOL_VERSION = 1


def _is_content_scannable(rel_posix: str) -> bool:
    """判定导出树中的文件是否应进入全树内容脱敏扫描（覆盖测试夹具、脚本、配置模板、源码与文档）。"""
    rel = _norm_rel(rel_posix)
    if rel.startswith("wheelhouse/") or rel in RELEASE_ARTIFACT_EXACT_PATHS:
        return False
    if rel in _TEXT_SCAN_EXACT_NAMES:
        return True
    return Path(rel).suffix.lower() in _TEXT_SCAN_SUFFIXES


def _extract_drive_paths(text: str) -> list[str]:
    """按行提取疑似 Windows 绝对盘符路径（保留带空格引号常量，便于区分系统目录与真实路径）。"""
    extracted: list[str] = []
    for line in text.splitlines():
        for match in _DRIVE_PATH_INLINE_RE.finditer(line):
            start = match.start(1)
            quote = line[start - 1] if start > 0 and line[start - 1] in ('"', "'") else ""
            if quote:
                end = line.find(quote, start)
                raw = line[start:] if end < 0 else line[start:end]
                cleaned = raw.strip()
            else:
                tail = line[start:]
                stop = re.search(r"""[\s"'`<>,;)|\]}（）]""", tail)
                raw = tail if stop is None else tail[:stop.start()]
                cleaned = raw.rstrip(".,;:)]}'\"`）")
            if cleaned:
                extracted.append(cleaned)
    return extracted


def _is_allowed_drive_path(raw_path: str) -> bool:
    norm = re.sub(r"[\\/]+", "/", raw_path).lower()
    if norm in _ALLOWED_DRIVE_PATH_EXACT:
        return True
    return any(norm.startswith(prefix) for prefix in _ALLOWED_DRIVE_PATH_PREFIXES)


def _is_allowed_ts_net_domain(domain: str) -> bool:
    host = domain.rstrip(".").lower()
    if host in _ALLOWED_TS_NET_EXACT:
        return True
    return any(host.endswith(suffix) for suffix in _ALLOWED_TS_NET_SUFFIXES)


def _is_allowed_email_domain(domain: str) -> bool:
    host = domain.rstrip(".").lower()
    if host in _ALLOWED_EMAIL_DOMAINS:
        return True
    return any(host.endswith(suffix) for suffix in _ALLOWED_EMAIL_DOMAIN_SUFFIXES)


def scan_content_leaks(
    rel_posix: str,
    text: str,
    *,
    extra_forbidden_terms: Iterable[str] | None = None,
) -> list[str]:
    """对单个导出文本文件执行脱敏扫描（盘符路径、私有 .ts.net、个人邮箱、外部注入内部标识）。"""
    rel = _norm_rel(rel_posix)
    findings: list[str] = []

    if any(not _is_allowed_drive_path(path) for path in _extract_drive_paths(text)):
        findings.append(f"{rel} 包含疑似本机盘符路径")
    if any(not _is_allowed_ts_net_domain(m[1]) for m in _TS_NET_DOMAIN_RE.finditer(text)):
        findings.append(f"{rel} 包含私有 .ts.net 域名")
    if any(not _is_allowed_email_domain(m[2]) for m in _EMAIL_RE.finditer(text)):
        findings.append(f"{rel} 包含疑似个人邮箱")
    for label, pattern in _SECRET_OR_HOME_PATTERNS:
        if pattern.search(text):
            findings.append(f"{rel} 包含{label}")

    terms = _load_extra_forbidden_terms() if extra_forbidden_terms is None else tuple(extra_forbidden_terms)
    term_re = _compile_forbidden_term_re(terms)
    if term_re is not None and term_re.search(text):
        findings.append(f"{rel} 包含禁止导出的内部标识")

    return findings


class ExportAuditError(RuntimeError):
    """导出或包体审计失败。"""


def _norm_rel(rel_path: str) -> str:
    rel = rel_path.replace("\\", "/").lstrip("/")
    if not rel or rel.startswith("../") or "/../" in f"/{rel}/" or rel == "..":
        raise ExportAuditError(f"非法相对路径: {rel_path!r}")
    return rel


def is_gw_core_raw_input(rel_posix: str) -> bool:
    rel = _norm_rel(rel_posix)
    return rel in GW_CORE_FIXED_RAW_PATHS or (rel.startswith("gw_core/src/") and rel.endswith(".rs"))


def _load_sensitive_rules() -> dict[str, tuple[str, ...]]:
    # Trust the exporter's rules, never a --repo ref or the tree being audited.
    path = ROOT / "gw_core" / "shared_rules.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    rules = {}
    for key in ("sensitive_exact_names", "sensitive_prefixes", "sensitive_suffixes", "sensitive_subpaths"):
        values = raw.get(key) if isinstance(raw, dict) else None
        if not isinstance(values, list) or not values or not all(isinstance(v, str) and v.strip() for v in values):
            raise ExportAuditError(f"Invalid shared_rules.json: {key}")
        rules[key] = tuple(v.strip().lower() for v in values)
    return rules


_SENSITIVE = _load_sensitive_rules()
_SENSITIVE_SUBPATHS = tuple("/" + rel for rel in _SENSITIVE["sensitive_subpaths"])
_FORBIDDEN_EXACT_LOWER = frozenset(p.lower() for p in FORBIDDEN_EXACT_PATHS) | frozenset(
    _SENSITIVE["sensitive_exact_names"]
)
_FORBIDDEN_PREFIXES_LOWER = tuple(p.lower() for p in FORBIDDEN_DIR_PREFIXES)


def forbidden_reason(rel_posix: str) -> str | None:
    """若路径命中强制禁止规则，返回原因；否则返回 None（大小写不敏感，适配 Windows）。"""
    rel = _norm_rel(rel_posix)
    # Match path_guard's Windows component normalization without changing the exported path.
    parts_lower = [part.split(":", 1)[0].rstrip(" .").lower() for part in rel.split("/")]
    rel_lower = "/".join(parts_lower)
    if rel_lower in _FORBIDDEN_EXACT_LOWER or ("/" + rel_lower).endswith(_SENSITIVE_SUBPATHS):
        return f"forbidden exact path: {rel}"

    for prefix in _FORBIDDEN_PREFIXES_LOWER:
        if rel_lower == prefix or rel_lower.startswith(prefix + "/"):
            return f"forbidden directory prefix ({prefix}/): {rel}"
    if "__pycache__" in parts_lower or ".git" in parts_lower:
        return f"forbidden path segment: {rel}"

    filename = parts_lower[-1]
    if filename in _FORBIDDEN_EXACT_LOWER:
        return f"forbidden filename: {rel}"
    if filename.endswith(_SENSITIVE["sensitive_suffixes"]) or (
        not filename.endswith(".pub")
        and any(filename == p or filename.startswith(p + ".") for p in _SENSITIVE["sensitive_prefixes"])
    ):
        return f"forbidden sensitive filename: {rel}"
    for pattern in FORBIDDEN_FILENAME_GLOBS:
        if fnmatch.fnmatch(filename, pattern.lower()):
            return f"forbidden filename pattern ({pattern}): {rel}"
    return None


def is_whitelisted(rel_posix: str, *, allow_release_artifacts: bool = False) -> bool:
    """显式白名单判定（与黑名单正交，先拒绝一切未声明路径）。"""
    rel = _norm_rel(rel_posix)
    if allow_release_artifacts and rel in RELEASE_ARTIFACT_EXACT_PATHS:
        return True
    if forbidden_reason(rel) is not None:
        return False

    if allow_release_artifacts:
        if rel.startswith("wheelhouse/") and rel.count("/") == 1 and rel.endswith(".whl"):
            return True

    if rel in ALLOWED_EXACT_PATHS:
        return True

    suffix = Path(rel).suffix.lower()
    for prefix, allowed_suffixes in ALLOWED_PREFIX_SUFFIXES:
        if rel.startswith(prefix):
            return suffix in allowed_suffixes
    return False


def expected_gw_core_src_hash(crate: Path) -> str:
    """与 gw_core/build.rs 及 native_build.py 完全一致的源码哈希算法。"""
    names = ["Cargo.lock", "Cargo.toml", "build.rs", "shared_rules.json"]
    src_dir = crate / "src"
    if not src_dir.is_dir():
        raise ExportAuditError(f"缺少 gw_core/src 目录: {src_dir}")
    for path in src_dir.rglob("*.rs"):
        if path.suffix == ".rs":
            names.append(path.relative_to(crate).as_posix())
    if "src/lib.rs" not in names:
        raise ExportAuditError("缺少 gw_core/src/lib.rs")
    digest = hashlib.sha256()
    crate_resolved = crate.resolve()
    for name in sorted(names):
        path = crate / name
        if path.is_symlink() or not path.resolve().is_relative_to(crate_resolved):
            raise ExportAuditError(f"非法 gw_core 构建输入: {name}")
        data = path.read_bytes()
        digest.update(name.encode("utf-8") + b"\0" + len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()[:16]


def _run_git(repo: Path, args: list[str], *, text: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        # Windows 下恢复环境变量可能只在 os.environ 中保留空值，显式传递可保持 Git 配置完整。
        env=os.environ.copy(),
        encoding="utf-8" if text else None,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr if text else proc.stderr.decode("utf-8", errors="replace")
        raise ExportAuditError(f"git {' '.join(args)} 失败 (exit={proc.returncode}): {err.strip()}")
    return proc


def ensure_clean_worktree(repo: Path) -> None:
    """要求源仓库处于干净状态，避免未提交改动与本机脏状态混入发布导出。"""
    status = _run_git(repo, ["status", "--porcelain", "--untracked-files=normal"]).stdout.strip()
    if status:
        preview = "\n".join(status.splitlines()[:10])
        raise ExportAuditError(
            "源 Git 工作区存在未提交改动，拒绝导出（如需调试请显式传入 --allow-dirty）：\n" + preview
        )


def _list_git_tree_entries(repo: Path, ref: str) -> list[tuple[str, str, str]]:
    """返回 [(mode, oid, rel_posix), ...]；只读取指定 commit 的 Git 对象树。"""
    raw = _run_git(repo, ["ls-tree", "-r", "-z", ref], text=False).stdout
    entries: list[tuple[str, str, str]] = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, sep, path_bytes = record.partition(b"\t")
        if not sep:
            raise ExportAuditError(f"无法解析 git ls-tree 记录: {record!r}")
        mode, obj_type, oid = meta.decode("ascii").split(" ")
        if obj_type != "blob":
            continue
        rel = _norm_rel(path_bytes.decode("utf-8"))
        entries.append((mode, oid, rel))
    return entries


def _read_git_blobs(repo: Path, oids: list[str]) -> dict[str, bytes]:
    """通过单次 git cat-file --batch 按原字节批量读取 blob，避免行尾转换。"""
    if not oids:
        return {}
    unique_oids = list(dict.fromkeys(oids))
    stdin_payload = ("\n".join(unique_oids) + "\n").encode("ascii")
    proc = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "--batch"],
        input=stdin_payload,
        env=os.environ.copy(),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ExportAuditError(
            f"git cat-file --batch 失败 (exit={proc.returncode}): "
            f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    buf = memoryview(proc.stdout)
    pos = 0
    total = len(buf)
    result: dict[str, bytes] = {}
    for expected_oid in unique_oids:
        nl = proc.stdout.find(b"\n", pos)
        if nl < 0:
            raise ExportAuditError(f"git cat-file 输出截断，缺少 {expected_oid}")
        header = proc.stdout[pos:nl].decode("ascii").split(" ")
        pos = nl + 1
        if len(header) != 3 or header[1] != "blob":
            raise ExportAuditError(f"意外的 git 对象头: {header!r}")
        oid, _kind, size_str = header
        size = int(size_str)
        end = pos + size
        if end > total:
            raise ExportAuditError(f"git blob 长度越界: {oid}")
        result[oid] = bytes(buf[pos:end])
        pos = end
        if pos < total and proc.stdout[pos:pos + 1] == b"\n":
            pos += 1
    return result


def audit_exported_tree(
    target_dir: Path,
    *,
    allow_release_artifacts: bool = False,
    check_required: bool = True,
) -> dict:
    """对导出目录执行完整包体审计，断言不含禁止项、无越权路径且脱敏干净。"""
    target_dir = Path(target_dir)
    if not target_dir.is_dir():
        raise ExportAuditError(f"导出目录不存在: {target_dir}")

    errors: list[str] = []
    files_seen: set[str] = set()
    root_resolved = target_dir.resolve()

    for dirpath, dirnames, filenames in os.walk(target_dir, topdown=True, followlinks=False):
        current = Path(dirpath)
        rel_dir = current.relative_to(target_dir).as_posix()
        if rel_dir == ".":
            rel_dir = ""

        # 先检查所有子目录本身（防止空 .git/、.venv/、data/、runtime/ 逃逸扫描）
        for dname in list(dirnames):
            dpath = current / dname
            drel = f"{rel_dir}/{dname}" if rel_dir else dname
            if dpath.is_symlink() or dpath.is_junction():
                errors.append(f"不允许包含符号链接目录: {drel}")
                dirnames.remove(dname)
                continue
            reason = forbidden_reason(drel)
            if reason is not None:
                errors.append(reason)
                dirnames.remove(dname)
                continue

        for fname in filenames:
            fpath = current / fname
            frel = f"{rel_dir}/{fname}" if rel_dir else fname
            if fpath.is_symlink():
                errors.append(f"不允许包含符号链接文件: {frel}")
                continue
            if not fpath.resolve().is_relative_to(root_resolved):
                errors.append(f"路径逃逸导出根目录: {frel}")
                continue
            if frel == _EXPORT_MARKER and fpath.read_bytes() == _MARKER_BYTES:
                continue
            if allow_release_artifacts and frel in RELEASE_ARTIFACT_EXACT_PATHS:
                files_seen.add(frel)
                continue
            reason = forbidden_reason(frel)
            if reason is not None:
                errors.append(reason)
                continue
            if not is_whitelisted(frel, allow_release_artifacts=allow_release_artifacts):
                errors.append(f"非白名单文件: {frel}")
                continue
            files_seen.add(frel)

    if allow_release_artifacts:
        has_uv = "tools/uv.exe" in files_seen
        has_uv_sha = "tools/uv.exe.sha256" in files_seen
        if not (has_uv and has_uv_sha):
            errors.append("tools/uv.exe 与 tools/uv.exe.sha256 必须成对存在")
        elif has_uv and has_uv_sha:
            uv_path = target_dir / "tools" / "uv.exe"
            sha_path = target_dir / "tools" / "uv.exe.sha256"
            expected_parts = sha_path.read_text(encoding="utf-8-sig").strip().split()
            expected_hex = expected_parts[0].lower() if expected_parts else ""
            actual_hex = hashlib.sha256(uv_path.read_bytes()).hexdigest().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", expected_hex) or expected_hex != actual_hex:
                errors.append("tools/uv.exe 与 tools/uv.exe.sha256 校验和不匹配")

    if check_required:
        for req in REQUIRED_EXPORT_PATHS:
            if req not in files_seen:
                errors.append(f"缺少必选发布文件: {req}")

    # 全树静态脱敏校验（非测试脚本、配置模板、源码与文档）
    for frel in sorted(files_seen):
        if not _is_content_scannable(frel):
            continue
        text = (target_dir / Path(*frel.split("/"))).read_text(encoding="utf-8", errors="replace")
        errors.extend(scan_content_leaks(frel, text))

    # 专项严格门禁：projects.example.json 禁止出现任何盘符路径（含示例盘符）
    projects_example = target_dir / "projects.example.json"
    if projects_example.is_file():
        text = projects_example.read_text(encoding="utf-8")
        if _DRIVE_PATH_RE.search(text):
            errors.append("projects.example.json 仍包含具体盘符路径")

    workflow_guides = target_dir / "workflow_guides.py"
    if workflow_guides.is_file():
        text = workflow_guides.read_text(encoding="utf-8")
        if ".gemini" in text:
            errors.append("workflow_guides.py 仍包含 .gemini 品牌硬编码")

    gw_core_src_hash = ""
    gw_core_dir = target_dir / "gw_core"
    if (gw_core_dir / "src" / "lib.rs").is_file():
        try:
            gw_core_src_hash = expected_gw_core_src_hash(gw_core_dir)
        except ExportAuditError as exc:
            errors.append(str(exc))

    report = {
        "ok": not errors,
        "target_dir": str(target_dir),
        "file_count": len(files_seen),
        "gw_core_src_hash": gw_core_src_hash,
        "errors": errors,
    }
    if errors:
        raise ExportAuditError("导出包体审计失败:\n- " + "\n- ".join(errors))
    return report


_EXPORT_MARKER = ".gateway-export"
_MARKER_BYTES = b"gemini-gateway export_release_tree v1\n"


def _validate_output(repo: Path, target: Path, overwrite: bool) -> None:
    resolved = target.resolve()
    if resolved != target or target.is_relative_to(repo) or repo.is_relative_to(target):
        raise ExportAuditError(f"输出目录与源仓库重叠或路径已变化: {target}")
    if not target.exists():
        return
    if not overwrite or not target.is_dir():
        raise ExportAuditError(f"输出目录已存在或不是目录: {target}")
    marker = target / _EXPORT_MARKER
    if any(target.iterdir()) and (marker.is_symlink() or not marker.is_file()
                                  or marker.read_bytes() != _MARKER_BYTES):
        raise ExportAuditError(f"不能覆盖未标记的非空目录: {target}")


def export_release_tree(
    repo: Path,
    output_dir: Path,
    *,
    ref: str = "HEAD",
    allow_dirty: bool = False,
    overwrite: bool = False,
) -> dict:
    """从指定干净 git commit 按显式白名单导出开源树，并原字节校验 gw_core。"""
    repo = Path(repo).resolve()
    output_dir = Path(output_dir)
    if output_dir.is_symlink() or output_dir.is_junction():
        raise ExportAuditError("输出目录不能是链接或联接点")
    output_dir = output_dir.resolve()
    _validate_output(repo, output_dir, overwrite)

    if not allow_dirty:
        ensure_clean_worktree(repo)

    commit_sha = _run_git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"]).stdout.strip()
    entries = _list_git_tree_entries(repo, commit_sha)

    selected: list[tuple[str, str, str]] = []
    excluded: list[str] = []
    for mode, oid, rel in entries:
        if mode == "120000":
            excluded.append(rel)
            continue
        if is_whitelisted(rel, allow_release_artifacts=False):
            selected.append((mode, oid, rel))
        else:
            excluded.append(rel)

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".gw-stage-", dir=output_dir.parent) as tmp:
        stage = Path(tmp)
        report = _write_export(repo, stage, ref, allow_dirty, commit_sha, selected, excluded)
        (stage / _EXPORT_MARKER).write_bytes(_MARKER_BYTES)
        _validate_output(repo, output_dir, overwrite)
        # Windows 无法直接替换非空目录。旧树独立保留到第二次重命名成功，回切失败也不会随暂存区清理。
        backup = None
        if output_dir.exists():
            backup = output_dir.with_name(f".gw-old-{stage.name}")
            output_dir.rename(backup)
        try:
            stage.rename(output_dir)
        except OSError:
            if backup is not None:
                backup.rename(output_dir)
            raise
        if backup is not None:
            shutil.rmtree(backup)
        report["output_dir"] = str(output_dir)
        return report


def _write_export(repo, output_dir, ref, allow_dirty, commit_sha, selected, excluded):

    blobs = _read_git_blobs(repo, [oid for _, oid, _ in selected])
    raw_gw_core_hashes: dict[str, str] = {}

    for _mode, oid, rel in selected:
        raw = blobs[oid]
        dest = output_dir / Path(*rel.split("/"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        # 严格二进制写入，绝不改行尾，保障 gw_core 与 native_build.py --check 字节一致。
        dest.write_bytes(raw)
        if is_gw_core_raw_input(rel):
            raw_gw_core_hashes[rel] = hashlib.sha256(raw).hexdigest()

    # 逐字节复核 gw_core 关键输入文件未被篡改或改写行尾
    for rel, expected_sha in sorted(raw_gw_core_hashes.items()):
        dest = output_dir / Path(*rel.split("/"))
        actual_bytes = dest.read_bytes()
        if hashlib.sha256(actual_bytes).hexdigest() != expected_sha:
            raise ExportAuditError(f"gw_core 原字节校验失败: {rel}")

    audit_report = audit_exported_tree(output_dir, allow_release_artifacts=False, check_required=True)

    # 仅当导出的是当前干净 HEAD 时，额外校验导出的 gw_core src_hash 与源工作区一致
    head_sha = _run_git(repo, ["rev-parse", "--verify", "HEAD^{commit}"]).stdout.strip()
    if not allow_dirty and commit_sha == head_sha and (repo / "gw_core" / "src" / "lib.rs").is_file():
        repo_hash = expected_gw_core_src_hash(repo / "gw_core")
        if audit_report["gw_core_src_hash"] != repo_hash:
            raise ExportAuditError(
                f"导出树 gw_core src_hash ({audit_report['gw_core_src_hash']}) "
                f"与源仓库 ({repo_hash}) 不一致，请检查行尾或工作区状态。"
            )

    return {
        "ok": True,
        "commit": commit_sha,
        "ref": ref,
        "output_dir": str(output_dir),
        "exported_count": len(selected),
        "excluded_count": len(excluded),
        "excluded_paths": sorted(excluded),
        "gw_core_raw_files": sorted(raw_gw_core_hashes),
        "gw_core_src_hash": audit_report["gw_core_src_hash"],
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_wheel_metadata(wheel_path: Path) -> tuple[str, str, str]:
    """从 .whl 内部 METADATA 读取规范的 (name, version, wheel_tag)。"""
    stem = wheel_path.name[:-4] if wheel_path.name.endswith(".whl") else wheel_path.stem
    parts = stem.split("-")
    if len(parts) < 5:
        raise ExportAuditError(f"非法 wheel 文件名: {wheel_path.name}")
    wheel_tag = "-".join(parts[-3:])
    with zipfile.ZipFile(wheel_path, "r") as zf:
        meta_names = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA")]
        if not meta_names:
            raise ExportAuditError(f"wheel 缺少 METADATA: {wheel_path.name}")
        raw_meta = zf.read(meta_names[0]).decode("utf-8")
    msg = EmailParser().parsestr(raw_meta)
    name = (msg.get("Name") or "").strip()
    version = (msg.get("Version") or "").strip()
    if not name or not version:
        raise ExportAuditError(f"wheel METADATA 缺少 Name 或 Version: {wheel_path.name}")
    return name, version, wheel_tag


def build_win_x64_lockfile(wheelhouse_dir: Path, lockfile_path: Path) -> dict:
    """根据离线 wheelhouse（含本地 gw_core wheel）生成 Win x64 完整 SHA-256 哈希锁文件。"""
    wheelhouse_dir = Path(wheelhouse_dir)
    wheels = sorted(p for p in wheelhouse_dir.glob("*.whl") if p.is_file())
    if not wheels:
        raise ExportAuditError(f"wheelhouse 中未找到任何 .whl: {wheelhouse_dir}")

    grouped: dict[tuple[str, str], list[tuple[str, str, int, str]]] = {}
    seen_versions: dict[str, str] = {}
    gw_core_entry: dict | None = None

    for whl in wheels:
        name, version, wheel_tag = _read_wheel_metadata(whl)
        sha = _sha256_file(whl)
        size = whl.stat().st_size
        norm_name = re.sub(r"[-_.]+", "-", name).lower()
        prev_version = seen_versions.get(norm_name)
        if prev_version is not None and prev_version != version:
            raise ExportAuditError(
                f"wheelhouse 中存在冲突版本: {norm_name} ({prev_version} vs {version})"
            )
        seen_versions[norm_name] = version
        grouped.setdefault((norm_name, version), []).append((whl.name, sha, size, wheel_tag))
        if norm_name == "gw-core":
            if gw_core_entry is not None:
                raise ExportAuditError("wheelhouse 中存在多个 gw_core wheel")
            if wheel_tag != _WHEEL_TAG_EXPECTED:
                raise ExportAuditError(
                    f"gw_core wheel tag 不匹配：期望 {_WHEEL_TAG_EXPECTED}，实际 {wheel_tag}"
                )
            gw_core_entry = {
                "name": name,
                "version": version,
                "wheel_filename": whl.name,
                "wheel_tag": wheel_tag,
                "wheel_sha256": sha,
                "wheel_size": size,
            }

    if gw_core_entry is None:
        raise ExportAuditError(f"wheelhouse 缺少本地构建的 gw_core wheel: {wheelhouse_dir}")

    lines = [
        "# Autogenerated Windows x64 (CPython 3.12) offline hash lockfile.",
        "# Install offline via:",
        "#   uv pip install --require-hashes --no-index --find-links wheelhouse -r requirements-win-amd64.lock.txt",
        "",
    ]
    wheel_records: list[dict] = []
    for (norm_name, version) in sorted(grouped):
        items = sorted(grouped[(norm_name, version)], key=lambda x: x[0])
        lines.append(f"{norm_name}=={version} \\")
        for idx, (fname, sha, size, tag) in enumerate(items):
            suffix = " \\" if idx < len(items) - 1 else ""
            lines.append(f"    --hash=sha256:{sha}{suffix}")
            wheel_records.append({
                "package": norm_name,
                "version": version,
                "filename": fname,
                "tag": tag,
                "sha256": sha,
                "size": size,
            })

    lockfile_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return {
        "lockfile": lockfile_path.name,
        "lockfile_sha256": _sha256_file(lockfile_path),
        "gw_core": gw_core_entry,
        "wheels": wheel_records,
    }


def build_release_manifest(
    exported_dir: Path,
    *,
    version: str,
    tag: str,
    commit: str,
    wheelhouse_dir: Path | None = None,
    lockfile_path: Path | None = None,
    output_path: Path | None = None,
) -> dict:
    """生成 release-manifest.json，锁定版本、wheel、ABI、profile、协议版本、src_hash 与 SHA-256。"""
    exported_dir = Path(exported_dir)
    wheelhouse_dir = wheelhouse_dir or (exported_dir / "wheelhouse")
    lockfile_path = lockfile_path or (exported_dir / "requirements-win-amd64.lock.txt")
    output_path = output_path or (exported_dir / "release-manifest.json")

    lock_info = build_win_x64_lockfile(wheelhouse_dir, lockfile_path)
    src_hash = expected_gw_core_src_hash(exported_dir / "gw_core")
    gw = lock_info["gw_core"]

    manifest = {
        "schema_version": 1,
        "version": version,
        "tag": tag,
        "commit": commit,
        "built_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": "win_amd64",
        "python_version": "3.12",
        "gw_core": {
            "version": gw["version"],
            "wheel_filename": gw["wheel_filename"],
            "wheel_tag": _WHEEL_TAG_EXPECTED,
            "py_abi": "cp312",
            "profile": "release",
            "protocol_version": _EXPECTED_PROTOCOL_VERSION,
            "src_hash": src_hash,
            "wheel_sha256": gw["wheel_sha256"],
        },
        "lockfile": lock_info["lockfile"],
        "lockfile_sha256": lock_info["lockfile_sha256"],
        "wheelhouse_dir": wheelhouse_dir.name,
        "wheelhouse_count": len(lock_info["wheels"]),
        "wheels": lock_info["wheels"],
    }
    output_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


def write_sha256sums(files: list[Path], output_path: Path) -> list[str]:
    """写出标准 GNU/PowerShell 兼容的 SHA256SUMS.txt。"""
    lines = []
    for fpath in sorted(files, key=lambda p: p.name):
        if not fpath.is_file():
            raise ExportAuditError(f"待校验发布产物不存在: {fpath}")
        lines.append(f"{_sha256_file(fpath)}  {fpath.name}")
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return lines


def create_release_zip(source_dir: Path, zip_path: Path) -> dict:
    """将已审计的导出目录按确定性顺序（含隐藏文件）打包为版本化 ZIP。"""
    source_dir = Path(source_dir).resolve()
    zip_path = Path(zip_path).resolve()
    if zip_path == source_dir or source_dir in zip_path.parents:
        raise ExportAuditError(f"目标 ZIP 路径不可位于待打包目录内部: {zip_path}")
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    file_count = 0
    files = sorted(
        (p for p in source_dir.rglob("*") if p.is_file() and not p.is_symlink()
         and p != source_dir / _EXPORT_MARKER),
        key=lambda p: p.relative_to(source_dir).as_posix(),
    )
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fpath in files:
            arcname = fpath.relative_to(source_dir).as_posix()
            zf.write(fpath, arcname=arcname)
            file_count += 1
    return {
        "ok": True,
        "zip_path": str(zip_path),
        "file_count": file_count,
        "sha256": _sha256_file(zip_path),
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Gemini Gateway 开源发布树白名单导出、包体审计与发版元数据工具"
    )
    parser.add_argument("--repo", type=Path, default=ROOT, help="源 Git 仓库目录（默认当前仓库根）")
    parser.add_argument("--ref", default="HEAD", help="导出的 Git commit/tag/ref（默认 HEAD）")
    parser.add_argument("--output", type=Path, help="导出目标目录")
    parser.add_argument("--overwrite", action="store_true", help="仅替换空目录或本工具生成的导出树")
    parser.add_argument("--allow-dirty", action="store_true", help="允许在脏工作区导出（仅限本地调试）")
    parser.add_argument("--check-only", action="store_true", help="导出到临时目录完成审计后自动清理")
    parser.add_argument("--audit-only", type=Path, help="仅对指定目录执行包体审计")
    parser.add_argument(
        "--allow-release-artifacts",
        action="store_true",
        help="审计时允许包含 wheelhouse/*.whl、requirements-win-amd64.lock.txt 与 release-manifest.json",
    )
    parser.add_argument("--write-release-metadata", type=Path, help="为已构建 wheelhouse 的导出目录生成锁文件与 release-manifest.json")
    parser.add_argument("--version", default="", help="发布版本号（配合 --write-release-metadata）")
    parser.add_argument("--tag", default="", help="Git Tag（配合 --write-release-metadata）")
    parser.add_argument("--commit", default="", help="Git Commit SHA（配合 --write-release-metadata）")
    parser.add_argument("--write-sha256sums", type=Path, help="为 --checksum-files 生成 SHA256SUMS.txt")
    parser.add_argument("--checksum-files", nargs="*", type=Path, default=[], help="写入 SHA256SUMS.txt 的文件列表")
    parser.add_argument("--zip-dir", type=Path, help="将已审计的导出目录打包为版本化 ZIP（配合 --zip-output）")
    parser.add_argument("--zip-output", type=Path, help="版本化 ZIP 输出路径（配合 --zip-dir）")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出摘要")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    try:
        if args.audit_only:
            result = audit_exported_tree(
                args.audit_only,
                allow_release_artifacts=args.allow_release_artifacts,
                check_required=True,
            )
        elif args.write_release_metadata:
            if not args.version or not args.tag or not args.commit:
                raise ExportAuditError("--write-release-metadata 必须提供 --version、--tag 与 --commit")
            result = build_release_manifest(
                args.write_release_metadata,
                version=args.version,
                tag=args.tag,
                commit=args.commit,
            )
        elif args.write_sha256sums:
            if not args.checksum_files:
                raise ExportAuditError("--write-sha256sums 必须通过 --checksum-files 指定至少一个文件")
            lines = write_sha256sums(args.checksum_files, args.write_sha256sums)
            result = {"ok": True, "output": str(args.write_sha256sums), "entries": lines}
        elif args.zip_dir:
            if not args.zip_output:
                raise ExportAuditError("--zip-dir 必须配合 --zip-output 指定目标 ZIP 路径")
            result = create_release_zip(args.zip_dir, args.zip_output)
        elif args.check_only:
            with tempfile.TemporaryDirectory(prefix="gw-export-check-") as tmp:
                result = export_release_tree(
                    args.repo,
                    Path(tmp) / "tree",
                    ref=args.ref,
                    allow_dirty=args.allow_dirty,
                    overwrite=True,
                )
        else:
            if not args.output:
                raise ExportAuditError("请提供 --output <dir>、--check-only 或 --audit-only <dir>")
            result = export_release_tree(
                args.repo,
                args.output,
                ref=args.ref,
                allow_dirty=args.allow_dirty,
                overwrite=args.overwrite,
            )
    except ExportAuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        summary = result.get("gw_core_src_hash") or result.get("gw_core", {}).get("src_hash") or ""
        print(f"OK: {args.audit_only or args.output or 'check-only'} (src_hash={summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
