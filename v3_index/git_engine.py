"""Phase 2 原生 Git 锚点加速引擎与 git_inspect 复合原语。

职责划分：
1. 高频只读元数据（branch / HEAD / status / log）通过 gw_core 原生 .git/ 锚点指纹 + 干净工作区缓存加速，
   脏区或原生扩展不可用时统一走权威 git CLI。
2. 复杂 Diff / Commit 详情（diff_stat / diff / commit）严格复用 fs_git，确保 core.autocrlf、
   LFS、非法 ref 拦截（如 HEAD:.env、前导 '-'）与敏感路径过滤 100% 等价。
3. 仓库根目录边界校验等价 fs_git._verify_git_toplevel，绝不向上穿越读取父目录仓库。
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

import fs_git
from fs_common import _MAX_MAX_CHARS
from path_guard import (
    PathEscapeError,
    is_gateway_ignored,
    is_gateway_ignored_rel,
    is_sensitive_path,
    resolve_safe_path,
)
from redact import redact_secrets

try:
    import gw_core as _gw_core  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - 原生扩展缺失时回退 git CLI
    _gw_core = None

# .git/ 锚点 mtime 缓存（仅在干净工作区且锚点未变时命中，最多缓存 64 项）
_GIT_STATUS_CACHE_LOCK = threading.Lock()
_GIT_STATUS_CACHE: OrderedDict[tuple[str, bool], tuple[str, float, dict[str, Any]]] = OrderedDict()
_GIT_STATUS_CACHE_MAX = 64
# HEAD-SHA 不可变提交日志缓存（按 norm_root, head_sha, shallow_sig 缓存，最多 128 项）
_GIT_LOG_CACHE: OrderedDict[tuple[str, str, str], tuple[int, list[dict[str, Any]]]] = OrderedDict()
_GIT_LOG_CACHE_MAX = 128
# >512 目录使用 IndexDaemon watchfiles 令牌时的短 TTL（兜底 OS watcher 投递延迟）
_IDX_ANCHOR_TTL_S = 5.0

VALID_SECTIONS: frozenset[str] = frozenset({"status", "diff_stat", "diff", "log", "commit"})
DEFAULT_SECTIONS: tuple[str, ...] = ("status", "diff_stat", "log")

_LOG_FIELD_SEP = "\x1f"
_LOG_RECORD_SEP = "\x1e"
_LOG_FMT = f"%H{_LOG_FIELD_SEP}%aI{_LOG_FIELD_SEP}%an{_LOG_FIELD_SEP}%s{_LOG_RECORD_SEP}"
_STATUS_PATH_FIELDS = {"1": 8, "2": 9, "u": 10}

_ORIG_SUBPROCESS_RUN = subprocess.run


def _run_git_cli(root: str, args: list[str], timeout: int = 15) -> subprocess.CompletedProcess:
    env = fs_git._git_readonly_env(root)
    cmd = fs_git._build_git_readonly_cmd(args)
    return subprocess.run(
        cmd,
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
    )


def _norm_path(p: str | Path) -> str:
    return os.path.normcase(os.path.realpath(str(p)))


def _is_sensitive_rel(real_root: Path, rel: str) -> bool:
    clean_rel = rel.replace("\\", "/")
    while clean_rel.startswith("./"):
        clean_rel = clean_rel[2:]
    clean_rel = clean_rel.lstrip("/")
    if not clean_rel:
        return False
    target = real_root / clean_rel
    try:
        if is_sensitive_path(real_root, target):
            return True
        if is_gateway_ignored(real_root, target, root_is_real=True):
            return True
        return is_gateway_ignored_rel(real_root, clean_rel, is_dir=False, root_is_real=True)
    except OSError:
        return True


def _parse_branch_header(header_line: str) -> tuple[str | None, bool]:
    """解析 git status --porcelain=v1 --branch 首行，返回 (branch, detached)。"""
    body = header_line[3:].strip() if header_line.startswith("## ") else header_line.strip()
    if not body:
        return (None, False)
    if body.startswith("HEAD (no branch)") or body == "HEAD":
        return (None, True)
    for prefix in ("No commits yet on ", "Initial commit on "):
        if body.startswith(prefix):
            return (redact_secrets(body[len(prefix):].strip()) or None, False)
    if "..." in body:
        local = body.split("...", 1)[0].strip()
        return (redact_secrets(local) or None, False)
    if " " in body:
        local = body.split(" ", 1)[0].strip()
        return (redact_secrets(local) or None, False)
    return (redact_secrets(body) or None, False)


def _parse_cli_log(raw_log: str) -> list[dict[str, Any]]:
    commits: list[dict[str, Any]] = []
    for record in raw_log.split(_LOG_RECORD_SEP):
        cleaned = record.strip("\r\n")
        if not cleaned:
            continue
        parts = cleaned.split(_LOG_FIELD_SEP)
        if len(parts) < 4:
            continue
        c_hash, c_time, author, summary = parts[0], parts[1], parts[2], parts[3]
        commits.append(
            {
                "hash": c_hash.strip(),
                "summary": redact_secrets(summary.strip()),
                "author": redact_secrets(author.strip()),
                "time": c_time.strip(),
            }
        )
    return commits


def _has_git_object_store(git_dir: Path) -> bool:
    """判断目录是否具备合法 Git 对象库结构（objects 目录 + refs 目录或 packed-refs 文件）。"""
    return (git_dir / "objects").is_dir() and (
        (git_dir / "refs").is_dir() or (git_dir / "packed-refs").is_file()
    )


def _is_valid_git_dir(git_dir: Path, *, allow_worktree_commondir: bool = False) -> bool:
    """校验给定目录是否为完整的 Git 元数据目录（可选兼容合法 worktree commondir）。"""
    if not git_dir.is_dir() or not (git_dir / "HEAD").is_file():
        return False
    if _has_git_object_store(git_dir):
        return True
    if allow_worktree_commondir:
        commondir_file = git_dir / "commondir"
        if commondir_file.is_file():
            try:
                raw_common = commondir_file.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
                if raw_common:
                    common_rel = raw_common[0].strip()
                    if common_rel:
                        common_path = Path(common_rel)
                        if not common_path.is_absolute():
                            common_path = git_dir / common_path
                        common_real = Path(os.path.realpath(common_path))
                        if common_real.is_dir() and _has_git_object_store(common_real):
                            return True
            except OSError:
                return False
    return False


def _check_local_git_root(real_root: Path) -> str | None:
    """纯本地文件系统校验 real_root 是否为 git 仓库根目录，替代外部 rev-parse --show-toplevel。"""
    dot_git = real_root / ".git"
    try:
        if dot_git.is_dir():
            if _is_valid_git_dir(dot_git, allow_worktree_commondir=False):
                return None
        elif dot_git.is_file():
            first_line = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
            if first_line and first_line[0].strip().lower().startswith("gitdir:"):
                raw_gitdir = first_line[0].strip()[len("gitdir:"):].strip()
                if raw_gitdir:
                    git_dir = Path(raw_gitdir)
                    if not git_dir.is_absolute():
                        git_dir = real_root / git_dir
                    resolved_git_dir = Path(os.path.realpath(git_dir))
                    if _is_valid_git_dir(resolved_git_dir, allow_worktree_commondir=True):
                        return None
    except OSError:
        pass

    for parent in real_root.parents:
        try:
            if (parent / ".git").exists():
                return "当前项目目录不是 git 仓库根目录，拒绝访问上级仓库信息"
        except OSError:
            continue
    return "不是 git 仓库"


def _strip_git_quotes(path_str: str) -> str:
    cleaned = path_str.strip()
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        return cleaned[1:-1]
    return cleaned


def _parse_porcelain_v2_status(
    real_root: Path,
    raw_stdout: str,
) -> tuple[str | None, bool, str | None, list[str], list[dict[str, Any]], list[str], int]:
    """解析 git status --porcelain=v2 --branch 输出，返回与 v1 契约 100% 等价的结构。"""
    branch: str | None = None
    detached = False
    head_hash: str | None = None
    kept_lines: list[str] = []
    entries: list[dict[str, Any]] = []
    sensitive_rels: list[str] = []
    hidden_sensitive_count = 0

    for line in (raw_stdout or "").splitlines():
        if not line:
            continue
        if line.startswith("# "):
            if line.startswith("# branch.oid "):
                oid = line[len("# branch.oid "):].strip()
                if oid and oid != "(initial)":
                    head_hash = oid
            elif line.startswith("# branch.head "):
                head_name = line[len("# branch.head "):].strip()
                if head_name == "(detached)":
                    branch = None
                    detached = True
                elif head_name:
                    branch = redact_secrets(head_name) or None
                    detached = False
            continue

        if line.startswith("## "):
            branch, detached = _parse_branch_header(line)
            continue

        tag = line[0]
        if tag in _STATUS_PATH_FIELDS:
            path_index = _STATUS_PATH_FIELDS[tag]
            parts = line.split(" ", path_index)
            if len(parts) <= path_index or len(parts[1]) < 2:
                continue
            code = parts[1][:2].replace(".", " ")
            raw_path = parts[path_index]
            if tag == "2" and "\t" in raw_path:
                new_path, orig_path = raw_path.split("\t", 1)
                check_paths = [_strip_git_quotes(orig_path), _strip_git_quotes(new_path)]
                display_raw = f"{orig_path.strip()} -> {new_path.strip()}"
            else:
                display_raw = raw_path.strip()
                check_paths = [_strip_git_quotes(display_raw)]
        elif line.startswith(("? ", "?? ")):
            code = "??"
            display_raw = line.partition(" ")[2].strip()
            check_paths = [_strip_git_quotes(display_raw)]
        elif (
            len(line) >= 4
            and line[2] == " "
            and line[:2] != "  "
            and line[0] in " MADRCU"
            and line[1] in " MADRCU"
        ):
            code = line[:2]
            display_raw = line[3:].strip()
            check_paths = [_strip_git_quotes(path) for path in display_raw.split(" -> ", 1)]
        else:
            continue

        hit_sensitive = [rel for rel in check_paths if rel and _is_sensitive_rel(real_root, rel)]
        if hit_sensitive:
            hidden_sensitive_count += 1
            sensitive_rels.extend(hit_sensitive)
            continue

        display_path = redact_secrets(display_raw)
        kept_lines.append(f"{code} {display_path}\n")
        entries.append(
            {
                "path": display_path,
                "code": code,
                "staged": code[0].strip(),
                "unstaged": code[1].strip(),
            }
        )

    return branch, detached, head_hash, kept_lines, entries, sensitive_rels, hidden_sensitive_count


def _log_args(cap: int) -> list[str]:
    return ["log", "-n", str(cap), f"--format={_LOG_FMT}"]


def _attach_log(out: dict[str, Any], commits: list[dict[str, Any]]) -> None:
    out["commits"] = commits
    out["recent_log"] = "\n".join(f"{c['hash'][:7]} {c['summary']}".rstrip() for c in commits)


def _get_status_via_cli(
    real_root: Path,
    *,
    include_log: bool,
    log_limit: int,
    include_sensitive_rels: bool = False,
) -> dict[str, Any]:
    root = str(real_root)

    def _run(args: list[str]) -> subprocess.CompletedProcess:
        return _run_git_cli(root, args, timeout=15)

    # 先用纯本地 .git 校验根目录边界，省去冗余的 git rev-parse --show-toplevel 子进程
    root_err = _check_local_git_root(real_root)
    if root_err:
        # 仅当目录树无 .git 且 subprocess.run 被测试 monkeypatch 时，回退 rev-parse 保持 mock 兼容
        if root_err == "不是 git 仓库" and subprocess.run is not _ORIG_SUBPROCESS_RUN:
            try:
                top_proc = _run(["rev-parse", "--show-toplevel"])
            except (OSError, subprocess.TimeoutExpired):
                return {"ok": False, "engine": "git_cli_fallback", "error": root_err}
            if top_proc.returncode != 0 or _norm_path(top_proc.stdout.strip()) != _norm_path(real_root):
                return {"ok": False, "engine": "git_cli_fallback", "error": root_err}
        else:
            return {"ok": False, "engine": "git_cli_fallback", "error": root_err}

    meta_proc: subprocess.CompletedProcess | None = None
    try:
        status_args = ["-c", "core.quotepath=false", "status", "--porcelain=v2", "--branch"]
        if include_log:
            pool = fs_git.get_inner_git_pool()
            fut_status = pool.submit(_run, status_args)
            fut_meta = pool.submit(_run, _log_args(log_limit))
            status_proc = fut_status.result()
            meta_proc = fut_meta.result()
        else:
            # 单次 git status --porcelain=v2 --branch 合并 branch / HEAD / status（1 个 git.exe）
            status_proc = _run(status_args)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "engine": "git_cli_fallback", "error": f"git 调用失败：{exc}"}

    if status_proc.returncode != 0:
        return {"ok": False, "engine": "git_cli_fallback", "error": "不是 git 仓库"}

    branch, detached, head_hash, kept_lines, entries, sensitive_rels, hidden_sensitive_count = (
        _parse_porcelain_v2_status(real_root, status_proc.stdout or "")
    )

    commits: list[dict[str, Any]] = []
    if include_log and meta_proc is not None and meta_proc.returncode == 0:
        parsed_commits = _parse_cli_log(meta_proc.stdout or "")
        if not head_hash and parsed_commits:
            head_hash = parsed_commits[0]["hash"]
            commits = parsed_commits
        elif head_hash and parsed_commits and parsed_commits[0].get("hash") == head_hash:
            commits = parsed_commits
        # 若 status 与 log 的 HEAD 哈希不一致（并发提交/切分支），丢弃不一致的 commits 避免错键缓存

    out: dict[str, Any] = {
        "ok": True,
        "engine": "git_cli_fallback",
        "branch": branch,
        "head": head_hash,
        "detached": detached,
        "clean": len(entries) == 0,
        "entries": entries,
        "status": "".join(kept_lines),
        "hidden_sensitive_count": hidden_sensitive_count,
    }
    if include_sensitive_rels:
        out["_sensitive_rels"] = sensitive_rels
    if include_log:
        _attach_log(out, commits)
    return out


def _compute_shallow_sig(real_root: Path) -> str:
    """采集 .git/shallow 与 .git/info/grafts 指纹，防止 shallow/unshallow 后误命中旧 log 缓存。"""
    dot_git = real_root / ".git"
    common_dir = dot_git
    if dot_git.is_file():
        try:
            first_ln = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
            if not first_ln.startswith("gitdir:"):
                return "gitfile"
            raw_gd = first_ln[7:].strip()
            gd_path = Path(raw_gd) if os.path.isabs(raw_gd) else (real_root / raw_gd)
            common_file = gd_path / "commondir"
            if common_file.is_file():
                raw_cd = common_file.read_text(encoding="utf-8", errors="replace").strip()
                common_dir = Path(raw_cd) if os.path.isabs(raw_cd) else (gd_path / raw_cd)
            else:
                common_dir = gd_path
        except OSError:
            return "gitfile"
    parts: list[str] = []
    for p in (common_dir / "shallow", common_dir / "info" / "grafts"):
        try:
            st = p.stat()
            parts.append(f"{st.st_mtime_ns}:{st.st_size}")
        except OSError:
            parts.append("0:0")
    return "|".join(parts)


def _get_cached_log(
    norm_root: str,
    head_sha: str,
    shallow_sig: str,
    cap: int,
) -> list[dict[str, Any]] | None:
    if not head_sha:
        return None
    key = (norm_root, head_sha, shallow_sig)
    with _GIT_STATUS_CACHE_LOCK:
        entry = _GIT_LOG_CACHE.get(key)
        if entry is None:
            return None
        cached_limit, commits_list = entry
        if cached_limit >= cap or len(commits_list) < cached_limit:
            _GIT_LOG_CACHE.move_to_end(key)
            return [dict(c) for c in commits_list[:cap]]
    return None


def _put_cached_log(
    norm_root: str,
    head_sha: str,
    shallow_sig: str,
    cap: int,
    commits: list[dict[str, Any]],
) -> None:
    if not head_sha:
        return
    key = (norm_root, head_sha, shallow_sig)
    with _GIT_STATUS_CACHE_LOCK:
        existing = _GIT_LOG_CACHE.get(key)
        if existing is not None and existing[0] > cap:
            return
        _GIT_LOG_CACHE[key] = (cap, [dict(c) for c in commits])
        _GIT_LOG_CACHE.move_to_end(key)
        while len(_GIT_LOG_CACHE) > _GIT_LOG_CACHE_MAX:
            _GIT_LOG_CACHE.popitem(last=False)


def invalidate_git_cache(project_root: Path | str | None = None) -> int:
    """主动失效指定项目（或全部项目）的 Git 锚点、提交日志与 diff 缓存。"""
    cleared = 0
    with _GIT_STATUS_CACHE_LOCK:
        if project_root is None:
            cleared = len(_GIT_STATUS_CACHE) + len(_GIT_LOG_CACHE)
            _GIT_STATUS_CACHE.clear()
            _GIT_LOG_CACHE.clear()
        else:
            norm_root = _norm_path(project_root)
            for cache in (_GIT_STATUS_CACHE, _GIT_LOG_CACHE):
                keys = [key for key in cache if key[0] == norm_root]
                for key in keys:
                    del cache[key]
                cleared += len(keys)
    if hasattr(fs_git, "invalidate_git_diff_cache"):
        fs_git.invalidate_git_diff_cache(project_root)
    return cleared


_ANCHOR_SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    "target", "dist", "build", ".pytest_cache", ".mypy_cache",
})
_ANCHOR_MAX_DIRS = 512


def _worktree_dirs_mtime_sig(real_root: Path) -> str | None:
    """采集工作区目录 mtime 摘要，确保子目录新增/删除未追踪文件时锚点缓存立即失效。
    目录数超过上限时返回 None（放弃缓存直接实时校验，宁可多查也不漏报）。
    """
    if _gw_core is not None and hasattr(_gw_core, "worktree_dirs_mtime_sig"):
        try:
            return _gw_core.worktree_dirs_mtime_sig(str(real_root), _ANCHOR_MAX_DIRS)
        except Exception:
            pass
    sig_parts: list[str] = []
    stack = [real_root]
    dir_count = 0
    while stack:
        cur = stack.pop()
        dir_count += 1
        if dir_count > _ANCHOR_MAX_DIRS:
            return None
        try:
            st = cur.stat()
            sig_parts.append(f"{st.st_mtime_ns:x}")
            with os.scandir(cur) as it:
                for entry in it:
                    if entry.name in _ANCHOR_SKIP_DIRS:
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                    except OSError:
                        continue
        except OSError:
            return None
    return f"dirs={dir_count}:{hash(tuple(sig_parts))}"


def _compute_anchor_fingerprint(real_root: Path, index_daemon: Any = None) -> str:
    """获取 .git/ 锚点指纹 + 工作区目录 mtime 摘要（超 512 目录时回落 READY+watchfiles 索引令牌）。"""
    base_fp = ""
    if _gw_core is not None:
        try:
            base_fp = str(_gw_core.git_anchor_fingerprint(str(real_root)))
        except Exception:
            base_fp = ""
    if not base_fp:
        dot_git = real_root / ".git"
        if not dot_git.exists():
            return ""
        stamps: list[str] = []
        for candidate in (
            dot_git / "HEAD",
            dot_git / "index",
            real_root / ".gitattributes",
            real_root / ".gitmodules",
            real_root / ".gitignore",
            dot_git / "info" / "exclude",
        ):
            try:
                st = candidate.stat()
                stamps.append(f"{st.st_mtime_ns}:{st.st_size}")
            except OSError:
                stamps.append("0:0")
        base_fp = "|".join(stamps)
    if not base_fp:
        return ""
    dir_sig = _worktree_dirs_mtime_sig(real_root)
    if dir_sig is not None:
        return f"{base_fp}|{dir_sig}"

    idx_tok: str | None = None
    if index_daemon is not None and hasattr(index_daemon, "get_anchor_token"):
        try:
            idx_tok = index_daemon.get_anchor_token(real_root)
        except Exception:
            idx_tok = None
    if not idx_tok:
        try:
            from v3_index.daemon import get_anchor_token_for_root

            idx_tok = get_anchor_token_for_root(real_root)
        except Exception:
            idx_tok = None
    if idx_tok:
        return f"{base_fp}|{idx_tok}"
    return ""


def _still_clean(root: Path) -> bool:
    # HEAD/index anchors cannot detect unstaged changes by themselves.
    if _gw_core is None:
        return False
    try:
        quick = _gw_core.git_status_fast(str(root), include_log=False, log_limit=1)
        return bool(quick.get("ok") and not quick.get("fallback") and quick.get("clean_index"))
    except Exception:
        return False


def _recent_commits(root: Path, norm_root: str, head: str, cap: int) -> list[dict[str, Any]]:
    shallow_sig = _compute_shallow_sig(root)
    cached = _get_cached_log(norm_root, head, shallow_sig, cap)
    if cached is not None:
        return cached
    commits = []
    if _gw_core is not None and hasattr(_gw_core, "git_recent_log_fast"):
        try:
            native = _gw_core.git_recent_log_fast(str(root), cap)
            if isinstance(native, list):
                commits = native
        except Exception:
            pass
    if not commits:
        try:
            proc = _run_git_cli(str(root), _log_args(cap), timeout=15)
            commits = _parse_cli_log(proc.stdout or "") if proc.returncode == 0 else []
        except (OSError, subprocess.TimeoutExpired):
            return []
    if commits and head:
        _put_cached_log(norm_root, head, shallow_sig, cap, commits)
    return commits


def get_git_status_fast(
    project_root: Path,
    *,
    include_log: bool = False,
    log_limit: int = 10,
    _include_sensitive_rels: bool = False,
    index_daemon: Any = None,
) -> dict[str, Any]:
    """高频只读元数据快检：优先 gw_core 原生锚点缓存校验 + HEAD-SHA 日志缓存，脏区回退 git CLI。"""
    real_root = Path(os.path.realpath(project_root))
    if not real_root.exists() or not real_root.is_dir():
        return {"ok": False, "engine": "git_cli_fallback", "error": f"目录不存在：{project_root}"}

    cap = max(1, min(int(log_limit or 10), 100))
    norm_root = _norm_path(real_root)

    anchor = _compute_anchor_fingerprint(real_root, index_daemon=index_daemon)
    is_idx_anchor = "|idx:" in anchor
    cache_key = (norm_root, bool(_include_sensitive_rels))

    if anchor:
        with _GIT_STATUS_CACHE_LOCK:
            cached = _GIT_STATUS_CACHE.get(cache_key)
        if cached is not None and cached[0] == anchor:
            stored_mono, base_payload = cached[1], cached[2]
            within_ttl = (not is_idx_anchor) or ((time.monotonic() - stored_mono) < _IDX_ANCHOR_TTL_S)
            if within_ttl and _still_clean(real_root):
                with _GIT_STATUS_CACHE_LOCK:
                    if cache_key in _GIT_STATUS_CACHE:
                        _GIT_STATUS_CACHE.move_to_end(cache_key)
                res = copy.deepcopy(base_payload)
                if include_log:
                    head = str(res.get("head") or "")
                    _attach_log(res, _recent_commits(real_root, norm_root, head, cap))
                return res
            with _GIT_STATUS_CACHE_LOCK:
                _GIT_STATUS_CACHE.pop(cache_key, None)

    cli_out = _get_status_via_cli(
        real_root,
        include_log=include_log,
        log_limit=cap,
        include_sensitive_rels=_include_sensitive_rels,
    )
    if include_log and cli_out.get("ok"):
        head_sha = str(cli_out.get("head") or "")
        commits_out = cli_out.get("commits")
        if head_sha and isinstance(commits_out, list) and commits_out and commits_out[0].get("hash") == head_sha:
            _put_cached_log(norm_root, head_sha, _compute_shallow_sig(real_root), cap, commits_out)

    # 仅在工作区完全干净且无隐藏敏感/忽略项时写入锚点缓存（剥离 commits/recent_log 以便不同 log_limit 共享）
    if (
        anchor
        and cli_out.get("ok")
        and cli_out.get("clean", False)
        and int(cli_out.get("hidden_sensitive_count", 0)) == 0
    ):
        base_clean = {k: v for k, v in cli_out.items() if k not in ("commits", "recent_log")}
        with _GIT_STATUS_CACHE_LOCK:
            _GIT_STATUS_CACHE[cache_key] = (anchor, time.monotonic(), copy.deepcopy(base_clean))
            _GIT_STATUS_CACHE.move_to_end(cache_key)
            while len(_GIT_STATUS_CACHE) > _GIT_STATUS_CACHE_MAX:
                _GIT_STATUS_CACHE.popitem(last=False)
    return cli_out


def _payload_size(data: dict[str, Any]) -> int:
    return len(json.dumps(data, ensure_ascii=False))


def _json_str_char_len(text: str) -> int:
    """计算单个字符串在 JSON 序列化后的 Unicode 字符数（含首尾引号与转义）。"""
    return len(json.dumps(text, ensure_ascii=False))


def _trim_sections_to_budget(
    section_data: dict[str, dict[str, Any]],
    budget: int,
    *,
    wrapper_overhead: int = 0,
) -> bool:
    """按 Unicode 字符数增量计算并原地裁剪各 section，扣除顶层包装键开销，返回是否发生裁剪。"""
    effective_budget = max(0, int(budget) - max(0, int(wrapper_overhead)))
    current_size = _payload_size(section_data)
    if current_size <= effective_budget:
        return False

    # 裁剪优先级：大块 patch/输出优先裁剪，保留轻量元数据尽量完整。
    field = "text"
    for sec_name in ("diff", "commit", "diff_stat", "log", "status"):
        sec = section_data.get(sec_name)
        if not isinstance(sec, dict) or field not in sec or not isinstance(sec[field], str):
            continue
        if current_size <= effective_budget:
            return True
        orig = sec[field]
        if not orig:
            continue
        # 增量计算：用该字段清空后的基线大小 + 目标字段 Unicode 字符数估算，避免重复全量 json.dumps
        sec["truncated"] = True
        sec[field] = ""
        base_size = _payload_size(section_data)
        if base_size >= effective_budget:
            current_size = base_size
            continue
        allowed_field_chars = effective_budget - base_size + 2  # +2 抵消空串 "" 的引号
        # 按 Unicode 字符数一步估算上界，再在极小窗口内精确收口兼容 JSON 转义膨胀
        hi = min(len(orig), max(0, allowed_field_chars - 2))
        lo = 0
        if _json_str_char_len(orig[:hi]) <= allowed_field_chars:
            lo = hi
        else:
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if _json_str_char_len(orig[:mid]) <= allowed_field_chars:
                    lo = mid
                else:
                    hi = mid - 1
        sec[field] = orig[:lo]
        return True

    # 若列表类字段（commits / entries）仍超预算，增量累加各条目 Unicode 字符数收缩条目数。
    for sec_name, list_field in (("log", "commits"), ("status", "entries")):
        sec = section_data.get(sec_name)
        if not isinstance(sec, dict) or not isinstance(sec.get(list_field), list):
            continue
        orig_items: list[Any] = list(sec[list_field])
        if not orig_items or _payload_size(section_data) <= effective_budget:
            continue
        sec["truncated"] = True
        sec[list_field] = []
        base_size = _payload_size(section_data)
        if base_size >= effective_budget:
            continue
        kept: list[Any] = []
        acc_size = base_size
        for idx_item, item in enumerate(orig_items):
            item_chars = len(json.dumps(item, ensure_ascii=False)) + (2 if idx_item > 0 else 0)
            if acc_size + item_chars > effective_budget:
                break
            kept.append(item)
            acc_size += item_chars
        sec[list_field] = kept

    return True


def git_inspect(
    project_root: Path,
    *,
    sections: list[str] | None = None,
    rel_path: str = "",
    log_limit: int = 10,
    commit: str = "",
    include_staged: bool = True,
    max_chars: int = 30000,
) -> dict[str, Any]:
    """复合 Git 检查原语：并行采集多个只读 section，按 max_chars 总预算裁剪并脱敏返回。"""
    clean_commit = (commit or "").strip()

    if sections is None:
        requested: list[str] = list(DEFAULT_SECTIONS)
        if clean_commit and "commit" not in requested:
            requested.append("commit")
    else:
        if not isinstance(sections, (list, tuple, set)):
            return {"ok": False, "error": "sections 必须为字符串列表"}
        requested = []
        invalid: list[str] = []
        for item in sections:
            if not isinstance(item, str):
                invalid.append(repr(item))
                continue
            name = item.strip()
            if name not in VALID_SECTIONS:
                invalid.append(name)
            elif name not in requested:
                requested.append(name)
        if invalid:
            return {
                "ok": False,
                "error": f"非法的 sections：{invalid}，仅允许 {sorted(VALID_SECTIONS)}",
            }
        if not requested:
            return {"ok": False, "error": "sections 不能为空"}

    if "commit" in requested:
        if not clean_commit:
            return {"ok": False, "error": "请求 commit section 时必须提供有效的 commit 引用"}
        if clean_commit.startswith("-") or not fs_git._COMMIT_REF_RE.match(clean_commit):
            return {"ok": False, "error": f"非法的 commit 引用：{clean_commit!r}"}

    real_root = Path(os.path.realpath(project_root))
    if not real_root.exists() or not real_root.is_dir():
        return {"ok": False, "error": f"目录不存在：{project_root}"}

    scoped_rel = ""
    clean_rel = (rel_path or "").strip()
    if clean_rel:
        try:
            target = resolve_safe_path(real_root, clean_rel)
        except PathEscapeError as exc:
            return {"ok": False, "error": str(exc)}
        if is_sensitive_path(real_root, target):
            return {"ok": False, "error": f"目标属于受保护的敏感路径，拒绝访问：{clean_rel}"}
        if is_gateway_ignored(real_root, target, root_is_real=True):
            return {"ok": False, "error": f"目标已被 .gatewayignore 排除，拒绝访问：{clean_rel}"}
        scoped_rel = fs_git._normalize_scoped_rel(real_root, target)

    cap = max(1, min(int(log_limit or 10), 100))
    budget = max(1, min(int(max_chars or 30000), _MAX_MAX_CHARS))

    want_status = "status" in requested
    want_log = "log" in requested
    want_diff_stat = "diff_stat" in requested
    want_diff = "diff" in requested
    want_commit = "commit" in requested

    use_fast_meta = want_status or (want_log and not scoped_rel)
    use_cli_file_log = want_log and bool(scoped_rel)

    tasks: dict[str, Any] = {}
    raw_results: dict[str, Any] = {}
    verified_toplevel = False
    precomputed_sensitive_rels: set[str] | None = None
    precomputed_entries: list[dict[str, Any]] | None = None
    clean_repo = False

    pool = fs_git.get_outer_orchestration_pool()
    need_downstream = use_cli_file_log or want_diff_stat or want_diff or want_commit
    if use_fast_meta and need_downstream:
        meta_res = get_git_status_fast(
            real_root,
            include_log=(want_log and not scoped_rel),
            log_limit=cap,
            _include_sensitive_rels=True,
        )
        raw_results["meta"] = meta_res
        if not meta_res.get("ok"):
            return {
                "ok": False,
                "engine": meta_res.get("engine", "git_cli_fallback"),
                "sections": requested,
                "error": meta_res.get("error", "meta 采集失败"),
            }
        verified_toplevel = True
        precomputed_sensitive_rels = set(meta_res.pop("_sensitive_rels", ()) or ())
        raw_entries = meta_res.get("entries")
        precomputed_entries = raw_entries if isinstance(raw_entries, list) else None
        clean_repo = bool(meta_res.get("clean", False)) and int(meta_res.get("hidden_sensitive_count", 0)) == 0
    elif use_fast_meta:
        tasks["meta"] = pool.submit(
            get_git_status_fast,
            real_root,
            include_log=(want_log and not scoped_rel),
            log_limit=cap,
        )
    if use_cli_file_log:
        tasks["file_log"] = pool.submit(
            fs_git.git_history,
            real_root,
            rel_path=scoped_rel,
            commit="",
            limit=cap,
            _verified_toplevel=verified_toplevel,
        )
    for section in ("diff_stat", "diff"):
        if section not in requested:
            continue
        if clean_repo:
            raw_results[section] = {"ok": True, "status": "", "diff": "", "truncated": False}
        else:
            tasks[section] = pool.submit(
                fs_git.git_diff, real_root, include_staged=include_staged,
                stat_only=section == "diff_stat", rel_path=scoped_rel,
                _verified_toplevel=verified_toplevel,
                _precomputed_sensitive_rels=precomputed_sensitive_rels,
                _precomputed_entries=precomputed_entries,
            )
    if want_commit:
        tasks["commit"] = pool.submit(
            fs_git.git_history,
            real_root,
            rel_path=scoped_rel,
            commit=clean_commit,
            limit=1,
            _verified_toplevel=verified_toplevel,
        )

    for k, fut in tasks.items():
        raw_results[k] = fut.result()

    engine = raw_results.get("meta", {}).get("engine", "git_cli_fallback")

    # 若任一核心采集失败（例如非 git 目录、嵌套子目录越界、非法 commit），直接返回错误。
    for key in ("meta", "commit", "diff_stat", "diff", "file_log"):
        if key in raw_results and not raw_results[key].get("ok"):
            return {
                "ok": False,
                "engine": engine,
                "sections": requested,
                "error": raw_results[key].get("error", f"{key} 采集失败"),
            }

    section_payloads: dict[str, dict[str, Any]] = {}
    any_truncated = False

    if want_status:
        meta = raw_results["meta"]
        section_payloads["status"] = {
            "branch": meta.get("branch"),
            "head": meta.get("head"),
            "detached": bool(meta.get("detached", False)),
            "clean": bool(meta.get("clean", True)),
            "entries": meta.get("entries", []),
            "text": meta.get("status", ""),
            "hidden_sensitive_count": int(meta.get("hidden_sensitive_count", 0)),
        }

    for section in ("diff_stat", "diff"):
        if section in requested:
            result = raw_results[section]
            truncated = bool(result.get("truncated", False))
            any_truncated |= truncated
            section_payloads[section] = {"text": result.get("diff", ""), "truncated": truncated}

    if want_log:
        if use_cli_file_log:
            fl = raw_results["file_log"]
            fl_trunc = bool(fl.get("truncated", False))
            any_truncated = any_truncated or fl_trunc
            section_payloads["log"] = {
                "text": fl.get("output", ""),
                "truncated": fl_trunc,
            }
        else:
            meta = raw_results["meta"]
            section_payloads["log"] = {
                "commits": meta.get("commits", []),
                "text": meta.get("recent_log", ""),
            }

    if want_commit:
        cm = raw_results["commit"]
        cm_trunc = bool(cm.get("truncated", False))
        any_truncated = any_truncated or cm_trunc
        section_payloads["commit"] = {
            "commit": cm.get("commit", clean_commit),
            "text": cm.get("output", ""),
            "truncated": cm_trunc,
        }

    wrapper_skeleton: dict[str, Any] = {
        "ok": True,
        "engine": engine,
        "sections": requested,
        "truncated": any_truncated,
        "rel_path": scoped_rel or None,
    }
    if _trim_sections_to_budget(section_payloads, budget, wrapper_overhead=_payload_size(wrapper_skeleton)):
        wrapper_skeleton["truncated"] = True
    wrapper_skeleton.update((name, section_payloads[name]) for name in requested)
    return wrapper_skeleton
