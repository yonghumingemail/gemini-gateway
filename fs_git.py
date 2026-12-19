"""只读 Git 工具集：git_diff、git_status 与 git_history。"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any

from fs_common import _MAX_DIFF_CHARS
from path_guard import (
    PathEscapeError,
    is_gateway_ignored,
    is_gateway_ignored_rel,
    is_sensitive_path,
    resolve_safe_path,
)
from redact import redact_secrets, redact_source_secrets

try:
    import gw_core as _gw_core  # type: ignore[import-not-found]
except Exception:
    _gw_core = None  # type: ignore[assignment]

_GATEWAY_ROOT_STR = str(Path(__file__).resolve().parent)

_COMMIT_REF_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9._/~^@][A-Za-z0-9._/~^@-]{0,63}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")

_GIT_STRIP_ENV_KEYS: frozenset[str] = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
    "GIT_TEXTCONV",
    "GIT_PAGER",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_NAMESPACE",
    "GIT_SUPER_PREFIX",
    "GIT_LITERAL_PATHSPECS",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
    "GIT_CEILING_DIRECTORIES",
})
_GIT_GLOBAL_READONLY_ARGS: tuple[str, ...] = (
    "--no-pager",
    "-c", "core.quotepath=false",
    "-c", "core.fsmonitor=false",
    "-c", "diff.external=",
    "-c", "log.showSignature=false",
)
_GIT_DIFF_SUBCOMMANDS: frozenset[str] = frozenset({"diff", "show", "log"})

_GIT_DIFF_CACHE_LOCK = threading.Lock()
_GIT_DIFF_CACHE: OrderedDict[tuple[Any, ...], tuple[str, str]] = OrderedDict()
_GIT_DIFF_CACHE_MAX = 32
_GIT_DIFF_MAX_DIRTY_STAT = 64
_GIT_DIFF_CACHE_MAX_ENTRY_CHARS = 2_000_000


def invalidate_git_diff_cache(project_root: Path | str | None = None) -> int:
    """主动失效指定项目（或全部项目）的脏区 git_diff 缓存。"""
    with _GIT_DIFF_CACHE_LOCK:
        if project_root is None:
            n = len(_GIT_DIFF_CACHE)
            _GIT_DIFF_CACHE.clear()
            return n
        norm_root = os.path.normcase(os.path.realpath(str(project_root)))
        to_del = [k for k in _GIT_DIFF_CACHE if k[0] == norm_root]
        for k in to_del:
            _GIT_DIFF_CACHE.pop(k, None)
        return len(to_del)


def _compute_dirty_diff_cache_key(
    real_root: Path,
    status_entries: list[dict] | None,
    scoped_rel: str,
    stat_only: bool,
    include_staged: bool,
    sensitive_rels: set[str] | None = None,
) -> tuple[Any, ...] | None:
    if status_entries is None or len(status_entries) > _GIT_DIFF_MAX_DIRTY_STAT:
        return None
    try:
        import gw_core as _gw_core  # type: ignore[import-not-found]

        base_fp = str(_gw_core.git_anchor_fingerprint(str(real_root)))
    except Exception:
        base_fp = ""
    if not base_fp:
        dot_git = real_root / ".git"
        try:
            st_idx = (dot_git / "index").stat()
            st_head = (dot_git / "HEAD").stat()
            base_fp = f"{st_head.st_mtime_ns}:{st_head.st_size}|{st_idx.st_mtime_ns}:{st_idx.st_size}"
        except OSError:
            return None

    now_sec = int(time.time())
    sig_parts: list[tuple[Any, ...]] = []
    for ent in status_entries:
        rel = str(ent.get("path") or "").strip()
        xy = f"{ent.get('staged', '')}{ent.get('unstaged', '')}"
        if not rel or os.path.isabs(rel) or ".." in Path(rel).parts or rel.startswith('"') or " -> " in rel:
            return None
        p = real_root / rel
        try:
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode):
                return None
            if (st.st_mtime_ns // 1_000_000_000) >= now_sec:
                return None  # racy-git 防护：同一秒内修改不缓存
            sig_parts.append((rel, xy, st.st_mode, st.st_mtime_ns, st.st_ctime_ns, st.st_size))
        except FileNotFoundError:
            if "D" in xy:
                sig_parts.append((rel, xy, "MISSING"))
            else:
                return None
        except OSError:
            return None
    sig_parts.sort(key=lambda x: x[0])
    norm_root = os.path.normcase(os.path.realpath(str(real_root)))
    sens_key = None if sensitive_rels is None else tuple(sorted(sensitive_rels))
    return norm_root, base_fp, tuple(sig_parts), scoped_rel, bool(stat_only), bool(include_staged), sens_key

# 2 级模块复用线程池（外层聚合编排池 -> 内层 Git 子进程池），严格单向隔离防止嵌套死锁
_POOL_INIT_LOCK = threading.Lock()
_OUTER_ORCHESTRATION_POOL: ThreadPoolExecutor | None = None
_INNER_GIT_POOL: ThreadPoolExecutor | None = None


def get_outer_orchestration_pool() -> ThreadPoolExecutor:
    """获取外层聚合编排复用池（workspace_snapshot / git_inspect）。"""
    global _OUTER_ORCHESTRATION_POOL
    pool = _OUTER_ORCHESTRATION_POOL
    if pool is not None:
        return pool
    with _POOL_INIT_LOCK:
        if _OUTER_ORCHESTRATION_POOL is None:
            _OUTER_ORCHESTRATION_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="gw-outer")
        return _OUTER_ORCHESTRATION_POOL


def get_inner_git_pool() -> ThreadPoolExecutor:
    """获取内层 Git 子进程复用池（_collect_git / fs_git.git_diff / git_engine CLI）。"""
    global _INNER_GIT_POOL
    pool = _INNER_GIT_POOL
    if pool is not None:
        return pool
    with _POOL_INIT_LOCK:
        if _INNER_GIT_POOL is None:
            _INNER_GIT_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="gw-git-inner")
        return _INNER_GIT_POOL


def shutdown_shared_pools(wait: bool = False, cancel_futures: bool = True) -> None:
    """关闭并清空模块级 2 级复用线程池（幂等；后续调用 get_*_pool 会按需重建）。"""
    global _OUTER_ORCHESTRATION_POOL, _INNER_GIT_POOL
    with _POOL_INIT_LOCK:
        outer = _OUTER_ORCHESTRATION_POOL
        inner = _INNER_GIT_POOL
        _OUTER_ORCHESTRATION_POOL = None
        _INNER_GIT_POOL = None
    for pool in (outer, inner):
        if pool is not None:
            try:
                pool.shutdown(wait=wait, cancel_futures=cancel_futures)
            except Exception:
                pass


def _verify_git_toplevel(run_fn, real_root: Path) -> str | None:
    """校验 git rev-parse --show-toplevel 与当前项目 real_root 一致，防止嵌套子目录泄露上级仓库。"""
    top = run_fn(["rev-parse", "--show-toplevel"])
    top_str = (top.stdout or "").strip()
    if top.returncode != 0 or not top_str:
        return "不是 git 仓库"
    real_top = os.path.realpath(top_str)
    if os.path.normcase(real_top) != os.path.normcase(str(real_root)):
        return "当前项目目录不是 git 仓库根目录，拒绝访问上级仓库信息"
    return None


def _unquote_path(path: str) -> str:
    path = path.strip()
    return path[1:-1] if len(path) >= 2 and path[0] == path[-1] == '"' else path


def _extract_porcelain_paths(line: str) -> list[str]:
    """从 porcelain 记录提取旧路径与新路径。"""
    return [path for part in line[3:].split(" -> ") if (path := _unquote_path(part))]


def _is_hidden_git_path(real_root: Path, rel: str) -> bool:
    """判定 git 相对路径是否命中敏感文件或 .gatewayignore 排除规则。"""
    clean_rel = rel.replace("\\", "/")
    while clean_rel.startswith("./"):
        clean_rel = clean_rel[2:]
    clean_rel = clean_rel.lstrip("/")
    if not clean_rel:
        return False
    target = real_root / clean_rel
    if is_sensitive_path(real_root, target):
        return True
    if is_gateway_ignored(real_root, target, root_is_real=True):
        return True
    return is_gateway_ignored_rel(real_root, clean_rel, is_dir=False, root_is_real=True)


def _filter_hidden_entries(
    real_root: Path,
    raw_entries: list[dict],
    sensitive_rels: set[str],
) -> list[dict]:
    """纵深校验 status entries，剔除敏感路径或 .gatewayignore 命中项并补齐 sensitive_rels。"""
    kept_entries: list[dict] = []
    for entry in raw_entries:
        if not isinstance(entry, dict):
            kept_entries.append(entry)
            continue
        raw_path = str(entry.get("path") or "").strip().replace("\\", "/")
        orig_item = str(entry.get("orig_path") or "").strip().replace("\\", "/")
        candidates: list[str] = []
        if raw_path:
            if " -> " in raw_path:
                candidates.extend(p.strip().strip('"') for p in raw_path.split(" -> ", 1))
            else:
                candidates.append(raw_path.strip('"'))
        if orig_item:
            candidates.append(orig_item.strip('"'))
        hidden = False
        for cand in candidates:
            if not cand:
                continue
            try:
                if _is_hidden_git_path(real_root, cand):
                    sensitive_rels.add(cand)
                    hidden = True
            except OSError:
                sensitive_rels.add(cand)
                hidden = True
        if not hidden:
            kept_entries.append(entry)
    return kept_entries


def _filter_porcelain_status(real_root: Path, raw_status: str) -> tuple[str, set[str]]:
    """过滤命中 is_sensitive_path 或 .gatewayignore 的 git status 行，并返回命中的相对路径集合。"""
    kept_lines: list[str] = []
    sensitive_paths: set[str] = set()
    for line in raw_status.splitlines(keepends=True):
        paths = _extract_porcelain_paths(line.rstrip("\r\n"))
        hit = False
        for rel in paths:
            try:
                if _is_hidden_git_path(real_root, rel):
                    hit = True
                    sensitive_paths.add(rel.replace("\\", "/"))
            except OSError:
                continue
        if not hit:
            kept_lines.append(line)
    return "".join(kept_lines), sensitive_paths


_STAT_LINE_RE = re.compile(r"^ (.+?)\s+\|\s+(?:\d+|Bin\b|Unmerged\b)")
_BRACED_RENAME_RE = re.compile(r"^(.*)\{(.*?) => (.*?)\}(.*)$")


def _extract_stat_paths(path_part: str) -> list[str]:
    """从 git log --stat 单行左侧提取相对路径（兼容普通路径与 rename 的 'a => b' / '{a => b}'）。"""
    cleaned = _unquote_path(path_part)
    if not cleaned:
        return []
    if m := _BRACED_RENAME_RE.match(cleaned):
        prefix, old, new, suffix = m.groups()
        paths = ((prefix + segment + suffix).replace("//", "/").strip("/") for segment in (old, new))
        return [path for path in paths if path]
    if " => " in cleaned:
        return [path for part in cleaned.split(" => ") if (path := _unquote_path(part))]
    return [cleaned]


def _hidden_history_path(root: Path, rel: str) -> bool:
    try:
        return _is_hidden_git_path(root, rel)
    except OSError:
        return True


def _filter_log_stat_output(real_root: Path, raw_output: str) -> tuple[str, int]:
    """过滤 git log --stat 输出中命中 is_sensitive_path 的文件路径行，防止敏感文件名泄露。"""
    kept_lines: list[str] = []
    hidden_count = 0
    for line in raw_output.splitlines(keepends=True):
        m = _STAT_LINE_RE.match(line.rstrip("\r\n"))
        if m and any(_hidden_history_path(real_root, rel) for rel in _extract_stat_paths(m.group(1))):
            hidden_count += 1
        else:
            kept_lines.append(line)
    return "".join(kept_lines), hidden_count


def _normalize_scoped_rel(real_root: Path, target: Path) -> str:
    """将目标路径归一化为相对仓库根的 POSIX 路径；'.' 与 './' 统一归为空串。"""
    rel = target.relative_to(real_root).as_posix().strip()
    if rel in ("", ".", "./"):
        return ""
    if rel.startswith("./"):
        rel = rel[2:]
    return "" if rel in ("", ".", "./") else rel


def _git_readonly_env(real_root: Path | str | None = None) -> dict[str, str]:
    """构造剥离危险覆写变量并设置 GIT_CEILING_DIRECTORIES 的只读 Git 环境变量。"""
    env = {
        k: v for k, v in os.environ.items()
        if k.upper() not in _GIT_STRIP_ENV_KEYS and not k.upper().startswith("GIT_CONFIG_")
    }
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    if real_root is not None:
        root_path = Path(os.path.realpath(str(real_root)))
        parent_path = root_path.parent
        if parent_path != root_path:
            env["GIT_CEILING_DIRECTORIES"] = str(parent_path)
    return env


def _build_git_readonly_cmd(args: list[str]) -> list[str]:
    """组装统一加固的只读 git 命令参数（禁 pager/fsmonitor/外部 diff/签名校验/textconv）。"""
    cleaned = list(args)
    if cleaned[:2] == ["-c", "core.quotepath=false"]:
        cleaned = cleaned[2:]
    if cleaned and cleaned[0] in _GIT_DIFF_SUBCOMMANDS:
        extra = [flag for flag in ("--no-ext-diff", "--no-textconv") if flag not in cleaned[1:]]
        cleaned[1:1] = extra
    return ["git", *_GIT_GLOBAL_READONLY_ARGS, *cleaned]


def _run_readonly(root: Path, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        _build_git_readonly_cmd(args), cwd=str(root), env=_git_readonly_env(root),
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
    )


def _git_scope(root: Path, rel_path: str, operation: str):
    clean = (rel_path or "").strip()
    if not clean:
        return "", None
    try:
        target = resolve_safe_path(root, clean)
    except PathEscapeError as exc:
        return "", str(exc)
    if is_sensitive_path(root, target):
        return "", f"目标属于受保护的敏感路径，拒绝{operation}：{clean}"
    if is_gateway_ignored(root, target, root_is_real=True):
        return "", f"目标命中 .gatewayignore 排除规则，拒绝{operation}：{clean}"
    return _normalize_scoped_rel(root, target), None


def _classify_diff_needs(
    entries: list[dict],
    *,
    include_staged: bool,
    scoped_rel: str,
) -> tuple[bool, bool]:
    """根据 status entries 判断是否需要执行 unstaged / staged git diff；结构异常时保守回退全量执行。"""
    need_unstaged = False
    need_staged = False
    scoped_norm = os.path.normcase(scoped_rel).replace("\\", "/") if scoped_rel else ""
    scoped_prefix = f"{scoped_norm}/" if scoped_norm else ""

    for entry in entries:
        if not isinstance(entry, dict):
            return True, bool(include_staged)
        if scoped_norm:
            raw_path = str(entry.get("path") or "").strip()
            if "\\" in raw_path:
                return True, bool(include_staged)
            paths = (os.path.normcase(p.strip().strip('"')).replace("\\", "/") for p in raw_path.split(" -> "))
            if not any(p == scoped_norm or p.startswith(scoped_prefix) for p in paths):
                continue

        unstaged = str(entry.get("unstaged") or "").strip()
        staged = str(entry.get("staged") or "").strip()
        if unstaged and unstaged != "?":
            need_unstaged = True
        if include_staged and staged and staged != "?":
            need_staged = True
        if need_unstaged and (not include_staged or need_staged):
            break

    return need_unstaged, need_staged


def _dirty_pathspecs(entries, include_staged, sensitive_rels):
    """仅在少量、无重命名/复制的脏文件可精确识别时使用 literal pathspec。"""
    if not entries or len(entries) > _GIT_DIFF_MAX_DIRTY_STAT:
        return []
    specs = []
    for entry in entries:
        if not isinstance(entry, dict):
            return []
        unstaged = str(entry.get("unstaged") or "").strip()
        staged = str(entry.get("staged") or "").strip()
        raw = str(entry.get("path") or "").strip()
        if any(c in unstaged + staged for c in "RC") or " -> " in raw or raw.startswith('"') or "\\" in raw:
            return []
        if unstaged not in ("", "?") or (include_staged and staged not in ("", "?")):
            # 仅剥离单个 "./" 前缀，避免误伤 .editorconfig / .github 等根目录点文件
            path = raw.removeprefix("./")
            if path and path not in sensitive_rels:
                specs.append(f":(literal){path}")
    return specs


def _diff_page(full_text, status, offset):
    end = offset + _MAX_DIFF_CHARS
    truncated = end < len(full_text)
    return {
        "ok": True, "status": status, "diff": full_text[offset:end], "truncated": truncated,
        "total_chars": len(full_text), "next_char_offset": end if truncated else None,
    }


def git_diff(
    project_root: Path,
    include_staged: bool = True,
    stat_only: bool = False,
    rel_path: str = "",
    char_offset: int = 0,
    *,
    _verified_toplevel: bool = False,
    _precomputed_sensitive_rels: set[str] | None = None,
    _precomputed_entries: list[dict] | None = None,
) -> dict:
    real_root = Path(os.path.realpath(project_root))
    offset = max(0, int(char_offset or 0))
    scoped_rel, error = _git_scope(real_root, rel_path, "查看 diff")
    if error is not None:
        return {"ok": False, "error": error}
    _run = partial(_run_readonly, real_root)

    status_entries: list[dict] | None = None
    try:
        if not _verified_toplevel and _precomputed_sensitive_rels is None:
            from v3_index.git_engine import get_git_status_fast

            fast_status = get_git_status_fast(real_root, include_log=False, _include_sensitive_rels=True)
            if not fast_status.get("ok"):
                return {"ok": False, "error": fast_status.get("error", "不是 git 仓库")}
            filtered_status, extra_hidden = _filter_porcelain_status(
                real_root, str(fast_status.get("status", "")),
            )
            sensitive_rels = set(fast_status.get("_sensitive_rels") or ()) | extra_hidden
            raw_entries = fast_status.get("entries")
            if isinstance(raw_entries, list):
                status_entries = _filter_hidden_entries(real_root, raw_entries, sensitive_rels)
            if (
                fast_status.get("clean", False)
                and int(fast_status.get("hidden_sensitive_count", 0)) == 0
                and not sensitive_rels
            ):
                return _diff_page("", redact_secrets(filtered_status), offset)
        else:
            if not _verified_toplevel:
                top_err = _verify_git_toplevel(_run, real_root)
                if top_err:
                    return {"ok": False, "error": top_err}
            if _precomputed_sensitive_rels is not None:
                filtered_status = ""
                sensitive_rels = set(_precomputed_sensitive_rels)
                if isinstance(_precomputed_entries, list):
                    status_entries = _filter_hidden_entries(real_root, _precomputed_entries, sensitive_rels)
            else:
                status = _run(["status", "--porcelain"])
                if status.returncode != 0:
                    return {"ok": False, "error": "不是 git 仓库"}
                filtered_status, sensitive_rels = _filter_porcelain_status(real_root, status.stdout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"git 调用失败：{exc}"}

    need_unstaged, need_staged = True, bool(include_staged)
    if status_entries is not None:
        need_unstaged, need_staged = _classify_diff_needs(
            status_entries, include_staged=include_staged, scoped_rel=scoped_rel,
        )

    base_flags = ["--stat"] if stat_only else []
    exclude = [f":(exclude,literal){p.replace(chr(92), '/')}" for p in sorted(sensitive_rels) if p]
    specs = [f":(literal){scoped_rel}"] if scoped_rel else _dirty_pathspecs(
        status_entries, include_staged, sensitive_rels,
    )
    tail = ["--", *(specs or ["."]), *exclude] if specs or exclude else []
    diff_cache_key = _compute_dirty_diff_cache_key(
        real_root, status_entries, scoped_rel, stat_only, include_staged, sensitive_rels=sensitive_rels,
    )

    def _store_and_paginate(full_text: str, status_text: str) -> dict[str, Any]:
        if diff_cache_key is not None and len(full_text) <= _GIT_DIFF_CACHE_MAX_ENTRY_CHARS:
            with _GIT_DIFF_CACHE_LOCK:
                _GIT_DIFF_CACHE[diff_cache_key] = (full_text, status_text)
                _GIT_DIFF_CACHE.move_to_end(diff_cache_key)
                while len(_GIT_DIFF_CACHE) > _GIT_DIFF_CACHE_MAX:
                    _GIT_DIFF_CACHE.popitem(last=False)
        return _diff_page(full_text, status_text, offset)

    if diff_cache_key is not None:
        with _GIT_DIFF_CACHE_LOCK:
            cached_diff = _GIT_DIFF_CACHE.get(diff_cache_key)
            if cached_diff is not None:
                _GIT_DIFF_CACHE.move_to_end(diff_cache_key)
        if cached_diff is not None:
            return _diff_page(*cached_diff, offset)

    # The raw Rust diff has a different patch format. Its public route is
    # disabled until the golden differential (including headers) is exact.
    # Select Git before any execution, including stat-only and scoped calls.
    parts: list[str] = []
    commands = []
    if need_unstaged:
        commands.append(("git diff", ["diff", *base_flags, *tail]))
    if need_staged:
        commands.append(("git diff --staged", ["diff", "--staged", *base_flags, *tail]))
    try:
        if len(commands) > 1:
            pool = get_inner_git_pool()
            pending = [(label, pool.submit(_run, args)) for label, args in commands]
            procs = [(label, future.result()) for label, future in pending]
        else:
            procs = [(label, _run(args)) for label, args in commands]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error_code": "GIT_DIFF_FAILED", "error": f"git diff 失败：{exc}"}

    for label, proc in procs:
        if proc.returncode != 0:
            stderr_summary = redact_secrets((proc.stderr or "").strip())[:500]
            return {
                "ok": False,
                "error_code": "GIT_DIFF_FAILED",
                "returncode": proc.returncode,
                "stderr": stderr_summary,
                "error": (
                    f"{label} 执行失败（exit={proc.returncode}）"
                    + (f"：{stderr_summary}" if stderr_summary else "")
                ),
            }
        parts.append(proc.stdout)

    return _store_and_paginate(
        redact_source_secrets("".join(parts)),
        redact_secrets(filtered_status),
    )


def git_status(project_root: Path, include_log: bool = False) -> dict:
    """轻量查看 git 工作区状态（含未追踪文件），可选附带最近 10 条 oneline 提交记录。"""
    from v3_index.git_engine import get_git_status_fast

    real_root = Path(os.path.realpath(project_root))
    res = get_git_status_fast(real_root, include_log=include_log, log_limit=10)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "不是 git 仓库")}
    filtered_status, _ = _filter_porcelain_status(real_root, str(res.get("status", "")))
    out: dict = {
        "ok": True,
        "clean": not bool(filtered_status.strip()),
        "status": filtered_status,
    }
    if include_log:
        out["recent_log"] = res.get("recent_log", "")
    return out


def git_history(
    project_root: Path,
    rel_path: str = "",
    commit: str = "",
    limit: int = 10,
    skip: int = 0,
    *,
    _verified_toplevel: bool = False,
) -> dict:
    """只读查看 Git 提交历史（git log --stat）或单个提交详情（git show --stat --patch），无需 Exec 授权。"""
    real_root = Path(os.path.realpath(project_root))
    scoped_rel, error = _git_scope(real_root, rel_path, "查看历史")
    if error is not None:
        return {"ok": False, "error": error}

    clean_commit = (commit or "").strip()
    if clean_commit:
        if clean_commit.startswith("-") or not _COMMIT_REF_RE.match(clean_commit):
            return {"ok": False, "error": f"非法的 commit 引用：{clean_commit!r}"}

    cap = max(1, min(int(limit or 10), 30))
    skip_n = max(0, int(skip or 0))

    _run = partial(_run_readonly, real_root)

    if not _verified_toplevel:
        try:
            top_err = _verify_git_toplevel(_run, real_root)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "error": f"git 调用失败：{exc}"}
        if top_err:
            return {"ok": False, "error": top_err}

    tail = ["--", f":(literal){scoped_rel}"] if scoped_rel else []
    hidden_sensitive_count = 0
    resolved_commit = ""
    if clean_commit:
        try:
            rev_proc = _run(
                ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{clean_commit}^{{commit}}"]
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "error": f"git rev-parse 失败：{exc}"}
        resolved_sha = (rev_proc.stdout or "").strip()
        if rev_proc.returncode != 0 or not _COMMIT_SHA_RE.match(resolved_sha):
            return {"ok": False, "error": f"非法的 commit 引用或目标不是有效提交：{clean_commit!r}"}
        resolved_commit = resolved_sha

        show_files_args = ["show", "--name-only", "--no-renames", "-z", "--format=", resolved_commit, *tail]
        try:
            files_proc = _run(show_files_args)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "error": f"git show 失败：{exc}"}
        if files_proc.returncode != 0:
            err = (files_proc.stderr or files_proc.stdout or f"git show 返回码 {files_proc.returncode}").strip()
            return {"ok": False, "error": redact_secrets(err[:1000])}
        paths = [path for item in (files_proc.stdout or "").split("\x00") if (path := item.strip("\r\n"))]
        safe_paths = [path for path in paths if not _hidden_history_path(real_root, path)]
        hidden_sensitive_count = len(paths) - len(safe_paths)
        if hidden_sensitive_count and not safe_paths:
            args = ["show", "--format=commit %H%nAuthor: %an%nDate: %ad%n%n%s", "--no-patch", resolved_commit]
        else:
            if hidden_sensitive_count:
                tail = ["--", *(f":(literal){path}" for path in safe_paths)]
            args = ["show", "--stat", "--patch", resolved_commit, *tail]
        mode = "show"
    else:
        args = ["log", "-n", str(cap)]
        if skip_n > 0:
            args.append(f"--skip={skip_n}")
        args.extend(["--stat", "--date=short", "--format=commit %h %ad %an %s", *tail])
        mode = "log"

    try:
        proc = _run(args)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"git {mode} 失败：{exc}"}

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"git {mode} 返回码 {proc.returncode}").strip()
        return {"ok": False, "error": redact_secrets(err[:1000])}

    raw_output = proc.stdout or ""
    if mode == "log":
        raw_output, log_hidden = _filter_log_stat_output(real_root, raw_output)
        hidden_sensitive_count += log_hidden

    from redact import redact_prefix

    suffix = (
        f"\n\n[已过滤 {hidden_sensitive_count} 个敏感文件的变更内容]\n"
        if hidden_sensitive_count > 0
        else ""
    )
    body_budget = max(0, _MAX_DIFF_CHARS - len(suffix))
    output, truncated = redact_prefix(raw_output, body_budget)
    if suffix:
        output = output.rstrip() + suffix

    return {
        "ok": True,
        "mode": mode,
        "commit": resolved_commit or None,
        "rel_path": scoped_rel or None,
        "truncated": truncated,
        "output": output,
    }

