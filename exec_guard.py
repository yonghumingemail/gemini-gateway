# === FILE: exec_guard.py ===
"""通用命令执行安全门禁：路径解析、防误操作拒绝表与标准未授权响应。"""
from __future__ import annotations

import os
import re
from pathlib import Path

from path_guard import (
    PathEscapeError,
    _PROTECTED_GATEWAY_DIRS,
    _is_link_or_junction,
    ensure_within_root,
    is_protected_gateway_dir,
)

# 允许 git 在危险子命令前携带 -C / --git-dir / --work-tree / -c 全局参数（含引号值）
_GIT_OPT_ARG = r"""(?:"[^"]*"|'[^']*'|\S+)"""
_GIT_GLOBAL_OPTS = (
    r"(?:\s+(?:"
    rf"-C(?:\s+{_GIT_OPT_ARG}|{_GIT_OPT_ARG})"
    rf"|--git-dir(?:={_GIT_OPT_ARG}|\s+{_GIT_OPT_ARG})"
    rf"|--work-tree(?:={_GIT_OPT_ARG}|\s+{_GIT_OPT_ARG})"
    rf"|-c(?:\s+{_GIT_OPT_ARG}|{_GIT_OPT_ARG})"
    r"))*"
)

# 极简防误操作拒绝表（定位为防误操作而非 OS 沙箱）
_ACCIDENT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"(?im)^rm(?=\s+(?:[^;&|\r\n]*\s)?-[a-z]*r)(?=\s+(?:[^;&|\r\n]*\s)?-[a-z]*f)\s+[^;&|\r\n]*\s(?:/|~|\*|\.\.(?:/|\\|$))"),
        "禁止高危递归删除根目录/家目录/上级目录",
    ),
    (
        re.compile(r"(?im)^(?:format\s+[a-z]:|diskpart\b|mkfs(?:\.[a-z0-9]+)?\b|dd\s+if=)"),
        "禁止磁盘格式化或底层块设备写入命令",
    ),
    (
        re.compile(r"(?im)^(?:shutdown|reboot|halt|poweroff)\b"),
        "禁止关机或重启主机命令",
    ),
]

_PS_REMOVE_CMDS = frozenset({"remove-item", "ri", "rd", "del", "rm", "rmdir", "erase"})
_PS_COMMAND_FLAG_RE = re.compile(
    r"(?i)\s[-/](?:c|co|com|comm|comma|comman|command)\s+(.+)$"
)
_PS_REC_FLAG_RE = re.compile(r"(?i)(?:^|\s)-(?:r|re|rec|recu|recur|recurs|recurse)\b")
_PS_FORCE_FLAG_RE = re.compile(r"(?i)(?:^|\s)-fo[a-z]*\b")
_PS_DANGEROUS_TARGET_RE = re.compile(r"(?i)(?:[a-z]:[\\/]|\\\\|\*)")
_GIT_GLOBAL_VALUE_OPTS = frozenset(
    {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--exec-path"}
)
_GIT_GLOBAL_BOOL_OPTS = frozenset({
    "-p", "-P", "--paginate", "--no-pager", "--bare", "--no-replace-objects",
    "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs",
    "--no-optional-locks", "--no-lazy-fetch", "--no-advice",
})
_GIT_CONFIG_READONLY_FLAGS = frozenset(
    {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l", "--show-origin", "--show-scope"}
)
_GIT_CONFIG_WRITE_FLAGS = frozenset({
    "--global", "--system", "--local", "--add", "--unset", "--unset-all",
    "--replace-all", "--remove-section", "--rename-section",
})
_CMD_TOKEN_RE = re.compile(r'''"([^"]*)"|'([^']*)'|(\S+)''')
_EXE_SUFFIXES = (".exe", ".cmd", ".bat", ".com")
_DANGEROUS_GIT_CONFIG_KEYS = frozenset({
    "core.sshcommand", "core.fsmonitor", "core.hookspath", "credential.helper", "diff.external",
    "merge.tool", "sequence.editor", "uploadpack.packobjectshook", "protocol.ext.allow",
})


def _split_cmd_tokens(clause: str) -> list[str]:
    """轻量切分单条分句参数并去外层引号（兼容 Windows 路径反斜杠，不依赖 shlex 抛错）。"""
    return [match.group(match.lastindex) for match in _CMD_TOKEN_RE.finditer(clause)]


def _normalize_argv0_name(raw_token: str) -> str:
    """将 argv[0] 归一为小写去引号、去路径、去常见可执行后缀的 basename。"""
    cleaned = raw_token.strip().strip('"').strip("'")
    if not cleaned:
        return ""
    base = re.split(r"[\\/]+", cleaned)[-1].lower()
    for suffix in _EXE_SUFFIXES:
        if base.endswith(suffix) and len(base) > len(suffix):
            base = base[: -len(suffix)]
            break
    return base


def _normalize_clause_argv0(clause: str) -> tuple[str, str]:
    """将分句首词（argv[0]）归一为 basename，返回 (cmd_name_lower, normalized_clause)。"""
    text = clause.strip()
    first = _CMD_TOKEN_RE.match(text)
    name = _normalize_argv0_name(first.group(0)) if first else ""
    return (name, name + text[first.end():]) if name else ("", text)


def _escaped_double_quote(cmd: str, pos: int) -> bool:
    """Windows backslashes and PowerShell backticks escape by parity of the adjacent run."""
    if not pos or cmd[pos - 1] not in ("\\", "`"):
        return False
    start = pos - 1
    while start and cmd[start - 1] == cmd[pos - 1]:
        start -= 1
    return (pos - start) % 2 == 1


def _split_command_clauses(cmd: str) -> tuple[list[str], str | None]:
    """Split on unquoted shell delimiters, retaining original token and escape text."""
    clauses: list[str] = []
    quote = None
    start = 0
    for pos, ch in enumerate(cmd):
        if quote is not None:
            if ch == quote and (quote == "'" or not _escaped_double_quote(cmd, pos)):
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch in ";&|\r\n":
            if piece := cmd[start:pos].strip():
                clauses.append(piece)
            start = pos + 1
    if tail := cmd[start:].strip():
        clauses.append(tail)
    return clauses, None


def _extract_nested_shell_command(cmd_name: str, norm_clause: str) -> str | None:
    """提取 cmd / powershell / pwsh / bash / sh 包裹的内层命令字符串。"""
    if cmd_name == "cmd":
        match = re.search(r"(?i)\s/[ck]\s+(.+)$", norm_clause)
    elif cmd_name in ("powershell", "pwsh"):
        match = _PS_COMMAND_FLAG_RE.search(norm_clause)
    elif cmd_name in ("bash", "sh"):
        match = re.search(r"(?i)\s-[a-z]*c\s+(.+)$", norm_clause)
    else:
        return None
    if not match or not (inner := match.group(1).strip()):
        return None
    if len(inner) >= 2 and inner[0] == inner[-1] and inner[0] in ('"', "'"):
        q = inner[0]
        inner = inner[1:-1].strip()
        if q == '"':
            inner = inner.replace('\\"', '"').replace('`"', '"')
    if inner.startswith("&"):
        inner = inner[1:].strip()
    if len(inner) >= 2 and inner[0] == "{" and inner[-1] == "}":
        inner = inner[1:-1].strip()
    return inner or None


def _iter_normalized_clauses(cmd: str) -> tuple[list[tuple[str, str]], str | None]:
    """按引号感知分隔符拆分子句并归一 argv[0]；基于严格长度单调递减与 seen 去重迭代解包嵌套 shell。"""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    pending: list[str] = [cmd]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        raw_clauses, err = _split_command_clauses(current)
        if err:
            return [], err
        next_inners: list[str] = []
        for raw_clause in raw_clauses:
            cmd_name, norm_clause = _normalize_clause_argv0(raw_clause)
            if not norm_clause:
                continue
            out.append((cmd_name, norm_clause))
            inner = _extract_nested_shell_command(cmd_name, norm_clause)
            if inner and len(inner) < len(norm_clause) and len(inner) < len(current) and inner not in seen:
                next_inners.append(inner)
        pending.extend(reversed(next_inners))
    return out, None


def _is_dangerous_delete_target(arg: str) -> bool:
    """仅拦截主机级高危删除目标（根目录、盘符根、整盘通配、家目录根、当前目录根、上级穿越）。"""
    val = arg.strip().strip('"').strip("'")
    if not val:
        return False
    low = val.lower()
    if val in ("/", "\\", ".", "./", ".\\", "*", "~", "/*", "\\*", "~/", "~\\"):
        return True
    if low in ("$home", "${home}", "%userprofile%", "$env:userprofile"):
        return True
    if re.fullmatch(r"[a-zA-Z]:[\\/]?(\*)?", val):
        return True
    return ".." in re.split(r"[\\/]+", val)


def _check_rm_clause(cmd_name: str, norm_clause: str) -> str | None:
    """拦截 rm 递归（含 --recursive / -r / -R / -rf）删除高危路径（/、~、$HOME、.、..、* 等）。"""
    if cmd_name != "rm":
        return None
    tokens = _split_cmd_tokens(norm_clause)[1:]
    has_recursive = False
    targets: list[str] = []
    after_dd = False
    for tok in tokens:
        if not after_dd and tok == "--":
            after_dd = True
            continue
        if not after_dd and tok.startswith("-"):
            low = tok.lower()
            if low == "--recursive" or (not low.startswith("--") and "r" in low[1:]):
                has_recursive = True
            continue
        targets.append(tok)
    if has_recursive and any(_is_dangerous_delete_target(t) for t in targets):
        return "禁止高危递归删除根目录/家目录/当前目录或上级目录"
    return None


def _check_rd_clause(cmd_name: str, norm_clause: str) -> str | None:
    """拦截 Windows cmd 风格 rd / rmdir / del / erase 的 /s 高危目标或空目标递归删除。"""
    if cmd_name not in ("rd", "rmdir", "del", "erase"):
        return None
    tokens = _split_cmd_tokens(norm_clause)[1:]
    has_s = any(tok.lower() in ("/s", "-s") for tok in tokens)
    targets = [tok for tok in tokens if not (tok.startswith(("/", "-")) and len(tok.lower()) <= 3)]
    if has_s and (not targets or any(_is_dangerous_delete_target(t) for t in targets)):
        return f"禁止使用 {cmd_name} /s 递归删除高危目录或文件"
    return None


def _check_ps_remove_item(cmd_name: str, norm_clause: str) -> str | None:
    """顺序无关地拦截 PowerShell Remove-Item（及别名 ri/rd/del）高危递归删除（含相对穿越与家目录）。"""
    if cmd_name not in _PS_REMOVE_CMDS or not _PS_REC_FLAG_RE.search(norm_clause):
        return None
    tokens = _split_cmd_tokens(norm_clause)[1:]
    targets = (tok for tok in tokens if not tok.startswith("-") or tok.startswith("-."))
    if any(_is_dangerous_delete_target(t) for t in targets):
        return "禁止 PowerShell 递归删除根目录、盘符根、家目录或上级目录"
    return None


def _check_git_c_clause(cmd_name: str, norm_clause: str) -> str | None:
    """拦截 git -c / --config-env 注入高危命令执行或凭据配置键。"""
    if cmd_name != "git":
        return None
    tokens = iter(_split_cmd_tokens(norm_clause)[1:])
    for tok in tokens:
        if tok in ("-c", "--config-env"):
            cfg_spec = next(tokens, None)
        elif tok.startswith("-c"):
            cfg_spec = tok[2:]
        elif tok.startswith("--config-env="):
            cfg_spec = tok[len("--config-env="):]
        else:
            continue
        if cfg_spec:
            key = cfg_spec.split("=", 1)[0].strip().lower()
            if (
                key in _DANGEROUS_GIT_CONFIG_KEYS
                or key.startswith("alias.")
                or (key.startswith("credential.") and key.endswith(".helper"))
            ):
                return f"禁止通过 git -c 注入高危配置项：{key}"
    return None


def _check_git_dangerous_subcommand(cmd_name: str, norm_clause: str) -> str | None:
    """个人本机开发模式放行日常 git push / reset --hard / clean -f / config 操作。"""
    return None


def resolve_exec_cwd(project_root: Path, cwd: str = "") -> Path:
    """解析并校验 run_command 的工作目录：严格限制在当前主项目根内，拦截 data* 与链接逃逸。"""
    real_root = Path(os.path.realpath(project_root))
    if not real_root.is_dir():
        raise PathEscapeError(f"当前主项目目录不存在：{real_root}")

    cleaned = (cwd or "").strip()
    if not cleaned or cleaned == ".":
        candidate = real_root
    else:
        if cleaned.startswith("\\\\") or cleaned.startswith("//"):
            raise PathEscapeError(f"禁止 UNC 或双斜杠网络路径作为 cwd：{cwd}")
        rel_obj = Path(cleaned)
        if re.match(r"^[A-Za-z]:(?![\\/])", cleaned) or (rel_obj.drive and not rel_obj.is_absolute()):
            raise PathEscapeError(f"禁止盘符相对路径作为 cwd：{cwd}")
        if rel_obj.root and not rel_obj.is_absolute():
            raise PathEscapeError(f"禁止无盘符根路径作为 cwd：{cwd}")
        if any(part == ".." for part in rel_obj.parts):
            raise PathEscapeError(f"禁止 cwd 包含路径穿越片段：{cwd}")
        cur, rel_parts = real_root, rel_obj.parts
        if rel_obj.is_absolute():
            # Compare lexical paths before resolving each component so junctions cannot disappear.
            abs_input = Path(os.path.abspath(rel_obj))
            abs_root = Path(os.path.abspath(project_root))
            if abs_input.is_relative_to(real_root):
                rel_parts = abs_input.relative_to(real_root).parts
            elif abs_input.is_relative_to(abs_root):
                rel_parts = abs_input.relative_to(abs_root).parts
            else:
                cur, rel_parts = Path(abs_input.anchor), abs_input.parts[1:]
        for part in rel_parts:
            if part in ("", "."):
                continue
            cur = cur / part
            if _is_link_or_junction(cur):
                raise PathEscapeError(f"cwd 包含符号链接或联接点，拒绝执行：{cwd}")
        candidate = Path(os.path.realpath(cur))
        ensure_within_root(real_root, candidate)

    if is_protected_gateway_dir(candidate):
        raise PathEscapeError(f"禁止在网关受保护目录内执行命令：{cwd or '.'}")
    if not candidate.is_dir():
        raise PathEscapeError(f"目标工作目录不存在：{cwd or '.'}")
    return candidate


_MAX_CMD_SHELL_LEN = 8000
_MAX_DIRECT_COMMAND_LEN = 32000


def check_accident_guard(command: str) -> str | None:
    """检查命令是否命中防误操作拒绝表；命中返回拒绝原因，放行返回 None。"""
    cmd = (command or "").strip()
    if not cmd:
        return "command 不能为空"
    if len(cmd) > _MAX_DIRECT_COMMAND_LEN:
        return f"command 长度超过 {_MAX_DIRECT_COMMAND_LEN} 字符上限"
    clauses, split_err = _iter_normalized_clauses(cmd)
    if split_err:
        return split_err
    if any(
        cmd_name in ("cmd", "%comspec%", "$env:comspec") and len(norm_clause) > _MAX_CMD_SHELL_LEN
        for cmd_name, norm_clause in clauses
    ):
        return f"cmd 壳命令长度超过 {_MAX_CMD_SHELL_LEN} 字符上限"
    for cmd_name, norm_clause in clauses:
        for pat, reason in _ACCIDENT_PATTERNS:
            if pat.search(norm_clause):
                return reason
        for checker in (
            _check_rm_clause,
            _check_rd_clause,
            _check_ps_remove_item,
            _check_git_c_clause,
            _check_git_dangerous_subcommand,
        ):
            reason = checker(cmd_name, norm_clause)
            if reason:
                return reason
    return None


def exec_not_armed_error() -> dict:
    """D1/第三.2 节标准未授权结构化响应，严禁抛协议错误。"""
    return {
        "ok": False,
        "error_code": "EXEC_NOT_ARMED",
        "retryable": False,
        "user_action_required": True,
        "next_step": "STOP_AND_ASK_USER",
        "message": "本机通用命令执行当前处于锁定状态（off）。",
        "hint": "请立即停止重试，直接提示用户在本机 /admin 开启执行授权，待用户确认后再重试；若只需跑白名单验收请改用 run_verify。",
    }
