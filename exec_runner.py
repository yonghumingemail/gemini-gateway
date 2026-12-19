# === FILE: exec_runner.py ===
"""统一受控进程执行内核：非阻塞文件重定向、编码归一化、审计日志与进程树绑定。"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from redact import redact_secrets
import win_platform

_AUDIT_LOCK = threading.Lock()
_MAX_LOG_BYTES = 50 * 1024 * 1024  # 单作业日志硬顶 50MB
_AUDIT_ROTATE_BYTES = 5 * 1024 * 1024  # 审计日志达 5MB 自动轮转为 .1

_SHELL_META_CHARS = frozenset("|&;><$`%'~\r\n")


def _has_unsafe_cmd_batch_chars(value: str) -> bool:
    """检查字符串是否包含可能触发 cmd.exe 批处理注入/展开的元字符。"""
    return win_platform.has_cmd_batch_metachars(value)
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:"
    r"\[[0-?]*[ -/]*[@-~]"            # CSI: SGR 颜色、光标、清屏、DEC 私有模式
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC: 终端标题、OSC 8 超链接（BEL 或 ST 结尾）
    r"|[()][0-2AB]"                    # 字符集切换序列
    r")"
)

# 进程内缓存：按 PATH/PATHEXT 签名缓存 shutil.which，按环境变量完整快照签名缓存 build_exec_env；
# 任何单测或运行时通过 os.environ 修改环境都会立即变更签名并触发失效，杜绝脏缓存。
_WHICH_CACHE_LOCK = threading.Lock()
_WHICH_CACHE_ENV_SIG: tuple[str, str, str] | None = None
_WHICH_CACHE: dict[str, str | None] = {}

_EXEC_ENV_CACHE_LOCK = threading.Lock()
_EXEC_ENV_CACHE_SIG: tuple[tuple[str, str], ...] | None = None
_EXEC_ENV_CACHE_VALUE: dict[str, str] | None = None


def clear_exec_caches() -> None:
    """清空 which 与 build_exec_env 进程内缓存（供单测隔离使用）。"""
    global _WHICH_CACHE_ENV_SIG, _EXEC_ENV_CACHE_SIG, _EXEC_ENV_CACHE_VALUE
    with _WHICH_CACHE_LOCK:
        _WHICH_CACHE_ENV_SIG = None
        _WHICH_CACHE.clear()
    with _EXEC_ENV_CACHE_LOCK:
        _EXEC_ENV_CACHE_SIG = None
        _EXEC_ENV_CACHE_VALUE = None


def _cached_which(cmd: str) -> str | None:
    """按 (os.name, PATH, PATHEXT) 环境签名缓存 shutil.which，避免每次命令执行重复扫描 PATH。"""
    global _WHICH_CACHE_ENV_SIG
    sig = (os.name, os.environ.get("PATH", ""), os.environ.get("PATHEXT", ""))
    with _WHICH_CACHE_LOCK:
        if _WHICH_CACHE_ENV_SIG != sig:
            _WHICH_CACHE.clear()
            _WHICH_CACHE_ENV_SIG = sig
        if cmd in _WHICH_CACHE:
            return _WHICH_CACHE[cmd]
    found = shutil.which(cmd)
    with _WHICH_CACHE_LOCK:
        if _WHICH_CACHE_ENV_SIG == sig:
            _WHICH_CACHE[cmd] = found
    return found

_WIN_CMD_TO_ARGV: Any = None
_WIN_LOCAL_FREE: Any = None
if os.name == "nt":
    try:
        import ctypes as _ctypes
        from ctypes import wintypes as _wintypes

        _shell32 = _ctypes.WinDLL("shell32")
        _kernel32 = _ctypes.WinDLL("kernel32")
        _cmd_to_argv = _shell32.CommandLineToArgvW
        _cmd_to_argv.argtypes = [_wintypes.LPCWSTR, _ctypes.POINTER(_ctypes.c_int)]
        _cmd_to_argv.restype = _ctypes.POINTER(_wintypes.LPWSTR)
        _local_free = _kernel32.LocalFree
        _local_free.argtypes = [_wintypes.HLOCAL]
        _local_free.restype = _wintypes.HLOCAL
        _WIN_CMD_TO_ARGV = _cmd_to_argv
        _WIN_LOCAL_FREE = _local_free
    except Exception:
        _WIN_CMD_TO_ARGV = None
        _WIN_LOCAL_FREE = None


def build_shell_argv(command: str) -> list[str]:
    """D3：Windows 固定 pwsh -NoProfile -NonInteractive -Command，POSIX 固定 /bin/sh -c。"""
    if os.name == "nt":
        shell = _cached_which("pwsh") or _cached_which("powershell") or "powershell.exe"
        wrapped = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$global:LASTEXITCODE = $null; "
            f"{command}\n"
            "if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE } "
            "elseif (-not $?) { exit 1 }"
        )
        return [shell, "-NoProfile", "-NonInteractive", "-Command", wrapped]
    return ["/bin/sh", "-c", command]


def is_direct_argv_enabled() -> bool:
    """检查是否启用 Windows 白名单 .exe 去壳直拉（GW_ENABLE_DIRECT_ARGV，默认开启）。"""
    flag = os.environ.get("GW_ENABLE_DIRECT_ARGV", "1").strip().lower()
    return flag not in ("0", "false", "no", "off")


def parse_windows_argv(command: str) -> list[str] | None:
    """按原生平台语义解析命令行：Windows 用 CommandLineToArgvW 保留反斜杠，非 Windows 用 shlex.split。"""
    cleaned = command.strip() if isinstance(command, str) else ""
    if not cleaned:
        return None
    if os.name != "nt":
        try:
            return shlex.split(cleaned, posix=True) or None
        except ValueError:
            return None
    if _WIN_CMD_TO_ARGV is None or _WIN_LOCAL_FREE is None:
        return None
    try:
        import ctypes

        argc = ctypes.c_int(0)
        ptr = _WIN_CMD_TO_ARGV(cleaned, ctypes.byref(argc))
        if not ptr:
            return None
        try:
            return [ptr[i] for i in range(argc.value)] or None
        finally:
            _WIN_LOCAL_FREE(ptr)
    except Exception:
        return None


def _resolve_program(token: str, cwd: Path | None, extensions: tuple[str, ...]) -> str | None:
    """Only explicit paths may infer a missing suffix; bare names must use the PATH result as-is."""
    token = (token or "").strip()
    if not token:
        return None
    if "/" in token or "\\" in token:
        path = Path(token)
        if not path.is_absolute():
            path = (Path(cwd) if cwd is not None else Path.cwd()) / path
        candidate = Path(os.path.abspath(path))
        if os.name == "nt" and not candidate.suffix and not candidate.is_file():
            for ext in extensions:
                alternate = candidate.with_suffix(ext)
                if alternate.is_file():
                    candidate = alternate
                    break
    else:
        found = _cached_which(token)
        if not found:
            return None
        candidate = Path(os.path.abspath(found))
    if not candidate.is_file():
        return None
    allowed = candidate.suffix.lower() in extensions if os.name == "nt" else os.access(candidate, os.X_OK)
    return str(candidate) if allowed else None


def _resolve_direct_executable(exe_token: str, cwd: Path | None = None) -> str | None:
    return _resolve_program(exe_token, cwd, (".exe",))


def _resolve_windows_batch_executable(exe_token: str, cwd: Path | None = None) -> str | None:
    if os.name != "nt":
        return None
    return _resolve_program(exe_token, cwd, (".cmd", ".bat"))


_PWSH_SINGLE_QUOTES = ("'", "\u2018", "\u2019", "\u201a", "\u201b")


def _format_fallback_argv(argv: list[str]) -> str:
    """将合法 explicit_argv 按平台语法序列化为 shell 回退命令字符串。"""
    if os.name == "nt":
        # Windows 回退使用 pwsh -Command，必须以 & + 单引号字面量转义，防止 $env: 等元字符被求值；
        # 同步双写 PowerShell 词法分析器视作单引号定界符的 4 个 Unicode 弯单引号，杜绝提前闭合注入
        escape = str.maketrans({q: q + q for q in _PWSH_SINGLE_QUOTES})
        return "& " + " ".join("'" + arg.translate(escape) + "'" for arg in argv)
    return shlex.join(argv)


def build_direct_or_shell_argv(
    command: str,
    *,
    cwd: Path | None = None,
    explicit_argv: list[str] | None = None,
    stdin_redirected: bool = False,
) -> tuple[list[str], str]:
    """满足全部 4 个条件时走 direct_exe 去壳快路径，否则静默回退 shell。"""
    argv = None
    fallback_cmd = command if isinstance(command, str) else ""
    if (isinstance(explicit_argv, list) and explicit_argv
            and all(isinstance(arg, str) for arg in explicit_argv) and explicit_argv[0].strip()):
        argv = list(explicit_argv)
        fallback_cmd = _format_fallback_argv(argv)
    if not is_direct_argv_enabled():
        return build_shell_argv(fallback_cmd), "shell"
    if explicit_argv is None or len(explicit_argv) == 0:
        if fallback_cmd.strip() and not any(ch in _SHELL_META_CHARS for ch in fallback_cmd):
            argv = parse_windows_argv(fallback_cmd)
    if not argv:
        return build_shell_argv(fallback_cmd), "shell"

    resolved_exe = _resolve_direct_executable(argv[0], cwd=cwd)
    if resolved_exe:
        return [resolved_exe, *argv[1:]], "direct_exe"

    # Windows 下仅当 stdin 已重定向且目标为 .cmd/.bat 时，绕过 pwsh（pwsh -Command 会吞掉管道 stdin），
    # 通过 cmd.exe /d /c call 透传完整 stdin 并规避首尾双引号剥离陷阱；
    # 进入 direct_batch 前必须严格阻断所有 cmd.exe 元字符，防止命令注入/环境变量展开
    if os.name == "nt" and stdin_redirected:
        resolved_batch = _resolve_windows_batch_executable(argv[0], cwd=cwd)
        if resolved_batch:
            if any(_has_unsafe_cmd_batch_chars(s) for s in (resolved_batch, *argv[1:])):
                raise ValueError("批处理路径或参数包含不安全的 cmd.exe 元字符，已拒绝 direct_batch 执行")
            cmd_exe = os.environ.get("COMSPEC") or _cached_which("cmd.exe") or "cmd.exe"
            return [cmd_exe, "/d", "/c", "call", resolved_batch, *argv[1:]], "direct_batch"

    return build_shell_argv(fallback_cmd), "shell"


def _is_sensitive_env(key: str, val: str) -> bool:
    """仅剥离网关自身凭据/配置变量（GATEWAY_*），其余宿主开发环境变量默认透传。"""
    return key.upper().startswith("GATEWAY_")


def _strip_pyinstaller_env(env: dict[str, str]) -> dict[str, str]:
    """剥离 PyInstaller 打包运行时注入的环境变量与 _MEI* PATH 段，防止干扰外部本地 Agent CLI。"""
    cleaned: dict[str, str] = {}
    for k, v in env.items():
        ku = k.upper()
        if ku.startswith("_PYI_") or ku in ("_MEIPASS2", "PYTHONHOME"):
            continue
        if ku == "PATH" and v:
            v = os.pathsep.join(p for p in v.split(os.pathsep) if "_MEI" not in p.upper())
        cleaned[k] = v
    return cleaned


def build_exec_env() -> dict[str, str]:
    """强制非交互与 UTF-8 环境变量，剥离 GATEWAY_* 和 PyInstaller 运行时变量，保留其余宿主变量。

    按 os.environ 快照签名做进程内缓存：环境未变时直接浅拷贝返回，跳过重复过滤；
    任意环境变量增删改时自动失效重算。
    """
    global _EXEC_ENV_CACHE_SIG, _EXEC_ENV_CACHE_VALUE
    env_sig = tuple(os.environ.items())
    with _EXEC_ENV_CACHE_LOCK:
        if _EXEC_ENV_CACHE_SIG == env_sig and _EXEC_ENV_CACHE_VALUE is not None:
            return dict(_EXEC_ENV_CACHE_VALUE)
    env = _strip_pyinstaller_env({k: v for k, v in env_sig if not _is_sensitive_env(k, v)})
    env.update(PYTHONUTF8="1", PYTHONIOENCODING="utf-8", CI="true", GIT_TERMINAL_PROMPT="0", PIP_NO_INPUT="1")
    with _EXEC_ENV_CACHE_LOCK:
        _EXEC_ENV_CACHE_SIG = env_sig
        _EXEC_ENV_CACHE_VALUE = dict(env)
    return env


def build_agent_env(env_allowlist: list[str] | tuple[str, ...] | None = None) -> dict[str, str]:
    """继承执行环境并回填显式指定的宿主变量。env_allowlist 不限制继承范围，始终屏蔽 GATEWAY_*。"""
    env = build_exec_env()
    if env_allowlist:
        env_by_upper = {k.upper(): (k, v) for k, v in os.environ.items()}
        for raw_name in env_allowlist:
            name = raw_name.strip().upper() if isinstance(raw_name, str) else ""
            if name and not name.startswith("GATEWAY_") and name in env_by_upper:
                key, value = env_by_upper[name]
                env[key] = value
    # Keep the hard post-filter even if a caller substitutes the base environment.
    env = {k: v for k, v in env.items() if not k.upper().startswith("GATEWAY_")}
    env["GCM_INTERACTIVE"] = "never"
    return env


def strip_ansi(text: str) -> str:
    """剥离标准 CSI/OSC ANSI 终端控制序列（颜色、光标、超链接、标题等）。"""
    if not text or "\x1b" not in text:
        return text
    return _ANSI_ESCAPE_RE.sub("", text)


def decode_and_normalize_log(raw: bytes, is_stream_start: bool = False) -> str:
    """UTF-8 优先解码，失败回退 gb18030(replace)；剥流首 BOM、归一化 CRLF/进度条 \\r 与 ANSI 控制符。"""
    if not raw:
        return ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("gb18030", errors="replace")

    if is_stream_start and text.startswith("\ufeff"):
        text = text.lstrip("\ufeff")

    text = text.replace("\r\n", "\n")
    if "\r" in text:
        # 折叠进度条覆写：同一行内多次 \r 只保留最后一段可见文本
        text = "\n".join(line.rstrip("\r").rsplit("\r", 1)[-1] for line in text.split("\n"))
    return redact_secrets(strip_ansi(text))


def trim_utf8_boundary(raw: bytes) -> tuple[bytes, int]:
    """若字节切片末尾落在 UTF-8 多字节字符中间，回退 1-3 字节并返回实际消费字节数。"""
    n = len(raw)
    for back in range(1, min(3, n) + 1):
        lead = raw[-back]
        if 0x80 <= lead < 0xC0:
            continue
        # Only an incomplete 2/3/4-byte lead consumes a shorter slice. Invalid or GB bytes pass through.
        if 0xC0 <= lead < 0xF8:
            expected = 2 if lead < 0xE0 else 3 if lead < 0xF0 else 4
            if back < expected:
                return raw[:-back], n - back
        break
    return raw, n


def align_tail_offset(raw_window: bytes) -> int:
    """tail_bytes 起始偏移若落在 UTF-8 续字节 (10xxxxxx)，向后跳过 1-3 字节对齐字符边界。"""
    skip = 0
    limit = min(3, len(raw_window))
    while skip < limit and 0x80 <= raw_window[skip] < 0xC0:
        skip += 1
    return skip


def write_exec_audit(data_dir: Path, record: dict[str, Any]) -> None:
    """向 <data_dir>/exec_audit.log 原子追加一条脱敏审计记录。"""
    audit_path = Path(data_dir) / "exec_audit.log"
    safe_rec = dict(record)
    cmd = safe_rec.get("command")
    if isinstance(cmd, str):
        safe_rec["command"] = redact_secrets(cmd)
    elif isinstance(cmd, (list, tuple)):
        safe_rec["command"] = [redact_secrets(item) if isinstance(item, str) else item for item in cmd]
    safe_rec.setdefault("ts", datetime.now().isoformat(timespec="milliseconds"))
    try:
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(safe_rec, ensure_ascii=False) + "\n"
        with _AUDIT_LOCK:
            if audit_path.is_file() and audit_path.stat().st_size >= _AUDIT_ROTATE_BYTES:
                try:
                    os.replace(audit_path, audit_path.with_suffix(".log.1"))
                except OSError:
                    pass
            with open(audit_path, "a", encoding="utf-8") as f:
                f.write(line)
    except OSError:
        pass
