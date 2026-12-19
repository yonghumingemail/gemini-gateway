# === FILE: cli_presets.py ===
"""执行端 CLI 发现、白名单校验、安全探活与 config.local.json 原子热更新（纯标准库）。"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import config as _config_mod
from exec_runner import strip_ansi
import win_platform

_PRESET_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,40}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._:/@-]| (?=[A-Za-z0-9])){0,79}\Z")
_MODEL_FLAG_RE = re.compile(r"^-{1,2}[A-Za-z][A-Za-z0-9_-]{0,31}$")
_MODELS_CMD_ARG_RE = re.compile(r"^[A-Za-z0-9._:/=-]{1,64}$")
_MODEL_LINE_TAB_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._:/@-]{0,79})\t+(.+)$")
_MODEL_CACHE_LOCK = threading.Lock()
_MODEL_CACHE: dict[tuple[str, str, tuple[str, ...]], tuple[float, dict[str, Any]]] = {}
_MODEL_CACHE_TTL_S = 300.0
_MODEL_FALLBACK_TTL_S = 20.0
_MODEL_PROBE_TIMEOUT_S = 5.0
_MODEL_TABLE_SEP_RE = re.compile(r"^[-=_─━\s]+$")
_MODEL_HEADER_WORDS = frozenset({"model", "models", "id", "name", "model_id", "model id"})

_PROBE_TIMEOUT_S = 10.0
_MAX_PROBE_TIMEOUT_S = 30.0
_MAX_ENV_ALLOWLIST = 200
_MAX_DEFAULT_MODELS = 10
_MAX_OUTPUT_CHARS = 1200


_IDLE_PRESET_KEYS = ("startup_idle_s", "active_idle_s", "between_steps_idle_s")
_SPEC_DEFAULT_KEYS = (
    "model_flag", "models_cmd", "default_model", "default_models", "fallback_models", "zero_exit_timeout_guard",
    *_IDLE_PRESET_KEYS,
)
# 管理表单未提交这些字段时沿用磁盘值；env_allowlist 不从内置 spec 回填。
PRESERVED_OPTIONAL_PRESET_KEYS = (*_SPEC_DEFAULT_KEYS, "env_allowlist")


# 受控白名单 CLI 规格（后端权威参数生成来源）
KNOWN_CLI_SPECS: dict[str, dict[str, Any]] = {
    "claude": {
        "label": "Claude Code CLI",
        "candidates": ["claude", "claude.cmd", "claude.exe"],
        "args": ["-p"],
        "prompt_mode": "stdin",
        "timeout_s": 0,
        "description": "Anthropic Claude Code CLI",
        "model_flag": "--model",
        "default_model": "",
        "fallback_models": [
            {"id": "claude-opus-4-6", "label": "Claude Opus 4.6"},
            {"id": "claude-sonnet-4-6", "label": "Claude Sonnet 4.6"},
        ],
    },
    "codex": {
        "label": "OpenAI Codex CLI",
        "candidates": ["codex", "codex.cmd", "codex.exe"],
        "args": ["exec", "--json"],
        "prompt_mode": "stdin",
        "timeout_s": 0,
        "description": "OpenAI Codex CLI",
        "model_flag": "--model",
        "default_model": "",
        "fallback_models": [
            {"id": "gpt-5.3-codex", "label": "GPT-5.3 Codex"},
            {"id": "gpt-5.2-codex", "label": "GPT-5.2 Codex"},
            {"id": "o3", "label": "o3"},
            {"id": "o4-mini", "label": "o4-mini"},
        ],
    },
    "gemini": {
        "label": "Gemini CLI",
        "candidates": ["gemini", "gemini.cmd", "gemini.exe"],
        "args": ["-p"],
        "prompt_mode": "stdin",
        "timeout_s": 0,
        "description": "Google Gemini CLI",
        "model_flag": "-m",
        "default_model": "",
        "fallback_models": [
            {"id": "gemini-2.5-pro", "label": "Gemini 2.5 Pro"},
            {"id": "gemini-2.5-flash", "label": "Gemini 2.5 Flash"},
        ],
    },
    "aider": {
        "label": "Aider CLI",
        "candidates": ["aider", "aider.exe", "aider.cmd"],
        "args": ["--message-file"],
        "prompt_mode": "file_arg",
        "timeout_s": 0,
        "description": "Aider AI 结对编程 CLI",
        "model_flag": "--model",
        "default_model": "",
    },
}


def _has_forbidden_path_chars(raw: str) -> bool:
    if not raw or _CTRL_CHAR_RE.search(raw):
        return True
    if raw.startswith("\\\\") or raw.startswith("//"):
        return True
    return False


def _has_cmd_metachars(raw: str) -> bool:
    return win_platform.has_cmd_batch_metachars(raw)


def validate_preset_name(name: Any) -> str:
    s = str(name or "").strip()
    if not _PRESET_NAME_RE.match(s):
        raise ValueError("预设名仅允许字母、数字、下划线或连字符（1-40 字符）")
    return s


_FORBIDDEN_SHELL_EXES = frozenset({
    "cmd", "powershell", "pwsh", "bash", "sh", "wscript", "cscript", "mshta",
})


def _is_forbidden_shell_exe(exe: str) -> bool:
    """拦截常见系统 Shell / 脚本宿主直接作为预设可执行文件。"""
    basename = re.split(r"[\\/]", exe.strip())[-1].strip().lower()
    if not basename:
        return False
    stem = Path(basename).stem.lower()
    return basename in _FORBIDDEN_SHELL_EXES or stem in _FORBIDDEN_SHELL_EXES


def validate_preset_config(cfg: Any) -> dict[str, Any]:
    if not isinstance(cfg, dict):
        raise ValueError("预设配置必须为 JSON 对象")
    exe = str(cfg.get("exe") or "").strip()
    if not exe or len(exe) > 512 or _has_forbidden_path_chars(exe):
        raise ValueError("可执行文件路径不合法（禁止空值、UNC 路径或控制字符）")
    if _is_forbidden_shell_exe(exe):
        raise ValueError("禁止将常见 Shell 或脚本宿主（cmd/powershell/pwsh/bash/sh/wscript/cscript/mshta）作为可执行文件")
    if Path(exe).suffix.lower() in (".cmd", ".bat") and _has_cmd_metachars(exe):
        raise ValueError('批处理脚本路径包含非法 cmd.exe 元字符（& | < > ^ % ! ( ) "）')

    raw_args = cfg.get("args")
    if raw_args is None:
        args_list: list[str] = []
    elif isinstance(raw_args, list):
        if len(raw_args) > 40:
            raise ValueError("args 数量不得超过 40 个")
        args_list = []
        for item in raw_args:
            s = str(item)
            if _CTRL_CHAR_RE.search(s) or len(s) > 512:
                raise ValueError("args 包含非法控制字符或超长参数")
            args_list.append(s)
    else:
        raise ValueError("args 必须为字符串数组")

    prompt_mode = str(cfg.get("prompt_mode") or "stdin").strip().lower()
    if prompt_mode not in ("stdin", "file_arg"):
        raise ValueError("prompt_mode 仅支持 stdin 或 file_arg")

    try:
        timeout_s = int(cfg.get("timeout_s", 0))
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout_s 必须为整数") from exc
    timeout_s = max(10, timeout_s) if timeout_s > 0 else 0

    raw_env = cfg.get("env_allowlist")
    env_allowlist: list[str] = []
    if raw_env is not None:
        if not isinstance(raw_env, list):
            raise ValueError("env_allowlist 必须为字符串数组")
        if len(raw_env) > _MAX_ENV_ALLOWLIST:
            raise ValueError(
                f"env_allowlist 数量超出上限（最多 {_MAX_ENV_ALLOWLIST} 项，当前 {len(raw_env)} 项）"
            )
        for item in raw_env:
            k = str(item or "").strip()
            if k and _ENV_NAME_RE.match(k):
                env_allowlist.append(k)

    desc = _CTRL_CHAR_RE.sub(" ", str(cfg.get("description") or "").strip()).strip()[:200]
    result: dict[str, Any] = {"exe": exe, "args": args_list, "prompt_mode": prompt_mode, "timeout_s": timeout_s}
    if env_allowlist:
        result["env_allowlist"] = env_allowlist
    if desc:
        result["description"] = desc
    # 保留用户或内置 spec 配置的可选模型/超时守卫扩展字段，避免经由 /admin 保存时静默剥离
    if "model_flag" in cfg:
        mf = str(cfg.get("model_flag") or "").strip()
        if mf and not _MODEL_FLAG_RE.fullmatch(mf):
            raise ValueError("model_flag 格式不合法（如 --model 或 -m）")
        result["model_flag"] = mf
    if "default_model" in cfg:
        result["default_model"] = validate_model_id(cfg.get("default_model"))
    if "default_models" in cfg and cfg.get("default_models") is not None:
        raw_dm = cfg.get("default_models")
        if not isinstance(raw_dm, list):
            raise ValueError("default_models 必须为字符串数组")
        if len(raw_dm) > _MAX_DEFAULT_MODELS:
            raise ValueError(f"default_models 最多包含 {_MAX_DEFAULT_MODELS} 个模型")
        clean_dm: list[str] = []
        seen_dm: set[str] = set()
        for item in raw_dm:
            mid = validate_model_id(item)
            if mid and mid not in seen_dm:
                seen_dm.add(mid)
                clean_dm.append(mid)
        # 保留显式 [] 以防止 enrich_preset_with_spec 重新回填内置 default_models；resolve_default_models 及前端解析为空时仍会回退 default_model
        result["default_models"] = clean_dm
    if "models_cmd" in cfg and cfg.get("models_cmd") is not None:
        raw_mcmd = cfg.get("models_cmd")
        if not isinstance(raw_mcmd, list):
            raise ValueError("models_cmd 必须为字符串列表")
        if len(raw_mcmd) > 8:
            raise ValueError("models_cmd 最多包含 8 个参数")
        mcmd: list[str] = []
        for item in raw_mcmd:
            if not isinstance(item, str) or not _MODELS_CMD_ARG_RE.fullmatch(item.strip()):
                raise ValueError(f"models_cmd 参数格式不合法（禁止空白与 shell 元字符）: {item!r}")
            mcmd.append(item.strip())
        if mcmd:
            result["models_cmd"] = mcmd
    if isinstance(cfg.get("fallback_models"), list):
        fb = _normalize_fallback_models(cfg.get("fallback_models"))
        if fb:
            result["fallback_models"] = fb
    if "zero_exit_timeout_guard" in cfg and cfg.get("zero_exit_timeout_guard") is not None:
        raw_guard = cfg.get("zero_exit_timeout_guard")
        if not isinstance(raw_guard, bool):
            raise ValueError("zero_exit_timeout_guard 必须为布尔值")
        result["zero_exit_timeout_guard"] = raw_guard
    for idle_key in _IDLE_PRESET_KEYS:
        if idle_key in cfg and cfg.get(idle_key) is not None:
            raw_idle = cfg.get(idle_key)
            if isinstance(raw_idle, bool):
                raise ValueError(f"{idle_key} 必须为正数")
            try:
                idle_val = float(raw_idle)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{idle_key} 必须为正数") from exc
            if not (idle_val > 0) or idle_val != idle_val or idle_val == float("inf"):
                raise ValueError(f"{idle_key} 必须为有限正数")
            result[idle_key] = min(idle_val, 7200.0)
    return result


def _read_win_registry_path_dirs() -> list[Path]:
    if os.name != "nt":
        return []
    try:
        import winreg  # type: ignore[import-not-found]
    except Exception:
        return []
    out: list[Path] = []
    targets = (
        (winreg.HKEY_CURRENT_USER, r"Environment"),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ),
    )
    for root, subkey in targets:
        try:
            with winreg.OpenKey(root, subkey) as k:
                val, _ = winreg.QueryValueEx(k, "Path")
                if isinstance(val, str):
                    for part in val.split(os.pathsep):
                        cleaned = os.path.expandvars(part.strip().strip('"'))
                        if cleaned and not _has_forbidden_path_chars(cleaned):
                            out.append(Path(cleaned))
        except OSError:
            continue
    return out


def _common_cli_dirs() -> list[Path]:
    dirs: list[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        key = str(p).lower() if os.name == "nt" else str(p)
        if key not in seen:
            seen.add(key)
            dirs.append(p)

    for reg_dir in _read_win_registry_path_dirs():
        _add(reg_dir)

    appdata = os.environ.get("APPDATA", "").strip()
    if appdata:
        _add(Path(appdata) / "npm")
    localappdata = os.environ.get("LOCALAPPDATA", "").strip()
    if localappdata:
        prog = Path(localappdata) / "Programs"
        _add(prog)
        if prog.is_dir():
            try:
                for child in prog.iterdir():
                    if child.is_dir():
                        _add(child)
                        bin_sub = child / "bin"
                        if bin_sub.is_dir():
                            _add(bin_sub)
            except OSError:
                pass
    home = Path.home()
    _add(home / ".local" / "bin")
    return dirs


def _lookup_windows_app_paths(exe_names: Iterable[str]) -> str | None:
    if os.name != "nt":
        return None
    try:
        import winreg  # type: ignore[import-not-found]
    except Exception:
        return None
    sub_base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for cand in exe_names:
            key_name = cand if cand.lower().endswith(".exe") else f"{cand}.exe"
            try:
                with winreg.OpenKey(root, f"{sub_base}\\{key_name}") as k:
                    val, _ = winreg.QueryValueEx(k, None)
                    if isinstance(val, str):
                        cleaned = val.strip().strip('"')
                        if cleaned and Path(cleaned).is_file():
                            return cleaned
            except OSError:
                continue
    return None


def _discover_executable(candidates, common_dirs):
    """按既定优先级短路查找：PATH、非递归安装目录、Windows App Paths。"""
    for candidate in candidates:
        hit = shutil.which(candidate)
        if hit:
            return hit, "PATH"
    for directory in common_dirs:
        if not directory.is_dir():
            continue
        for candidate in candidates:
            path = directory / candidate
            with contextlib.suppress(OSError):
                if path.is_file():
                    return str(path), str(directory)
    hit = _lookup_windows_app_paths(candidates)
    return (hit, "AppPaths") if hit else ("", "")


def discover_local_clis() -> list[dict[str, Any]]:
    """仅返回本机实际探测到的已知 CLI 工具，不返回未安装项。"""
    common_dirs = _common_cli_dirs()
    results = []
    for cli_id, spec in KNOWN_CLI_SPECS.items():
        exe, source = _discover_executable(spec["candidates"], common_dirs)
        if not exe:
            continue
        results.append({
            "cli_id": cli_id, "label": spec["label"], "found": True, "exe": exe,
            "args": list(spec.get("args") or []), "prompt_mode": spec["prompt_mode"],
            "timeout_s": spec["timeout_s"], "description": spec["description"], "source": source,
        })
    return results


def _kill_process_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                capture_output=True,
                timeout=3.0,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            pass
        return
    # POSIX 探测进程使用 start_new_session=True 独立成组，超时时按进程组强杀防孙进程泄漏
    killpg = getattr(os, "killpg", None)
    sigkill = getattr(signal, "SIGKILL", None)
    if killpg is not None and sigkill is not None:
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            killpg(pid, sigkill)


_INTERPRETER_STEMS = frozenset({"python", "python3", "pythonw", "py", "node", "nodejs", "deno", "bun"})


def _is_interpreter_executable(resolved_path: str) -> bool:
    stem = Path(resolved_path).stem.lower()
    return stem in _INTERPRETER_STEMS or stem.startswith("python")


def _prefer_windows_executable_ext(candidate_path: str) -> str:
    """Windows 下若命中无后缀 npm POSIX shim，优先回退同目录 .exe/.cmd/.bat。"""
    if os.name != "nt":
        return candidate_path
    p = Path(candidate_path)
    if p.suffix:
        return candidate_path
    for ext in (".exe", ".cmd", ".bat"):
        alt = p.parent / f"{p.name}{ext}"
        try:
            if alt.is_file():
                return str(alt)
        except OSError:
            continue
    return candidate_path


def _resolve_probe_exe(exe: str) -> str:
    drive = os.name == "nt" and len(exe) >= 2 and exe[1] == ":"
    if "/" in exe or "\\" in exe or drive:
        candidate = _prefer_windows_executable_ext(exe)
        return candidate if Path(candidate).is_file() else ""
    hit = shutil.which(exe)
    return _prefer_windows_executable_ext(hit) if hit else ""


def _probe_argv(resolved: str, args: list[str]) -> list[str] | None:
    argv = [resolved, *args]
    if Path(resolved).suffix.lower() in (".cmd", ".bat"):
        if any(_has_cmd_metachars(value) for value in argv):
            return None
        if os.name == "nt":
            comspec = (os.environ.get("COMSPEC") or "").strip() or "cmd.exe"
            return [comspec, "/d", "/c", *argv]
    return argv


def _run_probe(argv: list[str], timeout: float) -> tuple[int, str, str]:
    """两类探测共用非交互管道、进程组与超时回收；调用者负责各自的输出契约。"""
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "shell": False,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = (
            subprocess.CREATE_NEW_PROCESS_GROUP | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    else:
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **popen_kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc.pid)
        with contextlib.suppress(Exception):
            proc.kill()
        with contextlib.suppress(Exception):
            proc.communicate(timeout=1.0)
        raise
    return proc.returncode, stdout or "", stderr or ""


def test_cli_connectivity(
    exe: str,
    timeout_s: float = _PROBE_TIMEOUT_S,
    args: list[str] | None = None,
) -> dict[str, Any]:
    """安全探活：强制 shell=False、固定 ['--version']、默认 10s（上限 30s）超时与进程树清理。"""
    exe_str = str(exe or "").strip()
    if not exe_str or len(exe_str) > 512 or _has_forbidden_path_chars(exe_str):
        return {"ok": False, "error": "可执行文件路径不合法"}

    resolved = _resolve_probe_exe(exe_str)
    if not resolved:
        return {"ok": False, "error": f"未找到可执行文件：{exe_str}"}

    if args and isinstance(args, list) and _is_interpreter_executable(resolved):
        first_arg = str(args[0] or "").strip()
        if first_arg and not first_arg.startswith("-"):
            try:
                script_exists = Path(first_arg).is_file()
            except OSError:
                script_exists = False
            if not script_exists:
                return {"ok": False, "error": f"未找到目标脚本：{first_arg}"}

    hard_timeout = max(0.5, min(float(timeout_s), _MAX_PROBE_TIMEOUT_S))
    cmd = _probe_argv(resolved, ["--version"])
    if cmd is None:
        return {"ok": False, "error": '批处理脚本路径包含非法 cmd.exe 元字符（& | < > ^ % ! ( ) "）'}
    started = time.monotonic()
    try:
        code, stdout, stderr = _run_probe(cmd, hard_timeout)
    except subprocess.TimeoutExpired:
        result = {
            "ok": False, "timed_out": True, "exit_code": None,
            "error": f"探活超时（>{hard_timeout:.1f}s），已终止进程树",
        }
    except OSError as exc:
        result = {"ok": False, "timed_out": False, "exit_code": None, "error": f"启动失败：{exc}"}
    else:
        result = {
            "ok": code == 0, "timed_out": False, "exit_code": code, "exe": resolved,
            "stdout": stdout.strip()[:_MAX_OUTPUT_CHARS], "stderr": stderr.strip()[:_MAX_OUTPUT_CHARS],
        }
    result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return result


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    win_platform.atomic_write_text(path, payload)


def patch_agent_presets_and_reload(
    config_path: Path | None,
    mutator: Callable[[dict[str, dict[str, Any]]], dict[str, dict[str, Any]]],
    channel_configs: Iterable[Any],
) -> dict[str, dict[str, Any]]:
    """Patch-Only 原子写盘（仅改 agent_presets 键）+ CoW 双通道热刷新。"""
    target_path = Path(config_path) if config_path is not None else _config_mod.resolve_local_config_path()
    with _config_mod._LOCAL_CONFIG_LOCK:
        source_path = target_path
        if not target_path.exists():
            legacy_path = _config_mod._legacy_app_local_config_path(target_path)
            if legacy_path is not None:
                source_path = legacy_path
        if source_path.exists():
            try:
                raw_text = source_path.read_text(encoding="utf-8")
                parsed = json.loads(raw_text)
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError(f"config.local.json 读取或解析失败，拒绝覆写：{exc}") from exc
            if not isinstance(parsed, dict):
                raise ValueError("config.local.json 根节点必须为 JSON 对象，拒绝覆写")
            doc = dict(parsed)
        else:
            doc = {}

        existing_raw = doc.get("agent_presets")
        current_presets: dict[str, dict[str, Any]] = {}
        if isinstance(existing_raw, dict):
            for k, v in existing_raw.items():
                if isinstance(k, str) and isinstance(v, dict):
                    current_presets[k] = dict(v)

        updated_presets = mutator(current_presets)
        if not isinstance(updated_presets, dict):
            raise ValueError("mutator 必须返回字典")

        # 构造全新的 CoW 字典
        new_presets: dict[str, dict[str, Any]] = {}
        for k, v in updated_presets.items():
            clean_name = validate_preset_name(k)
            new_presets[clean_name] = validate_preset_config(v)

        doc["agent_presets"] = new_presets
        _atomic_write_json(target_path, doc)

        # Copy-on-Write 单次引用赋值热刷新全部通道配置
        for ch_cfg in channel_configs:
            if ch_cfg is not None and hasattr(ch_cfg, "agent_presets"):
                ch_cfg.agent_presets = copy.deepcopy(new_presets)

        return copy.deepcopy(new_presets)


def adopt_discovered_clis(
    cli_ids: list[str],
    config_path: Path | None,
    channel_configs: Iterable[Any],
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """仅收白名单 cli_ids，后端重新扫描权威生成参数并原子落盘热刷新。"""
    if not isinstance(cli_ids, list) or not cli_ids:
        raise ValueError("请至少选择一个待接入的 CLI")
    clean_ids: list[str] = []
    for cid in cli_ids:
        s = str(cid or "").strip()
        if s not in KNOWN_CLI_SPECS:
            raise ValueError(f"不在白名单内的 CLI 标识：{s}")
        if s not in clean_ids:
            clean_ids.append(s)

    discovered_map = {item["cli_id"]: item for item in discover_local_clis()}
    to_add: dict[str, dict[str, Any]] = {}
    adopted: list[str] = []
    for cid in clean_ids:
        info = discovered_map.get(cid)
        if not info or not info.get("found") or not info.get("exe"):
            raise ValueError(f"本机未探测到 {cid}，无法自动接入")
        to_add[cid] = validate_preset_config(
            {
                "exe": info["exe"],
                "args": info.get("args") or [],
                "prompt_mode": info.get("prompt_mode") or "stdin",
                "timeout_s": int(info.get("timeout_s") or 0),
                "description": info.get("description") or "",
            }
        )
        adopted.append(cid)

    def _mutate(cur: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        nxt = dict(cur)
        nxt.update(to_add)
        return nxt

    presets = patch_agent_presets_and_reload(config_path, _mutate, channel_configs)
    return presets, adopted


def validate_model_id(model: Any) -> str:
    """严格白名单校验模型/思考档位 ID：禁 '-' 开头防 flag 注入、禁 '..'、禁连续空白与控制字符（允许内部单空格如 'Demo small'）。"""
    s = str(model or "").strip()
    if not s:
        return ""
    if ".." in s or not _MODEL_ID_RE.fullmatch(s):
        raise ValueError(
            "model 参数不合法（仅允许字母/数字开头，后接字母/数字/._:/@- 或内部单空格，长度 1-80，禁止 '..' 或 '-' 开头）"
        )
    return s


def resolve_default_models(preset_cfg: dict[str, Any] | None) -> list[str]:
    """解析预设的默认派发模型列表：优先 default_models（多模型/单模型），回退 default_model。"""
    if not isinstance(preset_cfg, dict):
        return []
    raw_list = preset_cfg.get("default_models")
    if isinstance(raw_list, list):
        out: list[str] = []
        seen: set[str] = set()
        for item in raw_list:
            try:
                mid = validate_model_id(item)
            except ValueError:
                continue
            if mid and mid not in seen:
                seen.add(mid)
                out.append(mid)
                if len(out) >= _MAX_DEFAULT_MODELS:
                    break
        if out:
            return out
    try:
        single = validate_model_id(preset_cfg.get("default_model"))
    except ValueError:
        single = ""
    return [single] if single else []


def _match_spec_for_preset(preset_name: str, preset_cfg: dict[str, Any]) -> dict[str, Any] | None:
    if preset_name in KNOWN_CLI_SPECS:
        return KNOWN_CLI_SPECS[preset_name]
    exe = str(preset_cfg.get("exe") or "").strip()
    if exe:
        stem = Path(exe).stem.lower()
        for spec_id, spec in KNOWN_CLI_SPECS.items():
            cands = {Path(c).stem.lower() for c in spec.get("candidates") or []}
            if stem == spec_id or stem in cands:
                return spec
    return None


def enrich_preset_with_spec(preset_name: str, preset_cfg: dict[str, Any]) -> dict[str, Any]:
    """对旧 config.local.json 预设执行字段级默认回填（显式声明字段优先，不覆盖用户显式配置）。"""
    out = dict(preset_cfg or {})
    spec = _match_spec_for_preset(preset_name, out)
    if spec is None:
        return out
    for key in _SPEC_DEFAULT_KEYS:
        if key not in out and key in spec:
            out[key] = copy.deepcopy(spec[key])
    return out


def summarize_enabled_presets(presets: dict[str, Any] | None) -> list[dict[str, Any]]:
    """生成面向 MCP 只读信息面的脱敏预设摘要（不含本机路径、args 或密钥环境变量）。"""
    if not isinstance(presets, dict):
        return []
    summary: list[dict[str, Any]] = []
    for name in sorted(presets.keys()):
        raw_cfg = presets.get(name)
        if not isinstance(raw_cfg, dict):
            continue
        enriched = enrich_preset_with_spec(str(name), raw_cfg)
        fb = _normalize_fallback_models(enriched.get("fallback_models"))
        default_models = resolve_default_models(enriched)
        default_model = str(enriched.get("default_model") or "").strip()
        if not default_model and len(default_models) == 1:
            default_model = default_models[0]
        item: dict[str, Any] = {
            "name": str(name),
            "prompt_mode": str(enriched.get("prompt_mode") or "stdin").strip().lower(),
            "model_flag": str(enriched.get("model_flag") or "").strip(),
            "default_model": default_model,
            "timeout_s": int(enriched.get("timeout_s") or 0),
        }
        if default_models:
            item["default_models"] = default_models
        if fb:
            item["models"] = [m["id"] for m in fb]
        for idle_key in _IDLE_PRESET_KEYS:
            val = enriched.get(idle_key)
            if val is not None and not isinstance(val, bool):
                try:
                    fval = float(val)
                    if fval > 0 and fval == fval and fval != float("inf"):
                        item[idle_key] = fval
                except (TypeError, ValueError):
                    pass
        summary.append(item)
    return summary


def _normalize_fallback_models(raw: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    if not isinstance(raw, list):
        return out
    for item in raw:
        if isinstance(item, str):
            mid = item.strip()
            lbl = mid
        elif isinstance(item, dict):
            mid = str(item.get("id") or "").strip()
            lbl = str(item.get("label") or mid).strip()
        else:
            continue
        if mid and mid not in seen and ".." not in mid and _MODEL_ID_RE.fullmatch(mid):
            seen.add(mid)
            out.append({"id": mid, "label": lbl or mid})
    return out


def _parse_models_output(stdout_text: str) -> list[dict[str, str]]:
    """解析 CLI 模型列表输出（支持 `id\\tlabel` 与纯 ID 行，过滤 ANSI 与表头）。"""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw_line in (stdout_text or "").splitlines():
        line = strip_ansi(raw_line).strip()
        if not line or line.startswith("#") or _MODEL_TABLE_SEP_RE.fullmatch(line):
            continue
        if line.lower() in _MODEL_HEADER_WORDS:
            continue
        m = _MODEL_LINE_TAB_RE.match(line)
        if m:
            mid = m.group(1).strip()
            lbl = m.group(2).strip()
            if mid.lower() in _MODEL_HEADER_WORDS and line == line.upper():
                continue
        else:
            tokens = line.split()
            first = tokens[0]
            if first.lower() in _MODEL_HEADER_WORDS and (len(tokens) == 1 or line == line.upper()):
                continue
            if ".." in first or not _MODEL_ID_RE.fullmatch(first):
                continue
            mid = first
            lbl = line if len(line) <= 100 else first
        if mid not in seen and ".." not in mid and _MODEL_ID_RE.fullmatch(mid):
            seen.add(mid)
            out.append({"id": mid, "label": lbl or mid})
    return out


def clear_model_probe_cache() -> None:
    with _MODEL_CACHE_LOCK:
        _MODEL_CACHE.clear()


def invalidate_model_probe_cache(preset_name: str | None = None) -> None:
    """按预设名失效模型探测缓存（preset_name 为空时清空全部缓存）。"""
    with _MODEL_CACHE_LOCK:
        if not preset_name:
            _MODEL_CACHE.clear()
            return
        stale_keys = [k for k in _MODEL_CACHE if k[0] == preset_name]
        for k in stale_keys:
            _MODEL_CACHE.pop(k, None)


def _model_result(name, flag, default, models, source, default_models=None):
    return {
        "ok": True, "preset": name, "supports_model": bool(flag), "model_flag": flag,
        "default_model": default,
        "default_models": list(default_models) if default_models is not None else ([default] if default else []),
        "models": copy.deepcopy(models), "source": source, "probing": False,
    }


def _run_model_probe_sync(
    preset_name: str,
    exe_str: str,
    model_flag: str,
    default_model: str,
    fallback_models: list[dict[str, str]],
    models_cmd: list[str],
    timeout_s: float,
) -> tuple[dict[str, Any], float]:
    """在锁外执行子进程探测，超时或异常时回退 fallback_models，返回 (result, ttl_s)。"""
    result = _model_result(preset_name, model_flag, default_model, fallback_models, "fallback_error")
    resolved = _resolve_probe_exe(exe_str)
    cmd = _probe_argv(resolved, models_cmd) if resolved else None
    if cmd is None:
        return result, _MODEL_FALLBACK_TTL_S
    try:
        code, stdout, _ = _run_probe(cmd, max(0.5, min(float(timeout_s), 20.0)))
        if code == 0 and (models := _parse_models_output(stdout)):
            result.update(models=models, source="live")
            return result, _MODEL_CACHE_TTL_S
    except subprocess.TimeoutExpired:
        result["source"] = "fallback_timeout"
    except OSError:
        pass
    return result, _MODEL_FALLBACK_TTL_S


def probe_preset_models(
    preset_name: str,
    preset_cfg: dict[str, Any],
    *,
    timeout_s: float = _MODEL_PROBE_TIMEOUT_S,
    force_refresh: bool = False,
    force: bool = False,
    non_blocking: bool = False,
) -> dict[str, Any]:
    """安全探测指定 preset 的可用模型列表（单锁 + 300s TTL 缓存 + 超时 5s 回退 fallback_models）。"""
    _ = non_blocking  # 保留参数签名兼容既有调用方
    enriched = enrich_preset_with_spec(preset_name, preset_cfg)
    raw_flag = str(enriched.get("model_flag") or "").strip()
    model_flag = raw_flag if (raw_flag and _MODEL_FLAG_RE.fullmatch(raw_flag)) else ""
    default_models = resolve_default_models(enriched)
    default_model = str(enriched.get("default_model") or "").strip()
    if not default_model and len(default_models) == 1:
        default_model = default_models[0]
    fallback_models = _normalize_fallback_models(enriched.get("fallback_models"))
    models_cmd_raw = enriched.get("models_cmd")
    models_cmd: list[str] = []
    if isinstance(models_cmd_raw, list) and 0 < len(models_cmd_raw) <= 8:
        if all(isinstance(x, str) and bool(_MODELS_CMD_ARG_RE.fullmatch(x.strip())) for x in models_cmd_raw):
            models_cmd = [x.strip() for x in models_cmd_raw]
    exe_str = str(enriched.get("exe") or "").strip()

    if not model_flag:
        return _model_result(preset_name, "", "", [], "unsupported", default_models=[])
    if not models_cmd or not exe_str or _has_forbidden_path_chars(exe_str):
        return _model_result(preset_name, model_flag, default_model, fallback_models, "static", default_models=default_models)

    should_refresh = bool(force_refresh or force)
    cache_key = (preset_name, exe_str, tuple(models_cmd))
    now = time.monotonic()

    if not should_refresh:
        with _MODEL_CACHE_LOCK:
            cached = _MODEL_CACHE.get(cache_key)
            if cached is not None and cached[0] > now:
                hit = copy.deepcopy(cached[1])
                if hit.get("source") == "live":
                    hit["source"] = "cache"
                hit["default_model"] = default_model
                hit["default_models"] = list(default_models)
                hit["probing"] = False
                return hit

    result, ttl_s = _run_model_probe_sync(
        preset_name, exe_str, model_flag, default_model, fallback_models, models_cmd, timeout_s,
    )
    result["default_models"] = list(default_models)
    now_done = time.monotonic()
    with _MODEL_CACHE_LOCK:
        existing = _MODEL_CACHE.get(cache_key)
        preserve_live = (
            result.get("source") != "live"
            and existing is not None
            and existing[0] > now_done
            and existing[1].get("source") == "live"
        )
        if not preserve_live:
            _MODEL_CACHE[cache_key] = (now_done + ttl_s, copy.deepcopy(result))

    return result
