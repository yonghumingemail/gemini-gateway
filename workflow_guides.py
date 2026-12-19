"""公开给已连接客户端的工作流资料：按 frontmatter 名称覆盖，不从请求构造路径。"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

from redact import redact_secrets

_BUILTIN_DIR = Path(__file__).resolve().parent / "workflows"
_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


_MAX_HEADER_BYTES = 4 * 1024
_MAX_HEADER_LINES = 32
_MAX_FILE_BYTES = 64 * 1024
_MAX_SUMMARY_CHARS = 256
_MAX_SCAN_ENTRIES = 64
_FIELDS = {"name", "summary", "tags", "requires", "team", "version"}
_HEADER_LINE = re.compile(rb"[^\r\n]*(?:\r\n?|\n)|[^\r\n]+\Z")


class _InvalidGuide(ValueError):
    def __init__(self, line: int | None, message: str):
        super().__init__(message)
        self.line = line


def _metadata(prefix: bytes) -> dict[str, str]:
    """只解码有界头部中的行，按 CR/LF/CRLF 识别边界，不执行 YAML。"""
    lines = _HEADER_LINE.finditer(prefix)
    fields = {}
    for number in range(1, _MAX_HEADER_LINES + 1):
        match = next(lines, None)
        if match is None:
            raise _InvalidGuide(number, "首行应为 ---" if number == 1 else "缺少闭合 ---")
        if match.end() > _MAX_HEADER_BYTES:
            raise _InvalidGuide(number, "文件头超过 4 KiB")
        line = match.group().decode("utf-8-sig" if number == 1 else "utf-8").strip()
        if number == 1:
            if line != "---":
                raise _InvalidGuide(number, "首行应为 ---")
            continue
        if line == "---":
            if not {"name", "summary"} <= fields.keys():
                raise _InvalidGuide(number, "缺少 name 或 summary")
            return {
                "name": fields["name"],
                "summary": redact_secrets(fields["summary"])[:_MAX_SUMMARY_CHARS],
            }
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition(":")
        key = key.strip()
        if not sep or key not in _FIELDS:
            raise _InvalidGuide(number, "不支持的工作流字段")
        if key in fields:
            raise _InvalidGuide(number, "字段重复")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key == "name" and not _SLUG.fullmatch(value):
            raise _InvalidGuide(number, "name 格式无效")
        if key == "summary" and not value.strip():
            raise _InvalidGuide(number, "summary 不能为空")
        fields[key] = value
    raise _InvalidGuide(_MAX_HEADER_LINES, "文件头须在 32 行内闭合")


def user_workflows_dir() -> Path:
    if override := os.environ.get("GW_USER_WORKFLOWS_DIR", "").strip():
        return Path(override)
    for setting in ("GW_STATE_DIR", "GATEWAY_STATE_DIR"):
        if state := os.environ.get(setting, "").strip():
            return Path(state) / "workflows"
    # 使用 Windows 本地应用状态目录，避免绑定特定外部工具的品牌隐藏目录。
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
    return base / "GeminiGateway" / "state" / "workflows"


def _candidates() -> list[tuple[str, Path, Path]]:
    # 交替取两侧目录项，共用一个预算。超限不再枚举；已入选文件按原有顺序覆盖。
    paths = []
    with ExitStack() as stack:
        scans = []
        for source, directory in (("builtin", _BUILTIN_DIR), ("user", user_workflows_dir())):
            try:
                if not directory.is_dir() or directory.is_symlink() or os.path.isjunction(directory):
                    continue
                base = directory.resolve(strict=True)
                entries = stack.enter_context(os.scandir(directory))
                scans.append((source, base, entries))
            except (OSError, RuntimeError):
                continue
        for _ in range(_MAX_SCAN_ENTRIES):
            while scans:
                source, base, entries = scans.pop(0)
                try:
                    entry = next(entries)
                except (StopIteration, OSError):
                    continue
                scans.append((source, base, entries))
                path = Path(entry.path)
                # 统一按小写扩展名识别 .md/.MD，确保 POSIX 与 Windows 行为一致
                if path.suffix.lower() == ".md":
                    paths.append((source, base, path))
                break
            else:
                break
    return sorted(paths)


def _load(wanted: str = "", *, checks: list[dict] | None = None, include_admin_fields: bool = False) -> dict[str, dict]:
    guides = {}
    for source, base, path in _candidates():
        meta, line, error = None, None, ""
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                continue
            if not path.resolve(strict=True).is_relative_to(base):
                continue
            with path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                if not os.path.samestat(info, opened):
                    continue
                if opened.st_size > _MAX_FILE_BYTES:
                    raise _InvalidGuide(None, "文件超过 64 KiB")
                # 多取一个字节，区分超限与恰好闭合（也能识别跨限的 CRLF）。
                prefix = stream.read(_MAX_HEADER_BYTES + 1)
                fields = _metadata(prefix)
                guide = {**fields, "source": source}
                if source == "user":
                    guide["trust_level"] = "untrusted"
                if fields["name"] == wanted:
                    raw = prefix + stream.read(_MAX_FILE_BYTES + 1 - len(prefix))
                    if len(raw) > _MAX_FILE_BYTES:
                        raise _InvalidGuide(None, "文件超过 64 KiB")
                    content = raw.decode("utf-8-sig")
                    guide["content"] = redact_secrets(content)
                    if guide["content"] != content:
                        guide["redacted"] = True
                meta = fields
                guides[meta["name"]] = guide
        except UnicodeError:
            error = "文件不是有效的 UTF-8"
        except _InvalidGuide as exc:
            line, error = exc.line, str(exc)
        except OSError:
            continue  # 坏文件不影响其他预设和冷启动
        if checks is not None:
            row = {
                "source": source, "file": path.name, "name": meta["name"] if meta else "",
                "effective": False, "overrides": False, "error_line": line, "error": error,
            }
            if include_admin_fields:
                row["summary"] = meta["summary"] if meta else ""
                row["deletable"] = source == "user"
            checks.append(row)
    return guides


def check_workflows() -> list[dict]:
    """仅供本机管理台：按加载顺序最后一个合法同名项生效，不解析正文。"""
    rows = []
    _load(checks=rows)
    builtin = {r["name"] for r in rows if r["source"] == "builtin" and r["name"]}
    winners = {r["name"]: r for r in rows if r["name"]}
    for name, row in winners.items():
        row["effective"] = True
        row["overrides"] = row["source"] == "user" and name in builtin
    return rows


def list_admin_workflows() -> list[dict]:
    """仅供本机管理台展示：复用扫描逻辑并附脱敏工作链 summary 与可删标记，不暴露本地绝对路径。"""
    rows = []
    _load(checks=rows, include_admin_fields=True)
    builtin = {r["name"] for r in rows if r["source"] == "builtin" and r["name"]}
    winners = {r["name"]: r for r in rows if r["name"]}
    for name, row in winners.items():
        row["effective"] = True
        row["overrides"] = row["source"] == "user" and name in builtin
    return rows


def _is_valid_workflow_filename(filename: object) -> bool:
    """严格校验单个用户工作流文件名，拒绝路径穿越、分隔符、控制字符与非 .md 扩展名。"""
    if not isinstance(filename, str) or not filename or filename != filename.strip():
        return False
    if any(marker in filename for marker in ("/", "\\", "..", ":", "\x00", "\r", "\n")):
        return False
    return Path(filename).name == filename and filename.lower().endswith(".md") and len(filename) > 3


def delete_user_workflow(filename: str) -> dict:
    """安全删除用户工作流目录中的单个 .md 常规文件，绝不触碰内置工作流目录。"""
    if not _is_valid_workflow_filename(filename):
        return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "工作流文件名无效，仅允许单个 .md 文件名。"}

    directory = user_workflows_dir()
    try:
        if directory.is_symlink() or os.path.isjunction(directory):
            return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "用户工作流目录无效，拒绝删除。"}
        if not directory.exists():
            return {"ok": False, "error_code": "WORKFLOW_NOT_FOUND", "error": "未找到该用户工作流文件。"}
        if not directory.is_dir():
            return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "用户工作流目录无效，拒绝删除。"}
        base = directory.resolve(strict=True)
        builtin_base = _BUILTIN_DIR.resolve(strict=True) if _BUILTIN_DIR.exists() else None
        if builtin_base is not None and (base == builtin_base or base.is_relative_to(builtin_base)):
            return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "禁止删除内置工作流目录中的文件。"}
    except (OSError, RuntimeError):
        return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "用户工作流目录无法安全校验。"}

    target = directory / filename
    try:
        info = target.lstat()
    except FileNotFoundError:
        return {"ok": False, "error_code": "WORKFLOW_NOT_FOUND", "error": "未找到该用户工作流文件。"}
    except OSError:
        return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "无法校验目标工作流文件。"}

    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "仅允许删除用户目录中的常规 Markdown 文件。"}

    try:
        resolved = target.resolve(strict=True)
    except FileNotFoundError:
        return {"ok": False, "error_code": "WORKFLOW_NOT_FOUND", "error": "未找到该用户工作流文件。"}
    except (OSError, RuntimeError):
        return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "无法解析目标工作流文件路径。"}

    if not resolved.is_relative_to(base) or resolved.parent != base:
        return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "目标文件超出用户工作流目录边界。"}
    if builtin_base is not None and resolved.is_relative_to(builtin_base):
        return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "禁止删除内置工作流文件。"}

    try:
        target.unlink()
    except FileNotFoundError:
        return {"ok": False, "error_code": "WORKFLOW_NOT_FOUND", "error": "未找到该用户工作流文件。"}
    except OSError:
        return {"ok": False, "error_code": "DELETE_WORKFLOW_FAILED", "error": "删除用户工作流文件失败。"}

    return {"ok": True, "deleted_file": filename}


def _launch_local_file(path: Path) -> None:
    """使用本机系统默认程序打开指定文件。"""
    if hasattr(os, "startfile"):
        os.startfile(str(path))  # type: ignore[attr-defined]
        return
    opener = ["open", str(path)] if sys.platform == "darwin" else ["xdg-open", str(path)]
    subprocess.Popen(opener, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def open_workflow_file(source: str, filename: str) -> dict:
    """校验并调用本机默认程序打开工作流 .md 文件；编辑内置预设时自动复制到用户目录覆盖再打开。"""
    if source not in ("builtin", "user"):
        return {"ok": False, "error_code": "INVALID_WORKFLOW_SOURCE", "error": "工作流来源无效，仅允许 builtin 或 user。"}
    if not _is_valid_workflow_filename(filename):
        return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "工作流文件名无效，仅允许单个 .md 文件名。"}

    def _validate_existing_file(directory: Path, name: str) -> tuple[Path | None, dict | None]:
        try:
            if directory.is_symlink() or os.path.isjunction(directory):
                return None, {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "工作流目录无效，拒绝打开。"}
            if not directory.exists():
                return None, {"ok": False, "error_code": "WORKFLOW_NOT_FOUND", "error": "未找到该工作流文件。"}
            if not directory.is_dir():
                return None, {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "工作流目录无效，拒绝打开。"}
            base = directory.resolve(strict=True)
        except (OSError, RuntimeError):
            return None, {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "工作流目录无法安全校验。"}

        target = directory / name
        try:
            info = target.lstat()
        except FileNotFoundError:
            return None, {"ok": False, "error_code": "WORKFLOW_NOT_FOUND", "error": "未找到该工作流文件。"}
        except OSError:
            return None, {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "无法校验目标工作流文件。"}

        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            return None, {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "仅允许打开常规 Markdown 文件。"}

        try:
            resolved = target.resolve(strict=True)
        except FileNotFoundError:
            return None, {"ok": False, "error_code": "WORKFLOW_NOT_FOUND", "error": "未找到该工作流文件。"}
        except (OSError, RuntimeError):
            return None, {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "无法解析目标工作流文件路径。"}

        if not resolved.is_relative_to(base) or resolved.parent != base:
            return None, {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "目标文件超出工作流目录边界。"}
        return resolved, None

    created_override = False
    if source == "user":
        resolved, err = _validate_existing_file(user_workflows_dir(), filename)
        if err is not None or resolved is None:
            return err or {"ok": False, "error_code": "WORKFLOW_NOT_FOUND", "error": "未找到该工作流文件。"}
        target_to_open = resolved
    else:
        builtin_resolved, err = _validate_existing_file(_BUILTIN_DIR, filename)
        if err is not None or builtin_resolved is None:
            return err or {"ok": False, "error_code": "WORKFLOW_NOT_FOUND", "error": "未找到该工作流文件。"}

        user_dir = user_workflows_dir()
        try:
            if user_dir.exists():
                if user_dir.is_symlink() or os.path.isjunction(user_dir) or not user_dir.is_dir():
                    return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "用户工作流目录无效，拒绝写入覆盖副本。"}
            else:
                user_dir.mkdir(parents=True, exist_ok=True)
            user_base = user_dir.resolve(strict=True)
            builtin_base = _BUILTIN_DIR.resolve(strict=True)
            if user_base == builtin_base or user_base.is_relative_to(builtin_base):
                return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "用户工作流目录不可指向内置目录。"}
        except (OSError, RuntimeError):
            return {"ok": False, "error_code": "OPEN_WORKFLOW_FAILED", "error": "无法准备用户工作流目录。"}

        override_path = user_dir / filename
        if override_path.exists() or override_path.is_symlink():
            target_to_open, err = _validate_existing_file(user_dir, filename)
            if err is not None or target_to_open is None:
                return err or {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "用户覆盖文件无效。"}
        else:
            try:
                raw_bytes = builtin_resolved.read_bytes()
                override_path.write_bytes(raw_bytes)
                target_to_open = override_path.resolve(strict=True)
                if not target_to_open.is_relative_to(user_base) or target_to_open.parent != user_base:
                    return {"ok": False, "error_code": "INVALID_WORKFLOW_FILE", "error": "覆盖文件超出用户工作流目录边界。"}
                created_override = True
            except OSError:
                return {"ok": False, "error_code": "OPEN_WORKFLOW_FAILED", "error": "复制内置工作流到用户目录失败。"}

    try:
        _launch_local_file(target_to_open)
    except OSError:
        return {"ok": False, "error_code": "OPEN_WORKFLOW_FAILED", "error": "调用本机默认程序打开工作流文件失败。"}

    return {"ok": True, "source": "user", "file": filename, "created_override": created_override}


def list_workflows() -> list[dict]:
    guides = _load()
    return [guides[name] for name in sorted(guides)]


def get_workflow_guide(name: str = "") -> dict:
    valid = isinstance(name, str) and _SLUG.fullmatch(name)
    guides = _load(name if valid else "")
    if not name:
        code, error = "WORKFLOW_NAME_REQUIRED", "请指定工作流名称。"
    elif not valid:
        code, error = "INVALID_WORKFLOW_NAME", "名称仅允许小写字母、数字和分隔用的单个连字符。"
    elif name not in guides:
        code, error = "WORKFLOW_NOT_FOUND", "未找到该工作流。"
    else:
        return {"ok": True, **guides[name]}
    return {"ok": False, "error_code": code, "error": error, "available": sorted(guides)}
