# === FILE: path_guard.py ===
"""唯一的路径安全模块：所有文件工具都必须经过这里再接触磁盘。

为什么不能用字符串前缀比较（str.startswith）：
    "/proj_evil" 和 "/proj" 字符串层面满足 startswith("/proj")，
    但目录层面二者毫无关系，会导致越界访问被误判为合法。
    必须用 Path.is_relative_to 做基于路径分段的真实包含关系判断。

为什么两边都要先 realpath：
    符号链接、".."、相对片段都可能让同一个逻辑路径呈现出不同的字符串形式；
    只有把两边都解析到真实绝对路径后再比较，才能堵住“看起来在目录内、
    实际通过链接跳出目录”的绕过方式。
"""
from __future__ import annotations

import json
import os
import re
import stat
import threading
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

from native_ops import OperatorError, Unsupported, invoke

import win_platform

try:
    import gw_core as _gw_core  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - 原生扩展缺失时回退纯 Python
    _gw_core = None

# Windows 未水合云占位符属性位（OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS）
_WIN_CLOUD_PLACEHOLDER_MASK = 0x00001000 | 0x00040000 | 0x00400000


class PathEscapeError(Exception):
    """目标路径越出了允许访问的根目录。"""


def _ensure_within_real_root(real_root: Path, real_target: Path) -> None:
    """内部无 I/O 包含校验：调用方已确保 real_root 与 real_target 均已 realpath。"""
    if not real_target.is_relative_to(real_root):
        raise PathEscapeError(f"路径越界：{real_target} 不在 {real_root} 之内")


def ensure_within_root(root: Path, target: Path) -> None:
    # 两边都 realpath 后再比较，杜绝符号链接或路径拼写差异带来的误判。
    real_root = Path(os.path.realpath(root))
    real_target = Path(os.path.realpath(target))
    _ensure_within_real_root(real_root, real_target)


def _check_windows_reserved_name(rel_path: str) -> None:
    if os.name != "nt":
        return
    for raw_part in (rel_path or "").replace("\\", "/").split("/"):
        if raw_part in ("", ".", ".."):
            continue
        if win_platform.is_windows_reserved_device_name(raw_part):
            raise PathEscapeError(f"禁止访问 Windows 保留设备名：{rel_path}")


def resolve_safe_path(root: Path, rel_path: str, root_is_real: bool = False) -> Path:
    if "\x00" in (rel_path or ""):
        raise PathEscapeError(f"路径禁止包含空字节：{rel_path!r}")
    # 绝对路径及 Windows 无盘符根路径（如 "/foo/bar"）入参直接拒绝：
    # 一旦允许，调用方传入绝对路径就能完全绕开 root 拼接逻辑。
    rel_obj = Path(rel_path)
    if rel_obj.is_absolute() or rel_obj.drive or rel_obj.root:
        raise PathEscapeError(f"禁止传入绝对路径：{rel_path}")
    if os.name == "nt":
        for raw_part in (rel_path or "").replace("\\", "/").split("/"):
            if ":" in raw_part:
                raise PathEscapeError(f"Windows 路径段禁止包含冒号（拦截 NTFS ADS）：{rel_path}")
        _check_windows_reserved_name(rel_path)

    real_root = root if root_is_real else Path(os.path.realpath(root))
    # 先拼接再 realpath：这样 "../" 这类穿越片段会在解析时被展开，
    # 而不是停留在字符串层面被误认为是安全的相对路径。
    candidate = Path(os.path.realpath(real_root / rel_path))
    _ensure_within_real_root(real_root, candidate)
    return candidate


_GATEWAY_ROOT = Path(os.path.realpath(Path(__file__).resolve().parent))
_PROTECTED_GATEWAY_DIRS = (
    _GATEWAY_ROOT / "data",
    _GATEWAY_ROOT / "data-gpt",
    _GATEWAY_ROOT / "runtime",
)
_FALLBACK_SHARED_SENSITIVE = {
    "sensitive_exact_names": [
        ".credentials.json",
        ".git-credentials",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "auth.json",
        "credentials.json",
        "oauth_creds.json",
        "refresh_tokens.json",
        "review_bridge.token",
        "tokens.json",
    ],
    "sensitive_prefixes": ["id_dsa", "id_ecdsa", "id_ed25519", "id_ed25519_sk", "id_rsa"],
    "sensitive_suffixes": [".jks", ".key", ".keystore", ".p12", ".p8", ".pem", ".pfx", ".ppk"],
    "sensitive_subpaths": [".aws/credentials", ".docker/config.json", ".git/config", ".kube/config"],
}


def _load_shared_sensitive_rules() -> dict[str, list[str]]:
    """从单一事实源 gw_core/shared_rules.json 加载敏感路径静态规则，缺失时回退内置最小兜底。"""
    rules_path = Path(__file__).resolve().parent / "gw_core" / "shared_rules.json"
    try:
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            out: dict[str, list[str]] = {}
            for key, fallback in _FALLBACK_SHARED_SENSITIVE.items():
                vals = raw.get(key)
                if isinstance(vals, list) and vals:
                    out[key] = [str(v).strip().lower() for v in vals if str(v).strip()]
                else:
                    out[key] = list(fallback)
            return out
    except Exception:
        pass
    return {k: list(v) for k, v in _FALLBACK_SHARED_SENSITIVE.items()}


_SHARED_SENSITIVE = _load_shared_sensitive_rules()
_SENSITIVE_FILENAMES = set(_SHARED_SENSITIVE["sensitive_exact_names"])
_SENSITIVE_SUFFIXES = tuple(_SHARED_SENSITIVE["sensitive_suffixes"])
_SSH_PRIVATE_KEY_PREFIXES = tuple(_SHARED_SENSITIVE["sensitive_prefixes"])
_SENSITIVE_SUBPATHS = frozenset(
    tuple(p.split("/", 1)) for p in _SHARED_SENSITIVE["sensitive_subpaths"] if "/" in p
)
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template")


def is_cloud_placeholder(path: Path | str) -> bool:
    """快速判定目标是否为 Windows 未水合云占位符（OneDrive/iCloud），防止误触发云端水合卡顿。"""
    if _gw_core is not None:
        try:
            return bool(_gw_core.is_cloud_placeholder(str(path)))
        except Exception:
            pass
    if os.name != "nt":
        return False
    try:
        attrs = getattr(os.lstat(path), "st_file_attributes", 0)
        return bool(attrs & _WIN_CLOUD_PLACEHOLDER_MASK)
    except OSError:
        return False


def _is_link_or_junction(path: Path) -> bool:
    """检查路径是否为符号链接或 Windows NTFS 联接点，防止写入/读取逃逸。"""
    check = getattr(_gw_core, "is_reparse_point_v2", None)
    if os.name == "nt" and check:
        try:
            try:
                os.lstat(path)
            except FileNotFoundError:
                return False
            result = invoke(check, bool, str(path))
        except (OperatorError, OSError) as exc:
            raise PathEscapeError("Path metadata check failed") from exc
        if not isinstance(result, Unsupported):
            return result
    if os.path.islink(path):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    return bool(isjunction and isjunction(path))


def is_protected_gateway_dir(real_target: str | Path) -> bool:
    """纯路径判断目标是否位于网关受保护目录（data / data-* / runtime）内。

    注意：严禁在内部调用 realpath / resolve，以保证目录遍历热路径无额外磁盘 I/O。
    """
    target = real_target if isinstance(real_target, Path) else Path(real_target)
    for protected_dir in _PROTECTED_GATEWAY_DIRS:
        if target.is_relative_to(protected_dir):
            return True
    if not target.is_relative_to(_GATEWAY_ROOT):
        return False
    rel_parts = target.relative_to(_GATEWAY_ROOT).parts
    if not rel_parts:
        return False
    top = rel_parts[0].split(":", 1)[0].rstrip(" .").lower()
    return top == "data" or top.startswith("data-") or top == "runtime"


def _is_sensitive_real_path(real_target: Path) -> bool:
    if is_protected_gateway_dir(real_target):
        return True
    if real_target.is_relative_to(_GATEWAY_ROOT):
        rel_parts = real_target.relative_to(_GATEWAY_ROOT).parts
        if len(rel_parts) == 1 and rel_parts[0].split(":", 1)[0].rstrip(" .").lower() in (
            "config.local.json",
            "projects.json",
        ):
            return True
        if (
            len(rel_parts) == 2
            and rel_parts[0].split(":", 1)[0].rstrip(" .").lower() == "native-host"
        ):
            # Both current and legacy registration manifests contain local paths and origins.
            name = rel_parts[1].split(":", 1)[0].rstrip(" .").lower()
            if name == "com.gemini_gateway.host.json" or name.endswith(".gemini_gateway.json"):
                return True

    parts_lower = [p.split(":", 1)[0].rstrip(" .").lower() for p in real_target.parts]
    if len(parts_lower) >= 2 and (parts_lower[-2], parts_lower[-1]) in _SENSITIVE_SUBPATHS:
        return True
    if len(parts_lower) >= 4 and parts_lower[-1] == "config":
        for idx in range(len(parts_lower) - 3):
            if parts_lower[idx] == ".git" and parts_lower[idx + 1] == "modules":
                return True

    name = real_target.name.split(":", 1)[0].rstrip(" .").lower()
    if name in _SENSITIVE_FILENAMES:
        return True
    if name == ".env" or name.startswith(".env."):
        if not name.endswith(_TEMPLATE_SUFFIXES):
            return True
    if name.endswith(".pub"):
        return False
    if any(name == p or name.startswith(f"{p}.") for p in _SSH_PRIVATE_KEY_PREFIXES):
        return True
    if name.endswith(_SENSITIVE_SUFFIXES):
        return True
    return False


def is_sensitive_walk_path(real_target: Path) -> bool:
    """内部目录遍历快检：调用方已确保路径位于 real_root 且跳过符号链接/联接点，复用一致敏感规则并跳过重复 realpath。"""
    return _is_sensitive_real_path(real_target)


def is_sensitive_path(root: Path, target: Path) -> bool:
    """判断目标文件是否属于应禁止经 MCP 读取的敏感凭据路径。

    采用精准黑名单 + 模板白名单：拦截 .env / 密钥 / 网关凭据库及本网关 data* 目录，
    同时放行 .env.example / .env.sample / .env.template 便于正常查阅配置模板。
    """
    real_target = Path(os.path.realpath(target))
    return _is_sensitive_real_path(real_target)


_GATEWAYIGNORE_FILENAME = ".gatewayignore"
_GATEWAYIGNORE_MAX_BYTES = 256 * 1024
_GATEWAYIGNORE_CACHE_MAX = 64
_GATEWAYIGNORE_RE_FLAGS = re.IGNORECASE if os.name == "nt" else 0


@dataclass(frozen=True, slots=True)
class _GatewayIgnoreRule:
    negated: bool
    dir_only: bool
    anchored: bool
    regex: re.Pattern[str]


def _normalize_ignore_rel(rel_path: str) -> str:
    """规范化用于 .gatewayignore 匹配的 POSIX 相对路径（去除首尾斜杠与 ./ 前缀）。"""
    norm = (rel_path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.strip("/")
    return norm


def _compile_ignore_glob(pattern: str) -> re.Pattern[str]:
    """将类 .gitignore 的单段/多段通配模式编译为锚定正则（支持 *、?、[...]、**）。"""
    parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern.startswith("**/", i):
            parts.append("(?:.*/)?")
            i += 3
            continue
        if pattern.startswith("**", i):
            parts.append(".*")
            i += 2
            continue
        ch = pattern[i]
        if ch == "*":
            parts.append("[^/]*")
            i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                parts.append(r"\[")
                i += 1
            else:
                body = pattern[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                # 字符类不应跨路径分隔符匹配
                if body.startswith("^"):
                    body = "^/" + body[1:]
                parts.append(f"[{body}]")
                i = j + 1
        elif ch == "\\" and i + 1 < n:
            parts.append(re.escape(pattern[i + 1]))
            i += 2
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts), _GATEWAYIGNORE_RE_FLAGS)


def _strip_unescaped_trailing_spaces(line: str) -> str:
    """剥离行尾未转义空格与制表符，保留以反斜杠转义的尾随空白。"""
    end = len(line)
    while end > 0 and line[end - 1] in (" ", "\t"):
        bs = 0
        k = end - 2
        while k >= 0 and line[k] == "\\":
            bs += 1
            k -= 1
        if bs % 2 == 1:
            break
        end -= 1
    return line[:end]


def _parse_gatewayignore_text(text: str) -> tuple[_GatewayIgnoreRule, ...]:
    """解析项目根 .gatewayignore 文本为顺序规则元组。"""
    rules: list[_GatewayIgnoreRule] = []
    for raw_line in text.splitlines():
        line = _strip_unescaped_trailing_spaces(raw_line.rstrip("\r\n"))
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        # 仅行首转义 \# / \! 还原为字面字符
        if line.startswith(r"\#") or line.startswith(r"\!"):
            negated = False
            pat = line[1:]
        elif line.startswith("!"):
            negated = True
            pat = line[1:]
        else:
            negated = False
            pat = line
        if os.name == "nt" and "\\" in pat:
            # Windows 允许在 .gatewayignore 中使用反斜杠作为路径分隔符，但保留对特殊字符的转义
            pat = re.sub(r"\\(?![ \t#!*?\[\\])", "/", pat)
        if not pat:
            continue
        dir_only = pat.endswith("/")
        if dir_only:
            pat = pat.rstrip("/")
        if not pat:
            continue
        anchored = pat.startswith("/")
        if anchored:
            pat = pat.lstrip("/")
        if not pat:
            continue
        if "/" in pat:
            anchored = True
        try:
            regex = _compile_ignore_glob(pat)
        except re.error:
            continue
        rules.append(_GatewayIgnoreRule(negated=negated, dir_only=dir_only, anchored=anchored, regex=regex))
    return tuple(rules)


class GatewayIgnoreMatcher:
    """项目级 .gatewayignore 匹配器：仅用于收紧排除，绝不能放行核心敏感文件。"""

    __slots__ = ("rules",)

    def __init__(self, rules: tuple[_GatewayIgnoreRule, ...]) -> None:
        self.rules = rules

    def __bool__(self) -> bool:
        return bool(self.rules)

    def _match_single(self, rel_posix: str, is_dir: bool) -> bool:
        ignored = False
        basename = rel_posix.rsplit("/", 1)[-1]
        for rule in self.rules:
            if rule.dir_only and not is_dir:
                continue
            target = rel_posix if rule.anchored else basename
            if rule.regex.match(target):
                ignored = not rule.negated
        return ignored

    def matches(self, rel_path: str, is_dir: bool = False) -> bool:
        if not self.rules:
            return False
        norm = _normalize_ignore_rel(rel_path)
        if not norm:
            return False
        # 逐级检查祖先目录：一旦任一祖先目录被排除，其后代一律禁止访问
        parts = norm.split("/")
        prefix = ""
        for idx in range(len(parts) - 1):
            prefix = f"{prefix}/{parts[idx]}" if prefix else parts[idx]
            if self._match_single(prefix, True):
                return True
        return self._match_single(norm, is_dir)

    __call__ = matches


_EMPTY_GATEWAYIGNORE_MATCHER = GatewayIgnoreMatcher(())
_GATEWAYIGNORE_CACHE_LOCK = threading.Lock()
_GATEWAYIGNORE_CACHE: OrderedDict[str, tuple[tuple[int, int] | None, GatewayIgnoreMatcher]] = OrderedDict()


def reset_gatewayignore_cache() -> None:
    """清空 .gatewayignore 的 mtime 缓存（用于测试或手动刷新）。"""
    with _GATEWAYIGNORE_CACHE_LOCK:
        _GATEWAYIGNORE_CACHE.clear()


def get_gatewayignore_matcher(root: Path, *, root_is_real: bool = False) -> GatewayIgnoreMatcher:
    """按项目根加载 .gatewayignore 规则（带 mtime + size 缓存，拒绝链接/超大文件）。"""
    real_root = root if root_is_real else Path(os.path.realpath(root))
    cache_key = os.path.normcase(str(real_root))
    ignore_path = real_root / _GATEWAYIGNORE_FILENAME

    stamp: tuple[int, int] | None = None
    try:
        st = os.lstat(ignore_path)
    except OSError:
        st = None
    if (
        st is not None
        and stat.S_ISREG(st.st_mode)
        and st.st_size <= _GATEWAYIGNORE_MAX_BYTES
        and not _is_link_or_junction(ignore_path)
    ):
        stamp = (int(st.st_mtime_ns), int(st.st_size))

    with _GATEWAYIGNORE_CACHE_LOCK:
        cached = _GATEWAYIGNORE_CACHE.get(cache_key)
        if cached is not None and cached[0] == stamp:
            _GATEWAYIGNORE_CACHE.move_to_end(cache_key)
            return cached[1]

    if stamp is None:
        matcher = _EMPTY_GATEWAYIGNORE_MATCHER
    else:
        try:
            text = ignore_path.read_text(encoding="utf-8", errors="replace")
            rules = _parse_gatewayignore_text(text)
            matcher = GatewayIgnoreMatcher(rules) if rules else _EMPTY_GATEWAYIGNORE_MATCHER
        except OSError:
            matcher = _EMPTY_GATEWAYIGNORE_MATCHER

    with _GATEWAYIGNORE_CACHE_LOCK:
        _GATEWAYIGNORE_CACHE[cache_key] = (stamp, matcher)
        _GATEWAYIGNORE_CACHE.move_to_end(cache_key)
        while len(_GATEWAYIGNORE_CACHE) > _GATEWAYIGNORE_CACHE_MAX:
            _GATEWAYIGNORE_CACHE.popitem(last=False)
    return matcher


def is_gateway_ignored_rel(
    root: Path,
    rel_path: str,
    *,
    is_dir: bool = False,
    root_is_real: bool = False,
) -> bool:
    """判断项目相对路径是否命中项目根 .gatewayignore 排除规则。"""
    matcher = get_gatewayignore_matcher(root, root_is_real=root_is_real)
    return matcher.matches(rel_path, is_dir=is_dir) if matcher else False


def is_gateway_ignored(
    root: Path,
    target: Path,
    *,
    is_dir: bool | None = None,
    root_is_real: bool = False,
    target_is_real: bool = False,
) -> bool:
    """判断项目内目标路径是否命中项目根 .gatewayignore 排除规则。"""
    real_root = root if root_is_real else Path(os.path.realpath(root))
    matcher = get_gatewayignore_matcher(real_root, root_is_real=True)
    if not matcher:
        return False
    # 即使 root 已解析为 realpath，target 仍可能是未解析的符号链接，必须按 target_is_real 单独控制
    real_target = target if target_is_real else Path(os.path.realpath(target))
    try:
        rel = real_target.relative_to(real_root).as_posix()
    except ValueError:
        return False
    if not rel or rel == ".":
        return False
    if is_dir is None:
        try:
            is_dir = real_target.is_dir()
        except OSError:
            is_dir = False
    return matcher.matches(rel, is_dir=is_dir)


def resolve_note_path(root: Path) -> Path:
    """返回任务笔记文件的 realpath，并显式拒绝符号链接/联接点逃逸。

    调用方写入前必须确保目标严格落在 root/GEMINI_TASK.md；
    若先 realpath 再比对自身会恒为相等，必须先检查未解析路径本身是否为链接。
    """
    real_root = Path(os.path.realpath(root))
    raw_note = real_root / "GEMINI_TASK.md"
    if _is_link_or_junction(raw_note):
        raise PathEscapeError("GEMINI_TASK.md 是符号链接或联接点，拒绝写入")
    resolved = Path(os.path.realpath(raw_note))
    _ensure_within_real_root(real_root, resolved)
    if os.path.normcase(str(resolved)) != os.path.normcase(str(raw_note)):
        raise PathEscapeError(f"笔记路径解析偏离预期：{resolved}")
    return resolved


def resolve_writable_path(root: Path, rel_path: str) -> Path:
    """校验并解析允许写入/修改的目标文件路径（仅限当前主项目内非敏感普通文件）。

    额外比只读路径更严的三条防线：
    1. 逐级检查未解析路径片段，任何一级是符号链接或 NTFS 联接点直接拒绝；
    2. 禁止触碰 .git 目录内部任何文件（防止篡改 git hooks 造成间接命令执行）；
    3. 复用 is_sensitive_path 拦截 .env / 密钥 / 网关 data* 凭据库。
    """
    raw_text = rel_path or ""
    if "\x00" in raw_text:
        raise PathEscapeError(f"路径禁止包含空字节：{rel_path!r}")
    cleaned = raw_text.strip()
    if not cleaned:
        raise PathEscapeError("rel_path 不能为空")
    rel_obj = Path(cleaned)
    if rel_obj.is_absolute() or rel_obj.drive or rel_obj.root:
        raise PathEscapeError(f"禁止传入绝对路径：{rel_path}")
    if os.name == "nt":
        # Windows NTFS 会静默剥离路径段尾随的点和空格，且冒号会触发 ADS 数据流，必须在 strip() 之前拦截原始片段
        for raw_part in raw_text.replace("\\", "/").split("/"):
            if raw_part in ("", ".", ".."):
                continue
            if ":" in raw_part:
                raise PathEscapeError(f"Windows 路径段禁止包含冒号（拦截 NTFS ADS）：{rel_path}")
            if raw_part.endswith(".") or raw_part.endswith(" "):
                raise PathEscapeError(f"Windows 路径段禁止以点或空格结尾：{rel_path}")
        _check_windows_reserved_name(raw_text)
    if any(part == ".." for part in rel_obj.parts):
        raise PathEscapeError(f"禁止路径穿越片段：{rel_path}")

    real_root = Path(os.path.realpath(root))
    cur = real_root
    for part in rel_obj.parts:
        if part in ("", "."):
            continue
        if part.rstrip(" .").lower() == ".git":
            raise PathEscapeError(f"禁止修改 .git 目录内部文件：{rel_path}")
        cur = cur / part
        if _is_link_or_junction(cur):
            raise PathEscapeError(f"路径包含符号链接或联接点，拒绝写入：{rel_path}")

    if cur == real_root:
        raise PathEscapeError(f"禁止直接写入项目根目录本身：{rel_path}")

    resolved = Path(os.path.realpath(cur))
    _ensure_within_real_root(real_root, resolved)
    if resolved == real_root:
        raise PathEscapeError(f"禁止直接写入项目根目录本身：{rel_path}")
    if os.path.normcase(str(resolved)) != os.path.normcase(str(cur)):
        raise PathEscapeError(f"写入路径解析偏离预期：{rel_path}")
    if _is_sensitive_real_path(resolved):
        raise PathEscapeError(f"目标属于受保护的敏感文件，拒绝写入：{rel_path}")
    # 禁止写入/删除项目根 .gatewayignore 本身，防止篡改排除防线；并拦截已排除目标
    if resolved.relative_to(real_root).as_posix().lower() == ".gatewayignore":
        raise PathEscapeError(f"禁止修改或删除项目根 .gatewayignore：{rel_path}")
    if is_gateway_ignored(real_root, resolved, root_is_real=True, target_is_real=True):
        raise PathEscapeError(f"目标命中 .gatewayignore 排除规则，拒绝写入：{rel_path}")
    return resolved
