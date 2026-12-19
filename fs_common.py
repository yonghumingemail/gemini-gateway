"""文件工具共享常量与底层文本/二进制探测辅助函数。"""
from __future__ import annotations

import json
import os
import threading
import weakref
from pathlib import Path

_FALLBACK_SKIP_DIRS = frozenset({
    "node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build", "obj", "bin",
    ".codewhale", ".prompts", ".agent_workspace",
    "target", ".ruff_cache", ".pytest_cache", ".mypy_cache", ".bridge_logs",
    ".next", ".gradle", ".tox", "vendor",
    "library", "temp", "logs", "usersettings", "memorycaptures", ".vs", ".idea",
})


def _load_shared_skip_dirs() -> set[str]:
    """从单一事实源 gw_core/shared_rules.json 加载默认跳过目录集合，缺失时回退内置最小兜底。"""
    rules_path = Path(__file__).resolve().parent / "gw_core" / "shared_rules.json"
    try:
        data = json.loads(rules_path.read_text(encoding="utf-8"))
        items = data.get("skip_dirs")
        if isinstance(items, list) and items:
            return {str(x).strip().lower() for x in items if str(x).strip()}
    except Exception:
        pass
    return set(_FALLBACK_SKIP_DIRS)


# 这些目录属于"构建产物、依赖、Unity 缓存或内部代理日志"，列出来只会淹没真正的源码，且体量可能极大。
_SKIP_DIRS = _load_shared_skip_dirs()
_PRESERVED_HIDDEN_DIRS = frozenset({".github", ".vscode", ".devcontainer"})
_BINARY_PROBE_BYTES = 8192
_DEFAULT_LIST_ENTRIES = 400
_MAX_LIST_ENTRIES = 2000
_SNAPSHOT_RECENT_SCAN_CAP = 500
_MTIME_SCAN_TIME_BUDGET_S = 3.0
_MAX_DIFF_CHARS = 64 * 1024
_UNITY_ASSET_EXTS = {".meta", ".unity", ".prefab", ".asset", ".mat"}
_SINGLE_LINE_MAX = 400
_DEFAULT_READ_LINES = 400
_MAX_READ_LINES = 2000
_DEFAULT_MAX_CHARS = 40000
_MAX_MAX_CHARS = 128000
_SEARCH_MAX_DEPTH = 64
_MAX_SEARCH_FILE_BYTES = 2 * 1024 * 1024
_MAX_WRITE_BYTES = 512 * 1024
_WRITE_FILE_OVERWRITE_MAX_LINES = 500
_WRITE_FILE_SHRINK_GUARD_MIN_LINES = 200
_WRITE_FILE_SHRINK_GUARD_MIN_RATIO = 0.5
_MAX_BACKUP_FILES = 500
_MAX_OUTLINE_SYMBOLS = 300
_MAX_BATCH_FILES = 100
_MAX_BATCH_READ_FILES = 32
_MAX_BATCH_OUTLINE_FILES = 64
_MAX_BATCH_READ_WORKERS = 8
_DEFAULT_BATCH_READ_CHARS = 32000
_MAX_BATCH_READ_CHARS = 120000
_MAX_DIFF_PREVIEW_CHARS = 3500
_XML_SYNTAX_EXTS = {".xml", ".csproj", ".props", ".targets", ".config", ".svg", ".uxml"}
_BACKUP_INDEX_LOCK = threading.Lock()
_AUDIT_LOG_LOCK = threading.Lock()
_FILE_LOCKS_GUARD = threading.Lock()
_FILE_LOCKS: weakref.WeakValueDictionary[str, threading.Lock] = weakref.WeakValueDictionary()


def _get_file_lock(target: Path) -> threading.Lock:
    """按规范化真实路径返回进程内写锁，防止并发编辑/写入/移动/删除/恢复产生 TOCTOU 覆盖。"""
    key = os.path.normcase(os.path.realpath(str(target)))
    with _FILE_LOCKS_GUARD:
        lock = _FILE_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _FILE_LOCKS[key] = lock
        return lock
_SNAPSHOT_INSTR_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI_TASK.md")
_SNAPSHOT_INSTR_MAX_BYTES = 6 * 1024
_SNAPSHOT_PRIMARY_INSTR_FILES = ("AGENTS.md", "CLAUDE.md")
_SNAPSHOT_TASK_INSTR_FILE = "GEMINI_TASK.md"
_SNAPSHOT_PRIMARY_INSTR_MAX_BYTES = 6 * 1024
_SNAPSHOT_TASK_INSTR_MAX_BYTES = 3 * 1024
_SNAPSHOT_INSTR_TOTAL_MAX_BYTES = _SNAPSHOT_PRIMARY_INSTR_MAX_BYTES + _SNAPSHOT_TASK_INSTR_MAX_BYTES
_SNAPSHOT_DEFAULT_BUDGET_MS = 800
_MANIFEST_EXACT_NAMES = (
    "package.json",
    "pyproject.toml",
    "setup.py",
    "Cargo.toml",
    "go.mod",
    "requirements.txt",
    "Makefile",
    "CMakeLists.txt",
    "pom.xml",
    "build.gradle",
)
_MANIFEST_SUFFIXES = (".csproj", ".sln")


def _is_binary(path: Path) -> bool:
    """读前 8KB 判断是否为二进制。

    为什么不用后缀白名单：后缀不可信（.md / .json 里也可能塞进二进制内容），
    而 NUL 字节是"这段内容不该按文本处理"最稳定的信号。读失败按二进制处理，
    避免后续按文本解码时抛出无法归类的异常。
    """
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(_BINARY_PROBE_BYTES)
    except OSError:
        return True


def _detect_newline(raw_bytes: bytes) -> str:
    """保留原文件换行风格，避免单次局部修改让 git diff 满屏行尾变更。"""
    return "\r\n" if b"\r\n" in raw_bytes else "\n"


def _decode_text_with_meta(raw_bytes: bytes, strict: bool = False) -> tuple[str, str, bool]:
    """从已读取的字节流解码文本并剥离 UTF-8 BOM，返回 (正文, 换行符, 是否含 BOM)。"""
    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    newline = _detect_newline(raw_bytes)
    payload = raw_bytes[3:] if has_bom else raw_bytes
    text = payload.decode("utf-8", errors="strict" if strict else "replace")
    return text, newline, has_bom


def _read_text_with_meta(path: Path, strict: bool = False) -> tuple[str, str, bool]:
    """统一读取文本并剥离 UTF-8 BOM，返回 (正文, 换行符, 是否含 BOM)。"""
    return _decode_text_with_meta(path.read_bytes(), strict=strict)

