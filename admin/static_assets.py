"""零构建 ESM 静态资源托管引擎（5 层路径穿越防护 + SHA-256 强 ETag + 304）。"""
from __future__ import annotations

import hashlib
import os
import threading
from pathlib import Path

from path_guard import _is_link_or_junction as is_link_or_junction

ADMIN_STATIC_DIR = Path(__file__).resolve().parent.parent / "admin_static"

# 严格扩展名白名单与显式 MIME 映射（不依赖 Windows 注册表 mimetypes）
ADMIN_STATIC_MIME_BY_EXT: dict[str, str] = {
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
    ".json": "application/json; charset=utf-8",
}

_ADMIN_STATIC_CACHE_LOCK = threading.Lock()
# 缓存结构：normalized_rel_path -> (mtime_ns, size, content_bytes, etag, media_type)
_ADMIN_STATIC_CACHE: dict[str, tuple[int, int, bytes, str, str]] = {}


def _has_symlink_or_junction_in_chain(root: Path, target: Path) -> bool:
    """检查从 root 到 target 的路径链上是否存在符号链接或 NTFS Junction。"""
    cur = target
    while True:
        try:
            if cur.is_symlink() or is_link_or_junction(cur):
                return True
        except OSError:
            return True
        if cur == root:
            break
        parent = cur.parent
        if parent == cur:
            return True
        cur = parent
    return False


def validate_static_filepath(raw_path: str) -> tuple[str | None, int]:
    """第 1-2 层静态路径校验：拒绝穿越/空字节/反斜杠/绝对路径/隐藏文件/非白名单后缀。

    返回 (normalized_posix_rel, error_status_code)。合法时 error_status_code 为 0。
    """
    if not isinstance(raw_path, str) or not raw_path:
        return None, 404
    if "\x00" in raw_path or "\\" in raw_path:
        return None, 400
    if raw_path.startswith("/") or ":" in raw_path:
        return None, 400
    if ".." in raw_path:
        return None, 403

    parts = [p for p in raw_path.split("/") if p]
    if not parts:
        return None, 404
    for seg in parts:
        if seg in (".", "..") or seg.startswith("."):
            return None, 403

    rel = "/".join(parts)
    ext = Path(rel).suffix.lower()
    if ext not in ADMIN_STATIC_MIME_BY_EXT:
        return None, 404
    return rel, 0


def load_admin_static_asset(filepath: str) -> tuple[bytes, str, str] | tuple[None, int, str]:
    """按 5 层安全校验读取管理台静态资源并计算 SHA-256 强 ETag（带 mtime/size 内存缓存）。

    成功返回 (content_bytes, etag, media_type)；
    失败返回 (None, http_status_code, "")。
    """
    rel, err_status = validate_static_filepath(filepath)
    if rel is None:
        return None, err_status, ""

    media_type = ADMIN_STATIC_MIME_BY_EXT[Path(rel).suffix.lower()]
    static_root = ADMIN_STATIC_DIR.resolve()
    candidate = ADMIN_STATIC_DIR.joinpath(*rel.split("/"))

    # 第 4 层（前）：校验路径链上无符号链接/NTFS Junction 逃逸
    if _has_symlink_or_junction_in_chain(ADMIN_STATIC_DIR, candidate):
        return None, 403, ""

    # 第 3 层：resolve 后严格校验 is_relative_to(ADMIN_STATIC_DIR.resolve())
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None, 404, ""

    if not resolved.is_relative_to(static_root):
        return None, 403, ""
    if not resolved.is_file():
        return None, 404, ""

    try:
        st = resolved.stat()
    except OSError:
        return None, 404, ""

    cache_key = os.path.normcase(rel)
    with _ADMIN_STATIC_CACHE_LOCK:
        cached = _ADMIN_STATIC_CACHE.get(cache_key)
        if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2], cached[3], cached[4]

    try:
        content = resolved.read_bytes()
    except OSError:
        return None, 404, ""

    etag = f'"{hashlib.sha256(content).hexdigest()[:16]}"'
    with _ADMIN_STATIC_CACHE_LOCK:
        _ADMIN_STATIC_CACHE[cache_key] = (st.st_mtime_ns, st.st_size, content, etag, media_type)
    return content, etag, media_type


def etag_matches(if_none_match: str | None, etag: str) -> bool:
    """按 HTTP 规范比对 If-None-Match 与当前 ETag（支持多值列表与 W/ 弱前缀）。"""
    if not if_none_match:
        return False
    target = etag.strip()
    for part in if_none_match.split(","):
        token = part.strip()
        if not token:
            continue
        if token == "*":
            return True
        if token.startswith("W/"):
            token = token[2:].strip()
        if token == target:
            return True
    return False
