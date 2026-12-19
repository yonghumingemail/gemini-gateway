# === FILE: win_platform.py ===
"""跨模块复用的极薄 Windows / 平台安全原语层（零外部依赖）。"""
from __future__ import annotations

import hmac
import os
import secrets
import threading
import time
from pathlib import Path

_ATOMIC_REPLACE_RETRY_DELAYS_S: tuple[float, ...] = (0.02, 0.04, 0.08, 0.16)
_CMD_BATCH_META_CHARS: frozenset[str] = frozenset('&|<>^%!"()\r\n\x00')
_WIN_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def atomic_write_bytes(
    path: Path | str,
    data: bytes,
    *,
    fsync: bool = True,
) -> None:
    """同目录唯一临时文件 + flush/fsync + Windows 瞬态 PermissionError 退避重试原子落盘。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(
        f"{target.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp"
    )
    try:
        with tmp.open("wb") as fh:
            fh.write(data)
            fh.flush()
            if fsync:
                os.fsync(fh.fileno())
        retry_delays = _ATOMIC_REPLACE_RETRY_DELAYS_S if os.name == "nt" else ()
        attempt = 0
        while True:
            try:
                os.replace(tmp, target)
                break
            except PermissionError:
                if attempt >= len(retry_delays):
                    raise
                time.sleep(retry_delays[attempt])
                attempt += 1
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_text(
    path: Path | str,
    content: str,
    encoding: str = "utf-8",
    *,
    fsync: bool = True,
) -> None:
    """将文本按指定编码经由 atomic_write_bytes 原子落盘。"""
    atomic_write_bytes(path, content.encode(encoding), fsync=fsync)


def const_time_equals(actual: str | None, expected: str | None) -> bool:
    """常量时间字符串比对：任一非空校验不通过直接返回 False，均转 UTF-8 字节后比较。"""
    if not isinstance(actual, str) or not isinstance(expected, str):
        return False
    if not actual or not expected:
        return False
    return hmac.compare_digest(actual.encode("utf-8"), expected.encode("utf-8"))


def has_cmd_batch_metachars(value: str) -> bool:
    """判定字符串是否包含 cmd.exe 批处理注入/展开元字符（&|<>^%!"()\\r\\n\\x00）。"""
    if not value:
        return False
    return any(ch in _CMD_BATCH_META_CHARS for ch in value)


def is_windows_reserved_device_name(segment: str) -> bool:
    """判定路径段是否为 Windows 保留设备名（CON/PRN/AUX/NUL/COM1-9/LPT1-9，含 NTFS ADS 剥离）。"""
    if not isinstance(segment, str):
        return False
    base = segment.split(":", 1)[0]
    cleaned = base.strip().rstrip(". ")
    if not cleaned:
        return False
    stem = cleaned.split(".", 1)[0].strip().upper()
    return stem in _WIN_RESERVED_DEVICE_NAMES
