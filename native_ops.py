"""Typed boundary for the in-process, GIL-releasing native operators."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Unsupported:
    reason: str


class OperatorError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)

    def response(self) -> dict:
        return {"ok": False, "error_code": self.code, "error": f"Native operator failed: {self.code}"}


def invoke(fn, expected: type, *args: Any, **kwargs: Any) -> Any:
    """Never reinterpret an exception, failed response or malformed result as Unsupported."""
    try:
        reply = fn(*args, **kwargs)
    except TimeoutError as exc:
        raise OperatorError("NATIVE_TIMEOUT") from exc
    except Exception as exc:
        raise OperatorError("NATIVE_EXCEPTION") from exc
    if isinstance(reply, dict):
        kind = reply.get("kind")
        if kind == "result" and type(reply.get("data")) is expected:
            return reply["data"]
        if kind == "unsupported" and isinstance(reply.get("reason"), str) and reply["reason"]:
            return Unsupported(reply["reason"])
        if kind == "failed" and isinstance(reply.get("code"), str) and reply["code"]:
            raise OperatorError(reply["code"])
    raise OperatorError("NATIVE_INVALID_RESPONSE")


def read_small(core, target, st, limit: int) -> bytes:
    """No decode or clipping in Rust. Never follow a drifted read with a second live read."""
    import os

    def stamp(s):
        return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns

    expected = stamp(st)
    reader = getattr(core, "read_file_fast", None)
    raw = invoke(reader, bytes, str(target), limit) if reader else Unsupported("python-only")
    if isinstance(raw, Unsupported):
        # Select the reference implementation only for the same observed file.
        with target.open("rb") as stream:
            # Windows stat reports creation time for ctime; fstat reports change
            # time. Match handle identity/mtime/size, compare full path stamps.
            if stamp(os.fstat(stream.fileno()))[:4] != expected[:4] or stamp(os.lstat(target)) != expected:
                raise OperatorError("READ_SNAPSHOT_CHANGED")
            raw = stream.read(limit + 1)
            if stamp(os.fstat(stream.fileno()))[:4] != expected[:4]:
                raise OperatorError("READ_SNAPSHOT_CHANGED")
    if len(raw) != st.st_size or len(raw) > limit or stamp(os.lstat(target)) != expected:
        raise OperatorError("READ_SNAPSHOT_CHANGED")
    return raw
