"""One-shot handoff to the local release script. No timer, credentials or process launches."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from pathlib import Path

from starlette.responses import JSONResponse

from backend_fingerprint import backend_snapshot


def _publisher(event: str, *, claim: bool) -> bool:
    """The publisher and gateway race for ONE semaphore permit, never a check-then-delete."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenSemaphoreW.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR)
    kernel.OpenSemaphoreW.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.OpenSemaphoreW(0x00100000, False, "Local\\GatewayIdleUpdate_" + event)  # SYNCHRONIZE
    if not handle:
        return False
    try:
        # Never reserve during a health read. A publisher that left has no live handle.
        return not claim or kernel.WaitForSingleObject(handle, 0) == 0
    finally:
        kernel.CloseHandle(handle)


class IdleUpdate:
    def __init__(self, marker: Path, boot_fp: str, started_at: str, mcp_busy):
        self.marker, self.boot_fp, self.started_at = marker, boot_fp, started_at
        self.mcp_busy = mcp_busy
        self.ctx = None  # Bound once, while building the existing admin routes.
        self.stopping = False
        self.posts = 0

    def busy(self, *, own_post=False):
        ctx = self.ctx
        if not ctx or self.stopping or self.posts > int(own_post) or self.mcp_busy(cooldown_s=30):
            return True

        def jobs_busy(manager):
            return getattr(manager, "busy_for_update", manager._running_count)()

        if jobs_busy(ctx.job_manager) or any(
                jobs_busy(ch["job_manager"]) for ch in (ctx.extra_channels or {}).values()
                if isinstance(ch, dict) and ch.get("job_manager") is not None):
            return True
        # Detached delivery can outlive the MCP request and its activity cooldown.
        return bool(getattr((ctx.v3_runtime or {}).get("review_events"), "_jobs", None))

    def _candidate(self, *, verify=False):
        try:
            data = json.loads(self.marker.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.keys() != {"idle_shutdown_v1"}:
                return None
            row = data["idle_shutdown_v1"]
            if (not isinstance(row, dict) or row.keys() != {"target_pid", "target_started_at", "py_fingerprint",
                                                            "extension_stamp", "publisher_event", "created_at"}
                    or type(row["target_pid"]) is not int or row["target_pid"] != os.getpid()
                    or row["target_started_at"] != self.started_at
                    or not isinstance(row["created_at"], str) or not row["created_at"]
                    or not re.fullmatch("[0-9a-f]{32}", row["publisher_event"])
                    or not re.fullmatch("[0-9a-f]{16}", row["extension_stamp"])
                    or not re.fullmatch("[0-9a-f]{16}", row["py_fingerprint"])
                    or row["py_fingerprint"] == self.boot_fp):
                return None
            # Full, uncached digest only at the attempted handoff, not on every health poll.
            if verify and backend_snapshot(Path(__file__).resolve().parents[1])["fingerprint"] != row["py_fingerprint"]:
                return None
            if not _publisher(row["publisher_event"], claim=False):
                return None
            row["update_id"] = hashlib.sha256(row["publisher_event"].encode("ascii")).hexdigest()[:16]
            return row
        except (OSError, ValueError, TypeError):
            return None

    async def health(self, uv_server):
        enabled = bool(uv_server is not None and self.boot_fp and os.name == "nt")
        row = (await asyncio.to_thread(self._candidate) if enabled and not self.stopping else None) or {}
        return {"idle_shutdown_v1": enabled, "boot_py_fingerprint": self.boot_fp,
                "update_busy": self.busy(), "update_id": row.get("update_id", ""),
                "update_pending_fp": row.get("py_fingerprint", "")}

    async def shutdown_if_idle(self, request, body):
        def refuse(code, status=409):
            return JSONResponse({"ok": False, "code": code}, status_code=status)

        uv_server = getattr(request.app.state, "uvicorn_server", None)
        if not self.boot_fp or uv_server is None or os.name != "nt":
            return refuse("UPDATE_UNAVAILABLE", 503)
        row = await asyncio.to_thread(self._candidate, verify=True)
        if (not row or body.keys() != {"op", "update_id", "py_fingerprint", "target_pid", "target_started_at"}
                or body["op"] != "shutdown_if_idle" or type(body["target_pid"]) is not int
                or any(body[k] != row[k] for k in ("update_id", "py_fingerprint", "target_pid", "target_started_at"))):
            return refuse("UPDATE_STALE")
        # No await between the final busy check, atomic acceptance and graceful exit.
        # A rejected request installs no deferred action. Only a fresh request can try again.
        if uv_server.should_exit or self.busy(own_post=True):
            return refuse("UPDATE_BUSY")
        if not _publisher(row["publisher_event"], claim=True):
            return refuse("UPDATE_STALE")
        self.stopping = True
        uv_server.should_exit = True
        self.ctx.event_bus.close()
        return JSONResponse({"ok": True, "shutting_down": True})
