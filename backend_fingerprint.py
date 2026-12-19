"""Single source of backend change detection for server.py and check.ps1."""
from __future__ import annotations

import hashlib
import json
import stat
import sys
from functools import lru_cache
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_NON_SERVER_SCRIPTS = {"verify_all.py", "autostart_launcher.py"}
_Signature = tuple[tuple[str, int, int], ...]


def _digest(base: Path, sources: _Signature) -> str:
    """Keep the existing restart_pending.json digest format."""
    digest = hashlib.sha256()
    for rel, _, _ in sources:
        content_hash = hashlib.sha256((base / rel).read_bytes()).hexdigest()
        digest.update(f"{rel}:{content_hash};".encode("utf-8"))
    return digest.hexdigest()[:16]


# Avoid rereading unchanged sources on /health and /admin probes.
_cached_digest = lru_cache(maxsize=1)(_digest)


def backend_snapshot(root: Path | None = None) -> dict[str, str]:
    """Return the fingerprint and newest path from the same source list."""
    base = root if root is not None else _ROOT
    sources = []
    for package in ("", "admin", "v3_state", "v3_index"):
        try:
            paths = list((base / package).iterdir())
        except FileNotFoundError:
            if not package:
                raise
            continue
        for path in paths:
            if path.suffix.lower() != ".py" or not path.stem.isidentifier():
                continue
            if not package and path.name in _NON_SERVER_SCRIPTS:
                continue
            info = path.stat()
            if stat.S_ISREG(info.st_mode):
                sources.append((path.relative_to(base).as_posix(), info.st_mtime_ns, info.st_size))
    if not sources:
        raise FileNotFoundError("No backend Python sources found")
    sources.sort(key=lambda row: row[0].lower())
    compute = _cached_digest if root is None else _digest
    return {
        "latest_rel": max(sources, key=lambda row: row[1])[0],
        "fingerprint": compute(base, tuple(sources)),
    }


if __name__ == "__main__":
    print(json.dumps(backend_snapshot(Path(sys.argv[1]) if sys.argv[1:] else None)))
