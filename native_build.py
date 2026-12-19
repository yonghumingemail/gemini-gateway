"""Build fingerprint and release gate. Importable without gateway dependencies."""
from __future__ import annotations

import hashlib
import importlib
import importlib.machinery
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REQUIRED = (
    "is_reparse_point_v2", "read_file_fast", "trigram_search_v2",
    "build_info", "scan_tree", "extract_symbols", "git_status_fast",
    "git_recent_log_fast", "git_anchor_fingerprint", "worktree_dirs_mtime_sig",
    "search_files_native", "trigram_update", "trigram_evict",
    "trigram_stats", "redact_secrets", "redact_source_secrets",
    "normalize_and_redact_capped", "is_cloud_placeholder",
)


def expected_gw_core_src_hash(crate: Path | None = None) -> str:
    """Match build.rs: path UTF-8 + NUL + unsigned 64-bit BE size + unmodified bytes."""
    crate = crate or ROOT / "gw_core"
    names = ["Cargo.lock", "Cargo.toml", "build.rs", "shared_rules.json"]
    for path in (crate / "src").rglob("*.rs"):
        if path.suffix == ".rs":
            names.append(path.relative_to(crate).as_posix())
    if "src/lib.rs" not in names:
        raise RuntimeError("Missing gw_core/src/lib.rs")
    digest = hashlib.sha256()
    for name in sorted(names):
        path = crate / name
        if path.is_symlink() or not path.resolve().is_relative_to(crate.resolve()):
            raise RuntimeError(f"Invalid build input: {name}")
        data = path.read_bytes()
        digest.update(name.encode("utf-8") + b"\0" + len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()[:16]


class SourceChanged(RuntimeError):
    """The installed extension has the correct ABI/protocol but older sources."""


def _validate(core) -> dict:
    venv = (ROOT / ".venv").resolve()
    if not getattr(core, "__file__", None) or not Path(core.__file__).resolve().is_relative_to(venv):
        raise RuntimeError("gw_core must be installed in this project's .venv")
    if not callable(getattr(core, "build_info", None)):
        raise RuntimeError("Missing gw_core symbols: build_info")
    # Maturin re-exports the native functions from a Python package.
    binary = sys.modules.get(core.build_info.__module__)
    origin = Path(getattr(binary, "__file__", "") or "").resolve()
    if not origin.is_relative_to(venv) or not str(origin).endswith(tuple(importlib.machinery.EXTENSION_SUFFIXES)):
        raise RuntimeError("gw_core native extension not loaded from project .venv")
    info = core.build_info()
    required = {"src_hash": expected_gw_core_src_hash(), "py_abi": "cp312",
                "profile": "release", "protocol_version": 1}
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        raise RuntimeError("gw_core requires CPython 3.12")
    if not isinstance(info, dict) or any(info.get(k) != v for k, v in required.items()):
        reason = f"gw_core stale_build: expected {required}, got {info!r}"
        if isinstance(info, dict) and isinstance(info.get("src_hash"), str) and all(
            info.get(k) == v for k, v in required.items() if k != "src_hash"
        ):
            raise SourceChanged(reason)
        raise RuntimeError(reason)
    missing = [s for s in REQUIRED if not callable(getattr(core, s, None))]
    if missing:
        raise RuntimeError("Missing gw_core symbols: " + ", ".join(missing))
    if core.normalize_and_redact_capped("rust_native", 64) != ("rust_native", False):
        raise RuntimeError("gw_core native operator probe failed")
    return info


def validate_native_build() -> dict:
    try:
        return _validate(importlib.import_module("gw_core"))
    except Exception as exc:
        raise RuntimeError(f"{exc}; rebuild with scripts/build_gw_core.ps1") from exc


def startup_native_status(allow_pure_python: bool = False) -> str:
    try:
        validate_native_build()
        return "rust_native"
    except RuntimeError as exc:
        if not allow_pure_python:
            raise
        # Only called before gateway imports: stale modules must not serve requests.
        sys.modules["gw_core"] = None
        print(f"WARNING: stale_build; pure Python emergency mode: {exc}", file=sys.stderr)
        return "stale_build"


# Distinct exit code from ordinary validation failures: only this case may rebuild.
_SOURCE_CHANGED = 42


def _dev_checkout() -> bool:
    return (os.name == "nt" and (ROOT / ".git").exists()
            and Path(sys.prefix).resolve() == (ROOT / ".venv").resolve())


def _probe_source() -> int:
    try:
        validate_native_build()
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return _SOURCE_CHANGED if isinstance(exc.__cause__, SourceChanged) else 1
    return 0


def _helper(action):
    # Never import the stale .pyd in the parent. Windows locks mapped extensions.
    return [sys.executable, "-I", "-B", str(ROOT / "native_build.py"), action]


def _repair_source() -> int:
    """Serialize probe and install; this helper never starts or stops the gateway."""
    if not _dev_checkout():
        raise RuntimeError("gw_core auto-build requires a Windows Git checkout and its own .venv")
    import errno
    import msvcrt
    venv = ROOT / ".venv"
    with (venv / "gw_core-build.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno != errno.EACCES:
                raise
            return 75  # Another start owns the probe/install. Never import a competing DLL.
        probe = subprocess.run(_helper("--probe-source"), cwd=ROOT, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
        lock.seek(1)
        previous = lock.read(24)
        if probe.returncode == 0:
            if previous:  # A manual repair succeeded; discard its old failure marker.
                lock.seek(1)
                lock.truncate()
            return 0  # Leave the last build log intact on ordinary starts.
        if probe.returncode == _SOURCE_CHANGED and previous:
            # A detached build may have failed after the original click returned.
            # Surface its result before retrying instead of repeatedly saying "building".
            lock.seek(1)
            lock.truncate()
            return 76  # Parent reports the preserved build failure, without retrying.
        # One file handle from truncate through the build: on Windows a different
        # inherited handle could otherwise keep the old offset and create a hole.
        with (venv / "gw_core-build.log").open("wb", buffering=0) as output:
            output.write(probe.stdout)
            if probe.returncode != _SOURCE_CHANGED:
                return probe.returncode
            powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            script = ROOT / "scripts/build_gw_core.ps1"
            if not script.is_file() or not (venv / "Scripts/maturin.exe").is_file():
                output.write(b"Missing development build tools; see CONTRIBUTING.md or reinstall the release.\n")
                return 1
            try:
                rc = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-File", str(script)],
                                    cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, env={**os.environ,
                                    "CARGO_NET_OFFLINE": "true", "UV_OFFLINE": "1", "UV_NO_CACHE": "1"}).returncode
            except OSError as exc:
                output.write(f"gw_core could not start build: {exc}\n".encode("utf-8"))
                return 1
            if rc:
                # Byte zero belongs to the Windows lock. Reserve it before appending the result.
                lock.seek(0, os.SEEK_END)
                if not lock.tell():
                    lock.write(b" ")
                lock.write(str(rc).encode("ascii"))
                output.write(f"gw_core build script failed (exit {rc})\n".encode("ascii"))
                return 1
            return 0


def prepare_dev_native() -> None:
    if not _dev_checkout():
        return  # Installed releases keep their strict startup gate; no compiler.
    log = ROOT / ".venv/gw_core-build.log"
    process = subprocess.Popen(_helper("--repair-source"), cwd=ROOT, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               creationflags=subprocess.CREATE_NO_WINDOW)
    # Keep the original Host/UI readiness deadline. A long build finishes separately;
    # it prepares only the binary, never starts a service after the user has stopped waiting.
    try:
        rc = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        rc = 75
    if rc == 75:
        raise RuntimeError(f"gw_core preparing; click Start again after completion. Build log: {log}")
    if rc:
        if rc == 78 or not log.exists():
            raise RuntimeError(f"gw_core preparation failed: could not access project .venv or builder. See {log}")
        with log.open("rb") as stream:
            stream.seek(max(0, log.stat().st_size - 2048))
            lines = stream.read().decode("utf-8", "replace").splitlines()
        detail = lines[-1] if lines else "no diagnostic output"
        when = "previous build failed" if rc == 76 else "preparation failed"
        raise RuntimeError(f"gw_core {when}: {detail}. See {log}")
    # main_v3 runs the full startup gate again in this fresh, unmapped process.


def _test_gate() -> None:
    """Both unittest and coverage use TextTestRunner. Never hide a native skip."""
    import runpy
    import unittest

    class NativeResult(unittest.TextTestResult):
        def addSkip(self, test, reason):
            label = f"{test.id()} {reason}".lower()
            if any(s in label for s in ("gw_core", "rust", "native", "axum")):
                try:
                    raise AssertionError(f"Native test skipped: {reason}")
                except AssertionError:
                    self.addFailure(test, sys.exc_info())
            else:
                super().addSkip(test, reason)

    unittest.TextTestRunner.resultclass = NativeResult
    if sys.argv[1] == "--coverage":
        sys.argv[0:2] = [str(ROOT / "scripts" / "run_coverage.py")]
        runpy.run_path(sys.argv[0], run_name="__main__")
    else:
        suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        print("rust_native", validate_native_build())
    elif sys.argv[1:] == ["--probe-source"]:
        raise SystemExit(_probe_source())
    elif sys.argv[1:] == ["--repair-source"]:
        try:
            raise SystemExit(_repair_source())
        except OSError:
            raise SystemExit(78)  # Could not open/lock/write preparation files.
    elif sys.argv[1:2] in (["--tests"], ["--coverage"]):
        _test_gate()
    else:
        raise SystemExit("Use --check, --tests or --coverage")
