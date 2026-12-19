"""Offline B0 contract tests. No gateway configuration or live telemetry."""
import contextlib
import importlib.machinery
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import native_build as gate


class NativeBuildTests(unittest.TestCase):
    def test_content_not_mtime_and_recursive_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            names = ("Cargo.lock", "Cargo.toml", "build.rs", "shared_rules.json", "src/lib.rs", "src/nested/x.rs")
            for name in names:
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"abc")
            before = gate.expected_gw_core_src_hash(root)
            self.assertEqual(len(before), 16)
            for name in names:
                p = root / name
                times = (p.stat().st_atime_ns, p.stat().st_mtime_ns)
                p.write_bytes(b"abd")
                os.utime(p, ns=times)
                self.assertNotEqual(gate.expected_gw_core_src_hash(root), before)
                p.write_bytes(b"abc")
            (root / "src/ignored.txt").write_bytes(b"other")
            self.assertEqual(gate.expected_gw_core_src_hash(root), before)

    def test_wrong_metadata_path_missing_symbol_or_failed_probe_rejected(self):
        with tempfile.TemporaryDirectory() as td, patch.object(gate, "ROOT", Path(td)), \
                patch.object(gate, "expected_gw_core_src_hash", return_value="0123456789abcdef"):
            good = {"src_hash": "0123456789abcdef", "py_abi": "cp312", "profile": "release", "protocol_version": 1}
            module = SimpleNamespace(**dict.fromkeys(gate.REQUIRED, lambda: None))
            module.__file__ = str(Path(td) / ".venv" / ("gw_core" + importlib.machinery.EXTENSION_SUFFIXES[0]))
            module.normalize_and_redact_capped = lambda *_: ("rust_native", False)
            module.build_info = lambda: good
            module.build_info.__module__ = "test_stub_core"
            with patch.dict(sys.modules, {"test_stub_core": module}):
                self.assertEqual(gate._validate(module), good)
                for key in good:
                    with patch.dict(good, {key: "wrong"}), self.assertRaisesRegex(RuntimeError, "stale_build"):
                        gate._validate(module)
                with patch.object(module, "scan_tree", None), self.assertRaisesRegex(RuntimeError, "scan_tree"):
                    gate._validate(module)
                with patch.object(module, "normalize_and_redact_capped", lambda *_: (None, True)), self.assertRaises(RuntimeError):
                    gate._validate(module)
                with patch.object(module, "__file__", str(Path(td) / "wrong.pyd")), self.assertRaises(RuntimeError):
                    gate._validate(module)

    def test_emergency_requires_explicit_cli_consent_and_disables_stale_module(self):
        with patch.object(gate, "validate_native_build", side_effect=RuntimeError("stale")), \
                patch.dict(sys.modules, {"gw_core": object()}), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(RuntimeError):
                gate.startup_native_status()
            self.assertEqual(gate.startup_native_status(True), "stale_build")
            self.assertIsNone(sys.modules["gw_core"])

    def test_only_source_mismatch_is_repairable(self):
        for cause, code in [(gate.SourceChanged("old hash"), 42), (RuntimeError("bad ABI"), 1)]:
            failure = RuntimeError("rebuild suggested")
            failure.__cause__ = cause
            with patch.object(gate, "validate_native_build", side_effect=failure), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(gate._probe_source(), code)

    def test_release_does_not_prepare(self):
        with patch.object(gate, "_dev_checkout", return_value=False), patch.object(subprocess, "Popen") as popen:
            gate.prepare_dev_native()
            popen.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows checkout")
    def test_probe_and_install_both_hold_lock_and_only_stale_source_rebuilds(self):
        import msvcrt
        with tempfile.TemporaryDirectory() as td, patch.object(gate, "ROOT", Path(td)), patch.object(
            gate, "_dev_checkout", return_value=True
        ):
            venv = gate.ROOT / ".venv"
            (venv / "Scripts").mkdir(parents=True)
            (venv / "Scripts/maturin.exe").touch()
            (gate.ROOT / "scripts").mkdir()
            (gate.ROOT / "scripts/build_gw_core.ps1").touch()
            path = venv / "gw_core-build.lock"
            def during_lock(*args, **kw):
                # A second click cannot import the DLL while either subprocess owns it.
                with path.open("a+b") as other:
                    other.seek(0)
                    with self.assertRaises(PermissionError):
                        msvcrt.locking(other.fileno(), msvcrt.LK_NBLCK, 1)
                return SimpleNamespace(returncode=next(codes), stdout=b"this attempt only\n")
            for sequence, expected in [([0], 0), ([1], 1), ([42, 0], 0), ([42, 7], 1), ([42], 76)]:
                with self.subTest(sequence=sequence), patch.object(subprocess, "run", side_effect=during_lock) as run:
                    log = venv / "gw_core-build.log"
                    log.write_bytes(b"diagnostics from last build")
                    if sequence == [0]:
                        path.write_bytes(b" 37")  # A previous, manually repaired failed build.
                    codes = iter(sequence)
                    with contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(gate._repair_source(), expected)
                    self.assertEqual(run.call_count, len(sequence))
                    data = log.read_bytes()
                    if sequence in ([0], [42]):
                        self.assertEqual(data, b"diagnostics from last build")
                    else:
                        self.assertTrue(data.startswith(b"this attempt only\n"))
                        self.assertNotIn(b"diagnostics from last build", data)
                        self.assertNotIn(b"\0", data)
                    if sequence == [0]:
                        self.assertFalse(path.read_bytes()[1:])
                    if len(sequence) == 2:
                        self.assertEqual(run.call_args.kwargs["env"]["CARGO_NET_OFFLINE"], "true")
            with path.open("a+b") as owner, patch.object(subprocess, "run") as run:
                owner.seek(0)
                msvcrt.locking(owner.fileno(), msvcrt.LK_NBLCK, 1)
                self.assertEqual(gate._repair_source(), 75)
                run.assert_not_called()

    def test_preparation_waits_briefly_and_does_not_start_or_kill_on_timeout(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".venv").mkdir()
            for rc, error in [(0, None), (75, "preparing"), (2, "preparation failed"),
                              (subprocess.TimeoutExpired("builder", 5), "preparing")]:
                with self.subTest(rc=rc), patch.object(gate, "ROOT", root), patch.object(
                    gate, "_dev_checkout", return_value=True
                ), patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True), patch.object(
                    subprocess, "Popen"
                ) as popen:
                    wait = popen.return_value.wait
                    if isinstance(rc, Exception):
                        wait.side_effect = rc
                    else:
                        wait.return_value = rc
                    if error:
                        with self.assertRaisesRegex(RuntimeError, error):
                            gate.prepare_dev_native()
                    else:
                        gate.prepare_dev_native()
                    self.assertEqual(popen.call_args.args[0], gate._helper("--repair-source"))
                    self.assertEqual(popen.call_args.kwargs["cwd"], root)
                    popen.return_value.kill.assert_not_called()

    def test_skipped_native_operator_cannot_pass_gate(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tests").mkdir()
            driver = root / "native_build.py"
            driver.write_bytes(Path(gate.__file__).read_bytes())
            (root / "tests/test_op.py").write_text(
                'import unittest\nclass Operator(unittest.TestCase):\n'
                '    def test_operator(self): self.skipTest("gw_core unavailable")\n',
                encoding="utf-8",
            )
            proc = subprocess.run([sys.executable, "-I", "-B", str(driver), "--tests"],
                                  cwd=root, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Native test skipped", proc.stderr)
