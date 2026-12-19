"""scripts/run_coverage.py 门禁参数与 JS 覆盖率边界单测。"""
from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import export_release_tree as exporter  # noqa: E402
import run_coverage  # noqa: E402


class _FakeResult:
    def __init__(self, *, tests_run: int = 1, ok: bool = True) -> None:
        self.testsRun = tests_run
        self._ok = ok

    def wasSuccessful(self) -> bool:
        return self._ok


class _NoopMonitor:
    def __init__(self, _py_files) -> None:
        self.executed: dict[str, set[int]] = {}

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None


class RunCoverageGateTests(unittest.TestCase):
    def _run_main_stubbed(
        self,
        argv: list[str],
        *,
        py_report: dict,
        js_report: dict,
    ) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        fake_runner = mock.Mock()
        fake_runner.run.return_value = _FakeResult(tests_run=1, ok=True)
        fake_loader = mock.Mock()
        fake_loader.discover.return_value = unittest.TestSuite()
        with mock.patch.object(run_coverage, "discover_prod_py_files", return_value=[]), \
                mock.patch.object(run_coverage, "discover_frontend_js_files", return_value=[]), \
                mock.patch.object(run_coverage, "PyLineMonitor", _NoopMonitor), \
                mock.patch.object(run_coverage.unittest, "TestLoader", return_value=fake_loader), \
                mock.patch.object(run_coverage.unittest, "TextTestRunner", return_value=fake_runner), \
                mock.patch.object(run_coverage, "build_py_report", return_value=py_report), \
                mock.patch.object(run_coverage, "aggregate_js_coverage", return_value=js_report), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = run_coverage.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_this_test_file_is_in_release_export_whitelist(self) -> None:
        rel = "tests/test_run_coverage.py"
        self.assertIsNone(exporter.forbidden_reason(rel))
        self.assertTrue(exporter.is_whitelisted(rel))

    def test_invalid_min_js_coverage_exits_with_code_2(self) -> None:
        for bad in ("-1", "101", "nan", "inf"):
            with self.subTest(min_js_coverage=bad):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
                    run_coverage.main(["--min-js-coverage", bad])
                self.assertEqual(ctx.exception.code, 2)
                self.assertIn("--min-js-coverage must be between 0 and 100", err.getvalue())

    def test_no_v8_data_with_positive_min_js_coverage_returns_1(self) -> None:
        py_ok = {"covered": 90, "executable": 100, "percent": 90.0, "files": []}
        for js_empty in (
            {"covered": 0, "executable": 100, "percent": 0.0, "files": [], "v8_json_files": 0, "matched_script_entries": 0},
            {"covered": 0, "executable": 0, "percent": 0.0, "files": [], "v8_json_files": 0, "matched_script_entries": 0},
        ):
            with self.subTest(executable=js_empty["executable"]):
                rc, _out, err = self._run_main_stubbed(
                    ["--min-py-coverage", "50", "--min-js-coverage", "10"],
                    py_report=py_ok,
                    js_report=js_empty,
                )
                self.assertEqual(rc, 1)
                self.assertIn("no V8 JS coverage data collected", err)

    def test_below_js_threshold_returns_1_and_no_fail_under_returns_0(self) -> None:
        py_ok = {"covered": 90, "executable": 100, "percent": 90.0, "files": []}
        js_low = {
            "covered": 25,
            "executable": 100,
            "percent": 25.0,
            "files": [],
            "v8_json_files": 2,
            "matched_script_entries": 2,
        }
        rc_fail, _out_f, err_f = self._run_main_stubbed(
            ["--min-py-coverage", "50", "--min-js-coverage", "50"],
            py_report=py_ok,
            js_report=js_low,
        )
        self.assertEqual(rc_fail, 1)
        self.assertIn("JS coverage 25/100 below 50.0%", err_f)
        self.assertNotIn("no V8 JS coverage data collected", err_f)

        rc_skip, out_s, _err_s = self._run_main_stubbed(
            ["--min-py-coverage", "50", "--min-js-coverage", "50", "--no-fail-under"],
            py_report=py_ok,
            js_report=js_low,
        )
        self.assertEqual(rc_skip, 0)
        self.assertIn("--no-fail-under", out_s)

    def test_meeting_js_threshold_returns_0(self) -> None:
        py_ok = {"covered": 80, "executable": 100, "percent": 80.0, "files": []}
        js_ok = {
            "covered": 60,
            "executable": 100,
            "percent": 60.0,
            "files": [],
            "v8_json_files": 2,
            "matched_script_entries": 2,
        }
        rc, out, err = self._run_main_stubbed(
            ["--min-py-coverage", "50", "--min-js-coverage", "50"],
            py_report=py_ok,
            js_report=js_ok,
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("[PASS]", out)


if __name__ == "__main__":
    unittest.main()
