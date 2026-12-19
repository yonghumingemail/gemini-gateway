"""公开源码树单源测试入口（CI 与 CONTRIBUTING 共用）。

按公开树实际发现全部 tests/test_*.py，仅排除明确依赖私有资产（extension/、
native-host/、私有同步脚本等）的测试模块或混合模块中的个别用例，绝不整文件跳过混合测试。
"""
from __future__ import annotations

import argparse
import fnmatch
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

try:
    from .export_release_tree import PRIVATE_ONLY_MODULES
except ImportError:  # Invoked as python scripts/run_public_tests.py.
    from export_release_tree import PRIVATE_ONLY_MODULES

# 混合测试模块中仅个别方法依赖私有资产，只剔除这些具体用例，保留同文件内的公开回归用例
PRIVATE_ONLY_TESTS: dict[str, str] = {
    "test_installer_and_lifecycle.Lifecycle.test_native_host_migrates_only_matching_manifest_before_registration":
        "Tests the private Native Host manifest migration, which is not exported",
    "test_architecture_guards.TestArchitectureGuards.test_private_check_ps1_covers_all_powershell_scripts":
        "Tests private development entrypoints, which are not exported",
    "test_entrypoints_and_autostart.TestOperationalScriptContracts.test_check_ps1_guards_mcp_busy_and_uses_shared_backend_fingerprint":
        "Tests private development entrypoints, which are not exported",
    "test_entrypoints_and_autostart.TestOperationalScriptContracts.test_switch_ps1_dedups_listener_pids_without_reserved_pid_var":
        "Tests private development entrypoints, which are not exported",
    "test_entrypoints_and_autostart.TestOperationalScriptContracts.test_private_check_ps1_wave1_wave2_contracts":
        "Tests private development entrypoints, which are not exported",
    "test_entrypoints_and_autostart.TestOperationalScriptContracts.test_private_switch_ps1_bom_and_m13_contracts":
        "Tests private development entrypoints, which are not exported",
    "test_installer_and_lifecycle.Lifecycle.test_private_check_ps1_windows_powershell_parse":
        "Tests private development entrypoints, which are not exported",
    "test_wave_opt_w0_w1.TestW01CheckPs1SyntaxAndFreshnessLogic.test_private_ps_scripts_parse_cleanly_in_powershell":
        "Tests private development entrypoints (check.ps1/switch.ps1), which are not exported",
    "test_wave_opt_w0_w1.TestW01CheckPs1SyntaxAndFreshnessLogic.test_gw_core_freshness_block_in_isolated_temp_dir":
        "Tests private check.ps1 freshness block, which is not exported",
    "test_deferred_auto_restart.TestDeferredAutoRestart.test_background_js_auto_restart_state_machine":
        "依赖 extension/background.js",
    "test_deferred_auto_restart.TestDeferredAutoRestart.test_background_js_auto_restart_cancelled_fp_persists_in_session_storage":
        "依赖 extension/background.js",
    "test_full_audit_track_a.FullAuditTrackATests.test_background_js_hot_rollback_400_fallback":
        "依赖 extension/background.js",
    "test_phase3_cockpit_single_port.Phase3CockpitSinglePortTests.test_04_extension_single_port_cockpit_and_channel_slicing":
        "依赖 extension/ 单端口前端资源",
    "test_wave2a_lanes_metrics.TestWave2ALanesAndMetrics.test_analyze_tool_calls_reads_from_state_db_and_keeps_jsonl_fallback":
        "依赖私有诊断脚本 scripts/analyze_tool_calls.py",
    "test_wave2a_statedb.TestWave2AStateDB.test_09b_analyze_tool_calls_load_records_from_state_db":
        "依赖私有诊断脚本 scripts/analyze_tool_calls.py",
    "test_stage1_diagnostics.WindowTests.test_full_day_separates_gate_proof_lag_and_ingress_evidence":
        "依赖私有诊断脚本 scripts/stage1_report.py",
}


def _normalize_test_id(test_id: str) -> str:
    return test_id[6:] if test_id.startswith("tests.") else test_id


def _iter_cases(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _iter_cases(item)
        else:
            yield item


def discover_public_suite(
    repo_root: Path = ROOT,
    *,
    pattern: str = "test*.py",
) -> tuple[unittest.TestSuite, list[str], list[str]]:
    """发现公开树应运行的全部 unittest 用例，返回 (suite, included_ids, excluded_ids)。"""
    tests_dir = repo_root / "tests"
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    loader = unittest.TestLoader()
    filtered = unittest.TestSuite()
    included: list[str] = []
    excluded: list[str] = []

    for path in sorted(tests_dir.glob("*.py")):
        if not fnmatch.fnmatch(path.name, pattern):
            continue
        stem = path.stem
        if stem in PRIVATE_ONLY_MODULES:
            excluded.append(f"{stem} ({PRIVATE_ONLY_MODULES[stem]})")
            continue
        mod_suite = loader.loadTestsFromName(f"tests.{stem}")
        for case in _iter_cases(mod_suite):
            norm_id = _normalize_test_id(case.id())
            if norm_id in PRIVATE_ONLY_TESTS:
                excluded.append(f"{norm_id} ({PRIVATE_ONLY_TESTS[norm_id]})")
                continue
            filtered.addTest(case)
            included.append(norm_id)
    return filtered, included, excluded


class _PublicGateResult(unittest.TextTestResult):
    """防止 gw_core 原生核心测试在公开 CI 中被静默跳过。"""

    def addSkip(self, test, reason):
        label = f"{test.id()} {reason}".lower()
        if "gw_core" in label:
            try:
                raise AssertionError(f"gw_core test unexpectedly skipped: {reason}")
            except AssertionError:
                self.addFailure(test, sys.exc_info())
        else:
            super().addSkip(test, reason)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Discover and run the single-source public regression test suite.",
    )
    parser.add_argument("--pattern", default="test*.py", help="Test filename glob pattern (default: test*.py)")
    parser.add_argument("--list", action="store_true", help="Print discovered public tests and exclusions without running")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output (verbosity=2)")
    parser.add_argument("-f", "--failfast", action="store_true", help="Stop on first failure or error")
    args = parser.parse_args(argv)

    suite, included, excluded = discover_public_suite(ROOT, pattern=args.pattern)
    if args.list:
        print(f"Public tests discovered: {len(included)} | Excluded private-asset items: {len(excluded)}")
        for item in excluded:
            print(f"  [EXCLUDED] {item}")
        if args.verbose:
            for tid in included:
                print(f"  [PUBLIC]   {tid}")
        return 0 if included else 1

    if not included:
        print("[FAIL] No public unit tests discovered.", file=sys.stderr)
        return 1

    print(f"[INFO] Running {len(included)} public tests (excluded {len(excluded)} private-asset items).")
    runner = unittest.TextTestRunner(
        verbosity=2 if args.verbose else 1,
        failfast=args.failfast,
        resultclass=_PublicGateResult,
    )
    result = runner.run(suite)
    return 0 if result.wasSuccessful() and result.testsRun > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
