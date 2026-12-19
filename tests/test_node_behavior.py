"""Collect the standalone offline Node behaviors in both unittest gate modes.

Keep fixtures, browser sessions and live-service scripts out of tests/test_*.js.
"""
from pathlib import Path
import subprocess
import unittest

from tests.helpers.node_vm_harness import require_node


class TestStandaloneNodeBehavior(unittest.TestCase):
    def test_public_ui_dom(self) -> None:
        suite = Path(__file__).with_name("ui_dom.test.mjs")
        result = subprocess.run(
            [require_node(), "--experimental-vm-modules", "--test", str(suite)],
            cwd=suite.parent.parent, timeout=60,
            capture_output=True, encoding="utf-8", errors="replace",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_offline_scripts(self) -> None:
        node = require_node()
        tests_dir = Path(__file__).resolve().parent
        has_extension = (tests_dir.parent / "extension").is_dir()
        scripts = [
            s for s in sorted(tests_dir.glob("test_*.js"))
            if has_extension or not s.name.endswith("_extension.js")
        ]
        if not scripts and not has_extension:
            # 公开导出树不包含私有 extension/ 目录，跳过仅测浏览器扩展源码的离线 JS 脚本
            self.skipTest("public tree without private extension/ directory")
        self.assertTrue(scripts, "No standalone offline Node tests found")
        for script in scripts:
            with self.subTest(script=script.name):
                result = subprocess.run(
                    [node, str(script)], cwd=tests_dir.parent, timeout=60,
                    capture_output=True, encoding="utf-8", errors="replace",
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
