# === FILE: tests/test_wave_opt_admin_js.py ===
"""Admin v2 前端 ESM 核心契约验证。

旧版单体 JS（common.js / app.js / tasks.js / monitor.js / cli_modal.js）已于 Phase 4 彻底下线，
对应的 v2 ESM 行为测试分别位于：
- tests/ui_dom.test.mjs
- tests/test_admin_v2_phase2_core.py
- tests/test_admin_v2_f1_tasks.py
- tests/test_admin_v2_f2_monitor.py
- tests/test_admin_v2_f4_settings.py
- tests/test_admin_v2_phase4_cutover.py
"""
from __future__ import annotations

import unittest

from tests.helpers.node_vm_harness import ADMIN_STATIC_DIR


class TestWaveOptAdminJs(unittest.TestCase):
    def test_legacy_monolith_absent(self) -> None:
        for legacy_name in ("common.js", "app.js", "tasks.js", "monitor.js", "cli_modal.js"):
            self.assertFalse((ADMIN_STATIC_DIR / legacy_name).exists(), f"旧单体文件不应存在: {legacy_name}")


if __name__ == "__main__":
    unittest.main()
