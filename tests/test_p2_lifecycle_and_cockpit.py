"""P2 阶段单元测试：文件生命周期、batch_edit(create=True)、驾驶舱安全红线与配置解耦。"""
from __future__ import annotations

from tests.helpers.gateway_test_env import admin_client
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import fs_tools
from config import GatewayConfig, load_local_config
from server import build_app


class GatewayP2Tests(unittest.TestCase):
    def test_move_file_with_unity_meta_and_soft_delete_undo(self) -> None:
        """P2-1：move_file 联动迁移 .meta；delete_file 软删除后 undo_edit 可复活。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            data_dir = proj / "_gw_data"
            (proj / "Player.cs").write_text("class Player {}\n", encoding="utf-8")
            (proj / "Player.cs.meta").write_text("guid: abc123\n", encoding="utf-8")

            mv = fs_tools.move_file(proj, "Player.cs", "Scripts/Hero.cs", sync_unity_meta=True, data_dir=data_dir)
            self.assertTrue(mv["ok"], mv)
            self.assertTrue(mv["meta_moved"])
            self.assertFalse((proj / "Player.cs").exists())
            self.assertFalse((proj / "Player.cs.meta").exists())
            self.assertTrue((proj / "Scripts/Hero.cs").is_file())
            self.assertTrue((proj / "Scripts/Hero.cs.meta").is_file())

            dl = fs_tools.delete_file(proj, "Scripts/Hero.cs", data_dir=data_dir)
            self.assertTrue(dl["ok"], dl)
            self.assertFalse((proj / "Scripts/Hero.cs").exists())

            undone = fs_tools.undo_edit(data_dir, proj)
            self.assertTrue(undone["ok"], undone)
            self.assertEqual((proj / "Scripts/Hero.cs").read_text(encoding="utf-8"), "class Player {}\n")

    def test_batch_edit_create_and_undo_batch(self) -> None:
        """P2-1：batch_edit(create=True) 同批新建+修改原子事务，undo_edit 整批撤回。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            data_dir = proj / "_gw_data"
            (proj / "existing.py").write_text("VAL = 1\n", encoding="utf-8")

            res = fs_tools.batch_edit(
                proj,
                [
                    {"path": "existing.py", "old_text": "VAL = 1", "new_text": "VAL = 2"},
                    {"path": "sub/new_mod.py", "create": True, "content": "X = 42\n"},
                ],
                data_dir=data_dir,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual((proj / "existing.py").read_text(encoding="utf-8"), "VAL = 2\n")
            self.assertEqual((proj / "sub/new_mod.py").read_text(encoding="utf-8"), "X = 42\n")

            undone = fs_tools.undo_edit(data_dir, proj)
            self.assertTrue(undone["ok"], undone)
            self.assertEqual((proj / "existing.py").read_text(encoding="utf-8"), "VAL = 1\n")
            self.assertFalse((proj / "sub/new_mod.py").exists())

    def test_cockpit_live_state_security_redlines(self) -> None:
        """P2-2：/admin/live_state 与 /admin/api/action 强制 Host/Origin/CSRF/Cookie 校验，禁 ACA-Origin:*。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            data_dir = proj / "_gw_data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="secret-pw",
            )
            app = build_app(cfg)
            client = admin_client(app)

            # 1. 缺 X-Gateway-CSRF 被拒
            r_nocsrf = client.get("/admin/live_state")
            self.assertEqual(r_nocsrf.status_code, 403)

            # 2. 伪造 Host (DNS Rebinding) 被拒
            r_badhost = client.get(
                "/admin/live_state",
                headers={"Host": "evil.attacker.com:8787", "X-Gateway-CSRF": "1"},
            )
            self.assertEqual(r_badhost.status_code, 403)

            # 3. 伪造外部 Origin 被拒
            r_bad_origin = client.post(
                "/admin/api/action",
                json={"op": "exec_arm", "minutes": 60},
                headers={"Origin": "https://evil.com", "X-Gateway-CSRF": "1"},
            )
            self.assertEqual(r_bad_origin.status_code, 403)

            # 4. 合法请求成功，且不含 ACA-Origin: * 与敏感凭据
            r_ok = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_ok.status_code, 200)
            self.assertNotIn("access-control-allow-origin", {k.lower() for k in r_ok.headers})
            body = r_ok.json()
            self.assertTrue(body["ok"])
            self.assertFalse(body["exec_armed"])
            self.assertNotIn("secret-pw", json.dumps(body))

            # 5. 合法 POST 切换 Execute 开关（兼容旧 exec_arm 与新 toggle_exec）
            r_arm = client.post(
                "/admin/api/action",
                json={"op": "exec_arm", "minutes": 30},
                headers={"Origin": "http://127.0.0.1:8788", "X-Gateway-CSRF": "1"},
            )
            self.assertEqual(r_arm.status_code, 200)
            self.assertTrue(r_arm.json()["exec_armed"])
            self.assertTrue(cfg.is_exec_armed())

            r_toggle_off = client.post(
                "/admin/api/action",
                json={"op": "toggle_exec"},
                headers={"Origin": "http://127.0.0.1:8788", "X-Gateway-CSRF": "1"},
            )
            self.assertEqual(r_toggle_off.status_code, 200)
            self.assertFalse(r_toggle_off.json()["exec_armed"])
            self.assertFalse(cfg.is_exec_armed())

            # 6. /admin SPA 壳 + /admin/api/action(toggle_exec) 开关与持久化 + /admin/live_state 状态契约
            from config import load_exec_armed

            r_page_off = client.get("/admin")
            self.assertEqual(r_page_off.status_code, 200)
            self.assertIn('id="gw-v2-root"', r_page_off.text)
            self.assertIn("/admin/static/v2/styles/tokens.css", r_page_off.text)
            self.assertIn("/admin/static/v2/styles/base.css", r_page_off.text)
            self.assertIn("/admin/static/v2/main.js", r_page_off.text)

            r_state_off = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_state_off.status_code, 200)
            self.assertFalse(r_state_off.json()["exec_armed"])

            r_api_on = client.post(
                "/admin/api/action",
                json={"op": "toggle_exec"},
                headers={"Origin": "http://127.0.0.1:8788", "X-Gateway-CSRF": "1"},
            )
            self.assertEqual(r_api_on.status_code, 200)
            self.assertTrue(cfg.is_exec_armed())
            self.assertTrue(load_exec_armed(data_dir))

            # 触发一条后台作业，确认 /admin/live_state 反映开启状态且 /admin SPA 壳保留折叠作业面板
            import asyncio
            import sys
            mcp = app.state.mcp
            asyncio.run(
                mcp.call_tool(
                    "run_command",
                    {"command": f'"{sys.executable}" -c "print(1)"'},
                )
            )
            r_state_on = client.get("/admin/live_state", headers={"X-Gateway-CSRF": "1"})
            self.assertEqual(r_state_on.status_code, 200)
            self.assertTrue(r_state_on.json()["exec_armed"])
            self.assertEqual(r_state_on.json()["exec_remaining_s"], 0)

            r_page_on = client.get("/admin")
            self.assertEqual(r_page_on.status_code, 200)
            self.assertIn('id="gw-v2-root"', r_page_on.text)
            self.assertIn("/admin/static/v2/main.js", r_page_on.text)

    def test_load_local_config(self) -> None:
        """P2-3：config.local.json 外置配置解析。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config.local.json").write_text(
                json.dumps({"port": 9999, "allowed_public_origins": ["https://example.com"]}),
                encoding="utf-8",
            )
            loaded = load_local_config(root)
            self.assertEqual(loaded["port"], 9999)
            self.assertEqual(loaded["allowed_public_origins"], ["https://example.com"])


if __name__ == "__main__":
    unittest.main()
