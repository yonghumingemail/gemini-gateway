# === FILE: tests/test_job_timeout_config.py ===
"""后台超时上限（7200s）与 /admin 动态配置前后端回归测试。"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from starlette.applications import Starlette
from starlette.testclient import TestClient

import admin
import admin.routes_actions as admin_routes_actions
import config
import verify_runner
from config import (
    DEFAULT_JOB_TIMEOUT_MAX_S,
    GatewayConfig,
    JOB_TIMEOUT_MAX_S,
    JOB_TIMEOUT_MIN_S,
    SESSION_COOKIE_NAME,
    load_job_timeout_max_s,
    normalize_job_timeout_max_s,
    save_job_timeout_max_s,
    session_token,
)
from server import build_app


def _extract_tool_result(res):
    if isinstance(res, tuple) and len(res) == 2 and isinstance(res[1], dict):
        if "result" in res[1] and isinstance(res[1]["result"], dict):
            return res[1]["result"]
        return res[1]
    if isinstance(res, dict):
        return res
    if isinstance(res, list) and res:
        txt = getattr(res[0], "text", None)
        if txt:
            return json.loads(txt)
    raise AssertionError(f"unexpected tool result: {res!r}")


def _py_script_cmd(script_name: str) -> str:
    return f"{sys.executable} {script_name}"


class TestJobTimeoutConfig(unittest.TestCase):
    def test_normalize_and_settings_persistence(self) -> None:
        self.assertEqual(JOB_TIMEOUT_MIN_S, 0)
        self.assertEqual(JOB_TIMEOUT_MAX_S, 86400)
        self.assertEqual(DEFAULT_JOB_TIMEOUT_MAX_S, 0)

        for valid, expected in [(0, 0), ("0", 0), (60, 60), (1800, 1800), (7200, 7200), (" 2400 ", 2400)]:
            self.assertEqual(normalize_job_timeout_max_s(valid), expected)

        for invalid in [-1, -10, 86401, True, False, 3.14, "abc", "", "12.5", None]:
            with self.assertRaises(ValueError, msg=f"应拒绝非法值: {invalid!r}"):
                normalize_job_timeout_max_s(invalid)

        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            self.assertEqual(load_job_timeout_max_s(data_dir), 0)
            self.assertEqual(save_job_timeout_max_s(data_dir, 3600), 3600)
            self.assertEqual(load_job_timeout_max_s(data_dir), 3600)
            raw = json.loads((data_dir / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(raw["job_timeout_max_s"], 3600)

            # 损坏或越界值应安全回退默认 0（无硬上限）
            (data_dir / "settings.json").write_text('{"job_timeout_max_s": 999999}', encoding="utf-8")
            self.assertEqual(load_job_timeout_max_s(data_dir), 0)
            (data_dir / "settings.json").write_text("{bad json", encoding="utf-8")
            self.assertEqual(load_job_timeout_max_s(data_dir), 0)

    def test_run_command_dynamic_timeout_and_verify_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            (proj / "ok.py").write_text("print('ok')\n", encoding="utf-8")
            data_dir = base / "data"
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="pw",
            )
            cfg.arm_exec()
            mcp = build_app(cfg).state.mcp

            # 默认无硬时间上限（0 = 不截断）
            res1 = _extract_tool_result(
                asyncio.run(mcp.call_tool("run_command", {"command": _py_script_cmd("ok.py")}))
            )
            self.assertTrue(res1["ok"])
            self.assertEqual(res1["exit_code"], 0)
            self.assertFalse(res1["timeout_capped"])
            self.assertEqual(res1["effective_timeout_s"], 0)

            # 向后兼容：若显式设置了正数上限 1800s，仍可即时生效并截断
            cfg.set_job_timeout_max_s(1800)
            res2 = _extract_tool_result(
                asyncio.run(mcp.call_tool("run_command", {"command": _py_script_cmd("ok.py"), "timeout_s": 5000}))
            )
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["exit_code"], 0)
            self.assertTrue(res2["timeout_capped"])
            self.assertEqual(res2["effective_timeout_s"], 1800)
            self.assertEqual(res2["requested_timeout_s"], 5000)

            # 切回 0（无硬上限），verify_runner 默认也传 0
            cfg.set_job_timeout_max_s(0)
            captured: dict = {}

            class _FakeJM:
                def start_job(self, **kwargs):
                    captured.update(kwargs)
                    return None, {"ok": False, "error": "stubbed"}

            verify_runner.add_project_profile(data_dir, proj, "t", _py_script_cmd("ok.py"))
            asyncio.run(
                verify_runner.run_verify_with_jobs(
                    _FakeJM(),
                    data_dir,
                    proj,
                    "t",
                    job_max_s=0,
                )
            )
            self.assertEqual(captured["job_max_s"], 0)

    def test_admin_api_read_update_validation_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            proj_dir = td_path / "proj"
            data_dir.mkdir(parents=True, exist_ok=True)
            proj_dir.mkdir(parents=True, exist_ok=True)

            gw_cfg = GatewayConfig(
                project_root=proj_dir,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://example.ts.net",
                login_password="secret-pw",
            )
            routes = admin.build_admin_routes(gw_cfg, data_dir / "projects.json")
            csrf = {"X-Gateway-CSRF": "1"}
            post_headers = {"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"}

            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                # HTML 返回 V2 SPA 壳并挂载监控面板样式与入口脚本
                r_page = client.get("/admin")
                self.assertEqual(r_page.status_code, 200)
                self.assertIn('id="gw-v2-root"', r_page.text)
                self.assertIn("/admin/static/v2/main.js", r_page.text)
                self.assertIn("/admin/static/v2/features/monitor/styles.css", r_page.text)

                # /admin/live_state 缺 CSRF 拒绝；带 CSRF 返回无硬上限与自动熔断默认状态
                self.assertEqual(client.get("/admin/live_state").status_code, 403)
                r_ls0 = client.get("/admin/live_state", headers=csrf)
                self.assertEqual(r_ls0.status_code, 200)
                self.assertEqual(r_ls0.json()["job_timeout_max_s"], 0)
                self.assertEqual(r_ls0.json()["job_timeout_min_s"], 0)
                self.assertFalse(r_ls0.json()["auto_kill_anomalies"])

                # 冗余 /admin/api/job_timeout 路由已移除
                self.assertEqual(client.get("/admin/api/job_timeout", headers=csrf).status_code, 404)

                # POST /admin/api/action (op=set_job_timeout) 缺 Origin 或缺 CSRF 拒绝
                self.assertEqual(
                    client.post(
                        "/admin/api/action",
                        headers=csrf,
                        json={"op": "set_job_timeout", "timeout_s": 3600},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.post(
                        "/admin/api/action",
                        headers={"Origin": "http://127.0.0.1:8787"},
                        json={"op": "set_job_timeout", "timeout_s": 3600},
                    ).status_code,
                    403,
                )

                # 越界/非法值均返回 400 且内存值不变
                for bad in [-1, 86401, True, "abc", None]:
                    r_bad = client.post(
                        "/admin/api/action",
                        headers=post_headers,
                        json={"op": "set_job_timeout", "timeout_s": bad},
                    )
                    self.assertEqual(r_bad.status_code, 400, f"应拒绝 {bad!r}")
                    self.assertFalse(r_bad.json()["ok"])
                self.assertEqual(gw_cfg.job_timeout_max_s, 0)

                # 写盘抛 OSError 时必须返回 500 且内存值保持不变
                with mock.patch.object(admin_routes_actions, "save_job_timeout_max_s", side_effect=OSError("disk full")):
                    r_err = client.post(
                        "/admin/api/action",
                        headers=post_headers,
                        json={"op": "set_job_timeout", "timeout_s": 3600},
                    )
                    self.assertEqual(r_err.status_code, 500)
                    self.assertFalse(r_err.json()["ok"])
                self.assertEqual(gw_cfg.job_timeout_max_s, 0)
                self.assertEqual(load_job_timeout_max_s(data_dir), 0)

                # 合法更新 via POST /admin/api/action (op=set_job_timeout) 向后兼容
                r_act = client.post(
                    "/admin/api/action",
                    headers=post_headers,
                    json={"op": "set_job_timeout", "timeout_s": 1800},
                )
                self.assertEqual(r_act.status_code, 200)
                act_data = r_act.json()
                self.assertTrue(act_data["ok"])
                self.assertEqual(act_data["job_timeout_max_s"], 1800)
                self.assertEqual(gw_cfg.job_timeout_max_s, 1800)

                # /admin/live_state 同步反映最新值
                r_ls = client.get("/admin/live_state", headers=csrf)
                self.assertEqual(r_ls.status_code, 200)
                self.assertEqual(r_ls.json()["job_timeout_max_s"], 1800)

if __name__ == "__main__":
    unittest.main()
