# === FILE: tests/test_wave4_admin_spa.py ===
"""Wave 4-2：/admin 轻量前后端分离 SPA 壳与静态资源 ETag 缓存回归测试。"""
from __future__ import annotations

from tests.helpers.gateway_test_env import admin_client
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.applications import Starlette
from starlette.testclient import TestClient

import admin
from agent_dispatch import AgentDispatcher
from agent_monitor import AgentStreamMonitor, build_error_summary
from config import GatewayConfig, SESSION_COOKIE_NAME, session_token
from gateway_host import build_v3_host_app
from server import build_app
from tests.helpers.node_vm_harness import load_admin_api_contracts


class TestWave4AdminSpa(unittest.TestCase):
    def _make_cfg(self, root: Path, name: str = "main", pw: str = "secret-pw") -> GatewayConfig:
        proj = root / name
        proj.mkdir(parents=True, exist_ok=True)
        return GatewayConfig(
            port=8787,
            public_base_url="https://example.ts.net",
            project_root=proj,
            data_dir=root / f"data_{name}",
            login_password=pw,
        )

    def test_admin_spa_shell_avoids_sync_io_and_loads_static_assets(self) -> None:
        """GET /admin 返回轻量 SPA 壳，不触发 list_backups / load_projects，引用静态资源。"""
        with tempfile.TemporaryDirectory() as td:
            cfg = self._make_cfg(Path(td))
            app = build_app(cfg)
            with (
                patch("admin.list_backups", side_effect=AssertionError("GET /admin 不应同步扫描 list_backups")),
                patch("admin.load_projects", side_effect=AssertionError("GET /admin 不应同步读取 load_projects")),
                admin_client(app) as client,
            ):
                resp = client.get("/admin")
                self.assertEqual(resp.status_code, 200)
                self.assertIn('id="gw-v2-root"', resp.text)
                self.assertIn('href="/admin/static/v2/styles/tokens.css"', resp.text)
                self.assertIn('src="/admin/static/v2/main.js"', resp.text)
                self.assertIn('type="module"', resp.text)
                self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
                self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")

    def test_admin_static_etag_304_and_path_traversal_blocked(self) -> None:
        """GET /admin/static/v2/main.js|core/dom.js|styles/tokens.css 返回正确 Content-Type/ETag/304，非法路径返回 404。"""
        with tempfile.TemporaryDirectory() as td:
            cfg = self._make_cfg(Path(td))
            app = build_app(cfg)
            with admin_client(app) as client:
                for fname, expected_ct in (
                    ("v2/core/dom.js", "text/javascript"),
                    ("v2/main.js", "text/javascript"),
                    ("v2/styles/tokens.css", "text/css"),
                ):
                    r1 = client.get(f"/admin/static/{fname}")
                    self.assertEqual(r1.status_code, 200, fname)
                    self.assertIn(expected_ct, r1.headers.get("content-type", ""))
                    etag = r1.headers.get("etag")
                    self.assertTrue(etag, f"{fname} 必须返回 ETag")
                    self.assertEqual(
                        r1.headers.get("cache-control"),
                        "no-cache",
                    )
                    self.assertEqual(r1.headers.get("x-content-type-options"), "nosniff")
                    self.assertEqual(r1.headers.get("x-frame-options"), "DENY")

                    # 命中 If-None-Match 返回 304 Not Modified
                    r2 = client.get(
                        f"/admin/static/{fname}",
                        headers={"If-None-Match": etag},
                    )
                    self.assertEqual(r2.status_code, 304, fname)
                    self.assertEqual(r2.content, b"")
                    self.assertEqual(r2.headers.get("etag"), etag)

                # 非法路径与目录穿越必须返回 400/403/404 拒绝
                for bad_path in (
                    "/admin/static/../admin.py",
                    "/admin/static/%2e%2e/admin.py",
                    "/admin/static/admin.py",
                    "/admin/static/sub/app.js",
                    "/admin/static/nonexistent.js",
                ):
                    r_bad = client.get(bad_path)
                    self.assertIn(r_bad.status_code, (400, 403, 404), bad_path)

            # 非回环客户端访问静态资源仍被 403 拒绝（新建 app 实例避免重复启动 lifespan）
            remote_app = build_app(cfg)
            with admin_client(remote_app, remote=True) as remote_client:
                self.assertEqual(remote_client.get("/admin/static/v2/main.js").status_code, 403)

    def test_admin_spa_channel_context_and_invalid_channel_400(self) -> None:
        """GET /admin?channel=chatgpt 返回 v2 入口，非法 channel 返回 400。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_a = self._make_cfg(root, "proj_a")
            cfg_b = self._make_cfg(root, "proj_b")
            projects_file = root / "projects.json"
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            admin_origin = f"http://127.0.0.1:{cfg_a.admin_port}"
            with TestClient(host_app), TestClient(
                host_app.state.admin_app,
                base_url=admin_origin,
                client=("127.0.0.1", 50000),
            ) as client:
                login = client.post(
                    "/login", data={"password": cfg_a.login_password},
                    headers={"Origin": admin_origin, "Sec-Fetch-Site": "same-origin"},
                    follow_redirects=False,
                )
                self.assertEqual(login.status_code, 303)
                self.assertIn("gw_admin_session", login.cookies)
                self.assertNotIn(cfg_a.session_cookie, login.cookies)
                r_b = client.get("/admin?channel=chatgpt")
                self.assertEqual(r_b.status_code, 200)
                self.assertIn('id="gw-v2-root"', r_b.text)
                self.assertIn('/admin/static/v2/main.js', r_b.text)

                r_bad = client.get("/admin?channel=nonexistent")
                self.assertEqual(r_bad.status_code, 400)

    def test_admin_api_contracts_match_fixture(self) -> None:
        """单源协议契约校验：真实 Starlette /admin 接口返回键与 admin_api_contracts.json 保持一致。"""
        contracts = load_admin_api_contracts()
        endpoints = contracts["endpoints"]
        events = contracts["events"]

        class _ContractDummyDispatcher:
            def read_task_log(self, task_id: str, *, max_bytes: int = 0, channel: str = "gemini"):
                return {
                    "ok": True,
                    "task_id": task_id,
                    "state": "completed",
                    "truncated": False,
                    "log": f"INFO ok ({max_bytes})\n",
                    "prompt": "# Demo prompt\n",
                    "prompt_chars": 14,
                    "prompt_truncated": False,
                }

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
                allow_write=True,
                exec_armed=False,
                enable_dispatch=True,
                agent_presets={
                    "aider": {
                        "exe": "aider.cmd",
                        "args": ["-p", "-"],
                        "prompt_mode": "stdin",
                        "timeout_s": 900,
                        "default_model": "demo-model-pro",
                    }
                },
            )
            routes = admin.build_admin_routes(
                gw_cfg,
                data_dir / "projects.json",
                agent_dispatcher=_ContractDummyDispatcher(),
            )
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                # 1. /admin/live_state
                r_ls = client.get("/admin/live_state", headers=csrf)
                self.assertEqual(r_ls.status_code, 200)
                ls_data = r_ls.json()
                ls_spec = endpoints["/admin/live_state"]
                self.assertTrue(
                    set(ls_spec["required_keys"]).issubset(ls_data.keys()),
                    f"/admin/live_state 缺少契约字段: {sorted(set(ls_spec['required_keys']) - set(ls_data.keys()))}",
                )
                self.assertTrue(
                    set(ls_spec["runtime_required_keys"]).issubset(ls_data["runtime"].keys()),
                    f"/admin/live_state.runtime 缺少字段: {sorted(set(ls_spec['runtime_required_keys']) - set(ls_data['runtime'].keys()))}",
                )
                self.assertTrue(
                    set(ls_spec["required_keys"]).issubset(ls_spec["sample"].keys()),
                    "fixture /admin/live_state sample 与 required_keys 不一致",
                )

                # 2. /admin/api/cli_presets/discover
                r_disc = client.get("/admin/api/cli_presets/discover", headers=csrf)
                self.assertEqual(r_disc.status_code, 200)
                disc_data = r_disc.json()
                disc_spec = endpoints["/admin/api/cli_presets/discover"]
                self.assertTrue(
                    set(disc_spec["required_keys"]).issubset(disc_data.keys()),
                    f"/admin/api/cli_presets/discover 缺少契约字段: {sorted(set(disc_spec['required_keys']) - set(disc_data.keys()))}",
                )
                if disc_data.get("discovered"):
                    self.assertTrue(
                        set(disc_spec["discovered_item_required_keys"]).issubset(disc_data["discovered"][0].keys()),
                        "discovered 项缺少契约字段",
                    )

                # 3. /admin/api/cli_presets/models
                with patch(
                    "cli_presets.probe_preset_models",
                    return_value=dict(endpoints["/admin/api/cli_presets/models"]["sample"]),
                ):
                    r_mod = client.get("/admin/api/cli_presets/models?name=aider", headers=csrf)
                self.assertEqual(r_mod.status_code, 200)
                mod_data = r_mod.json()
                mod_spec = endpoints["/admin/api/cli_presets/models"]
                self.assertTrue(
                    set(mod_spec["required_keys"]).issubset(mod_data.keys()),
                    f"/admin/api/cli_presets/models 缺少契约字段: {sorted(set(mod_spec['required_keys']) - set(mod_data.keys()))}",
                )
                self.assertTrue(
                    set(mod_spec["model_item_required_keys"]).issubset(mod_data["models"][0].keys()),
                    "models 项缺少契约字段",
                )

                # 4. /admin/api/tasks/<id>/log
                r_log = client.get("/admin/api/tasks/task_demo_001/log", headers=csrf)
                self.assertEqual(r_log.status_code, 200)
                log_data = r_log.json()
                log_spec = endpoints["/admin/api/tasks/<id>/log"]
                self.assertTrue(
                    set(log_spec["required_keys"]).issubset(log_data.keys()),
                    f"/admin/api/tasks/<id>/log 缺少契约字段: {sorted(set(log_spec['required_keys']) - set(log_data.keys()))}",
                )

        # 5. agent_task_terminal 真实后端契约校验（调用真实 AgentStreamMonitor + build_error_summary + _build_terminal_sse_payload）
        term_spec = events["agent_task_terminal"]
        term_sample = term_spec["sample"]
        valid_categories = {
            "idle_stall",
            "repeat_tool_failure",
            "fatal_cli_error",
            "timeout",
            "verify_failed",
            "scope_violation",
            "exit_error",
            "cancelled",
            "orphaned",
        }
        step_required_keys = {"step_index", "kind", "title", "state", "meta"}

        mon = AgentStreamMonitor(
            startup_idle_s=10.0,
            active_idle_s=60.0,
            between_steps_idle_s=30.0,
            start_mono=0.0,
        )
        mon.feed_bytes(
            (json.dumps({"event": "init", "init": {"model": "gemini-4"}}) + "\n").encode("utf-8"),
            now_mono=1.0,
        )
        mon.feed_bytes(
            (
                json.dumps({
                    "event": "step_update",
                    "step_update": {
                        "step_index": 1,
                        "step_type": "tool",
                        "tool_name": "run_command",
                        "state": "ACTIVE",
                        "tool_info": {"parameters": {"CommandLine": "pytest -q tests/"}},
                    },
                })
                + "\n"
            ).encode("utf-8"),
            now_mono=2.0,
        )
        self.assertEqual(mon.check_idle(65.0), "idle_stall")

        real_es = build_error_summary(
            task_state="timed_out",
            error_code="IDLE_STALL",
            kill_reason="idle_stall",
            exit_code=124,
            monitor=mon,
        )
        real_payload = AgentDispatcher._build_terminal_sse_payload({
            "task_id": "task_real_contract_001",
            "channel": "gemini",
            "project": "demo-app",
            "state": "timed_out",
            "error_code": "IDLE_STALL",
            "exit_code": 124,
            "review_bundle": {
                "error_summary": real_es,
                "verify_status": "skipped",
                "log_tail": "idle stall terminated",
            },
        })

        for label, payload in (("real_backend", real_payload), ("fixture_sample", term_sample)):
            self.assertTrue(
                set(term_spec["required_keys"]).issubset(payload.keys()),
                f"{label} 缺少 agent_task_terminal 契约字段: {sorted(set(term_spec['required_keys']) - set(payload.keys()))}",
            )
            self.assertIn("error_code", payload)
            es = payload.get("error_summary")
            self.assertIsInstance(es, dict, f"{label} error_summary 必须为 dict")
            self.assertEqual(
                set(term_spec["error_summary_required_keys"]),
                set(es.keys()),
                f"{label} error_summary 必须严格包含 7 键",
            )
            self.assertIn(es["category"], valid_categories, f"{label} category 不在合法枚举内: {es['category']}")
            self.assertIsInstance(es["last_steps"], list)
            self.assertGreaterEqual(len(es["last_steps"]), 1, f"{label} last_steps 应包含至少 1 个步骤对象")
            for st in es["last_steps"]:
                self.assertIsInstance(st, dict, f"{label} last_steps 元素必须为 dict")
                self.assertEqual(set(st.keys()), step_required_keys, f"{label} last_steps 元素键集不匹配")


    def test_w2_1_live_state_telemetry_ttl_cache_and_exception_isolation(self) -> None:
        """验证 W2-1 /admin/live_state 并发采集与 telemetry_summary 3s TTL 缓存（按通道隔离、异常不缓存）。"""
        import admin
        from config import GatewayConfig, SESSION_COOKIE_NAME, session_token
        from starlette.applications import Starlette
        from starlette.testclient import TestClient

        class _CountingStateDB:
            def __init__(self) -> None:
                self.calls: list[str | None] = []
                self.fail_next = False

            def get_telemetry_summary(self, *, channel_id: str | None = None) -> dict:
                self.calls.append(channel_id)
                if self.fail_next:
                    self.fail_next = False
                    raise RuntimeError("transient db error")
                return {
                    "total_calls": len(self.calls),
                    "ok_calls": len(self.calls),
                    "error_calls": 0,
                    "error_rate": 0.0,
                    "avg_e2e_ms": 1.0,
                    "p95_e2e_ms": 1.0,
                    "p99_e2e_ms": 1.0,
                    "avg_tool_ms": 1.0,
                    "avg_overhead_ms": 0.0,
                    "avg_loop_lag_ms": 0.0,
                    "by_tool": {},
                }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj_dir = root / "demo_proj"
            proj_dir.mkdir()
            data_dir = root / "data"
            data_dir.mkdir()
            gw_cfg = GatewayConfig(
                project_root=proj_dir,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://example.ts.net",
                login_password="secret-pw",
                allow_write=True,
                exec_armed=False,
            )
            sdb = _CountingStateDB()
            routes = admin.build_admin_routes(
                gw_cfg,
                data_dir / "projects.json",
                v3_runtime={"state_db": sdb},
            )
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                # 1) 首次请求命中 DB，3s 内同 channel 二次请求命中 TTL 缓存
                r1 = client.get("/admin/live_state?topics=core,telemetry", headers=csrf)
                self.assertEqual(r1.status_code, 200)
                d1 = r1.json()
                self.assertEqual(d1["telemetry_summary"]["total_calls"], 1)

                r2 = client.get("/admin/live_state?topics=core,telemetry", headers=csrf)
                self.assertEqual(r2.status_code, 200)
                d2 = r2.json()
                self.assertEqual(d2["telemetry_summary"]["total_calls"], 1)
                self.assertEqual(sdb.calls, [None])

                # 2) 不同 channel_id 独立缓存键，且异常不缓存
                sdb.fail_next = True
                r3 = client.get("/admin/live_state?channel=gemini&topics=core,telemetry", headers=csrf)
                self.assertEqual(r3.status_code, 200)
                self.assertNotIn("telemetry_summary", r3.json())
                self.assertEqual(sdb.calls, [None, "gemini"])

                r4 = client.get("/admin/live_state?channel=gemini&topics=core,telemetry", headers=csrf)
                self.assertEqual(r4.status_code, 200)
                self.assertEqual(r4.json()["telemetry_summary"]["total_calls"], 3)
                self.assertEqual(sdb.calls, [None, "gemini", "gemini"])

    def test_w2_fix_live_state_channel_b_telemetry_canonical_key(self) -> None:
        """Fix-W2 P2-1: /admin/live_state?channel=b 遥测查询与缓存键统一归一化为 canonical_ch('chatgpt')。"""
        import admin
        from config import GatewayConfig, SESSION_COOKIE_NAME, session_token
        from starlette.applications import Starlette
        from starlette.testclient import TestClient

        class _CountingStateDB:
            def __init__(self) -> None:
                self.calls: list[str | None] = []

            def get_telemetry_summary(self, *, channel_id: str | None = None) -> dict:
                self.calls.append(channel_id)
                return {
                    "total_calls": len(self.calls),
                    "ok_calls": len(self.calls),
                    "error_calls": 0,
                    "error_rate": 0.0,
                    "avg_e2e_ms": 1.0,
                    "p95_e2e_ms": 1.0,
                    "p99_e2e_ms": 1.0,
                    "avg_tool_ms": 1.0,
                    "avg_overhead_ms": 0.0,
                    "avg_loop_lag_ms": 0.0,
                    "by_tool": {},
                }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj_dir = root / "demo_proj"
            proj_dir.mkdir()
            data_dir = root / "data"
            data_dir.mkdir()
            gw_cfg = GatewayConfig(
                project_root=proj_dir,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://example.ts.net",
                login_password="secret-pw",
                allow_write=True,
                exec_armed=False,
            )
            gw_cfg_b = GatewayConfig(
                project_root=proj_dir,
                data_dir=data_dir,
                port=8787,
                public_base_url="https://example.ts.net",
                login_password="secret-pw",
                allow_write=True,
                exec_armed=False,
            )
            sdb = _CountingStateDB()
            routes = admin.build_admin_routes(
                gw_cfg,
                data_dir / "projects.json",
                extra_channels={"chatgpt": {"config": gw_cfg_b}},
                v3_runtime={"state_db": sdb},
            )
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                r_b = client.get("/admin/live_state?channel=b&topics=core,telemetry", headers=csrf)
                self.assertEqual(r_b.status_code, 200)
                self.assertEqual(r_b.json()["telemetry_summary"]["total_calls"], 1)
                self.assertEqual(sdb.calls, ["chatgpt"])

                # 3s TTL 内用规范名 channel=chatgpt 复用同一缓存键，不重复查询 DB
                r_chat = client.get("/admin/live_state?channel=chatgpt&topics=core,telemetry", headers=csrf)
                self.assertEqual(r_chat.status_code, 200)
                self.assertEqual(r_chat.json()["telemetry_summary"]["total_calls"], 1)
                self.assertEqual(sdb.calls, ["chatgpt"])

    def test_api_monitor_processes_enrichment_kind_filter_and_contracts(self) -> None:
        """Track 3: 进程监控批量富化、by_category 计数、kind 过滤、live_state 富化与单源契约校验。"""
        import time
        from jobs import JobManager

        contracts = load_admin_api_contracts()
        mon_spec = contracts["endpoints"]["/admin/api/monitor/processes"]

        class _EnrichDummyDispatcher:
            def __init__(self, jm: JobManager) -> None:
                self._default_job_manager = jm
                self.list_calls = 0

            def _get_job_manager(self, channel: str = "gemini") -> JobManager:
                return self._default_job_manager

            def list_tasks(
                self,
                *,
                limit: int = 50,
                channel: str | None = None,
                project_name: str | None = None,
                review_status: str | None = None,
                strip_paths: bool = False,
                include_bundle: bool = True,
            ) -> list[dict]:
                self.list_calls += 1
                return [
                    {
                        "task_id": "task_mon_agent_1",
                        "channel": "gemini",
                        "project": "demo-app",
                        "preset": "agy",
                        "wave_id": "wave_t3",
                        "source": "admin",
                        "state": "succeeded",
                    }
                ]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj_dir = root / "demo-app"
            proj_dir.mkdir()
            data_dir = root / "data"
            data_dir.mkdir()
            jm = JobManager(data_dir=data_dir, channel_id="gemini")

            # 写入 prompt.md 验证轻量标题提取
            prompt_dir = jm.jobs_dir / "task_mon_agent_1"
            prompt_dir.mkdir(parents=True, exist_ok=True)
            (prompt_dir / "prompt.md").write_text(
                "- Wave: wave_t3\n\n# 修复进程监控元数据\n详细说明\n",
                encoding="utf-8",
            )

            # 启动 3 类作业并等待其结束：agent_task / verify / command
            live_a, err_a = jm.start_job(
                kind="agent_task",
                command=f'"{sys.executable}" -c "print(1)"',
                project_root=proj_dir,
                cwd=proj_dir,
                profile="agy",
                job_id_override="task_mon_agent_1",
                model="demo-model-pro",
            )
            self.assertIsNone(err_a)
            self.assertIsNotNone(live_a)
            live_v, err_v = jm.start_job(
                kind="verify",
                command=f'"{sys.executable}" -c "print(2)"',
                project_root=proj_dir,
                cwd=proj_dir,
                profile="unit",
            )
            self.assertIsNone(err_v)
            self.assertIsNotNone(live_v)
            live_c, err_c = jm.start_job(
                kind="command",
                command=f'"{sys.executable}" -c "print(3)"',
                project_root=proj_dir,
                cwd=proj_dir,
            )
            self.assertIsNone(err_c)
            self.assertIsNotNone(live_c)

            # 等待 3 个短作业全部完成落盘并释放句柄
            deadline = time.time() + 10.0
            while time.time() < deadline:
                if jm.list_jobs(include_finished=False, limit=10)["count"] == 0:
                    break
                time.sleep(0.05)

            # 校验 jobs.py list_jobs 与 get_process_monitor_snapshot 对终态项目名/model/category 补齐
            listed = jm.list_jobs(include_finished=True, limit=10)["jobs"]
            by_id = {x["job_id"]: x for x in listed}
            self.assertEqual(by_id["task_mon_agent_1"]["project"], "demo-app")
            self.assertEqual(by_id["task_mon_agent_1"]["model"], "demo-model-pro")

            snap = jm.get_process_monitor_snapshot(include_finished=True, limit=10)
            snap_by_id = {x["job_id"]: x for x in snap}
            self.assertEqual(snap_by_id["task_mon_agent_1"]["project"], "demo-app")
            self.assertEqual(snap_by_id["task_mon_agent_1"]["category"], "agent_task")
            self.assertEqual(snap_by_id["task_mon_agent_1"]["model"], "demo-model-pro")
            self.assertEqual(snap_by_id[live_v.job_id]["category"], "verify")
            self.assertEqual(snap_by_id[live_c.job_id]["category"], "command")

            gw_cfg = self._make_cfg(root)
            disp = _EnrichDummyDispatcher(jm)
            routes = admin.build_admin_routes(
                gw_cfg,
                data_dir / "projects.json",
                job_manager=jm,
                agent_dispatcher=disp,
            )
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                r_all = client.get("/admin/api/monitor/processes", headers=csrf)
                self.assertEqual(r_all.status_code, 200)
                data = r_all.json()
                self.assertTrue(set(mon_spec["required_keys"]).issubset(data.keys()))
                self.assertTrue(set(mon_spec["summary_required_keys"]).issubset(data["summary"].keys()))
                self.assertEqual(
                    data["summary"]["by_category"],
                    {"agent_task": 1, "verify": 1, "command": 1},
                )
                self.assertEqual(disp.list_calls, 1)

                proc_map = {p["job_id"]: p for p in data["processes"]}
                agent_proc = proc_map["task_mon_agent_1"]
                self.assertTrue(set(mon_spec["process_item_required_keys"]).issubset(agent_proc.keys()))
                self.assertEqual(agent_proc["category"], "agent_task")
                self.assertEqual(agent_proc["task_id"], "task_mon_agent_1")
                self.assertEqual(agent_proc["task_title"], "修复进程监控元数据")
                self.assertEqual(agent_proc["preset"], "agy")
                self.assertEqual(agent_proc["model"], "demo-model-pro")
                self.assertEqual(agent_proc["project"], "demo-app")
                self.assertEqual(agent_proc["wave_id"], "wave_t3")
                self.assertEqual(agent_proc["source"], "admin")
                self.assertEqual(agent_proc["task_state"], "succeeded")

                # kind 过滤
                r_agent = client.get("/admin/api/monitor/processes?kind=agent_task", headers=csrf)
                self.assertEqual(r_agent.status_code, 200)
                self.assertEqual(len(r_agent.json()["processes"]), 1)
                self.assertEqual(r_agent.json()["processes"][0]["category"], "agent_task")

                r_verify = client.get("/admin/api/monitor/processes?kind=verify", headers=csrf)
                self.assertEqual(r_verify.status_code, 200)
                self.assertEqual(len(r_verify.json()["processes"]), 1)
                self.assertEqual(r_verify.json()["processes"][0]["category"], "verify")

                r_bad = client.get("/admin/api/monitor/processes?kind=bogus", headers=csrf)
                self.assertEqual(r_bad.status_code, 400)

                # live_state running_jobs 富化校验（通过 patch list_jobs 模拟运行中 agent_task）
                with patch.object(
                    jm,
                    "list_jobs",
                    return_value={
                        "ok": True,
                        "count": 1,
                        "jobs": [
                            {
                                "job_id": "task_mon_agent_1",
                                "kind": "agent_task",
                                "profile": "agy",
                                "project": "demo-app",
                                "model": "demo-model-pro",
                                "pid": 4321,
                                "duration_ms": 500,
                                "idle_seconds": 0.2,
                                "health_status": "healthy",
                                "anomalies": [],
                                "command": "[agent:agy] agy.cmd",
                            }
                        ],
                    },
                ):
                    r_ls = client.get("/admin/live_state", headers=csrf)
                    self.assertEqual(r_ls.status_code, 200)
                    rjobs = r_ls.json()["running_jobs"]
                    self.assertEqual(len(rjobs), 1)
                    rj = rjobs[0]
                    self.assertEqual(rj["category"], "agent_task")
                    self.assertEqual(rj["profile"], "agy")
                    self.assertEqual(rj["project"], "demo-app")
                    self.assertEqual(rj["task_id"], "task_mon_agent_1")
                    self.assertEqual(rj["task_title"], "修复进程监控元数据")
                    self.assertEqual(rj["preset"], "agy")
                    self.assertEqual(rj["model"], "demo-model-pro")

    def test_api_tasks_list_channel_all_and_default_cross_channel(self) -> None:
        """Track 3: GET /admin/api/tasks 在 channel 留空或 all 时返回全部通道任务（含 data 等跨通道）。"""
        class _MultiChannelDispatcher:
            def __init__(self) -> None:
                self.recorded_channels: list[str | None] = []
                self._tasks = [
                    {"task_id": "t_gem", "channel": "gemini", "project": "p1", "state": "succeeded"},
                    {"task_id": "t_chat", "channel": "chatgpt", "project": "p2", "state": "running"},
                    {"task_id": "t_data", "channel": "data", "project": "p3", "state": "failed"},
                ]

            def list_tasks(
                self,
                *,
                limit: int = 50,
                channel: str | None = None,
                project_name: str | None = None,
                review_status: str | None = None,
                strip_paths: bool = False,
                include_bundle: bool = True,
            ) -> list[dict]:
                self.recorded_channels.append(channel)
                if channel is None:
                    return list(self._tasks)
                return [t for t in self._tasks if t["channel"] == channel]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_cfg = self._make_cfg(root)
            disp = _MultiChannelDispatcher()
            routes = admin.build_admin_routes(
                gw_cfg,
                gw_cfg.data_dir / "projects.json",
                agent_dispatcher=disp,
            )
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                r_default = client.get("/admin/api/tasks", headers=csrf)
                self.assertEqual(r_default.status_code, 200)
                self.assertEqual(
                    [t["task_id"] for t in r_default.json()["tasks"]],
                    ["t_gem", "t_chat", "t_data"],
                )

                r_all = client.get("/admin/api/tasks?channel=all", headers=csrf)
                self.assertEqual(r_all.status_code, 200)
                self.assertEqual(
                    [t["task_id"] for t in r_all.json()["tasks"]],
                    ["t_gem", "t_chat", "t_data"],
                )

                r_gem = client.get("/admin/api/tasks?channel=gemini", headers=csrf)
                self.assertEqual(r_gem.status_code, 200)
                self.assertEqual([t["task_id"] for t in r_gem.json()["tasks"]], ["t_gem"])
                self.assertEqual(disp.recorded_channels, [None, None, "gemini"])

    def test_api_tasks_workflow_route_and_501_fallback(self) -> None:
        """Track 3: GET /admin/api/tasks/{task_id}/workflow 正常返回（含 ?channel= 透传与单源契约）、404 与 501 优雅降级。"""
        import copy

        contracts = load_admin_api_contracts()
        wf_spec = contracts["endpoints"]["/admin/api/tasks/<id>/workflow"]
        seen_channels: list[str | None] = []

        class _WorkflowDispatcher:
            def get_task_workflow(self, task_id: str, *, channel: str | None = None) -> dict:
                seen_channels.append(channel)
                if task_id == "task_missing":
                    return {"ok": False, "code": "NOT_FOUND", "error": "任务不存在"}
                sample = copy.deepcopy(wf_spec["sample"])
                sample["task_id"] = task_id
                if channel and sample.get("channel") and channel != sample["channel"]:
                    return {"ok": False, "code": "TASK_NOT_FOUND", "error": f"未找到任务：{task_id}"}
                return sample

        class _LegacyDispatcher:
            pass

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_cfg = self._make_cfg(root)
            csrf = {"X-Gateway-CSRF": "1"}

            routes_ok = admin.build_admin_routes(
                gw_cfg,
                gw_cfg.data_dir / "projects.json",
                agent_dispatcher=_WorkflowDispatcher(),
            )
            with TestClient(
                Starlette(routes=routes_ok),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                r_ok = client.get("/admin/api/tasks/task_wf_001/workflow?channel=chatgpt", headers=csrf)
                self.assertEqual(r_ok.status_code, 200)
                wf_data = r_ok.json()
                self.assertTrue(set(wf_spec["required_keys"]).issubset(wf_data.keys()))
                self.assertTrue(
                    set(wf_spec["live_activity_required_keys"]).issubset(wf_data["live_activity"].keys())
                )
                self.assertTrue(
                    set(wf_spec["metrics_required_keys"]).issubset(wf_data["metrics"].keys())
                )
                self.assertTrue(
                    set(wf_spec["step_item_required_keys"]).issubset(wf_data["steps"][0].keys())
                )
                self.assertEqual(wf_data["task_id"], "task_wf_001")
                self.assertEqual(seen_channels[-1], "chatgpt")

                r_mismatch = client.get("/admin/api/tasks/task_wf_001/workflow?channel=gemini", headers=csrf)
                self.assertEqual(r_mismatch.status_code, 404)
                self.assertEqual(seen_channels[-1], "gemini")

                r_404 = client.get("/admin/api/tasks/task_missing/workflow", headers=csrf)
                self.assertEqual(r_404.status_code, 404)

            routes_legacy = admin.build_admin_routes(
                gw_cfg,
                gw_cfg.data_dir / "projects.json",
                agent_dispatcher=_LegacyDispatcher(),
            )
            with TestClient(
                Starlette(routes=routes_legacy),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                r_501 = client.get("/admin/api/tasks/task_wf_001/workflow", headers=csrf)
                self.assertEqual(r_501.status_code, 501)
                self.assertFalse(r_501.json()["ok"])

    def test_h1_dispatch_meta_timeout_zero_passthrough(self) -> None:
        """H1-1：GET /admin/api/dispatch/meta 必须准确透传 timeout_s=0（不得被 or 900 覆写）。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_cfg = self._make_cfg(root)
            gw_cfg.agent_presets = {
                "unlimited": {"exe": "codex.exe", "prompt_mode": "stdin", "timeout_s": 0},
                "unset_timeout": {"exe": "agy.exe", "prompt_mode": "arg", "timeout_s": None},
                "bounded": {"exe": "claude.exe", "prompt_mode": "stdin", "timeout_s": 300},
            }
            routes = admin.build_admin_routes(gw_cfg, gw_cfg.data_dir / "projects.json")
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                r = client.get("/admin/api/tasks/presets", headers=csrf)
                self.assertEqual(r.status_code, 200)
                presets = r.json()["agent_presets"]
                self.assertEqual(presets["unlimited"]["timeout_s"], 0)
                self.assertEqual(presets["unset_timeout"]["timeout_s"], 0)
                self.assertEqual(presets["bounded"]["timeout_s"], 300)

    def test_h1_enrich_batch_in_no_10_truncation_and_running_jobs_untruncated(self) -> None:
        """H1-4：live_state 运行中作业不按 limit=10 截断，且 _enrich_jobs_with_agent_tasks 走 StateDB 批量点查无 [:10] 截断。"""
        from v3_state.db import StateDB

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_cfg = self._make_cfg(root)
            db = StateDB(data_dir=gw_cfg.data_dir)
            try:
                total = 15
                raw_jobs = []
                for i in range(total):
                    tid = f"task_h1_run_{i:02d}"
                    db.create_agent_task_if_absent(
                        client_request_id=f"req_h1_run_{i:02d}",
                        task_id=tid,
                        channel="gemini",
                        project_name=f"proj_{i}",
                        preset="codex",
                        wave_id=f"wave_{i}",
                        source="admin",
                        wait=True,
                    )
                    raw_jobs.append(
                        {
                            "job_id": tid,
                            "kind": "agent_task",
                            "profile": "codex",
                            "project": "",
                            "model": "gpt-5",
                            "pid": 2000 + i,
                            "duration_ms": 100 + i,
                            "idle_seconds": 0.1,
                            "health_status": "healthy",
                            "anomalies": [],
                            "command": f"[agent:codex] run {i}",
                        }
                    )

                recorded_limits: list[int] = []

                class _WideJobManager:
                    def list_jobs(self, include_finished: bool = False, limit: int = 10) -> dict:
                        recorded_limits.append(limit)
                        sliced = raw_jobs[:limit] if limit > 0 else list(raw_jobs)
                        return {"ok": True, "count": len(sliced), "jobs": sliced}

                class _BatchDbDispatcher:
                    def __init__(self, state_db: StateDB) -> None:
                        self._state_db = state_db

                    def list_tasks(self, **kwargs) -> list[dict]:
                        # 故意返回空，确保走的是 _state_db.get_agent_tasks_by_ids 而非 list_tasks
                        return []

                routes = admin.build_admin_routes(
                    gw_cfg,
                    gw_cfg.data_dir / "projects.json",
                    job_manager=_WideJobManager(),
                    agent_dispatcher=_BatchDbDispatcher(db),
                )
                csrf = {"X-Gateway-CSRF": "1"}
                with TestClient(
                    Starlette(routes=routes),
                    base_url="http://127.0.0.1:8787",
                    client=("127.0.0.1", 50000),
                    cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
                ) as client:
                    r = client.get("/admin/live_state", headers=csrf)
                    self.assertEqual(r.status_code, 200)
                    rjobs = r.json()["running_jobs"]
                    self.assertEqual(len(rjobs), total)
                    self.assertTrue(all(lim >= 100 for lim in recorded_limits))
                    by_tid = {j["task_id"]: j for j in rjobs}
                    for i in range(total):
                        tid = f"task_h1_run_{i:02d}"
                        self.assertEqual(by_tid[tid]["project"], f"proj_{i}")
                        self.assertEqual(by_tid[tid]["wave_id"], f"wave_{i}")
                        self.assertEqual(by_tid[tid]["source"], "admin")
            finally:
                db.close()

    def test_h1_process_monitor_summary_computed_before_slice(self) -> None:
        """H1-4：GET /admin/api/monitor/processes 必须先基于全量匹配集计算 summary，再对 processes 按 limit 切片。"""
        items = [
            {"job_id": "j1", "kind": "agent_task", "state": "running", "health_status": "anomaly", "created_at": 10.0},
            {"job_id": "j2", "kind": "agent_task", "state": "running", "health_status": "warning", "created_at": 9.0},
            {"job_id": "j3", "kind": "verify", "state": "running", "health_status": "warning", "created_at": 8.0},
            {"job_id": "j4", "kind": "command", "state": "running", "health_status": "healthy", "created_at": 7.0},
            {"job_id": "j5", "kind": "command", "state": "running", "health_status": "healthy", "created_at": 6.0},
            {"job_id": "j6", "kind": "agent_task", "state": "failed", "health_status": "anomaly", "created_at": 5.0},
            {"job_id": "j7", "kind": "verify", "state": "completed", "health_status": "healthy", "created_at": 4.0},
            {"job_id": "j8", "kind": "command", "state": "completed", "health_status": "healthy", "created_at": 3.0},
        ]

        class _SnapshotJM:
            def get_process_monitor_snapshot(self, *, include_finished: bool = True, limit: int = 30) -> list[dict]:
                return [dict(x) for x in items[:limit]]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_cfg = self._make_cfg(root)
            routes = admin.build_admin_routes(
                gw_cfg,
                gw_cfg.data_dir / "projects.json",
                job_manager=_SnapshotJM(),
            )
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                r = client.get("/admin/api/monitor/processes?limit=2", headers=csrf)
                self.assertEqual(r.status_code, 200)
                data = r.json()
                self.assertEqual(len(data["processes"]), 2)
                summary = data["summary"]
                self.assertEqual(summary["running"], 5)
                self.assertEqual(summary["anomaly"], 1)
                self.assertEqual(summary["warning"], 2)
                self.assertEqual(summary["healthy"], 2)
                self.assertEqual(summary["recent_anomaly_finished"], 1)
                self.assertEqual(summary["by_category"], {"agent_task": 3, "verify": 2, "command": 3})

    def test_h1_task_log_download_streaming_no_5mb_cap_and_redacts(self) -> None:
        """H1-4：GET /admin/api/tasks/{id}/log?download=1 对真实磁盘日志走 StreamingResponse，无 5MB 硬切并逐块脱敏。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_cfg = self._make_cfg(root)
            jobs_dir = gw_cfg.data_dir / "jobs"
            task_id = "task_stream_big_01"
            log_dir = jobs_dir / task_id
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / "output.log"

            secret_token = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
            head_line = f"HEAD_MARKER token={secret_token} 中文头\n"
            body_line = ("A" * 1020 + "\n")
            tail_line = f"TAIL_MARKER token={secret_token} 中文尾\n"
            # 写入 >5.4MB 日志，验证远超原 5MB 硬截断上限
            with open(log_path, "wb") as f:
                f.write(head_line.encode("utf-8"))
                chunk_block = (body_line * 64).encode("utf-8")
                for _ in range(86):
                    f.write(chunk_block)
                f.write(tail_line.encode("utf-8"))
            self.assertGreater(log_path.stat().st_size, 5 * 1024 * 1024)

            class _StreamJM:
                def __init__(self, jdir: Path) -> None:
                    self.jobs_dir = jdir

            class _StreamDispatcher:
                _default_channel = "gemini"

                def __init__(self, jdir: Path) -> None:
                    self._jm = _StreamJM(jdir)

                def _load_task(self, tid: str) -> dict | None:
                    if tid == task_id:
                        return {"task_id": tid, "channel": "gemini", "state": "succeeded"}
                    return None

                def _get_job_manager(self, channel: str) -> _StreamJM:
                    return self._jm

                def read_task_log(self, *args, **kwargs) -> dict:
                    raise AssertionError("存在真实磁盘日志文件时应走 StreamingResponse，而非回退 read_task_log")

            routes = admin.build_admin_routes(
                gw_cfg,
                gw_cfg.data_dir / "projects.json",
                agent_dispatcher=_StreamDispatcher(jobs_dir),
            )
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                r = client.get(f"/admin/api/tasks/{task_id}/log?download=1", headers=csrf)
                self.assertEqual(r.status_code, 200)
                self.assertIn(f'filename="{task_id}.log"', r.headers.get("content-disposition", ""))
                body_bytes = r.content
                self.assertGreater(len(body_bytes), 5 * 1024 * 1024)
                text = body_bytes.decode("utf-8")
                self.assertIn("HEAD_MARKER", text[:256])
                self.assertIn("中文头", text[:256])
                self.assertIn("TAIL_MARKER", text[-256:])
                self.assertIn("中文尾", text[-256:])
                self.assertNotIn(secret_token, text)

    def test_h1_task_log_download_streaming_cross_chunk_pem_and_long_line_secret(self) -> None:
        """H1-4 补测：跨 64KB 分块的 PEM 私钥块脱敏 + 跨 256KB 超长单行边界的 Bearer/sk- 凭据脱敏。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_cfg = self._make_cfg(root)
            jobs_dir = gw_cfg.data_dir / "jobs"
            task_id = "task_stream_redact_edge"
            log_dir = jobs_dir / task_id
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / "output.log"

            pem_body_1 = "PEM_SECRET_CHUNK_ONE_" + ("B" * 70000)
            pem_body_2 = "PEM_SECRET_CHUNK_TWO_" + ("C" * 70000)
            bearer_secret = "secret_cross_boundary_bearer_9988776655"
            sk_secret = "sk-" + "proj-crossboundarysecret1234567890abcdef"

            long_line = (
                ("X" * (256 * 1024 - 12))
                + f" Bearer {bearer_secret} "
                + ("Y" * (256 * 1024 - 11))
                + f" {sk_secret}"
                + " TAIL_EDGE_OK"
            )
            payload = (
                "BEFORE_PEM_VISIBLE\n"
                + "-----BEGIN " + "RSA PRIVATE KEY-----\n"
                + pem_body_1
                + "\n"
                + pem_body_2
                + "\n"
                "-----END RSA PRIVATE KEY-----\n"
                "AFTER_PEM_VISIBLE\n"
                + long_line
            )
            log_path.write_bytes(payload.encode("utf-8"))

            class _StreamJM:
                def __init__(self, jdir: Path) -> None:
                    self.jobs_dir = jdir

            class _StreamDispatcher:
                _default_channel = "gemini"

                def __init__(self, jdir: Path) -> None:
                    self._jm = _StreamJM(jdir)

                def _load_task(self, tid: str) -> dict | None:
                    if tid == task_id:
                        return {"task_id": tid, "channel": "gemini", "state": "succeeded"}
                    return None

                def _get_job_manager(self, channel: str) -> _StreamJM:
                    return self._jm

                def read_task_log(self, *args, **kwargs) -> dict:
                    raise AssertionError("应走 StreamingResponse 流式脱敏")

            routes = admin.build_admin_routes(
                gw_cfg,
                gw_cfg.data_dir / "projects.json",
                agent_dispatcher=_StreamDispatcher(jobs_dir),
            )
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                r = client.get(f"/admin/api/tasks/{task_id}/log?download=1", headers=csrf)
                self.assertEqual(r.status_code, 200)
                text = r.content.decode("utf-8")
                self.assertIn("BEFORE_PEM_VISIBLE", text)
                self.assertIn("AFTER_PEM_VISIBLE", text)
                self.assertIn("[REDACTED_PRIVATE_KEY]", text)
                self.assertNotIn("PEM_SECRET_CHUNK_ONE_", text)
                self.assertNotIn("PEM_SECRET_CHUNK_TWO_", text)
                self.assertNotIn(bearer_secret, text)
                self.assertNotIn(sk_secret, text)
                self.assertIn("TAIL_EDGE_OK", text[-64:])

    def test_h2_4_log_reverse_range_and_cross_channel_detail(self) -> None:
        """H2-4：/admin/api/tasks/{id}/log 支持 end_offset+max_bytes 反向分页读取且脱敏；detail 支持 channel=all 单查兜底。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gw_cfg = self._make_cfg(tmp_path)
            jobs_dir = tmp_path / "jobs"
            task_id = "task_h2_4_rev"
            task_dir = jobs_dir / task_id
            task_dir.mkdir(parents=True, exist_ok=True)
            log_path = task_dir / "output.log"
            part_a = ("HEAD_PART_" + "甲" * 1200 + "\n").encode("utf-8")
            part_b = ("MID_SECRET_Bearer " + "sk-" + "1234567890abcdef1234567890abcdef\n" + "乙" * 1200 + "\n").encode("utf-8")
            part_c = ("TAIL_PART_" + "丙" * 1200 + "\n").encode("utf-8")
            full_bytes = part_a + part_b + part_c
            log_path.write_bytes(full_bytes)

            class _RevJM:
                def __init__(self, jdir: Path) -> None:
                    self.jobs_dir = jdir

            class _RevDispatcher:
                _default_channel = "gemini"

                def __init__(self, jdir: Path) -> None:
                    self._jm = _RevJM(jdir)
                    self._row = {
                        "task_id": task_id,
                        "channel": "chatgpt",
                        "project": "demo",
                        "preset": "codex",
                        "state": "succeeded",
                    }

                def _load_task(self, tid: str) -> dict | None:
                    return dict(self._row) if tid == task_id else None

                def _format_task_row(self, row: dict, strip_paths: bool = False) -> dict:
                    return dict(row)

                def _get_job_manager(self, channel: str) -> _RevJM:
                    return self._jm

                def read_task_log(self, tid: str, **kwargs) -> dict:
                    return {
                        "ok": True,
                        "task_id": tid,
                        "state": "succeeded",
                        "truncated": True,
                        "next_offset": len(full_bytes),
                        "total_bytes": len(full_bytes),
                        "log": part_c.decode("utf-8"),
                    }

            routes = admin.build_admin_routes(
                gw_cfg,
                gw_cfg.data_dir / "projects.json",
                agent_dispatcher=_RevDispatcher(jobs_dir),
            )
            csrf = {"X-Gateway-CSRF": "1"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                # 1) detail 支持 channel=all 跨通道单查兜底
                r_det = client.get(f"/admin/api/tasks/{task_id}?channel=all&include_bundle=1", headers=csrf)
                self.assertEqual(r_det.status_code, 200)
                self.assertTrue(r_det.json()["ok"])
                self.assertEqual(r_det.json()["task"]["channel"], "chatgpt")

                # 2) 反向分页读取直到 start_offset == 0，并校验脱敏
                cursor = len(full_bytes)
                collected = []
                guard_steps = 0
                while cursor > 0 and guard_steps < 10:
                    guard_steps += 1
                    r_rev = client.get(
                        f"/admin/api/tasks/{task_id}/log?channel=all&end_offset={cursor}&max_bytes=4096",
                        headers=csrf,
                    )
                    self.assertEqual(r_rev.status_code, 200)
                    body = r_rev.json()
                    self.assertTrue(body["ok"])
                    self.assertLess(body["start_offset"], cursor)
                    collected.append(body["log"])
                    cursor = body["start_offset"]
                    self.assertEqual(body["has_more_earlier"], cursor > 0)
                self.assertEqual(cursor, 0)
                merged = "".join(reversed(collected))
                self.assertIn("HEAD_PART_", merged)
                self.assertIn("TAIL_PART_", merged)
                self.assertNotIn("sk-" + "1234567890abcdef1234567890abcdef", merged)

                # 3) 非法 end_offset 返回 400
                r_bad = client.get(f"/admin/api/tasks/{task_id}/log?channel=all&end_offset=-5", headers=csrf)
                self.assertEqual(r_bad.status_code, 400)

    def test_h2_review_global_logs_passthrough_cancel_all_and_processes_has_more(self) -> None:
        """Wave H2 审查修复：/admin/api/logs 分页过滤透传、cancel?channel=all 跨通道定位、monitor/processes has_more。"""
        from starlette.applications import Starlette
        from starlette.testclient import TestClient

        import admin
        from config import GatewayConfig, SESSION_COOKIE_NAME, session_token

        with tempfile.TemporaryDirectory() as td:
            gw_cfg = self._make_cfg(Path(td))

            cancel_calls: list[tuple[str, str]] = []

            class _CancelAllDispatcher:
                _default_channel = "gemini"

                def _load_task(self, tid: str) -> dict | None:
                    if tid == "task_chatgpt_cancel":
                        return {"task_id": tid, "channel": "chatgpt", "state": "running"}
                    return None

                def interrupt_task(self, *, task_id: str, channel: str = "gemini") -> dict:
                    cancel_calls.append((task_id, channel))
                    return {"ok": True, "task_id": task_id, "channel": channel}

            captured_limits: list[int] = []

            class _ManyProcsJM:
                def get_process_monitor_snapshot(self, *, include_finished: bool = True, limit: int = 100) -> list[dict]:
                    captured_limits.append(limit)
                    return [
                        {
                            "job_id": f"job_{i:03d}",
                            "category": "command",
                            "state": "completed",
                            "health_status": "healthy",
                            "created_at": 1000.0 + i,
                        }
                        for i in range(limit)
                    ]

            routes = admin.build_admin_routes(
                gw_cfg,
                gw_cfg.data_dir / "projects.json",
                job_manager=_ManyProcsJM(),
                agent_dispatcher=_CancelAllDispatcher(),
            )
            csrf = {"X-Gateway-CSRF": "1", "Origin": "http://127.0.0.1:8787"}
            with TestClient(
                Starlette(routes=routes),
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies={SESSION_COOKIE_NAME: session_token("secret-pw")},
            ) as client:
                # 1) /admin/api/logs 透传 cursor/module/since/until/offset
                captured_log_kwargs: dict = {}

                def _fake_query_global_logs(dd, **kwargs):
                    captured_log_kwargs.clear()
                    captured_log_kwargs.update(kwargs)
                    return {"ok": True, "entries": [], "count": 0, "has_more": False}

                with unittest.mock.patch.object(admin, "query_global_logs", side_effect=_fake_query_global_logs):
                    r_logs = client.get(
                        "/admin/api/logs?cursor=0:128&module=admin&since=2026-12-01T00:00:00Z&until=2026-12-07T00:00:00Z&offset=5&limit=50",
                        headers={"X-Gateway-CSRF": "1"},
                    )
                    self.assertEqual(r_logs.status_code, 200)
                    self.assertEqual(captured_log_kwargs.get("cursor"), "0:128")
                    self.assertEqual(captured_log_kwargs.get("module"), "admin")
                    self.assertEqual(captured_log_kwargs.get("since"), "2026-12-01T00:00:00Z")
                    self.assertEqual(captured_log_kwargs.get("until"), "2026-12-07T00:00:00Z")
                    self.assertEqual(captured_log_kwargs.get("offset"), 5)
                    self.assertEqual(captured_log_kwargs.get("limit"), 50)

                # 非法 offset 返回 400
                self.assertEqual(
                    client.get("/admin/api/logs?offset=-1", headers={"X-Gateway-CSRF": "1"}).status_code,
                    400,
                )
                self.assertEqual(
                    client.get("/admin/api/logs?offset=abc", headers={"X-Gateway-CSRF": "1"}).status_code,
                    400,
                )

                # 2) POST /admin/api/tasks/{id}/cancel?channel=all 按 task_id 定位实际通道
                r_cancel = client.post(
                    "/admin/api/tasks/task_chatgpt_cancel/cancel?channel=all",
                    headers=csrf,
                )
                self.assertEqual(r_cancel.status_code, 200)
                self.assertTrue(r_cancel.json()["ok"])
                self.assertEqual(cancel_calls, [("task_chatgpt_cancel", "chatgpt")])

                # 3) /admin/api/monitor/processes?limit=100 应请求 snapshot_limit=101 以准确判断 has_more
                r_proc = client.get(
                    "/admin/api/monitor/processes?channel=gemini&limit=100",
                    headers={"X-Gateway-CSRF": "1"},
                )
                self.assertEqual(r_proc.status_code, 200)
                body = r_proc.json()
                self.assertTrue(body["ok"])
                self.assertEqual(len(body["processes"]), 100)
                self.assertTrue(body["has_more"])
                self.assertEqual(captured_limits[-1], 101)

    def test_w0_8_cockpit_api_fine_grained_error_codes_and_live_state_degraded_sections(self) -> None:
        """W0-8: _verify_cockpit_api 细化错误码覆盖 monitor/logs/action，且 live_state 记录 degraded_sections。"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg = self._make_cfg(td_path, "w08")
            routes = admin.build_admin_routes(cfg, td_path / "projects.json")
            app = Starlette(routes=routes)
            cookie = {SESSION_COOKIE_NAME: session_token("secret-pw")}
            csrf = {"X-Gateway-CSRF": "1"}

            # 1) LOOPBACK_REQUIRED (403)
            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("203.0.113.9", 50000),
                cookies=cookie,
            ) as remote_client:
                for ep in ("/admin/api/monitor/processes", "/admin/api/logs"):
                    r = remote_client.get(ep, headers=csrf)
                    self.assertEqual(r.status_code, 403, ep)
                    self.assertEqual(r.json().get("code"), "LOOPBACK_REQUIRED", ep)

            # 2) SESSION_EXPIRED (401)
            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
            ) as unauth_client:
                for ep in ("/admin/api/monitor/processes", "/admin/api/logs"):
                    r = unauth_client.get(ep, headers=csrf)
                    self.assertEqual(r.status_code, 401, ep)
                    self.assertEqual(r.json().get("code"), "SESSION_EXPIRED", ep)

            # 3) HOST_NOT_ALLOWED / CSRF_HEADER_MISSING / ORIGIN_HEADER_MISSING (403)
            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies=cookie,
            ) as client:
                r_host = client.get(
                    "/admin/api/monitor/processes",
                    headers={"Host": "evil.example.com:8787", "X-Gateway-CSRF": "1"},
                )
                self.assertEqual(r_host.status_code, 403)
                self.assertEqual(r_host.json().get("code"), "HOST_NOT_ALLOWED")

                for ep in ("/admin/api/monitor/processes", "/admin/api/logs"):
                    r_csrf = client.get(ep)
                    self.assertEqual(r_csrf.status_code, 403, ep)
                    self.assertEqual(r_csrf.json().get("code"), "CSRF_HEADER_MISSING", ep)

                r_orig = client.post(
                    "/admin/api/action",
                    headers=csrf,
                    json={"op": "toggle_write"},
                )
                self.assertEqual(r_orig.status_code, 403)
                self.assertEqual(r_orig.json().get("code"), "ORIGIN_HEADER_MISSING")

            # 4) live_state 子探针异常记录 logger.warning 并填充 degraded_sections，同时不中断返回
            class _BoomProbe:
                def snapshot(self):
                    raise RuntimeError("boom_loop_lag")

            routes_deg = admin.build_admin_routes(
                cfg,
                td_path / "projects.json",
                loop_lag_probe=_BoomProbe(),
            )
            with (
                self.assertLogs("gateway.admin", level="WARNING") as log_cm,
                TestClient(
                    Starlette(routes=routes_deg),
                    base_url="http://127.0.0.1:8787",
                    client=("127.0.0.1", 50000),
                    cookies=cookie,
                ) as deg_client,
            ):
                r_ls = deg_client.get("/admin/live_state", headers=csrf)
                self.assertEqual(r_ls.status_code, 200)
                ls_data = r_ls.json()
                self.assertTrue(ls_data["ok"])
                self.assertIn("loop_lag", ls_data.get("degraded_sections", []))
                self.assertTrue(any("loop_lag" in m for m in log_cm.output))

    def test_pick_folder_fetch_returns_snapshot_and_publishes_sse(self) -> None:
        """POST /admin/pick_folder (X-Requested-With: fetch) 一次完成新增常用项目、返回最新 snapshot 并广播事件总线。"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg = self._make_cfg(td_path, "pick")
            new_proj = td_path / "new_proj"
            new_proj.mkdir()
            projects_path = td_path / "projects.json"
            bus = admin.StateEventBus()
            published: list[tuple[str, str, dict]] = []
            orig_publish = bus.publish

            def _capture_publish(topic: str, kind: str, payload: dict) -> None:
                published.append((topic, kind, payload))
                orig_publish(topic, kind, payload)

            bus.publish = _capture_publish  # type: ignore[method-assign]
            routes = admin.build_admin_routes(cfg, projects_path, event_bus=bus)
            app = Starlette(routes=routes)
            cookie = {SESSION_COOKIE_NAME: session_token("secret-pw")}
            headers = {
                "Origin": "http://127.0.0.1:8787",
                "X-Gateway-CSRF": "1",
                "X-Requested-With": "fetch",
            }
            with TestClient(
                app,
                base_url="http://127.0.0.1:8787",
                client=("127.0.0.1", 50000),
                cookies=cookie,
            ) as client:
                with unittest.mock.patch.object(admin, "pick_folder", return_value=(str(new_proj), "")):
                    r_add = client.post("/admin/pick_folder", data={"op": "add"}, headers=headers)
                self.assertEqual(r_add.status_code, 200, r_add.text)
                body = r_add.json()
                self.assertTrue(body["ok"])
                self.assertFalse(body["cancelled"])
                self.assertFalse(body["already_exists"])
                self.assertEqual(body["name"], "new_proj")
                self.assertIn("new_proj", body["snapshot"]["projects"])
                self.assertTrue(any(kind == "action:pick_folder:add" for _, kind, _ in published))

                # 再次选择同一目录：识别为已存在，不重复添加
                with unittest.mock.patch.object(admin, "pick_folder", return_value=(str(new_proj), "")):
                    r_dup = client.post("/admin/pick_folder", data={"op": "add"}, headers=headers)
                self.assertEqual(r_dup.status_code, 200)
                dup_body = r_dup.json()
                self.assertTrue(dup_body["ok"])
                self.assertTrue(dup_body["already_exists"])
                self.assertEqual(dup_body["name"], "new_proj")

                # 取消选择
                with unittest.mock.patch.object(admin, "pick_folder", return_value=("", "")):
                    r_cancel = client.post("/admin/pick_folder", data={"op": "add"}, headers=headers)
                self.assertEqual(r_cancel.status_code, 200)
                self.assertTrue(r_cancel.json()["cancelled"])


if __name__ == "__main__":
    unittest.main()
