"""全项目复审 Track A 回归单测（T1 / T2 / T10 / T11 / T12）。"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from admin import load_projects, save_projects
from config import GatewayConfig, SESSION_COOKIE_NAME, session_token
from gateway_host import build_v3_host_app
from server import build_app
from tests.helpers.node_vm_harness import require_node


def _pkce_pair() -> tuple[str, str]:
    verifier = "track-a-pkce-verifier-0123456789abcdef"
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


class FullAuditTrackATests(unittest.TestCase):
    PUBLIC_HOST = "desktop-test.test.ts.net"
    PUBLIC_BASE_A = f"https://{PUBLIC_HOST}"
    PUBLIC_BASE_B = f"https://{PUBLIC_HOST}/gpt"

    REDIRECT_URI = "https://oauth-redirect.googleusercontent.com/r/track-a"

    def _register_client(self, client: TestClient, prefix: str = "") -> str:
        resp = client.post(
            f"{prefix}/register",
            json={
                "client_name": "TrackA Test Client",
                "redirect_uris": [self.REDIRECT_URI],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        self.assertIn(resp.status_code, (200, 201), resp.text)
        return resp.json()["client_id"]

    def _extract_csrf_token(self, html_text: str) -> str:
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
        self.assertIsNotNone(m, f"Consent 页面缺少 csrf_token: {html_text[:300]}")
        return m.group(1)

    # T1：LoginGate 拦截所有 HTTP 方法的 /authorize（含 POST /authorize 与 v3 POST /gpt/authorize）
    def test_login_gate_blocks_post_authorize_single_and_dual_channel(self) -> None:
        _, challenge = _pkce_pair()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            data_a = base / "data"
            data_b = base / "data-gpt"
            projects_file = base / "projects.json"
            proj.mkdir()
            data_a.mkdir()
            data_b.mkdir()
            save_projects(
                projects_file,
                {"projects": {"proj": str(proj.resolve())}, "active": "proj", "recent": [], "default": str(proj.resolve())},
            )

            # 1) 单通道 build_app
            cfg_single = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_A,
                project_root=proj.resolve(),
                data_dir=data_a,
                login_password="secret-password-a",
                session_cookie=SESSION_COOKIE_NAME,
            )
            single_app = build_app(cfg_single, projects_file=projects_file)
            cookie_val_single = session_token(cfg_single.login_password)

            with TestClient(single_app, base_url=self.PUBLIC_BASE_A, client=("203.0.113.10", 50000)) as client:
                cid = self._register_client(client)
                auth_params = {
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": self.REDIRECT_URI,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st-1",
                }

                # 无 Cookie：GET /authorize 直接显示授权登录表单
                r_get = client.get("/authorize", params=auth_params, follow_redirects=False)
                self.assertEqual(r_get.status_code, 200)
                self.assertIn('action="/authorize"', r_get.text)

                # 无 Cookie：POST /authorize（含尾斜杠）必须 403，绝不 302 发 code
                r_post = client.post("/authorize", data=auth_params, follow_redirects=False)
                self.assertEqual(r_post.status_code, 403)
                self.assertNotIn("code=", r_post.headers.get("location", ""))

                r_post_slash = client.post("/authorize/", data=auth_params, follow_redirects=False)
                self.assertEqual(r_post_slash.status_code, 403)

                # 携带合法 Cookie 后：GET/POST /authorize 必须先渲染显式 Consent 确认页，绝不直接 302 发 code
                client.cookies.set(cfg_single.session_cookie, cookie_val_single)
                r_post_consent = client.post("/authorize", data=auth_params, follow_redirects=False)
                self.assertEqual(r_post_consent.status_code, 200, r_post_consent.text)
                self.assertIn('action="/authorize/approve"', r_post_consent.text)
                self.assertIn(self.REDIRECT_URI, r_post_consent.text)
                csrf_single = self._extract_csrf_token(r_post_consent.text)

                # 提交同源 POST /authorize/approve 后才签发 code 并 302 跳转
                r_approve_ok = client.post(
                    "/authorize/approve",
                    data={**auth_params, "csrf_token": csrf_single},
                    headers={"Origin": self.PUBLIC_BASE_A},
                    follow_redirects=False,
                )
                self.assertEqual(r_approve_ok.status_code, 302, r_approve_ok.text)
                loc = r_approve_ok.headers.get("location", "")
                self.assertTrue(loc.startswith(f"{self.REDIRECT_URI}?"))
                self.assertIn("code", parse_qs(urlsplit(loc).query))

            # 2) v3 双通道 GatewayHost（/authorize 与 /gpt/authorize）
            cfg_a = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_A,
                project_root=proj.resolve(),
                data_dir=data_a,
                login_password="shared-v3-password",
                session_cookie=SESSION_COOKIE_NAME,
            )
            cfg_b = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_B,
                project_root=proj.resolve(),
                data_dir=data_b,
                login_password="shared-v3-password",
                session_cookie=SESSION_COOKIE_NAME,
            )
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)

            with TestClient(host_app, base_url=self.PUBLIC_BASE_A, client=("203.0.113.10", 50001)) as client:
                cid_a = self._register_client(client, prefix="")
                cid_b = self._register_client(client, prefix="/gpt")
                params_a = {
                    "response_type": "code",
                    "client_id": cid_a,
                    "redirect_uri": self.REDIRECT_URI,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st-a",
                }
                params_b = {
                    "response_type": "code",
                    "client_id": cid_b,
                    "redirect_uri": self.REDIRECT_URI,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st-b",
                }

                # V3: unauthenticated POSTs cannot issue codes; GET stays on the OAuth endpoint.
                r_a_unauth = client.post("/authorize", data=params_a, follow_redirects=False)
                self.assertEqual(r_a_unauth.status_code, 403)
                self.assertNotIn("code=", r_a_unauth.headers.get("location", ""))

                r_b_unauth = client.post("/gpt/authorize", data=params_b, follow_redirects=False)
                self.assertEqual(r_b_unauth.status_code, 403)
                self.assertNotIn("code=", r_b_unauth.headers.get("location", ""))

                r_b_get_unauth = client.get("/gpt/authorize", params=params_b, follow_redirects=False)
                self.assertEqual(r_b_get_unauth.status_code, 200)
                self.assertIn('action="/gpt/authorize"', r_b_get_unauth.text)
                self.assertNotIn("/login", r_b_get_unauth.text)
                login = client.post(
                    "/gpt/authorize",
                    data={"password": cfg_b.login_password, "next": urlencode(params_b)},
                    headers={"Origin": self.PUBLIC_BASE_A, "Sec-Fetch-Site": "same-origin"},
                    follow_redirects=False,
                )
                self.assertEqual(login.status_code, 303)
                self.assertEqual(login.headers["location"], f"/gpt/authorize?{urlencode(params_b)}")
                self.assertEqual(login.cookies[cfg_b.session_cookie], session_token(cfg_b.login_password))
                self.assertNotIn("gw_admin_session", login.cookies)

                # Both channels still require explicit approval after password authentication.
                r_a_consent = client.post("/authorize", data=params_a, follow_redirects=False)
                self.assertEqual(r_a_consent.status_code, 200, r_a_consent.text)
                self.assertIn('action="/authorize/approve"', r_a_consent.text)
                csrf_a = self._extract_csrf_token(r_a_consent.text)
                r_a_ok = client.post(
                    "/authorize/approve",
                    data={**params_a, "csrf_token": csrf_a},
                    headers={"Origin": self.PUBLIC_BASE_A},
                    follow_redirects=False,
                )
                self.assertEqual(r_a_ok.status_code, 302, r_a_ok.text)
                self.assertIn("code", parse_qs(urlsplit(r_a_ok.headers["location"]).query))

                r_b_consent = client.post("/gpt/authorize", data=params_b, follow_redirects=False)
                self.assertEqual(r_b_consent.status_code, 200, r_b_consent.text)
                self.assertIn('action="/gpt/authorize/approve"', r_b_consent.text)
                csrf_b = self._extract_csrf_token(r_b_consent.text)
                r_b_ok = client.post(
                    "/gpt/authorize/approve",
                    data={**params_b, "csrf_token": csrf_b},
                    headers={"Origin": self.PUBLIC_BASE_A},
                    follow_redirects=False,
                )
                self.assertEqual(r_b_ok.status_code, 302, r_b_ok.text)
                self.assertIn("code", parse_qs(urlsplit(r_b_ok.headers["location"]).query))

    # T2 + T12：v3 统一管理台 /admin?channel=chatgpt HTML 与表单全路由隔离
    def test_admin_html_and_forms_isolate_chatgpt_channel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj_a = (base / "proj_a").resolve()
            proj_b = (base / "proj_b").resolve()
            data_a = base / "data"
            data_b = base / "data-gpt"
            projects_file = base / "projects.json"
            proj_a.mkdir()
            proj_b.mkdir()
            data_a.mkdir()
            data_b.mkdir()
            save_projects(
                projects_file,
                {
                    "projects": {"alpha": str(proj_a), "beta": str(proj_b)},
                    "active": "alpha",
                    "recent": [],
                    "default": str(proj_a),
                },
            )
            cfg_a = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_A,
                project_root=proj_a,
                data_dir=data_a,
                port=8787,
                login_password="admin-password",
                session_cookie=SESSION_COOKIE_NAME,
                allow_write=False,
                exec_armed=False,
            )
            cfg_b = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_B,
                project_root=proj_b,
                data_dir=data_b,
                port=8787,
                login_password="admin-password",
                session_cookie=SESSION_COOKIE_NAME,
                allow_write=False,
                exec_armed=False,
            )
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            admin_origin = f"http://127.0.0.1:{cfg_a.admin_port}"
            origin_headers = {"Origin": admin_origin, "Sec-Fetch-Site": "same-origin"}
            with TestClient(host_app) as public, TestClient(
                host_app.state.admin_app,
                base_url=admin_origin,
                client=("127.0.0.1", 51000),
            ) as client:
                self.assertEqual(public.get("/admin", follow_redirects=False).status_code, 404)
                login = client.post(
                    "/login", data={"password": cfg_a.login_password}, headers=origin_headers,
                    follow_redirects=False,
                )
                self.assertEqual(login.status_code, 303)
                self.assertIn("gw_admin_session", login.cookies)
                self.assertNotIn(cfg_a.session_cookie, login.cookies)

                # 1) GET /admin?channel=chatgpt 返回 V2 SPA 壳，/admin/live_state?channel=chatgpt 返回通道 B 路径
                r_page_b = client.get("/admin?channel=chatgpt")
                self.assertEqual(r_page_b.status_code, 200)
                self.assertIn('id="gw-v2-root"', r_page_b.text)
                self.assertIn("/admin/static/v2/main.js", r_page_b.text)
                r_state_b = client.get(
                    "/admin/live_state?channel=chatgpt",
                    headers={"X-Gateway-CSRF": "1"},
                )
                self.assertEqual(r_state_b.status_code, 200)
                self.assertEqual(r_state_b.json()["project_root"], str(proj_b))

                api_headers = {**origin_headers, "X-Gateway-CSRF": "1"}

                # 2) 非法 channel 必须返回 400，不得静默落回通道 A
                r_bad_get = client.get("/admin?channel=nonexistent")
                self.assertEqual(r_bad_get.status_code, 400)
                r_bad_post = client.post(
                    "/admin/api/action",
                    json={"op": "toggle_write", "channel": "nonexistent"},
                    headers=api_headers,
                )
                self.assertEqual(r_bad_post.status_code, 400)
                self.assertFalse(cfg_a.allow_write)
                self.assertFalse(cfg_b.allow_write)

                # 3) POST /admin/api/action toggle_write (channel=chatgpt) 仅影响通道 B
                r_tw = client.post(
                    "/admin/api/action",
                    json={"op": "toggle_write", "channel": "chatgpt"},
                    headers=api_headers,
                )
                self.assertEqual(r_tw.status_code, 200)
                self.assertEqual(r_tw.json().get("channel"), "chatgpt")
                self.assertTrue(cfg_b.allow_write)
                self.assertFalse(cfg_a.allow_write)

                # 4) POST /admin/api/action switch (channel=chatgpt) 仅切换通道 B，不污染通道 A 及 projects.json["active"]
                r_sw = client.post(
                    "/admin/api/action",
                    json={"op": "switch", "channel": "chatgpt", "name": "alpha"},
                    headers=api_headers,
                )
                self.assertEqual(r_sw.status_code, 200)
                self.assertEqual(r_sw.json().get("channel"), "chatgpt")
                self.assertEqual(cfg_b.project_root, proj_a)
                self.assertEqual(cfg_a.project_root, proj_a)
                # 切回 beta 再验证 active 不被通道 B 改写为 beta
                r_sw2 = client.post(
                    "/admin/api/action",
                    json={"op": "switch", "channel": "chatgpt", "name": "beta"},
                    headers=api_headers,
                )
                self.assertEqual(r_sw2.status_code, 200)
                self.assertEqual(r_sw2.json().get("channel"), "chatgpt")
                self.assertEqual(cfg_b.project_root, proj_b)
                self.assertEqual(cfg_a.project_root, proj_a)
                self.assertEqual(load_projects(projects_file).get("active"), "alpha")

                # 5) POST /admin/api/action exec_arm (channel=chatgpt) 仅影响通道 B
                r_arm = client.post(
                    "/admin/api/action",
                    json={"op": "exec_arm", "channel": "chatgpt"},
                    headers=api_headers,
                )
                self.assertEqual(r_arm.status_code, 200)
                self.assertEqual(r_arm.json().get("channel"), "chatgpt")
                self.assertTrue(cfg_b.is_exec_armed())
                self.assertFalse(cfg_a.is_exec_armed())

                # 6) 默认不传 channel 仍作用于通道 A
                r_tw_a = client.post(
                    "/admin/api/action",
                    json={"op": "toggle_write"},
                    headers=api_headers,
                )
                self.assertEqual(r_tw_a.status_code, 200)
                self.assertNotIn("channel", r_tw_a.json())
                self.assertTrue(cfg_a.allow_write)

    # P1 收口：server.py + admin.py 跨通道分流与隔离
    def test_admin_routes_isolate_chatgpt_channel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj_a = (base / "proj_a").resolve()
            proj_b = (base / "proj_b").resolve()
            proj_c = (base / "proj_c").resolve()
            data_a = base / "data"
            data_b = base / "data-gpt"
            projects_file = base / "projects.json"
            proj_a.mkdir()
            proj_b.mkdir()
            proj_c.mkdir()
            data_a.mkdir()
            data_b.mkdir()
            save_projects(
                projects_file,
                {
                    "projects": {"alpha": str(proj_a), "beta": str(proj_b), "gamma": str(proj_c)},
                    "active": "alpha",
                    "recent": [],
                    "default": str(proj_a),
                },
            )
            cfg_a = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_A,
                project_root=proj_a,
                data_dir=data_a,
                port=8787,
                login_password="admin-password",
                session_cookie=SESSION_COOKIE_NAME,
            )
            cfg_b = GatewayConfig(
                public_base_url=self.PUBLIC_BASE_B,
                project_root=proj_b,
                data_dir=data_b,
                port=8787,
                login_password="admin-password",
                session_cookie=SESSION_COOKIE_NAME,
            )
            host_app = build_v3_host_app(cfg_a, cfg_b, projects_file=projects_file)
            admin_origin = f"http://127.0.0.1:{cfg_a.admin_port}"
            origin_headers = {"Origin": admin_origin, "Sec-Fetch-Site": "same-origin"}
            with TestClient(host_app) as public, TestClient(
                host_app.state.admin_app,
                base_url=admin_origin,
                client=("127.0.0.1", 51002),
            ) as client:
                self.assertEqual(public.get("/admin", follow_redirects=False).status_code, 404)
                login = client.post(
                    "/login", data={"password": cfg_a.login_password}, headers=origin_headers,
                    follow_redirects=False,
                )
                self.assertEqual(login.status_code, 303)
                self.assertIn("gw_admin_session", login.cookies)
                self.assertNotIn(cfg_a.session_cookie, login.cookies)

                # 1) /admin 与 /admin?channel=chatgpt 均返回 V2 SPA 壳
                r_admin_a = client.get("/admin")
                self.assertEqual(r_admin_a.status_code, 200)
                self.assertIn('id="gw-v2-root"', r_admin_a.text)
                self.assertIn("/admin/static/v2/main.js", r_admin_a.text)

                r_admin_b = client.get("/admin?channel=chatgpt")
                self.assertEqual(r_admin_b.status_code, 200)
                self.assertIn('id="gw-v2-root"', r_admin_b.text)
                self.assertIn("/admin/static/v2/main.js", r_admin_b.text)

                # Only fake the native folder picker, not validation, switching or persistence.
                def pick(path, channel="chatgpt"):
                    with patch("admin.pick_folder", return_value=(str(path), "")) as selected:
                        response = client.post(
                            "/admin/pick_folder", data={"op": "switch", "channel": channel},
                            headers=origin_headers, follow_redirects=False,
                        )
                        if channel == "chatgpt":
                            selected.assert_called_once()
                        else:
                            selected.assert_not_called()
                        return response

                r_sw = pick(proj_c)
                self.assertEqual(r_sw.status_code, 303)
                self.assertEqual(r_sw.headers.get("location"), "/admin?channel=chatgpt")
                self.assertEqual(cfg_b.project_root, proj_c)
                self.assertEqual(cfg_a.project_root, proj_a)
                pdata = load_projects(projects_file)
                self.assertEqual(pdata.get("active"), "alpha")
                self.assertTrue(any(r.get("path") == str(proj_c) for r in pdata.get("recent") or []))

                # Errors must not switch either channel or change the primary active project.
                r_bad_path = pick(base / "does_not_exist")
                self.assertEqual(r_bad_path.status_code, 400)
                self.assertEqual(cfg_b.project_root, proj_c)
                self.assertEqual(cfg_a.project_root, proj_a)
                self.assertEqual(load_projects(projects_file), pdata)
                r_nope_post = pick(proj_b, "nope")
                self.assertEqual(load_projects(projects_file), pdata)
                self.assertEqual(r_nope_post.status_code, 400)
                self.assertEqual(cfg_a.project_root, proj_a)
                self.assertEqual(cfg_b.project_root, proj_c)

    # T10：background.js 纯 v3 单端口（8787）驾驶舱操作路由（真实 vm 执行，不再回落 8782）
    def test_background_js_hot_rollback_400_fallback(self) -> None:
        bg_path = ROOT_DIR / "extension" / "background.js"

        node_bin = require_node()

        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const code = fs.readFileSync(bgPath, "utf8");

async function runScenario(respStatus, respBody) {
  const fetchCalls = [];
  const noopListener = { addListener() {} };

  const sandbox = {
    console,
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
    Date,
    Math,
    JSON,
    Object,
    Boolean,
    String,
    fetch: async (url, options) => {
      const parsedBody = options && options.body ? JSON.parse(options.body) : null;
      fetchCalls.push({ url, method: options && options.method, body: parsedBody });
      return {
        status: respStatus,
        ok: respStatus >= 200 && respStatus < 300,
        json: async () => respBody,
      };
    },
    chrome: {
      cookies: {
        get: async ({ url, name }) => ({ url, name, value: "mock-session-cookie" }),
        set: async (details) => details,
      },
      storage: {
        session: {
          get: async () => ({}),
          set: async () => {},
        },
      },
      runtime: {
        onMessage: noopListener,
        onInstalled: noopListener,
        onStartup: noopListener,
        sendNativeMessage: (_host, _msg, cb) => cb({ ok: true }),
        lastError: null,
      },
      tabs: {
        onUpdated: noopListener,
        update: async () => {},
      },
    },
  };

  vm.createContext(sandbox);
  vm.runInContext(code, sandbox, { filename: bgPath });

  const result = await sandbox.handleCockpitAction("b", { action: "toggle_write", channel: "chatgpt" });
  return { result, fetchCalls };
}

(async () => {
  // 场景 1：纯 v3 单端口，ChatGPT（b）操作直发 8788 并携带 channel=chatgpt，恰好 1 次 fetch
  const s1 = await runScenario(200, { ok: true, allow_write: true });
  assert.strictEqual(s1.fetchCalls.length, 1, "场景1应恰好发起 1 次 fetch");
  assert.strictEqual(s1.fetchCalls[0].url, "http://127.0.0.1:8788/admin/api/action");
  assert.strictEqual(s1.fetchCalls[0].body.channel, "chatgpt");
  assert.strictEqual(s1.result.ok, true);

  // 场景 2：8788 返回 400 未知通道时直接终止，不回落 8782（仍恰好 1 次 fetch）
  const s2 = await runScenario(400, { ok: false, error: "未知通道：chatgpt" });
  assert.strictEqual(s2.fetchCalls.length, 1, "场景2 8788 返回 400 时应直接终止，不回落 8782");
  assert.strictEqual(s2.fetchCalls[0].url, "http://127.0.0.1:8788/admin/api/action");
  assert.strictEqual(s2.fetchCalls[0].body.channel, "chatgpt");
  assert.strictEqual(s2.result.ok, false);

  console.log("T10_VM_OK");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        vm_proc = subprocess.run(
            [node_bin, "-e", js_harness, str(bg_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(vm_proc.returncode, 0, vm_proc.stderr or vm_proc.stdout)
        self.assertIn("T10_VM_OK", vm_proc.stdout)


if __name__ == "__main__":
    unittest.main()
