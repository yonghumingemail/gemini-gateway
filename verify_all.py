"""网关完整验收：登录门槛 → OAuth → MCP 工具 → 错误路径（支持 A/B 双通道）。

用法：先启动网关，再跑本脚本。全部通过返回 0。
示例：
  .venv\\Scripts\\python.exe verify_all.py --channel a
  .venv\\Scripts\\python.exe verify_all.py --channel b --no-register
"""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import secrets
import sqlite3
import sys
import urllib.parse

import httpx

DEFAULT_ORIGIN = "http://127.0.0.1:8787"
ADMIN = "http://127.0.0.1:8788"
ORIGIN = os.environ.get("GATEWAY_BASE", DEFAULT_ORIGIN).rstrip("/")
BASE = ORIGIN
DISPATCH_TOOLS = ("dispatch_task", "get_task_status", "interrupt_task")
REDIRECT = "http://127.0.0.1:9999/cb"
ROOT = pathlib.Path(__file__).resolve().parent

ok_count = 0
fail_count = 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Gemini Gateway 在线端到端验收脚本（支持通道 A / 通道 B）"
    )
    parser.add_argument("--state-dir", type=pathlib.Path, help="包含 data 和 data-gpt 的状态目录")
    parser.add_argument(
        "--channel",
        choices=("a", "b"),
        default="a",
        help="目标通道：a（Gemini 根路径，默认）或 b（ChatGPT /gpt 通道）",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="网关根地址（默认读取 GATEWAY_BASE 环境变量，否则 http://127.0.0.1:8787）",
    )
    parser.add_argument(
        "--no-register",
        action="store_true",
        help="避免调用 POST /register 污染 OAuth 客户端存储（StateDB / 旧版 clients.json）；若无可复用的 verify 客户端，返回 partial（退出码 2）",
    )
    parser.add_argument(
        "--with-dispatch",
        action="store_true",
        help="同时验收本地 Agent 派发三工具（dispatch_task/get_task_status/interrupt_task）",
    )
    parser.add_argument(
        "--expected-project",
        type=pathlib.Path,
        default=None,
        help="可选：严格校验 list_files 返回的 project_root 规范路径等于该目录",
    )
    parser.add_argument(
        "--expected-file",
        default="",
        help="可选：严格校验目标项目内该相对路径文件可读（不静默回退到其他文件）",
    )
    parser.add_argument(
        "--expected-contains",
        default="",
        help="可选：严格校验读取到的文件内容包含本次唯一标记文本",
    )
    return parser.parse_args(argv)


def resolve_state_dir(explicit: pathlib.Path | None) -> pathlib.Path:
    override = explicit or os.environ.get("GW_STATE_DIR", "").strip()
    if override:
        return pathlib.Path(override).resolve()
    local = os.environ.get("LOCALAPPDATA", "").strip()
    installed = (pathlib.Path(local) if local else pathlib.Path.home() / "AppData/Local") / "GeminiGateway/state"
    return installed if (installed / "data/credentials.json").is_file() else ROOT


def resolve_endpoints(origin: str | None = None, channel: str = "a") -> tuple[str, str]:
    """根据根地址与通道返回 (root_origin, channel_base)。"""
    raw = origin if origin is not None else os.environ.get("GATEWAY_BASE", DEFAULT_ORIGIN)
    from public_url import validate_public_base_url
    raw = validate_public_base_url(raw.strip().rstrip("/") or DEFAULT_ORIGIN)
    if urllib.parse.urlsplit(raw).path not in (("", "/gpt") if channel == "b" else ("",)):
        raise ValueError("--base 必须为网关根地址")
    if channel == "b":
        root_origin = raw[:-4] if raw.endswith("/gpt") else raw
        return root_origin, f"{root_origin}/gpt"
    return raw, raw


def _find_reusable_verify_client(
    root: pathlib.Path, channel: str, redirect_uri: str = REDIRECT
) -> str:
    """在 --no-register 模式下尝试从本地持久化存储查找已有 verify 客户端。"""
    def matches(info: dict) -> bool:
        return (
            isinstance(info, dict)
            and info.get("client_name") == "verify"
            and redirect_uri in (info.get("redirect_uris") or [])
        )

    channel_id = "chatgpt" if channel == "b" else "gemini"
    db_path = root / "data" / "v3_state.db"
    if db_path.exists():
        try:
            conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
            try:
                rows = conn.execute(
                    "SELECT client_id, payload_json FROM oauth_clients WHERE channel_id = ?",
                    (channel_id,),
                ).fetchall()
            finally:
                conn.close()
            for cid, payload_raw in rows:
                try:
                    info = json.loads(payload_raw)
                except Exception:
                    continue
                if matches(info):
                    return str(cid)
        except Exception:
            pass

    cand_files = [root / "data" / "clients.json"]
    if channel == "b":
        cand_files.insert(0, root / "data-gpt" / "clients.json")
    for cf in cand_files:
        if not cf.exists():
            continue
        try:
            raw = json.loads(cf.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(raw, dict):
            for cid, info in raw.items():
                if matches(info):
                    return str(info.get("client_id") or cid)
    return ""


def check(label: str, cond: bool, detail: str = "") -> None:
    global ok_count, fail_count
    if cond:
        ok_count += 1
        print(f"  [PASS] {label}")
    else:
        fail_count += 1
        print(f"  [FAIL] {label}  {detail}")


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    return verifier, challenge


def parse_sse(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        try:
            obj = json.loads(line[5:].strip())
        except json.JSONDecodeError:
            continue
        if "result" in obj:
            out = obj["result"]
        elif "error" in obj:
            out = obj
    return out


def _verify_metadata(client, channel):
    suffix = "/gpt" if channel == "b" else ""
    for kind in ("oauth-authorization-server", "oauth-protected-resource"):
        path = f"/.well-known/{kind}"
        for url in dict.fromkeys((ORIGIN + path + suffix, BASE + path)):
            response = client.get(url)
            check(f"{kind} 元数据返回 200", response.status_code == 200, f"HTTP {response.status_code}")
            if response.status_code == 200 and kind == "oauth-authorization-server":
                issuer = response.json().get("issuer", "").rstrip("/")
                check("issuer 路径与通道匹配", urllib.parse.urlsplit(issuer).path == suffix and bool(issuer))


def _authorization(client_id: str, challenge: str, redirect: str = REDIRECT) -> dict:
    return {
        "response_type": "code", "client_id": client_id, "redirect_uri": redirect,
        "scope": "gateway", "code_challenge": challenge, "code_challenge_method": "S256",
    }


def _summary(*, complete: bool = False) -> int:
    status = "complete" if complete else "partial"
    print(f"\n===== {status} 通过 {ok_count} 项，失败 {fail_count} 项 =====")
    return 1 if fail_count else (0 if complete else 2)


def main(argv: list[str] | None = None) -> int:
    global BASE, ORIGIN, ok_count, fail_count
    ok_count = 0
    fail_count = 0

    args = parse_args(argv)
    channel = args.channel
    ORIGIN, BASE = resolve_endpoints(args.base, channel)
    state = resolve_state_dir(args.state_dir)
    password = os.environ.get("GATEWAY_LOGIN_PASSWORD") or json.loads(
        (state / "data/credentials.json").read_text(encoding="utf-8-sig")
    )["login_password"]
    print(f"目标通道 {channel.upper()}  BASE={BASE}")
    # Cookie 没有端口隔离，必须分开管理两个客户端，禁用代理和重定向。
    with httpx.Client(follow_redirects=False, timeout=10, trust_env=False) as client:
        _verify_metadata(client, channel)
        path = "/gpt/authorize" if channel == "b" else "/authorize"
        query = urllib.parse.urlencode(_authorization("verify", pkce()[1]))
        page = client.get(f"{BASE}/authorize?{query}")
        embedded = (page.status_code == 200 and 'name="password"' in page.text
                    and f'action="{path}"' in page.text)
        check("OAuth 入口显示本通道内嵌登录页", embedded, f"HTTP {page.status_code}")
        if not embedded or fail_count:
            return _summary()
        headers = {"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin"}
        bad = client.post(f"{BASE}/authorize", data={"password": "wrong"}, headers=headers)
        check("错误口令返回 401", bad.status_code == 401, f"HTTP {bad.status_code}")
        good = client.post(f"{BASE}/authorize", data={"password": password, "next": query}, headers=headers)
        check("OAuth 登录返回本通道", good.status_code == 303
              and good.headers.get("location", "").partition("?")[0] == path and "gw_auth" in client.cookies)
        with httpx.Client(follow_redirects=False, timeout=10, trust_env=False) as admin:
            _verify_admin(admin, password, channel)
        if fail_count:
            return _summary()
        return _verify_session(client, args, state)


def _norm_project_path(raw: str | pathlib.Path) -> str:
    """将项目根目录规范化为可跨大小写/斜杠比对的绝对路径。"""
    return os.path.normcase(str(pathlib.Path(raw).resolve()))


def _norm_rel(raw: str) -> str:
    rel = raw.replace("\\", "/").lstrip("/")
    while rel.startswith("./"):
        rel = rel[2:].lstrip("/")
    return rel


def _verify_project_and_sample(call, args) -> str:
    """校验当前项目目录、样例文件与可选唯一标记，返回用于后续工具验收的相对路径。"""
    listed = call(10, "list_files", {"max_depth": 1})
    check("list_files 成功", listed.get("ok") is True, str(listed)[:200])
    check("list_files 返回条目", (listed.get("count") or 0) > 0)

    raw_root = str(listed.get("root") or "").strip()
    expected_project = getattr(args, "expected_project", None)
    if expected_project:
        actual_norm = _norm_project_path(raw_root) if raw_root else ""
        expected_norm = _norm_project_path(expected_project)
        check(
            "list_files 项目根目录与 --expected-project 一致",
            bool(raw_root) and actual_norm == expected_norm,
            f"期望 {expected_norm}，实际 {actual_norm or '<empty>'}",
        )

    # 项目目录是运行参数，不能假定有 config.py；未指定 --expected-file 时优先挑非空非敏感文件
    from path_guard import is_sensitive_path
    listed_root = pathlib.Path(raw_root or ".")
    expected_file = _norm_rel(str(getattr(args, "expected_file", "") or ""))
    expected_contains = str(getattr(args, "expected_contains", "") or "")
    sample = ""
    fallback_sample = ""
    sensitive_sample = ""
    listed_files: set[str] = set()
    for entry in listed.get("entries") or []:
        if entry.get("type") != "file":
            continue
        rel = _norm_rel(str(entry.get("path", "")))
        listed_files.add(rel)
        if is_sensitive_path(listed_root, listed_root / rel):
            if not sensitive_sample:
                sensitive_sample = rel
            continue
        if not fallback_sample:
            fallback_sample = rel
        size = entry.get("size")
        if not sample and isinstance(size, int) and size > 0:
            sample = rel
    if not sample:
        sample = fallback_sample

    if expected_file:
        if "/" not in expected_file:
            check(
                f"目录包含预期文件({expected_file})",
                expected_file in listed_files,
                f"实际文件：{sorted(listed_files)[:10]}",
            )
        sample = expected_file

    if sensitive_sample:
        blocked = call(109, "read_file", {"rel_path": sensitive_sample, "start_line": 1, "end_line": 2})
        check(f"敏感文件({sensitive_sample})被拦截", blocked.get("ok") is False, str(blocked)[:200])
    check("目录里能找到可读文件", bool(sample), "没有文件可用")
    end_line = 20 if expected_contains else 2
    read = call(11, "read_file", {"rel_path": sample, "start_line": 1, "end_line": end_line})
    check("read_file 成功", read.get("ok") is True, str(read)[:200])
    content = read.get("content") or ""
    if expected_contains:
        check(
            "read_file 包含预期唯一标记",
            read.get("ok") is True and expected_contains in content,
            f"未在 {sample} 中找到预期标记",
        )
    else:
        check("read_file 有内容", bool(content.strip()) or read.get("total_lines") == 0)
    return sample


def _verify_admin(admin, password, channel):
    headers = {"Origin": ADMIN, "Sec-Fetch-Site": "same-origin"}
    login = admin.post(f"{ADMIN}/login", data={"password": password, "next": "/admin"}, headers=headers)
    valid = login.status_code == 303 and "gw_admin_session" in admin.cookies and "gw_auth" not in admin.cookies
    check("本机登录取得独立管理会话", valid, f"HTTP {login.status_code}")
    if valid:
        live = admin.get(f"{ADMIN}/admin/live_state", headers={**headers, "X-Gateway-CSRF": "1"},
                         params={"channel": "chatgpt" if channel == "b" else "gemini"})
        check("管理台返回通道状态", live.status_code == 200 and isinstance(live.json(), dict),
              f"HTTP {live.status_code}")


def _verify_session(client, args, state):
    channel = args.channel
    # ---------- 3. 动态注册 ----------
    print("\n== 3. 动态客户端注册 ==")
    if args.no_register:
        client_id = _find_reusable_verify_client(state, channel)
        if client_id:
            print(f"  [SKIP] --no-register 已启用，复用已有 verify 客户端: {client_id}")
        else:
            print("  [SKIP] --no-register 已启用且未找到可复用的 verify 客户端，跳过 OAuth 注册与 MCP 会话步骤")
            return _summary()
    else:
        reg = client.post(
            f"{BASE}/register",
            json={
                "client_name": "verify",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        check("注册返回 201", reg.status_code == 201, f"HTTP {reg.status_code}")
        if reg.status_code != 201:
            return _summary()
        client_id = reg.json().get("client_id", "")
        check("返回 client_id", bool(client_id))
        check("未签发 client_secret", not reg.json().get("client_secret"))

    # ---------- 4. redirect_uri 必须精确匹配 ----------
    print("\n== 4. redirect_uri 精确匹配 ==")
    _, c1 = pkce()
    params = _authorization(client_id, c1, "https://example.com/cb/evil")
    evil = client.get(f"{BASE}/authorize", params=params)
    loc = evil.headers.get("location", "")
    check("非法 redirect_uri 不发 code", "code=" not in loc)

    # ---------- 5. 授权码 + Consent 确认 + PKCE ----------
    print("\n== 5. 授权码流程 ==")
    v2, c2 = pkce()
    auth_params = {**_authorization(client_id, c2), "state": "verify-state"}
    consent = client.get(f"{BASE}/authorize", params=auth_params)
    check("授权前置返回 200 Consent 确认页", consent.status_code == 200, f"实际 {consent.status_code}")
    m_csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', consent.text)
    csrf_token = m_csrf.group(1) if m_csrf else ""
    check("Consent 页包含一次性 csrf_token", bool(csrf_token))
    expected_action = "/gpt/authorize/approve" if channel == "b" else "/authorize/approve"
    check(
        f"Consent 表单 action 为 {expected_action}",
        f'action="{expected_action}"' in consent.text,
    )
    auth = client.post(
        f"{BASE}/authorize/approve",
        data={**auth_params, "csrf_token": csrf_token},
        headers={"Origin": ORIGIN},
    )
    check("Consent 确认后返回 302", auth.status_code == 302, f"实际 {auth.status_code}")
    location = auth.headers.get("location", "")
    q = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
    check("拿到 code", "code" in q)
    check("state 原样回传", q.get("state", [""])[0] == "verify-state")
    code = q.get("code", [""])[0]

    def exchange(verifier: str) -> httpx.Response:
        data = {
            "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
            "client_id": client_id, "code_verifier": verifier,
        }
        return client.post(f"{BASE}/token", data=data)

    # 错误的 verifier 必须被 SDK 拒绝
    v3, _ = pkce()
    wrong = exchange(v3)
    check("错误 code_verifier 被拒绝", wrong.status_code != 200, f"实际 {wrong.status_code}")

    # 正确 verifier 换票
    tok = exchange(v2)
    check("正确 verifier 换取 token", tok.status_code == 200, f"HTTP {tok.status_code}")
    if tok.status_code != 200:
        return _summary()
    access = tok.json()["access_token"]
    check("token_type 为 Bearer", tok.json().get("token_type") == "Bearer")
    check("token 带过期时间", int(tok.json().get("expires_in") or 0) > 0)

    # 同一 code 不能二次使用（防重放）
    reuse = exchange(v2)
    check("同一 code 二次换取被拒绝", reuse.status_code != 200, f"实际 {reuse.status_code}")

    # ---------- 6. 带 token 调 MCP ----------
    print("\n== 6. MCP 会话与工具 ==")
    headers = {
        "Authorization": f"Bearer {access}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    # 回归：FastMCP 的 DNS rebinding 防护在 transport_security=None 时只放行
    # localhost，公网 Host 会被判 421。Gemini 经 Funnel relay 进来时 Host 是
    # 公网域名，被拦后前端表现为「无法连接到此服务器」，而 /token 其实早已成功。
    as_meta = client.get(f"{BASE}/.well-known/oauth-authorization-server").json()
    check(
        "AS 元数据声明公开客户端 auth_methods == ['none']",
        as_meta.get("token_endpoint_auth_methods_supported") == ["none"],
        str(as_meta.get("token_endpoint_auth_methods_supported")),
    )
    issuer = as_meta["issuer"]
    public_host = urllib.parse.urlsplit(issuer).hostname or ""
    def rpc(
        method: str, idx: int | None = None, params: dict | None = None, *,
        timeout: int = 20, extra_headers: dict | None = None,
    ) -> httpx.Response:
        payload = {"jsonrpc": "2.0", "method": method}
        if idx is not None:
            payload["id"] = idx
        if params is not None:
            payload["params"] = params
        return httpx.post(
            f"{BASE}/mcp", headers={**headers, **(extra_headers or {})},
            json=payload, timeout=timeout, trust_env=False,
        )

    host_probe = rpc("tools/list", 99, extra_headers={"Host": public_host})
    check(
        f"公网 Host({public_host}) 未被判 421",
        host_probe.status_code != 421,
        f"实际 {host_probe.status_code}",
    )

    init = rpc("initialize", 1, {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "verify", "version": "1"},
    })
    check("initialize 返回 200", init.status_code == 200, f"实际 {init.status_code}")
    check("协议版本协商为 2025-11-25", "2025-11-25" in init.text, init.text[:200])

    sid = init.headers.get("mcp-session-id", "")
    if sid:
        headers["mcp-session-id"] = sid
        rpc("notifications/initialized", timeout=10)

    def call(idx: int, name: str, args: dict) -> dict:
        resp = rpc("tools/call", idx, {"name": name, "arguments": args}, timeout=90)
        body = parse_sse(resp.text)
        content = body.get("content") or []
        raw = content[0].get("text", "") if content else "{}"
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {"_raw": raw}

    tools = parse_sse(rpc("tools/list", 2).text).get("tools") or []
    names = [tool.get("name") for tool in tools]
    tools_map = dict(zip(names, tools))

    def inline_schemas(keys: tuple[str, ...]) -> bool:
        return all("$ref" not in json.dumps(tools_map.get(k) or {}) for k in keys)

    core = {
        "list_projects", "read_files", "outline_file", "edit_file", "batch_edit", "undo_edit",
        "write_file", "list_verify_profiles", "run_verify", "workspace_snapshot", "git_inspect",
    }
    check("工具数量 >= 24", len(names) >= 24, str(names))
    check("核心直写/批量/撤回/大纲/验收/跨项目/快照工具已暴露", core.issubset(names), str(names))
    check(
        "编辑/批量工具 Schema 无 $ref（兼容网页端 MCP）",
        inline_schemas(("edit_file", "batch_edit", "read_files", "search_files")), "schema 含 $ref",
    )
    with_dispatch = bool(args.with_dispatch)
    if with_dispatch and "dispatch_task" in names:
        check(
            "独立派发工具已启用且无旧版 resolve_decision（--with-dispatch）",
            set(DISPATCH_TOOLS).issubset(names) and "resolve_decision" not in names, str(names),
        )
        check("独立派发工具 Schema 无 $ref（兼容网页端 MCP）", inline_schemas(DISPATCH_TOOLS), "dispatch schema 含 $ref")
    elif not with_dispatch:
        check("本地 Agent 派发工具默认关闭", set(DISPATCH_TOOLS).isdisjoint(names), str(names))

    sample = _verify_project_and_sample(call, args)

    outlined = call(111, "outline_file", {"rel_path": sample})
    check("outline_file 成功", outlined.get("ok") is True, str(outlined)[:200])

    batch_read = call(113, "read_files", {"files": [{"path": sample, "start_line": 1, "end_line": 3}]})
    check("read_files 成功", batch_read.get("ok") is True and batch_read.get("ok_count") == 1, str(batch_read)[:200])

    vp = call(112, "list_verify_profiles", {})
    check("list_verify_profiles 成功", vp.get("ok") is True, str(vp)[:200])

    # 越权路径必须被拒
    escape = call(12, "read_file", {"rel_path": "../../../etc/passwd", "start_line": 1})
    check("越权路径被拒绝", escape.get("ok") is False, str(escape)[:200])

    # 越界/敏感写入必须被网关拦下
    bad_esc = call(13, "write_file", {"rel_path": "../../../evil.txt", "content": "nope"})
    check("越界 write_file 被拒绝", bad_esc.get("ok") is False, str(bad_esc)[:200])

    bad_git = call(14, "write_file", {"rel_path": ".git/config", "content": "nope", "overwrite": True})
    check("写入 .git 被拒绝", bad_git.get("ok") is False, str(bad_git)[:200])

    bad_env = call(15, "write_file", {"rel_path": ".env", "content": "K=V", "overwrite": True})
    check("写入敏感文件 .env 被拒绝", bad_env.get("ok") is False, str(bad_env)[:200])

    if "dispatch_task" in names:
        status = call(16, "get_task_status", {})
        check("get_task_status 调用成功", status.get("ok") is True, str(status)[:300])
        bad = call(
            17,
            "dispatch_task",
            {
                "title": "probe",
                "goal": "probe",
                "allowed_write_files": ["../../../evil.txt"],
            },
        )
        check(
            "未授权/越界 dispatch_task 返回明确 error_code 被拒绝",
            bad.get("ok") is False and bool(bad.get("error_code") or bad.get("code")),
            str(bad)[:200],
        )
    elif with_dispatch:
        # 当前在线实例处于默认关闭态时，使用独立进程内应用完成 --with-dispatch 双模式验收（不重启在线 8787）
        import asyncio
        import tempfile
        from config import GatewayConfig
        from server import build_app

        async def _verify_dispatch_inprocess() -> None:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                td_path = pathlib.Path(td)
                proj = td_path / "proj"
                data_d = td_path / "data"
                proj.mkdir()
                data_d.mkdir()
                pf = td_path / "projects.json"
                target = str(proj.resolve())
                projects = {"projects": {"main": target}, "active": "main", "recent": [], "default": target}
                pf.write_text(json.dumps(projects), encoding="utf-8")
                cfg = GatewayConfig(
                    public_base_url="http://127.0.0.1:8787",
                    project_root=proj.resolve(),
                    data_dir=data_d,
                    login_password="verify-pw",
                    allow_write=True,
                    exec_armed=False,
                    enable_dispatch=True,
                )
                app = build_app(cfg, projects_file=pf)
                mcp = app.state.mcp
                dtools = {t.name: t for t in await mcp.list_tools()}
                check(
                    "[with-dispatch] 暴露独立派发三工具且无 resolve_decision",
                    set(DISPATCH_TOOLS).issubset(dtools)
                    and "resolve_decision" not in dtools,
                    str(sorted(dtools.keys())),
                )
                check(
                    "[with-dispatch] 派发三工具 Schema 无 $ref",
                    all("$ref" not in json.dumps(dtools[k].inputSchema) for k in DISPATCH_TOOLS),
                )
                res_st = await mcp.call_tool("get_task_status", {})
                st_obj = json.loads(res_st[0].text)
                check("[with-dispatch] get_task_status 返回 ok=True", st_obj.get("ok") is True, str(st_obj))
                res_unarmed = await mcp.call_tool("dispatch_task", {"prompt": "test", "preset": "claude"})
                unarmed_obj = json.loads(res_unarmed[0].text)
                check(
                    "[with-dispatch] 未 exec_armed 时 dispatch_task 返回 EXEC_NOT_ARMED",
                    unarmed_obj.get("ok") is False and unarmed_obj.get("error_code") == "EXEC_NOT_ARMED",
                    str(unarmed_obj),
                )

        asyncio.run(_verify_dispatch_inprocess())

    return _summary(complete=True)


if __name__ == "__main__":
    sys.exit(main())
