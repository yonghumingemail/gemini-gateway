"""交互启动与登录任务共享的网关入口。"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import runpy
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from scripts import upgrade_state_backup as lifecycle

ROOT = Path(__file__).resolve().parent
LOCAL = lifecycle.LOCAL


def _validate_https_root_origin(origin: str) -> str:
    """校验 HTTPS 根 origin（允许显式端口 1..65535，拒绝路径、查询参数、片段与 userinfo）。"""
    if not isinstance(origin, str):
        raise ValueError("公网地址必须是 HTTPS 根 origin")
    # 延迟导入 public_url，保持非交互启动日志先重定向再加载副作用模块。
    from public_url import validate_public_base_url

    cleaned = validate_public_base_url(origin)
    parts = urlsplit(cleaned)
    if (
        parts.scheme.lower() != "https"
        or parts.path not in ("", "/")
        or parts.netloc.endswith(":")
    ):
        raise ValueError("公网地址必须是 HTTPS 根 origin")
    if parts.port is not None and not (1 <= parts.port <= 65535):
        raise ValueError("公网地址必须是 HTTPS 根 origin")
    return cleaned


def gateway_args(state, project, origin, ticket=None):
    if origin != LOCAL:
        try:
            validated = _validate_https_root_origin(origin)
        except ValueError as exc:
            raise ValueError("公网地址必须是 HTTPS 根 origin") from exc
        if validated != origin:
            raise ValueError("公网地址必须是 HTTPS 根 origin")
    state = state.resolve()
    args = ["--port", "8787", "--admin-port", "8788", "--project-dir", str(project),
            "--data-dir", str(state / "data"), "--data-dir-b", str(state / "data-gpt"),
            "--projects-file", str(state / "projects.json"), "--public-base-url", origin]
    if ticket:
        args.extend(["--bootstrap-ticket-file", str(ticket)])
    return args


def consume_ticket(path):
    try:
        payload = json.loads(path.read_text("utf-8"))
        url = payload["url"]
        if payload.get("expires_at", float("inf")) <= time.time():
            return lifecycle.ADMIN + "/admin"
    finally:
        path.unlink(missing_ok=True)
    if not isinstance(url, str) or not re.fullmatch(r"http://127\.0\.0\.1:8788/bootstrap#[A-Za-z0-9._~-]+", url):
        raise ValueError("无效的本机引导链接")
    return url


def worker(pid_file, args):
    # Windows venv 的重定向进程 PID 不一定是监听 PID，由实际运行入口的子进程握手。
    def await_acceptance():
        if sys.stdin.buffer.readline() != b"ready\n":
            # 仅退出尚未验收的本次子进程，不通过外部 PID 终止任何服务。
            os._exit(1)

    threading.Thread(target=await_acceptance, daemon=True).start()
    lifecycle.save_json(Path(pid_file), os.getpid())
    sys.argv = [str(ROOT / "main_v3.py"), *args]
    runpy.run_path(sys.argv[0], run_name="__main__")


def start_gateway(state, project, origin, interactive):
    import config as config_mod
    from backend_fingerprint import backend_snapshot

    state = Path(state).resolve()
    config_file = state / "config.local.json"
    # 启动前将同安装根下的旧版 app/config.local.json 安全迁移至 state/config.local.json（绝不覆盖已有目标）。
    config_mod.migrate_legacy_local_config(config_file, app_root=ROOT)
    fingerprint = backend_snapshot(ROOT)["fingerprint"]
    nonce = uuid.uuid4().hex
    ticket = state / (nonce + ".ticket") if interactive else None
    pid_file = state / (nonce + ".pid")
    args = gateway_args(state, project, origin, ticket)
    with (state / "gateway.log").open("ab") as log:
        proc = subprocess.Popen([str(Path(sys.executable).with_name("python.exe")), "-B", "-u", __file__, "--worker", str(pid_file), *args],
                                cwd=ROOT, stdin=subprocess.PIPE, stdout=log, stderr=log,
                                env=dict(os.environ, PYTHONUTF8="1", GATEWAY_SESSION_COOKIE="gw_auth",
                                         GW_STATE_DIR=str(state),
                                         GATEWAY_CONFIG_FILE=str(config_file)),
                                creationflags=subprocess.CREATE_NO_WINDOW)
    accepted = False
    url = None
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError("网关提前退出，请检查 state/gateway.log")
            if pid_file.exists() and (not ticket or ticket.exists()):
                pid = lifecycle.read_record(pid_file)
                try:
                    identity = lifecycle.health(origin)
                except (OSError, http.client.HTTPException, ValueError, RuntimeError):
                    time.sleep(.35)
                    continue
                if (identity["pid"] != pid or identity["boot_py_fingerprint"] != fingerprint
                        or lifecycle.listeners() != {8787: pid, 8788: pid}):
                    raise RuntimeError("监听进程或后端指纹不匹配")
                if ticket:
                    url = consume_ticket(ticket)
                lifecycle.save_json(state / "instance.json", dict(identity, origin=origin))
                proc.stdin.write(b"ready\n")
                proc.stdin.flush()
                accepted = True
                return url
            time.sleep(.2)
        raise RuntimeError("等待双端口健康检查或引导票超时")
    finally:
        proc.stdin.close()
        if not accepted:
            try:
                proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        pid_file.unlink(missing_ok=True)
        if ticket:
            ticket.unlink(missing_ok=True)


def public_request(host, path):
    conn = http.client.HTTPSConnection(host, timeout=4)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.read(65536) if response.status == 200 else b""
    finally:
        conn.close()


def check_public(origin):
    parts = urlsplit(origin)
    host = parts.netloc if parts.port is not None else parts.hostname
    for suffix in ("", "/gpt"):
        path = "/.well-known/oauth-authorization-server"
        for endpoint in dict.fromkeys((path + suffix, suffix + path)):
            code, body = public_request(host, endpoint)
            if code != 200 or json.loads(body).get("issuer", "").rstrip("/") != origin + suffix:
                raise RuntimeError("OAuth issuer 校验失败")
        if public_request(host, suffix + "/mcp")[0] != 401:
            raise RuntimeError("匿名 MCP 未返回 401")


def probe_background(origin):
    # DNS 查询也可能阻塞，给整个后台检查设置硬上限。
    timer = threading.Timer(80, lambda: os._exit(2))
    timer.daemon = True
    timer.start()
    for delay in (0, 3, 8, 15):
        time.sleep(delay)
        try:
            check_public(origin)
        except (OSError, ValueError, RuntimeError, http.client.HTTPException):
            continue
        print("公网双通道 OAuth 与匿名 MCP 检查通过")
        return
    raise RuntimeError("公网检查未通过，请核对 Funnel 和 OAuth 配置")


def enable_tailscale():
    import public_url as public
    if not public.tailscale_exe():
        subprocess.run(["winget.exe", "install", "--id", "Tailscale.Tailscale", "--exact"],
                       timeout=300, check=True)
    if not public.tailscale_exe():
        raise RuntimeError("安装后仍未找到 Tailscale")
    if not public.detect_tailscale_dns_name():
        public.login_tailscale()
    return public.detect_tailscale_base_url_with_retry()


def _no_browser_enabled() -> bool:
    """无头 CI 或自动化场景下通过 GW_NO_BROWSER=1/true/yes 禁止拉起默认浏览器。"""
    return os.environ.get("GW_NO_BROWSER", "").strip().lower() in ("1", "true", "yes")


def _configured_origin(state: Path) -> str:
    """读取 env 或 state/config.local.json 中的 public_base_url，无效时安全回退 LOCAL。"""
    raw = os.environ.get("GATEWAY_PUBLIC_BASE_URL", "")
    source = "GATEWAY_PUBLIC_BASE_URL"
    if not raw.strip():
        source = "config.local.json"
        cfg_path = Path(state) / "config.local.json"
        try:
            if cfg_path.is_file():
                data = json.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("public_base_url"), str):
                    raw = data["public_base_url"]
        except (OSError, ValueError):
            print("警告：无法读取 config.local.json 中的 public_base_url，回退本机地址")
            return LOCAL
    candidate = raw.strip().rstrip("/")
    if not candidate or candidate == LOCAL:
        return LOCAL
    try:
        return _validate_https_root_origin(candidate)
    except ValueError:
        print(f"警告：{source} 中的 public_base_url 不是有效的 HTTPS 根 origin，回退本机地址")
        return LOCAL


def open_admin(url):
    if _no_browser_enabled():
        return
    target = url or lifecycle.ADMIN + "/admin"
    try:
        os.startfile(target)
    except OSError as exc:
        # 浏览器拉起失败不应中断启动交接，避免 setup.ps1 误入回滚并卡死在 STOP_FAILED (41)。
        # 禁止打印 target 或异常原文，防止一次性引导票据（/bootstrap#<ticket>）泄露到控制台或日志。
        detail = type(exc).__name__
        winerror = getattr(exc, "winerror", None)
        if winerror is not None:
            detail = f"{detail}, winerror={winerror}"
        elif exc.errno is not None:
            detail = f"{detail}, errno={exc.errno}"
        print(f"警告：无法打开默认浏览器（{detail}），请手动访问管理台：{lifecycle.ADMIN}/admin")


def launch(state, options):
    import public_url as public
    from folder_picker import resolve_project

    running = lifecycle.current_instance(state)
    active = public.probe_funnel_active(force_refresh=True)
    if active is None and public.tailscale_exe():
        try:
            active = public.serve_config_matches_funnel(public.serve_config(), 8787)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            print("警告：无法排除既有持久 Funnel 转发")
    if active:
        print("警告：已有持久 Funnel 转发到 8787，-SkipFunnel 也不会关闭此映射")
    if running:
        print("本安装的双通道网关已运行")
        if options is not None and options.interactive and not _no_browser_enabled():
            open_admin(None)
        return
    project = resolve_project(
        state / "projects.json",
        options.project_dir,
        interactive=options.interactive,
        protected_root=state.parent,
        project_source=getattr(options, "project_source", ""),
    )
    preferences = state / "launch.json"
    try:
        previous = lifecycle.read_record(preferences)
    except (OSError, ValueError):
        print("无法读取启动偏好，按未授权公网处理")
        previous = {}
    if not isinstance(previous, dict):
        previous = {}
    consent = previous.get("funnel_consent")
    origin = options.recover_origin or LOCAL
    setup_public = False
    funnel_enabled = False
    if not options.recover_origin and not options.skip_funnel:
        # 旧版会自动写 local=False，不能将它当成用户同意。授权仅适用于确认过的域名。
        if consent is True and public.tailscale_exe():
            detected = public.detect_tailscale_base_url()
            if detected and detected == previous.get("origin"):
                origin = detected
                funnel_enabled = True
    # 未指定恢复地址且未启用已授权 Funnel 时，沿用 env/config.local.json，避免被 CLI 默认 LOCAL 覆盖。
    if not options.recover_origin and origin == LOCAL:
        origin = _configured_origin(state)
    if not options.recover_origin and not options.skip_funnel:
        if origin == LOCAL and options.interactive and not (options.installing and consent is False):
            try:
                answer = input("是否安装或登录 Tailscale 并启用公网 Funnel？[y/N] ").strip().lower()
            except EOFError:
                answer = ""
            setup_public = answer in ("y", "yes")
            if not setup_public:
                consent = False if answer in ("n", "no") else None
    # 登录前仅验证本机服务。可能等待数分钟的启动阶段不申请一次性票。
    bootstrap = options.interactive and not setup_public and not options.recover_origin
    url = start_gateway(state, project, origin, bool(bootstrap))
    print("本机双通道健康检查通过，管理台仅监听 127.0.0.1:8788")
    if options.recover_origin:
        return
    if setup_public:
        url = None
        try:
            new_origin = enable_tailscale()
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            new_origin = ""
        if new_origin:
            lifecycle.stop_instance(state)
            try:
                url = start_gateway(state, project, new_origin, True)
                origin = new_origin
                consent = True
                funnel_enabled = True
            except (OSError, ValueError, RuntimeError):
                print("公网模式未通过校验，恢复本机模式")
                url = start_gateway(state, project, LOCAL, True)
        else:
            print("未完成 Tailscale 配置，本机服务继续运行")
    if options.interactive:
        if not _no_browser_enabled():
            open_admin(url)
        if origin == LOCAL:
            consent = False if options.skip_funnel or consent is False else None
        lifecycle.save_json(preferences, {"local": origin == LOCAL, "bootstrapped": True,
                                          "origin": origin, "funnel_consent": consent})
    if funnel_enabled and origin != LOCAL:
        try:
            public.ensure_funnel(urlsplit(origin).hostname, state / "funnel.json")
            if public.probe_funnel_active(force_refresh=True) is False:
                raise RuntimeError("Funnel 未生效")
            with (state / "autostart.log").open("ab") as log:
                subprocess.Popen([sys.executable, "-B", "-u", __file__, "--probe", origin],
                                 cwd=state, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                 creationflags=subprocess.CREATE_NO_WINDOW)
            print("公网验证已在后台启动，结果见 state/autostart.log")
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            print("警告：无法确认 Funnel 或 443 已有冲突，保留现有映射，请检查 Tailscale")


def main():
    if sys.argv[1:2] == ["--worker"]:
        return worker(sys.argv[2], sys.argv[3:])
    if sys.argv[1:2] == ["--probe"]:
        return probe_background(sys.argv[2])
    parser = argparse.ArgumentParser()
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--skip-funnel", action="store_true")
    parser.add_argument("--project-dir", default="")
    parser.add_argument("--project-source", choices=("", "arg", "env", "stored", "picked"), default="")
    parser.add_argument("--recover-origin")
    parser.add_argument("--installing", action="store_true")
    options = parser.parse_args()
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    state = (Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local") / "GeminiGateway/state"
    installed = lifecycle.read_record(state / "installation.json")
    if (ROOT != state.parent / "app" or installed.get("app") != str(ROOT)
            or not installed.get("id") or (ROOT / ".install-id").read_text("utf8") != installed["id"]):
        raise RuntimeError("请先从解压目录运行 Install.cmd")
    if not options.interactive:
        sys.stdout = sys.stderr = (state / "autostart.log").open("a", encoding="utf8", buffering=1)
    if options.installing:
        launch(state, options)
    else:
        import msvcrt
        with (state / "install.lock").open("a+b") as lock:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            launch(state, options)


if __name__ == "__main__":
    main()
