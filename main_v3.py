# === FILE: main_v3.py ===
"""单进程双通道：公网 MCP/OAuth/health 与独立本机管理监听。"""
from __future__ import annotations

import argparse
import asyncio
import copy
import logging
from dataclasses import replace
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from native_build import prepare_dev_native, startup_native_status

# An emergency CLI launch must prevent stale native functions from being cached
# by the filesystem, redaction and indexing modules before they are imported.
_CLI_NATIVE_STATUS = None
if __name__ == "__main__":
    emergency = "--allow-pure-python" in sys.argv[1:]
    if not emergency:
        prepare_dev_native()
    _CLI_NATIVE_STATUS = startup_native_status(allow_pure_python=emergency)

import uvicorn

from config import (
    GatewayConfig,
    SESSION_COOKIE_NAME,
    UVICORN_GRACEFUL_SHUTDOWN_S,
    UVICORN_KEEP_ALIVE_S,
    load_allow_write,
    load_config,
    load_local_config,
    load_writable_projects,
    resolve_auto_kill_anomalies,
    resolve_exec_armed,
    resolve_job_timeout_max_s,
    resolve_local_config_path,
    validate_channel_config_partition,
)
import gw_logging
from gateway_host import PREFIX, build_v3_host_app


def _build_channel_b_url(base_url: str, prefix: str = PREFIX) -> str:
    # load_config 已校验 scheme、端口、userinfo、query、fragment；不能允许路径二次派生。
    if urlsplit(base_url).path not in ("", "/") or "\\" in base_url:
        raise ValueError("--public-base-url 必须是根 origin，不能包含 /gpt 或其他路径")
    return base_url.rstrip("/") + prefix


def _port(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("端口必须在 1–65535 之间")
    return port


def _resolve_startup_project(config: GatewayConfig, explicit: str | None) -> Path | None:
    """未指定项目时优先使用清单的合法默认项；首次启动可以没有项目。"""
    from admin.projects_store import load_projects, resolve_project_root_path

    if explicit is not None:
        project, error = resolve_project_root_path(explicit, config=config)
        if error:
            raise ValueError(error)
        return project

    path = config.projects_file or Path(__file__).resolve().with_name("projects.json")
    manifest = load_projects(path)
    entries = manifest["projects"]
    default = manifest["default"]
    preferred = entries.get(default, default) if default else entries.get(manifest["active"], "")
    logger = logging.getLogger("main_v3")
    if preferred or default:
        project, error = resolve_project_root_path(preferred, config=config)
        if project is not None:
            return project
        logger.warning("projects.json 的 %s 无效（%s），按登记顺序回退",
                       "default" if default else "active", error)
    for name, value in entries.items():
        project, _ = resolve_project_root_path(value, config=config)
        if project is not None:
            logger.warning("启动项目回退到已登记项目 %s", name)
            return project
    # 不沿用 load_config 的 cwd，避免把未授权目录当作项目开放。
    logger.warning("没有合法项目，请在 http://127.0.0.1:%d/admin 选择项目", config.admin_port)
    return None


def _data_dir_comparison_path(raw: str, resolved: Path) -> Path:
    """Unify Windows directory spellings for comparison, not filesystem I/O."""
    if os.name != "nt":
        return resolved
    device_prefixes = ("\\\\?\\", "\\\\.\\")
    normalized = os.path.normpath(raw)
    if not normalized.startswith(device_prefixes):
        # Win32 normalizes DOS names such as a missing final component ending in
        # dot/space. realpath alone can leave that spelling on missing paths.
        absolute = os.path.abspath(normalized)
        if absolute != normalized:
            resolved = Path(os.path.realpath(absolute))

    name = str(resolved)
    if name[:8].upper() in ("\\\\?\\UNC\\", "\\\\.\\UNC\\"):
        return Path("\\\\" + name[8:])
    if name.startswith(device_prefixes) and len(name) >= 7 and name[5:7] == ":\\":
        return Path(name[4:])
    return resolved


def _parse_v3_args(argv: list[str] | None):
    """只读取参数与环境，凭据初始化留到取得互斥锁之后。"""
    parser = argparse.ArgumentParser(description="Gemini Gateway 单进程双通道，独立本机管理入口")
    parser.add_argument("--allow-pure-python", action="store_true", help="Emergency CLI fallback only")
    parser.add_argument("--port", type=_port, default=None)
    parser.add_argument("--admin-port", type=_port, default=8788)
    parser.add_argument("--projects-file", type=Path)
    parser.add_argument("--bootstrap-ticket-file", type=Path)
    parser.add_argument("--public-base-url", type=str, default=None)
    parser.add_argument("--project-dir", type=str, default=None)
    parser.add_argument("--data-dir", type=str, default=None)
    parser.add_argument("--data-dir-b", type=str, default=None)
    args = parser.parse_args(argv)
    state_root = os.environ.get("GW_STATE_DIR") or os.environ.get("GATEWAY_STATE_DIR")
    state_dir = Path(state_root).resolve() if state_root else None
    data_dir = args.data_dir or os.environ.get("GATEWAY_DATA_DIR")
    if not data_dir and state_dir:
        data_dir = str(state_dir / "data")

    return parser, args, state_dir, data_dir if data_dir is not None else "data"


def load_v3_configs(
    argv: list[str] | None = None, *, parsed=None,
) -> tuple[GatewayConfig, GatewayConfig]:
    """解析两条通道的配置；OAuth 共用 gw_auth，管理会话独立。"""
    parser, args, state_dir, data_dir_a_raw = parsed or _parse_v3_args(argv)
    projects_file = args.projects_file or (state_dir / "projects.json" if state_dir else None)
    base_argv: list[str] = []
    if args.port is not None:
        base_argv += ["--port", str(args.port)]
    if args.public_base_url is not None:
        # 校验原始参数，避免 load_config 去除尾斜杠时折叠非根路径。
        if not args.public_base_url.strip():
            raise ValueError("--public-base-url 不能为空")
        _build_channel_b_url(args.public_base_url.strip())
        base_argv += ["--public-base-url", args.public_base_url]
    if args.project_dir is not None:
        base_argv += ["--project-dir", args.project_dir]

    # load_config 首次启动会写入凭据，先校验两通道的真实目录。
    data_dir_a = Path(os.path.realpath(data_dir_a_raw))
    default_data_b = (state_dir or data_dir_a.parent) / "data-gpt"
    data_dir_b_raw = (
        args.data_dir_b
        or os.environ.get("GATEWAY_DATA_DIR_B")
        or str(default_data_b)
    )
    data_dir_b = Path(os.path.realpath(data_dir_b_raw))
    # WindowsPath 按大小写无关的路径组件比较，避免别名和父子目录共享状态。
    comparison_a = _data_dir_comparison_path(data_dir_a_raw, data_dir_a)
    comparison_b = _data_dir_comparison_path(data_dir_b_raw, data_dir_b)
    if comparison_a.is_relative_to(comparison_b) or comparison_b.is_relative_to(comparison_a):
        raise ValueError("A/B 通道 data_dir 不得相同或互相包含")
    base_argv += ["--data-dir", str(data_dir_a)]

    config_a = load_config(base_argv)
    if not 1 <= config_a.port <= 65535 or config_a.port == args.admin_port:
        parser.error("--port 与 --admin-port 必须是不同的有效端口")
    url_b = _build_channel_b_url(config_a.public_base_url)
    config_a.admin_port = args.admin_port
    config_a.projects_file = projects_file.resolve() if projects_file else None
    config_a.bootstrap_ticket_file = args.bootstrap_ticket_file.absolute() if args.bootstrap_ticket_file else None
    if config_a.local_config_path is None:
        config_a.local_config_path = resolve_local_config_path(state_dir=state_dir)
    if config_a.local_config_root is None and config_a.local_config_path is not None:
        config_a.local_config_root = config_a.local_config_path.parent
    # 双通道 OAuth 共享 gw_auth；管理会话另由管理应用保管。
    config_a.session_cookie = SESSION_COOKIE_NAME

    config_a.state_dirs = tuple(path for path in (
        config_a.data_dir, data_dir_b, state_dir, config_a.projects_file, config_a.bootstrap_ticket_file,
    ) if path is not None)
    try:
        config_a.project_root = _resolve_startup_project(
            config_a, args.project_dir if args.project_dir is not None else os.environ.get("GATEWAY_PROJECT_DIR") or None,
        )
    except ValueError as exc:
        parser.error(str(exc))
    data_dir_b.mkdir(parents=True, exist_ok=True)

    env_allow_write = os.environ.get("GATEWAY_ALLOW_WRITE")
    allow_write_b = (
        config_a.allow_write
        if env_allow_write is not None and env_allow_write.strip() != ""
        else load_allow_write(data_dir_b)
    )

    validate_channel_config_partition()

    local_cfg = load_local_config()
    exec_armed_b = resolve_exec_armed(data_dir_b, local_cfg)
    job_timeout_max_s_b = resolve_job_timeout_max_s(data_dir_b, local_cfg)
    auto_kill_anomalies_b = resolve_auto_kill_anomalies(data_dir_b)

    # 使用 dataclasses.replace 派生通道 B 配置，自动继承所有配置项，
    # 同时显式拷贝可变容器并按 data_dir_b 独立加载通道 B 持久化开关
    config_b = replace(
        config_a,
        public_base_url=url_b,
        data_dir=data_dir_b,
        session_cookie=SESSION_COOKIE_NAME,
        allow_write=allow_write_b,
        writable_projects=load_writable_projects(data_dir_b),
        exec_armed=exec_armed_b,
        exec_armed_until=None,
        job_timeout_max_s=job_timeout_max_s_b,
        auto_kill_anomalies=auto_kill_anomalies_b,
        agent_presets=copy.deepcopy(config_a.agent_presets),
        allowed_public_origins=list(config_a.allowed_public_origins),
        allowed_extension_ids=list(config_a.allowed_extension_ids),
    )
    return config_a, config_b


def _acquire_single_instance_mutex(data_dir: os.PathLike | str) -> int | None:
    """Windows 下按 data_dir 哈希获取进程级单实例互斥锁，防止双实例并发篡改 StateDB。"""
    if os.name != "nt" or os.environ.get("GATEWAY_DISABLE_SINGLE_INSTANCE_LOCK", "0").strip() == "1":
        return None
    import ctypes
    import hashlib

    real = os.path.normcase(os.path.realpath(os.fspath(data_dir)))
    digest = hashlib.sha256(real.encode("utf-8", "replace")).hexdigest()[:16]
    name = f"Local\\GeminiGateway_{digest}"
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel32.CreateMutexW(None, False, name)
    err = ctypes.get_last_error()
    if not handle:
        raise ctypes.WinError(err)
    if err == 183:  # ERROR_ALREADY_EXISTS
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle(handle)
        raise SystemExit(0)
    return int(handle)


def _release_single_instance_mutex(handle: int | None) -> None:
    if not handle or os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle(handle)
    except Exception:
        pass


def _run_gateway(server: uvicorn.Server, app, config: GatewayConfig) -> None:
    """同一事件循环与生命周期，两个监听 socket 各有独立的 ASGI 应用和代理信任配置。"""
    startup_error = None

    async def renew_native_ticket() -> None:
        # 续签要求能写受保护的 data，不开放浏览器或公网签发接口。
        ticket = config.data_dir / "native-admin.ticket"
        try:
            ticket.with_suffix(".request").unlink()
            app.state.admin_app.state.bootstrap.issue_ticket_file(ticket)
        except FileNotFoundError:
            return
        except OSError:
            logging.getLogger("main_v3").exception("无法更新本机管理启动票")

    async def on_ready() -> None:
        # Uvicorn 首次 on_tick 发生在 lifespan 与公网监听就绪后。只绑定一次；
        # 共用 server_state 和 servers，让 Uvicorn 一并停止接收、排空连接和关闭资源。
        nonlocal startup_error
        server.config.callback_notify = None
        if server.should_exit:
            return
        try:
            admin = app.state.admin_app
            admin.state.uvicorn_server = server
            admin_config = uvicorn.Config(
                admin, host="127.0.0.1", port=config.admin_port,
                proxy_headers=False, lifespan="off", access_log=False, log_config=None,
                timeout_keep_alive=UVICORN_KEEP_ALIVE_S,
                timeout_graceful_shutdown=UVICORN_GRACEFUL_SHUTDOWN_S,
            )
            admin_config.load()

            def protocol():
                return admin_config.http_protocol_class(
                    config=admin_config, server_state=server.server_state, app_state={},
                )

            listener = await asyncio.get_running_loop().create_server(
                protocol, host=admin_config.host, port=admin_config.port, backlog=admin_config.backlog,
            )
            server.servers.append(listener)
            if config.bootstrap_ticket_file is not None and not server.should_exit:
                admin.state.bootstrap.issue_ticket_file(config.bootstrap_ticket_file)
            # 直接 CLI 启动时也能按需交接，不抢占独立启动器尚待核销的交互票。
            if config.bootstrap_ticket_file in (None, config.data_dir / "native-admin.ticket"):
                server.config.callback_notify = renew_native_ticket
                server.config.timeout_notify = 1
        except Exception as exc:
            startup_error = exc
            server.should_exit = True

    server.config.callback_notify = on_ready
    server.config.timeout_notify = 0
    server.run()
    if startup_error is not None:
        raise startup_error


def main(argv: list[str] | None = None) -> None:
    native_status = _CLI_NATIVE_STATUS or startup_native_status()
    parsed = _parse_v3_args(argv)
    data_dir = Path(os.path.realpath(parsed[3]))
    mutex_handle = _acquire_single_instance_mutex(_data_dir_comparison_path(parsed[3], data_dir))
    crash_fp = None
    try:
        config_a, config_b = load_v3_configs(parsed=parsed)
        if isinstance(getattr(config_a, "data_dir", None), (str, os.PathLike)):
            try:
                gw_logging.init_gateway_logging(
                    config_a.data_dir,
                    console=bool(getattr(sys.stderr, "isatty", lambda: False)()),
                )
            except Exception:
                pass
            try:
                import faulthandler

                crash_path = Path(config_a.data_dir) / "crash.log"
                crash_path.parent.mkdir(parents=True, exist_ok=True)
                crash_fp = crash_path.open("a", encoding="utf-8")
                faulthandler.enable(file=crash_fp, all_threads=True)
            except Exception:
                crash_fp = None
        gw_logging.quiet_mcp_loggers()

        app = build_v3_host_app(config_a, config_b)
        for sub in (app, getattr(app.state, "app_a", None), getattr(app.state, "app_b", None)):
            if sub is not None:
                sub.state.native_status = native_status
        # 只有公网监听信任本机反向代理；管理监听直接使用真实 TCP 对端。
        uv_config = uvicorn.Config(
            app,
            host=config_a.host,
            port=config_a.port,
            proxy_headers=True,
            forwarded_allow_ips="127.0.0.1,::1",
            timeout_keep_alive=UVICORN_KEEP_ALIVE_S,
            timeout_graceful_shutdown=UVICORN_GRACEFUL_SHUTDOWN_S,
            # 关闭冗余的 uvicorn.access 访问日志：/mcp 诊断与工具遥测已由 McpSessionLogger + StateDB.tool_telemetry 承接
            access_log=False,
        )
        server = uvicorn.Server(uv_config)
        app.state.uvicorn_server = server
        sub_app_a = getattr(app.state, "app_a", None)
        if sub_app_a is not None and hasattr(sub_app_a, "state"):
            sub_app_a.state.uvicorn_server = server
        _run_gateway(server, app, config_a)
    finally:
        if crash_fp is not None:
            try:
                import faulthandler

                faulthandler.disable()
            except Exception:
                pass
            try:
                crash_fp.close()
            except Exception:
                pass
        try:
            gw_logging.shutdown_logging()
        except Exception:
            pass
        _release_single_instance_mutex(mutex_handle)


if __name__ == "__main__":
    main()
