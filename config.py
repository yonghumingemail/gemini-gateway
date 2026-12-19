# === FILE: config.py ===
"""网关配置模块：集中管理启动参数、环境变量兜底与登录口令持久化。"""
from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import win_platform

GATEWAY_VERSION = "3.2.0"


@functools.lru_cache(maxsize=1)
def get_gateway_git_sha() -> str:
    """获取当前网关仓库短 git SHA（1.5s 超时，异常降级 unknown）。"""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(Path(__file__).resolve().parent),
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if proc.returncode == 0:
            sha = (proc.stdout or "").strip()
            if sha and len(sha) <= 40:
                return sha
    except Exception:
        pass
    return "unknown"

_SETTINGS_LOCK = threading.Lock()
_LOCAL_CONFIG_LOCK = threading.Lock()
_EXT_ID_RE = re.compile(r"^[a-z0-9]+$")
_EXT_ID_PLACEHOLDERS = {"placeholder", "example", "changeme"}


# OAuth / 登录页会话 cookie 名与令牌计算放在这里，供双通道公网入口（8787）复用，
# 同时避免 server.py 与 admin 模块互相 import 形成循环依赖。
# 注意：本机管理台（127.0.0.1:8788）使用独立的 gw_admin_session 会话，不接受公网 gw_auth。
SESSION_COOKIE_NAME = "gw_auth"

# 多实例并行部署时仍支持通过环境变量覆盖公网登录 cookie 名，
# 避免同域名不同端口实例因 RFC 6265 cookie 不区分端口而互相顶掉会话。
DEFAULT_SESSION_COOKIE_ENV = "GATEWAY_SESSION_COOKIE"
# 协作通道默认委派模型（空串表示未在 config.local.json 中覆盖，由对端使用其自身默认模型）。
DEFAULT_DOT_DELEGATE_MODEL = ""

# access token 默认寿命：90 天。**必须只在这里定义一次**——
# 之前 dataclass 默认值和 load_config 里的 os.environ 回退值各写了一个
# 86400，导致改了一处、另一处仍按 1 天生效，而且表面上完全看不出来。
DEFAULT_ACCESS_TOKEN_TTL_S = 7776000

# 后台命令/作业超时上限（秒）：默认 0 表示无硬时间上限（改由异常进程监控与全局日志护航）；
# 仍兼容显式正整数（1–86400s）以保持旧配置与参数向后兼容。
JOB_TIMEOUT_MIN_S = 0
JOB_TIMEOUT_MAX_S = 86400
DEFAULT_JOB_TIMEOUT_MAX_S = 0

JOB_CONCURRENT_MIN = 1
JOB_CONCURRENT_MAX = 32
DEFAULT_MAX_CHANNEL_CONCURRENT = 8
DEFAULT_MAX_GLOBAL_CONCURRENT = 10


def normalize_job_timeout_max_s(raw: object) -> int:
    """校验并规范化后台超时上限（0 表示无硬时间上限；严格拒绝 bool / 负数 / 非整数 / 越界值）。"""
    if isinstance(raw, int) and not isinstance(raw, bool):
        val = raw
    elif isinstance(raw, str) and re.fullmatch(r"[+-]?\d+", raw.strip()):
        val = int(raw.strip())
    else:
        raise ValueError(f"后台超时上限必须为 {JOB_TIMEOUT_MIN_S}–{JOB_TIMEOUT_MAX_S} 之间的整数（秒，0 表示无上限）")
    if not JOB_TIMEOUT_MIN_S <= val <= JOB_TIMEOUT_MAX_S:
        raise ValueError(f"后台超时上限超出允许范围（{JOB_TIMEOUT_MIN_S}–{JOB_TIMEOUT_MAX_S} 秒）：{val}")
    return val

# OAuth DCR redirect_uri 官方主机白名单（大小写不敏感；回环允许 http/https，非回环强制 https）。
DEFAULT_ALLOWED_REDIRECT_HOSTS: tuple[str, ...] = (
    "oauth-redirect.googleusercontent.com",
    "gemini.google.com",
    "chatgpt.com",
    "localhost",
    "127.0.0.1",
    "::1",
)


def normalize_redirect_hosts(raw: Iterable[object] | str | None) -> tuple[str, ...]:
    """将主机列表或逗号分隔字符串规范化为小写去重元组（自动剥离 IPv6 方括号）。"""
    if raw is None:
        return ()
    items = raw.split(",") if isinstance(raw, str) else raw
    hosts = (item.strip().lower().strip("[]") for item in items if isinstance(item, str))
    return tuple(dict.fromkeys(host for host in hosts if host))


def _clamped_int(raw, low, high, default):
    if isinstance(raw, bool):
        return default
    try:
        return max(low, min(high, int(raw)))
    except (TypeError, ValueError):
        return default


def _parse_uvicorn_keep_alive_s() -> int:
    return _clamped_int(os.environ.get("GATEWAY_UVICORN_KEEP_ALIVE_S"), 5, 600, 120)


# Uvicorn 保活与优雅停机超时：默认 120s 严格高于 Tailscale Funnel 底层 Go
# http.Transport 默认 90s IdleConnTimeout，消除 65–90s 空闲复用 POST /mcp 的 502 竞态。
UVICORN_KEEP_ALIVE_S = _parse_uvicorn_keep_alive_s()
UVICORN_GRACEFUL_SHUTDOWN_S = 10


def _warn(message: str) -> None:
    print(f"[config] 警告：{message}", file=sys.stderr, flush=True)


LOCAL_CONFIG_FILENAME = "config.local.json"
LOCAL_CONFIG_FILE_ENV = "GATEWAY_CONFIG_FILE"
STATE_DIR_ENVS: tuple[str, ...] = ("GW_STATE_DIR", "GATEWAY_STATE_DIR")


def _default_gateway_root() -> Path:
    return Path(__file__).resolve().parent


def _paths_same(a: Path, b: Path) -> bool:
    try:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))
    except OSError:
        return a == b


def _is_installed_app_layout(app_root: Path) -> bool:
    """识别发行版安装布局：<install>/app/.install-id 且同级存在 <install>/state 目录。"""
    return (
        app_root.name.casefold() == "app"
        and (app_root / ".install-id").is_file()
        and (app_root.parent / "state").is_dir()
    )


def resolve_local_config_path(
    gateway_root: Path | None = None,
    *,
    config_path: Path | str | None = None,
    state_dir: Path | str | None = None,
) -> Path:
    """统一解析运行态 config.local.json 的权威路径。

    优先级：显式 config_path > 显式 gateway_root > 显式 state_dir >
    GATEWAY_CONFIG_FILE > GW_STATE_DIR/GATEWAY_STATE_DIR > 发行版 state 布局 > 源码根目录。
    """
    if config_path is not None:
        raw = str(config_path).strip()
        if raw:
            p = Path(raw).expanduser()
            return p / LOCAL_CONFIG_FILENAME if p.is_dir() else p
    if gateway_root is not None:
        return Path(gateway_root) / LOCAL_CONFIG_FILENAME
    if state_dir is not None:
        raw_state = str(state_dir).strip()
        if raw_state:
            return Path(raw_state).expanduser() / LOCAL_CONFIG_FILENAME

    env_file = os.environ.get(LOCAL_CONFIG_FILE_ENV, "").strip()
    if env_file:
        p = Path(env_file).expanduser()
        return p / LOCAL_CONFIG_FILENAME if p.is_dir() else p

    for env_key in STATE_DIR_ENVS:
        env_state = os.environ.get(env_key, "").strip()
        if env_state:
            return Path(env_state).expanduser() / LOCAL_CONFIG_FILENAME

    app_root = _default_gateway_root()
    if _is_installed_app_layout(app_root):
        return app_root.parent / "state" / LOCAL_CONFIG_FILENAME

    return app_root / LOCAL_CONFIG_FILENAME


def _legacy_app_local_config_path(
    target_path: Path,
    *,
    app_root: Path | None = None,
) -> Path | None:
    """当目标指向发行版 state/config.local.json 时，定位同安装根下的旧版 app/config.local.json。"""
    try:
        resolved = target_path.resolve()
    except OSError:
        resolved = target_path
    if resolved.name.casefold() != LOCAL_CONFIG_FILENAME:
        return None
    state_parent = resolved.parent
    if state_parent.name.casefold() != "state":
        return None

    candidates: list[Path] = []
    if app_root is not None:
        candidates.append(Path(app_root) / LOCAL_CONFIG_FILENAME)
    candidates.append(state_parent.parent / "app" / LOCAL_CONFIG_FILENAME)

    for cand in candidates:
        if not _paths_same(cand, resolved) and cand.is_file():
            return cand
    return None


def _read_local_config_dict(cfg_path: Path) -> dict | None:
    """在持有 _LOCAL_CONFIG_LOCK 时读取并校验本地配置字典；异常或非 dict 打印告警返回 None。"""
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        _warn(f"读取本地配置文件失败：{cfg_path}（{type(exc).__name__}: {exc}），已忽略该文件并回退为空配置。")
        return None
    if not isinstance(raw, dict):
        _warn(f"本地配置文件根节点非 JSON 对象：{cfg_path}（实际类型：{type(raw).__name__}），已忽略并回退为空配置。")
        return None
    return raw


def _write_new_file_exclusive(path: Path, content: str) -> bool:
    """仅当目标文件尚不存在时原子落盘（绝不覆盖已有文件）；目标已存在返回 False。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp: Path | None = (
        path.parent / f".{path.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp"
    )
    try:
        data = content.encode("utf-8")
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, path)
            return True
        except FileExistsError:
            return False
        except OSError:
            # 少数文件系统不支持硬链接：在锁保护下再次确认目标不存在后再通过 win_platform 原语落盘
            if path.exists():
                return False
            win_platform.atomic_write_bytes(path, data)
            return True
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def migrate_legacy_local_config(
    target_path: Path,
    *,
    app_root: Path | None = None,
) -> bool:
    """将旧版 app/config.local.json 无冲突一次性迁移到 state/config.local.json，不覆盖已有目标。"""
    with _LOCAL_CONFIG_LOCK:
        if target_path.exists():
            return False
        legacy = _legacy_app_local_config_path(target_path, app_root=app_root)
        if legacy is None:
            return False
        raw = _read_local_config_dict(legacy)
        if raw is None:
            return False
        payload = json.dumps(raw, ensure_ascii=False, indent=2) + "\n"
        try:
            migrated = _write_new_file_exclusive(target_path, payload)
        except OSError as exc:
            _warn(f"迁移旧版配置到 {target_path} 失败（{type(exc).__name__}: {exc}），将回退只读旧配置。")
            return False
        if migrated:
            print(f"[config] 已将旧版配置从 {legacy} 安全迁移至 {target_path}。", file=sys.stderr, flush=True)
        return migrated


def load_local_config(
    gateway_root: Path | None = None,
    *,
    config_path: Path | str | None = None,
    state_dir: Path | str | None = None,
) -> dict:
    """加载可选的 config.local.json，将硬编码域名与端口外置解耦。"""
    cfg_path = resolve_local_config_path(
        gateway_root=gateway_root,
        config_path=config_path,
        state_dir=state_dir,
    )
    with _LOCAL_CONFIG_LOCK:
        if cfg_path.is_file():
            data = _read_local_config_dict(cfg_path)
            return data if data is not None else {}
        if gateway_root is not None:
            return {}
        legacy = _legacy_app_local_config_path(cfg_path)
        if legacy is None:
            return {}
        raw = _read_local_config_dict(legacy)
        if raw is None:
            return {}
        # 目标 state/config.local.json 尚不存在时尝试一次性安全迁移；若并发已写入则改读目标，不可写则只读回退。
        payload = json.dumps(raw, ensure_ascii=False, indent=2) + "\n"
        try:
            migrated = _write_new_file_exclusive(cfg_path, payload)
        except OSError as exc:
            _warn(f"迁移旧版配置到 {cfg_path} 失败（{type(exc).__name__}: {exc}），已只读回退旧版配置。")
            return raw
        if migrated:
            print(f"[config] 已将旧版配置从 {legacy} 安全迁移至 {cfg_path}。", file=sys.stderr, flush=True)
            return raw
        if cfg_path.is_file():
            existing = _read_local_config_dict(cfg_path)
            return existing if existing is not None else {}
        return raw


def save_local_config_fields(
    updates: dict[str, object],
    gateway_root: Path | None = None,
    *,
    config_path: Path | str | None = None,
    state_dir: Path | str | None = None,
) -> Path:
    """原子更新 config.local.json 中的指定顶层字段，完整保留其余已有配置。

    当已有文件损坏（读取/JSON 解析失败或根节点非 dict）时直接抛异常中止写入，
    绝不静默覆写损坏的配置文件。
    """
    cfg_path = resolve_local_config_path(
        gateway_root=gateway_root,
        config_path=config_path,
        state_dir=state_dir,
    )
    with _LOCAL_CONFIG_LOCK:
        source_path = cfg_path
        if not cfg_path.is_file() and gateway_root is None:
            legacy = _legacy_app_local_config_path(cfg_path)
            if legacy is not None:
                source_path = legacy
        data = json.loads(source_path.read_text(encoding="utf-8")) if source_path.is_file() else {}
        if not isinstance(data, dict):
            raise ValueError(f"本地配置文件根节点非 JSON 对象：{source_path}（实际类型：{type(data).__name__}）")
        data.update((str(k), v) for k, v in updates.items())
        _atomic_write_text(cfg_path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return cfg_path


def _load_native_host_extension_ids(gateway_root: Path | None = None) -> list[str]:
    """只读兜底读取 native-host manifest 中的 allowed_origins，提取合法扩展 ID。"""
    root = gateway_root or Path(__file__).resolve().parent
    manifest_path = root / "native-host" / "com.gemini_gateway.host.json"
    if not manifest_path.is_file():
        return []
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []
    if not isinstance(raw, dict):
        return []
    origins = raw.get("allowed_origins")
    if not isinstance(origins, list):
        return []
    ids: list[str] = []
    for item in origins:
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if not cleaned.lower().startswith("chrome-extension://"):
            continue
        ext_id = cleaned[len("chrome-extension://"):].split("/", 1)[0].strip().lower()
        # 跳过占位符（如 REPLACE_WITH_EXTENSION_ID 含下划线）或非法字符
        if not ext_id or ext_id in _EXT_ID_PLACEHOLDERS or not _EXT_ID_RE.fullmatch(ext_id):
            continue
        ids.append(ext_id)
    return list(dict.fromkeys(ids))


def session_token(password: str) -> str:
    """口令的 SHA-256 作为 cookie 值。

    不直接写口令：cookie 以明文存在浏览器本地，可被同机程序读取；
    用摘要值既避免落明文，也让"改口令后旧 cookie 立即失效"自然成立。
    """
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


@dataclass
class GatewayConfig:
    host: str = "127.0.0.1"
    port: int = 8787
    public_base_url: str = ""
    project_root: Path | None = field(default_factory=Path.cwd)
    # 90 天。为什么不是 24 小时：Google 的 MCP 连接器在 access token 过期后
    # 不做静默刷新，而是直接把用户推到"重新关联"页。TTL 只有 1 天时几乎每天都要重连。
    # 风险增量有限——库里本来就有 24 天寿命的 refresh token，攻击者可用窗口
    # 由最长凭证决定；且 revoke_token() 是整批即时作废，与 TTL 无关。
    access_token_ttl_s: int = DEFAULT_ACCESS_TOKEN_TTL_S
    auth_code_ttl_s: int = 60
    data_dir: Path = field(default_factory=lambda: Path("data"))
    login_password: str = ""
    session_cookie: str = SESSION_COOKIE_NAME
    # 是否允许网页端修改当前主项目文件（新装默认关闭，可在 /admin 实时切换并持久到 settings.json）
    allow_write: bool = False
    # 常用项目独立写权限白名单（不可变 frozenset，原子替换引用以消除跨线程迭代竞态）
    writable_projects: frozenset[str] = field(default_factory=frozenset)
    # 是否启用独立本地 Agent 派发工具（默认关闭以保持向后兼容，可由 ENV 或 config.local.json 开启）
    enable_dispatch: bool = False
    # 是否允许向网关自身目录（gemini-gateway）派发本地 Agent 任务（默认关闭，可在 config.local.json 显式开启）
    allow_self_dispatch: bool = False
    # 本地 Agent CLI 预设白名单（从 config.local.json 加载）
    agent_presets: dict[str, dict[str, Any]] = field(default_factory=dict)
    # P1: 通用命令执行开关（默认关闭，持久化至 settings.json，重启保持上次状态）
    exec_armed: bool = False
    exec_armed_until: float | None = None
    # P1: 同步等待与长轮询封顶秒数（sync_wait_s 封顶 20s，poll_wait_max_s 放宽至 30s）
    sync_wait_s: int = 12
    poll_wait_max_s: int = 30
    # 后台命令/作业动态超时上限（秒，默认 0 表示无硬时间上限，兼容向后配置）
    job_timeout_max_s: int = DEFAULT_JOB_TIMEOUT_MAX_S
    # 后台命令/作业并发上限（单通道 / 双通道全局，可在 config.local.json 调整）
    max_channel_concurrent: int = DEFAULT_MAX_CHANNEL_CONCURRENT
    max_global_concurrent: int = DEFAULT_MAX_GLOBAL_CONCURRENT
    # 异常进程自动熔断开关（默认 False = 纯告警不强杀；开启后无需重启立即对运行中作业生效）
    auto_kill_anomalies: bool = False
    allowed_public_origins: list[str] = field(
        default_factory=lambda: ["https://gemini.google.com", "https://chatgpt.com"]
    )
    # Chrome 扩展 ID 白名单（Fail-Closed：为空时拒绝所有 chrome-extension:// 来源）
    allowed_extension_ids: list[str] = field(default_factory=list)
    # OAuth DCR redirect_uri 主机白名单（大小写不敏感，非回环强制 https）
    allowed_redirect_hosts: tuple[str, ...] = DEFAULT_ALLOWED_REDIRECT_HOSTS
    local_config_root: Path | None = None
    local_config_path: Path | None = None
    admin_port: int = 8788
    projects_file: Path | None = None
    bootstrap_ticket_file: Path | None = None
    state_dirs: tuple[Path, ...] = ()
    dot_delegate_model: str = DEFAULT_DOT_DELEGATE_MODEL
    # 仅允许开发者选用网关源码根，不授予写权限，也不启用向自身派发。
    allow_self_edit: bool = False

    def is_exec_armed(self, now: float | None = None) -> bool:
        return bool(self.exec_armed)

    def exec_remaining_seconds(self, now: float | None = None) -> int:
        return 0

    def arm_exec(self, minutes: int | None = None) -> None:
        self.exec_armed = True
        self.exec_armed_until = None

    def disarm_exec(self) -> None:
        self.exec_armed = False
        self.exec_armed_until = None

    def __post_init__(self) -> None:
        self._project_write_lock = threading.RLock()
        self._switch_lock = threading.RLock()
        if not isinstance(self.writable_projects, frozenset):
            self.writable_projects = frozenset(self.writable_projects)
        normalized_hosts = normalize_redirect_hosts(self.allowed_redirect_hosts)
        self.allowed_redirect_hosts = normalized_hosts or DEFAULT_ALLOWED_REDIRECT_HOSTS
        self.job_timeout_max_s = _clamped_int(
            self.job_timeout_max_s, JOB_TIMEOUT_MIN_S, JOB_TIMEOUT_MAX_S, DEFAULT_JOB_TIMEOUT_MAX_S,
        )

    def commit_allow_write(self, enabled: bool, *, saver: Any = None) -> bool:
        """在通道配置锁内先持久化 allow_write，落盘成功后才投影到运行态内存。"""
        if type(enabled) is not bool:
            raise TypeError(f"allow_write 必须为严格布尔值，实际为 {type(enabled).__name__}")
        save_fn = save_allow_write if saver is None else saver
        with self._switch_lock:
            prev = bool(self.allow_write)
            try:
                save_fn(self.data_dir, enabled)
            except OSError as exc:
                if prev and not enabled:
                    _warn(f"关闭写入开关落盘失败（运行态仍保持开启，未静默变更）：{exc}")
                raise
            self.allow_write = enabled
            return self.allow_write

    def commit_exec_armed(self, enabled: bool, *, saver: Any = None) -> bool:
        """在通道配置锁内先持久化 exec_armed，落盘成功后才投影到运行态内存。"""
        if type(enabled) is not bool:
            raise TypeError(f"exec_armed 必须为严格布尔值，实际为 {type(enabled).__name__}")
        save_fn = save_exec_armed if saver is None else saver
        with self._switch_lock:
            prev = self.is_exec_armed()
            try:
                save_fn(self.data_dir, enabled)
            except OSError as exc:
                if prev and not enabled:
                    _warn(f"关闭命令执行开关落盘失败（运行态仍保持开启，未静默变更）：{exc}")
                raise
            if enabled:
                self.arm_exec()
            else:
                self.disarm_exec()
            return self.is_exec_armed()

    def set_job_timeout_max_s(self, seconds: object) -> int:
        val = normalize_job_timeout_max_s(seconds)
        self.job_timeout_max_s = val
        return val

    def set_auto_kill_anomalies(self, enabled: bool) -> bool:
        self.auto_kill_anomalies = bool(enabled)
        return self.auto_kill_anomalies

    def is_project_write_enabled(self, name: str) -> bool:
        cleaned = (name or "").strip()
        return bool(cleaned and ("*" in self.writable_projects or cleaned in self.writable_projects))

    def toggle_project_write(self, name: str) -> bool:
        cleaned = (name or "").strip()
        if not cleaned:
            return False
        with self._project_write_lock:
            cur = frozenset(self.writable_projects)
            if cleaned in cur:
                self.writable_projects = cur - {cleaned}
                return False
            self.writable_projects = cur | {cleaned}
            return True

    def discard_project_write(self, name: str) -> bool:
        cleaned = (name or "").strip()
        if not cleaned:
            return False
        with self._project_write_lock:
            cur = frozenset(self.writable_projects)
            if cleaned not in cur:
                return False
            self.writable_projects = cur - {cleaned}
            return True


CHANNEL_SCOPED_CONFIG_FIELDS: frozenset[str] = frozenset({
    "public_base_url", "data_dir", "allow_write", "writable_projects",
    "exec_armed", "exec_armed_until", "job_timeout_max_s", "auto_kill_anomalies",
    "agent_presets", "allowed_public_origins", "allowed_extension_ids",
})

SHARED_CONFIG_FIELDS: frozenset[str] = frozenset({
    "host", "port", "project_root", "access_token_ttl_s", "auth_code_ttl_s",
    "login_password", "session_cookie", "enable_dispatch", "allow_self_dispatch",
    "sync_wait_s", "poll_wait_max_s", "max_channel_concurrent", "max_global_concurrent",
    "allowed_redirect_hosts", "local_config_root", "local_config_path", "admin_port", "projects_file",
    "bootstrap_ticket_file", "state_dirs", "dot_delegate_model", "allow_self_edit",
})


def validate_channel_config_partition() -> None:
    """校验 GatewayConfig 全部字段均已显式归类到独立清单或共享清单，且两者互斥。"""
    overlap = CHANNEL_SCOPED_CONFIG_FIELDS & SHARED_CONFIG_FIELDS
    if overlap:
        raise ValueError(f"双通道配置字段归属冲突（同时出现在独立与共享清单）：{sorted(overlap)}")
    actual = {f.name for f in fields(GatewayConfig)}
    declared = CHANNEL_SCOPED_CONFIG_FIELDS | SHARED_CONFIG_FIELDS
    missing = actual - declared
    extra = declared - actual
    if missing or extra:
        parts: list[str] = []
        if missing:
            parts.append(f"未归属字段={sorted(missing)}")
        if extra:
            parts.append(f"多余无效字段={sorted(extra)}")
        raise ValueError(f"GatewayConfig 双通道字段清单不一致（{'；'.join(parts)}）")


def _atomic_write_text(path: Path, content: str) -> None:
    """委托 win_platform.atomic_write_text 完成 fsync + Windows 退避重试原子写入。"""
    win_platform.atomic_write_text(path, content)


_SETTINGS_MISSING = object()
_SETTINGS_INVALID = object()


def _read_settings_dict(data_dir: Path, field_label: str, fallback_desc: str) -> dict | object:
    """在 _SETTINGS_LOCK 内读取 data_dir/settings.json；缺失返回 _SETTINGS_MISSING，损坏/非 dict 打印告警并返回 _SETTINGS_INVALID。"""
    settings_path = data_dir / "settings.json"
    with _SETTINGS_LOCK:
        if not settings_path.exists():
            return _SETTINGS_MISSING
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            problem = f"读取 {settings_path} 失败（{type(exc).__name__}: {exc}）"
        else:
            if isinstance(data, dict):
                return data
            problem = f"{settings_path} 根节点类型非法（期望 dict，实际 {type(data).__name__}）"
        _warn(f"{problem}，{field_label}{fallback_desc}。")
        return _SETTINGS_INVALID


def _backup_corrupt_settings(settings_path: Path, raw_bytes: bytes) -> Path:
    """将损坏或结构非法的 settings.json 原始字节备份为 settings.json.corrupt.<ts>（备份失败抛 OSError）。"""
    ts = int(time.time())
    backup_path = settings_path.with_name(f"{settings_path.name}.corrupt.{ts}")
    if backup_path.exists():
        backup_path = settings_path.with_name(f"{settings_path.name}.corrupt.{time.time_ns()}")
    backup_path.write_bytes(raw_bytes)
    return backup_path


def _update_settings_field(data_dir: Path, key: str, value: object) -> None:
    """在 _SETTINGS_LOCK 内原子更新 data_dir/settings.json 的单个字段。

    - OSError 直接抛出中止写入；
    - JSON/UTF-8 损坏或根节点非 dict 时先备份原字节，备份成功后以当前更新字段重建合法 settings.json 自愈。
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    settings_path = data_dir / "settings.json"
    with _SETTINGS_LOCK:
        # 新装先保存其他选项时也要记住只读基线，不能在重启后误认作缺键的旧安装。
        data: dict = {"allow_write": False}
        if settings_path.exists():
            raw_bytes = settings_path.read_bytes()
            try:
                raw = json.loads(raw_bytes.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                problem = f"已损坏（{type(exc).__name__}）"
            else:
                if isinstance(raw, dict):
                    data = raw
                    problem = ""
                else:
                    problem = f"根节点类型非法（{type(raw).__name__}）"
            if problem:
                backup = _backup_corrupt_settings(settings_path, raw_bytes)
                _warn(f"{settings_path} {problem}，已备份至 {backup.name} 并自动重建（保留收紧安全默认值）。")
                # 损坏重建显式写入收紧基线
                data = {"allow_write": False, "exec_armed": False, "writable_projects": []}
        data[key] = value
        _atomic_write_text(settings_path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def _load_bool_setting(
    data_dir: Path, key: str, default: bool, *, legacy_missing_key: bool | None = None,
) -> bool:
    """从 data_dir/settings.json 读取指定布尔开关。

    - 文件不存在：按 default 返回（保留新装体验）。
    - 文件存在且合法 JSON dict：命中 key 且为严格 bool 返回该值，未命中可按旧版缺省值恢复。
    - 文件存在但 JSON 损坏 / 读取失败 / 非 dict / 目标值非 bool：打印 stderr 告警并 fail-closed 返回 False。
    """
    data = _read_settings_dict(data_dir, f"开关 {key!r} ", "已按 fail-closed 降级为 False")
    if data is _SETTINGS_MISSING:
        return default
    if not isinstance(data, dict):
        return False
    val = data.get(key, default if legacy_missing_key is None else legacy_missing_key)
    if isinstance(val, bool):
        return val
    _warn(f"{data_dir / 'settings.json'} 中开关 {key!r} 类型非法（期望 bool，实际 {type(val).__name__}），"
          "已按 fail-closed 降级为 False。")
    return False


def _save_bool_setting(data_dir: Path, key: str, enabled: bool) -> None:
    """将指定布尔开关原子落盘到 data_dir/settings.json，保证重启后状态不丢失。"""
    if type(enabled) is not bool:
        raise TypeError(f"开关 {key!r} 必须为严格布尔值，实际为 {type(enabled).__name__}")
    _update_settings_field(data_dir, key, enabled)


def load_allow_write(data_dir: Path) -> bool:
    """新装只读；保留原有合法设置（包括旧版未显式保存写开关时的缺省值）。"""
    return _load_bool_setting(data_dir, "allow_write", False, legacy_missing_key=True)


def save_allow_write(data_dir: Path, enabled: bool) -> None:
    """将写权限开关原子落盘到 data_dir/settings.json，保证重启后状态不丢失。"""
    _save_bool_setting(data_dir, "allow_write", enabled)


def load_exec_armed(data_dir: Path) -> bool:
    """从 data_dir/settings.json 读取通用命令执行开关；文件缺失或损坏时默认返回 False。"""
    return _load_bool_setting(data_dir, "exec_armed", False)


def save_exec_armed(data_dir: Path, enabled: bool) -> None:
    """将通用命令执行开关原子落盘到 data_dir/settings.json，保证重启后状态不丢失。"""
    _save_bool_setting(data_dir, "exec_armed", enabled)


def load_auto_kill_anomalies(data_dir: Path) -> bool:
    """从 data_dir/settings.json 读取异常自动熔断开关；默认 False（纯告警不强杀）。"""
    return _load_bool_setting(data_dir, "auto_kill_anomalies", False)


def save_auto_kill_anomalies(data_dir: Path, enabled: bool) -> None:
    """将异常自动熔断开关原子落盘到 data_dir/settings.json。"""
    _save_bool_setting(data_dir, "auto_kill_anomalies", enabled)


def load_job_timeout_max_s(
    data_dir: Path,
    default: int = DEFAULT_JOB_TIMEOUT_MAX_S,
) -> int:
    """从 data_dir/settings.json 读取后台作业超时上限（秒）；缺失或非法时回退 default。"""
    fallback = max(JOB_TIMEOUT_MIN_S, min(int(default), JOB_TIMEOUT_MAX_S))
    data = _read_settings_dict(data_dir, "job_timeout_max_s ", f"已回退为 {fallback}s")
    if not isinstance(data, dict) or "job_timeout_max_s" not in data:
        return fallback
    try:
        return normalize_job_timeout_max_s(data["job_timeout_max_s"])
    except ValueError as exc:
        _warn(f"{data_dir / 'settings.json'} 中 job_timeout_max_s 非法（{exc}），已回退为 {fallback}s。")
        return fallback


def save_job_timeout_max_s(data_dir: Path, seconds: object) -> int:
    """校验并将后台作业超时上限（秒）原子落盘到 data_dir/settings.json。"""
    val = normalize_job_timeout_max_s(seconds)
    _update_settings_field(data_dir, "job_timeout_max_s", val)
    return val


def _strings(items: Iterable[object]) -> list[str]:
    return [x.strip() for x in items if isinstance(x, str) and x.strip()]


def load_writable_projects(data_dir: Path) -> frozenset[str]:
    """从 data_dir/settings.json 读取开启了独立写权限的常用项目别名集合；缺失或损坏返回空集合。"""
    data = _read_settings_dict(data_dir, "writable_projects ", "已降级为空集合")
    names = data.get("writable_projects") if isinstance(data, dict) else None
    return frozenset(_strings(names)) if isinstance(names, list) else frozenset()


def save_writable_projects(data_dir: Path, names: Iterable[str]) -> None:
    """将常用项目独立写权限列表原子落盘到 data_dir/settings.json。"""
    _update_settings_field(data_dir, "writable_projects", sorted(set(_strings(names))))


def _env_flag(key: str) -> bool | None:
    raw = os.environ.get(key, "").strip().lower()
    if not raw:
        return None
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw not in ("0", "false", "no", "off"):
        _warn(f"{key} 值非法，已强制关闭。")
    return False


def resolve_allow_self_edit(local_cfg: dict | None = None) -> bool:
    """仅接受环境变量或本机配置的显式启用，不读取 Web 管理设置。"""
    override = _env_flag("GATEWAY_ALLOW_SELF_EDIT")
    if override is not None:
        return override
    cfg = load_local_config() if local_cfg is None else local_cfg
    return cfg.get("allow_self_edit") is True


def _arm_source(data_dir: Path, local_cfg: dict | None) -> str:
    override = _env_flag("GATEWAY_EXEC_ARMED")
    if override is not None:
        return "env" if override else ""
    cfg = load_local_config() if local_cfg is None else local_cfg
    if cfg.get("auto_arm_exec") is True:
        return "local"
    return "persisted" if load_exec_armed(data_dir) else ""


def resolve_exec_armed(data_dir: Path, local_cfg: dict | None = None) -> bool:
    """按 ENV > config.local.json(auto_arm_exec) > data_dir/settings.json 解析 exec_armed。"""
    return bool(_arm_source(data_dir, local_cfg))


def resolve_job_timeout_max_s(data_dir: Path, local_cfg: dict | None = None) -> int:
    """按 ENV > data_dir/settings.json > config.local.json(job_timeout_max_s) 解析超时。"""
    cfg = load_local_config() if local_cfg is None else local_cfg
    try:
        default = normalize_job_timeout_max_s(cfg.get("job_timeout_max_s", DEFAULT_JOB_TIMEOUT_MAX_S))
    except ValueError:
        default = DEFAULT_JOB_TIMEOUT_MAX_S
    override = _clamped_int(os.environ.get("GATEWAY_JOB_TIMEOUT_MAX_S"), JOB_TIMEOUT_MIN_S, JOB_TIMEOUT_MAX_S, None)
    return override if override is not None else load_job_timeout_max_s(data_dir, default=default)


def resolve_auto_kill_anomalies(data_dir: Path) -> bool:
    """按 ENV > data_dir/settings.json 解析 auto_kill_anomalies（与通道 A 一致）。"""
    override = _env_flag("GATEWAY_AUTO_KILL_ANOMALIES")
    return override if override is not None else load_auto_kill_anomalies(data_dir)


def _load_or_create_password(data_dir: Path) -> str:
    """口令必须跨重启保持稳定，否则已授权的客户端会被强制重新登录。
    因此优先从磁盘读回，仅在文件确实不存在时才生成新口令并原子落盘。"""
    cred_path = data_dir / "credentials.json"
    try:
        raw_text = cred_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        pwd = secrets.token_urlsafe(24)
        _atomic_write_text(cred_path, json.dumps({"login_password": pwd}))
        return pwd
    except (UnicodeDecodeError, OSError) as exc:
        _warn(f"读取 {cred_path} 失败，保留原文件不覆盖口令：{exc}")
        raise

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        _warn(f"解析 {cred_path} 失败，保留原文件不覆盖口令：{exc}")
        raise

    if isinstance(data, dict):
        pwd = data.get("login_password")
        if pwd:
            return pwd

    msg = f"{cred_path} 缺少有效的 login_password 字段，保留原文件不覆盖口令"
    _warn(msg)
    raise ValueError(msg)


def _configured(local: dict, key: str):
    return os.environ.get(f"GATEWAY_{key.upper()}", "").strip() or local.get(key)


def _agent_presets(raw: object) -> dict[str, dict[str, Any]]:
    """Only structured CLI presets; retain unknown fields for extensions."""
    presets = {}
    if not isinstance(raw, dict):
        return presets
    for name, preset in raw.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(preset, dict):
            continue
        exe = str(preset.get("exe") or "").strip()
        if not exe:
            continue
        args = preset.get("args")
        env = preset.get("env_allowlist")
        mode = str(preset.get("prompt_mode") or "stdin").strip().lower()
        try:
            timeout = int(preset.get("timeout_s"))
        except (TypeError, ValueError):
            timeout = 0
        presets[name.strip()] = dict(
            preset, exe=exe, args=[str(a) for a in args] if isinstance(args, list) else [],
            env_allowlist=_strings(env) if isinstance(env, list) else [],
            prompt_mode=mode if mode in ("stdin", "file_arg") else "stdin",
            timeout_s=max(10, min(timeout, JOB_TIMEOUT_MAX_S)) if timeout > 0 else 0,
        )
    return presets


def _extension_ids(local: dict) -> list[str]:
    raw = _configured(local, "allowed_extension_ids")
    if isinstance(raw, str):
        raw = raw.split(",")
    ids = _strings(raw) if isinstance(raw, list) else []
    # Only consult the native-host manifest if both explicit sources are empty.
    return list(dict.fromkeys(x.lower() for x in ids)) or _load_native_host_extension_ids()


def load_config(argv: list[str] | None = None) -> GatewayConfig:
    parser = argparse.ArgumentParser(description="本地 MCP 网关配置")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--public-base-url", type=str, default=None)
    parser.add_argument("--project-dir", type=str, default=None)
    parser.add_argument("--data-dir", type=str, default=None)
    args = parser.parse_args(argv)

    local_cfg_path = resolve_local_config_path()
    local_cfg = load_local_config()
    port = args.port or int(os.environ.get("GATEWAY_PORT") or local_cfg.get("port") or 8787)
    public_base_url = (
        args.public_base_url
        or os.environ.get("GATEWAY_PUBLIC_BASE_URL")
        or str(local_cfg.get("public_base_url") or "")
    ).rstrip("/")
    project_dir_raw = args.project_dir or os.environ.get("GATEWAY_PROJECT_DIR", ".")
    data_dir_raw = args.data_dir or os.environ.get("GATEWAY_DATA_DIR", "data")

    # 用 realpath 规整，避免相对路径或符号链接在后续路径校验里产生歧义。
    project_root = Path(os.path.realpath(project_dir_raw))
    if not project_root.is_dir():
        raise SystemExit(f"项目目录不存在，无法启动网关：{project_root}")

    data_dir = Path(os.path.realpath(data_dir_raw))

    host = (os.environ.get("GATEWAY_HOST") or str(local_cfg.get("host") or "127.0.0.1")).strip()
    if host.lower() not in {"127.0.0.1", "::1", "localhost"} and os.environ.get("GATEWAY_ALLOW_NON_LOOPBACK") != "1":
        raise SystemExit("非回环监听需显式设置 GATEWAY_ALLOW_NON_LOOPBACK=1。")
    explicit_password = os.environ.get("GATEWAY_LOGIN_PASSWORD")
    if explicit_password is not None and len(explicit_password.strip()) < 12:
        raise SystemExit("显式设置的 GATEWAY_LOGIN_PASSWORD 至少需要 12 个字符。")
    login_password = explicit_password if explicit_password is not None else _load_or_create_password(data_dir)
    # public_base_url 是 OAuth 的 issuer，也是 Gemini 侧填写的服务器地址。
    # 没显式配置时按本机 Tailscale 身份现取：写死域名会在换账号/换主机名后
    # 继续对外声明旧地址，表现为「连不上」或「连上了但鉴权一直失败」。
    # 探测为空时重试一次，仍为空直接拒绝启动：它同时决定 MCP 的 Host 白名单，
    # 退化成 http://host:port 会让公网请求全部 421，而进程看起来一切正常。
    _root = str(Path(__file__).resolve().parent)
    if _root not in sys.path:
        sys.path.insert(0, _root)
    from public_url import FAIL_MESSAGE, detect_tailscale_base_url_with_retry, validate_public_base_url

    if not public_base_url:
        try:
            public_base_url = detect_tailscale_base_url_with_retry()
        except Exception as exc:
            print(f"[config] Tailscale 探测抛出异常：{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        if not public_base_url:
            raise SystemExit(FAIL_MESSAGE)
    public_base_url = validate_public_base_url(public_base_url)

    allow_write = _env_flag("GATEWAY_ALLOW_WRITE")
    if allow_write is None:
        allow_write = load_allow_write(data_dir)
    arm_source = _arm_source(data_dir, local_cfg)
    enable_dispatch = _env_flag("GATEWAY_ENABLE_DISPATCH")
    if enable_dispatch is None:
        enable_dispatch = local_cfg.get("enable_dispatch") is True
    allow_self_dispatch = local_cfg.get("allow_self_dispatch") is True
    model = local_cfg.get("dot_delegate_model")
    dot_delegate_model = (model.strip() if isinstance(model, str) else "") or DEFAULT_DOT_DELEGATE_MODEL
    agent_presets = _agent_presets(local_cfg.get("agent_presets"))

    sync_wait_s = max(1, min(int(os.environ.get("GATEWAY_SYNC_WAIT_S") or local_cfg.get("sync_wait_s") or 12), 20))
    poll_wait_max_s = max(1, min(int(os.environ.get("GATEWAY_POLL_WAIT_MAX_S") or local_cfg.get("poll_wait_max_s") or 30), 30))
    max_channel_concurrent = _clamped_int(
        _configured(local_cfg, "max_channel_concurrent"), JOB_CONCURRENT_MIN, JOB_CONCURRENT_MAX,
        DEFAULT_MAX_CHANNEL_CONCURRENT,
    )
    max_global_concurrent = _clamped_int(
        _configured(local_cfg, "max_global_concurrent"), max_channel_concurrent, JOB_CONCURRENT_MAX,
        max(max_channel_concurrent, DEFAULT_MAX_GLOBAL_CONCURRENT),
    )
    job_timeout_max_s = resolve_job_timeout_max_s(data_dir, local_cfg)
    auto_kill_anomalies = resolve_auto_kill_anomalies(data_dir)
    raw_origins = local_cfg.get("allowed_public_origins")
    allowed_origins = (
        [str(x) for x in raw_origins if isinstance(x, str) and x.strip()]
        if isinstance(raw_origins, list) and raw_origins
        else ["https://gemini.google.com", "https://chatgpt.com"]
    )
    allowed_extension_ids = _extension_ids(local_cfg)
    raw_hosts = _configured(local_cfg, "allowed_redirect_hosts")
    if not isinstance(raw_hosts, (list, tuple, set, frozenset, str)):
        raw_hosts = ()
    allowed_redirect_hosts = normalize_redirect_hosts(raw_hosts) or DEFAULT_ALLOWED_REDIRECT_HOSTS
    writable_projects = load_writable_projects(data_dir)

    cfg = GatewayConfig(
        host=host, port=port, public_base_url=public_base_url, project_root=project_root,
        access_token_ttl_s=int(os.environ.get("GATEWAY_ACCESS_TOKEN_TTL_S", DEFAULT_ACCESS_TOKEN_TTL_S)),
        auth_code_ttl_s=int(os.environ.get("GATEWAY_AUTH_CODE_TTL_S", 60)),
        data_dir=data_dir, login_password=login_password,
        session_cookie=os.environ.get(DEFAULT_SESSION_COOKIE_ENV) or SESSION_COOKIE_NAME,
        allow_write=allow_write, writable_projects=writable_projects, exec_armed=False,
        enable_dispatch=enable_dispatch, allow_self_dispatch=allow_self_dispatch, agent_presets=agent_presets,
        dot_delegate_model=dot_delegate_model, allow_self_edit=resolve_allow_self_edit(local_cfg),
        sync_wait_s=sync_wait_s, poll_wait_max_s=poll_wait_max_s, job_timeout_max_s=job_timeout_max_s,
        max_channel_concurrent=max_channel_concurrent, max_global_concurrent=max_global_concurrent,
        auto_kill_anomalies=auto_kill_anomalies, allowed_public_origins=allowed_origins,
        allowed_extension_ids=allowed_extension_ids, allowed_redirect_hosts=allowed_redirect_hosts,
        local_config_root=local_cfg_path.parent, local_config_path=local_cfg_path,
    )
    if arm_source:
        cfg.arm_exec()
        notices = {
            "env": "[config] 警告：已通过环境变量 GATEWAY_EXEC_ARMED 开启命令执行授权（手动关闭前持续有效）。",
            "local": "[config] 已按 config.local.json(auto_arm_exec=true) 开启命令执行常驻授权（重启保持，手动可关）。",
            "persisted": "[config] 已从 settings.json 恢复命令执行常驻授权（重启保持，手动可关）。",
        }
        print(notices[arm_source], file=sys.stderr, flush=True)
    return cfg
