"""projects.json 跨进程锁、内存只读快照缓存、路径校验与变更广播钩子。"""
from __future__ import annotations

import asyncio
import json
import os
import stat
import sys
import threading
import weakref
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping

import win_platform
from config import resolve_allow_self_edit
from workflow_guides import user_workflows_dir

_GATEWAY_ROOT = Path(__file__).resolve().parents[1]
_PROJECT_STATE_DIRS: ContextVar[tuple[Path, ...]] = ContextVar("project_state_dirs", default=())
_PROJECTS_THREAD_LOCK = threading.Lock()
_PROJECTS_CACHE_LOCK = threading.Lock()
# 缓存结构：规范化路径 -> ((mtime_ns, size), frozen_snapshot)
_PROJECTS_CACHE: dict[str, tuple[tuple[int, int], Mapping[str, Any]]] = {}
_PROJECTS_UPDATE_HOOKS: dict[int, weakref.WeakMethod] = {}

_NAME_MAX_LEN = 40
_NAME_FORBIDDEN_CHARS = "\\/:"


def lookup_project_entry(
    name: str, entries: Mapping[str, str], *, config: Any = None
) -> tuple[str | None, Path | None, str | None]:
    canonical_name: str | None = None
    raw = entries.get(name)
    if raw is not None:
        canonical_name = name
    else:
        lowered = name.lower()
        ci_hits = [(k, p) for k, p in entries.items() if k.lower() == lowered]
        if len(ci_hits) == 1:
            canonical_name, raw = ci_hits[0]
    if not raw or not canonical_name:
        available = sorted(entries.keys())
        return None, None, f"未知项目：{name!r}。请先调用 list_projects 查看可用项目：{available}"
    target, error = resolve_project_root_path(raw, config=config)
    if error or target is None:
        return canonical_name, None, f"项目目录不存在或不允许使用：{canonical_name!r}。请在管理台检查登记。"
    return canonical_name, target, None

def _is_same_root(a: Path, b: Path) -> bool:
    try:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))
    except OSError:
        return False

def project_write_target_enabled(config, canonical_name: str, target: Path) -> bool:
    """Shared primary-root / writable-project rule. Callers check global write separately."""
    current = config.project_root
    return ((current is not None and _is_same_root(target, current))
            or config.is_project_write_enabled(canonical_name))


def _facade_fn(name: str, local_fn: Callable[..., Any]) -> Callable[..., Any]:
    """若顶层 admin 包已被加载且存在同名属性，优先返回门面属性以兼容外部对 admin.* 的替换。"""
    mod = sys.modules.get("admin")
    if mod is not None:
        fn = getattr(mod, name, None)
        if callable(fn):
            return fn
    return local_fn


@contextmanager
def projects_file_lock(path: Path):
    """跨进程文件锁 + 进程内线程锁，保护双通道共享的 projects.json 读写。"""
    lock_path = path.with_suffix(path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _PROJECTS_THREAD_LOCK:
        with open(lock_path, "a+b") as lf:
            if os.name == "nt":
                import msvcrt

                lf.seek(0, os.SEEK_END)
                if lf.tell() == 0:
                    lf.write(b"\0")
                    lf.flush()
                lf.seek(0)
                msvcrt.locking(lf.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    lf.seek(0)
                    msvcrt.locking(lf.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def _normalize_projects_data(data: Any) -> dict:
    """将 projects.json 内容规范化为统一结构，便于比较实质变更与构造只读快照。"""
    if not isinstance(data, dict):
        return {"projects": {}, "active": "", "recent": [], "default": ""}
    projects = data.get("projects")
    if not isinstance(projects, dict):
        projects = {}
    recent = data.get("recent")
    if not isinstance(recent, list):
        recent = []
    return {
        "projects": {str(k): str(v) for k, v in projects.items()},
        "active": str(data.get("active") or ""),
        "recent": [dict(r) for r in recent if isinstance(r, dict)][:10],
        "default": str(data.get("default") or ""),
    }


def _read_projects_unlocked(path: Path) -> dict:
    empty = {"projects": {}, "active": "", "recent": [], "default": ""}
    if not path.exists():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return empty
    return _normalize_projects_data(data)


def _read_projects_strict_unlocked(path: Path) -> tuple[bool, dict]:
    """写回前严格读取项目清单：仅文件不存在时初始化空结构，遇到损坏 JSON 或 I/O 异常直接失败。"""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False, _normalize_projects_data({})
    if not isinstance(data, dict) or not isinstance(data.get("projects", {}), dict):
        raise ValueError("项目清单格式无效，未修改项目清单")
    return True, _normalize_projects_data(data)


_read_switch_source = _read_projects_strict_unlocked


def _write_projects_unlocked(path: Path, data: dict) -> None:
    win_platform.atomic_write_text(
        path,
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
    )


def _projects_cache_key(path: Path) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


def _freeze_projects_snapshot(data: Mapping[str, Any]) -> Mapping[str, Any]:
    """构造不可变只读快照（MappingProxyType + tuple），供事件循环与多线程零拷贝共享。"""
    normalized = _normalize_projects_data(dict(data))
    return MappingProxyType(
        {
            "projects": MappingProxyType(normalized["projects"]),
            "active": normalized["active"],
            "recent": tuple(MappingProxyType(r) for r in normalized["recent"]),
            "default": normalized["default"],
        }
    )


def _copy_projects_data(data: Mapping[str, Any]) -> dict:
    return {
        "projects": dict(data.get("projects") or {}),
        "active": str(data.get("active") or ""),
        "recent": [dict(r) for r in (data.get("recent") or ()) if isinstance(r, Mapping)],
        "default": str(data.get("default") or ""),
    }


def _refresh_projects_cache_unlocked(path: Path, data: Mapping[str, Any]) -> Mapping[str, Any]:
    """持有文件锁写盘或确认内容最新后主动刷新内存只读快照，避免紧随其后的读取再次持锁读盘。"""
    key = _projects_cache_key(path)
    snapshot = _freeze_projects_snapshot(data)
    try:
        st_after = path.stat()
        sig_after = (st_after.st_mtime_ns, st_after.st_size)
    except OSError:
        sig_after = None
    with _PROJECTS_CACHE_LOCK:
        if sig_after is not None:
            _PROJECTS_CACHE[key] = (sig_after, snapshot)
        else:
            _PROJECTS_CACHE.pop(key, None)
    return snapshot


def get_projects_snapshot_if_fresh(path: Path) -> Mapping[str, Any] | None:
    """事件循环快路径：仅当内存只读快照与磁盘 (mtime_ns, size) 一致时 O(1) 返回，未命中返回 None。"""
    key = _projects_cache_key(path)
    try:
        st = path.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        with _PROJECTS_CACHE_LOCK:
            _PROJECTS_CACHE.pop(key, None)
        return None
    with _PROJECTS_CACHE_LOCK:
        cached = _PROJECTS_CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]
    return None


def load_projects_snapshot(path: Path) -> Mapping[str, Any]:
    """读取项目清单只读快照（命中缓存零拷贝返回，未命中时受跨进程文件锁保护并回填快照）。"""
    cached = get_projects_snapshot_if_fresh(path)
    if cached is not None:
        return cached
    read_fn = _facade_fn("_read_projects_unlocked", _read_projects_unlocked)
    with projects_file_lock(path):
        data = read_fn(path)
        return _refresh_projects_cache_unlocked(path, data)


def load_projects(path: Path) -> dict:
    """读取项目清单可变副本（基于只读快照缓存，未命中时受跨进程文件锁保护）。"""
    return _copy_projects_data(load_projects_snapshot(path))


def save_projects(path: Path, data: dict) -> None:
    """原子写项目清单（受跨进程文件锁保护 + 临时文件安全替换），写后主动刷新只读快照。"""
    normalized = _normalize_projects_data(data)
    write_fn = _facade_fn("_write_projects_unlocked", _write_projects_unlocked)
    with projects_file_lock(path):
        write_fn(path, normalized)
        _refresh_projects_cache_unlocked(path, normalized)


def update_projects(
    path: Path,
    updater: Callable[[dict], dict | None],
    *,
    require_valid_source: bool = True,
    on_saved: Callable[[], None] | None = None,
) -> dict:
    """清单和内存投影共用一次提交。写回路径一律严格读取，避免损坏/读错时拿空表覆写原文件。"""
    _ = require_valid_source  # 保留关键字参数兼容既有调用方；所有写回路径一律严格校验源清单
    strict_read_fn = _facade_fn("_read_projects_strict_unlocked", _read_projects_strict_unlocked)
    write_fn = _facade_fn("_write_projects_unlocked", _write_projects_unlocked)
    with projects_file_lock(path):
        existed, data = strict_read_fn(path)
        before = _copy_projects_data(data)
        updated = updater(data)
        if updated is not None:
            data = updated
        after = _normalize_projects_data(data)
        # 项目顺序决定启动时的首目录回退，不能让纯重排只进缓存、不写入清单。
        if not existed or after != before or tuple(after["projects"]) != tuple(before["projects"]):
            write_fn(path, after)
        # 副通道切换可能无需改清单，仍按锁内提交顺序投影，不依赖请求协程恢复。
        if on_saved is not None:
            on_saved()
        _refresh_projects_cache_unlocked(path, after)
        return _copy_projects_data(after)


async def switch_project_root(
    projects_path: Path,
    target_config: Any,
    target: str | Path,
    *,
    primary: bool,
    update: Callable[..., dict],
) -> str | None:
    """在清单锁内解析并核验最终根目录；先更新清单，再切内存根目录。"""
    resolved = None
    error = None

    def _switch(data: dict) -> dict:
        nonlocal resolved, error
        entries = data["projects"]
        if isinstance(target, str) and target not in entries:
            error = "项目不存在或目录无效"
            return data
        raw_path = entries[target] if isinstance(target, str) else str(target)
        resolved, error = resolve_project_root_path(raw_path, config=target_config)
        if error:
            return data
        if isinstance(target, str):
            if primary:
                data["active"] = target
        else:
            path = str(resolved)
            recent = [r for r in data["recent"] if r.get("path") != path]
            recent.insert(0, {"path": path, "at": datetime.now().strftime("%Y-%m-%d %H:%M")})
            data["recent"] = recent[:10]
            if primary:
                data["active"] = ""
                for name, raw in entries.items():
                    real = _normalize_for_compare(raw)
                    if real and Path(real) == resolved:
                        data["active"] = name
                        break
        return data

    def _apply_root() -> None:
        if resolved is not None:
            target_config.project_root = resolved

    await asyncio.to_thread(update, projects_path, _switch, require_valid_source=True, on_saved=_apply_root)
    return error


def invalid_name_reason(name: str) -> str | None:
    """校验「常用项目」名字是否合法；合法返回 None，否则返回具体原因文案。"""
    if not name or not name.strip():
        return "名字不能为空或全是空白"
    if len(name) > _NAME_MAX_LEN:
        return f"名字不能超过 {_NAME_MAX_LEN} 个字符"
    for ch in name:
        if ord(ch) < 32 or ord(ch) == 127:
            return "名字不能包含控制字符"
        if ch in _NAME_FORBIDDEN_CHARS:
            return "名字不能包含路径分隔符 \\ / :"
    return None


def default_project_name(real_path: str) -> str:
    """从目录路径推出一个可读的默认名字，供只选目录未输名字的场景使用。"""
    base = os.path.basename(str(real_path).rstrip("\\/"))
    if base:
        return base
    drive, _ = os.path.splitdrive(str(real_path))
    return f"{drive[0]}盘" if drive else "根目录"


def _normalize_for_compare(raw_path: str) -> str | None:
    """统一走 realpath 再比较，避免字符串差异被误判成不同路径。"""
    try:
        return os.path.realpath(raw_path)
    except (OSError, ValueError, TypeError):
        return None


@contextmanager
def project_state_dirs(state_dirs: tuple[Path, ...]):
    """给没有 config 参数的浏览器路由传递本实例的状态目录；to_thread 继承请求上下文。"""
    token = _PROJECT_STATE_DIRS.set(state_dirs)
    try:
        yield
    finally:
        _PROJECT_STATE_DIRS.reset(token)


def _protected_project_dirs(
    state_dirs: tuple[Path, ...], *, gateway: Path, self_edit: bool, projects_file: Path | None,
):
    if not self_edit:
        yield gateway
    # 单独解析这些子目录：即使它们是指向程序目录外的 Junction，也要保护实际位置。
    bundled = [_GATEWAY_ROOT / name for name in (".venv", "workflows", "data", "data-gpt", "runtime")]
    if Path(sys.prefix).name.casefold() == ".venv":
        bundled.append(Path(sys.prefix))
    for path in bundled:
        protected = Path(os.path.realpath(path))
        if not (self_edit and protected.is_relative_to(gateway)):
            yield protected

    yield Path(os.path.realpath(Path.home() / ".ssh"))
    yield Path(os.path.realpath(user_workflows_dir()))
    if not state_dirs:
        state_dirs = tuple(
            Path(raw) for key in ("GW_STATE_DIR", "GATEWAY_DATA_DIR", "GATEWAY_DATA_DIR_B")
            if (raw := os.environ.get(key))
        )
    for path in state_dirs:
        protected = Path(os.path.realpath(path))
        # 自定义状态、票据和清单不一定受底层文件规则覆盖，不能一概豁免。
        if self_edit and protected.is_relative_to(gateway):
            parts = protected.relative_to(gateway).parts
            top = parts[0].casefold() if parts else ""
            if top in ("data", "runtime") or top.startswith("data-"):
                continue
            # 底层只保护单个清单文件，不保护同名目录。仅豁免配置中的清单一次。
            if protected == projects_file == gateway / "projects.json":
                projects_file = None
                try:
                    if stat.S_ISREG(protected.lstat().st_mode):
                        continue
                except FileNotFoundError:
                    continue  # 首次启动尚未创建清单；其他元数据错误交给上层拒绝。
        yield protected


def resolve_project_root_path(
    raw_path: str, *, config: Any = None, state_dirs: tuple[Path, ...] = (),
) -> tuple[Path | None, str | None]:
    """返回受检的真实路径，调用方直接使用该路径，不再二次解析用户输入。"""
    cleaned = (raw_path or "").strip()
    if not cleaned:
        return None, "路径不能为空"
    if "\x00" in cleaned:
        return None, "路径包含非法空字节"
    if cleaned.startswith(("\\\\", "//")):
        return None, f"禁止使用 UNC 网络路径作为项目目录：{cleaned}"
    try:
        resolved = Path(os.path.realpath(cleaned))
        if str(resolved).startswith(("\\\\", "//")):
            return None, f"禁止使用 UNC 网络路径作为项目目录：{cleaned}"
        if not resolved.is_dir():
            return None, f"目录不存在或不是有效目录：{cleaned}"
        if resolved == resolved.parent:
            return None, f"禁止将磁盘根目录设为项目根：{cleaned}"
        if resolved == Path(r"C:\Users") or any(resolved.is_relative_to(Path(system)) for system in (
            r"C:\Windows", r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData",
        )):
            return None, f"禁止将系统目录设为项目根：{cleaned}"
        dirs = state_dirs or getattr(config, "state_dirs", ()) or _PROJECT_STATE_DIRS.get()
        if not dirs and (data_dir := getattr(config, "data_dir", None)) is not None:
            dirs = (data_dir,)
        # 仅精确仓根可选择自编辑；已有实例始终使用启动时的配置。
        gateway = Path(os.path.realpath(_GATEWAY_ROOT))
        self_edit = resolved == gateway and (
            getattr(config, "allow_self_edit", False) is True
            if config is not None else resolve_allow_self_edit()
        )
        # WindowsPath 按组件、大小写不敏感地比较；父目录会暴露整个受保护子树，也必须拒绝。
        for protected in _protected_project_dirs(
            dirs, gateway=gateway, self_edit=self_edit, projects_file=getattr(config, "projects_file", None),
        ):
            if resolved.is_relative_to(protected) or protected.is_relative_to(resolved):
                return None, f"禁止将与受保护目录重叠的路径设为项目根：{cleaned}"
    except (OSError, RuntimeError, ValueError) as exc:
        return None, f"路径无效：{exc}"
    return resolved, None


def validate_project_root_path(
    raw_path: str, *, config: Any = None, state_dirs: tuple[Path, ...] = (),
) -> str | None:
    """校验项目根路径；成功返回 None，否则返回拒绝原因。"""
    return resolve_project_root_path(raw_path, config=config, state_dirs=state_dirs)[1]


def get_projects_update_hook(config: Any) -> Callable[..., Any] | None:
    """获取与指定主通道 config 绑定的项目变更 SSE 广播钩子。"""
    ref = _PROJECTS_UPDATE_HOOKS.get(id(config))
    return ref() if ref is not None else None


def unregister_projects_update_hook(config: Any, bus: Any) -> None:
    # 重复构建时，旧宿主的清理不得移除新宿主的订阅。
    hook = get_projects_update_hook(config)
    if hook is not None and hook.__self__.event_bus is bus:
        _PROJECTS_UPDATE_HOOKS.pop(id(config), None)
