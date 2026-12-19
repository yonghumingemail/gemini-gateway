"""AdminContext 依赖注入容器与跨路由共享的运行时状态/快照采集逻辑。"""
from __future__ import annotations

import asyncio
import logging
import os
import sys
import time
import weakref
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from starlette.requests import Request
from starlette.responses import JSONResponse

from admin.bootstrap import loopback_http_origins
from admin.channel import resolve_extra_channel, resolve_html_channel
from admin.event_bus import StateEventBus
from admin.projects_store import (
    _PROJECTS_UPDATE_HOOKS,
    _normalize_for_compare,
    get_projects_snapshot_if_fresh,
    resolve_project_root_path,
    load_projects,
)
from config import (
    DEFAULT_JOB_TIMEOUT_MAX_S,
    GatewayConfig,
    JOB_TIMEOUT_MAX_S,
    JOB_TIMEOUT_MIN_S,
)
from fs_tools import list_backups

logger = logging.getLogger("gateway.admin")

_SSE_HEARTBEAT_SECONDS = 15.0
_TELEMETRY_SUMMARY_TTL_S = 3.0

def resolve_admin_symbol(name: str, fallback: Any) -> Any:
    """优先解析顶层 admin 包门面上的同名符号，保持与外部测试补丁的 100% 兼容。"""
    mod = sys.modules.get("admin")
    if mod is not None:
        val = getattr(mod, name, None)
        if val is not None:
            return val
    return fallback


def _normalize_job_category(kind: Any) -> str:
    """将底层作业 kind 归一化为监控/面板标准类别：agent_task / verify / command。"""
    k = str(kind or "").strip().lower()
    if k == "agent_task":
        return "agent_task"
    if k == "verify":
        return "verify"
    return "command"


def _read_lightweight_task_title(prompt_path: Path, *, max_bytes: int = 2048) -> str:
    """轻量读取 prompt.md 头部提取任务标题（最多读 2KB，跳过 Wave/Parent/Scope 元数据行）。"""
    try:
        if not prompt_path.is_file():
            return ""
        with prompt_path.open("rb") as fh:
            raw = fh.read(max_bytes)
        text = raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith(("- wave:", "- parent task:", "- allowed write scope")):
            continue
        if line.startswith("#"):
            title = line.lstrip("#").strip()
            if title:
                return title[:120]
            continue
        return line[:120]
    return ""


def _load_job_tasks(dispatcher, ids):
    """Prefer one point lookup. Older dispatchers support only list/load."""
    if not ids or dispatcher is None:
        return {}
    batch = getattr(dispatcher, "get_agent_tasks_by_ids", None)
    if not callable(batch):
        db = getattr(dispatcher, "_state_db", None)
        if db is None:
            db = getattr(dispatcher, "state_db", None)
        batch = getattr(db, "get_agent_tasks_by_ids", None)
    if callable(batch):
        try:
            result = batch(list(ids)) or {}
            if isinstance(result, dict):
                return {key: row for raw, row in result.items()
                        if (key := str(raw or "").strip()) and isinstance(row, dict)}
        except Exception:
            pass

    tasks = {}
    list_tasks = getattr(dispatcher, "list_tasks", None)
    if callable(list_tasks):
        limit = max(len(ids) * 2, 100)
        try:
            try:
                rows = list(list_tasks(limit=limit, channel=None, strip_paths=False, include_bundle=False) or [])
            except TypeError:
                rows = list(list_tasks(limit=limit, channel=None) or [])
        except Exception:
            rows = []
        for row in rows:
            if isinstance(row, dict):
                key = str(row.get("task_id") or "").strip()
                if key in ids:
                    tasks[key] = row

    load = getattr(dispatcher, "_load_task", None)
    if callable(load):
        for key in ids:
            if key in tasks:
                continue
            try:
                row = load(key)
                if isinstance(row, dict):
                    tasks[key] = row
            except Exception:
                continue
    return tasks


def _enrich_jobs_with_agent_tasks(
    items: list[dict[str, Any]],
    agent_dispatcher: Any,
) -> list[dict[str, Any]]:
    """批量用 agent_tasks 富化 kind=='agent_task' 的进程/作业条目，避免 N+1 查询。"""
    if not items:
        return items

    tasks = []
    for item in items:
        item["category"] = _normalize_job_category(item.get("kind"))
        if item["category"] == "agent_task":
            tid = str(item.get("task_id") or item.get("job_id") or "").strip()
            tasks.append((item, tid))
    tasks_by_id = _load_job_tasks(agent_dispatcher, dict.fromkeys(tid for _, tid in tasks if tid))

    title_cache: dict[str, str] = {}

    def _resolve_title(tid: str, task_row: dict[str, Any], ch_hint: str) -> str:
        direct = str(task_row.get("task_title") or task_row.get("title") or "").strip()
        if direct:
            return direct[:120]
        if not tid:
            return ""
        if tid in title_cache:
            return title_cache[tid]
        resolved = ""
        if agent_dispatcher is not None:
            jm = None
            get_jm = getattr(agent_dispatcher, "_get_job_manager", None)
            if callable(get_jm):
                try:
                    jm = get_jm(ch_hint or "gemini")
                except Exception:
                    jm = None
            if jm is None:
                jm = getattr(agent_dispatcher, "_default_job_manager", None)
            jobs_dir = getattr(jm, "jobs_dir", None) if jm is not None else None
            if jobs_dir is not None:
                try:
                    resolved = _read_lightweight_task_title(Path(jobs_dir) / tid / "prompt.md")
                except Exception:
                    resolved = ""
        title_cache[tid] = resolved
        return resolved

    for item, tid in tasks:
        task_row = tasks_by_id.get(tid) or {}
        ch_hint = str(task_row.get("channel") or item.get("channel") or "gemini").strip()
        existing_title = str(item.get("task_title") or "").strip()
        task_title = existing_title or _resolve_title(tid, task_row, ch_hint)
        item.update(task_id=tid, task_title=task_title)
        item["preset"] = str(task_row.get("preset") or item.get("preset") or item.get("profile") or "")
        item["model"] = str(item.get("model") or task_row.get("model") or "")
        item["project"] = str(task_row.get("project") or task_row.get("project_name") or item.get("project") or "")
        for field in ("wave_id", "source"):
            item[field] = str(task_row.get(field) or item.get(field) or "")
        item["task_state"] = str(task_row.get("state") or task_row.get("status") or item.get("task_state") or "")
    return items


@dataclass
class AdminContext:
    """管理台显式依赖注入上下文，彻底取代 build_admin_routes 的巨型闭包。"""

    config: GatewayConfig
    projects_path: Path
    job_manager: Any = None
    loop_lag_probe: Any = None
    extra_channels: dict[str, dict[str, Any]] | None = None
    on_local_write: Callable[..., None] | None = None
    event_bus: StateEventBus = field(default_factory=StateEventBus)
    agent_dispatcher: Any = None
    v3_runtime: dict[str, Any] | None = None
    allowed_cockpit_origins: frozenset[str] = field(default_factory=frozenset)
    allowed_ext_origins: frozenset[str] = field(default_factory=frozenset)
    telemetry_summary_cache: dict[str | None, tuple[float, dict[str, Any]]] = field(default_factory=dict)
    live_state_inflight: dict[tuple[str, bool, frozenset[str]], asyncio.Task[Any]] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        config: GatewayConfig,
        projects_path: Path,
        *,
        job_manager: Any = None,
        loop_lag_probe: Any = None,
        extra_channels: dict[str, dict[str, Any]] | None = None,
        on_local_write: Callable[..., None] | None = None,
        event_bus: StateEventBus | None = None,
        agent_dispatcher: Any = None,
        v3_runtime: dict[str, Any] | None = None,
    ) -> AdminContext:
        bus = event_bus if event_bus is not None else StateEventBus()
        if job_manager is not None and hasattr(job_manager, "set_event_bus"):
            try:
                job_manager.set_event_bus(bus)
            except Exception:
                pass
        if agent_dispatcher is not None and hasattr(agent_dispatcher, "set_event_bus"):
            try:
                agent_dispatcher.set_event_bus(bus)
            except Exception:
                pass
        for _ch_info in (extra_channels or {}).values():
            if isinstance(_ch_info, dict):
                _ch_jm = _ch_info.get("job_manager")
                if _ch_jm is not None and hasattr(_ch_jm, "set_event_bus"):
                    try:
                        _ch_jm.set_event_bus(bus)
                    except Exception:
                        pass

        bootstrap = (v3_runtime or {}).get("bootstrap")
        port = bootstrap.admin_port if bootstrap is not None else config.port
        allowed_cockpit_origins = loopback_http_origins(port)
        allowed_ext_ids = frozenset(
            eid.strip().lower()
            for eid in (getattr(config, "allowed_extension_ids", None) or [])
            if isinstance(eid, str) and eid.strip()
        )
        allowed_ext_origins = frozenset(f"chrome-extension://{eid}" for eid in allowed_ext_ids)

        ctx = cls(
            config=config,
            projects_path=projects_path,
            job_manager=job_manager,
            loop_lag_probe=loop_lag_probe,
            extra_channels=extra_channels,
            on_local_write=on_local_write,
            event_bus=bus,
            agent_dispatcher=agent_dispatcher,
            v3_runtime=v3_runtime,
            allowed_cockpit_origins=allowed_cockpit_origins,
            allowed_ext_origins=allowed_ext_origins,
        )
        cfg_id = id(config)

        def discard(ref):
            if _PROJECTS_UPDATE_HOOKS.get(cfg_id) is ref:
                _PROJECTS_UPDATE_HOOKS.pop(cfg_id, None)

        _PROJECTS_UPDATE_HOOKS[cfg_id] = weakref.WeakMethod(ctx.on_external_projects_update, discard)
        return ctx

    def resolve_extra_channel(self, raw: str) -> tuple[str, dict[str, Any] | None]:
        return resolve_extra_channel(self.extra_channels, raw)

    def resolve_html_channel(self, request: Request, form_channel: str = ""):
        return resolve_html_channel(
            request,
            self.config,
            self.job_manager,
            self.extra_channels,
            form_channel=form_channel,
        )

    @staticmethod
    def resolve_current_name(project_root: Path | None, entries: dict[str, str]) -> str:
        cur_real = _normalize_for_compare(str(project_root)) if project_root is not None else None
        if not cur_real:
            return ""
        for pname, ppath in entries.items():
            if _normalize_for_compare(ppath) == cur_real:
                return pname
        return ""

    @staticmethod
    def parse_topics_and_backups(request: Request) -> tuple[frozenset[str], bool]:
        raw_topics = (request.query_params.get("topics") or "").strip().lower()
        topics = frozenset(t.strip() for t in raw_topics.split(",") if t.strip())
        inc_param = (request.query_params.get("include_backups") or "").strip().lower()
        include_backups = (inc_param in ("1", "true", "yes")) or ("backups" in topics)
        return (topics or frozenset({"core"})), include_backups

    async def collect_channel_state(
        self,
        ch_config: GatewayConfig,
        ch_job_manager: Any,
        entries: dict[str, str],
        proj_names: list[str],
        *,
        include_backups: bool = False,
        default_project: str = "",
        channel_name: str = "gemini",
    ) -> dict[str, Any]:
        """采集单通道驾驶舱快照：默认不扫描 list_backups，单波并发 gather 所有无依赖阻塞调用。"""
        def terminal(method, fallback, **options):
            try:
                getter = getattr(self.agent_dispatcher, method)
                return getter(channel=channel_name, **options)
            except Exception:
                return fallback

        def _collect_channel_sync():
            current = self.resolve_current_name(ch_config.project_root, entries)
            jobs = ch_job_manager.list_jobs(include_finished=False, limit=1000) if ch_job_manager is not None else None
            last = terminal("get_last_terminal_task", None)
            recent = terminal("get_recent_terminal_tasks_by_project", [], limit_projects=8)
            # 与提交授权时的受检路径保持一致，失效目录仅允许撤权。
            paths = {name: str(resolve_project_root_path(raw, config=ch_config)[0] or "")
                     for name, raw in entries.items()}
            return current, jobs, last, recent, paths

        collect = asyncio.to_thread(_collect_channel_sync)
        if include_backups:
            list_backups_fn = resolve_admin_symbol("list_backups", list_backups)
            channel, backups_raw = await asyncio.gather(
                collect, asyncio.to_thread(list_backups_fn, ch_config.data_dir, limit=12),
            )
        else:
            channel, backups_raw = await collect, []
        cur_name, jobs_resp, last_terminal_task, recent_terminal_tasks, paths = channel

        running_jobs = []
        counts = {"anomaly": 0, "warning": 0}
        for job in (jobs_resp.get("jobs") or []) if jobs_resp is not None else ():
            health = str(job.get("health_status") or "healthy")
            if health in counts:
                counts[health] += 1
            category = _normalize_job_category(job.get("kind"))
            agent = category == "agent_task"
            running_jobs.append({
                "job_id": job.get("job_id"), "kind": job.get("kind"), "category": category,
                "profile": job.get("profile") or "", "project": job.get("project") or "",
                "task_id": str(job.get("job_id") or "") if agent else "", "task_title": "",
                "preset": str(job.get("profile") or "") if agent else "", "model": str(job.get("model") or ""),
                "pid": job.get("pid"), "duration_ms": job.get("duration_ms", 0),
                "idle_seconds": job.get("idle_seconds", 0.0), "health_status": health,
                "anomalies": job.get("anomalies") or [], "cpu_pct": job.get("cpu_pct"),
                "active_processes": job.get("active_processes"), "command": str(job.get("command") or "")[:80],
            })
        if any(job["category"] == "agent_task" for job in running_jobs):
            running_jobs = await asyncio.to_thread(_enrich_jobs_with_agent_tasks, running_jobs, self.agent_dispatcher)

        recent_backups = [
            {"id": b.get("id"), "rel_path": b.get("rel_path"), "action": b.get("action")}
            for b in backups_raw
        ]

        return {
            "current_project": cur_name,
            "project_root": str(ch_config.project_root or ""),
            "default_project": default_project,
            "projects": proj_names,
            "project_paths": paths,
            "writable_projects": sorted(ch_config.writable_projects),
            "allow_write": ch_config.allow_write,
            "exec_armed": ch_config.is_exec_armed(),
            "exec_remaining_s": ch_config.exec_remaining_seconds(),
            "job_timeout_max_s": int(getattr(ch_config, "job_timeout_max_s", DEFAULT_JOB_TIMEOUT_MAX_S)),
            "job_timeout_min_s": JOB_TIMEOUT_MIN_S,
            "job_timeout_hard_max_s": JOB_TIMEOUT_MAX_S,
            "auto_kill_anomalies": bool(getattr(ch_config, "auto_kill_anomalies", False)),
            "anomaly_count": counts["anomaly"],
            "warning_count": counts["warning"],
            "running_jobs": running_jobs,
            "recent_backups": recent_backups,
            "last_terminal_task": last_terminal_task,
            "recent_terminal_tasks": recent_terminal_tasks,
        }

    async def publish_projects_update(
        self,
        target_cfg: GatewayConfig,
        target_jm: Any,
        ch_label: str,
        action_op: str,
    ) -> dict[str, Any]:
        """项目清单变更后采集最新通道快照并广播到 StateEventBus，确保所有客户端即时同步。"""
        load_projects_fn = resolve_admin_symbol("load_projects", load_projects)
        pdata_now = await asyncio.to_thread(load_projects_fn, self.projects_path)
        entries_now = pdata_now.get("projects") or {}
        proj_names_now = list(entries_now.keys())
        snap = await self.collect_channel_state(
            target_cfg,
            target_jm,
            entries_now,
            proj_names_now,
            include_backups=False,
            default_project=str(pdata_now.get("default") or ""),
            channel_name=ch_label,
        )
        self.event_bus.publish(
            "core",
            f"action:{action_op}",
            {"channel": ch_label, "op": action_op, "snapshot": snap},
        )
        return snap

    async def on_external_projects_update(
        self,
        target_cfg: GatewayConfig,
        ch_label: str,
        action_op: str,
    ) -> dict[str, Any]:
        target_jm = self.job_manager
        if target_cfg is not self.config:
            for _einfo in (self.extra_channels or {}).values():
                if isinstance(_einfo, dict) and _einfo.get("config") is target_cfg:
                    target_jm = _einfo.get("job_manager")
                    break
        return await self.publish_projects_update(target_cfg, target_jm, ch_label, action_op)

    def notify_restore_result(self, target_config: GatewayConfig, res: dict[str, Any]) -> None:
        """恢复备份或批次恢复（含部分成功）后刷新本地文件/符号索引（异常静默兜底）。"""
        if self.on_local_write is None or not isinstance(res, dict):
            return
        restored_items = res.get("restored")
        is_batch = isinstance(restored_items, list)
        if not (res.get("ok") or bool(restored_items)):
            return
        if not res.get("ok") and not is_batch:
            return
        raw_root = res.get("project_root")
        target_root = Path(raw_root) if raw_root else target_config.project_root
        if target_root is None:
            return
        changed: list[str] = []
        deleted: list[str] = []
        items = restored_items if is_batch else [res]
        for item in items:
            if not isinstance(item, dict):
                continue
            item_action = str(item.get("action") or "")
            p = str(item.get("path") or "")
            from_p = str(item.get("from_path") or "")
            if item_action == "delete_created":
                if p:
                    deleted.append(p)
            elif item_action == "undo_move":
                if p:
                    changed.append(p)
                    if (target_root / f"{p}.meta").exists():
                        changed.append(f"{p}.meta")
                if from_p:
                    deleted.append(from_p)
                    if not (target_root / f"{from_p}.meta").exists():
                        deleted.append(f"{from_p}.meta")
            elif p:
                if not is_batch or (target_root / p).exists():
                    changed.append(p)
                else:
                    deleted.append(p)
        if not changed and not deleted:
            return
        try:
            self.on_local_write(target_root, changed, deleted=deleted)
        except Exception:
            pass

    async def fetch_telemetry_summary_cached(
        self,
        sdb_obj: Any,
        ch_filter: str | None,
    ) -> dict[str, Any] | None:
        try:
            res = await asyncio.to_thread(
                sdb_obj.get_telemetry_summary,
                channel_id=ch_filter,
            )
        except Exception:
            return None
        if isinstance(res, dict):
            self.telemetry_summary_cache[ch_filter] = (time.monotonic(), res)
        return res

    def collect_all_channel_configs(self) -> list[Any]:
        cfgs: list[Any] = [self.config]
        seen = {id(self.config)}
        for _ch_info in (self.extra_channels or {}).values():
            if isinstance(_ch_info, dict):
                _ch_cfg = _ch_info.get("config")
                if _ch_cfg is not None and id(_ch_cfg) not in seen:
                    seen.add(id(_ch_cfg))
                    cfgs.append(_ch_cfg)
        return cfgs

    def resolve_local_config_path(self) -> Path:
        from config import resolve_local_config_path as _resolve_local_config_path

        override = getattr(self.config, "local_config_path", None)
        if override:
            return Path(override)
        local_root = getattr(self.config, "local_config_root", None)
        if local_root:
            return _resolve_local_config_path(gateway_root=Path(local_root))
        return _resolve_local_config_path()

    @staticmethod
    def _index_snapshot(daemon):
        stats = daemon.stats()
        if not isinstance(stats, dict):
            stats = {}
        projects = stats.get("projects") or {}
        valid = [p for p in projects.values() if isinstance(p, dict)]
        backends = (str(p.get("watcher_backend") or "none") for p in valid)
        return {
            "enabled": bool(stats.get("enabled", True)),
            "project_count": int(stats.get("project_count", len(projects))),
            "watcher_backend": next((b for b in backends if b != "none"), "none"),
            "degraded": any(p.get("degraded") for p in valid),
        }

    @staticmethod
    def _wal_snapshot(db):
        checkpoint = getattr(db, "last_checkpoint", None)
        return {
            "idle_checkpoint_count": int(getattr(db, "idle_checkpoint_count", 0) or 0),
            "last_checkpoint": list(checkpoint) if isinstance(checkpoint, tuple) else checkpoint,
            "last_checkpoint_error": getattr(db, "last_checkpoint_error", None),
        }

    def _runtime_snapshot(self, server, funnel):
        managers = [self.job_manager]
        managers.extend(ch.get("job_manager") for ch in (self.extra_channels or {}).values()
                        if isinstance(ch, dict))
        unique = {id(manager): manager for manager in managers if manager is not None}
        started = getattr(server, "_SERVER_STARTED_MONO", None)
        uptime = int(max(0.0, time.monotonic() - started)) if isinstance(started, (int, float)) else 0
        return {
            "pid": os.getpid(), "started_at": getattr(server, "_SERVER_STARTED_AT", ""),
            "uptime_s": uptime, "public_url": self.config.public_base_url, "funnel_ok": funnel,
            "orphaned_on_boot_count": sum(int(getattr(m, "orphaned_on_boot_count", 0) or 0)
                                          for m in unique.values()),
        }

    async def build_live_state_payload(
        self,
        channel_param: str,
        *,
        include_backups: bool = False,
        topics: frozenset[str] | None = None,
    ) -> tuple[dict[str, Any] | None, tuple[dict[str, Any], int] | None]:
        canonical_ch = ""
        ch_info: dict[str, Any] | None = None
        if channel_param and channel_param not in ("gemini", "a", "all"):
            canonical_ch, ch_info = self.resolve_extra_channel(channel_param)
            if ch_info is None:
                return None, ({"ok": False, "error": f"未知通道：{channel_param}"}, 400)

        pdata = get_projects_snapshot_if_fresh(self.projects_path)
        if pdata is None:
            load_projects_fn = resolve_admin_symbol("load_projects", load_projects)
            pdata = await asyncio.to_thread(load_projects_fn, self.projects_path)
        entries = pdata.get("projects") or {}
        proj_names = list(entries.keys())
        default_project = str(pdata.get("default") or "")
        # Use an indexed channel list so a primary and an extra alias cannot share a task.
        if ch_info is not None:
            channels = [(canonical_ch, ch_info["config"], ch_info.get("job_manager"))]
        else:
            channels = [("gemini", self.config, self.job_manager)]
            if channel_param == "all":
                channels.extend((name, info["config"], info.get("job_manager"))
                                for name, info in (self.extra_channels or {}).items()
                                if isinstance(info, dict) and info.get("config") is not None)
        pending = {
            index: self.collect_channel_state(
                config, manager, entries, proj_names, include_backups=include_backups,
                default_project=default_project, channel_name=name,
            )
            for index, (name, config, manager) in enumerate(channels)
        }

        rt = self.v3_runtime or {}
        sdb = rt.get("state_db")
        telemetry_cached_val: dict[str, Any] | None = None
        if topics and "telemetry" in topics and sdb is not None and hasattr(sdb, "get_telemetry_summary"):
            ch_filter = (
                None
                if (not channel_param or channel_param == "all")
                else ("gemini" if channel_param in ("gemini", "a") else (canonical_ch or channel_param))
            )
            cached_entry = self.telemetry_summary_cache.get(ch_filter)
            if cached_entry is not None and (time.monotonic() - cached_entry[0]) < _TELEMETRY_SUMMARY_TTL_S:
                telemetry_cached_val = cached_entry[1]
            else:
                pending["telemetry_summary"] = self.fetch_telemetry_summary_cached(sdb, ch_filter)

        degraded_sections = []

        def _probe_runtime_sync():
            # Isolate failures but issue one thread-pool submission per snapshot.
            values = {}
            for name, probe in (
                ("funnel_ok", lambda: public_url.probe_funnel_active(self.config.port)),
                ("code_stale", lambda: server.is_backend_code_stale()),
                ("restart_pending", lambda: server._read_restart_pending()),
            ):
                try:
                    values[name] = probe()
                except Exception as exc:
                    values[name] = exc
            return values

        try:
            import public_url
            import server
            pending["runtime_probes"] = asyncio.to_thread(_probe_runtime_sync)
        except Exception:
            logger.warning("live_state 导入 public_url/server 模块失败", exc_info=True)
            degraded_sections.append("runtime")

        _gateway_version: str | None = None
        _git_sha_val: str | None = None
        try:
            from config import GATEWAY_VERSION as _gv, get_gateway_git_sha as _gsha

            _gateway_version = _gv
            _cinfo = getattr(_gsha, "cache_info", None)
            if callable(_cinfo) and _cinfo().currsize > 0:
                _git_sha_val = _gsha()
            else:
                pending["git_sha"] = asyncio.to_thread(_gsha)
        except Exception:
            logger.warning("live_state 读取版本/git_sha 信息失败", exc_info=True)
            degraded_sections.append("version")

        results = dict(zip(pending, await asyncio.gather(*pending.values(), return_exceptions=True)))
        primary = results[0]
        if channel_param == "all":
            snapshots = {}
            for index, (name, _, _) in enumerate(channels):
                state = results[index]
                snapshots[name] = {"ok": False, "error": str(state)} if isinstance(state, BaseException) else state
            if isinstance(primary, BaseException):
                primary = {"ok": False, "error": str(primary)}
            payload = {**primary, "ok": True, "channels": snapshots}
        else:
            if isinstance(primary, BaseException):
                raise primary
            payload = {"ok": True, **({"channel": canonical_ch} if ch_info is not None else {}), **primary}

        def collect(section, getter):
            try:
                payload[section] = getter()
            except Exception:
                logger.warning("live_state 采集 %s 失败", section, exc_info=True)
                degraded_sections.append(section)

        if self.loop_lag_probe is not None:
            collect("loop_lag", lambda: self.loop_lag_probe.snapshot())
        daemon = rt.get("index_daemon")
        if daemon is not None and hasattr(daemon, "stats"):
            collect("index", lambda: self._index_snapshot(daemon))
        buffer = rt.get("telemetry_buffer")
        if buffer is not None and hasattr(buffer, "stats_snapshot"):
            collect("telemetry", lambda: buffer.stats_snapshot())
        if sdb is not None:
            collect("wal", lambda: self._wal_snapshot(sdb))

        def failed(key, value, section=None):
            if not isinstance(value, BaseException):
                return False
            logger.warning("live_state 采集 %s 失败: %s", key, value, exc_info=value)
            degraded_sections.append(section or key)
            return True

        summary = results.get("telemetry_summary", telemetry_cached_val)
        if summary is not None and not failed("telemetry_summary", summary):
            payload["telemetry_summary"] = summary
        if "runtime_probes" in results:
            probes = results["runtime_probes"]
            if isinstance(probes, BaseException):
                probes = dict.fromkeys(("funnel_ok", "code_stale", "restart_pending"), probes)
            try:
                funnel = probes["funnel_ok"]
                if failed("funnel_ok", funnel, "runtime"):
                    funnel = None
                payload["runtime"] = self._runtime_snapshot(server, funnel)
                for key in ("code_stale", "restart_pending"):
                    if not failed(key, probes[key]):
                        payload[key] = bool(probes[key])
            except Exception:
                logger.warning("live_state 组装 runtime 状态失败", exc_info=True)
                degraded_sections.append("runtime")
        payload.setdefault("runtime", {
            "pid": os.getpid(), "started_at": "", "uptime_s": 0,
            "public_url": self.config.public_base_url, "orphaned_on_boot_count": 0, "funnel_ok": None,
        })
        payload.setdefault("code_stale", False)
        payload.setdefault("restart_pending", False)
        if _gateway_version is not None:
            payload["gateway_version"] = _gateway_version
            sha = results.get("git_sha", _git_sha_val)
            if (_git_sha_val is not None or "git_sha" in results) and not failed("git_sha", sha):
                payload["git_sha"] = sha
        payload.setdefault("gateway_version", _gateway_version or "")
        payload.setdefault("git_sha", "")
        payload["degraded_sections"] = degraded_sections
        return payload, None

    async def get_live_state_coalesced(
        self,
        channel_param: str,
        *,
        include_backups: bool = False,
        topics: frozenset[str] | None = None,
    ) -> tuple[dict[str, Any] | None, tuple[dict[str, Any], int] | None]:
        key = (channel_param, bool(include_backups), topics or frozenset({"core"}))
        task = self.live_state_inflight.get(key)
        if task is None or task.done():
            task = asyncio.create_task(
                self.build_live_state_payload(
                    channel_param,
                    include_backups=include_backups,
                    topics=topics,
                )
            )
            self.live_state_inflight[key] = task

            def _cleanup(t: asyncio.Task[Any], k: tuple[str, bool, frozenset[str]] = key) -> None:
                if self.live_state_inflight.get(k) is t:
                    self.live_state_inflight.pop(k, None)
                if not t.cancelled():
                    try:
                        t.exception()
                    except Exception:
                        pass

            task.add_done_callback(_cleanup)
        return await asyncio.wait_for(asyncio.shield(task), timeout=10.0)

    def resolve_oauth_channel_and_stores(
        self,
        request: Request,
        raw_channel: str,
    ) -> tuple[str | None, Any, Any, JSONResponse | None]:
        raw_ch = (raw_channel or "").strip().lower()
        if raw_ch in ("", "a", "gemini"):
            ch_id = "gemini"
        elif raw_ch in ("b", "chatgpt"):
            ch_id = "chatgpt"
        else:
            canonical, ch_entry = self.resolve_extra_channel(raw_ch)
            if ch_entry is None:
                return None, None, None, JSONResponse(
                    {"ok": False, "error": f"未知通道：{raw_ch}"}, status_code=400
                )
            ch_id = canonical

        rt = self.v3_runtime or {}
        sdb = rt.get("state_db") or getattr(request.app.state, "state_db", None)
        repo = None
        app_store = getattr(request.app.state, "oauth_store", None)
        if app_store is not None and getattr(app_store, "channel_id", "gemini") == ch_id:
            repo = app_store
        elif ch_id in (self.extra_channels or {}):
            ch_info = (self.extra_channels or {}).get(ch_id)
            if isinstance(ch_info, dict):
                repo = ch_info.get("oauth_repo") or ch_info.get("oauth_store")
        return ch_id, sdb, repo, None
