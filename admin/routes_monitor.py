"""进程监控与全局日志路由：/admin/api/monitor/processes、/admin/api/logs。"""
from __future__ import annotations

import asyncio
import json
import os
import re
import stat
from datetime import datetime
from pathlib import Path
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from admin.context import AdminContext, _enrich_jobs_with_agent_tasks, resolve_admin_symbol
from admin.policies import apply_route_policy
from admin.security import json_error
from admin._route_helpers import decoded_mapping, invalid, json_object, number_arg, path_name, plain_error, query_limit
from gw_logging import query_global_logs
from jobs import read_redacted_log_slice
from redact import redact_secrets


def _label(value):
    """管理视图只接受短元数据，不回显路径、命令、票据或任意正文。"""
    if isinstance(value, str) and re.fullmatch(r"[\w .@+-]{1,128}", value):
        return redact_secrets(value.strip())
    return ""


def _identifier(value, *, project=False):
    """项目名和波次是用户定义的标识，不沿用审计枚举的窄字符集。"""
    forbidden = "\\/:" if project else "\\/"
    if (isinstance(value, str) and 0 < len(value) <= 128 and value.isprintable()
            and not any(ch in value for ch in forbidden)):
        return value.strip()
    return ""


def _timestamp(value):
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value).timestamp()
    return datetime.fromisoformat(str(value)).timestamp()


def _audit_file(folder):
    """只读当前日志的末尾；旋转/截断时不把半行显示成完整事件。"""
    path = Path(folder) / "exec_audit.log"
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return [], True
        with path.open("rb") as stream:
            if not os.path.samestat(info, os.fstat(stream.fileno())):
                return [], True
            start = max(0, info.st_size - 4 * 1024 * 1024)
            stream.seek(start)
            data = stream.read(info.st_size - start)
    except FileNotFoundError:
        return [], False
    except OSError:
        return [], True
    rows = []
    lines = data.splitlines()
    for line in lines[1 if start else 0:]:
        try:
            row = json.loads(line.decode("utf-8"))
        except (UnicodeError, ValueError, RecursionError):
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows, bool(start)


def _audit_view(targets, db, project, since, until, limit):
    entries = []
    partial = False
    for channel, cfg, _manager in targets:
        raw, truncated = _audit_file(cfg.data_dir)
        partial |= truncated
        records = [("exec_audit.log", r) for r in raw]
        # V3 作业有 StateDB 时直接写 audit_events；只有未接库或失败才落本地文件。
        if db is not None and hasattr(db, "query_recent_audit_events"):
            rows = db.query_recent_audit_events(limit=1001, channel_id=channel, category="exec")
            partial |= len(rows) > 1000
            for row in rows[:1000]:
                detail = decoded_mapping(row.get("detail_json"))
                records.append(("StateDB", {**detail, "ts": row.get("ts"), "event": row.get("event")}))
        # finished 事件本身不含项目，按当前通道的 job_id 补齐，绝不根据命令猜测。
        projects = {}
        if records and db is not None and hasattr(db, "query_recent_jobs"):
            projects = {r["job_id"]: _identifier(r.get("project_name"), project=True)
                        for r in db.query_recent_jobs(channel_id=channel, limit=1000) if r.get("job_id")}
        for _, row in records:
            job = _label(row.get("job_id"))
            name = _identifier(row.get("project") or row.get("project_name"), project=True)
            if job and name and (row.get("channel_id") or row.get("channel") or channel) == channel:
                projects.setdefault(job, name)
        for source, row in records:
            if (row.get("channel_id") or row.get("channel") or channel) != channel:
                continue
            job = _label(row.get("job_id"))
            name = _identifier(row.get("project") or row.get("project_name"), project=True) or projects.get(job, "")
            if project and project != name:
                continue
            try:
                ts = _timestamp(row.get("ts"))
            except (ValueError, OverflowError, OSError):
                continue
            if not since <= ts <= until:
                continue
            entries.append({"ts": datetime.fromtimestamp(ts).astimezone().isoformat(timespec="milliseconds"),
                            "channel": channel, "project": redact_secrets(name), "source": source, "job_id": job,
                            "event": _label(row.get("event")), "state": _label(row.get("state")),
                            "decision": _label(row.get("decision")),
                            "exit_code": row.get("exit_code") if type(row.get("exit_code")) is int else None})
    entries.sort(key=lambda row: row["ts"], reverse=True)
    return {"ok": True, "entries": entries[:limit], "count": min(limit, len(entries)),
            "has_more": partial or len(entries) > limit}


def _wave_view(dispatcher, channel):
    if dispatcher is None or not hasattr(dispatcher, "list_tasks"):
        return {"ok": True, "waves": [], "has_more": False, "available": False}
    tasks = dispatcher.list_tasks(channel=channel, limit=101, strip_paths=True, include_bundle=True)
    scopes = {}
    lock = getattr(dispatcher, "_scope_lock", None)
    if lock is not None:
        with lock:
            scopes = {tid: dict(scope) for tid, scope in dispatcher._task_scopes.items()}
    waves = {}
    for row in tasks[:100]:
        wave = _identifier(row.get("wave_id"))
        if not wave or (channel and row.get("channel") != channel):
            continue
        tid = _label(row.get("task_id"))
        bundle = row["review_bundle"] if isinstance(row.get("review_bundle"), dict) else {}
        scope = scopes.get(tid, {})
        if scope.get("wave_id") != wave:
            scope = {}
        # 优先使用落库值，内存登记只给缺字段的历史任务兜底。
        evidence = next((s for s in (row, bundle, scope) if "allowed_write_files" in s), {})
        files = evidence.get("allowed_write_files")
        mode = "unrestricted" if evidence and files is None else "unknown"
        paths = []
        if isinstance(files, list):
            mode = "limited" if files else "read_only"
            for item in files[:64]:
                if not isinstance(item, str):
                    continue
                path = item.replace("\\", "/")
                if path and all(p not in ("", ".", "..") and _label(p) == p for p in path.removesuffix("/").split("/")):
                    paths.append(path)
        model = row.get("model") or bundle.get("model") or ""
        label = _label(model)
        if isinstance(model, str) and model.count("/") == 1:
            provider, name = model.split("/")
            if _label(provider) and _label(name) and provider not in (".", "..") and name not in (".", ".."):
                label = f"{_label(provider)}/{_label(name)}"
        role = row.get("role", bundle.get("role", ""))
        role = redact_secrets(role) if isinstance(role, str) and len(role) <= 32 and role.isprintable() else ""
        waves.setdefault(wave, []).append({
            "task_id": tid, "channel": _label(row.get("channel")), "project": redact_secrets(_identifier(row.get("project"), project=True)),
            "role": role, "owner": role or _label(row.get("owner") or row.get("preset")),
            "model": label,
            "state": _label(row.get("state")), "scope": mode, "write_files": paths,
            "scope_partial": isinstance(files, list) and len(paths) != len(files),
            "verify_status": _label(bundle.get("verify_status")) or "unknown",
            "review_status": _label(row.get("review_status")) or "unknown",
        })
    return {"ok": True, "waves": [{"wave_id": redact_secrets(key), "tasks": value} for key, value in waves.items()],
            "has_more": len(tasks) > 100, "available": True}


def build_routes(ctx: AdminContext) -> list[Route]:
    """构建进程监控与全局日志路由（供 Phase 2 B3 在此基础上扩展）。"""

    def targets_for(channel, *, tail=False):
        primary = ("gemini", ctx.config, ctx.job_manager)
        if channel in ("gemini", "a") or (not tail and not channel):
            return [primary]
        if channel in ("", "all"):
            extras = [(name, entry["config"], entry.get("job_manager"))
                      for name, entry in (ctx.extra_channels or {}).items()
                      if not tail or isinstance(entry, dict)]
            return [primary, *extras]
        canonical, info = ctx.resolve_extra_channel(channel)
        if info is None:
            return []
        return [(canonical, info["config"], info.get("job_manager"))]

    async def api_workflows_check(request: Request) -> JSONResponse:
        from workflow_guides import check_workflows

        return JSONResponse({"ok": True, "workflows": await asyncio.to_thread(check_workflows)},
                            headers={"Cache-Control": "no-store"})

    async def api_workflows_list(request: Request) -> JSONResponse:
        from workflow_guides import list_admin_workflows

        return JSONResponse({"ok": True, "workflows": await asyncio.to_thread(list_admin_workflows)},
                            headers={"Cache-Control": "no-store"})

    async def api_workflows_delete(request: Request) -> JSONResponse:
        from workflow_guides import delete_user_workflow, list_admin_workflows

        body, err = await json_object(request)
        if err is not None:
            err.headers["Cache-Control"] = "no-store"
            return err
        filename = body.get("file")
        if not isinstance(filename, str):
            resp = json_error("INVALID_WORKFLOW_FILE", "请提供有效的工作流文件名（.md）。", status=400)
            resp.headers["Cache-Control"] = "no-store"
            return resp

        def _delete_and_reload():
            res = delete_user_workflow(filename)
            return (res, list_admin_workflows()) if res.get("ok") else (res, None)

        result, workflows = await asyncio.to_thread(_delete_and_reload)
        if not result.get("ok"):
            code = result.get("error_code") or "INVALID_WORKFLOW_FILE"
            status = 404 if code == "WORKFLOW_NOT_FOUND" else (400 if code == "INVALID_WORKFLOW_FILE" else 500)
            resp = json_error(code, result.get("error") or "删除用户工作流失败。", status=status)
            resp.headers["Cache-Control"] = "no-store"
            return resp
        return JSONResponse(
            {"ok": True, "deleted_file": result["deleted_file"], "workflows": workflows},
            headers={"Cache-Control": "no-store"},
        )

    async def api_workflows_open(request: Request) -> JSONResponse:
        from workflow_guides import list_admin_workflows, open_workflow_file

        body, err = await json_object(request)
        if err is not None:
            err.headers["Cache-Control"] = "no-store"
            return err
        source = body.get("source")
        filename = body.get("file")
        if not isinstance(source, str) or not isinstance(filename, str):
            resp = json_error("INVALID_WORKFLOW_FILE", "请提供有效的工作流来源与文件名（.md）。", status=400)
            resp.headers["Cache-Control"] = "no-store"
            return resp

        def _open_and_maybe_reload():
            res = open_workflow_file(source, filename)
            if res.get("ok") and res.get("created_override"):
                return res, list_admin_workflows()
            return res, None

        result, workflows = await asyncio.to_thread(_open_and_maybe_reload)
        if not result.get("ok"):
            code = result.get("error_code") or "INVALID_WORKFLOW_FILE"
            status = 404 if code == "WORKFLOW_NOT_FOUND" else (
                400 if code in ("INVALID_WORKFLOW_FILE", "INVALID_WORKFLOW_SOURCE") else 500
            )
            resp = json_error(code, result.get("error") or "打开工作流文件失败。", status=status)
            resp.headers["Cache-Control"] = "no-store"
            return resp
        payload = {
            "ok": True,
            "source": result["source"],
            "file": result["file"],
            "created_override": bool(result.get("created_override")),
        }
        if workflows is not None:
            payload["workflows"] = workflows
        return JSONResponse(payload, headers={"Cache-Control": "no-store"})

    async def api_exec_audit(request: Request) -> JSONResponse:
        query = request.query_params
        targets = targets_for((query.get("channel") or "all").strip().lower())
        if not targets:
            return invalid("未知通道。")
        try:
            since = _timestamp(query["since"]) if query.get("since") else float("-inf")
            until = _timestamp(query["until"]) if query.get("until") else float("inf")
        except (ValueError, OverflowError, OSError):
            return invalid("时间须为 ISO 日期时间。")
        if since > until:
            return invalid("起始时间不能晚于结束时间。")
        export = query.get("export") == "1"
        db = (ctx.v3_runtime or {}).get("state_db") or getattr(request.app.state, "state_db", None)
        data = await asyncio.to_thread(_audit_view, targets, db, (query.get("project") or "").strip(),
                                       since, until, 1000 if export else query_limit(query, 100, 1000))
        headers = {"Cache-Control": "no-store"}
        if export:
            headers["Content-Disposition"] = 'attachment; filename="exec-audit.json"'
        return JSONResponse(data, headers=headers)

    async def api_wave_board(request: Request) -> JSONResponse:
        channel = (request.query_params.get("channel") or "all").strip().lower()
        targets = targets_for(channel)
        if not targets:
            return invalid("未知通道。")
        data = await asyncio.to_thread(_wave_view, ctx.agent_dispatcher, None if channel == "all" else targets[0][0])
        return JSONResponse(data, headers={"Cache-Control": "no-store"})

    async def api_monitor_processes(request: Request) -> JSONResponse:
        ch_param = (request.query_params.get("channel") or "").strip().lower()
        kind_param = (request.query_params.get("kind") or "all").strip().lower() or "all"
        if kind_param not in ("all", "agent_task", "verify", "command"):
            return plain_error(f"无效 kind：{kind_param}")
        finished = (request.query_params.get("include_finished") or "1").strip().lower()
        include_finished = finished not in ("0", "false", "no")
        limit = query_limit(request.query_params, 40, 500)
        targets = targets_for(ch_param)
        if not targets:
            return plain_error(f"未知通道：{ch_param}")

        snapshot_limit = min(max(limit + 1, 100), 1000)
        all_items: list[dict[str, Any]] = []
        for _ch_name, _ch_cfg, _ch_jm in targets:
            if _ch_jm is not None and hasattr(_ch_jm, "get_process_monitor_snapshot"):
                part = await asyncio.to_thread(_ch_jm.get_process_monitor_snapshot,
                                               include_finished=include_finished, limit=snapshot_limit)
                all_items.extend(part)
        all_items = await asyncio.to_thread(_enrich_jobs_with_agent_tasks, all_items, ctx.agent_dispatcher)

        if kind_param != "all":
            all_items = [x for x in all_items if x.get("category") == kind_param]

        def _sort_proc(item: dict[str, Any]) -> tuple[int, int, float]:
            r = 0 if item.get("state") == "running" else 1
            hs = item.get("health_status")
            h = 0 if hs == "anomaly" else (1 if hs == "warning" else 2)
            return (r, h, -float(item.get("created_at") or 0.0))

        all_items.sort(key=_sort_proc)

        summary = {"total": len(all_items), "running": 0, "anomaly": 0, "warning": 0, "healthy": 0,
                   "recent_anomaly_finished": 0, "by_category": {"agent_task": 0, "verify": 0, "command": 0}}
        for item in all_items:
            health, kind = item.get("health_status"), item.get("category")
            if item.get("state") == "running":
                summary["running"] += 1
                if health in ("anomaly", "warning", "healthy"):
                    summary[health] += 1
            elif health == "anomaly":
                summary["recent_anomaly_finished"] += 1
            if kind in ("agent_task", "verify", "command"):
                summary["by_category"][kind] += 1
        return JSONResponse({
            "ok": True, "channel": ch_param or "gemini", "summary": summary,
            "auto_kill_anomalies": bool(getattr(targets[0][1], "auto_kill_anomalies", False)),
            "processes": all_items[:limit], "has_more": len(all_items) > limit,
        })

    async def api_global_logs(request: Request) -> JSONResponse:
        ch_param = (request.query_params.get("channel") or "").strip().lower()
        target_cfg = ctx.config
        if ch_param and ch_param not in ("gemini", "a", "all"):
            _, info = ctx.resolve_extra_channel(ch_param)
            if info is None:
                return plain_error(f"未知通道：{ch_param}")
            target_cfg = info["config"]
        query = request.query_params
        filters = {key: (query.get(key) or "").strip()
                   for key in ("level", "category", "q", "job_id", "module", "since", "until")}
        cursor = (query.get("cursor") or "").strip()
        try:
            offset_val = number_arg(query, "offset", default=0)
        except ValueError as exc:
            return plain_error(str(exc))
        limit = query_limit(query, 200, 1000)
        query_logs_fn = resolve_admin_symbol("query_global_logs", query_global_logs)
        if ch_param == "all":
            # Keep the first channel for a shared log directory; never count the same file twice.
            primary = Path(ctx.config.data_dir)
            sources = {str(primary.resolve()): ("gemini", primary)}
            for name, info in (ctx.extra_channels or {}).items():
                if isinstance(info, dict) and info.get("config") is not None:
                    folder = Path(info["config"].data_dir)
                    sources.setdefault(str(folder.resolve()), (str(name), folder))
            if len(sources) > 1:
                stop = offset_val + limit
                results = await asyncio.gather(*(
                    asyncio.to_thread(query_logs_fn, folder, offset=0, cursor="", limit=min(1000, stop + 1), **filters)
                    for _, folder in sources.values()
                ))
                merged = []
                totals = {"anomaly_count": 0, "error_count": 0}
                stats, more = {}, False
                for (name, _), part in zip(sources.values(), results):
                    if not isinstance(part, dict):
                        continue
                    stats = stats or part.get("stats") or {}
                    more = more or bool(part.get("has_more"))
                    for key in totals:
                        totals[key] += int(part.get(key) or 0)
                    merged.extend({"channel": name, **item} for item in part.get("entries") or []
                                  if isinstance(item, dict))
                merged.sort(key=lambda item: str(item.get("ts") or ""), reverse=True)
                page = merged[offset_val:stop]
                return JSONResponse({
                    "ok": True, "channel": "all", "count": len(page), **totals,
                    "has_more": len(merged) > stop or more, "next_cursor": None, "entries": page, "stats": stats,
                })
        result = await asyncio.to_thread(query_logs_fn, target_cfg.data_dir, offset=offset_val,
                                         cursor=cursor, limit=limit, **filters)
        return JSONResponse(result)

    async def api_monitor_process_tail(request: Request) -> JSONResponse:
        job_id = path_name(request, "job_id")
        if job_id is None:
            return invalid("非法的 job_id")
        ch_param = (request.query_params.get("channel") or "all").strip().lower()
        targets = targets_for(ch_param, tail=True)
        if not targets:
            return invalid(f"未知通道：{ch_param}")
        try:
            offset_val = number_arg(request.query_params, "offset", default=0)
            max_bytes = min(number_arg(request.query_params, "max_bytes", default=32768, positive=True), 131072)
        except ValueError as exc:
            return invalid(str(exc))

        def _read_tail() -> tuple[int, dict[str, Any]]:
            for _ch_name, _ch_cfg, ch_jm in targets:
                if ch_jm is None or not hasattr(ch_jm, "_load_meta"):
                    continue
                meta, _, log_path = ch_jm._load_meta(job_id)
                if meta is None:
                    continue
                state = str(meta.get("state") or "unknown")
                total = start = stop = 0
                lines = []
                if isinstance(log_path, Path) and log_path.is_file():
                    text, start, stop, total = read_redacted_log_slice(log_path, offset_val, max_bytes)
                    lines = text.splitlines() if text else []
                return 200, {
                    "ok": True, "job_id": job_id, "state": state, "offset": start,
                    "next_offset": stop, "total_bytes": total, "lines": lines,
                    "eof": stop >= total and state != "running",
                }
            return 404, {"error": f"作业不存在：{job_id}"}

        status, payload = await asyncio.to_thread(_read_tail)
        if status != 200:
            return json_error("NOT_FOUND", payload["error"], status=status)
        return JSONResponse(payload)

    return [
        apply_route_policy("/admin/api/monitor/processes", api_monitor_processes, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/monitor/processes/{job_id:str}/tail", api_monitor_process_tail, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/logs", api_global_logs, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/workflows/check", api_workflows_check, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/workflows", api_workflows_list, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/workflows/open", api_workflows_open, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/workflows/delete", api_workflows_delete, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/exec-audit", api_exec_audit, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/wave-board", api_wave_board, methods=["GET"], ctx=ctx),
    ]
