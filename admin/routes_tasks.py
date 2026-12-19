"""本地 Agent 任务台路由：/admin/api/tasks/*。"""
from __future__ import annotations

import asyncio
import codecs
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable

from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from admin.context import AdminContext, resolve_admin_symbol
from admin.policies import apply_route_policy
from admin.projects_store import load_projects, resolve_project_root_path
from admin.security import json_error
from config import GatewayConfig
from admin._route_helpers import (
    decoded_mapping, exec_locked, invalid, json_object, number_arg, path_name, plain_error, query_limit,
)
from fs_git import (
    _build_git_readonly_cmd,
    _filter_log_stat_output,
    _git_readonly_env,
    _normalize_scoped_rel,
    git_diff,
)
from jobs import read_redacted_log_slice, redact_text_slice_with_context
from path_guard import PathEscapeError, is_sensitive_path, resolve_safe_path
from redact import redact_secrets
from verify_runner import get_project_profiles


def _log_source(dispatcher, task_id, channel, *, download=False):
    """Missing metadata means fallback, but a missing or mismatched row is a hard 404."""
    load = getattr(dispatcher, "_load_task", None)
    manager = getattr(dispatcher, "_get_job_manager", None)
    if not callable(load) or not callable(manager):
        return {}, None
    row = load(task_id)
    if row is None:
        return None, None
    actual = str(row.get("channel") or "").strip()
    if channel and actual and channel != actual:
        return None, None
    default = str(getattr(dispatcher, "_default_channel", "gemini") or "gemini")
    jobs = getattr(manager(actual or channel or default), "jobs_dir", None)
    if not isinstance(jobs, (str, Path)):
        return row, None
    path = Path(jobs) / task_id / "output.log"
    return row, None if download and not path.is_file() else path


def _iter_redacted_log(path: Path) -> Iterable[bytes]:
    """Bound unbroken lines and keep PEM/cross-boundary redaction state across decoded chunks."""
    begin = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
    end = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
    in_key = False
    context_window = 4096

    def redact(segment: str, *, prefix_ctx: str = "", suffix_ctx: str = "") -> bytes:
        nonlocal in_key
        pos = 0
        parts: list[str] = []
        while pos < len(segment):
            marker = (end if in_key else begin).search(segment, pos)
            if marker is None:
                if not in_key:
                    sub = segment[pos:]
                    seg_prefix = prefix_ctx if pos == 0 else ""
                    parts.append(
                        redact_text_slice_with_context(seg_prefix, sub, suffix_ctx)
                        if (seg_prefix or suffix_ctx)
                        else redact_secrets(sub)
                    )
                break
            if not in_key:
                if marker.start() > pos:
                    sub = segment[pos : marker.start()]
                    seg_prefix = prefix_ctx if pos == 0 else ""
                    parts.append(
                        redact_text_slice_with_context(seg_prefix, sub, "")
                        if seg_prefix
                        else redact_secrets(sub)
                    )
                parts.append("[REDACTED_PRIVATE_KEY]")
                # A key opened in this segment already emitted its placeholder.
                marker = end.search(segment, marker.end())
                if marker is None:
                    in_key = True
                    break
            in_key = False
            pos = marker.end()
        return "".join(parts).encode("utf-8")

    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    pending = ""
    prev_tail = ""
    with open(path, "rb") as stream:
        while raw := stream.read(64 * 1024):
            pending += decoder.decode(raw)
            cut = pending.rfind("\n") + 1
            forced_split = False
            if not cut and len(pending) >= 256 * 1024:
                limit = len(pending) - context_window
                cut = next((i + 1 for i in range(limit - 1, max(-1, limit - 4097), -1) if pending[i].isspace()), limit)
                forced_split = True
            if cut:
                chunk = pending[:cut]
                rest = pending[cut:]
                suffix_ctx = rest[:context_window] if forced_split else ""
                out = redact(chunk, prefix_ctx=prev_tail, suffix_ctx=suffix_ctx)
                if out:
                    yield out
                prev_tail = "" if chunk.endswith("\n") else (prev_tail + chunk)[-context_window:]
                pending = rest
    tail = pending + decoder.decode(b"", final=True)
    if tail:
        out = redact(tail, prefix_ctx=prev_tail)
        if out:
            yield out


def _log_attachment(task_id, *, path=None, text=""):
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", task_id)[:80] or "task"
    headers = {"Content-Disposition": f'attachment; filename="{safe}.log"', "Cache-Control": "no-store"}
    media = "text/plain; charset=utf-8"
    if path is not None:
        return StreamingResponse(_iter_redacted_log(path), media_type=media, headers=headers)
    return Response(text.encode("utf-8"), media_type=media, headers=headers)


def _align_log_slice(data, start):
    # Drop only clipped UTF-8 boundaries; a bad byte in the middle is the decoder's job.
    skip = 0
    if start:
        while skip < min(3, len(data)) and data[skip] & 0xC0 == 0x80:
            skip += 1
    data = data[skip:]
    for available, lead in enumerate(reversed(data[-4:]), 1):
        if lead < 0x80:
            break
        if lead >= 0xC0:
            width = 2 if lead < 0xE0 else (3 if lead < 0xF0 else 4)
            if available < width:
                data = data[:-available]
            break
    return data, start + skip


def _reverse_log(dispatcher, task_id, channel, limit, offset, end):
    row, path = _log_source(dispatcher, task_id, channel)
    if row is None:
        return 404, {"ok": False, "code": "TASK_NOT_FOUND", "error": f"未找到任务：{task_id}"}
    if path is None:
        start = offset if offset is not None else max(0, end - limit)
        length = max(1024, min(limit, max(1, end - start)))
        response = dispatcher.read_task_log(task_id, max_bytes=length, channel=channel, offset=start)
        if not response.get("ok"):
            return 404, response
        result = dict(response)
        first = int(result.get("start_offset", result.get("offset", start)))
        result.setdefault("start_offset", first)
        result.setdefault("end_offset", int(result.get("next_offset", end)))
        result.setdefault("has_more_earlier", first > 0)
        return 200, result

    total = path.stat().st_size if path.is_file() else 0
    end = min(end, total)
    start = min(offset, end) if offset is not None else max(0, end - limit)
    length = min(limit, end - start)
    log_text = ""
    stop = start
    if length > 0 and path.is_file():
        try:
            log_text, start, stop, total = read_redacted_log_slice(
                path, start, length, total_bytes=total, align_utf8=True,
            )
        except OSError:
            pass
    state = str(row.get("state") or "unknown")
    terminal = state in ("succeeded", "failed", "cancelled", "timed_out", "verify_failed", "scope_violation", "orphaned")
    return 200, {
        "ok": True, "task_id": task_id, "state": state, "offset": start, "start_offset": start,
        "end_offset": stop, "next_offset": stop, "total_bytes": total, "has_more_earlier": start > 0,
        "truncated": start > 0, "eof": terminal and stop >= total, "reset": False,
        "log": log_text,
    }


def _full_status(dispatcher, task_id, channel):
    if hasattr(dispatcher, "get_task_status"):
        result = dispatcher.get_task_status(task_id=task_id, channel=channel or "gemini",
                                            bypass_cache=True, detail="full")
        if isinstance(result, dict) and result.get("ok"):
            return result
    return None


def build_routes(ctx: AdminContext) -> list[Route]:
    """构建 Agent 任务台路由。"""

    def task_target(request, *, allow_empty=False):
        if (request.query_params.get("channel") or "").strip().lower() == "all":
            channel = ""
        else:
            label, _, _, _, error = ctx.resolve_html_channel(request)
            if error is not None:
                return None, None, plain_error("无效通道")
            channel = label or "gemini"
        if ctx.agent_dispatcher is None:
            return None, None, plain_error("调度器未初始化", 503)
        task_id = str(request.path_params.get("task_id") or "").strip()
        if not task_id and not allow_empty:
            return None, None, plain_error("缺少 task_id")
        return task_id, channel, None

    def _resolve_task_project(
        project_name: str,
        target_cfg: GatewayConfig,
    ) -> tuple[Path | None, str | None, str | None]:
        """解析 /admin/api/tasks 显式 project 并校验写权限（不强杀运行中任务）。"""
        pname = (project_name or "").strip()
        if not pname:
            return None, None, "必须显式指定 project 参数"
        load_projects_fn = resolve_admin_symbol("load_projects", load_projects)
        entries = load_projects_fn(ctx.projects_path).get("projects", {})
        primary = target_cfg.project_root
        raw_path = entries.get(pname, str(primary) if primary is not None and primary.name == pname else "")
        resolved_path, error = resolve_project_root_path(raw_path, config=target_cfg)
        if resolved_path is None:
            return None, None, f"未找到有效项目：{pname} ({error})"
        if not target_cfg.allow_write:
            return None, "WRITE_DISABLED", "全局文件写入总开关已关闭"
        is_primary = resolved_path == primary
        if not is_primary and not target_cfg.is_project_write_enabled(pname):
            return None, "PROJECT_WRITE_DISABLED", f"项目 {pname} 未开启独立写权限"
        return resolved_path, None, None

    async def api_tasks_presets(request: Request) -> JSONResponse:
        _ch_label, target_cfg, _jm, _suf, ch_err = ctx.resolve_html_channel(request)
        if ch_err is not None:
            return plain_error("无效通道")

        load_projects_fn = resolve_admin_symbol("load_projects", load_projects)

        def _build() -> dict[str, Any]:
            pdata = load_projects_fn(ctx.projects_path)
            entries = pdata.get("projects", {}) or {}
            primary, _ = resolve_project_root_path(str(target_cfg.project_root or ""), config=target_cfg)
            projects_out: list[dict[str, Any]] = []
            verify_map: dict[str, list[str]] = {}
            def project_info(name, path, primary):
                writable = target_cfg.allow_write and (primary or target_cfg.is_project_write_enabled(name))
                if path.is_dir():
                    verify_map[name] = sorted(get_project_profiles(target_cfg.data_dir, path))
                return {"name": name, "is_primary": primary, "writable": bool(writable)}

            for pname, ppath in sorted(entries.items()):
                project, _ = resolve_project_root_path(ppath, config=target_cfg)
                if project is not None:
                    projects_out.append(project_info(pname, project, project == primary))
            if (primary is not None and not any(item["is_primary"] for item in projects_out)
                    and primary.name and primary.name not in entries):
                projects_out.insert(0, project_info(primary.name, primary, True))

            def _safe_timeout_s(raw_val: Any) -> int:
                if raw_val is None or raw_val == "":
                    return 0
                try:
                    return int(raw_val)
                except (TypeError, ValueError):
                    return 0

            presets_meta = {
                k: {
                    "exe": str(v.get("exe") or ""),
                    "prompt_mode": str(v.get("prompt_mode") or "stdin"),
                    "timeout_s": _safe_timeout_s(v.get("timeout_s")),
                }
                for k, v in (getattr(target_cfg, "agent_presets", {}) or {}).items()
            }
            return {
                "ok": True,
                "enable_dispatch": bool(getattr(target_cfg, "enable_dispatch", False)),
                "allow_write": bool(target_cfg.allow_write),
                "exec_armed": bool(target_cfg.is_exec_armed()),
                "agent_presets": presets_meta,
                "projects": projects_out,
                "verify_profiles": verify_map,
            }

        return JSONResponse(await asyncio.to_thread(_build))

    def _build_exec_armed_by_channel() -> dict[str, bool]:
        armed_map: dict[str, bool] = {"gemini": bool(ctx.config.is_exec_armed())}
        for ch_name, ch_info in (ctx.extra_channels or {}).items():
            if isinstance(ch_info, dict) and ch_info.get("config") is not None:
                armed_map[str(ch_name)] = bool(ch_info["config"].is_exec_armed())
        return armed_map

    async def api_tasks_list(request: Request) -> JSONResponse:
        raw_ch = (request.query_params.get("channel") or "").strip().lower()
        raw_inc_bundle = (request.query_params.get("include_bundle") or "").strip().lower()
        include_bundle = raw_inc_bundle not in ("0", "false", "no")
        exec_armed_by_channel = _build_exec_armed_by_channel()
        limit = query_limit(request.query_params, 50, 500)
        review_status = (request.query_params.get("review_status") or "").strip().lower()
        if review_status and review_status not in ("pending_review", "reviewed", "none"):
            return json_error("INVALID_ARGUMENT", "无效的 review_status", status=400)
        list_kwargs: dict[str, Any] = {} if include_bundle else {"include_bundle": False}
        if review_status:
            list_kwargs["review_status"] = review_status
        if raw_ch in ("", "all"):
            task_channel, target_cfg = None, ctx.config
        else:
            label, target_cfg, _, _, error = ctx.resolve_html_channel(request)
            if error is not None:
                return plain_error("无效通道")
            task_channel = label or "gemini"
        tasks = []
        if ctx.agent_dispatcher is not None:
            tasks = await asyncio.to_thread(
                ctx.agent_dispatcher.list_tasks, limit=limit, channel=task_channel,
                strip_paths=False, **list_kwargs,
            )
        return JSONResponse({"ok": True, "tasks": tasks, "exec_armed": bool(target_cfg.is_exec_armed()),
                             "exec_armed_by_channel": exec_armed_by_channel})

    async def api_tasks_detail(request: Request) -> JSONResponse:
        task_id, task_channel, error = task_target(request)
        if error is not None:
            return error

        def _fetch_detail() -> dict[str, Any] | None:
            if hasattr(ctx.agent_dispatcher, "_load_task") and hasattr(
                ctx.agent_dispatcher, "_format_task_row"
            ):
                request_id = request.query_params.get("client_request_id")
                row = (ctx.agent_dispatcher.get_task_by_request_id(request_id) if request_id
                       else ctx.agent_dispatcher._load_task(task_id))
                if not row or (request_id and row.get("task_id") != task_id):
                    return None
                row_ch = str(row.get("channel") or "").strip().lower()
                if task_channel and row_ch and row_ch != task_channel:
                    return None
                if request.query_params.get("include_bundle") in ("0", "false", "no"):
                    row = {k: v for k, v in row.items() if k not in ("review_bundle_json", "baseline_meta_json")}
                return ctx.agent_dispatcher._format_task_row(row, strip_paths=False)
            return _full_status(ctx.agent_dispatcher, task_id, task_channel)

        detail_obj = await asyncio.to_thread(_fetch_detail)
        if detail_obj is None:
            return JSONResponse({"ok": False, "error": f"任务不存在：{task_id}"}, status_code=404)
        return JSONResponse({"ok": True, "task": detail_obj})

    async def _check_task_artifact_identity(request: Request, task_id: str) -> JSONResponse | None:
        # Legacy workflow and log storage is keyed by task_id, not by request.
        # Do not offer another request's logs as evidence for this review.
        request_id = request.query_params.get("client_request_id")
        if request_id:
            loader = getattr(ctx.agent_dispatcher, "_load_task", None)
            row = await asyncio.to_thread(loader, task_id) if callable(loader) else None
            if not row or row.get("client_request_id") != request_id:
                return json_error("TASK_IDENTITY_CONFLICT", "同名任务的日志无法确认归属，请重新核对", status=409)
        return None

    async def api_tasks_workflow(request: Request) -> JSONResponse:
        if ctx.agent_dispatcher is None:
            return plain_error("调度器未初始化", 503)
        task_id = str(request.path_params.get("task_id") or "").strip()
        if not task_id:
            return plain_error("缺少 task_id")
        identity_error = await _check_task_artifact_identity(request, task_id)
        if identity_error is not None:
            return identity_error
        workflow_fn = getattr(ctx.agent_dispatcher, "get_task_workflow", None)
        if not callable(workflow_fn):
            return plain_error("当前调度器尚未启用 workflow 视图接口", 501, code="WORKFLOW_NOT_IMPLEMENTED")
        req_channel = str(request.query_params.get("channel") or "").strip()
        if req_channel.lower() == "all":
            req_channel = ""
        if req_channel:
            # 直接尝试带 channel 调用，不接受 channel 的旧实现回退无参调用，彻底消除 inspect.signature 反射
            try:
                res = await asyncio.to_thread(workflow_fn, task_id, channel=req_channel)
            except TypeError:
                res = await asyncio.to_thread(workflow_fn, task_id)
        else:
            res = await asyncio.to_thread(workflow_fn, task_id)
        if not isinstance(res, dict):
            return JSONResponse({"ok": False, "error": "无效的 workflow 响应"}, status_code=500)
        if not res.get("ok"):
            code = str(res.get("code") or res.get("error_code") or "").upper()
            status_code = 404 if code in ("NOT_FOUND", "TASK_NOT_FOUND") else 400
            return JSONResponse(res, status_code=status_code)
        return JSONResponse(res, status_code=200)

    async def api_tasks_create(request: Request) -> JSONResponse:
        if ctx.agent_dispatcher is None:
            return plain_error("调度器未初始化", 503, code="DISPATCHER_UNAVAILABLE")
        body, error = await json_object(request, reject=plain_error)
        if error is not None:
            return error

        ch_label, target_cfg, _jm, _suf, ch_err = ctx.resolve_html_channel(request)
        if ch_err is not None:
            return plain_error("无效通道")

        if not getattr(target_cfg, "enable_dispatch", False):
            return plain_error(
                "本地 Agent 派发功能未启用（请设置 enable_dispatch=true 或 GATEWAY_ENABLE_DISPATCH=1）",
                403, code="DISPATCH_DISABLED", error_code="DISPATCH_DISABLED",
            )
        if not target_cfg.is_exec_armed():
            return exec_locked()

        project_name = str(body.get("project") or "").strip()
        proj_root, perm_code, perm_err = await asyncio.to_thread(
            _resolve_task_project, project_name, target_cfg
        )
        if perm_err is not None or proj_root is None:
            return plain_error(perm_err or "项目校验失败", 403 if perm_code else 400,
                               code=perm_code or "INVALID_PROJECT")

        raw_allowed = body.get("allowed_write_files")
        allowed = [str(x) for x in raw_allowed] if isinstance(raw_allowed, list) else None
        fields = ("preset", "prompt", "title", "goal", "wave_id", "parent_task_id",
                  "verify_profile", "idempotency_key", "model")
        res = await asyncio.to_thread(
            ctx.agent_dispatcher.dispatch_task, project_root=proj_root, project_name=project_name,
            allowed_write_files=allowed, channel=ch_label or "gemini", source="admin",
            source_ip=(request.client.host if request.client else "127.0.0.1"), config_override=target_cfg,
            **{key: str(body.get(key) or "") for key in fields},
        )
        if res.get("code") in ("IDEMPOTENCY_CONFLICT", "TASK_REVISION_CONFLICT") or res.get("http_status") == 409:
            return JSONResponse(res, status_code=409)
        return JSONResponse(res)

    async def api_tasks_log(request: Request) -> Response:
        task_id, task_channel, error = task_target(request, allow_empty=True)
        if error is not None:
            return error
        identity_error = await _check_task_artifact_identity(request, task_id)
        if identity_error is not None:
            return identity_error

        query = request.query_params
        dispatcher = ctx.agent_dispatcher
        download = (query.get("download") or "").strip().lower() in ("1", "true", "yes")
        if download:
            row, path = await asyncio.to_thread(_log_source, dispatcher, task_id, task_channel, download=True)
            if row is None:
                return plain_error(f"未找到任务：{task_id}", 404, code="TASK_NOT_FOUND")
            if path is not None:
                return _log_attachment(task_id, path=path)

        limit = 5 * 1024 * 1024
        try:
            if not download:
                size = number_arg(query, "max_bytes", default=256 * 1024, positive=True)
                limit = max(1024, min(size, 512 * 1024))
            offset_val = number_arg(query, "offset")
            end = None if download else number_arg(query, "end_offset")
        except ValueError as exc:
            return plain_error(str(exc))
        if end is not None:
            if offset_val is not None and offset_val > end:
                return plain_error("offset 不得大于 end_offset")
            status, result = await asyncio.to_thread(
                _reverse_log, dispatcher, task_id, task_channel, limit, offset_val, end,
            )
            return JSONResponse(result, status_code=status)

        options = {} if offset_val is None else {"offset": offset_val}
        res = await asyncio.to_thread(dispatcher.read_task_log, task_id, max_bytes=limit,
                                      channel=task_channel, **options)
        if not res.get("ok"):
            return JSONResponse(res, status_code=404)
        if download:
            return _log_attachment(task_id, text=str(res.get("log") or ""))
        out_res = dict(res)
        if out_res.get("start_offset") is None:
            if offset_val is not None:
                inferred_start = int(out_res.get("offset", offset_val) or 0)
            elif out_res.get("truncated"):
                total_b = int(out_res.get("total_bytes") or out_res.get("next_offset") or 0)
                log_b = len(str(out_res.get("log") or "").encode("utf-8"))
                inferred_start = max(0, total_b - log_b)
            else:
                inferred_start = 0
            out_res["start_offset"] = inferred_start
        out_res.setdefault("has_more_earlier", int(out_res.get("start_offset") or 0) > 0)
        return JSONResponse(out_res, status_code=200)

    async def api_tasks_cancel(request: Request) -> JSONResponse:
        task_id, task_channel, error = task_target(request)
        if error is not None:
            return error

        def _do_cancel() -> dict[str, Any]:
            resolved_ch = task_channel
            if not resolved_ch:
                load_fn = getattr(ctx.agent_dispatcher, "_load_task", None)
                if callable(load_fn):
                    row = load_fn(task_id)
                    if row is None:
                        return {"ok": False, "code": "TASK_NOT_FOUND", "error": f"未找到任务：{task_id}"}
                    resolved_ch = str(row.get("channel") or "").strip()
                if not resolved_ch:
                    resolved_ch = str(getattr(ctx.agent_dispatcher, "_default_channel", "gemini") or "gemini")
            return ctx.agent_dispatcher.interrupt_task(task_id=task_id, channel=resolved_ch)

        res = await asyncio.to_thread(_do_cancel)
        return JSONResponse(res)

    async def api_tasks_review(request: Request) -> JSONResponse:
        task_id = path_name(request, "task_id")
        if task_id is None:
            return invalid("非法的 task_id")
        transition = getattr(ctx.agent_dispatcher, "transition_task_review", None)
        load = getattr(ctx.agent_dispatcher, "get_task_by_request_id", None)
        if not callable(transition) or not callable(load):
            return json_error("DISPATCHER_UNAVAILABLE", "调度器未启用版本化复审", status=503)
        try:
            body = await request.json()
        except (ValueError, UnicodeError):
            return json_error("INVALID_ARGUMENT", "请刷新页面后按任务版本提交复审", status=400)
        request_id = body.get("client_request_id") if isinstance(body, dict) else None
        expected = body.get("expected_rev") if isinstance(body, dict) else None
        if not isinstance(request_id, str) or not request_id.strip() or type(expected) is not int or expected < 1:
            return json_error("INVALID_ARGUMENT", "缺少有效的 client_request_id 或 expected_rev", status=400)

        # Never resolve an old review form to the newest row with the same task_id.
        row = await asyncio.to_thread(load, request_id)
        if not row or row.get("task_id") != task_id or row.get("client_request_id") != request_id:
            return json_error("TASK_NOT_FOUND", "任务不存在或标识不匹配", status=404)
        if row.get("revision") != expected:
            return json_error("TASK_REVISION_CONFLICT", "任务版本已变化，请刷新后重新核对", status=409)
        if row.get("review_status") not in ("pending_review", "reviewed"):
            return json_error("INVALID_REVIEW_STATE", "该任务无需复审", status=400)
        changed = row.get("review_status") == "pending_review"
        if changed:
            applied = await asyncio.to_thread(
                transition, task_id, "reviewed", expected_status="pending_review",
                client_request_id=request_id, expected_rev=expected,
            )
            row = await asyncio.to_thread(load, request_id)
            if not applied:
                if not row or row.get("revision") != expected or row.get("review_status") != "pending_review":
                    return json_error("TASK_REVISION_CONFLICT", "复审时任务已变化，请刷新后重新核对", status=409)
                return json_error("REVIEW_UNAVAILABLE", "复审状态未能保存，请重试", status=503)
        return JSONResponse({
            "ok": True, "task_id": task_id, "client_request_id": request_id,
            "review_status": "reviewed", "changed": changed, "revision": expected + int(changed),
            "baseline_status": (row or {}).get("baseline_status") or "unknown",
        })

    async def api_tasks_diff(request: Request) -> JSONResponse:
        task_id = path_name(request, "task_id")
        if task_id is None:
            return invalid("非法的 task_id")

        raw_ch = (request.query_params.get("channel") or "all").strip().lower()
        if raw_ch in ("", "all"):
            task_channel = ""
            target_cfg = ctx.config
        else:
            ch_label, target_cfg, _jm, _suf, ch_err = ctx.resolve_html_channel(request)
            if ch_err is not None:
                return json_error("INVALID_ARGUMENT", "无效通道", status=400)
            task_channel = ch_label or "gemini"

        try:
            max_chars = min(number_arg(request.query_params, "max_chars", default=131072, positive=True), 262144)
        except ValueError as exc:
            return invalid(str(exc))

        rel_path = (request.query_params.get("rel_path") or "").strip()
        if "\x00" in rel_path:
            return json_error("INVALID_ARGUMENT", "rel_path 包含非法空字节", status=400)

        if ctx.agent_dispatcher is None:
            return json_error("DISPATCHER_UNAVAILABLE", "调度器未初始化", status=503)

        def _compute_task_diff() -> tuple[int, dict[str, Any]]:
            row: dict[str, Any] | None = None
            load_fn = getattr(ctx.agent_dispatcher, "_load_task", None)
            request_id = request.query_params.get("client_request_id")
            if request_id:
                row = ctx.agent_dispatcher.get_task_by_request_id(request_id)
                if row and row.get("task_id") != task_id:
                    row = None
            elif callable(load_fn):
                row = load_fn(task_id)
            else:
                row = _full_status(ctx.agent_dispatcher, task_id, task_channel)
            if not isinstance(row, dict):
                return 404, {"ok": False, "code": "NOT_FOUND", "error": f"任务不存在：{task_id}"}
            row_ch = str(row.get("channel") or "").strip().lower()
            if task_channel and row_ch and row_ch != task_channel:
                return 404, {"ok": False, "code": "NOT_FOUND", "error": f"任务不存在：{task_id}"}

            raw_root_str = str(row.get("project_root") or "").strip()
            proj_name = str(row.get("project") or "").strip()
            real_root, _ = resolve_project_root_path(raw_root_str, config=target_cfg)
            if real_root is None and not raw_root_str:
                primary = target_cfg.project_root
                if proj_name:
                    load_projects_fn = resolve_admin_symbol("load_projects", load_projects)
                    entries = (load_projects_fn(ctx.projects_path) or {}).get("projects") or {}
                    raw_root_str = entries.get(proj_name, str(primary) if primary is not None and primary.name == proj_name else "")
                elif primary is not None:
                    raw_root_str = str(primary)
                real_root, _ = resolve_project_root_path(raw_root_str, config=target_cfg)
            if real_root is None:
                return 404, {"ok": False, "code": "NOT_FOUND", "error": f"任务关联项目目录无效：{proj_name or task_id}"}
            scoped_rel = ""
            if rel_path:
                try:
                    target = resolve_safe_path(real_root, rel_path)
                except PathEscapeError as exc:
                    return 400, {"ok": False, "code": "INVALID_ARGUMENT", "error": str(exc)}
                if is_sensitive_path(real_root, target):
                    return 403, {"ok": False, "code": "SENSITIVE_PATH", "error": f"目标属于敏感路径，拒绝查看 diff：{rel_path}"}
                scoped_rel = _normalize_scoped_rel(real_root, target)

            bundle = row.get("review_bundle")
            if not isinstance(bundle, dict):
                bundle = decoded_mapping(row.get("review_bundle_json"))

            base_head = str(bundle.get("base_head") or "").strip()
            current_head = str(bundle.get("current_head") or "").strip()
            head_changed = bool(bundle.get("head_changed", bool(base_head and current_head and base_head != current_head)))

            def _is_safe_non_sensitive(rel_item: str) -> bool:
                clean_item = rel_item.strip().replace("\\", "/")
                if not clean_item:
                    return False
                try:
                    t = resolve_safe_path(real_root, clean_item)
                    return not is_sensitive_path(real_root, t)
                except PathEscapeError:
                    return False

            def visible_files(names, *, scoped=False):
                for name in names:
                    if not isinstance(name, str) or not _is_safe_non_sensitive(name):
                        continue
                    clean = name.strip().replace("\\", "/")
                    if not scoped or not scoped_rel or clean == scoped_rel or clean.startswith(scoped_rel.rstrip("/") + "/"):
                        yield clean

            names = bundle.get("changed_files")
            changed_files = list(visible_files(names, scoped=True)) if isinstance(names, list) else []

            diff_stat = str(bundle.get("diff_stat") or "") if not scoped_rel else ""
            diff_text = ""

            def _git_output(option):
                args = ["diff", option, base_head, current_head]
                if scoped_rel:
                    args.extend(["--", scoped_rel])
                proc = subprocess.run(
                    _build_git_readonly_cmd(args), cwd=str(real_root), env=_git_readonly_env(real_root),
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
                )
                return proc.stdout if proc.returncode == 0 else ""

            def _filter_unified_diff_sensitive(raw_diff: str) -> str:
                if not raw_diff:
                    return ""
                sections = re.split(r"(?=^diff --git )", raw_diff, flags=re.MULTILINE)
                kept: list[str] = []
                for sec in sections:
                    if not sec:
                        continue
                    m = re.match(r"^diff --git a/(.+?) b/(.+?)$", sec.splitlines()[0] if sec.splitlines() else "")
                    if m:
                        p_a, p_b = m.group(1), m.group(2)
                        if not _is_safe_non_sensitive(p_a) or not _is_safe_non_sensitive(p_b):
                            continue
                    kept.append(sec)
                return "".join(kept)

            if (head_changed and base_head and current_head
                    and not base_head.startswith("-") and not current_head.startswith("-")):
                try:
                    diff_text = _filter_unified_diff_sensitive(_git_output("--unified=3"))
                    if not diff_stat:
                        diff_stat, _ = _filter_log_stat_output(real_root, _git_output("--stat"))
                    if not changed_files:
                        changed_files = list(visible_files(_git_output("--name-only").splitlines()))
                except (OSError, subprocess.TimeoutExpired):
                    pass
            else:
                gd = git_diff(real_root, include_staged=True, stat_only=False, rel_path=rel_path)
                if gd.get("ok"):
                    diff_text = str(gd.get("diff") or "")
                    if not diff_stat:
                        gd_stat = git_diff(real_root, include_staged=True, stat_only=True, rel_path=rel_path)
                        if gd_stat.get("ok"):
                            diff_stat = str(gd_stat.get("diff") or gd_stat.get("status") or "")
                    if not changed_files and diff_text:
                        for m in re.finditer(r"^diff --git a/.+? b/(.+?)$", diff_text, flags=re.MULTILINE):
                            cand_f = m.group(1).strip().replace("\\", "/")
                            if cand_f not in changed_files and _is_safe_non_sensitive(cand_f):
                                changed_files.append(cand_f)

            if diff_stat:
                diff_stat, _ = _filter_log_stat_output(real_root, diff_stat)
            redacted = redact_secrets(diff_text)
            return 200, {
                "ok": True, "task_id": task_id, "head_changed": head_changed,
                "changed_files": changed_files, "diff_stat": redact_secrets(diff_stat),
                "diff": redacted[:max_chars], "truncated": len(redacted) > max_chars,
            }

        status_code, payload = await asyncio.to_thread(_compute_task_diff)
        if status_code != 200:
            return json_error(
                str(payload.get("code") or "NOT_FOUND"),
                str(payload.get("error") or "获取任务 diff 失败"),
                status=status_code,
            )
        return JSONResponse(payload)

    # 注意路由顺序：server.py 按 reversed() 头插保留声明顺序，字面路由 /presets 放前、参数路由 {task_id} 放后
    return [
        apply_route_policy("/admin/api/tasks/presets", api_tasks_presets, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/tasks/{task_id:str}/diff", api_tasks_diff, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/tasks/{task_id:str}/log", api_tasks_log, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/tasks/{task_id:str}/workflow", api_tasks_workflow, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/tasks/{task_id:str}/cancel", api_tasks_cancel, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/tasks/{task_id:str}/review", api_tasks_review, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/tasks/{task_id:str}", api_tasks_detail, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/tasks", api_tasks_list, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/tasks", api_tasks_create, methods=["POST"], ctx=ctx),
    ]
