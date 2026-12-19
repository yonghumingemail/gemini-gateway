"""验收预设路由：/admin/add_verify、/admin/remove_verify（供 Phase 2 B4 扩展）。"""
from __future__ import annotations

import asyncio
import html
from pathlib import Path

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

from admin.context import AdminContext, resolve_admin_symbol
from admin.policies import apply_route_policy
from admin.projects_store import load_projects, resolve_project_root_path
from admin.security import admin_html, json_error
from admin._route_helpers import form_channel, invalid, json_object, path_name
from config import GatewayConfig
from verify_runner import (
    add_project_profile,
    get_project_profiles,
    remove_project_profile,
    run_verify_with_jobs,
)


def build_routes(ctx: AdminContext) -> list[Route]:
    """构建验收预设管理路由。"""

    async def _change_form(request, *, remove):
        form, _, config, _, suffix, error = await form_channel(ctx, request)
        if error is not None:
            return error
        link = f"<p><a href='/admin{suffix}'>返回控制台</a></p>"
        if not config.allow_write:
            action = "删除" if remove else "新增或修改"
            message = f"当前项目未开启写权限，禁止{action}验收预设"
            if request.headers.get("x-requested-with") == "fetch":
                return JSONResponse({"ok": False, "code": "WRITE_DISABLED", "error": message}, status_code=403)
            return admin_html(f"<h3>无写权限</h3><p>{message}。</p>{link}", status_code=403)
        root, _ = await asyncio.to_thread(resolve_project_root_path, str(config.project_root or ""), config=config)
        if root is None:
            return admin_html(f"<h3>请先选择有效项目</h3>{link}", status_code=400)
        args = config.data_dir, root, str(form.get("name") or "")
        if remove:
            error = await asyncio.to_thread(remove_project_profile, *args)
        else:
            error = await asyncio.to_thread(add_project_profile, *args, str(form.get("command") or ""))
        if error:
            return admin_html(f"<h3>预设无效</h3><p>{html.escape(error)}</p>{link}", status_code=400)
        return RedirectResponse(f"/admin{suffix}", status_code=303)

    async def add_verify(request: Request):
        return await _change_form(request, remove=False)

    async def remove_verify(request: Request):
        return await _change_form(request, remove=True)

    def _resolve_verify_target(
        raw_project: str,
        target_cfg: GatewayConfig,
    ) -> tuple[Path | None, str, bool, JSONResponse | None]:
        pname = (raw_project or "").strip()
        primary, _ = resolve_project_root_path(str(target_cfg.project_root or ""), config=target_cfg)
        if not pname:
            if primary is None:
                return None, "", True, json_error("NOT_FOUND", "请先选择有效项目", status=404)
            return primary, primary.name, True, None

        load_projects_fn = resolve_admin_symbol("load_projects", load_projects)
        entries = (load_projects_fn(ctx.projects_path) or {}).get("projects") or {}
        raw_path = entries.get(pname, str(primary) if primary is not None and primary.name == pname else "")
        proj_root, _ = resolve_project_root_path(raw_path, config=target_cfg)
        if proj_root is None:
            return None, pname, False, json_error("NOT_FOUND", f"未找到有效项目：{pname}", status=404)
        return proj_root, pname, proj_root == primary, None

    async def _create(body, target_cfg, proj_root):
        name = str(body.get("name") or "").strip()
        command = str(body.get("command") or "").strip()
        if not name or not command:
            return invalid("name 和 command 不能为空")

        if {"cwd", "timeout_s", "description"}.intersection(body):
            return invalid("验收预设仅支持 name 和 command")
        err = await asyncio.to_thread(add_project_profile, target_cfg.data_dir, proj_root, name, command)
        if err:
            return invalid(err)
        return {"name": name, "command": command}

    async def _run(request, name, target_cfg, target_jm, proj_root):
        source_ip = (request.client.host if request.client else "127.0.0.1") or "127.0.0.1"
        res = await run_verify_with_jobs(
            target_jm, target_cfg.data_dir, proj_root, profile=name, background=True, source_ip=source_ip,
        )
        if not res.get("ok"):
            err_code = str(res.get("error_code") or res.get("code") or "VERIFY_RUN_FAILED")
            status_code = 403 if err_code == "EXEC_NOT_ARMED" else 400
            return json_error(err_code, str(res.get("error") or "启动验收作业失败"), status=status_code)
        return JSONResponse({"ok": True, "name": name, "job_id": str(res.get("job_id") or ""),
                             "state": str(res.get("state") or "running")})

    async def _profiles(request, operation):
        if operation in ("remove", "run"):
            name = path_name(request, "name")
            if name is None:
                return invalid("非法的预设名称")

        if operation in ("upsert", "run"):
            body, error = await json_object(request, optional=operation == "run")
            if error is not None:
                return error
            channel = ctx.resolve_html_channel(request, str(body.get("channel") or ""))
            fallback = request.query_params.get("project") if operation == "run" else ""
            project = str(body.get("project") or fallback or "")
        else:
            channel = ctx.resolve_html_channel(request)
            project = request.query_params.get("project") or ""
        label, config, manager, _, error = channel
        if error is not None:
            return invalid("无效通道")
        if operation == "run":
            if not config.is_exec_armed():
                return json_error("EXEC_NOT_ARMED", "执行权限未解锁（exec_armed=false），禁止运行验收预设", status=403)
            if manager is None:
                return json_error("JOB_MANAGER_UNAVAILABLE", "作业管理器未初始化", status=503)

        root, pname, primary, error = await asyncio.to_thread(_resolve_verify_target, project, config)
        if error is not None or root is None:
            return error or json_error("NOT_FOUND", "项目不存在", status=404)
        if operation in ("remove", "upsert"):
            if not config.allow_write or (not primary and not config.is_project_write_enabled(pname)):
                action = "删除" if operation == "remove" else "新增或修改"
                return json_error("WRITE_DISABLED", f"当前项目未开启写权限，禁止{action}验收预设", status=403)

        if operation == "upsert":
            profile = await _create(body, config, root)
            if isinstance(profile, JSONResponse):
                return profile
            name = profile["name"]
            result = {"profile": profile}
        else:
            existing = await asyncio.to_thread(get_project_profiles, config.data_dir, root)
            if operation == "list":
                profiles = [{"name": key, "command": cmd} for key, cmd in sorted(existing.items())]
                return JSONResponse({"ok": True, "profiles": profiles})
            if name not in existing:
                return json_error("NOT_FOUND", f"验收预设不存在：{name}", status=404)
            if operation == "run":
                return await _run(request, name, config, manager, root)
            error = await asyncio.to_thread(remove_project_profile, config.data_dir, root, name)
            if error:
                return invalid(error)
            result = {"deleted": True, "name": name}

        ctx.event_bus.publish("verify_profiles_updated", operation,
                              {"channel": label or "gemini", "project": pname, "name": name})
        return JSONResponse({"ok": True, **result})

    async def api_verify_profiles_list(request: Request) -> JSONResponse:
        return await _profiles(request, "list")

    async def api_verify_profiles_create(request: Request) -> JSONResponse:
        return await _profiles(request, "upsert")

    async def api_verify_profiles_delete(request: Request) -> JSONResponse:
        return await _profiles(request, "remove")

    async def api_verify_profiles_run(request: Request) -> JSONResponse:
        return await _profiles(request, "run")

    return [
        apply_route_policy("/admin/add_verify", add_verify, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/remove_verify", remove_verify, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/verify_profiles", api_verify_profiles_list, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/verify_profiles", api_verify_profiles_create, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/verify_profiles/{name:str}/run", api_verify_profiles_run, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/verify_profiles/{name:str}", api_verify_profiles_delete, methods=["DELETE"], ctx=ctx),
    ]
