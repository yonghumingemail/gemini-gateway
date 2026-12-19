"""项目管理表单路由：/admin/add_project、/admin/pick_folder。"""
from __future__ import annotations

import asyncio
import html
import os
from pathlib import Path
from typing import Any

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

from admin.context import AdminContext, resolve_admin_symbol
from admin.policies import apply_route_policy
from admin.projects_store import (
    _normalize_for_compare,
    default_project_name,
    invalid_name_reason,
    load_projects,
    switch_project_root,
    update_projects,
    resolve_project_root_path,
)
from admin._route_helpers import form_channel, invalid, json_object, path_name, plain_error
from admin.security import admin_html, json_error
from folder_picker import PICK_IN_FLIGHT_CODE, pick_folder
from fs_backup import latest_undo_candidate, preview_batch_undo
from fs_tools import list_backups
from path_guard import PathEscapeError, resolve_safe_path
from redact import redact_secrets


def build_routes(ctx: AdminContext) -> list[Route]:
    """构建项目管理表单路由。"""

    async def _register_project(real: str, name: str = ""):
        """Resolve alias collisions inside the same registry transaction for both forms."""
        key = _normalize_for_compare(real) or real
        outcome = {}

        def add(data):
            projects = data.setdefault("projects", {})
            existing = projects.get(name) if name else None
            if existing is not None:
                if _normalize_for_compare(existing) != key:
                    outcome["error"] = admin_html(
                        f"<h3>名字已被占用</h3><p>「{html.escape(name)}」已指向 "
                        f"{html.escape(existing)}，换一个名字。</p>", status_code=400,
                    )
                return data

            for alias, path in projects.items():
                if _normalize_for_compare(path) != key:
                    continue
                if name:
                    outcome["error"] = admin_html(
                        f"<h3>路径已登记</h3><p>该路径已登记为「{html.escape(alias)}」，"
                        "不能重复登记到另一个名字。</p>", status_code=400,
                    )
                else:
                    outcome.update(name=alias, already_exists=True)
                return data

            alias = name
            if not alias:
                base = default_project_name(real)
                if invalid_name_reason(base):
                    base = "项目"
                alias = base
                index = 1
                while alias in projects:
                    index += 1
                    alias = f"{base}-{index}"
            projects[alias] = real
            outcome.update(name=alias, already_exists=False)
            return data

        update = resolve_admin_symbol("update_projects", update_projects)
        await asyncio.to_thread(update, ctx.projects_path, add, require_valid_source=True)
        return outcome

    def _form_error(title, message, *, fetch=False, status=400, **extra):
        if fetch:
            return plain_error(message, status, **extra)
        return admin_html(f"<h3>{title}</h3><p>{html.escape(message)}</p>", status_code=status)

    async def add_project(request: Request) -> HTMLResponse | RedirectResponse:
        form, _ch, _target_config, _target_jm, redirect_suffix, ch_err = await form_channel(ctx, request)
        if ch_err is not None:
            return ch_err

        name = str(form.get("name") or "").strip()
        path = str(form.get("path") or "").strip()
        if name:
            name_err = invalid_name_reason(name)
            if name_err:
                return _form_error("名字不合法", name_err)
        root, path_err = await asyncio.to_thread(resolve_project_root_path, path, config=_target_config)
        if path_err:
            return _form_error("目录无效", path_err)
        normalized = str(root)
        try:
            outcome = await _register_project(normalized, name)
        except (OSError, ValueError) as exc:
            return _form_error("项目清单异常", f"无法登记项目：{exc}", status=500)
        if "error" in outcome:
            return outcome["error"]
        await ctx.publish_projects_update(_target_config, _target_jm, _ch or "gemini", "add_project")
        return RedirectResponse(f"/admin{redirect_suffix}", status_code=303)

    async def pick_folder_action(request: Request) -> HTMLResponse | RedirectResponse | JSONResponse:
        is_fetch = request.headers.get("x-requested-with") == "fetch"
        form, _ch, target_config, _target_jm, redirect_suffix, ch_err = await form_channel(ctx, request)
        if ch_err is not None:
            return ch_err

        op = str(form.get("op") or "add").strip()
        titles = {
            "switch": "选择网关根目录（该目录及其全部子目录将对模型可见）",
            "default": "选择默认项目文件夹",
            "add": "选择要加入常用项目的文件夹",
        }
        pick_folder_fn = resolve_admin_symbol("pick_folder", pick_folder)
        path, err = await asyncio.to_thread(pick_folder_fn, titles.get(op, "选择文件夹"))
        if err == PICK_IN_FLIGHT_CODE:
            busy_msg = "已有文件夹选择对话框正在打开，请先完成或关闭当前弹窗"
            return _form_error("选择对话框已打开", busy_msg, fetch=is_fetch, status=409, code=PICK_IN_FLIGHT_CODE)
        if err:
            return _form_error("选择失败", err, fetch=is_fetch)
        if not path:
            if is_fetch:
                return JSONResponse({"ok": True, "op": op, "cancelled": True})
            return RedirectResponse(f"/admin{redirect_suffix}", status_code=303)

        root, path_err = await asyncio.to_thread(resolve_project_root_path, path, config=target_config)
        if path_err:
            return _form_error("目录无效", path_err, fetch=is_fetch)

        real = str(root)
        action = op if op in ("switch", "default") else "add"
        extra = {}
        update_projects_fn = resolve_admin_symbol("update_projects", update_projects)
        if op == "switch":
            error = await switch_project_root(
                ctx.projects_path, target_config, root,
                primary=target_config is ctx.config, update=update_projects_fn,
            )
            if error:
                return _form_error("目录无效", error, fetch=is_fetch)
        elif op == "default":
            try:
                await asyncio.to_thread(
                    update_projects_fn, ctx.projects_path, lambda d: {**d, "default": real}, require_valid_source=True
                )
            except (OSError, ValueError) as exc:
                return _form_error("项目清单异常", f"无法更新默认项目：{exc}", fetch=is_fetch, status=500)
        else:
            try:
                extra = await _register_project(real)
            except (OSError, ValueError) as exc:
                return _form_error("项目清单异常", f"无法登记项目：{exc}", fetch=is_fetch, status=500)

        snap = await ctx.publish_projects_update(target_config, _target_jm, _ch or "gemini", f"pick_folder:{action}")
        if is_fetch:
            return JSONResponse({"ok": True, "op": op, "cancelled": False, "path": real,
                                 **extra, "snapshot": snap})
        return RedirectResponse(f"/admin{redirect_suffix}", status_code=303)

    async def _preview_backup_common(request: Request, *, backup_id: str | None) -> JSONResponse:
        body, error = await json_object(request, optional=True)
        if error is not None:
            return error

        _ch, target_config, _jm, _suf, ch_err = ctx.resolve_html_channel(
            request, str(body.get("channel") or "")
        )
        if ch_err is not None:
            return invalid("无效通道")

        list_backups_fn = resolve_admin_symbol("list_backups", list_backups)
        load_projects_fn = resolve_admin_symbol("load_projects", load_projects)

        def _build_preview() -> tuple[int, dict[str, Any]]:
            if backup_id is None:
                root = target_config.project_root
                matched = latest_undo_candidate(target_config.data_dir, root) if root else None
            else:
                entries = list_backups_fn(target_config.data_dir, limit=200) or []
                matched = next((item for item in entries if item.get("id") == backup_id), None)
            if matched is None:
                msg = "没有可用的备份记录" if backup_id is None else f"未找到备份记录：{backup_id}"
                return 404, {"ok": False, "code": "NOT_FOUND", "error": msg}

            if (backup_id is not None or not matched.get("batch_id")) and matched.get("state") == "pending":
                # 单条 pending 记录不可单独恢复，预览阶段即对齐批量待恢复语义返回 409
                return 409, {
                    "code": "UNDO_CONFLICT",
                    "error": "中断的批次需按 batch_id 整批校验后撤回",
                }

            raw_root = str(matched.get("project_root") or "").strip()
            rel_path = str(matched.get("rel_path") or "").strip()
            action = str(matched.get("action") or "edit").strip().lower()

            primary = target_config.project_root
            proj_name = Path(raw_root).name if raw_root else (primary.name if primary is not None else "")
            if raw_root:
                root_key = _normalize_for_compare(raw_root)
                pdata = load_projects_fn(ctx.projects_path) or {}
                for pname, ppath in (pdata.get("projects") or {}).items():
                    if _normalize_for_compare(ppath) == root_key:
                        proj_name = pname
                        break

            exists_on_disk = False
            if raw_root and rel_path:
                try:
                    real_root = Path(os.path.realpath(raw_root))
                    target_file = resolve_safe_path(real_root, rel_path)
                    exists_on_disk = target_file.exists()
                except (PathEscapeError, OSError, ValueError):
                    exists_on_disk = False

            if backup_id is None and matched.get("batch_id"):
                report = preview_batch_undo(target_config.data_dir, matched["batch_id"], expected_root=primary)
                if not report.get("ok") or not report["can_undo_safely"]:
                    return 409, {"code": "UNDO_CONFLICT", "error": "批次存在冲突或异常，请先核对文件"}
                summary = f"撤回批次（{report['total']} 项）" + "、".join(
                    f"{item['path']}（{item['action']}）" for item in report["items"]
                )
            elif action == "create":
                summary = (
                    f"1 newly created file ({rel_path}) will be deleted"
                    if exists_on_disk
                    else f"Target file ({rel_path}) is already absent on disk"
                )
            elif action == "move":
                summary = f"1 file will be moved back to {rel_path}"
            elif action == "delete":
                summary = f"1 deleted file ({rel_path}) will be restored"
            else:
                summary = f"1 file ({rel_path}) will be restored from backup"

            return 200, {
                "ok": True,
                "target_id": matched.get("target_id") or backup_id,
                "backup_id": str(matched.get("id") or ""),
                "project": proj_name,
                "target_path": rel_path,
                "exists_on_disk": exists_on_disk,
                "diff_summary": redact_secrets(summary),
            }

        status_code, payload = await asyncio.to_thread(_build_preview)
        if status_code != 200:
            return json_error(
                str(payload.get("code") or "NOT_FOUND"),
                str(payload.get("error") or "备份预览失败"),
                status=status_code,
            )
        return JSONResponse(payload)

    async def api_backups_undo_last_preview(request: Request) -> JSONResponse:
        return await _preview_backup_common(request, backup_id=None)

    async def api_backups_id_preview(request: Request) -> JSONResponse:
        bid = path_name(request, "id")
        if bid is None:
            return invalid("非法的备份 ID")
        return await _preview_backup_common(request, backup_id=bid)

    return [
        apply_route_policy("/admin/add_project", add_project, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/pick_folder", pick_folder_action, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/backups/undo-last/preview", api_backups_undo_last_preview, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/backups/{id:str}/preview", api_backups_id_preview, methods=["POST"], ctx=ctx),
    ]
