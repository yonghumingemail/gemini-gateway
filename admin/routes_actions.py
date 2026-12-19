"""驾驶舱控制动作与停机路由：/admin/api/action、/admin/api/shutdown。"""
from __future__ import annotations

import asyncio
import html
import logging
from typing import Any

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

from admin.context import AdminContext, resolve_admin_symbol
from admin.policies import apply_route_policy
from admin.web_fs_access import ProjectWriteConflict, WebFsAccess, clean_legacy_settings
from admin.projects_store import (
    load_projects,
    switch_project_root,
    update_projects,
    resolve_project_root_path,
)
from admin.security import admin_html
from admin._route_helpers import form_channel, json_object, plain_error, strict_bool_field
from config import (
    JOB_TIMEOUT_MAX_S,
    JOB_TIMEOUT_MIN_S,
    normalize_job_timeout_max_s,
    save_allow_write,
    save_auto_kill_anomalies,
    save_exec_armed,
    save_job_timeout_max_s,
    save_writable_projects,
)
from fs_tools import restore_backup, restore_batch, undo_edit


def build_routes(ctx: AdminContext) -> list[Route]:
    """构建控制动作、批次恢复、停机与会话探测路由。"""

    idle_update = (ctx.v3_runtime or {}).get("idle_update")
    if idle_update is not None:
        idle_update.ctx = ctx

    async def restore_batch_action(request: Request) -> HTMLResponse | RedirectResponse | JSONResponse:
        form, _, target_config, _, redirect_suffix, ch_err = await form_channel(ctx, request)
        if ch_err is not None:
            return ch_err
        root = target_config.project_root
        if root is None:
            return admin_html("<h3>请先选择项目</h3>", status_code=400)
        res = await asyncio.to_thread(
            restore_batch, target_config.data_dir, str(form.get("batch_id") or ""), expected_root=root,
        )
        if not res.get("ok"):
            if res.get("partial"):
                # 部分恢复已落盘时仍刷新实际已还原文件的索引，避免缓存陈旧
                await asyncio.to_thread(ctx.notify_restore_result, target_config, res)
            return admin_html(
                f"<h3>整批恢复失败</h3><p>{html.escape(str(res.get('error') or '未知错误'))}</p>"
                f"<p><a href='/admin{redirect_suffix}'>返回控制台</a></p>",
                status_code=400,
            )
        await asyncio.to_thread(ctx.notify_restore_result, target_config, res)
        return RedirectResponse(f"/admin{redirect_suffix}", status_code=303)

    async def api_action(request: Request) -> JSONResponse:
        payload, error = await json_object(request, reject=plain_error, malformed="无效 JSON")
        if error is not None:
            return error
        op = str(payload.get("op") or "").strip()
        origin = (request.headers.get("origin") or "").strip().lower()
        if op == "shutdown_if_idle":
            # Never post new options to /shutdown: legacy servers ignore its body.
            if origin not in ctx.allowed_ext_origins or request.query_params:
                return JSONResponse({"ok": False, "code": "UPDATE_DENIED"}, status_code=403)
            if idle_update is None:
                return JSONResponse({"ok": False, "code": "UPDATE_UNAVAILABLE"}, status_code=503)
            return await idle_update.shutdown_if_idle(request, payload)
        req_channel = str(payload.get("channel") or request.query_params.get("channel") or "").strip().lower()
        target_config = ctx.config
        target_jm = ctx.job_manager
        if req_channel and req_channel not in ("gemini", "a"):
            canonical_ch, ch_entry = ctx.resolve_extra_channel(req_channel)
            if ch_entry is None:
                return plain_error(f"未知通道：{req_channel}")
            req_channel = canonical_ch
            target_config = ch_entry["config"]
            target_jm = ch_entry.get("job_manager")

        load_projects_fn = resolve_admin_symbol("load_projects", load_projects)
        update_projects_fn = resolve_admin_symbol("update_projects", update_projects)
        save_allow_write_fn = resolve_admin_symbol("save_allow_write", save_allow_write)
        save_writable_projects_fn = resolve_admin_symbol("save_writable_projects", save_writable_projects)

        def clean_saved_settings(config):
            for channel in (ctx.v3_runtime or {}, *(ctx.extra_channels or {}).values()):
                policy = channel.get("web_fs_access")
                if isinstance(policy, WebFsAccess) and policy.config is config:
                    policy.clean_legacy_fields()
                    return
            clean_legacy_settings(config.data_dir)

        async def finish(body=None, *, backups=False, status_code=200, **fields):
            """One snapshot per action; preserve the raw job/backup result on passthrough."""
            if body is None:
                body = {"ok": True, "op": op, **fields}
            data = await asyncio.to_thread(load_projects_fn, ctx.projects_path)
            entries = data.get("projects") or {}
            label = req_channel or "gemini"
            snapshot = await ctx.collect_channel_state(
                target_config, target_jm, entries, list(entries), include_backups=backups,
                default_project=str(data.get("default") or ""), channel_name=label,
            )
            for topic in ("core", "backups") if backups else ("core",):
                ctx.event_bus.publish(topic, f"action:{op}", {"channel": label, "op": op, "snapshot": snapshot})
            result = {**body, "snapshot": snapshot}
            if req_channel:
                result["channel"] = req_channel
            return JSONResponse(result, status_code=status_code)

        if op in ("get_dot_wakeup", "set_dot_wakeup"):
            # Dot 开关、TTL 与连接钉扎仅允许本地 Cockpit 同源修改
            dot_grant = (ctx.v3_runtime or {}).get("dot_access")
            if dot_grant is None or origin not in ctx.allowed_cockpit_origins:
                return plain_error("Local cockpit required", 403, error_code="DOT_DENIED")
            return await dot_grant.admin_action(op, payload)
        if op == "switch":
            name = str(payload.get("name") or "").strip()
            error = await switch_project_root(
                ctx.projects_path, target_config, name,
                primary=target_config is ctx.config, update=update_projects_fn,
            )
            if error:
                return plain_error(error)
            return await finish(current_project=name)

        if op == "set_default":
            raw_path = str(payload.get("path") or "").strip()
            name = str(payload.get("name") or "").strip()
            if raw_path:
                root, path_err = await asyncio.to_thread(
                    resolve_project_root_path, raw_path, config=target_config,
                )
                if path_err:
                    return plain_error(path_err)
                normalized = str(root)
                try:
                    await asyncio.to_thread(
                        update_projects_fn,
                        ctx.projects_path,
                        lambda d: {**d, "default": normalized},
                        require_valid_source=True,
                    )
                except (OSError, ValueError) as exc:
                    return plain_error(f"更新默认项目失败：{exc}", 500)
                return await finish(default_project=normalized)

            if not name:
                return plain_error("路径不能为空")

            resolved_default = ""
            resolve_err: str | None = None

            def _mut_set_default_by_name(d: dict) -> dict:
                nonlocal resolved_default, resolve_err
                candidate = str((d.get("projects") or {}).get(name) or "").strip()
                root, resolve_err = resolve_project_root_path(candidate, config=target_config)
                if resolve_err:
                    return d
                resolved_default = str(root)
                return {**d, "default": resolved_default}

            try:
                await asyncio.to_thread(
                    update_projects_fn, ctx.projects_path, _mut_set_default_by_name, require_valid_source=True
                )
            except (OSError, ValueError) as exc:
                return plain_error(f"更新默认项目失败：{exc}", 500)
            if resolve_err:
                return plain_error(resolve_err)
            return await finish(default_project=resolved_default)

        if op == "remove_project":
            name = str(payload.get("name") or "").strip()
            if not name:
                return plain_error("缺少项目名称")

            def _remove_project_tx() -> tuple[str | None, bool]:
                removed_state: dict[str, Any] = {}

                def _mut_api_remove(d: dict) -> dict:
                    projs = d.get("projects")
                    if isinstance(projs, dict) and name in projs:
                        preceding = {}
                        for pos, item in enumerate(projs.items()):
                            if item[0] == name:
                                break
                            preceding[item] = pos
                        removed_state["preceding"] = preceding
                        removed_state["entry"] = projs.pop(name)
                        if d.get("active") == name:
                            removed_state["was_active"] = True
                            d["active"] = ""
                        if d.get("default") == name:
                            removed_state["was_default"] = True
                            d["default"] = ""
                    return d

                try:
                    update_projects_fn(ctx.projects_path, _mut_api_remove, require_valid_source=True)
                except (OSError, ValueError) as exc:
                    return f"移除项目失败：{exc}", False

                modified_channels: list[Any] = []
                for config in ctx.collect_all_channel_configs():
                    try:
                        with config._project_write_lock:
                            if name not in config.writable_projects:
                                continue
                            next_projects = frozenset(config.writable_projects) - {name}
                            save_writable_projects_fn(config.data_dir, next_projects)
                            config.writable_projects = next_projects
                            clean_saved_settings(config)
                            modified_channels.append(config)
                    except OSError as exc:
                        # 先恢复 projects.json 并确认未发生并发同名替换，再按条件恢复已改动通道的写权限
                        projects_rollback_ok = True
                        if "entry" in removed_state:
                            restored_project = False

                            def _mut_api_restore(d: dict) -> dict:
                                nonlocal restored_project
                                projs = d.setdefault("projects", {})
                                if isinstance(projs, dict) and name not in projs:
                                    # 启动回退依赖顺序；原前项须路径未变且仍保持原相对顺序。
                                    entries = list(projs.items())
                                    pos, last = 0, -1
                                    for item in entries:
                                        original = removed_state["preceding"].get(item, -1)
                                        if original <= last:
                                            break
                                        pos, last = pos + 1, original
                                    entries.insert(pos, (name, removed_state["entry"]))
                                    d["projects"] = dict(entries)
                                    if removed_state.get("was_active") and not d.get("active"):
                                        d["active"] = name
                                    if removed_state.get("was_default") and not d.get("default"):
                                        d["default"] = name
                                    restored_project = True
                                return d

                            try:
                                update_projects_fn(
                                    ctx.projects_path,
                                    _mut_api_restore,
                                    require_valid_source=True,
                                )
                                projects_rollback_ok = restored_project
                            except (OSError, ValueError):
                                projects_rollback_ok = False

                        channels_rollback_ok = True
                        if projects_rollback_ok:
                            for prev_cfg in reversed(modified_channels):
                                try:
                                    with prev_cfg._project_write_lock:
                                        restored_projects = frozenset(prev_cfg.writable_projects) | {name}
                                        save_writable_projects_fn(prev_cfg.data_dir, restored_projects)
                                        prev_cfg.writable_projects = restored_projects
                                except OSError:
                                    channels_rollback_ok = False
                        elif modified_channels:
                            # projects.json 已有并发同名变更或恢复失败时，绝不向新状态盲目回写旧权限标记
                            channels_rollback_ok = False

                        rollback_ok = channels_rollback_ok and projects_rollback_ok
                        logging.getLogger("gateway.admin").warning(
                            f"移除项目 {name!r} 独立写权限落盘失败（rollback_ok={rollback_ok}）：{exc}",
                            extra={"event": "project_write_persist_failed", "_gw_channel": req_channel or "gemini"},
                        )
                        return f"移除项目写权限失败：{exc}", not rollback_ok
                return None, False

            err_msg, rb_incomplete = await asyncio.shield(asyncio.to_thread(_remove_project_tx))
            if err_msg:
                if err_msg.startswith("移除项目失败："):
                    return plain_error(err_msg, 500)
                return plain_error(
                    err_msg,
                    500,
                    error_code="SETTINGS_PERSIST_FAILED",
                    rollback_incomplete=rb_incomplete,
                )
            return await finish(name=name)

        if op == "toggle_write":
            if "enabled" in payload and type(payload["enabled"]) is not bool:
                return plain_error("enabled 必须是布尔值")
            init_allow_write = bool(target_config.allow_write)
            write_box: list[tuple[bool, bool]] = [
                (init_allow_write, payload.get("enabled", not init_allow_write))
            ]

            def _persist_and_apply_write() -> bool:
                with target_config._switch_lock:
                    prev_allow_write = bool(target_config.allow_write)
                    next_allow_write = payload.get("enabled", not prev_allow_write)
                    write_box[0] = (prev_allow_write, next_allow_write)
                    save_allow_write_fn(target_config.data_dir, next_allow_write)
                    target_config.allow_write = next_allow_write
                    clean_saved_settings(target_config)
                    return bool(target_config.allow_write)

            try:
                applied_write = await asyncio.shield(asyncio.to_thread(_persist_and_apply_write))
            except OSError as exc:
                prev_allow_write, next_allow_write = write_box[0]
                tightening = prev_allow_write and not next_allow_write
                msg = (
                    f"关闭写入开关落盘失败（权限收紧未生效，当前运行态仍保持开启）：{exc}"
                    if tightening
                    else f"保存写入开关失败：{exc}"
                )
                logging.getLogger("gateway.admin").warning(
                    msg,
                    extra={"event": "allow_write_persist_failed", "_gw_channel": req_channel or "gemini"},
                )
                return plain_error(
                    msg,
                    500,
                    error_code="SETTINGS_PERSIST_FAILED",
                    allow_write=prev_allow_write,
                )
            return await finish(allow_write=applied_write)

        if op == "toggle_project_write":
            name = str(payload.get("name") or "").strip()
            if (not name or not req_channel or type(payload.get("enabled")) is not bool
                    or type(payload.get("expected_enabled")) is not bool
                    or not isinstance(payload.get("expected_root"), str)):
                return plain_error("请核对项目与通道", code="WEB_FS_INVALID")
            expected = payload["expected_enabled"], payload["enabled"], payload["expected_root"]
            runtime = (ctx.v3_runtime or {}) if target_config is ctx.config else ch_entry
            policy = runtime.get("web_fs_access")
            try:
                if policy is None or policy.db is None:
                    raise ProjectWriteConflict
                await asyncio.shield(
                    asyncio.to_thread(
                        policy.toggle_channel_project, name, save_writable_projects_fn, expected=expected
                    )
                )
            except ProjectWriteConflict:
                return plain_error("项目权限或目录已变化，请刷新管理台后重新确认", 409, code="WEB_FS_STALE")
            except Exception:
                return plain_error("无法保存项目写权限，请刷新后重试", 503)
            return await finish(name=name, writable=target_config.is_project_write_enabled(name),
                                writable_projects=sorted(target_config.writable_projects))

        if op in ("toggle_exec", "exec_arm", "exec_disarm"):
            save_exec_armed_fn = resolve_admin_symbol("save_exec_armed", save_exec_armed)
            exec_box: list[tuple[bool, bool]] = [(target_config.is_exec_armed(), op == "exec_arm")]

            def _persist_and_apply_exec() -> bool:
                with target_config._switch_lock:
                    prev_armed = target_config.is_exec_armed()
                    should_arm = (not prev_armed) if op == "toggle_exec" else (op == "exec_arm")
                    exec_box[0] = (prev_armed, should_arm)
                    save_exec_armed_fn(target_config.data_dir, should_arm)
                    clean_saved_settings(target_config)
                    if should_arm:
                        target_config.arm_exec()
                    else:
                        target_config.disarm_exec()
                    return target_config.is_exec_armed()

            try:
                armed = await asyncio.shield(asyncio.to_thread(_persist_and_apply_exec))
            except OSError as exc:
                prev_armed, should_arm = exec_box[0]
                tightening = prev_armed and not should_arm
                msg = (
                    f"关闭命令执行开关落盘失败（权限收紧未生效，当前运行态仍保持开启）：{exc}"
                    if tightening
                    else f"保存命令执行开关失败：{exc}"
                )
                logging.getLogger("gateway.admin").warning(
                    msg,
                    extra={"event": "exec_armed_persist_failed", "_gw_channel": req_channel or "gemini"},
                )
                return plain_error(
                    msg,
                    500,
                    error_code="SETTINGS_PERSIST_FAILED",
                    exec_armed=prev_armed,
                )
            return await finish(exec_armed=armed, exec_remaining_s=target_config.exec_remaining_seconds() if armed else 0)

        if op in ("toggle_auto_kill_anomalies", "set_auto_kill_anomalies"):
            explicit_auto_kill: bool | None = None
            if op == "set_auto_kill_anomalies":
                explicit_auto_kill, bool_err = strict_bool_field(payload, "enabled", required=True)
                if bool_err is not None:
                    return plain_error(bool_err)
            elif "enabled" in payload:
                return plain_error("toggle_auto_kill_anomalies 不接受 enabled 参数，显式设置请使用 set_auto_kill_anomalies")

            def _persist_and_apply_auto_kill() -> bool:
                with target_config._switch_lock:
                    next_val = (
                        not bool(getattr(target_config, "auto_kill_anomalies", False))
                        if explicit_auto_kill is None
                        else explicit_auto_kill
                    )
                    save_auto_kill_anomalies(target_config.data_dir, next_val)
                    clean_saved_settings(target_config)
                    return target_config.set_auto_kill_anomalies(next_val)

            try:
                applied_auto_kill = await asyncio.shield(asyncio.to_thread(_persist_and_apply_auto_kill))
            except OSError as exc:
                return plain_error(f"保存异常自动熔断开关失败：{exc}", 500, error_code="SETTINGS_PERSIST_FAILED")
            logging.getLogger("gateway.monitor").warning(
                f"异常自动熔断开关已实时切换为：{'开启（高置信度异常自动终止）' if applied_auto_kill else '关闭（仅告警不强杀）'}",
                extra={"event": "auto_kill_toggled", "_gw_channel": str(payload.get("channel") or "gemini")},
            )
            return await finish(auto_kill_anomalies=applied_auto_kill)

        if op == "set_job_timeout":
            raw_val = payload.get("timeout_s")
            if raw_val is None:
                raw_val = payload.get("job_timeout_max_s")
            try:
                new_timeout_s = normalize_job_timeout_max_s(raw_val)
            except ValueError as exc:
                return plain_error(str(exc))

            def _persist_and_apply_timeout() -> int:
                with target_config._switch_lock:
                    save_job_timeout_max_s(target_config.data_dir, new_timeout_s)
                    clean_saved_settings(target_config)
                    return target_config.set_job_timeout_max_s(new_timeout_s)

            try:
                applied_timeout_s = await asyncio.shield(asyncio.to_thread(_persist_and_apply_timeout))
            except OSError as exc:
                return plain_error(f"保存后台超时上限失败：{exc}", 500, error_code="SETTINGS_PERSIST_FAILED")
            return await finish(job_timeout_max_s=applied_timeout_s,
                                min_s=JOB_TIMEOUT_MIN_S, max_s=JOB_TIMEOUT_MAX_S)

        if op == "kill_all":
            if target_jm is not None:
                await asyncio.to_thread(target_jm.kill_all_running)
            return await finish()

        if op == "kill_job":
            jid = str(payload.get("job_id") or "").strip()
            if target_jm is None or not jid:
                return plain_error("缺少 job_id")
            res = await asyncio.to_thread(target_jm.kill_job, jid)
            if isinstance(res, dict):
                return await finish(res)
            return JSONResponse(res)

        if op == "restore_backup":
            bid = str(payload.get("backup_id") or "").strip()
            if not bid:
                return plain_error("缺少 backup_id")
            root = target_config.project_root
            if root is None:
                return plain_error("请先选择项目")
            res = await asyncio.to_thread(restore_backup, target_config.data_dir, bid, expected_root=root)
            if not isinstance(res, dict) or not res.get("ok"):
                err_msg = (res.get("error") if isinstance(res, dict) else None) or "恢复失败"
                return plain_error(str(err_msg))
            await asyncio.to_thread(ctx.notify_restore_result, target_config, res)
            return await finish(res, backups=True)

        if op == "undo_last":
            root = target_config.project_root
            if root is None:
                return plain_error("请先选择项目")
            expected = payload.get("expected_target_id")
            if not isinstance(expected, str) or not expected.strip():
                return plain_error("请先预览撤回目标", 409, code="UNDO_STALE")
            res = await asyncio.to_thread(undo_edit, target_config.data_dir, root, expected_target_id=expected)
            if not res.get("ok"):
                code = res.get("error_code") or "UNDO_FAILED"
                err_msg = str(res.get("error") or "撤回失败")
                if res.get("partial"):
                    # 部分恢复已落盘：保持非成功 409 响应，同时刷新已还原文件索引与备份快照并透传明细
                    await asyncio.to_thread(ctx.notify_restore_result, target_config, res)
                    partial_body = {
                        **res,
                        "ok": False,
                        "code": code,
                        "error": err_msg,
                        "partial": True,
                        "restored": list(res.get("restored") or []),
                        "failed": list(res.get("failed") or []),
                        "skipped": list(res.get("skipped") or []),
                    }
                    return await finish(partial_body, backups=True, status_code=409)
                return plain_error(err_msg, 409, code=code)
            await asyncio.to_thread(ctx.notify_restore_result, target_config, res)
            return await finish(res, backups=True)

        return plain_error(f"不支持的操作：{op}")

    async def api_shutdown(request: Request) -> JSONResponse:
        """POST /admin/api/shutdown：受五重回环防线保护的优雅停机入口。"""
        payload, error = await json_object(request, optional=True, reject=plain_error, malformed="无效 JSON")
        if error is not None:
            return error
        if_idle, bool_err = strict_bool_field(payload, "if_idle")
        if bool_err:
            return plain_error(bool_err)
        uv_server = getattr(request.app.state, "uvicorn_server", None)
        if if_idle:
            # 最终判忙到关闭双通道入口之间不能让出事件循环。
            if uv_server is None or idle_update is None:
                return JSONResponse({"ok": False, "code": "UPDATE_UNAVAILABLE"}, status_code=503)
            if uv_server.should_exit or idle_update.busy(own_post=True):
                return JSONResponse({"ok": False, "code": "GATEWAY_BUSY"}, status_code=409)
            idle_update.stopping = True
        ctx.event_bus.close()
        if uv_server is not None:
            uv_server.should_exit = True
        return JSONResponse({"ok": True, "shutting_down": True})

    return [
        apply_route_policy("/admin/restore_batch", restore_batch_action, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/action", api_action, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/shutdown", api_shutdown, methods=["POST"], ctx=ctx),
    ]
