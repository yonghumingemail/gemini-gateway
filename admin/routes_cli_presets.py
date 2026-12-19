"""CLI 预设热管理路由：/admin/api/cli_presets/{discover,adopt,save,delete,test,models}。"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from admin.context import AdminContext
from admin.policies import apply_route_policy
from admin._route_helpers import exec_locked, json_object, plain_error


def build_routes(ctx: AdminContext) -> list[Route]:
    """构建 CLI 预设管理路由。"""

    async def api_cli_presets_discover(_request: Request) -> JSONResponse:
        import cli_presets

        discovered = await asyncio.to_thread(cli_presets.discover_local_clis)
        presets = dict(getattr(ctx.config, "agent_presets", {}) or {})
        return JSONResponse({"ok": True, "discovered": discovered, "presets": presets})

    async def api_cli_presets_adopt(request: Request) -> JSONResponse:
        import cli_presets

        body, error = await json_object(request, reject=plain_error)
        if error is not None:
            return error
        cli_ids = body.get("cli_ids")
        if not isinstance(cli_ids, list):
            return plain_error("cli_ids 必须为数组")
        try:
            presets, adopted = await asyncio.to_thread(
                cli_presets.adopt_discovered_clis, cli_ids,
                ctx.resolve_local_config_path(), ctx.collect_all_channel_configs(),
            )
        except ValueError as exc:
            return plain_error(str(exc))
        return JSONResponse({"ok": True, "adopted": adopted, "presets": presets})

    def _norm_exe_path(path_str: str) -> str:
        try:
            return os.path.normcase(os.path.realpath(path_str))
        except OSError:
            return os.path.normcase(os.path.abspath(path_str))

    def _is_controlled_known_exe(name: str, exe: str, cli_presets_mod) -> bool:
        """校验内置预设的 exe 为纯白名单命令名，或严格等于本机探测到的受控路径。"""
        spec = cli_presets_mod.KNOWN_CLI_SPECS.get(name)
        if not isinstance(spec, dict):
            return False
        raw = str(exe or "").strip()
        if not raw:
            return False
        candidates = [str(c).strip() for c in (spec.get("candidates") or ()) if str(c).strip()]
        if not candidates:
            return False
        cand_lower = {c.lower() for c in candidates}
        has_sep = ("/" in raw) or ("\\" in raw) or (":" in raw) or bool(os.path.splitdrive(raw)[0])
        if not has_sep:
            return raw.lower() in cand_lower
        norm_raw = _norm_exe_path(raw)
        allowed_paths: set[str] = set()
        for item in cli_presets_mod.discover_local_clis():
            if isinstance(item, dict) and item.get("cli_id") == name and item.get("found") and item.get("exe"):
                allowed_paths.add(_norm_exe_path(str(item["exe"])))
        for cand in candidates:
            resolved = shutil.which(cand)
            if resolved:
                allowed_paths.add(_norm_exe_path(resolved))
        return norm_raw in allowed_paths

    def _is_known_safe_preset(name: str, preset_cfg: dict[str, Any], cli_presets_mod) -> bool:
        """内置 KNOWN_CLI_SPECS 且 exe 为受控已知路径、未注入自定义 models_cmd 时，允许在未开启 exec_armed 时探测。"""
        spec = cli_presets_mod.KNOWN_CLI_SPECS.get(name)
        if not isinstance(spec, dict):
            return False
        if not _is_controlled_known_exe(name, str(preset_cfg.get("exe") or ""), cli_presets_mod):
            return False
        if "models_cmd" in preset_cfg and preset_cfg.get("models_cmd") is not None:
            if preset_cfg.get("models_cmd") != spec.get("models_cmd"):
                return False
        return True

    def _read_existing_preset(name: str, target_cfg) -> dict[str, Any] | None:
        """读取内存或磁盘中已存在的同名预设，用于判断本次保存是否引入新的自定义 exe/models_cmd。"""
        in_mem = (getattr(target_cfg, "agent_presets", {}) or {}).get(name)
        if isinstance(in_mem, dict):
            return in_mem
        fallback = (getattr(ctx.config, "agent_presets", {}) or {}).get(name)
        if isinstance(fallback, dict):
            return fallback
        cfg_path = ctx.resolve_local_config_path()
        try:
            if cfg_path.is_file():
                raw = json.loads(cfg_path.read_text(encoding="utf-8"))
                disk_presets = raw.get("agent_presets") if isinstance(raw, dict) else None
                if isinstance(disk_presets, dict) and isinstance(disk_presets.get(name), dict):
                    return disk_presets[name]
        except (OSError, ValueError):
            return None
        return None

    async def _change_preset(request, *, delete):
        import cli_presets

        body, error = await json_object(request, reject=plain_error)
        if error is not None:
            return error
        _ch_label, target_cfg, _jm, _suf, ch_err = ctx.resolve_html_channel(
            request, str(body.get("channel") or "")
        )
        if ch_err is not None:
            return plain_error("无效通道")
        try:
            name = cli_presets.validate_preset_name(body.get("name"))
            config = None if delete else cli_presets.validate_preset_config(body)
            if not delete and config is not None and not target_cfg.is_exec_armed():
                previous = _read_existing_preset(name, target_cfg)
                spec = cli_presets.KNOWN_CLI_SPECS.get(name)
                exe_changed = not isinstance(previous, dict) or str(previous.get("exe") or "").strip() != config["exe"]
                exe_is_known = _is_controlled_known_exe(name, config["exe"], cli_presets) if exe_changed else True
                mcmd_submitted = "models_cmd" in body and body.get("models_cmd") is not None
                mcmd_changed = mcmd_submitted and (
                    not isinstance(previous, dict) or config.get("models_cmd") != previous.get("models_cmd")
                )
                mcmd_is_known = isinstance(spec, dict) and config.get("models_cmd") == spec.get("models_cmd")
                if (exe_changed and not exe_is_known) or (mcmd_changed and not mcmd_is_known):
                    return exec_locked()

            def mutate(current):
                updated = dict(current)
                if delete:
                    updated.pop(name, None)
                    return updated
                merged = dict(config)
                previous = current.get(name)
                if isinstance(previous, dict):
                    for key in cli_presets.PRESERVED_OPTIONAL_PRESET_KEYS:
                        if key not in body and key in previous:
                            merged[key] = previous[key]
                updated[name] = merged
                return updated

            presets = await asyncio.to_thread(
                cli_presets.patch_agent_presets_and_reload, ctx.resolve_local_config_path(),
                mutate, ctx.collect_all_channel_configs(),
            )
            cli_presets.invalidate_model_probe_cache(name)
        except ValueError as exc:
            return plain_error(str(exc))
        field = "deleted" if delete else "name"
        return JSONResponse({"ok": True, field: name, "presets": presets})

    async def api_cli_presets_save(request: Request) -> JSONResponse:
        return await _change_preset(request, delete=False)

    async def api_cli_presets_delete(request: Request) -> JSONResponse:
        return await _change_preset(request, delete=True)

    async def api_cli_presets_test(request: Request) -> JSONResponse:
        import cli_presets

        body, error = await json_object(request, reject=plain_error)
        if error is not None:
            return error
        _ch_label, target_cfg, _jm, _suf, ch_err = ctx.resolve_html_channel(
            request, str(body.get("channel") or "")
        )
        if ch_err is not None:
            return plain_error("无效通道")
        name_raw = body.get("name")
        if name_raw:
            try:
                clean_name = cli_presets.validate_preset_name(name_raw)
            except ValueError as exc:
                return plain_error(str(exc))
            preset_cfg = (getattr(target_cfg, "agent_presets", {}) or {}).get(clean_name)
            if not isinstance(preset_cfg, dict):
                preset_cfg = (getattr(ctx.config, "agent_presets", {}) or {}).get(clean_name)
            if not isinstance(preset_cfg, dict) or not preset_cfg.get("exe"):
                return plain_error(f"未找到预设：{clean_name}", 404)
            if not target_cfg.is_exec_armed() and not _is_known_safe_preset(clean_name, preset_cfg, cli_presets):
                return exec_locked()
            exe = str(preset_cfg.get("exe") or "")
            raw_args = preset_cfg.get("args")
        elif body.get("exe"):
            if not target_cfg.is_exec_armed():
                return exec_locked()
            exe = str(body.get("exe") or "").strip()
            raw_args = body.get("args")
        else:
            return plain_error("请提供 name 或 exe")
        probe_args = [str(a) for a in raw_args] if isinstance(raw_args, list) else None

        res = await asyncio.to_thread(cli_presets.test_cli_connectivity, exe, args=probe_args)
        return JSONResponse(res)

    async def api_cli_presets_models(request: Request) -> JSONResponse:
        _ch_label, target_cfg, _jm, _suf, ch_err = ctx.resolve_html_channel(request)
        if ch_err is not None:
            return plain_error("无效通道")
        import cli_presets

        name_raw = (request.query_params.get("name") or "").strip()
        if not name_raw:
            return plain_error("缺少 preset name 参数")
        try:
            clean_name = cli_presets.validate_preset_name(name_raw)
        except ValueError as exc:
            return plain_error(str(exc))
        preset_cfg = (getattr(target_cfg, "agent_presets", {}) or {}).get(clean_name)
        if not isinstance(preset_cfg, dict):
            return plain_error(f"未找到预设：{clean_name}", 404)
        if not target_cfg.is_exec_armed() and not _is_known_safe_preset(clean_name, preset_cfg, cli_presets):
            return exec_locked()
        force = (request.query_params.get("refresh") or "").strip().lower() in ("1", "true", "yes")
        res = await asyncio.to_thread(
            cli_presets.probe_preset_models, clean_name, preset_cfg, force_refresh=force,
        )
        return JSONResponse(res)

    return [
        apply_route_policy("/admin/api/cli_presets/discover", api_cli_presets_discover, methods=["GET"], ctx=ctx),
        apply_route_policy("/admin/api/cli_presets/adopt", api_cli_presets_adopt, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/cli_presets/save", api_cli_presets_save, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/cli_presets/delete", api_cli_presets_delete, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/cli_presets/test", api_cli_presets_test, methods=["POST"], ctx=ctx),
        apply_route_policy("/admin/api/cli_presets/models", api_cli_presets_models, methods=["GET"], ctx=ctx),
    ]
