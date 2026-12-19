"""单/双通道配置归一化与导航辅助（gemini / chatgpt / all）。"""
from __future__ import annotations

import html
from typing import Any

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

from admin.security import admin_html
from config import GatewayConfig


def resolve_extra_channel(
    extra_channels: dict[str, dict[str, Any]] | None,
    raw: str,
) -> tuple[str, dict[str, Any] | None]:
    """统一扩展通道别名解析（如 b -> chatgpt），确保 HTML 与 JSON API 口径一致。"""
    extras = extra_channels or {}
    canonical = raw
    ch_entry = extras.get(canonical)
    if (not isinstance(ch_entry, dict) or ch_entry.get("config") is None) and raw == "b":
        canonical = "chatgpt"
        ch_entry = extras.get(canonical)
    if isinstance(ch_entry, dict) and ch_entry.get("config") is not None:
        return canonical, ch_entry
    return raw, None


def resolve_html_channel(
    request: Request,
    config: GatewayConfig,
    job_manager: Any,
    extra_channels: dict[str, dict[str, Any]] | None,
    form_channel: str = "",
) -> tuple[str, GatewayConfig, Any, str, HTMLResponse | JSONResponse | None]:
    """解析 HTML 页面与表单 POST 目标通道，杜绝未知通道静默落回主通道 A。"""
    raw = (form_channel or request.query_params.get("channel") or "").strip().lower()
    if not raw or raw in ("a", "gemini"):
        return "", config, job_manager, "", None
    canonical, ch_entry = resolve_extra_channel(extra_channels, raw)
    if ch_entry is not None:
        return (
            canonical,
            ch_entry["config"],
            ch_entry.get("job_manager"),
            f"?channel={canonical}",
            None,
        )
    if request.headers.get("x-requested-with") == "fetch":
        return (
            "",
            config,
            job_manager,
            "",
            JSONResponse({"ok": False, "error": f"未知通道：{raw}"}, status_code=400),
        )
    return (
        "",
        config,
        job_manager,
        "",
        admin_html(
            f"<h3>未知通道</h3><p>未知通道：{html.escape(raw)}</p>",
            status_code=400,
        ),
    )


def collect_all_channel_configs(
    config: GatewayConfig,
    extra_channels: dict[str, dict[str, Any]] | None,
) -> list[tuple[str, GatewayConfig]]:
    """收集主通道与全部已启用扩展通道的配置列表。"""
    out: list[tuple[str, GatewayConfig]] = [("gemini", config)]
    for ch_name, ch_info in (extra_channels or {}).items():
        if isinstance(ch_info, dict) and ch_info.get("config") is not None:
            out.append((ch_name, ch_info["config"]))
    return out
