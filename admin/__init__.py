"""gemini-gateway 模块化管理台包（向后兼容原单体 admin.py 的全部公开与测试导出符号）。"""
from __future__ import annotations

import asyncio
import os

from admin.channel import (
    collect_all_channel_configs,
    resolve_extra_channel,
    resolve_html_channel,
)
from admin.context import (
    AdminContext,
    _SSE_HEARTBEAT_SECONDS,
    _enrich_jobs_with_agent_tasks,
    _normalize_job_category,
    _read_lightweight_task_title,
)
from admin.event_bus import (
    SSE_STANDARD_TOPICS,
    StateEventBus,
    _EVENT_BUS_CLOSE_SENTINEL,
    _EVENT_BUS_QUEUE_MAXSIZE,
    _EventSubscriber,
)
from admin.policies import (
    ADMIN_ROUTE_POLICIES,
    AdminRoutePolicy,
    VALID_ADMIN_ROUTE_AUTHS,
    apply_route_policy,
    resolve_admin_route_policy,
    validate_admin_route_methods,
    validate_admin_route_policies,
)
from admin.projects_store import (
    _PROJECTS_UPDATE_HOOKS,
    _copy_projects_data,
    _freeze_projects_snapshot,
    _normalize_for_compare,
    _normalize_projects_data,
    _projects_cache_key,
    _read_projects_unlocked,
    _refresh_projects_cache_unlocked,
    _write_projects_unlocked,
    default_project_name,
    get_projects_snapshot_if_fresh,
    get_projects_update_hook,
    invalid_name_reason,
    load_projects,
    load_projects_snapshot,
    projects_file_lock,
    save_projects,
    update_projects,
    validate_project_root_path,
)
from admin.router import build_admin_routes, make_admin_routes
from admin.security import (
    ADMIN_HTML_HEADERS,
    _admin_html,
    admin_html,
    guard_admin,
    is_authorized,
    is_loopback,
    is_loopback_host,
    is_same_origin,
    json_error,
    verify_cockpit_api,
)
from admin.static_assets import (
    ADMIN_STATIC_DIR,
    ADMIN_STATIC_MIME_BY_EXT,
    etag_matches,
    load_admin_static_asset,
    validate_static_filepath,
)
from config import save_allow_write, save_writable_projects, session_token
from folder_picker import pick_folder
from fs_tools import list_backups
from gw_logging import query_global_logs

__all__ = [
    "ADMIN_HTML_HEADERS",
    "ADMIN_ROUTE_POLICIES",
    "ADMIN_STATIC_DIR",
    "ADMIN_STATIC_MIME_BY_EXT",
    "AdminContext",
    "AdminRoutePolicy",
    "SSE_STANDARD_TOPICS",
    "StateEventBus",
    "VALID_ADMIN_ROUTE_AUTHS",
    "admin_html",
    "apply_route_policy",
    "asyncio",
    "build_admin_routes",
    "collect_all_channel_configs",
    "default_project_name",
    "etag_matches",
    "get_projects_snapshot_if_fresh",
    "get_projects_update_hook",
    "guard_admin",
    "invalid_name_reason",
    "is_authorized",
    "is_loopback",
    "is_loopback_host",
    "is_same_origin",
    "json_error",
    "list_backups",
    "load_admin_static_asset",
    "load_projects",
    "load_projects_snapshot",
    "make_admin_routes",
    "os",
    "projects_file_lock",
    "resolve_admin_route_policy",
    "resolve_extra_channel",
    "resolve_html_channel",
    "save_allow_write",
    "save_projects",
    "save_writable_projects",
    "session_token",
    "update_projects",
    "validate_admin_route_methods",
    "validate_admin_route_policies",
    "validate_project_root_path",
    "validate_static_filepath",
    "verify_cockpit_api",
]
