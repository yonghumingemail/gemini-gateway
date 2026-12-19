"""管理台路由总装工厂：通过 AdminContext 注入各领域路由模块并执行策略双向校验。"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from starlette.routing import Route

from admin import (
    routes_actions,
    routes_auth,
    routes_cli_presets,
    routes_live,
    routes_monitor,
    routes_oauth,
    routes_pages,
    routes_projects,
    routes_tasks,
    routes_verify,
)
from admin.context import AdminContext
from admin.event_bus import StateEventBus
from admin.policies import validate_admin_route_policies
from admin.routes_web_fs import build_routes as build_project_access_routes
from config import GatewayConfig


def _bootstrap_dot_events(ctx: AdminContext) -> None:
    """A 注册 Dot 工具，B 提供事件订阅；两者共享 A 的运行时。"""
    runtime = ctx.v3_runtime
    peer = (ctx.extra_channels or {}).get("chatgpt")
    if not runtime or runtime.get("channel_id") != "gemini" or not peer:
        return
    if peer.get("review_mcp") is not None:
        from admin.mcp_events import bind_review_events

        bind_review_events(ctx, peer)
    # 重复初始化不能替换等待宿主接通 A 的 binder。
    if peer.get("config") is None or runtime.get("dot_access") is not None or "_bind_dot_access" in peer:
        return

    def bind_dot_access(dot_mcp, oauth_repo_a):
        if dot_mcp is None or oauth_repo_a is None:
            return None
        if runtime.get("dot_access") is None:
            from admin.dot_access import DotAccess

            runtime["dot_access"] = DotAccess(
                ctx, peer=peer, dot_mcp=dot_mcp, oauth_repo_a=oauth_repo_a,
            )
        return runtime["dot_access"]

    # 直接构造管理台可预注入 A；真实宿主待 A 的 MCP 和 OAuthRepo 就绪后绑定。
    if peer.get("dot_mcp") is not None and peer.get("dot_oauth_repo") is not None:
        bind_dot_access(peer["dot_mcp"], peer["dot_oauth_repo"])
    else:
        peer["_bind_dot_access"] = bind_dot_access


def build_admin_routes(
    config: GatewayConfig,
    projects_path: Path,
    job_manager: Any = None,
    loop_lag_probe: Any = None,
    extra_channels: dict[str, dict[str, Any]] | None = None,
    on_local_write: Callable[..., None] | None = None,
    event_bus: StateEventBus | None = None,
    agent_dispatcher: Any = None,
    v3_runtime: dict[str, Any] | None = None,
) -> list[Route]:
    """构建管理台全量路由并强制执行声明式安全策略 1:1 双向校验。"""
    ctx = AdminContext.create(
        config,
        projects_path,
        job_manager=job_manager,
        loop_lag_probe=loop_lag_probe,
        extra_channels=extra_channels,
        on_local_write=on_local_write,
        event_bus=event_bus,
        agent_dispatcher=agent_dispatcher,
        v3_runtime=v3_runtime,
    )
    routes: list[Route] = [
        *routes_pages.build_routes(ctx),
        *routes_auth.build_routes(ctx),
        *routes_projects.build_routes(ctx),
        *routes_verify.build_routes(ctx),
        *routes_live.build_routes(ctx),
        *routes_actions.build_routes(ctx),
        *routes_oauth.build_routes(ctx),
        *build_project_access_routes(ctx),
        *routes_monitor.build_routes(ctx),
        *routes_tasks.build_routes(ctx),
        *routes_cli_presets.build_routes(ctx),
    ]
    validate_admin_route_policies(routes)
    _bootstrap_dot_events(ctx)
    return routes


make_admin_routes = build_admin_routes
