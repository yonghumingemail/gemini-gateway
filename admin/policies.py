"""声明式管理台路由安全策略表与 Fail-Closed 外层守卫包装器。"""
from __future__ import annotations

from functools import wraps
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping, NamedTuple

from starlette.requests import Request
from starlette.routing import Route

from admin.security import guard_admin, json_error, verify_cockpit_api


class AdminRoutePolicy(NamedTuple):
    """声明式管理台路由安全策略（Fail-Closed）。"""

    auth: str  # "public" | "admin_html" | "cockpit_api"
    require_origin: bool
    category: str  # "public" | "read_only" | "state_control" | "write_disk" | "exec_gated" | "lifecycle"
    allow_extension: bool = True
    bootstrap: bool = False  # 本机一次性票交接，不依赖已有的登录会话


# 全量 /admin 路由的声明式安全策略注册表：任何新增未登记路由会在启动期与测试期直接 Fail-Closed 报错
ADMIN_ROUTE_POLICIES: Mapping[tuple[str, str], AdminRoutePolicy] = MappingProxyType(
    {
        ("GET", "/bootstrap"): AdminRoutePolicy("admin_html", False, "read_only", allow_extension=False, bootstrap=True),
        ("POST", "/bootstrap"): AdminRoutePolicy("cockpit_api", True, "state_control", allow_extension=False, bootstrap=True),
        ("GET", "/favicon.ico"): AdminRoutePolicy("public", False, "public"),
        ("GET", "/admin"): AdminRoutePolicy("admin_html", False, "read_only"),
        ("GET", "/admin/v2"): AdminRoutePolicy("admin_html", False, "read_only"),
        ("GET", "/admin/static/{filepath:path}"): AdminRoutePolicy("admin_html", False, "read_only"),
        ("POST", "/admin/add_project"): AdminRoutePolicy("admin_html", True, "write_disk"),
        ("POST", "/admin/pick_folder"): AdminRoutePolicy("admin_html", True, "state_control"),
        ("POST", "/admin/add_verify"): AdminRoutePolicy("admin_html", True, "write_disk"),
        ("POST", "/admin/remove_verify"): AdminRoutePolicy("admin_html", True, "write_disk"),
        ("POST", "/admin/restore_batch"): AdminRoutePolicy("admin_html", True, "write_disk"),
        ("GET", "/admin/live_state"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("GET", "/admin/events"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("POST", "/admin/api/action"): AdminRoutePolicy("cockpit_api", True, "exec_gated"),
        ("POST", "/admin/api/shutdown"): AdminRoutePolicy("cockpit_api", True, "lifecycle", allow_extension=False),
        ("GET", "/admin/api/oauth/clients"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("POST", "/admin/api/oauth/revoke"): AdminRoutePolicy("cockpit_api", True, "state_control"),
        ("GET", "/admin/api/web_fs_access"): AdminRoutePolicy("cockpit_api", False, "read_only", allow_extension=False),
        ("POST", "/admin/api/web_fs_access/migrate"): AdminRoutePolicy("cockpit_api", True, "state_control", allow_extension=False),
        ("GET", "/admin/api/oauth/diagnostics"): AdminRoutePolicy("cockpit_api", False, "read_only", allow_extension=False),
        ("POST", "/admin/api/oauth/revoke-grant"): AdminRoutePolicy("cockpit_api", True, "state_control", allow_extension=False),
        ("GET", "/admin/api/workflows/check"): AdminRoutePolicy("cockpit_api", False, "read_only", allow_extension=False),
        ("GET", "/admin/api/workflows"): AdminRoutePolicy("cockpit_api", False, "read_only", allow_extension=False),
        ("POST", "/admin/api/workflows/open"): AdminRoutePolicy("cockpit_api", True, "write_disk", allow_extension=False),
        ("POST", "/admin/api/workflows/delete"): AdminRoutePolicy("cockpit_api", True, "write_disk", allow_extension=False),
        ("GET", "/admin/api/exec-audit"): AdminRoutePolicy("cockpit_api", False, "read_only", allow_extension=False),
        ("GET", "/admin/api/wave-board"): AdminRoutePolicy("cockpit_api", False, "read_only", allow_extension=False),
        ("GET", "/admin/api/monitor/processes"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("GET", "/admin/api/logs"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("GET", "/admin/api/tasks/presets"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("GET", "/admin/api/tasks/{task_id:str}/log"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("GET", "/admin/api/tasks/{task_id:str}/workflow"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("POST", "/admin/api/tasks/{task_id:str}/cancel"): AdminRoutePolicy("cockpit_api", True, "state_control"),
        ("POST", "/admin/api/tasks/{task_id:str}/review"): AdminRoutePolicy("cockpit_api", True, "state_control"),
        ("GET", "/admin/api/tasks/{task_id:str}"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("GET", "/admin/api/tasks"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("POST", "/admin/api/tasks"): AdminRoutePolicy("cockpit_api", True, "exec_gated"),
        ("GET", "/admin/api/cli_presets/discover"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("POST", "/admin/api/cli_presets/adopt"): AdminRoutePolicy("cockpit_api", True, "write_disk"),
        ("POST", "/admin/api/cli_presets/save"): AdminRoutePolicy("cockpit_api", True, "write_disk"),
        ("POST", "/admin/api/cli_presets/delete"): AdminRoutePolicy("cockpit_api", True, "write_disk"),
        # 已保存的命名预设仅做连通性探测，免执行开关检查。自定义 exe 仍须对应通道已解锁。
        ("POST", "/admin/api/cli_presets/test"): AdminRoutePolicy("cockpit_api", True, "exec_gated"),
        ("GET", "/admin/api/cli_presets/models"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        # Phase 2 B1~B4 v2 管理台 API
        ("GET", "/admin/api/tasks/{task_id:str}/diff"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("GET", "/admin/api/monitor/processes/{job_id:str}/tail"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("GET", "/admin/api/verify_profiles"): AdminRoutePolicy("cockpit_api", False, "read_only"),
        ("POST", "/admin/api/verify_profiles"): AdminRoutePolicy("cockpit_api", True, "write_disk"),
        ("DELETE", "/admin/api/verify_profiles/{name:str}"): AdminRoutePolicy("cockpit_api", True, "write_disk"),
        ("POST", "/admin/api/verify_profiles/{name:str}/run"): AdminRoutePolicy("cockpit_api", True, "exec_gated"),
        ("POST", "/admin/api/backups/undo-last/preview"): AdminRoutePolicy("cockpit_api", True, "read_only"),
        ("POST", "/admin/api/backups/{id:str}/preview"): AdminRoutePolicy("cockpit_api", True, "read_only"),
        ("POST", "/admin/api/oauth/revoke-all/preview"): AdminRoutePolicy("cockpit_api", True, "read_only"),
    }
)

VALID_ADMIN_ROUTE_AUTHS: tuple[str, ...] = ("public", "admin_html", "cockpit_api")


def validate_admin_route_methods(path: str, methods: list[str]) -> str:
    """强制每条 /admin Route 仅声明单一 HTTP 方法，避免多方法路由策略错配。"""
    if len(methods) != 1:
        raise RuntimeError(f"Admin route must declare exactly one HTTP method: {path} -> {methods}")
    return methods[0].upper()


def resolve_admin_route_policy(
    method: str,
    path: str,
    policies: Mapping[tuple[str, str], AdminRoutePolicy] = ADMIN_ROUTE_POLICIES,
) -> AdminRoutePolicy:
    """按 (METHOD, path) 查找声明式安全策略，未登记或非法 auth 均 Fail-Closed 抛错。"""
    key = (method.upper(), path)
    policy = policies.get(key)
    if policy is None:
        raise RuntimeError(f"Unclassified admin route: {key[0]} {key[1]}")
    if policy.auth not in VALID_ADMIN_ROUTE_AUTHS:
        raise RuntimeError(f"Invalid admin route auth policy: {key[0]} {key[1]} -> {policy.auth}")
    return policy


def validate_admin_route_policies(
    routes: Iterable[Route],
    policies: Mapping[tuple[str, str], AdminRoutePolicy] = ADMIN_ROUTE_POLICIES,
) -> None:
    """双向校验已注册路由与声明式策略表 100% 对齐（禁止未登记路由与僵尸策略）。"""
    registered: set[tuple[str, str]] = set()
    for route in routes:
        for method in route.methods or ():
            if method == "HEAD":
                continue
            registered.add((method.upper(), route.path))
    expected = set(policies.keys())
    missing = sorted(registered - expected)
    if missing:
        raise RuntimeError(f"Unclassified admin routes: {missing}")
    stale = sorted(expected - registered)
    if stale:
        raise RuntimeError(f"Stale admin route policies: {stale}")


def apply_route_policy(
    path: str,
    endpoint: Callable[..., Any],
    *,
    methods: list[str],
    ctx: Any,
) -> Route:
    """按声明式策略表包装路由处理函数并返回 Starlette Route。"""
    single_method = validate_admin_route_methods(path, methods)
    policy = resolve_admin_route_policy(single_method, path)
    if policy.bootstrap:
        @wraps(endpoint)
        async def _guarded_bootstrap(request: Request):
            state = getattr(request.app.state, "bootstrap", None)
            if state is None or not state.is_direct_request(request, require_origin=policy.require_origin):
                response = json_error("DIRECT_LOCAL_REQUIRED", "仅限本机直接访问。", status=403)
            elif policy.require_origin and request.headers.getlist("x-gateway-csrf") != ["1"]:
                response = json_error("CSRF_HEADER_MISSING", "缺少有效的 X-Gateway-CSRF 头。", status=403)
            else:
                response = await endpoint(request)
            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
            return response

        return Route(path, _guarded_bootstrap, methods=methods)
    if policy.auth == "cockpit_api":
        @wraps(endpoint)
        async def _guarded_cockpit(request: Request, _ep=endpoint, _req_origin=policy.require_origin):
            err = verify_cockpit_api(
                request,
                ctx.config,
                ctx.allowed_cockpit_origins,
                ctx.allowed_ext_origins if policy.allow_extension else frozenset(),
                require_origin=_req_origin,
            )
            if err is not None:
                return err
            return await _ep(request)

        return Route(path, _guarded_cockpit, methods=methods)
    if policy.auth == "admin_html":
        @wraps(endpoint)
        async def _guarded_html(request: Request, _ep=endpoint, _req_origin=policy.require_origin):
            err = guard_admin(request, ctx.config, require_same_origin=_req_origin)
            if err is not None:
                return err
            return await _ep(request)

        return Route(path, _guarded_html, methods=methods)
    return Route(path, endpoint, methods=methods)
