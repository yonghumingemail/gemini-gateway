# === FILE: oauth_provider.py ===
"""GatewayOAuthProvider —— 本地 MCP 网关的 OAuth 2.1 授权服务器 provider。

依赖 mcp==1.30.0 (1.x) 的 OAuthAuthorizationServerProvider 接口。

两处关键契约（实测自 SDK 源码，不要凭直觉改）：

1. PKCE 由 SDK 校验，不在这里校验。
   mcp/server/auth/handlers/token.py 在处理 /token 请求时，先取出 code_verifier，
   计算 SHA-256 后 base64url 无填充编码，与授权阶段存下的 code_challenge 比对，
   不一致直接返回 incorrect code_verifier。通过之后才调用本类的
   exchange_authorization_code。而该方法的签名里拿不到 code_verifier，
   在本类里再校验一遍既拿不到数据，也会把正常请求全部拒掉。

2. load 与 consume 必须分开。
   SDK 先调 load_authorization_code 做校验，再调 exchange_authorization_code 换票。
   若 load 阶段就删除记录（consume 语义），换票时必然取不到，流程永久失败。
"""
from __future__ import annotations

import asyncio
import secrets
import time
import urllib.parse
from collections.abc import Iterable
from typing import Any, Optional

from mcp.server.auth.provider import (
    OAuthAuthorizationServerProvider,
    AuthorizationParams,
    AccessToken,
    AuthorizationCode,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from config import (
    DEFAULT_ALLOWED_REDIRECT_HOSTS,
    GatewayConfig,
    normalize_redirect_hosts,
)
from v3_state import stage1

_LOOPBACK_REDIRECT_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class GatewayOAuthProvider(OAuthAuthorizationServerProvider):
    def __init__(
        self,
        config: GatewayConfig,
        store: Any,
        *,
        allowed_redirect_hosts: Iterable[str] | None = None,
    ):
        self.config = config
        self.store = store
        if allowed_redirect_hosts is not None:
            normalized = normalize_redirect_hosts(allowed_redirect_hosts)
            self.allowed_redirect_hosts: frozenset[str] = frozenset(normalized)
        else:
            cfg_hosts = normalize_redirect_hosts(
                getattr(config, "allowed_redirect_hosts", None)
            )
            self.allowed_redirect_hosts = frozenset(
                cfg_hosts or DEFAULT_ALLOWED_REDIRECT_HOSTS
            )

    def is_allowed_redirect_uri(self, raw_uri: str) -> tuple[bool, str]:
        """校验单个 redirect_uri 是否符合协议约束与主机白名单。"""
        raw_str = str(raw_uri or "")
        if "\\" in raw_str or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_str):
            return False, f"redirect_uri 包含非法反斜杠或控制字符：{raw_str!r}"
        uri_str = raw_str.strip()
        if not uri_str:
            return False, "redirect_uri 不能为空"
        try:
            parsed = urllib.parse.urlsplit(uri_str)
            _ = parsed.port
        except ValueError as exc:
            return False, f"redirect_uri 格式非法：{uri_str} ({exc})"
        if parsed.username is not None or parsed.password is not None:
            return False, f"redirect_uri 禁止包含用户信息（username/password）：{uri_str}"
        if parsed.fragment or "#" in uri_str:
            return False, f"redirect_uri 禁止包含 fragment：{uri_str}"
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().strip("[]")
        if not host:
            return False, f"redirect_uri 缺少有效主机名：{uri_str}"
        if scheme == "https":
            if host not in self.allowed_redirect_hosts:
                return (
                    False,
                    f"redirect_uri 主机 {host!r} 不在允许白名单内：{uri_str}",
                )
            return True, ""
        if scheme == "http":
            if host not in _LOOPBACK_REDIRECT_HOSTS:
                return (
                    False,
                    f"http redirect_uri 仅允许回环地址（localhost / 127.0.0.1 / [::1]）：{uri_str}",
                )
            if host not in self.allowed_redirect_hosts:
                return (
                    False,
                    f"redirect_uri 回环主机 {host!r} 不在允许白名单内：{uri_str}",
                )
            return True, ""
        return (
            False,
            f"不支持的 redirect_uri 协议（仅允许 https 或回环 http）：{uri_str}",
        )

    # ------------------------------------------------------------------
    # authorize
    # ------------------------------------------------------------------
    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        # redirect_uri 必须与客户端注册的某一项逐字符相等。
        # 禁止归一化（不 strip 末尾斜杠、不小写 host、不用 startswith 前缀匹配）：
        # 精确匹配是防"开放重定向"的核心防线。一旦放宽，攻击者可以注册一个合法
        # redirect_uri，再在授权请求里传一个多一段路径或多一个子域名的变体，
        # 把携带 code 的跳转劫持到自己的主机。RFC 6749 / RFC 8252 均要求 exact match。
        # params.redirect_uri 与 client.redirect_uris 的元素都是 pydantic 的 AnyUrl，
        # 拿 AnyUrl 去和 list[str] 做 in 判断永远为 False（类型不同不相等），
        # 必须两边都转成字符串再比。注意 AnyUrl 本身会做规范化（host 小写、
        # 无路径时补根斜杠），所以这里是"规范化之后逐字符相等"——
        # 这是 SDK 的类型决定的，不是我们放宽了匹配策略。
        registered = [str(u) for u in (client.redirect_uris or [])]
        requested = str(params.redirect_uri)
        if requested not in registered:
            raise AuthorizeError(
                error="invalid_request",
                error_description=(
                    f"redirect_uri 不匹配：{requested!r} 未在客户端注册列表中"
                    f"逐字符命中，拒绝授权（禁止做归一化匹配）"
                ),
            )

        scopes = list(params.scopes) if params.scopes else []
        if not scopes:
            default_scope = (getattr(client, "scope", None) or "").strip()
            scopes = default_scope.split() if default_scope else ["gateway"]

        code = secrets.token_urlsafe(24)
        auth_code = AuthorizationCode(
            code=code,
            scopes=scopes,
            expires_at=int(time.time()) + self.config.auth_code_ttl_s,
            client_id=client.client_id,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=True,
            resource=getattr(params, "resource", None),
            subject=client.client_id,
        )
        await asyncio.to_thread(self.store.save_auth_code, auth_code)

        return construct_redirect_uri(
            str(params.redirect_uri),
            code=code,
            state=params.state or None,
        )

    # ------------------------------------------------------------------
    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> Optional[AuthorizationCode]:
        # 只读：SDK 校验 PKCE 时要用这条记录，此时不能删除。
        # 同时核验 client_id 归属，防止不同客户端混用授权码。
        entry = await asyncio.to_thread(self.store.peek_auth_code, authorization_code)
        if entry is None or entry.client_id != client.client_id:
            return None
        return entry

    # ------------------------------------------------------------------
    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: AuthorizationCode,
    ) -> OAuthToken:
        if authorization_code.expires_at < time.time():
            raise TokenError(
                error="invalid_grant",
                error_description="authorization_code 已过期",
            )

        resource = getattr(authorization_code, "resource", None)
        try:
            token, refresh = await asyncio.to_thread(
                self.store.exchange_authorization_code,
                authorization_code.code,
                client.client_id,
                authorization_code.scopes,
                resource,
            )
        except TokenError:
            raise
        except ValueError as exc:
            raise TokenError(
                error="invalid_grant",
                error_description=str(exc),
            ) from exc
        return OAuthToken(
            access_token=token.token,
            token_type="Bearer",
            expires_in=self.config.access_token_ttl_s,
            refresh_token=refresh.token if refresh else None,
            scope=" ".join(authorization_code.scopes) if authorization_code.scopes else None,
        )

    # ------------------------------------------------------------------
    async def load_access_token(self, token: str) -> Optional[AccessToken]:
        trace = stage1.current.get()
        if trace is None or not trace.detailed:
            return self.store.load_access_token(token)
        trace.mark("auth_lookup_begin")
        try:
            return self.store.load_access_token(token)
        finally:
            trace.mark("auth_lookup_end")

    # ------------------------------------------------------------------
    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> Optional[RefreshToken]:
        entry = await asyncio.to_thread(self.store.load_refresh, refresh_token)
        if entry is None or entry.client_id != client.client_id:
            return None
        return entry

    # ------------------------------------------------------------------
    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str] | None = None,
    ) -> OAuthToken:
        """用 refresh token 换新的 access token。

        签名里必须带 scopes：SDK 的 token 处理器是
        `exchange_refresh_token(client_info, refresh_token, scopes)`（三个位置参数）。
        少写这一个参数会让每次刷新抛 TypeError → 500，而 500 对客户端来说和
        "授权失效"没区别，只能让用户重新关联——症状看起来像是"令牌过期"，
        根因却在这里。
        """
        if refresh_token.expires_at is not None and refresh_token.expires_at < time.time():
            raise TokenError(
                error="invalid_grant",
                error_description="refresh_token 已过期",
            )

        # 客户端可以申请缩小 scope，但不能越权扩大：请求包含超出原授权范围的项时直接拒绝，
        # 绝不静默回退签发。
        granted = refresh_token.scopes or []
        if scopes:
            granted_set = set(granted)
            if not set(scopes).issubset(granted_set):
                raise TokenError(
                    error="invalid_scope",
                    error_description="请求的 scope 超出原授权范围",
                )
            granted = list(scopes)

        exchange_fn = getattr(self.store, "exchange_refresh_token", None)
        if callable(exchange_fn):
            try:
                token = await asyncio.to_thread(
                    exchange_fn,
                    refresh_token.token,
                    client.client_id,
                    scopes=granted if scopes else None,
                )
            except TokenError:
                raise
            except ValueError as exc:
                msg = str(exc)
                err_code = "invalid_scope" if "scope" in msg.lower() else "invalid_grant"
                raise TokenError(
                    error=err_code,
                    error_description=msg,
                ) from exc
            final_scopes = list(getattr(token, "scopes", None) or granted)
        else:
            token = await asyncio.to_thread(
                self.store.issue_token,
                client_id=client.client_id,
                scopes=granted,
                resource=getattr(refresh_token, "resource", None),
            )
            final_scopes = granted

        return OAuthToken(
            access_token=token.token,
            token_type="Bearer",
            expires_in=self.config.access_token_ttl_s,
            refresh_token=refresh_token.token,
            scope=" ".join(final_scopes) if final_scopes else None,
        )

    # ------------------------------------------------------------------
    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        """动态客户端注册（DCR）的落点：统一按**公开客户端**入库。

        为什么强制剥掉 client_secret（这里踩过两次坑）：
        SDK 的注册处理器只要 `token_endpoint_auth_method != "none"` 就会签发一个
        32 字节密钥；而客户端侧（Google 的 MCP 连接器、以及多数 MCP 客户端）
        拿到后并不保存，换票时不会带上。SDK 的校验分支是
        `if client.client_secret: 必须提供且未过期`（client_auth.py:102），
        于是必然 401，用户看到的是「无法关联账号」，看不出是密钥的问题。

        其次，密钥还带过期时间：昨天那批客户端就是 24 小时后集体失效
        （"Client secret has expired"）。公开客户端 + PKCE 从根上绕开这两条路径：
        授权码仍然只有登录过的人能拿到，且绑定了 code_verifier，安全性不依赖密钥。

        改的是入库前的对象，响应里也不会再返回密钥，与存储保持一致。
        """
        # RFC 8252 + 主机白名单校验：仅放行白名单内的 https:// 或回环 http://（localhost / 127.0.0.1 / [::1]）
        uris = list(client_info.redirect_uris or [])
        if not uris:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="redirect_uris 不能为空",
            )
        for uri in uris:
            ok, reason = self.is_allowed_redirect_uri(str(uri))
            if not ok:
                raise RegistrationError(
                    error="invalid_redirect_uri",
                    error_description=reason,
                )
        client_info.client_secret = None
        client_info.client_secret_expires_at = None
        client_info.token_endpoint_auth_method = "none"
        try:
            await asyncio.to_thread(self.store.save_client, client_info)
        except RegistrationError:
            raise
        except ValueError as exc:
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description=str(exc),
            ) from exc

    # ------------------------------------------------------------------
    async def get_client(self, client_id: str) -> Optional[OAuthClientInformationFull]:
        return await asyncio.to_thread(self.store.get_client, client_id)

    # ------------------------------------------------------------------
    async def revoke_token(self, token) -> None:
        # 直接透传 token 对象给 store.revoke_token，保留 client_id 以便本地 fail-closed 立即驱逐。
        # store 内部通过 getattr(token, "token", token) 同时兼容令牌对象与纯字符串。
        await asyncio.to_thread(self.store.revoke_token, token)
