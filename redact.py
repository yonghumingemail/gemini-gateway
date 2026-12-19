# === FILE: redact.py ===
"""统一凭据脱敏器：用于 workspace_snapshot、job_output 与 exec_audit.log。"""
from __future__ import annotations

import re

try:
    import gw_core as _gw_core  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - 原生扩展缺失时自动回退纯 Python 实现
    _gw_core = None

_BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}")
# 锚定 Authorization: Basic，避免误伤普通文本中的 "Basic configuration"
_BASIC_AUTH_RE = re.compile(r"(?i)(Authorization\s*:\s*Basic\s+)[A-Za-z0-9+/=]{8,}")
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{10,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|ya29\.[A-Za-z0-9._-]{10,}|tskey-[A-Za-z0-9_-]{8,}|"
    r"hf_[A-Za-z0-9]{10,}|npm_[A-Za-z0-9]{10,}|pypi-[A-Za-z0-9_-]{10,}|(?:sk|rk)_live_[A-Za-z0-9]{10,})(?![A-Za-z0-9_])"
)
_GW_COOKIE_NAMES = ("gw_auth", "gw_gpt_auth", "gw_admin_session")
_GW_COOKIE_EQ_PREFIXES = tuple(f"{name}=" for name in _GW_COOKIE_NAMES)
# 覆盖 OAuth 双通道 Cookie 与回环管理台独立会话 Cookie（admin/bootstrap.py: BootstrapState.COOKIE）
_GW_AUTH_COOKIE_RE = re.compile(
    r"(?i)((?<![A-Za-z0-9_])(?:gw_(?:gpt_)?auth|gw_admin_session)\s*=\s*)([^\s;,'\"]{4,})"
)
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_])")
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|"
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
_URL_CREDS_RE = re.compile(r"(://)([^/@:\s]{0,64}):([^/@\s]{1,128})(@)")
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:code|code_verifier|token|password)=)(?:\[REDACTED(?:_PRIVATE_KEY)?\]|[^&#\s'\",;}\]]{4,})"
)
_HEADER_SECRET_RE = re.compile(
    r"(?im)^([ \t]*(?:(?:Proxy-)?Authorization|Set-Cookie|Cookie)[ \t]*:[ \t]*)([^\r\n]+)"
)

_ENV_HEAD = r"(?im)^([ \t]*(?:export[ \t]+)?[A-Z0-9_]*?(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)\s*=\s*)"
_ENV_SECRET_DQ_RE = re.compile(_ENV_HEAD + r'"([^"\r\n]{4,})"')
_ENV_SECRET_SQ_RE = re.compile(_ENV_HEAD + r"'([^'\r\n]{4,})'")
_ENV_SECRET_UQ_RE = re.compile(_ENV_HEAD + r"([^\r\n'\"]{4,})")

_AUTH_SCHEME_RE = re.compile(
    r"(?i)((?<![A-Za-z0-9_])(?:proxy-)?authorization\s*[:=]\s*(?:token|apikey|api-key|digest|aws4-hmac-sha256)\s+)"
    r"(?:\[REDACTED(?:_PRIVATE_KEY)?\]|[^\r\n'\",;}\]]{4,})"
)

_INLINE_HEAD_QUOTED = (
    r"(?i)(['\"]?(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,64}(?:API[-_]?KEY|ACCESS[-_]?TOKEN|REFRESH[-_]?TOKEN|AUTH[-_]?TOKEN|"
    r"SECRET[-_]?KEY|CLIENT[-_]?SECRET|PRIVATE[-_]?KEY|AWS_SECRET_ACCESS_KEY|LOGIN_PASSWORD|"
    r"PASSWORD|CREDENTIALS?|PROXY-AUTHORIZATION|AUTHORIZATION|SET-COOKIE|COOKIE)(?![A-Za-z0-9_])['\"]?\s*[:=]\s*)"
)
_INLINE_HEAD_UNQUOTED = (
    r"(?i)(['\"]?(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,64}(?:API[-_]?KEY|ACCESS[-_]?TOKEN|REFRESH[-_]?TOKEN|AUTH[-_]?TOKEN|"
    r"SECRET[-_]?KEY|CLIENT[-_]?SECRET|PRIVATE[-_]?KEY|AWS_SECRET_ACCESS_KEY|LOGIN_PASSWORD|"
    r"PASSWORD|CREDENTIALS?)(?![A-Za-z0-9_])['\"]?\s*[:=]\s*)"
)
_INLINE_SECRET_DQ_RE = re.compile(_INLINE_HEAD_QUOTED + r'"((?:\[REDACTED(?:_PRIVATE_KEY)?\]|[^"\r\n]{4,}))"')
_INLINE_SECRET_SQ_RE = re.compile(_INLINE_HEAD_QUOTED + r"'((?:\[REDACTED(?:_PRIVATE_KEY)?\]|[^'\r\n]{4,}))'")
_INLINE_SECRET_UQ_RE = re.compile(_INLINE_HEAD_UNQUOTED + r"((?:\[REDACTED(?:_PRIVATE_KEY)?\]|[^\s'\",;}\]]{4,}))")


_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_TOKEN_PREFIX_HINTS = (
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-",
    "AIza",
    "AKIA",
    "ASIA",
    "xox",
    "ya29.",
    "tskey-",
    "hf_",
    "npm_",
    "pypi-",
    "sk_live_",
    "rk_live_",
)
_ENV_LOWER_HINTS = ("key", "token", "secret", "password", "passwd", "credential")
_INLINE_LOWER_HINTS = (
    "api_key",
    "api-key",
    "apikey",
    "access_token",
    "access-token",
    "accesstoken",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "auth_token",
    "auth-token",
    "authtoken",
    "secret_key",
    "secret-key",
    "secretkey",
    "client_secret",
    "client-secret",
    "clientsecret",
    "private_key",
    "private-key",
    "privatekey",
    "aws_secret_access_key",
    "login_password",
    "password",
    "credential",
    "authorization",
    "cookie",
)
_SENSITIVE_OBJECT_KEYS = frozenset(
    {
        "login_password",
        "password",
        "client_secret",
        "secret",
        "access_token",
        "refresh_token",
        "token",
        "api_key",
        "private_key",
        "aws_secret_access_key",
        "x-api-key",
        "authorization",
        "cookie",
        "set-cookie",
        "gw_auth",
        "gw_gpt_auth",
        "gw_admin_session",
    }
)
_SENSITIVE_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "auth",
    "password",
    "passwd",
    "key",
    "cookie",
    "credential",
    "gw_admin_session",
)


def is_sensitive_key(key: object, *, match_substrings: bool = False) -> bool:
    """判断字典/结构化字段键名是否承载敏感语义。"""
    low_k = key.strip().lower() if isinstance(key, str) else str(key).strip().lower()
    if not low_k:
        return False
    if low_k in _SENSITIVE_OBJECT_KEYS:
        return True
    if match_substrings:
        return any(tok in low_k for tok in _SENSITIVE_KEY_SUBSTRINGS)
    return False


_EXTRA_LINE_LOOKAHEAD = 2048
_APPEND_SENTINEL = object()


def _should_preserve_auth_scheme(val: str) -> bool:
    low_val = val.strip().lower()
    return (
        low_val in ("bearer", "basic", "[redacted]", "[redacted_private_key]")
        or low_val.startswith("bearer [redacted]")
        or low_val.startswith("basic [redacted]")
        or low_val.startswith("token [redacted]")
        or low_val.startswith("apikey [redacted]")
        or low_val.startswith("api-key [redacted]")
        or low_val.startswith("digest [redacted]")
        or low_val.startswith("aws4-hmac-sha256 [redacted]")
    )


def _header_replace(m: re.Match[str]) -> str:
    prefix = m.group(1)
    val = m.group(2)
    if "cookie" in prefix.lower():
        # 其他片段可能是引号内的值或缺少等号的凭据，只保留网关键名。
        parts = val.split(";")
        names = [part.partition("=")[0].strip() if "=" in part else "" for part in parts]
        if any(name.lower() in _GW_COOKIE_NAMES for name in names):
            return prefix + "; ".join(
                f"{name}=[REDACTED]" if name.lower() in _GW_COOKIE_NAMES else "[REDACTED]"
                for name in names
            )
    elif _should_preserve_auth_scheme(val):
        return m.group(0)
    return f"{prefix}[REDACTED]"


def _inline_replace_dq(m: re.Match[str]) -> str:
    if _should_preserve_auth_scheme(m.group(2)):
        return m.group(0)
    return f'{m.group(1)}"[REDACTED]"'


def _inline_replace_sq(m: re.Match[str]) -> str:
    if _should_preserve_auth_scheme(m.group(2)):
        return m.group(0)
    return f"{m.group(1)}'[REDACTED]'"


def _inline_replace_uq(m: re.Match[str]) -> str:
    if _should_preserve_auth_scheme(m.group(2)):
        return m.group(0)
    return f"{m.group(1)}[REDACTED]"


def _redact_secrets_py(text: str, *, strict_source_mode: bool = False) -> str:
    """纯 Python 凭据脱敏回退实现；strict_source_mode=True 仅脱敏强特征凭据，避免误伤合法源码。"""
    if not text:
        return text
    out = text
    if "PRIVATE KEY-----" in out or "PRIVATE KEY BLOCK-----" in out:
        # 未闭合 PEM 快路径：最后一个 BEGIN 晚于最后一个 END（或无 END）时直接封闭至文本末尾
        last_begin = -1
        for m in _PEM_BEGIN_RE.finditer(out):
            last_begin = m.start()
        if last_begin >= 0:
            last_end = -1
            for m in _PEM_END_RE.finditer(out):
                last_end = m.start()
            if last_begin > last_end:
                out = out[:last_begin] + "[REDACTED_PRIVATE_KEY]"
        out = _PEM_PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", out)
    if ".eyJ" in out:
        out = _JWT_RE.sub("[REDACTED]", out)
    if any(p in out for p in _TOKEN_PREFIX_HINTS):
        out = _TOKEN_PREFIX_RE.sub("[REDACTED]", out)
    if "://" in out and "@" in out:
        out = _URL_CREDS_RE.sub(r"\1[REDACTED]\4", out)

    low = out.lower()
    has_eq = "=" in out
    if has_eq and ("?" in out or "&" in out) and any(k in low for k in ("code=", "code_verifier=", "token=", "password=")):
        out = _URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    if "bearer" in low:
        out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    if "basic" in low and "authorization" in low:
        out = _BASIC_AUTH_RE.sub(r"\1[REDACTED]", out)
    if "authorization" in low:
        out = _AUTH_SCHEME_RE.sub(r"\1[REDACTED]", out)
    if has_eq and any(cookie_name in low for cookie_name in _GW_COOKIE_NAMES):
        out = _GW_AUTH_COOKIE_RE.sub(r"\1[REDACTED]", out)
    if ":" in out and ("authorization" in low or "cookie" in low):
        if not strict_source_mode:
            out = _HEADER_SECRET_RE.sub(_header_replace, out)
        elif any(name in low for name in _GW_COOKIE_NAMES):
            out = _HEADER_SECRET_RE.sub(
                lambda m: _header_replace(m) if "cookie" in m[1].lower()
                and any(name in m[2].lower() for name in _GW_COOKIE_NAMES) else m[0], out,
            )
    if not strict_source_mode:
        if has_eq and any(k in low for k in _ENV_LOWER_HINTS):
            out = _ENV_SECRET_DQ_RE.sub(r'\1"[REDACTED]"', out)
            out = _ENV_SECRET_SQ_RE.sub(r"\1'[REDACTED]'", out)
            out = _ENV_SECRET_UQ_RE.sub(r"\1[REDACTED]", out)
        if (has_eq or ":" in out) and any(k in low for k in _INLINE_LOWER_HINTS):
            out = _INLINE_SECRET_DQ_RE.sub(_inline_replace_dq, out)
            out = _INLINE_SECRET_SQ_RE.sub(_inline_replace_sq, out)
            out = _INLINE_SECRET_UQ_RE.sub(_inline_replace_uq, out)
    return out


def _cut_preserving_markers(redacted: str, cap: int) -> str:
    """按字符上限截断已脱敏文本，不切穿 [REDACTED] / [REDACTED_PRIVATE_KEY] 标记。"""
    if len(redacted) <= cap:
        return redacted
    safe_cut = cap
    for marker in ("[REDACTED_PRIVATE_KEY]", "[REDACTED]"):
        search_start = max(0, safe_cut - len(marker))
        pos = redacted.find(marker, search_start, safe_cut + len(marker))
        if pos != -1 and pos < safe_cut < pos + len(marker):
            safe_cut = pos
            break
    return redacted[:safe_cut]


def slice_preserving_markers(text: str, offset: int, limit: int) -> str:
    """按 [offset, offset + limit) 切片已脱敏文本，不切穿脱敏标记且保证单调前进。"""
    if not text:
        return ""
    start = max(0, int(offset))
    cap = max(1, int(limit))
    if start >= len(text):
        return ""
    end = start + cap
    if end >= len(text):
        return text[start:]
    safe_end = end
    for marker in ("[REDACTED_PRIVATE_KEY]", "[REDACTED]"):
        search_start = max(start, safe_end - len(marker))
        pos = text.find(marker, search_start, safe_end + len(marker))
        if pos != -1 and pos < safe_end < pos + len(marker):
            # 仅当回退到标记起点后仍严格推进时收缩，避免极小 limit 导致死循环
            if pos > start:
                safe_end = pos
            break
    return text[start:safe_end]


def redact_secrets(text: str, *, strict_source_mode: bool = False) -> str:
    """遮蔽常见令牌、AWS 密钥、JWT、Slack Token、PEM/PGP 私钥、URL 内嵌账密与环境变量密钥。

    strict_source_mode=True 时仅执行强特征凭据脱敏（PEM/JWT/已知 Token 前缀/URL 账密/Authorization Header），
    跳过宽泛 ENV_*/INLINE_* 键名正则，供源码 diff 与符号展开使用，防止误改写合法代码。
    """
    if not text:
        return text
    if strict_source_mode:
        native_fn = getattr(_gw_core, "redact_source_secrets", None) if _gw_core is not None else None
        if native_fn is not None:
            try:
                res = native_fn(text)
                return text if res is None else res
            except Exception:
                pass
        return _redact_secrets_py(text, strict_source_mode=True)
    if _gw_core is not None:
        try:
            res = _gw_core.redact_secrets(text)
            return text if res is None else res
        except Exception:
            pass
    return _redact_secrets_py(text, strict_source_mode=False)


def redact_source_secrets(text: str) -> str:
    """源码强特征凭据脱敏（PEM/JWT/已知 Token 前缀/URL 账密/Authorization Header），不误伤普通变量赋值。"""
    return redact_secrets(text, strict_source_mode=True)


def redact_object(
    obj: object,
    *,
    match_sensitive_key_substrings: bool = False,
    stringify_unknown: bool = False,
) -> object:
    """迭代对 dict/list/tuple/str 结构中的字符串执行凭据脱敏（用于回传载荷、审查包与结构化日志）。

    采用显式堆栈迭代与活跃祖先集合 active_ids 环检测，无递归栈溢出、无深度硬上限；
    共享非环 DAG 引用正常完整脱敏，真正循环引用输出 [REDACTED_CYCLE]。
    当 match_sensitive_key_substrings=True 时，按键名敏感子串（token/secret/auth/password/key 等）
    直接遮蔽非空值，适用于结构化日志 extra 整体脱敏。
    """
    if isinstance(obj, str):
        return redact_secrets(obj)
    if not isinstance(obj, (dict, list, tuple)):
        if stringify_unknown and obj is not None and not isinstance(obj, (bool, int, float)):
            return redact_secrets(str(obj))
        return obj

    active_ids: set[int] = set()
    root_slot: list[object] = [None]
    # 栈帧: (kind, obj_id, iterator, buf, parent_buf, parent_key)
    stack: list[tuple[str, int, object, object, object, object]] = []

    def _push_container(val: dict | list | tuple, parent_buf: object, parent_key: object) -> None:
        oid = id(val)
        if oid in active_ids:
            if parent_key is _APPEND_SENTINEL:
                parent_buf.append("[REDACTED_CYCLE]")  # type: ignore[union-attr]
            else:
                parent_buf[parent_key] = "[REDACTED_CYCLE]"  # type: ignore[index]
            return
        active_ids.add(oid)
        if isinstance(val, dict):
            stack.append(("dict", oid, iter(val.items()), {}, parent_buf, parent_key))
        elif isinstance(val, list):
            stack.append(("list", oid, iter(val), [], parent_buf, parent_key))
        else:
            stack.append(("tuple", oid, iter(val), [], parent_buf, parent_key))

    _push_container(obj, root_slot, 0)

    while stack:
        kind, oid, it, buf, parent_buf, parent_key = stack[-1]
        if kind == "dict":
            try:
                k, v = next(it)  # type: ignore[arg-type]
            except StopIteration:
                stack.pop()
                active_ids.discard(oid)
                if parent_key is _APPEND_SENTINEL:
                    parent_buf.append(buf)  # type: ignore[union-attr]
                else:
                    parent_buf[parent_key] = buf  # type: ignore[index]
                continue
            low_k = k.strip().lower() if isinstance(k, str) else str(k).strip().lower()
            out_k = redact_secrets(str(k)) if stringify_unknown else k
            sensitive_k = is_sensitive_key(k, match_substrings=match_sensitive_key_substrings)
            if sensitive_k and (
                (v is not None and v != "") if match_sensitive_key_substrings else (isinstance(v, str) and bool(v))
            ):
                if low_k == "cookie" and isinstance(v, str) and any(
                    cookie_prefix in v.lower() for cookie_prefix in _GW_COOKIE_EQ_PREFIXES
                ):
                    hdr_match = re.match(r"^\s*(cookie\s*:\s*)(.*)$", v, flags=re.IGNORECASE)
                    hdr_prefix = hdr_match.group(1) if hdr_match else ""
                    cookie_body = hdr_match.group(2) if hdr_match else v
                    segs = [s for s in cookie_body.split(";") if s.strip()]
                    parsed_pairs: list[str] = []
                    all_valid = bool(segs)
                    for seg in segs:
                        m = re.fullmatch(r"\s*([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*=[^;]*", seg)
                        if m is None:
                            all_valid = False
                            break
                        parsed_pairs.append(f"{m.group(1)}=[REDACTED]")
                    if all_valid:
                        # 仅当每段均严格符合 name=value 时保留 Cookie 键名并全段遮蔽，否则整值脱敏
                        buf[out_k] = hdr_prefix + "; ".join(parsed_pairs)  # type: ignore[index]
                    else:
                        buf[out_k] = "[REDACTED]"  # type: ignore[index]
                else:
                    buf[out_k] = "[REDACTED]"  # type: ignore[index]
            elif isinstance(v, str):
                buf[out_k] = redact_secrets(v)  # type: ignore[index]
            elif isinstance(v, (dict, list, tuple)):
                _push_container(v, buf, out_k)
            elif stringify_unknown and v is not None and not isinstance(v, (bool, int, float)):
                buf[out_k] = redact_secrets(str(v))  # type: ignore[index]
            else:
                buf[out_k] = v  # type: ignore[index]
        else:
            try:
                v = next(it)  # type: ignore[arg-type]
            except StopIteration:
                stack.pop()
                active_ids.discard(oid)
                finished: object = (
                    buf if stringify_unknown else (tuple(buf) if kind == "tuple" else buf)  # type: ignore[arg-type]
                )
                if parent_key is _APPEND_SENTINEL:
                    parent_buf.append(finished)  # type: ignore[union-attr]
                else:
                    parent_buf[parent_key] = finished  # type: ignore[index]
                continue
            if isinstance(v, str):
                buf.append(redact_secrets(v))  # type: ignore[union-attr]
            elif isinstance(v, (dict, list, tuple)):
                _push_container(v, buf, _APPEND_SENTINEL)
            elif stringify_unknown and v is not None and not isinstance(v, (bool, int, float)):
                buf.append(redact_secrets(str(v)))  # type: ignore[union-attr]
            else:
                buf.append(v)  # type: ignore[union-attr]

    return root_slot[0]


def normalize_and_redact_capped(text: str, max_chars: int, *, margin: int = 4096) -> tuple[str, bool]:
    """按安全边界早停脱敏并截断至 max_chars，绝不切穿 PEM 私钥或 [REDACTED] 标记，返回 (脱敏文本, 是否截断)。"""
    if not text:
        return text, False
    cap = max(0, int(max_chars))
    safe_margin = max(0, int(margin))
    if _gw_core is not None:
        try:
            return _gw_core.normalize_and_redact_capped(text, cap, safe_margin)
        except Exception:
            pass

    if cap == 0:
        return "", True
    if len(text) <= cap:
        out = _redact_secrets_py(text)
        if len(out) > cap:
            return _cut_preserving_markers(out, cap), True
        return out, False

    base_end = cap + safe_margin
    if base_end < len(text):
        nl_pos = text.find("\n", base_end, base_end + _EXTRA_LINE_LOOKAHEAD)
        if nl_pos != -1:
            window = text[: nl_pos + 1]
        else:
            window = text[:base_end]
            last_ws = -1
            for i in range(len(window) - 1, -1, -1):
                if window[i].isspace():
                    last_ws = i
                    break
            if last_ws >= 0:
                window = window[: last_ws + 1]
    else:
        window = text

    if "PRIVATE KEY-----" in window or "PRIVATE KEY BLOCK-----" in window:
        last_begin = -1
        for m in _PEM_BEGIN_RE.finditer(window):
            last_begin = m.start()
        if last_begin >= 0:
            last_end = -1
            for m in _PEM_END_RE.finditer(window):
                last_end = m.start()
            if last_begin > last_end:
                window = window[:last_begin] + "[REDACTED_PRIVATE_KEY]"
    redacted = _redact_secrets_py(window)
    if len(redacted) <= cap:
        return redacted, True
    return _cut_preserving_markers(redacted, cap), True


def redact_prefix(text: str, max_chars: int, *, margin: int = 4096) -> tuple[str, bool]:
    """对大文本先按安全窗口截断再脱敏，并封闭跨边界 PEM 私钥，返回 (脱敏文本, 是否截断)。"""
    return normalize_and_redact_capped(text, max_chars, margin=margin)
