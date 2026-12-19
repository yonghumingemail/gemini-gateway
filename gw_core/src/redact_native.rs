// === FILE: gw_core/src/redact_native.rs ===
// 单遍流式凭据脱敏引擎：两级 aho-corasick 分层预筛 + RegexSet 单遍门控 + 局部 (?i-u) 编译正则。

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::{Captures, Regex, RegexSet};
use std::borrow::Cow;
use std::sync::OnceLock;

const IDX_PEM: usize = 0;
const IDX_JWT: usize = 1;
const IDX_TOKEN_PREFIX: usize = 2;
const IDX_URL_CREDS: usize = 3;
const IDX_BEARER: usize = 4;
const IDX_BASIC_AUTH: usize = 5;
const IDX_AUTH_SCHEME: usize = 6;
const IDX_ENV_DQ: usize = 7;
const IDX_ENV_SQ: usize = 8;
const IDX_ENV_UQ: usize = 9;
const IDX_INLINE_DQ: usize = 10;
const IDX_INLINE_SQ: usize = 11;
const IDX_INLINE_UQ: usize = 12;
const IDX_GW_AUTH: usize = 13;
const IDX_URL_QUERY: usize = 14;
const IDX_HEADER_SECRET: usize = 15;
// 与 redact.py::_GW_COOKIE_NAMES 对齐：覆盖 OAuth 双通道与回环管理台独立会话 Cookie
const GW_COOKIE_NAMES: [&str; 3] = ["gw_auth", "gw_gpt_auth", "gw_admin_session"];

struct RedactEngine {
    // 一级预筛：高特异前缀/协议/认证头（ASCII 大小写不敏感）
    high_spec_prefilter: AhoCorasick,
    // 二级预筛：通用键名组，仅在文本含 '=' 或 ':' 时参与门控
    generic_key_prefilter: AhoCorasick,
    // 单遍门控 RegexSet（16 条替换正则一一对应 IDX_* 索引），未命中时零 replace_all 且零拷贝返回
    regex_set: RegexSet,
    pem_private_key_re: Regex,
    pem_begin_re: Regex,
    pem_end_re: Regex,
    jwt_re: Regex,
    token_prefix_re: Regex,
    url_creds_re: Regex,
    bearer_re: Regex,
    basic_auth_re: Regex,
    auth_scheme_re: Regex,
    // 将 Python _ENV_SECRET_RE 中的 \2 反向引用拆分为 3 条无反向引用分支（单引号/双引号/无引号）
    env_secret_dq_re: Regex,
    env_secret_sq_re: Regex,
    env_secret_uq_re: Regex,
    // 将 Python _INLINE_SECRET_RE 中的 \2 反向引用拆分为 3 条无反向引用分支（单引号/双引号/无引号）
    inline_secret_dq_re: Regex,
    inline_secret_sq_re: Regex,
    inline_secret_uq_re: Regex,
    gw_auth_cookie_re: Regex,
    url_query_secret_re: Regex,
    header_secret_re: Regex,
}

static ENGINE: OnceLock<RedactEngine> = OnceLock::new();

fn engine() -> &'static RedactEngine {
    ENGINE.get_or_init(|| {
        let high_spec_hints = [
            "private key-----",
            "private key block-----",
            ".eyj",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "sk-",
            "aiza",
            "akia",
            "asia",
            "xox",
            "ya29.",
            "tskey-",
            "hf_",
            "npm_",
            "pypi-",
            "sk_live_",
            "rk_live_",
            "gw_auth",
            "gw_gpt_auth",
            "gw_admin_session",
            "://",
            "code=", "code_verifier=", "token=", "password=",
            "bearer",
            "authorization",
        ];
        let high_spec_prefilter = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(high_spec_hints)
            .expect("aho-corasick high_spec prefilter build failed");

        let generic_key_hints = [
            "key",
            "token",
            "secret",
            "password",
            "passwd",
            "credential",
            "cookie",
            "code",
        ];
        let generic_key_prefilter = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(generic_key_hints)
            .expect("aho-corasick generic_key prefilter build failed");

        let pem_private_key_pat = r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----";
        // 纯 ASCII 前缀/键名段局部关闭 Unicode (?i-u)/(?-u)，避免含中文 UTF-8 文本时 LazyDFA 因 Unicode \b 退化为 PikeVM；
        // 严禁对 \s 与 [^\s...]（尤其是 url_creds_re 与 inline_val_uq）关闭 Unicode，确保保留 \u{3000} 与 \u{00A0} 空白分隔语义。
        let jwt_pat = r"(?-u:\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b)";
        let token_prefix_pat = r"(?-u:\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|ya29\.[A-Za-z0-9._-]{10,}|tskey-[A-Za-z0-9_-]{8,}|hf_[A-Za-z0-9]{10,}|npm_[A-Za-z0-9]{10,}|pypi-[A-Za-z0-9_-]{10,}|(?:sk|rk)_live_[A-Za-z0-9]{10,})\b)";
        // 严格保留 Unicode \s 语义（全角空格 \u{3000}、NBSP \u{00A0} 作为边界分隔）；支持空用户名（如 redis://:PASS@host）
        let url_creds_pat = r"(://)([^/@:\s]{0,64}):([^/@\s]{1,128})(@)";
        let bearer_pat = r"(?-u:\b)((?i-u:Bearer)\s+)(?-u:[A-Za-z0-9._~+/=-]{6,})";
        let basic_auth_pat = r"((?i-u:Authorization)\s*:\s*(?i-u:Basic)\s+)(?-u:[A-Za-z0-9+/=]{8,})";
        let auth_scheme_pat = r#"((?i-u:\b(?:proxy-)?authorization)\s*[:=]\s*(?i-u:(?:token|apikey|api-key|digest|aws4-hmac-sha256))\s+)(?:(?i-u:\[REDACTED(?:_PRIVATE_KEY)?\])|[^\r\n'",;}\]]{4,})"#;

        // 环境变量凭据：按双引号、单引号、无引号拆为 3 分支（引号内允许空格与混合引号）
        let env_head = r"(?m)^([ \t]*(?i-u:(?:export[ \t]+)?[A-Z0-9_]*?(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?))\s*=\s*)";
        let env_secret_dq_pat = format!(r#"{env_head}"([^"\r\n]{{4,}})""#);
        let env_secret_sq_pat = format!(r#"{env_head}'([^'\r\n]{{4,}})'"#);
        let env_secret_uq_pat = format!(r#"{env_head}([^\r\n'"]{{4,}})"#);

        // 内联键值凭据：限定前缀长度 {0,64} 与 redact.py 保持一致
        let inline_head_quoted = r#"(['"]?(?i-u:\b[A-Z0-9_-]{0,64}(?:API[-_]?KEY|ACCESS[-_]?TOKEN|REFRESH[-_]?TOKEN|AUTH[-_]?TOKEN|SECRET[-_]?KEY|CLIENT[-_]?SECRET|PRIVATE[-_]?KEY|AWS_SECRET_ACCESS_KEY|LOGIN_PASSWORD|PASSWORD|CREDENTIALS?|PROXY-AUTHORIZATION|AUTHORIZATION|SET-COOKIE|COOKIE)\b)['"]?\s*[:=]\s*)"#;
        let inline_head_unquoted = r#"(['"]?(?i-u:\b[A-Z0-9_-]{0,64}(?:API[-_]?KEY|ACCESS[-_]?TOKEN|REFRESH[-_]?TOKEN|AUTH[-_]?TOKEN|SECRET[-_]?KEY|CLIENT[-_]?SECRET|PRIVATE[-_]?KEY|AWS_SECRET_ACCESS_KEY|LOGIN_PASSWORD|PASSWORD|CREDENTIALS?)\b)['"]?\s*[:=]\s*)"#;
        let inline_val_dq = r#"(?:(?i-u:\[REDACTED(?:_PRIVATE_KEY)?\])|[^"\r\n]{4,})"#;
        let inline_val_sq = r#"(?:(?i-u:\[REDACTED(?:_PRIVATE_KEY)?\])|[^'\r\n]{4,})"#;
        // 严格保留 Unicode \s 语义（全角空格 \u{3000}、NBSP \u{00A0} 截断值段，不吞中文注释正文）
        let inline_val_uq = r#"(?:(?i-u:\[REDACTED(?:_PRIVATE_KEY)?\])|[^\s'",;}\]]{4,})"#;
        let inline_secret_dq_pat = format!(r#"{inline_head_quoted}"({inline_val_dq})""#);
        let inline_secret_sq_pat = format!(r#"{inline_head_quoted}'({inline_val_sq})'"#);
        let inline_secret_uq_pat = format!(r#"{inline_head_unquoted}({inline_val_uq})"#);
        let gw_auth_cookie_pat =
            r#"((?i-u:\b(?:gw_(?:gpt_)?auth|gw_admin_session))\s*=\s*)([^\s;,'"]{4,})"#;
        let url_query_secret_pat = r#"([?&](?i-u:(?:code|code_verifier|token|password))=)(?:(?i-u:\[REDACTED(?:_PRIVATE_KEY)?\])|[^&#\s'",;}\]]{4,})"#;
        let header_secret_pat = r#"(?m)^([ \t]*(?i-u:(?:(?:Proxy-)?Authorization|Set-Cookie|Cookie))[ \t]*:[ \t]*)([^\r\n]+)"#;

        let regex_set = RegexSet::new([
            pem_private_key_pat,
            jwt_pat,
            token_prefix_pat,
            url_creds_pat,
            bearer_pat,
            basic_auth_pat,
            auth_scheme_pat,
            &env_secret_dq_pat,
            &env_secret_sq_pat,
            &env_secret_uq_pat,
            &inline_secret_dq_pat,
            &inline_secret_sq_pat,
            &inline_secret_uq_pat,
            gw_auth_cookie_pat,
            url_query_secret_pat,
            header_secret_pat,
        ])
        .expect("redact RegexSet build failed");

        let pem_private_key_re = Regex::new(pem_private_key_pat).unwrap();
        let pem_begin_re = Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----").unwrap();
        let pem_end_re = Regex::new(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----").unwrap();
        let jwt_re = Regex::new(jwt_pat).unwrap();
        let token_prefix_re = Regex::new(token_prefix_pat).unwrap();
        let url_creds_re = Regex::new(url_creds_pat).unwrap();
        let bearer_re = Regex::new(bearer_pat).unwrap();
        let basic_auth_re = Regex::new(basic_auth_pat).unwrap();
        let auth_scheme_re = Regex::new(auth_scheme_pat).unwrap();
        let env_secret_dq_re = Regex::new(&env_secret_dq_pat).unwrap();
        let env_secret_sq_re = Regex::new(&env_secret_sq_pat).unwrap();
        let env_secret_uq_re = Regex::new(&env_secret_uq_pat).unwrap();
        let inline_secret_dq_re = Regex::new(&inline_secret_dq_pat).unwrap();
        let inline_secret_sq_re = Regex::new(&inline_secret_sq_pat).unwrap();
        let inline_secret_uq_re = Regex::new(&inline_secret_uq_pat).unwrap();
        let gw_auth_cookie_re = Regex::new(gw_auth_cookie_pat).unwrap();
        let url_query_secret_re = Regex::new(url_query_secret_pat).unwrap();
        let header_secret_re = Regex::new(header_secret_pat).unwrap();

        RedactEngine {
            high_spec_prefilter,
            generic_key_prefilter,
            regex_set,
            pem_private_key_re,
            pem_begin_re,
            pem_end_re,
            jwt_re,
            token_prefix_re,
            url_creds_re,
            bearer_re,
            basic_auth_re,
            auth_scheme_re,
            env_secret_dq_re,
            env_secret_sq_re,
            env_secret_uq_re,
            inline_secret_dq_re,
            inline_secret_sq_re,
            inline_secret_uq_re,
            gw_auth_cookie_re,
            url_query_secret_re,
            header_secret_re,
        }
    })
}

#[inline]
fn should_preserve_auth_scheme(val: &str) -> bool {
    let lv = val.trim().to_ascii_lowercase();
    lv == "bearer"
        || lv == "basic"
        || lv == "[redacted]"
        || lv == "[redacted_private_key]"
        || lv.starts_with("bearer [redacted]")
        || lv.starts_with("basic [redacted]")
        || lv.starts_with("token [redacted]")
        || lv.starts_with("apikey [redacted]")
        || lv.starts_with("api-key [redacted]")
        || lv.starts_with("digest [redacted]")
        || lv.starts_with("aws4-hmac-sha256 [redacted]")
}

/// 统一凭据脱敏（两级预筛 + RegexSet 单遍门控 + 零拷贝早停）：
/// `strict_source_mode = true` 时仅执行强特征凭据脱敏（PEM/JWT/已知 Token 前缀/URL 账密/Authorization Header），
/// 跳过宽泛 `ENV_*` / `INLINE_*` 键名规则，供源码 diff 与符号展开使用。
pub fn redact_secrets_cow_mode(text: &str, strict_source_mode: bool) -> Cow<'_, str> {
    if text.is_empty() {
        return Cow::Borrowed(text);
    }
    let eng = engine();

    // 第一级：高特异前缀/协议/认证头预筛；未命中时仅非源码模式且存在 '=' 或 ':' 才进入通用键名二级预筛
    let high_hit = eng.high_spec_prefilter.is_match(text);
    if !high_hit {
        if strict_source_mode {
            return Cow::Borrowed(text);
        }
        let has_delim = text.as_bytes().iter().any(|&b| b == b'=' || b == b':');
        if !has_delim || !eng.generic_key_prefilter.is_match(text) {
            return Cow::Borrowed(text);
        }
    }

    // 单遍 RegexSet 门控：精确判定命中的规则子集，零命中直接零拷贝返回
    let matches = eng.regex_set.matches(text);
    if !matches.matched_any() {
        return Cow::Borrowed(text);
    }

    let mut cur: Cow<'_, str> = Cow::Borrowed(text);

    if matches.matched(IDX_PEM) {
        // 未闭合 PEM 快路径：若最后一个 BEGIN 晚于最后一个 END（或无 END），直接截断并封闭为 [REDACTED_PRIVATE_KEY]
        if let Some(b_pos) = eng.pem_begin_re.find_iter(&cur).last().map(|m| m.start()) {
            let last_end = eng.pem_end_re.find_iter(&cur).last().map(|m| m.start());
            if last_end.is_none_or(|e_pos| b_pos > e_pos) {
                let mut closed = String::with_capacity(b_pos + 22);
                closed.push_str(&cur[..b_pos]);
                closed.push_str("[REDACTED_PRIVATE_KEY]");
                cur = Cow::Owned(closed);
            }
        }
        if let Cow::Owned(s) = eng
            .pem_private_key_re
            .replace_all(&cur, "[REDACTED_PRIVATE_KEY]")
        {
            cur = Cow::Owned(s);
        }
    }
    if matches.matched(IDX_JWT) {
        if let Cow::Owned(s) = eng.jwt_re.replace_all(&cur, "[REDACTED]") {
            cur = Cow::Owned(s);
        }
    }
    if matches.matched(IDX_TOKEN_PREFIX) {
        if let Cow::Owned(s) = eng.token_prefix_re.replace_all(&cur, "[REDACTED]") {
            cur = Cow::Owned(s);
        }
    }
    if matches.matched(IDX_URL_CREDS) {
        if let Cow::Owned(s) = eng.url_creds_re.replace_all(&cur, "${1}[REDACTED]${4}") {
            cur = Cow::Owned(s);
        }
    }
    if matches.matched(IDX_URL_QUERY) {
        if let Cow::Owned(s) = eng.url_query_secret_re.replace_all(&cur, "${1}[REDACTED]") {
            cur = Cow::Owned(s);
        }
    }
    if matches.matched(IDX_BEARER) {
        if let Cow::Owned(s) = eng.bearer_re.replace_all(&cur, "${1}[REDACTED]") {
            cur = Cow::Owned(s);
        }
    }
    if matches.matched(IDX_BASIC_AUTH) {
        if let Cow::Owned(s) = eng.basic_auth_re.replace_all(&cur, "${1}[REDACTED]") {
            cur = Cow::Owned(s);
        }
    }
    if matches.matched(IDX_AUTH_SCHEME) {
        if let Cow::Owned(s) = eng.auth_scheme_re.replace_all(&cur, "${1}[REDACTED]") {
            cur = Cow::Owned(s);
        }
    }
    if matches.matched(IDX_GW_AUTH) {
        if let Cow::Owned(s) = eng
            .gw_auth_cookie_re
            .replace_all(&cur, "${1}[REDACTED]")
        {
            cur = Cow::Owned(s);
        }
    }
    if matches.matched(IDX_HEADER_SECRET) {
        if let Cow::Owned(s) = eng.header_secret_re.replace_all(&cur, |caps: &Captures| {
            let prefix = &caps[1];
            let val = &caps[2];
            if prefix.to_ascii_lowercase().contains("cookie") {
                // 只保留已知网关键名，避免把未识别片段或带引号的凭据写入日志。
                let mut mixed = false;
                let parts: Vec<_> = val.split(';').map(|part| {
                    if let Some((name, _)) = part.split_once('=') {
                        let name = name.trim();
                        if GW_COOKIE_NAMES.iter().any(|key| name.eq_ignore_ascii_case(key)) {
                            mixed = true;
                            return format!("{name}=[REDACTED]");
                        }
                    }
                    "[REDACTED]".to_owned()
                }).collect();
                if mixed {
                    return format!("{prefix}{}", parts.join("; "));
                }
                if strict_source_mode && !GW_COOKIE_NAMES.iter().any(|key| val.to_ascii_lowercase().contains(key)) {
                    return caps[0].to_string();
                }
            } else if strict_source_mode || should_preserve_auth_scheme(val) {
                return caps[0].to_string();
            }
            format!("{prefix}[REDACTED]")
        }) {
            cur = Cow::Owned(s);
        }
    }
    if !strict_source_mode {
        if matches.matched(IDX_ENV_DQ) {
            if let Cow::Owned(s) = eng
                .env_secret_dq_re
                .replace_all(&cur, |caps: &Captures| format!("{}\"[REDACTED]\"", &caps[1]))
            {
                cur = Cow::Owned(s);
            }
        }
        if matches.matched(IDX_ENV_SQ) {
            if let Cow::Owned(s) = eng
                .env_secret_sq_re
                .replace_all(&cur, |caps: &Captures| format!("{}'[REDACTED]'", &caps[1]))
            {
                cur = Cow::Owned(s);
            }
        }
        if matches.matched(IDX_ENV_UQ) {
            if let Cow::Owned(s) = eng
                .env_secret_uq_re
                .replace_all(&cur, |caps: &Captures| format!("{}[REDACTED]", &caps[1]))
            {
                cur = Cow::Owned(s);
            }
        }
        if matches.matched(IDX_INLINE_DQ) {
            if let Cow::Owned(s) = eng
                .inline_secret_dq_re
                .replace_all(&cur, |caps: &Captures| {
                    if should_preserve_auth_scheme(&caps[2]) {
                        caps[0].to_string()
                    } else {
                        format!("{}\"[REDACTED]\"", &caps[1])
                    }
                })
            {
                cur = Cow::Owned(s);
            }
        }
        if matches.matched(IDX_INLINE_SQ) {
            if let Cow::Owned(s) = eng
                .inline_secret_sq_re
                .replace_all(&cur, |caps: &Captures| {
                    if should_preserve_auth_scheme(&caps[2]) {
                        caps[0].to_string()
                    } else {
                        format!("{}'[REDACTED]'", &caps[1])
                    }
                })
            {
                cur = Cow::Owned(s);
            }
        }
        if matches.matched(IDX_INLINE_UQ) {
            if let Cow::Owned(s) = eng
                .inline_secret_uq_re
                .replace_all(&cur, |caps: &Captures| {
                    if should_preserve_auth_scheme(&caps[2]) {
                        caps[0].to_string()
                    } else {
                        format!("{}[REDACTED]", &caps[1])
                    }
                })
            {
                cur = Cow::Owned(s);
            }
        }
    }

    cur
}

/// 统一凭据脱敏（全量模式）：无任何替换时返回 `Cow::Borrowed(text)`，与 redact.py 语义 100% 等价
pub fn redact_secrets_cow(text: &str) -> Cow<'_, str> {
    redact_secrets_cow_mode(text, false)
}

/// 源码强特征凭据脱敏（无替换时零拷贝返回 `Cow::Borrowed(text)`）
pub fn redact_source_secrets_cow(text: &str) -> Cow<'_, str> {
    redact_secrets_cow_mode(text, true)
}

/// 统一凭据脱敏，返回拥有所有权的 String
pub fn redact_secrets_native(text: &str) -> String {
    redact_secrets_cow(text).into_owned()
}

/// 源码强特征凭据脱敏，返回拥有所有权的 String
#[allow(dead_code)]
pub fn redact_source_secrets_native(text: &str) -> String {
    redact_source_secrets_cow(text).into_owned()
}

/// 按字符数安全切分字符串前 max_chars 个 Unicode 标量值，返回切片字节上界
#[inline]
fn byte_index_for_chars(s: &str, max_chars: usize) -> usize {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => idx,
        None => s.len(),
    }
}

/// 按字符上限截断已脱敏文本，确保不切穿 [REDACTED] / [REDACTED_PRIVATE_KEY] 标记，
/// 并严格对齐 UTF-8 字符边界避免多字节字符切片 panic。
fn cut_preserving_markers(redacted: &str, max_chars: usize) -> String {
    let cut = byte_index_for_chars(redacted, max_chars);
    if cut >= redacted.len() {
        return redacted.to_string();
    }
    let mut safe_cut = cut;
    for marker in ["[REDACTED_PRIVATE_KEY]", "[REDACTED]"] {
        let mut search_start = safe_cut.saturating_sub(marker.len());
        while search_start > 0 && !redacted.is_char_boundary(search_start) {
            search_start -= 1;
        }
        if let Some(rel_pos) = redacted[search_start..].find(marker) {
            let abs_start = search_start + rel_pos;
            let abs_end = abs_start + marker.len();
            if abs_start < safe_cut && safe_cut < abs_end {
                safe_cut = abs_start;
                break;
            }
        }
    }
    redacted[..safe_cut].to_string()
}

/// 流式安全边界脱敏并按字符数上限早停：
/// 1. 在 max_chars + margin 窗口内做脱敏，遇到未闭合 PEM BEGIN 块时直接封闭为 [REDACTED_PRIVATE_KEY]；
/// 2. 截断时绝不切穿正在进行的 token/凭据或 [REDACTED...] 标记（若边界落在脱敏标记或长词中间，向前收口到安全边界）。
pub fn normalize_and_redact_capped_native(
    text: &str,
    max_chars: usize,
    margin: usize,
) -> (String, bool) {
    if text.is_empty() {
        return (String::new(), false);
    }
    if max_chars == 0 {
        return (String::new(), true);
    }

    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        let out = redact_secrets_native(text);
        if out.chars().count() > max_chars {
            return (cut_preserving_markers(&out, max_chars), true);
        }
        return (out, false);
    }

    const EXTRA_LINE_LOOKAHEAD: usize = 2048;
    let eng = engine();
    let window_chars = max_chars.saturating_add(margin);
    let mut window = if window_chars < total_chars {
        let base_end = byte_index_for_chars(text, window_chars);
        let lookahead_end =
            byte_index_for_chars(text, window_chars.saturating_add(EXTRA_LINE_LOOKAHEAD));
        if let Some(rel_nl) = text[base_end..lookahead_end].find('\n') {
            text[..base_end + rel_nl + 1].to_string()
        } else {
            let slice = &text[..base_end];
            if let Some((ws_idx, ws_ch)) = slice
                .char_indices()
                .rev()
                .find(|&(_, c)| c.is_whitespace())
            {
                slice[..ws_idx + ws_ch.len_utf8()].to_string()
            } else {
                slice.to_string()
            }
        }
    } else {
        text.to_string()
    };

    // 若窗口中存在未闭合的 PEM/PGP PRIVATE KEY 块，提前封闭，避免跨边界泄露私钥体
    if window.contains("PRIVATE KEY-----") || window.contains("PRIVATE KEY BLOCK-----") {
        let last_begin = eng.pem_begin_re.find_iter(&window).last().map(|m| m.start());
        if let Some(b_pos) = last_begin {
            let last_end = eng.pem_end_re.find_iter(&window).last().map(|m| m.start());
            if last_end.is_none_or(|e_pos| b_pos > e_pos) {
                window.truncate(b_pos);
                window.push_str("[REDACTED_PRIVATE_KEY]");
            }
        }
    }

    let redacted = redact_secrets_native(&window);
    (cut_preserving_markers(&redacted, max_chars), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unquoted_secret_no_double_bracket_and_idempotent() {
        let out1 = redact_secrets_native("API_KEY=secret123");
        assert_eq!(out1, "API_KEY=[REDACTED]");
        assert!(!out1.contains("[REDACTED]]"));
        let out2 = redact_secrets_native(&out1);
        assert_eq!(out2, out1);

        let exp1 = redact_secrets_native("export DB_PASSWORD=plain_unquoted_secret\n");
        assert_eq!(exp1, "export DB_PASSWORD=[REDACTED]\n");
        assert_eq!(redact_secrets_native(&exp1), exp1);
    }

    #[test]
    fn test_gw_gpt_auth_redaction() {
        let s = "Cookie: theme=dark; gw_gpt_auth=session_token_987654; path=/";
        let out = redact_secrets_native(s);
        assert_eq!(out, "Cookie: [REDACTED]; gw_gpt_auth=[REDACTED]; [REDACTED]");
        assert_eq!(redact_secrets_native(&out), out);

        let s2 = "GW_GPT_AUTH = AbCdEf123456";
        assert_eq!(redact_secrets_native(s2), "GW_GPT_AUTH = [REDACTED]");
    }

    #[test]
    fn test_gw_admin_session_redaction_and_strict_mode() {
        let cases = [
            (
                "gw_admin_session=admin_sess_987654",
                "gw_admin_session=[REDACTED]",
            ),
            (
                "GW_ADMIN_SESSION = AbCdEf123456",
                "GW_ADMIN_SESSION = [REDACTED]",
            ),
            (
                "Cookie: theme=dark; gw_admin_session=admin_sess_987654; path=/",
                "Cookie: [REDACTED]; gw_admin_session=[REDACTED]; [REDACTED]",
            ),
            (
                "Cookie: gw_auth=oauth_tok_1234; gw_admin_session=admin_sess_987654; theme=dark",
                "Cookie: gw_auth=[REDACTED]; gw_admin_session=[REDACTED]; [REDACTED]",
            ),
            (
                "Set-Cookie: gw_admin_session=admin_sess_987654; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=900",
                "Set-Cookie: gw_admin_session=[REDACTED]; [REDACTED]; [REDACTED]; [REDACTED]; [REDACTED]",
            ),
        ];
        for (raw, expected) in cases {
            let out = redact_secrets_native(raw);
            assert_eq!(out, expected, "normal raw={raw:?}");
            assert_eq!(redact_secrets_native(&out), out, "not idempotent: {out:?}");

            let strict_out = redact_source_secrets_native(raw);
            assert_eq!(strict_out, expected, "strict raw={raw:?}");
            assert_eq!(
                redact_source_secrets_native(&strict_out),
                strict_out,
                "strict not idempotent: {strict_out:?}"
            );
        }

        // 源码中的常量声明不包含紧随其后的 '=' 赋值，严格模式必须零拷贝保留
        let code = "    COOKIE = \"gw_admin_session\"\n";
        let out_code = redact_source_secrets_cow(code);
        assert!(matches!(out_code, Cow::Borrowed(_)));
        assert_eq!(out_code.as_ref(), code);
    }

    #[test]
    fn test_zero_copy_borrowed_when_clean() {
        let clean = "normal log line without any credentials 1234567890";
        assert!(matches!(redact_secrets_cow(clean), Cow::Borrowed(_)));

        // 含通用键名与 '=' / ':' 但未命中实际凭据模式：RegexSet 零命中应返回 Cow::Borrowed
        let code_like = "def foo(key, token, secret, password):\n    key = 1\n    return {'token': None}\n";
        assert!(matches!(redact_secrets_cow(code_like), Cow::Borrowed(_)));

        // 仅含通用键名但无 '=' / ':'：直接在一二级预筛短路返回 Cow::Borrowed
        let prose = "update the key and token and secret password cookie description";
        assert!(matches!(redact_secrets_cow(prose), Cow::Borrowed(_)));
    }

    #[test]
    fn test_unicode_whitespace_boundaries_for_inline_and_url() {
        // 红线验证：全角空格 \u{3000} 与 NBSP \u{00A0} 必须作为 inline_val_uq 与 url_creds_re 的空白分隔，绝不吞掉中文注释正文
        let inline_fullwidth = "x-api-key: sec123456\u{3000}中文注释正文保留";
        assert_eq!(
            redact_secrets_native(inline_fullwidth),
            "x-api-key: [REDACTED]\u{3000}中文注释正文保留"
        );

        let inline_nbsp = "api_key=sec123456\u{00A0}中文注释正文保留";
        // 行首 env_secret_uq_re 会匹配整行，故加前缀测试 inline_secret_uq_re 路径
        let inline_nbsp_mid = "cfg api_key=sec123456\u{00A0}中文注释正文保留";
        assert_eq!(
            redact_secrets_native(inline_nbsp_mid),
            "cfg api_key=[REDACTED]\u{00A0}中文注释正文保留"
        );
        // 行首时 env_secret_uq_re 保持与 redact.py 一致
        assert_eq!(redact_secrets_native(inline_nbsp), "api_key=[REDACTED]");

        // url_creds_re：全角空格与 NBSP 不能被当作用户名或密码的一部分
        let url_fullwidth = "https://alice\u{3000}说明:pass123@example.com/repo";
        assert_eq!(redact_secrets_native(url_fullwidth), url_fullwidth);
        let url_nbsp = "https://alice:pass\u{00A0}中文@example.com/repo";
        assert_eq!(redact_secrets_native(url_nbsp), url_nbsp);
        let url_real = "https://alice:supersecret@example.com/repo\u{3000}中文注释";
        assert_eq!(
            redact_secrets_native(url_real),
            "https://[REDACTED]@example.com/repo\u{3000}中文注释"
        );
    }

    #[test]
    fn test_all_rules_and_preserve_auth_scheme() {
        let cases = [
            (
                "Authorization: Bearer abcdef1234567890_xyz",
                "Authorization: Bearer [REDACTED]",
            ),
            (
                "Authorization: Basic dXNlcjpwYXNzMTIzNDU=",
                "Authorization: Basic [REDACTED]",
            ),
            ("Basic configuration guide", "Basic configuration guide"),
            (
                "Authorization: Token tok_custom_8899",
                "Authorization: Token [REDACTED]",
            ),
            (
                r#"{"authorization": "Bearer abcdef1234567890"}"#,
                r#"{"authorization": "Bearer [REDACTED]"}"#,
            ),
            (
                r#"{"authorization": "custom_opaque_secret_99"}"#,
                r#"{"authorization": "[REDACTED]"}"#,
            ),
            (
                concat!("token ghp_", "1234567890abcdef1234567890 and AKIA", "1234567890ABCDEF"),
                "token [REDACTED] and [REDACTED]",
            ),
            (
                "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature_part_1234",
                "jwt=[REDACTED]",
            ),
            (
                concat!("-----BEGIN ", "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"),
                "[REDACTED_PRIVATE_KEY]",
            ),
            (
                "orphan -----END PRIVATE KEY----- marker",
                "orphan [REDACTED_PRIVATE_KEY] marker",
            ),
        ];
        for (inp, expected) in cases {
            let out = redact_secrets_native(inp);
            assert_eq!(out, expected, "input={inp:?}");
            // 幂等性校验
            assert_eq!(redact_secrets_native(&out), out, "not idempotent: {out:?}");
        }
    }

    #[test]
    fn test_bench_40kb_server_py() {
        let server_py_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("server.py");
        let full = match std::fs::read_to_string(&server_py_path) {
            Ok(s) => s,
            Err(_) => return,
        };
        let cut = byte_index_for_chars(&full, 40_960);
        let sample_40k = &full[..cut];

        // 构造 40KB 纯代码无真实凭据样本（含大量 key/token/secret/password 与 '='）
        let clean_code_line = "def handle_request(key_name, token_id=None, secret_cfg=1, password_hint='ok'):\n    return {'key': key_name, 'token': token_id}\n";
        let clean_40k = clean_code_line.repeat(40_960 / clean_code_line.len() + 1);

        // 预热 OnceLock
        let _ = redact_secrets_cow(sample_40k);
        let _ = redact_secrets_cow(&clean_40k);

        let iters = 50usize;
        let t0 = std::time::Instant::now();
        for _ in 0..iters {
            let out = redact_secrets_cow(sample_40k);
            std::hint::black_box(&out);
        }
        let ms_40k = t0.elapsed().as_secs_f64() * 1000.0 / (iters as f64);

        let t1 = std::time::Instant::now();
        for _ in 0..iters {
            let out = redact_secrets_cow(&clean_40k);
            assert!(matches!(out, Cow::Borrowed(_)));
            std::hint::black_box(&out);
        }
        let ms_clean_40k = t1.elapsed().as_secs_f64() * 1000.0 / (iters as f64);

        let t2 = std::time::Instant::now();
        let full_iters = 20usize;
        let mut last_full = String::new();
        for _ in 0..full_iters {
            let out = redact_secrets_cow(&full);
            if last_full.is_empty() {
                last_full = out.as_ref().to_string();
            }
            std::hint::black_box(&out);
        }
        let ms_full = t2.elapsed().as_secs_f64() * 1000.0 / (full_iters as f64);
        let diff_lines = full
            .lines()
            .zip(last_full.lines())
            .filter(|(a, b)| a != b)
            .count();
        assert_eq!(redact_secrets_cow(&last_full).as_ref(), last_full.as_str());

        eprintln!(
            "[BENCH] server.py 40KB ({} bytes): {:.3} ms/call | clean_code 40KB ({} bytes): {:.3} ms/call | server.py full ({} bytes): {:.3} ms/call (diff_lines={}, out_chars={})",
            sample_40k.len(),
            ms_40k,
            clean_40k.len(),
            ms_clean_40k,
            full.len(),
            ms_full,
            diff_lines,
            last_full.chars().count()
        );
    }

    #[test]
    fn test_strict_source_mode_preserves_code_and_redacts_strong_secrets() {
        let code = "cache_key = build_key(x)\nmax_token = 4096\npassword_min_len = 8\n";
        let out = redact_source_secrets_cow(code);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out.as_ref(), code);

        let mixed = concat!("max_token = 4096\ngh = \"ghp_", "1234567890abcdef1234567890\"\naws = \"AKIA", "IOSFODNN7EXAMPLE\"\n-----BEGIN ", "RSA PRIVATE KEY-----\nSECRETBODY\n-----END RSA PRIVATE KEY-----\n");
        let redacted = redact_source_secrets_native(mixed);
        assert!(redacted.contains("max_token = 4096"));
        assert!(!redacted.contains(concat!("ghp_", "1234567890abcdef1234567890")));
        assert!(!redacted.contains(concat!("AKIA", "IOSFODNN7EXAMPLE")));
        assert!(!redacted.contains("SECRETBODY"));
        assert!(redacted.contains("[REDACTED]"));
        assert!(redacted.contains("[REDACTED_PRIVATE_KEY]"));
    }

    #[test]
    fn test_relative_url_query_credentials_and_quoted_mixed_cookies() {
        let cases = [
            (
                "/cb?code=oauth_code_12345&state=ok&code_verifier=verif_987654321",
                "/cb?code=[REDACTED]&state=ok&code_verifier=[REDACTED]",
            ),
            (
                "/cb?token=tok_sample_123&password=pw_sample_456",
                "/cb?token=[REDACTED]&password=[REDACTED]",
            ),
            (
                r#"Cookie: first=foo; gw_auth=sample_value; sid="sample_value"; other=leaked"#,
                "Cookie: [REDACTED]; gw_auth=[REDACTED]; [REDACTED]; [REDACTED]",
            ),
            (
                r#"Set-Cookie: first=foo; gw_auth=sample_value; sid="sample_value"; other=leaked"#,
                "Set-Cookie: [REDACTED]; gw_auth=[REDACTED]; [REDACTED]; [REDACTED]",
            ),
        ];
        for (raw, expected) in cases {
            let out = redact_secrets_native(raw);
            assert_eq!(out, expected, "normal raw={raw:?}");
            assert_eq!(redact_secrets_native(&out), out, "not idempotent: {out:?}");

            let strict_out = redact_source_secrets_native(raw);
            assert_eq!(strict_out, expected, "strict raw={raw:?}");
            assert_eq!(
                redact_source_secrets_native(&strict_out),
                strict_out,
                "strict not idempotent: {strict_out:?}"
            );
        }
    }
}
