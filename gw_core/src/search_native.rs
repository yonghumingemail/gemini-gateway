// === FILE: gw_core/src/search_native.rs ===
// 进程内高性能并行搜索引擎（零新增外部 crate 依赖）：
// - 支持优先直连 index_daemon 提供的 candidate_rel_paths（免目录遍历）或 jwalk 遍历；
// - 严格复用 path_sec（敏感路径/符号链接/junction/未水合云占位符）与 redact_native（单行脱敏）；
// - 遇到 .gitignore（无索引通道）、不支持的正则（如 PCRE 前后瞻）或复杂 glob 时返回 Fallback，由 Python 回退 rg.exe。

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use jwalk::WalkDir;
use rayon::prelude::*;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use regex::Regex;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::{self};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

#[cfg(not(windows))]
use crate::path_sec::is_cloud_placeholder_path;
use crate::path_sec::{
    default_skip_dirs_set, has_reparse_ancestor, is_reparse_point_path, is_sensitive_walk_path,
};
use crate::redact_native::redact_source_secrets_cow;
use crate::trigram_index::{normalize_rel_path, resolve_subpath};

const BINARY_PROBE_BYTES: usize = 8192;
const SINGLE_LINE_MAX_CHARS: usize = 4096;

thread_local! {
    static READ_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(64 * 1024));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchOutputMode {
    Content,
    FilesOnly,
    Count,
}

impl SearchOutputMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "content" | "" => Some(Self::Content),
            "files_only" => Some(Self::FilesOnly),
            "count" => Some(Self::Count),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SearchMatch {
    pub path: String,
    pub line: usize,
    pub text: String,
    pub count: usize,
}

#[derive(Debug, Clone)]
pub struct SearchReport {
    pub matches: Vec<SearchMatch>,
    pub truncated: bool,
    pub read_errors: usize,
}

pub enum SearchOutcome {
    Fallback(#[allow(dead_code)] &'static str),
    Done(SearchReport),
}

pub(crate) enum ByteMatcher {
    Literal(AhoCorasick),
    Regex(BytesRegex),
}

impl ByteMatcher {
    #[inline]
    fn find_at(&self, hay: &[u8], start: usize) -> Option<(usize, usize)> {
        match self {
            ByteMatcher::Literal(ac) => ac.find(&hay[start..]).map(|m| (start + m.start(), start + m.end())),
            ByteMatcher::Regex(re) => re.find_at(hay, start).map(|m| (m.start(), m.end())),
        }
    }
}

pub(crate) fn build_matcher(pattern: &str, is_regex: bool, case_sensitive: bool) -> Result<ByteMatcher, &'static str> {
    if pattern.is_empty() {
        return Err("empty_pattern");
    }
    if is_regex {
        let re = BytesRegexBuilder::new(pattern)
            .case_insensitive(!case_sensitive)
            .multi_line(true)
            .build()
            .map_err(|_| "pcre_or_regex_err")?;
        return Ok(ByteMatcher::Regex(re));
    }
    if case_sensitive || pattern.is_ascii() {
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(!case_sensitive)
            .build([pattern])
            .map_err(|_| "ac_build_err")?;
        return Ok(ByteMatcher::Literal(ac));
    }
    let escaped = regex::escape(pattern);
    let re = BytesRegexBuilder::new(&escaped)
        .case_insensitive(true)
        .build()
        .map_err(|_| "regex_build_err")?;
    Ok(ByteMatcher::Regex(re))
}

/// 轻量 glob 编译（支持 *, ?, **, {a,b}）；遇到否定 `!` 或字符类 `[` 返回 None 交由 rg 处理
pub(crate) fn compile_glob(glob: &str) -> Option<(Regex, bool)> {
    let trimmed = glob.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('!') || trimmed.contains('[') || trimmed.contains(']') {
        return None;
    }
    let norm = trimmed.replace('\\', "/");
    let match_path = norm.contains('/');

    let mut out = String::from("^");
    let bytes = norm.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'*' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    if i + 2 < bytes.len() && bytes[i + 2] == b'/' {
                        out.push_str("(?:.*/)?");
                        i += 3;
                    } else {
                        out.push_str(".*");
                        i += 2;
                    }
                } else if match_path {
                    out.push_str("[^/]*");
                    i += 1;
                } else {
                    out.push_str(".*");
                    i += 1;
                }
            }
            b'?' => {
                out.push_str(if match_path { "[^/]" } else { "." });
                i += 1;
            }
            b'{' => {
                let close = norm[i + 1..].find('}')? + i + 1;
                let inner = &norm[i + 1..close];
                if inner.contains('{') {
                    return None;
                }
                out.push_str("(?:");
                for (idx, part) in inner.split(',').enumerate() {
                    if idx > 0 {
                        out.push('|');
                    }
                    out.push_str(&regex::escape(part.trim()));
                }
                out.push(')');
                i = close + 1;
            }
            _ => {
                let ch = norm[i..].chars().next()?;
                let mut tmp = [0u8; 4];
                out.push_str(&regex::escape(ch.encode_utf8(&mut tmp)));
                i += ch.len_utf8();
            }
        }
    }
    out.push('$');
    Regex::new(&out).ok().map(|re| (re, match_path))
}

#[inline]
pub(crate) fn is_unity_asset_rel(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".meta")
        || lower.ends_with(".unity")
        || lower.ends_with(".prefab")
        || lower.ends_with(".asset")
        || lower.ends_with(".mat")
}

#[inline]
fn sanitize_line(raw: &[u8]) -> String {
    let mut slice = raw;
    if slice.ends_with(b"\r") {
        slice = &slice[..slice.len() - 1];
    }
    let lossy = String::from_utf8_lossy(slice);
    let trimmed = lossy.trim();
    // 先对整行脱敏，再按 4096 字符截断，防止跨边界密钥逃逸脱敏。
    let redacted = redact_source_secrets_cow(trimmed);
    if redacted.chars().count() <= SINGLE_LINE_MAX_CHARS {
        redacted.into_owned()
    } else {
        redacted.chars().take(SINGLE_LINE_MAX_CHARS).collect()
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_file_bytes(
    buf: &[u8],
    rel_path: &str,
    matcher: &ByteMatcher,
    mode: SearchOutputMode,
    max_results: usize,
    hit_count: &AtomicUsize,
    truncated: &AtomicBool,
    out_local: &mut Vec<SearchMatch>,
) {
    if buf.is_empty() || buf[..buf.len().min(BINARY_PROBE_BYTES)].contains(&0) {
        return;
    }
    if mode != SearchOutputMode::Count && hit_count.load(Ordering::Relaxed) >= max_results {
        truncated.store(true, Ordering::Relaxed);
        return;
    }
    if matcher.find_at(buf, 0).is_none() {
        return;
    }

    match mode {
        SearchOutputMode::FilesOnly => {
            let prev = hit_count.fetch_add(1, Ordering::Relaxed);
            if prev < max_results {
                out_local.push(SearchMatch {
                    path: rel_path.to_string(),
                    line: 0,
                    text: String::new(),
                    count: 1,
                });
            } else {
                truncated.store(true, Ordering::Relaxed);
            }
        }
        SearchOutputMode::Count => {
            let mut total_hits = 0usize;
            let mut pos = 0usize;
            while pos < buf.len() {
                let Some((m_start, m_end)) = matcher.find_at(buf, pos) else {
                    break;
                };
                total_hits += 1;
                // 逐次累加全部匹配次数（对齐 rg --count-matches 与 Python count 语义）
                pos = if m_end > m_start { m_end } else { m_start + 1 };
            }
            if total_hits > 0 {
                out_local.push(SearchMatch {
                    path: rel_path.to_string(),
                    line: 0,
                    text: String::new(),
                    count: total_hits,
                });
            }
        }
        SearchOutputMode::Content => {
            let mut pos = 0usize;
            let mut cur_line = 1usize;
            let mut counted_up_to = 0usize;
            while pos < buf.len() {
                if hit_count.load(Ordering::Relaxed) >= max_results {
                    truncated.store(true, Ordering::Relaxed);
                    break;
                }
                let Some((m_start, m_end)) = matcher.find_at(buf, pos) else {
                    break;
                };
                let line_start = buf[..m_start]
                    .iter()
                    .rposition(|&b| b == b'\n')
                    .map(|p| p + 1)
                    .unwrap_or(0);
                if line_start > counted_up_to {
                    cur_line += buf[counted_up_to..line_start]
                        .iter()
                        .filter(|&&b| b == b'\n')
                        .count();
                    counted_up_to = line_start;
                }
                let line_end = buf[m_start..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|rel| m_start + rel)
                    .unwrap_or(buf.len());

                let prev = hit_count.fetch_add(1, Ordering::Relaxed);
                if prev >= max_results {
                    truncated.store(true, Ordering::Relaxed);
                    break;
                }
                let text = sanitize_line(&buf[line_start..line_end]);
                out_local.push(SearchMatch {
                    path: rel_path.to_string(),
                    line: cur_line,
                    text,
                    count: 1,
                });

                if line_end >= buf.len() {
                    break;
                }
                let next_pos = line_end + 1;
                pos = next_pos.max(m_end);
                if pos == m_start {
                    pos += 1;
                }
            }
        }
    }
}

// Ok(false) 是预期的策略跳过，Err 表示此次搜索无法证明结果完整。
pub(crate) fn read_safe_bounded(abs_path: &Path, max_file_bytes: u64, buf: &mut Vec<u8>) -> std::io::Result<bool> {
    let meta = fs::symlink_metadata(abs_path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > max_file_bytes {
        return Ok(false);
    }
    #[cfg(windows)]
    {
        let attrs = meta.file_attributes();
        if (attrs & crate::path_sec::CLOUD_PLACEHOLDER_MASK) != 0 {
            return Ok(false);
        }
        if (attrs & crate::path_sec::FILE_ATTRIBUTE_REPARSE_POINT) != 0
            && is_reparse_point_path(abs_path)
        {
            return Ok(false);
        }
    }
    #[cfg(not(windows))]
    {
        if is_reparse_point_path(abs_path) || is_cloud_placeholder_path(abs_path) {
            return Ok(false);
        }
    }
    let mut f = crate::path_sec::open_no_follow(abs_path)?;
    if crate::path_sec::checked_handle_is_reparse(&f)? {
        return Ok(false);
    }
    let opened = f.metadata()?;
    if !opened.is_file() || opened.len() > max_file_bytes {
        return Ok(false);
    }
    #[cfg(windows)]
    if (opened.file_attributes() & crate::path_sec::CLOUD_PLACEHOLDER_MASK) != 0 {
        return Ok(false);
    }
    if opened.len() != meta.len() || opened.modified().ok() != meta.modified().ok() {
        return Err(std::io::Error::other("file changed during open"));
    }
    #[cfg(windows)]
    let id_before = crate::path_sec::handle_identity(&f)?;
    buf.clear();
    let cap = max_file_bytes.saturating_add(1);
    let probe_cap = cap.min(BINARY_PROBE_BYTES as u64);
    (&mut f).take(probe_cap).read_to_end(buf)?;
    if buf.contains(&0) {
        return Ok(false);
    }
    if buf.len() as u64 == probe_cap && cap > probe_cap {
        (&mut f).take(cap - probe_cap).read_to_end(buf)?;
    }
    #[cfg(windows)]
    {
        let id_after = crate::path_sec::handle_identity(&f)?;
        if id_after != id_before {
            return Err(std::io::Error::other("file identity changed during read"));
        }
    }
    let after = f.metadata()?;
    if after.len() != opened.len() || after.modified().ok() != opened.modified().ok() {
        return Err(std::io::Error::other("file changed during read"));
    }
    Ok(buf.len() as u64 <= max_file_bytes)
}

#[allow(clippy::too_many_arguments)]
fn dir_has_ignore_file(dir: &Path) -> bool {
    dir.join(".gitignore").is_file()
        || dir.join(".ignore").is_file()
        || dir.join(".rgignore").is_file()
}

/// 当在子路径中遍历时，检查 root 到 search_root 沿途所有祖先目录是否存在忽略规则文件。
fn has_ancestor_ignore_file(root: &Path, clean_sub: &str) -> bool {
    if dir_has_ignore_file(root) {
        return true;
    }
    if clean_sub.is_empty() {
        return false;
    }
    let mut cur = root.to_path_buf();
    for seg in clean_sub.split('/') {
        if seg.is_empty() {
            continue;
        }
        cur.push(seg);
        if cur.is_dir() && dir_has_ignore_file(&cur) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub fn search_files_impl(
    root: &Path,
    gateway_root: Option<&Path>,
    pattern: &str,
    subpath: Option<&str>,
    is_regex: bool,
    case_sensitive: bool,
    include_assets: bool,
    glob: Option<&str>,
    max_results: usize,
    max_file_bytes: u64,
    mode: SearchOutputMode,
    candidate_rel_paths: Option<&[String]>,
    respect_gitignore: bool,
) -> SearchOutcome {
    let matcher = match build_matcher(pattern, is_regex, case_sensitive) {
        Ok(m) => m,
        Err(reason) => return SearchOutcome::Fallback(reason),
    };
    let compiled_glob = match glob.map(|g| g.trim()).filter(|g| !g.is_empty()) {
        Some(g) => match compile_glob(g) {
            Some(c) => Some(c),
            None => return SearchOutcome::Fallback("glob_unsupported"),
        },
        None => None,
    };

    let clean_sub = match resolve_subpath(subpath) {
        Ok(s) => s,
        Err(reason) => return SearchOutcome::Fallback(reason),
    };
    let search_root = if clean_sub.is_empty() {
        root.to_path_buf()
    } else {
        root.join(&clean_sub)
    };
    let sub_prefix = if clean_sub.is_empty() {
        String::new()
    } else {
        format!("{clean_sub}/")
    };

    let read_errors = Arc::new(AtomicUsize::new(0));
    let targets: Vec<(PathBuf, String)> = if let Some(rel_list) = candidate_rel_paths {
        let mut out = Vec::with_capacity(rel_list.len().min(4096));
        let mut dir_cache: HashMap<PathBuf, bool> = HashMap::new();
        for raw_rel in rel_list {
            let rel = normalize_rel_path(raw_rel);
            if rel.is_empty() {
                continue;
            }
            // 对齐 trigram_index.rs：支持单文件 subpath 精确命中（rel == clean_sub）与目录前缀命中。
            if !clean_sub.is_empty() && rel != clean_sub && !rel.starts_with(&sub_prefix) {
                continue;
            }
            if !include_assets && is_unity_asset_rel(&rel) {
                continue;
            }
            if let Some((re, match_path)) = &compiled_glob {
                let target_str = if *match_path {
                    if sub_prefix.is_empty() {
                        rel.as_str()
                    } else if rel.starts_with(&sub_prefix) {
                        &rel[sub_prefix.len()..]
                    } else {
                        rel.as_str()
                    }
                } else {
                    rel.rsplit('/').next().unwrap_or(rel.as_str())
                };
                if !re.is_match(target_str) {
                    continue;
                }
            }
            let abs = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
            if is_sensitive_walk_path(&abs, gateway_root)
                || has_reparse_ancestor(root, &rel, &mut dir_cache)
            {
                continue;
            }
            out.push((abs, rel));
        }
        out
    } else {
        if respect_gitignore && has_ancestor_ignore_file(root, &clean_sub) {
            return SearchOutcome::Fallback("gitignore_present");
        }

        let skip_dirs: HashSet<String> = default_skip_dirs_set();
        let nested_ignore = Arc::new(AtomicBool::new(false));
        let nested_ignore_cb = Arc::clone(&nested_ignore);
        let collected: Mutex<Vec<(PathBuf, String)>> = Mutex::new(Vec::new());

        let gw_owned = gateway_root.map(|p| p.to_path_buf());
        let walk_errors = Arc::clone(&read_errors);
        let walker = WalkDir::new(&search_root)
            .skip_hidden(false)
            .follow_links(false)
            .process_read_dir(move |_depth, _path, _state, children| {
                children.retain(|res| {
                    let Ok(entry) = res else {
                        walk_errors.fetch_add(1, Ordering::Relaxed);
                        return false;
                    };
                    let name = entry.file_name().to_string_lossy();
                    let name_lower = name.to_ascii_lowercase();
                    if respect_gitignore
                        && matches!(name_lower.as_str(), ".gitignore" | ".ignore" | ".rgignore")
                    {
                        nested_ignore_cb.store(true, Ordering::Relaxed);
                    }
                    let is_dir = entry.file_type().is_dir();
                    if is_dir && skip_dirs.contains(&name_lower) {
                        return false;
                    }
                    let p = entry.path();
                    if entry.file_type().is_symlink() || is_reparse_point_path(&p) {
                        return false;
                    }
                    if is_sensitive_walk_path(&p, gw_owned.as_deref()) {
                        return false;
                    }
                    true
                });
            });

        for entry_res in walker {
            if respect_gitignore && nested_ignore.load(Ordering::Relaxed) {
                return SearchOutcome::Fallback("gitignore_present");
            }
            let Ok(entry) = entry_res else {
                read_errors.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            // jwalk 把目录读失败挂在目录条目的 read_children_error 上，必须在跳过非文件前计入读错误。
            if entry.read_children_error.is_some() {
                read_errors.fetch_add(1, Ordering::Relaxed);
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let abs = entry.path();
            let Ok(rel_os) = abs.strip_prefix(root) else {
                continue;
            };
            let rel = rel_os.to_string_lossy().replace('\\', "/");
            if !include_assets && is_unity_asset_rel(&rel) {
                continue;
            }
            if let Some((re, match_path)) = &compiled_glob {
                let target_str = if *match_path {
                    abs.strip_prefix(&search_root)
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|_| rel.clone())
                } else {
                    entry.file_name().to_string_lossy().into_owned()
                };
                if !re.is_match(&target_str) {
                    continue;
                }
            }
            collected.lock().unwrap().push((abs, rel));
        }
        if respect_gitignore && nested_ignore.load(Ordering::Relaxed) {
            return SearchOutcome::Fallback("gitignore_present");
        }
        collected.into_inner().unwrap()
    };

    let limit = max_results.max(1);
    let hit_count = AtomicUsize::new(0);
    let truncated = AtomicBool::new(false);

    let mut all_matches: Vec<SearchMatch> = targets
        .par_iter()
        .fold(Vec::new, |mut local: Vec<SearchMatch>, (abs_path, rel)| {
            if mode != SearchOutputMode::Count && hit_count.load(Ordering::Relaxed) >= limit {
                truncated.store(true, Ordering::Relaxed);
                return local;
            }
            if is_sensitive_walk_path(abs_path, gateway_root) {
                return local;
            }
            READ_BUF.with(|cell| {
                let mut buf = cell.borrow_mut();
                match read_safe_bounded(abs_path, max_file_bytes, &mut buf) {
                    Ok(true) => scan_file_bytes(
                        &buf,
                        rel,
                        &matcher,
                        mode,
                        limit,
                        &hit_count,
                        &truncated,
                        &mut local,
                    ),
                    Ok(false) => (),
                    Err(_) => { read_errors.fetch_add(1, Ordering::Relaxed); }

                }
            });
            local
        })
        .reduce(Vec::new, |mut a, b| {
            a.extend(b);
            a
        });

    if mode == SearchOutputMode::Count {
        let mut merged: HashMap<String, usize> = HashMap::new();
        for m in all_matches {
            *merged.entry(m.path).or_insert(0) += m.count;
        }
        let mut out: Vec<SearchMatch> = merged
            .into_iter()
            .map(|(path, count)| SearchMatch {
                path,
                line: 0,
                text: String::new(),
                count,
            })
            .collect();
        out.sort_unstable_by(|a, b| b.count.cmp(&a.count).then_with(|| a.path.cmp(&b.path)));
        let was_trunc = out.len() > limit;
        if was_trunc {
            out.truncate(limit);
        }
        return SearchOutcome::Done(SearchReport {
            matches: out,
            read_errors: read_errors.load(Ordering::Relaxed),
            truncated: was_trunc,
        });
    }

    all_matches.sort_unstable_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line.cmp(&b.line)));
    let over_limit = all_matches.len() > limit;
    if over_limit {
        all_matches.truncate(limit);
    }
    SearchOutcome::Done(SearchReport {
        matches: all_matches,
        read_errors: read_errors.load(Ordering::Relaxed),
        truncated: truncated.load(Ordering::Relaxed) || over_limit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static NEXT_SEARCH_TMP_ID: AtomicU64 = AtomicU64::new(0);

    struct TempSearchRoot {
        dir: PathBuf,
        locked_dirs: Vec<PathBuf>,
    }

    impl TempSearchRoot {
        fn new(tag: &str) -> Self {
            let seq = NEXT_SEARCH_TMP_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "gw_core_search_{tag}_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp search root");
            Self {
                dir,
                locked_dirs: Vec::new(),
            }
        }

        fn path(&self) -> &Path {
            &self.dir
        }

        fn deny_dir_read(&mut self, subdir: &Path) -> bool {
            #[cfg(windows)]
            {
                let status = std::process::Command::new("icacls")
                    .arg(subdir)
                    .args(["/deny", "*S-1-1-0:(R)"])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                if status {
                    self.locked_dirs.push(subdir.to_path_buf());
                }
                status && fs::read_dir(subdir).is_err()
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let ok = fs::set_permissions(subdir, fs::Permissions::from_mode(0o000)).is_ok();
                if ok {
                    self.locked_dirs.push(subdir.to_path_buf());
                }
                ok && fs::read_dir(subdir).is_err()
            }
        }
    }

    impl Drop for TempSearchRoot {
        fn drop(&mut self) {
            for locked in &self.locked_dirs {
                #[cfg(windows)]
                {
                    let _ = std::process::Command::new("icacls")
                        .arg(locked)
                        .args(["/remove:d", "*S-1-1-0"])
                        .output();
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(locked, fs::Permissions::from_mode(0o755));
                }
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn test_candidate_rel_paths_single_file_subpath() {
        let tmp = TempSearchRoot::new("single_sub");
        let pkg = tmp.path().join("pkg");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join("target.py"), "SINGLE_SUBPATH_NEEDLE = 1\n").unwrap();
        fs::write(pkg.join("other.py"), "SINGLE_SUBPATH_NEEDLE = 2\n").unwrap();

        let candidates = vec!["pkg\\target.py".to_string(), "./pkg/other.py".to_string()];
        for glob in [None, Some("*.py"), Some("pkg/*.py")] {
            match search_files_impl(
                tmp.path(),
                None,
                "SINGLE_SUBPATH_NEEDLE",
                Some("pkg/target.py"),
                false,
                true,
                true,
                glob,
                10,
                1024 * 1024,
                SearchOutputMode::Content,
                Some(&candidates),
                false,
            ) {
                SearchOutcome::Done(report) => {
                    let paths: Vec<&str> = report.matches.iter().map(|m| m.path.as_str()).collect();
                    assert_eq!(paths, vec!["pkg/target.py"], "glob={glob:?}");
                    assert_eq!(report.read_errors, 0);
                }
                SearchOutcome::Fallback(reason) => panic!("unexpected fallback: {reason}"),
            }
        }
    }

    #[test]
    fn test_walk_counts_directory_read_children_error() {
        let mut tmp = TempSearchRoot::new("dir_err");
        fs::write(tmp.path().join("ok.txt"), "WALK_DIR_NEEDLE = 1\n").unwrap();
        let locked = tmp.path().join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(locked.join("hidden.txt"), "WALK_DIR_NEEDLE = 2\n").unwrap();

        assert!(
            tmp.deny_dir_read(&locked),
            "test requires unreadable directory to exercise jwalk read_children_error"
        );

        match search_files_impl(
            tmp.path(),
            None,
            "WALK_DIR_NEEDLE",
            None,
            false,
            true,
            true,
            None,
            10,
            1024 * 1024,
            SearchOutputMode::Content,
            None,
            false,
        ) {
            SearchOutcome::Done(report) => {
                assert!(
                    report.read_errors >= 1,
                    "expected directory read error to be counted, got {}",
                    report.read_errors
                );
                let paths: Vec<&str> = report.matches.iter().map(|m| m.path.as_str()).collect();
                assert_eq!(paths, vec!["ok.txt"]);
            }
            SearchOutcome::Fallback(reason) => panic!("unexpected fallback: {reason}"),
        }
    }

    #[test]
    fn test_search_respect_gitignore_checks_intermediate_ancestors_for_subpath() {
        let tmp = TempSearchRoot::new("ancestor_gitignore");
        let deep = tmp.path().join("pkg").join("sub").join("leaf");
        fs::create_dir_all(&deep).unwrap();
        // 仅在中间祖先目录 pkg/ 下放置 .gitignore，根目录与 leaf 目录均无忽略文件
        fs::write(tmp.path().join("pkg").join(".gitignore"), "*.log\n").unwrap();
        fs::write(deep.join("main.rs"), "ANCESTOR_IGNORE_NEEDLE = 1\n").unwrap();

        match search_files_impl(
            tmp.path(),
            None,
            "ANCESTOR_IGNORE_NEEDLE",
            Some("pkg/sub/leaf"),
            false,
            true,
            true,
            None,
            10,
            1024 * 1024,
            SearchOutputMode::Content,
            None,
            true,
        ) {
            SearchOutcome::Fallback(reason) => assert_eq!(reason, "gitignore_present"),
            SearchOutcome::Done(_) => panic!("expected gitignore_present fallback"),
        }

        // 关闭 respect_gitignore 时应正常返回命中
        match search_files_impl(
            tmp.path(),
            None,
            "ANCESTOR_IGNORE_NEEDLE",
            Some("pkg/sub/leaf"),
            false,
            true,
            true,
            None,
            10,
            1024 * 1024,
            SearchOutputMode::Content,
            None,
            false,
        ) {
            SearchOutcome::Done(report) => {
                let paths: Vec<&str> = report.matches.iter().map(|m| m.path.as_str()).collect();
                assert_eq!(paths, vec!["pkg/sub/leaf/main.rs"]);
            }
            SearchOutcome::Fallback(reason) => panic!("unexpected fallback: {reason}"),
        }
    }

    #[test]
    fn test_candidate_rel_paths_rejects_traversal_and_absolute_paths() {
        let tmp = TempSearchRoot::new("reject_escape");
        let outside = TempSearchRoot::new("reject_escape_outside");
        let secret_file = outside.path().join("secret.txt");
        fs::write(&secret_file, "ESCAPE_NEEDLE = 1\n").unwrap();
        fs::write(tmp.path().join("safe.txt"), "ESCAPE_NEEDLE = 2\n").unwrap();

        let candidates = vec![
            "../secret.txt".to_string(),
            "sub/../../secret.txt".to_string(),
            secret_file.to_string_lossy().into_owned(),
            "/etc/passwd".to_string(),
            concat!("C", ":\\work\\outside.txt").to_string(),
            "safe.txt".to_string(),
        ];

        match search_files_impl(
            tmp.path(),
            None,
            "ESCAPE_NEEDLE",
            None,
            false,
            true,
            true,
            None,
            10,
            1024 * 1024,
            SearchOutputMode::Content,
            Some(&candidates),
            false,
        ) {
            SearchOutcome::Done(report) => {
                let paths: Vec<&str> = report.matches.iter().map(|m| m.path.as_str()).collect();
                assert_eq!(paths, vec!["safe.txt"]);
            }
            SearchOutcome::Fallback(reason) => panic!("unexpected fallback: {reason}"),
        }
    }

    #[cfg(windows)]
    fn create_dir_link(link: &Path, target: &Path) -> bool {
        std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[cfg(not(windows))]
    fn create_dir_link(link: &Path, target: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }

    #[test]
    fn test_candidate_rel_paths_blocks_reparse_parent_dir() {
        let tmp = TempSearchRoot::new("reparse_parent");
        let outside = TempSearchRoot::new("reparse_parent_outside");
        fs::write(outside.path().join("secret.txt"), "REPARSE_ESCAPE_NEEDLE = 1\n").unwrap();
        fs::write(tmp.path().join("safe.txt"), "REPARSE_ESCAPE_NEEDLE = 2\n").unwrap();

        let linked = tmp.path().join("linked");
        assert!(
            create_dir_link(&linked, outside.path()),
            "failed to create directory junction/symlink for regression test"
        );

        let candidates = vec!["linked/secret.txt".to_string(), "safe.txt".to_string()];
        let outcome = search_files_impl(
            tmp.path(),
            None,
            "REPARSE_ESCAPE_NEEDLE",
            None,
            false,
            true,
            true,
            None,
            10,
            1024 * 1024,
            SearchOutputMode::Content,
            Some(&candidates),
            false,
        );
        // 清理前先移除 junction/symlink，避免 remove_dir_all 触及外部目录
        let _ = fs::remove_dir(&linked).or_else(|_| fs::remove_file(&linked));

        match outcome {
            SearchOutcome::Done(report) => {
                let paths: Vec<&str> = report.matches.iter().map(|m| m.path.as_str()).collect();
                assert_eq!(paths, vec!["safe.txt"]);
            }
            SearchOutcome::Fallback(reason) => panic!("unexpected fallback: {reason}"),
        }
    }

    #[test]
    fn test_search_rejects_invalid_subpath_fail_closed() {
        let tmp = TempSearchRoot::new("invalid_sub");
        fs::write(tmp.path().join("safe.txt"), "SUB_NEEDLE = 1\n").unwrap();

        for bad in ["../outside", "sub/../../outside", "/etc/passwd", "/", "\\", concat!("C", ":\\work"), "src\0a"] {
            match search_files_impl(
                tmp.path(),
                None,
                "SUB_NEEDLE",
                Some(bad),
                false,
                true,
                true,
                None,
                10,
                1024 * 1024,
                SearchOutputMode::Content,
                None,
                false,
            ) {
                SearchOutcome::Fallback(reason) => assert_eq!(reason, "invalid_subpath", "bad={bad:?}"),
                SearchOutcome::Done(_) => panic!("expected invalid_subpath fallback for {bad:?}"),
            }
        }

        for cur in [".", "./", ".\\", "   ", ""] {
            match search_files_impl(
                tmp.path(),
                None,
                "SUB_NEEDLE",
                Some(cur),
                false,
                true,
                true,
                None,
                10,
                1024 * 1024,
                SearchOutputMode::Content,
                None,
                false,
            ) {
                SearchOutcome::Done(report) => {
                    assert_eq!(report.matches.len(), 1, "cur={cur:?}");
                }
                SearchOutcome::Fallback(reason) => panic!("unexpected fallback for {cur:?}: {reason}"),
            }
        }
    }

    #[test]
    fn test_sanitize_line_redacts_secret_crossing_4096_boundary() {
        let secret = format!("{}{}", "ghp_", "1234567890abcdef1234567890");
        // 前缀 + 空格共 4085 字节，密钥跨 4096 边界且具备词边界
        let line = format!("{} {}", "A".repeat(4084), secret);
        let out = sanitize_line(line.as_bytes());
        assert!(
            out.chars().count() <= SINGLE_LINE_MAX_CHARS,
            "sanitized line must be capped at {} chars",
            SINGLE_LINE_MAX_CHARS
        );
        assert!(
            !out.contains("ghp_123456"),
            "cross-boundary secret must be redacted before truncation, got tail={:?}",
            &out[out.len().saturating_sub(32)..]
        );
        assert!(
            out.contains("[REDACTED]"),
            "expected [REDACTED] placeholder in sanitized line"
        );
    }
}
