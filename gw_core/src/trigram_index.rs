// === FILE: gw_core/src/trigram_index.rs ===
// 常驻内存 Trigram 倒排索引（零新增外部 crate 依赖）：
// - 按项目维护 HashMap<u32, Vec<u32>>（ASCII 小写 3-byte trigram -> 有序 doc_id 列表）
// - 内置有界内存内容池（默认 64 MB/项目）：命中候选文档零磁盘 I/O 直接切片扫描，超预算文档按需安全读盘
// - 支持 O(1) tombstone 增量更新（RYOW）与即时项目驱逐（trigram_evict），零内存/句柄泄露

use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use crate::path_sec::{has_reparse_ancestor, is_sensitive_walk_path};
use crate::search_native::{
    build_matcher, compile_glob, is_unity_asset_rel, read_safe_bounded, scan_file_bytes,
    SearchMatch, SearchOutcome, SearchOutputMode, SearchReport,
};

const DEFAULT_MAX_CONTENT_POOL_BYTES: usize = 64 * 1024 * 1024;
const MAX_TRIGRAMS_PER_FILE: usize = 65_536;

struct DocEntry {
    rel_path: String,
    abs_path: PathBuf,
    is_unity_asset: bool,
    alive: bool,
    content: Option<Vec<u8>>,
}

struct ProjectTrigramIndex {
    root: PathBuf,
    docs: Vec<DocEntry>,
    path_to_id: HashMap<String, u32>,
    postings: HashMap<u32, Vec<u32>>,
    // 截断文档没有完整的 posting，必须无条件进入精确匹配。
    unpruned: Vec<u32>,
    paths: HashSet<String>,
    gateway_root: Option<PathBuf>,
    max_file_bytes: u64,
    read_errors: usize,
    cached_bytes: usize,
    max_cached_bytes: usize,
}

#[derive(Debug, Clone, Default)]
pub struct TrigramStats {
    pub projects: usize,
    pub total_docs: usize,
    pub alive_docs: usize,
    pub total_trigrams: usize,
    pub cached_content_bytes: usize,
}

// 跨项目写入最多使并发冷建不被缓存，避免为已驱逐的项目保留版本表。
static BUILD_EPOCH: AtomicUsize = AtomicUsize::new(0);
static REGISTRY: OnceLock<RwLock<HashMap<String, Arc<RwLock<ProjectTrigramIndex>>>>> =
    OnceLock::new();

fn registry() -> &'static RwLock<HashMap<String, Arc<RwLock<ProjectTrigramIndex>>>> {
    REGISTRY.get_or_init(|| RwLock::new(HashMap::new()))
}

fn normalize_root_key(root: &Path) -> String {
    let raw = root.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_end_matches('/');
    #[cfg(windows)]
    {
        trimmed.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        trimmed.to_string()
    }
}

/// 统一把候选与增量相对路径归一化为 `/` 分隔并剥离 `.` 段；
/// 显式拒绝包含 `..` 段、绝对路径或驱动器前缀的输入（返回空串由调用方跳过），防止 root.join 越界。
pub(crate) fn normalize_rel_path(raw: &str) -> String {
    if raw.is_empty() || raw.contains('\0') {
        return String::new();
    }
    let bytes = raw.as_bytes();
    if bytes[0] == b'/' || bytes[0] == b'\\' {
        return String::new();
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return String::new();
    }
    for comp in Path::new(raw).components() {
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir
        ) {
            return String::new();
        }
    }
    let replaced = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return String::new();
        }
        parts.push(seg);
    }
    parts.join("/")
}

/// 区分未传/空白 subpath（返回 Ok("")）与合法根目录 `.`/`./`（返回 Ok("")），
/// 以及非空但规范化后非法（含 `..`、绝对路径、盘符、NUL 等，fail-closed 返回 Err）。
pub(crate) fn resolve_subpath(subpath: Option<&str>) -> Result<String, &'static str> {
    let Some(raw) = subpath else {
        return Ok(String::new());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let norm = normalize_rel_path(trimmed).trim_matches('/').to_string();
    if norm.is_empty() {
        let normalized_slashes = trimmed.replace('\\', "/");
        let segs: Vec<&str> = normalized_slashes.split('/').collect();
        let is_cur_dir = !trimmed.contains('\0')
            && !trimmed.starts_with('/')
            && !trimmed.starts_with('\\')
            && segs.iter().all(|&seg| seg.is_empty() || seg == ".")
            && segs.iter().any(|&seg| seg == ".");
        if is_cur_dir {
            return Ok(String::new());
        }
        return Err("invalid_subpath");
    }
    Ok(norm)
}

#[inline]
fn pack_trigram(b0: u8, b1: u8, b2: u8) -> u32 {
    ((b0.to_ascii_lowercase() as u32) << 16)
        | ((b1.to_ascii_lowercase() as u32) << 8)
        | (b2.to_ascii_lowercase() as u32)
}

fn extract_unique_trigrams(bytes: &[u8]) -> Vec<u32> {
    if bytes.len() < 3 {
        return Vec::new();
    }
    let mut tris = Vec::with_capacity((bytes.len() / 2).min(4096));
    for w in bytes.windows(3) {
        tris.push(pack_trigram(w[0], w[1], w[2]));
    }
    tris.sort_unstable();
    tris.dedup();
    tris.truncate(MAX_TRIGRAMS_PER_FILE + 1);
    tris
}

/// 从字面量或简单正则中提取用于 Trigram 剪枝的必然出现的 3-byte 序列。
/// 返回 None 表示无法安全剪枝（例如短串 <3 字节或含顶层分支 `|`），由调用方回退全扫。
fn extract_query_trigrams(pattern: &str, is_regex: bool) -> Option<Vec<u32>> {
    if !is_regex {
        let bytes = pattern.as_bytes();
        if bytes.len() < 3 {
            return None;
        }
        let mut tris = Vec::with_capacity(bytes.len() - 2);
        for w in bytes.windows(3) {
            tris.push(pack_trigram(w[0], w[1], w[2]));
        }
        tris.sort_unstable();
        tris.dedup();
        return if tris.is_empty() { None } else { Some(tris) };
    }

    // 只取确定必需的前缀。分支、内联模式与不确定的转义交由同一候选集精确搜索。
    if pattern.contains("(?") {
        return None;
    }
    // 顶层分支可以完全跳过前缀，括号内的分支则不会。转义或字符类使深度不确定时回退。
    if pattern.contains('|') {
        let mut depth = 0usize;
        for ch in pattern.chars() {
            match ch {
                '[' | '\\' => return None,
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                '|' if depth == 0 => return None,
                _ => (),
            }
        }
    }
    let mut prefix = String::new();
    let mut chars = pattern.strip_prefix('^').unwrap_or(pattern).chars().peekable();
    while let Some(ch) = chars.next() {
        if r"\.^$*+?()[]{}|".contains(ch) || matches!(chars.peek(), Some('*' | '?' | '{')) {
            break;
        }
        prefix.push(ch);
    }
    extract_query_trigrams(&prefix, false)
}

/// 两个升序 doc_id 切片求交（悬殊长度时用二分跃进，相近长度时双指针）
fn intersect_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if small.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(small.len().min(256));
    if large.len() > small.len().saturating_mul(16) {
        let mut lo = 0usize;
        for &val in small {
            match large[lo..].binary_search(&val) {
                Ok(pos) => {
                    out.push(val);
                    lo += pos + 1;
                    if lo >= large.len() {
                        break;
                    }
                }
                Err(pos) => {
                    lo += pos;
                    if lo >= large.len() {
                        break;
                    }
                }
            }
        }
    } else {
        let (mut i, mut j) = (0usize, 0usize);
        while i < small.len() && j < large.len() {
            let va = small[i];
            let vb = large[j];
            if va == vb {
                out.push(va);
                i += 1;
                j += 1;
            } else if va < vb {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    out
}

fn build_project_index(
    root: &Path,
    gateway_root: Option<&Path>,
    candidate_rel_paths: &[String],
    max_file_bytes: u64,
) -> ProjectTrigramIndex {
    struct ParsedDoc {
        rel_path: String,
        abs_path: PathBuf,
        is_unity_asset: bool,
        bytes: Vec<u8>,
        trigrams: Vec<u32>,
    }

    // 归一化并去重候选路径，保证 docs / path_to_id / paths 使用同一规范键且不重复解析同一文件。
    let normalized_paths: HashSet<String> = candidate_rel_paths
        .iter()
        .map(|raw| normalize_rel_path(raw))
        .filter(|rel| !rel.is_empty())
        .collect();
    let mut unique_rels: Vec<String> = normalized_paths.iter().cloned().collect();
    unique_rels.sort_unstable();

    let read_errors = AtomicUsize::new(0);
    let parsed: Vec<ParsedDoc> = unique_rels
        .par_iter()
        .map_init(HashMap::new, |dir_cache, rel| {
            let abs = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
            if is_sensitive_walk_path(&abs, gateway_root)
                || has_reparse_ancestor(root, rel, dir_cache)
            {
                return None;
            }
            let mut buf = Vec::new();
            match read_safe_bounded(&abs, max_file_bytes, &mut buf) {
                Ok(true) => (),
                Ok(false) => return None,
                Err(_) => {
                    read_errors.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
            let trigrams = extract_unique_trigrams(&buf);
            let is_asset = is_unity_asset_rel(rel);
            Some(ParsedDoc {
                rel_path: rel.clone(),
                abs_path: abs,
                is_unity_asset: is_asset,
                bytes: buf,
                trigrams,
            })
        })
        .flatten()
        .collect();

    let mut unpruned = Vec::new();
    let mut docs = Vec::with_capacity(parsed.len());
    let mut path_to_id = HashMap::with_capacity(parsed.len());
    let mut postings: HashMap<u32, Vec<u32>> = HashMap::with_capacity(4096);
    let mut cached_bytes = 0usize;
    let max_cached_bytes = DEFAULT_MAX_CONTENT_POOL_BYTES;

    for item in parsed {
        let doc_id = docs.len() as u32;
        if item.trigrams.len() > MAX_TRIGRAMS_PER_FILE {
            unpruned.push(doc_id);
        }
        for tri in item.trigrams.into_iter().take(MAX_TRIGRAMS_PER_FILE) {
            postings.entry(tri).or_default().push(doc_id);
        }
        let len = item.bytes.len();
        let content = if cached_bytes.saturating_add(len) <= max_cached_bytes {
            cached_bytes += len;
            Some(item.bytes)
        } else {
            None
        };
        path_to_id.insert(item.rel_path.clone(), doc_id);
        docs.push(DocEntry {
            rel_path: item.rel_path,
            abs_path: item.abs_path,
            is_unity_asset: item.is_unity_asset,
            alive: true,
            content,
        });
    }

    ProjectTrigramIndex {
        root: root.to_path_buf(),
        docs,
        path_to_id,
        postings,
        unpruned,
        paths: normalized_paths,
        gateway_root: gateway_root.map(Path::to_owned),
        max_file_bytes,
        read_errors: read_errors.into_inner(),
        cached_bytes,
        max_cached_bytes,
    }
}

fn finalize_built_index(
    key: String,
    epoch: usize,
    built: Arc<RwLock<ProjectTrigramIndex>>,
) -> Option<Arc<RwLock<ProjectTrigramIndex>>> {
    // 缺页或建树期间的增量/驱逐不能污染后续查询；即使存在读错误也须校验 epoch，避免返回陈旧构建结果。
    if built.read().ok()?.read_errors == 0 {
        let mut guard = registry().write().ok()?;
        if BUILD_EPOCH.load(Ordering::Acquire) != epoch {
            return None;
        }
        guard.insert(key, Arc::clone(&built));
    } else if BUILD_EPOCH.load(Ordering::Acquire) != epoch {
        return None;
    }
    Some(built)
}

fn get_or_build_index(
    root: &Path,
    gateway_root: Option<&Path>,
    candidate_rel_paths: Option<&[String]>,
    max_file_bytes: u64,
) -> Option<Arc<RwLock<ProjectTrigramIndex>>> {
    let key = normalize_root_key(root);
    let epoch = BUILD_EPOCH.load(Ordering::Acquire);
    let normalized_rels: Option<HashSet<String>> = candidate_rel_paths.map(|rels| {
        rels.iter()
            .map(|raw| normalize_rel_path(raw))
            .filter(|rel| !rel.is_empty())
            .collect()
    });
    if let Some(existing) = registry().read().ok()?.get(&key).cloned() {
        let idx = existing.read().ok()?;
        // 过滤规则、大小上限或归一化去重后的候选路径集合改变后，不能复用其他查询的文件范围。
        if idx.max_file_bytes == max_file_bytes
            && idx.gateway_root.as_deref() == gateway_root
            && normalized_rels
                .as_ref()
                .is_none_or(|rels| *rels == idx.paths)
        {
            return Some(Arc::clone(&existing));
        }
    }
    let rels = candidate_rel_paths?;
    let built = Arc::new(RwLock::new(build_project_index(
        root,
        gateway_root,
        rels,
        max_file_bytes,
    )));
    finalize_built_index(key, epoch, built)
}

#[allow(clippy::too_many_arguments)]
pub fn trigram_search_impl(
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
    _respect_gitignore: bool,
) -> SearchOutcome {
    // UTF-8 字节索引只做 ASCII 折叠，正则中的 K/S 还可能匹配 K/ſ。
    if !case_sensitive && !pattern.is_ascii() {
        return SearchOutcome::Fallback("no_trigram_anchor");
    }
    let Some(query_tris) = extract_query_trigrams(pattern, is_regex) else {
        return SearchOutcome::Fallback("no_trigram_anchor");
    };
    if !case_sensitive && is_regex && query_tris.iter().any(|tri| {
        let bytes = tri.to_be_bytes();
        bytes.contains(&b'k') || bytes.contains(&b's')
    }) {
        return SearchOutcome::Fallback("no_trigram_anchor");
    }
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
    let Some(idx_arc) = get_or_build_index(root, gateway_root, candidate_rel_paths, max_file_bytes)
    else {
        return SearchOutcome::Fallback("trigram_not_indexed");
    };
    let sub_prefix = if clean_sub.is_empty() {
        String::new()
    } else {
        format!("{clean_sub}/")
    };

    let Ok(idx) = idx_arc.read() else {
        return SearchOutcome::Fallback("trigram_lock_poisoned");
    };

    let mut lists: Vec<&[u32]> = query_tris.iter()
        .map(|tri| idx.postings.get(tri).map(Vec::as_slice).unwrap_or_default())
        .collect();
    lists.sort_unstable_by_key(|l| l.len());
    let mut candidates: Vec<u32> = lists[0].to_vec();
    for pl in &lists[1..] {
        if candidates.is_empty() {
            break;
        }
        candidates = intersect_sorted(&candidates, pl);
    }
    if !idx.unpruned.is_empty() {
        candidates.extend_from_slice(&idx.unpruned);
        candidates.sort_unstable();
        candidates.dedup();
    }
    let read_errors = AtomicUsize::new(idx.read_errors);

    // 3. 过滤存活状态、subpath、assets、glob、敏感路径并精确扫描
    let limit = max_results.max(1);
    let hit_count = AtomicUsize::new(0);
    let truncated = AtomicBool::new(false);

    let filtered_ids: Vec<u32> = candidates
        .into_iter()
        .filter(|&doc_id| {
            let Some(doc) = idx.docs.get(doc_id as usize) else {
                return false;
            };
            if !doc.alive {
                return false;
            }
            if !include_assets && doc.is_unity_asset {
                return false;
            }
            if !clean_sub.is_empty()
                && doc.rel_path != clean_sub
                && !doc.rel_path.starts_with(&sub_prefix)
            {
                return false;
            }
            if let Some((re, match_path)) = &compiled_glob {
                let target_str = if *match_path {
                    if sub_prefix.is_empty() {
                        doc.rel_path.as_str()
                    } else if doc.rel_path.starts_with(&sub_prefix) {
                        &doc.rel_path[sub_prefix.len()..]
                    } else {
                        doc.rel_path.as_str()
                    }
                } else {
                    doc.rel_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(doc.rel_path.as_str())
                };
                if !re.is_match(target_str) {
                    return false;
                }
            }
            !is_sensitive_walk_path(&doc.abs_path, gateway_root)
        })
        .collect();

    let scan_one = |doc_id: u32,
                    local: &mut Vec<SearchMatch>,
                    scratch: &mut Vec<u8>,
                    dir_cache: &mut HashMap<PathBuf, bool>| {
        if mode != SearchOutputMode::Count && hit_count.load(Ordering::Relaxed) >= limit {
            truncated.store(true, Ordering::Relaxed);
            return;
        }
        let doc = &idx.docs[doc_id as usize];
        if let Some(ref mem_bytes) = doc.content {
            scan_file_bytes(
                mem_bytes,
                &doc.rel_path,
                &matcher,
                mode,
                limit,
                &hit_count,
                &truncated,
                local,
            );
        } else {
            if has_reparse_ancestor(&idx.root, &doc.rel_path, dir_cache) {
                return;
            }
            match read_safe_bounded(&doc.abs_path, max_file_bytes, scratch) {
                Ok(true) => (),
                Ok(false) => return,
                Err(_) => {
                    read_errors.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
            scan_file_bytes(
                scratch,
                &doc.rel_path,
                &matcher,
                mode,
                limit,
                &hit_count,
                &truncated,
                local,
            );
        }
    };

    let mut all_matches: Vec<SearchMatch> = if filtered_ids.len() <= 32 {
        let mut local = Vec::new();
        let mut scratch = Vec::new();
        let mut dir_cache = HashMap::new();
        for doc_id in filtered_ids {
            scan_one(doc_id, &mut local, &mut scratch, &mut dir_cache);
        }
        local
    } else {
        filtered_ids
            .par_iter()
            .fold(
                || (Vec::new(), Vec::new(), HashMap::new()),
                |(mut local, mut scratch, mut dir_cache), &doc_id| {
                    scan_one(doc_id, &mut local, &mut scratch, &mut dir_cache);
                    (local, scratch, dir_cache)
                },
            )
            .map(|(local, _, _)| local)
            .reduce(Vec::new, |mut a, b| {
                a.extend(b);
                a
            })
    };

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
            read_errors: read_errors.into_inner(),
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
        read_errors: read_errors.into_inner(),
        truncated: truncated.load(Ordering::Relaxed) || over_limit,
    })
}

pub fn trigram_update_impl(
    root: &Path,
    changed_rel_paths: &[String],
    deleted_rel_paths: &[String],
    max_file_bytes: u64,
    gateway_root: Option<&Path>,
) -> bool {
    let key = normalize_root_key(root);
    let idx_arc = {
        let Ok(guard) = registry().read() else {
            return false;
        };
        let Some(found) = guard.get(&key) else {
            return false;
        };
        // 仅在目标项目确有索引时才推进全局 BUILD_EPOCH，避免无关更新作废并发冷建。
        BUILD_EPOCH.fetch_add(1, Ordering::Release);
        Arc::clone(found)
    };

    let Ok(mut idx) = idx_arc.write() else {
        return false;
    };

    if idx.max_file_bytes != max_file_bytes {
        drop(idx);
        trigram_evict_impl(&root.to_string_lossy());
        return false;
    }
    let mark_dead = |idx: &mut ProjectTrigramIndex, rel: &str| {
        if let Some(old_id) = idx.path_to_id.remove(rel) {
            if let Some(entry) = idx.docs.get_mut(old_id as usize) {
                entry.alive = false;
                if let Some(buf) = entry.content.take() {
                    idx.cached_bytes = idx.cached_bytes.saturating_sub(buf.len());
                }
            }
            // 同步清理 unpruned 中的死 ID，防止大文件反复增量更新积累失效文档编号。
            idx.unpruned.retain(|&id| id != old_id);
        }
    };

    for raw in deleted_rel_paths {
        let rel = normalize_rel_path(raw);
        if !rel.is_empty() {
            mark_dead(&mut idx, &rel);
            idx.paths.remove(&rel);
        }
    }

    let mut scratch = Vec::new();
    let mut dir_cache: HashMap<PathBuf, bool> = HashMap::new();
    for raw in changed_rel_paths {
        let rel = normalize_rel_path(raw);
        if rel.is_empty() {
            continue;
        }
        mark_dead(&mut idx, &rel);

        idx.paths.insert(rel.clone());
        let abs = idx.root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if is_sensitive_walk_path(&abs, gateway_root.or(idx.gateway_root.as_deref()))
            || has_reparse_ancestor(&idx.root, &rel, &mut dir_cache)
        {
            continue;
        }
        match read_safe_bounded(&abs, max_file_bytes, &mut scratch) {
            Ok(true) => (),
            Ok(false) => continue,
            Err(_) => {
                drop(idx);
                trigram_evict_impl(&root.to_string_lossy());
                return false;
            }
        }
        let tris = extract_unique_trigrams(&scratch);
        let new_id = idx.docs.len() as u32;
        if tris.len() > MAX_TRIGRAMS_PER_FILE {
            idx.unpruned.push(new_id);
        }
        for tri in tris.into_iter().take(MAX_TRIGRAMS_PER_FILE) {
            idx.postings.entry(tri).or_default().push(new_id);
        }
        let len = scratch.len();
        let content = if idx.cached_bytes.saturating_add(len) <= idx.max_cached_bytes {
            idx.cached_bytes += len;
            Some(scratch.clone())
        } else {
            None
        };
        let is_asset = is_unity_asset_rel(&rel);
        idx.path_to_id.insert(rel.clone(), new_id);
        idx.docs.push(DocEntry {
            rel_path: rel,
            abs_path: abs,
            is_unity_asset: is_asset,
            alive: true,
            content,
        });
    }
    true
}

pub fn trigram_evict_impl(root: &str) -> bool {
    let Ok(mut guard) = registry().write() else {
        return false;
    };
    BUILD_EPOCH.fetch_add(1, Ordering::Release);
    if root.trim().is_empty() {
        let had = !guard.is_empty();
        guard.clear();
        return had;
    }
    let key = normalize_root_key(Path::new(root));
    guard.remove(&key).is_some()
}

pub fn trigram_stats_impl() -> TrigramStats {
    let Ok(guard) = registry().read() else {
        return TrigramStats::default();
    };
    let mut stats = TrigramStats {
        projects: guard.len(),
        ..Default::default()
    };
    for idx_arc in guard.values() {
        if let Ok(idx) = idx_arc.read() {
            stats.total_docs += idx.docs.len();
            stats.alive_docs += idx.path_to_id.len();
            stats.total_trigrams += idx.postings.len();
            stats.cached_content_bytes += idx.cached_bytes;
        }
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicU64;
    use std::sync::Mutex;

    static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);
    // BUILD_EPOCH 与 REGISTRY 为进程级全局状态，并行单测须串行化以避免跨用例 epoch 干扰。
    static TEST_EPOCH_LOCK: Mutex<()> = Mutex::new(());

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "gw_core_trigram_{tag}_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp root");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = trigram_evict_impl(&self.0.to_string_lossy());
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_unpruned_payload(tag: &str) -> Vec<u8> {
        // 生成超过 MAX_TRIGRAMS_PER_FILE (65536) 个不同 ASCII 三元组的确定性样本
        let mut out = Vec::with_capacity(180_032);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..180_000 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let byte = 33 + ((state >> 33) % 90) as u8;
            out.push(byte);
        }
        out.extend_from_slice(format!("\n{tag}\n").as_bytes());
        out
    }

    #[test]
    fn test_normalize_rel_path_cache_hit_and_incremental_delete() {
        let _serial = TEST_EPOCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempRoot::new("norm_cache");
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("alpha.rs"), "const ALPHA_NEEDLE: &str = \"ok\";\n").unwrap();
        fs::write(src.join("beta.rs"), "const BETA_NEEDLE: &str = \"bye\";\n").unwrap();

        let initial_candidates = vec![
            "./src\\alpha.rs".to_string(),
            "src/alpha.rs".to_string(),
            "././src\\beta.rs".to_string(),
        ];
        let idx1 = get_or_build_index(tmp.path(), None, Some(&initial_candidates), 1024 * 1024)
            .expect("build initial index");
        {
            let guard = idx1.read().unwrap();
            assert_eq!(guard.docs.len(), 2);
            assert_eq!(guard.paths.len(), 2);
            assert!(guard.paths.contains("src/alpha.rs"));
            assert!(guard.paths.contains("src/beta.rs"));
        }

        // 不同分隔符、前导 ./ 与重复项应命中同一缓存，不触发冷建
        let mixed_candidates = vec![
            "src\\beta.rs".to_string(),
            "./src/alpha.rs".to_string(),
            "src/beta.rs".to_string(),
        ];
        let idx2 = get_or_build_index(tmp.path(), None, Some(&mixed_candidates), 1024 * 1024)
            .expect("hit cached index");
        assert!(Arc::ptr_eq(&idx1, &idx2));

        // 增量删除含 ./ 与反斜杠的路径，应干净剔除 path_to_id 与 paths
        assert!(trigram_update_impl(
            tmp.path(),
            &[],
            &["./src\\beta.rs".to_string()],
            1024 * 1024,
            None,
        ));
        {
            let guard = idx1.read().unwrap();
            assert!(!guard.paths.contains("src/beta.rs"));
            assert!(!guard.path_to_id.contains_key("src/beta.rs"));
            assert_eq!(guard.paths.len(), 1);
        }

        let remaining = vec!["src\\alpha.rs".to_string()];
        let idx3 = get_or_build_index(tmp.path(), None, Some(&remaining), 1024 * 1024)
            .expect("still hit cache after delete");
        assert!(Arc::ptr_eq(&idx1, &idx3));

        match trigram_search_impl(
            tmp.path(),
            None,
            "BETA_NEEDLE",
            None,
            false,
            true,
            true,
            None,
            10,
            1024 * 1024,
            SearchOutputMode::Content,
            Some(&remaining),
            false,
        ) {
            SearchOutcome::Done(report) => assert!(report.matches.is_empty()),
            SearchOutcome::Fallback(reason) => panic!("unexpected fallback: {reason}"),
        }
    }

    #[test]
    fn test_read_errors_build_rejects_stale_epoch() {
        let _serial = TEST_EPOCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempRoot::new("stale_epoch");
        fs::write(tmp.path().join("present.txt"), "present_needle\n").unwrap();
        let candidates = vec!["present.txt".to_string(), "missing.txt".to_string()];
        let key = normalize_root_key(tmp.path());

        let epoch_fresh = BUILD_EPOCH.load(Ordering::Acquire);
        let built_fresh = Arc::new(RwLock::new(build_project_index(
            tmp.path(),
            None,
            &candidates,
            1024 * 1024,
        )));
        assert_eq!(built_fresh.read().unwrap().read_errors, 1);
        // epoch 未变化时可返回本次临时结果，但不得写入全局缓存
        assert!(finalize_built_index(key.clone(), epoch_fresh, Arc::clone(&built_fresh)).is_some());
        assert!(!registry().read().unwrap().contains_key(&key));

        // 模拟建树期间发生驱逐/更新导致 BUILD_EPOCH 前进：即使 read_errors > 0 也必须拒绝返回陈旧构建
        let epoch_before = BUILD_EPOCH.load(Ordering::Acquire);
        let built_stale = Arc::new(RwLock::new(build_project_index(
            tmp.path(),
            None,
            &candidates,
            1024 * 1024,
        )));
        let _ = trigram_evict_impl(&tmp.path().to_string_lossy());
        assert!(finalize_built_index(key, epoch_before, built_stale).is_none());
    }

    #[test]
    fn test_mark_dead_removes_stale_unpruned_ids() {
        let _serial = TEST_EPOCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempRoot::new("unpruned_gc");
        let huge_path = tmp.path().join("huge.txt");
        fs::write(&huge_path, make_unpruned_payload("UNPRUNED_V0")).unwrap();

        let candidates = vec!["huge.txt".to_string()];
        let idx = get_or_build_index(tmp.path(), None, Some(&candidates), 2 * 1024 * 1024)
            .expect("build huge index");
        assert_eq!(idx.read().unwrap().unpruned.len(), 1);

        for ver in ["UNPRUNED_V1", "UNPRUNED_V2", "UNPRUNED_V3"] {
            fs::write(&huge_path, make_unpruned_payload(ver)).unwrap();
            assert!(trigram_update_impl(
                tmp.path(),
                &["./huge.txt".to_string()],
                &[],
                2 * 1024 * 1024,
                None,
            ));
            let guard = idx.read().unwrap();
            assert_eq!(guard.unpruned.len(), 1, "dead doc_id must not accumulate");
            let live_id = guard.unpruned[0] as usize;
            assert!(guard.docs[live_id].alive);
        }

        assert!(trigram_update_impl(
            tmp.path(),
            &[],
            &["huge.txt".to_string()],
            2 * 1024 * 1024,
            None,
        ));
        assert!(idx.read().unwrap().unpruned.is_empty());
    }

    #[test]
    fn test_normalize_rel_path_rejects_parent_absolute_and_drive_prefix() {
        assert_eq!(normalize_rel_path("./src\\alpha.rs"), "src/alpha.rs");
        assert_eq!(normalize_rel_path("src/./sub/a.rs"), "src/sub/a.rs");
        assert_eq!(normalize_rel_path("src/..hidden/file.rs"), "src/..hidden/file.rs");

        assert_eq!(normalize_rel_path("../outside.rs"), "");
        assert_eq!(normalize_rel_path("src/../outside.rs"), "");
        assert_eq!(normalize_rel_path("src\\..\\outside.rs"), "");
        assert_eq!(normalize_rel_path("/etc/passwd"), "");
        assert_eq!(normalize_rel_path("\\Windows\\win.ini"), "");
        assert_eq!(normalize_rel_path("\\\\server\\share\\a.txt"), "");
        assert_eq!(normalize_rel_path(concat!("C", ":\\work\\outside.txt")), "");
        assert_eq!(normalize_rel_path(concat!("C", ":/work/outside.txt")), "");
        assert_eq!(normalize_rel_path("c:relative.txt"), "");
    }

    #[test]
    fn test_trigram_blocks_reparse_parent_dir() {
        let _serial = TEST_EPOCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempRoot::new("reparse_parent");
        let outside = TempRoot::new("reparse_parent_outside");
        fs::write(outside.path().join("secret.txt"), "TRI_REPARSE_NEEDLE = 1\n").unwrap();
        fs::write(tmp.path().join("safe.txt"), "TRI_REPARSE_NEEDLE = 2\n").unwrap();

        let linked = tmp.path().join("linked");
        #[cfg(windows)]
        let linked_ok = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &linked.to_string_lossy(),
                &outside.path().to_string_lossy(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        #[cfg(not(windows))]
        let linked_ok = std::os::unix::fs::symlink(outside.path(), &linked).is_ok();
        assert!(linked_ok, "failed to create directory junction/symlink for regression test");

        let candidates = vec!["linked/secret.txt".to_string(), "safe.txt".to_string()];
        let outcome = trigram_search_impl(
            tmp.path(),
            None,
            "TRI_REPARSE_NEEDLE",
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
        // 先移除 junction/symlink，再让 TempRoot Drop 清理目录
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
    fn test_trigram_search_rejects_invalid_subpath_fail_closed() {
        let _serial = TEST_EPOCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempRoot::new("invalid_sub");
        fs::write(tmp.path().join("safe.txt"), "TRI_SUB_NEEDLE = 1\n").unwrap();
        let candidates = vec!["safe.txt".to_string()];

        for bad in ["../outside", "sub/../../outside", "/etc/passwd", "/", "\\", concat!("C", ":\\work"), "src\0a"] {
            match trigram_search_impl(
                tmp.path(),
                None,
                "TRI_SUB_NEEDLE",
                Some(bad),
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
                SearchOutcome::Fallback(reason) => assert_eq!(reason, "invalid_subpath", "bad={bad:?}"),
                SearchOutcome::Done(_) => panic!("expected invalid_subpath fallback for {bad:?}"),
            }
        }

        for cur in [".", "./", ""] {
            match trigram_search_impl(
                tmp.path(),
                None,
                "TRI_SUB_NEEDLE",
                Some(cur),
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
                SearchOutcome::Done(report) => assert_eq!(report.matches.len(), 1, "cur={cur:?}"),
                SearchOutcome::Fallback(reason) => panic!("unexpected fallback for {cur:?}: {reason}"),
            }
        }
    }

    #[test]
    fn test_trigram_update_missing_project_does_not_bump_epoch() {
        let _serial = TEST_EPOCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempRoot::new("unindexed_epoch");
        let before = BUILD_EPOCH.load(Ordering::Acquire);
        let updated = trigram_update_impl(
            tmp.path(),
            &["missing.txt".to_string()],
            &[],
            1024 * 1024,
            None,
        );
        let after = BUILD_EPOCH.load(Ordering::Acquire);
        assert!(!updated);
        assert_eq!(after, before, "未建索引的项目更新不得递增全局 BUILD_EPOCH");
    }
}
