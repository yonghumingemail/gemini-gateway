// === FILE: gw_core/src/git_native.rs ===
// 轻量原生 Git 元数据读取器：
// - 严禁向上发现父仓库，仅认当前项目根 .git（兼容 linked worktree 的 .git 文件）；
// - 检测 .gitattributes 含 filter=（LFS）或 .gitmodules 时明确返回 fallback 标记，由 Python 层回退 git.exe；
// - 提供 .git/ 锚点指纹（HEAD / index / 当前 ref / packed-refs 的 mtime_ns + size），支撑 O(1) 缓存失效。

use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone)]
pub struct NativeGitStatus {
    pub ok: bool,
    pub fallback: bool,
    pub fallback_reason: String,
    pub error: String,
    pub branch: Option<String>,
    pub detached: bool,
    pub head: Option<String>,
    pub anchor_fingerprint: String,
    pub clean_index: bool,
}

fn meta_stamp(path: &Path) -> (i64, u64) {
    match fs::metadata(path) {
        Ok(m) => {
            let mtime_ns = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
                .unwrap_or(0);
            (mtime_ns, m.len())
        }
        Err(_) => (0, 0),
    }
}

/// 解析当前项目根 .git（支持普通目录和 linked worktree `.git` 文件），严禁向上查找父目录
pub fn resolve_local_git_dirs(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let dot_git = root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some((dot_git.clone(), dot_git));
    }
    if meta.is_file() {
        let content = fs::read_to_string(&dot_git).ok()?;
        let line = content.lines().next()?.trim();
        let raw_dir = line.strip_prefix("gitdir:")?.trim();
        let git_dir = if Path::new(raw_dir).is_absolute() {
            PathBuf::from(raw_dir)
        } else {
            root.join(raw_dir)
        };
        if !git_dir.is_dir() {
            return None;
        }
        // linked worktree 通过 commondir 指向公共 objects/refs 目录
        let common_file = git_dir.join("commondir");
        let common_dir = if common_file.is_file() {
            if let Ok(rel) = fs::read_to_string(&common_file) {
                let trimmed = rel.trim();
                if Path::new(trimmed).is_absolute() {
                    PathBuf::from(trimmed)
                } else {
                    git_dir.join(trimmed)
                }
            } else {
                git_dir.clone()
            }
        } else {
            git_dir.clone()
        };
        return Some((git_dir, common_dir));
    }
    None
}

/// 检测 .gitattributes 是否包含 filter=（如 Git LFS）或存在 .gitmodules
pub fn detect_fallback_features(root: &Path, git_dir: &Path) -> Option<&'static str> {
    if root.join(".gitmodules").exists() {
        return Some("submodules");
    }
    for attr_path in [root.join(".gitattributes"), git_dir.join("info").join("attributes")] {
        if let Ok(text) = fs::read_to_string(&attr_path) {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if trimmed.contains("filter=") {
                    return Some("lfs_filter");
                }
            }
        }
    }
    None
}

/// 读取符号引用或松散/packed ref 对应的 40 位 SHA
pub(crate) fn resolve_ref_hash(git_dir: &Path, common_dir: &Path, ref_name: &str) -> Option<String> {
    for base in [git_dir, common_dir] {
        let loose = base.join(ref_name);
        if let Ok(text) = fs::read_to_string(&loose) {
            let trimmed = text.trim();
            if trimmed.len() >= 40 && trimmed.chars().take(40).all(|c| c.is_ascii_hexdigit()) {
                return Some(trimmed[..40].to_string());
            }
        }
    }
    let packed = common_dir.join("packed-refs");
    if let Ok(text) = fs::read_to_string(&packed) {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            if let (Some(sha), Some(name)) = (parts.next(), parts.next()) {
                if name == ref_name
                    && sha.len() >= 40
                    && sha.as_bytes()[..40].iter().all(|b| b.is_ascii_hexdigit())
                {
                    return Some(sha[..40].to_string());
                }
            }
        }
    }
    None
}

/// 计算 .git/ 锚点指纹（HEAD、index、当前 ref、packed-refs、.gitattributes、.gitmodules、.gitignore、.git/info/exclude）
pub fn compute_git_anchor_fingerprint(root: &Path) -> String {
    let (git_dir, common_dir) = match resolve_local_git_dirs(root) {
        Some(pair) => pair,
        None => return String::new(),
    };
    let head_path = git_dir.join("HEAD");
    let (h_m, h_s) = meta_stamp(&head_path);
    let (i_m, i_s) = meta_stamp(&git_dir.join("index"));
    let (p_m, p_s) = meta_stamp(&common_dir.join("packed-refs"));
    let (a_m, a_s) = meta_stamp(&root.join(".gitattributes"));
    let (m_m, m_s) = meta_stamp(&root.join(".gitmodules"));
    let (gi_m, gi_s) = meta_stamp(&root.join(".gitignore"));
    let (ex_m, ex_s) = meta_stamp(&common_dir.join("info").join("exclude"));
    let (w_m, _) = meta_stamp(root);

    let mut ref_m = 0i64;
    let mut ref_s = 0u64;
    if let Ok(head_text) = fs::read_to_string(&head_path) {
        if let Some(ref_name) = head_text.trim().strip_prefix("ref:") {
            let r = ref_name.trim();
            let (rm, rs) = meta_stamp(&common_dir.join(r));
            ref_m = rm;
            ref_s = rs;
        }
    }
    format!(
        "h:{h_m}:{h_s}|i:{i_m}:{i_s}|r:{ref_m}:{ref_s}|p:{p_m}:{p_s}|a:{a_m}:{a_s}|m:{m_m}:{m_s}|gi:{gi_m}:{gi_s}|ex:{ex_m}:{ex_s}|w:{w_m}"
    )
}

#[derive(Debug, Clone)]
struct ParsedIndexEntry {
    rel_path: String,
    mtime_sec: u32,
    mtime_nsec: u32,
    file_size: u32,
}

#[derive(Debug, Clone)]
struct ParsedIndexDir {
    rel_dir: String,
    entries: Vec<ParsedIndexEntry>,
    by_name: HashMap<String, usize>,
}

struct CachedParsedIndex {
    mtime_ns: i64,
    size: u64,
    index_mtime_sec: u32,
    has_conflicts: bool,
    dirs: Vec<ParsedIndexDir>,
}

static GIT_INDEX_CACHE: OnceLock<RwLock<HashMap<PathBuf, Arc<CachedParsedIndex>>>> = OnceLock::new();

fn git_index_cache() -> &'static RwLock<HashMap<PathBuf, Arc<CachedParsedIndex>>> {
    GIT_INDEX_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn load_parsed_index_v2_v3(git_dir: &Path) -> Option<Arc<CachedParsedIndex>> {
    let index_path = git_dir.join("index");
    let meta = fs::metadata(&index_path).ok()?;
    let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    let mtime_ns = modified.as_nanos().min(i64::MAX as u128) as i64;
    let index_mtime_sec = modified.as_secs() as u32;
    let size = meta.len();

    if let Ok(guard) = git_index_cache().read() {
        if let Some(cached) = guard.get(&index_path) {
            if cached.mtime_ns == mtime_ns && cached.size == size {
                return Some(Arc::clone(cached));
            }
        }
    }

    let data = fs::read(&index_path).ok()?;
    if data.len() < 12 || &data[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if version != 2 && version != 3 {
        return None;
    }
    let entry_count = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let mut offset = 12usize;
    let mut dir_map: HashMap<String, usize> = HashMap::new();
    let mut dirs: Vec<ParsedIndexDir> = Vec::new();
    let mut has_conflicts = false;

    for _ in 0..entry_count {
        if offset + 62 > data.len() {
            return None;
        }
        let mtime_sec = u32::from_be_bytes([
            data[offset + 8],
            data[offset + 9],
            data[offset + 10],
            data[offset + 11],
        ]);
        let mtime_nsec = u32::from_be_bytes([
            data[offset + 12],
            data[offset + 13],
            data[offset + 14],
            data[offset + 15],
        ]);
        let file_size = u32::from_be_bytes([
            data[offset + 36],
            data[offset + 37],
            data[offset + 38],
            data[offset + 39],
        ]);
        let flags = u16::from_be_bytes([data[offset + 60], data[offset + 61]]);
        if (flags & 0x3000) != 0 {
            has_conflicts = true;
        }
        let extended = version == 3 && (flags & 0x4000) != 0;
        let name_start = offset + 62 + if extended { 2 } else { 0 };
        if name_start >= data.len() {
            return None;
        }
        let nul_rel = data[name_start..].iter().position(|&b| b == 0)?;
        let name = std::str::from_utf8(&data[name_start..name_start + nul_rel]).ok()?;
        let entry_len = (name_start - offset) + nul_rel + 1;
        let padded = (entry_len + 7) & !7;
        offset += padded;

        let (rel_dir, base_name) = match name.rfind('/') {
            Some(pos) => (&name[..pos], &name[pos + 1..]),
            None => ("", name),
        };
        let dir_idx = if let Some(&idx) = dir_map.get(rel_dir) {
            idx
        } else {
            let idx = dirs.len();
            dir_map.insert(rel_dir.to_string(), idx);
            dirs.push(ParsedIndexDir {
                rel_dir: rel_dir.to_string(),
                entries: Vec::new(),
                by_name: HashMap::new(),
            });
            idx
        };
        let d = &mut dirs[dir_idx];
        let e_idx = d.entries.len();
        d.entries.push(ParsedIndexEntry {
            rel_path: name.to_string(),
            mtime_sec,
            mtime_nsec,
            file_size,
        });
        d.by_name.insert(base_name.to_string(), e_idx);
    }

    let parsed = Arc::new(CachedParsedIndex {
        mtime_ns,
        size,
        index_mtime_sec,
        has_conflicts,
        dirs,
    });

    if let Ok(mut guard) = git_index_cache().write() {
        if guard.len() >= 16 {
            guard.clear();
        }
        guard.insert(index_path, Arc::clone(&parsed));
    }

    Some(parsed)
}

#[inline]
fn meta_matches_index_entry(meta: &fs::Metadata, index_mtime_sec: u32, e: &ParsedIndexEntry) -> bool {
    if e.mtime_sec >= index_mtime_sec {
        return false;
    }
    let file_len = meta.len();
    if file_len >= u32::MAX as u64 || file_len as u32 != e.file_size {
        return false;
    }
    match meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
    {
        Some(d) => (d.as_secs() as u32) == e.mtime_sec && d.subsec_nanos() == e.mtime_nsec,
        None => false,
    }
}

#[inline]
fn is_index_entry_clean(root: &Path, index_mtime_sec: u32, e: &ParsedIndexEntry) -> bool {
    if e.mtime_sec >= index_mtime_sec {
        return false;
    }
    let meta = match fs::symlink_metadata(root.join(&e.rel_path)) {
        Ok(m) => m,
        Err(_) => return false,
    };
    meta_matches_index_entry(&meta, index_mtime_sec, e)
}

/// 按目录批量核验已追踪文件（Windows 下 read_dir 直接复用 WIN32_FIND_DATAW，将 N 次 stat 降至目录数次内核调用）
fn collect_dirty_in_dir(
    root: &Path,
    index_mtime_sec: u32,
    dir: &ParsedIndexDir,
    stop_at_first: bool,
) -> Vec<String> {
    let mut dirty = Vec::new();
    // 稀疏目录（<=2 个追踪文件）直接 symlink_metadata，避免枚举超大根目录
    if dir.entries.len() <= 2 {
        for e in &dir.entries {
            if !is_index_entry_clean(root, index_mtime_sec, e) {
                dirty.push(e.rel_path.clone());
                if stop_at_first {
                    return dirty;
                }
            }
        }
        return dirty;
    }

    let dir_path = if dir.rel_dir.is_empty() {
        root.to_path_buf()
    } else {
        root.join(&dir.rel_dir)
    };
    let rd = match fs::read_dir(&dir_path) {
        Ok(r) => r,
        Err(_) => {
            if stop_at_first {
                if let Some(first) = dir.entries.first() {
                    dirty.push(first.rel_path.clone());
                }
            } else {
                dirty.extend(dir.entries.iter().map(|e| e.rel_path.clone()));
            }
            return dirty;
        }
    };

    let mut seen = vec![false; dir.entries.len()];
    for entry_res in rd {
        let entry = match entry_res {
            Ok(de) => de,
            Err(_) => continue,
        };
        let fname_os = entry.file_name();
        let fname = match fname_os.to_str() {
            Some(s) => s,
            None => continue,
        };
        let Some(&idx) = dir.by_name.get(fname) else {
            continue;
        };
        seen[idx] = true;
        let e = &dir.entries[idx];
        let is_clean = match entry.metadata() {
            Ok(meta) => meta_matches_index_entry(&meta, index_mtime_sec, e),
            Err(_) => false,
        };
        if !is_clean {
            dirty.push(e.rel_path.clone());
            if stop_at_first {
                return dirty;
            }
        }
    }

    for (idx, was_seen) in seen.iter().enumerate() {
        if !*was_seen {
            dirty.push(dir.entries[idx].rel_path.clone());
            if stop_at_first {
                return dirty;
            }
        }
    }
    dirty
}

/// 快速检查 .git/index（v2/v3）中所有已追踪文件是否与工作区完全一致（未修改、未删除、无冲突）
fn check_index_v2_v3_clean(root: &Path, git_dir: &Path) -> Option<bool> {
    let parsed = load_parsed_index_v2_v3(git_dir)?;
    if parsed.has_conflicts {
        return Some(false);
    }
    let idx_sec = parsed.index_mtime_sec;
    let clean = if parsed.dirs.len() >= 8 {
        parsed
            .dirs
            .par_iter()
            .all(|d| collect_dirty_in_dir(root, idx_sec, d, true).is_empty())
    } else {
        parsed
            .dirs
            .iter()
            .all(|d| collect_dirty_in_dir(root, idx_sec, d, true).is_empty())
    };
    Some(clean)
}

/// 原生 Git 状态与元数据快检（绝不向上发现父仓库；LFS/submodule/include_log/脏区回退 git CLI）
pub fn git_status_fast_native(
    root: &Path,
    include_log: bool,
    _log_limit: usize,
) -> NativeGitStatus {
    let (git_dir, common_dir) = match resolve_local_git_dirs(root) {
        Some(pair) => pair,
        None => {
            return NativeGitStatus {
                ok: false,
                fallback: true,
                fallback_reason: "not_local_git_repo".to_string(),
                error: "当前目录不存在本地 .git 标记".to_string(),
                branch: None,
                detached: false,
                head: None,
                anchor_fingerprint: String::new(),
                clean_index: false,
            };
        }
    };

    let anchor_fingerprint = compute_git_anchor_fingerprint(root);

    if let Some(reason) = detect_fallback_features(root, &git_dir) {
        return NativeGitStatus {
            ok: false,
            fallback: true,
            fallback_reason: reason.to_string(),
            error: String::new(),
            branch: None,
            detached: false,
            head: None,
            anchor_fingerprint,
            clean_index: false,
        };
    }

    if include_log {
        return NativeGitStatus {
            ok: false,
            fallback: true,
            fallback_reason: "include_log_fallback".to_string(),
            error: String::new(),
            branch: None,
            detached: false,
            head: None,
            anchor_fingerprint,
            clean_index: false,
        };
    }

    let head_raw = match fs::read_to_string(git_dir.join("HEAD")) {
        Ok(s) => s.trim().to_string(),
        Err(e) => {
            return NativeGitStatus {
                ok: false,
                fallback: true,
                fallback_reason: "head_read_error".to_string(),
                error: e.to_string(),
                branch: None,
                detached: false,
                head: None,
                anchor_fingerprint,
                clean_index: false,
            };
        }
    };

    let (branch, detached, head_hash) = if let Some(sym) = head_raw.strip_prefix("ref:") {
        let ref_name = sym.trim();
        let br = ref_name
            .strip_prefix("refs/heads/")
            .map(|s| s.to_string())
            .or_else(|| Some(ref_name.to_string()));
        let sha = resolve_ref_hash(&git_dir, &common_dir, ref_name);
        (br, false, sha)
    } else if head_raw.len() >= 40 && head_raw.chars().take(40).all(|c| c.is_ascii_hexdigit()) {
        (None, true, Some(head_raw[..40].to_string()))
    } else {
        (None, false, None)
    };

    let clean_index = check_index_v2_v3_clean(root, &git_dir).unwrap_or(false);

    NativeGitStatus {
        ok: true,
        fallback: false,
        fallback_reason: String::new(),
        error: String::new(),
        branch,
        detached,
        head: head_hash,
        anchor_fingerprint,
        clean_index,
    }
}

fn is_anchor_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | ".venv"
            | "venv"
            | "__pycache__"
            | "target"
            | "dist"
            | "build"
            | ".pytest_cache"
            | ".mypy_cache"
    )
}

#[cfg(windows)]
fn is_reparse_dir(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    (meta.file_attributes() & 0x0400) != 0
}

#[cfg(not(windows))]
fn is_reparse_dir(_meta: &fs::Metadata) -> bool {
    false
}

/// 迭代式扫描工作区目录 mtime 摘要（跳过 symlink/junction 与忽略目录，超 max_dirs 早停返回 None）。
/// 返回确定性 64-bit FNV-1a 指纹 `dirs=<count>:<hex16>`。
pub fn worktree_dirs_mtime_sig(root: &Path, max_dirs: usize) -> Option<String> {
    let root_meta = fs::metadata(root).ok()?;
    let root_mtime = root_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut stack: Vec<(PathBuf, String, u128)> = vec![(root.to_path_buf(), String::new(), root_mtime)];
    let mut entries: Vec<(String, u128)> = Vec::with_capacity(max_dirs.min(256));
    let mut dir_count: usize = 0;

    while let Some((cur_path, rel_prefix, mtime_ns)) = stack.pop() {
        dir_count += 1;
        if dir_count > max_dirs {
            return None;
        }
        entries.push((rel_prefix.clone(), mtime_ns));

        let rd = match fs::read_dir(&cur_path) {
            Ok(r) => r,
            Err(_) => return None,
        };
        for entry_res in rd {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => continue,
            };
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            if is_anchor_skip_dir(&name) {
                continue;
            }
            let ft = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let child_meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if is_reparse_dir(&child_meta) {
                continue;
            }
            let child_mtime = child_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let child_rel = if rel_prefix.is_empty() {
                name.into_owned()
            } else {
                format!("{rel_prefix}/{name}")
            };
            stack.push((entry.path(), child_rel, child_mtime));
        }
    }

    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let mut hash: u64 = 0xcbf29ce484222325;
    for (rel, mtime_ns) in &entries {
        for &b in rel.as_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100000001b3);
        for b in mtime_ns.to_le_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    Some(format!("dirs={dir_count}:{hash:016x}"))
}
