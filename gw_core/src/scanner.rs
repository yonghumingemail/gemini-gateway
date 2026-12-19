// === FILE: gw_core/src/scanner.rs ===
// 高性能多线程文件树扫描（jwalk）。

use crate::path_sec::{
    default_skip_dirs_set, is_cloud_placeholder_from_meta, is_reparse_from_meta,
    is_reparse_point_path, is_sensitive_walk_path,
};
use jwalk::WalkDir;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

/// 单条文件/目录扫描元数据（与 Python FileEntry 字段对齐）
#[derive(Debug, Clone)]
pub struct ScannedEntry {
    pub rel_path: String,
    pub kind: String, // "file" | "dir"
    pub size: i64,
    pub mtime_ns: i64,
    pub depth: usize,
}

/// 将 SystemTime 转为纳秒时间戳
#[inline]
fn mtime_ns_from_meta(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// 将绝对路径转为相对 root 的 POSIX 路径
fn to_posix_rel(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts: Vec<String> = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_string_lossy();
        if !s.is_empty() && s != "." {
            parts.push(s.into_owned());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// 仅当符号链接或目录型非 symlink 重解析点经 dwReserved0 精查确认为链接/挂载点时返回 true；
/// 放行已水合的 OneDrive / ProjFS 云目录，且普通文件/目录零额外 syscall。
#[inline]
fn is_disallowed_reparse(meta: &fs::Metadata, path: &Path) -> bool {
    if !is_reparse_from_meta(meta) {
        return false;
    }
    if meta.file_type().is_symlink() {
        return true;
    }
    is_reparse_point_path(path)
}

/// 使用 jwalk 多线程并行扫描项目文件树，遵守安全与熔断红线：
/// - 跳过 _SKIP_DIRS
/// - Windows 直接读 MetadataExt::file_attributes() 跳过 reparse point（symlink/junction）与未水合云占位符
/// - 跳过 path_sec 敏感路径
/// - 超 max_entries 立即熔断并返回 (empty, true)
pub fn scan_tree_parallel(
    root: &Path,
    max_depth: usize,
    max_entries: usize,
    skip_dirs: Option<HashSet<String>>,
    gateway_root: Option<PathBuf>,
) -> (Vec<ScannedEntry>, bool) {
    if !root.is_dir() {
        return (Vec::new(), false);
    }

    let skip_set = Arc::new(skip_dirs.unwrap_or_else(default_skip_dirs_set));
    let gw_root = Arc::new(gateway_root);
    let truncated = Arc::new(AtomicBool::new(false));
    let seen_count = Arc::new(AtomicUsize::new(0));
    let cap = max_entries.max(1);

    let skip_for_cb = Arc::clone(&skip_set);
    let gw_for_cb = Arc::clone(&gw_root);
    let trunc_for_cb = Arc::clone(&truncated);

    // jwalk 的 depth=0 是 root 本身，子项从 depth=1 开始，对应 Python depth=0
    let jwalk_max_depth = max_depth.saturating_add(1);
    let walker = WalkDir::new(root)
        .skip_hidden(false)
        .follow_links(false)
        .max_depth(jwalk_max_depth)
        .process_read_dir(move |_depth, _path, _state, children| {
            if trunc_for_cb.load(Ordering::Relaxed) {
                children.clear();
                return;
            }
            children.retain_mut(|dir_entry_res| {
                let entry = match dir_entry_res {
                    Ok(e) => e,
                    Err(_) => return false,
                };
                // 跳过符号链接/junction/云占位符
                let meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => return false,
                };
                if is_cloud_placeholder_from_meta(&meta) {
                    entry.read_children_path = None;
                    return false;
                }
                let entry_path = entry.path();
                if is_disallowed_reparse(&meta, &entry_path) {
                    entry.read_children_path = None;
                    return false;
                }
                if meta.is_dir() {
                    let name_low = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if skip_for_cb.contains(&name_low) {
                        entry.read_children_path = None;
                        return false;
                    }
                    if is_sensitive_walk_path(&entry_path, gw_for_cb.as_deref()) {
                        entry.read_children_path = None;
                        return false;
                    }
                    true
                } else if meta.is_file() {
                    !is_sensitive_walk_path(&entry_path, gw_for_cb.as_deref())
                } else {
                    false
                }
            });
        });

    let mut out: Vec<ScannedEntry> = Vec::new();
    for item in walker {
        if truncated.load(Ordering::Relaxed) {
            return (Vec::new(), true);
        }
        let entry = match item {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entry.depth == 0 {
            continue;
        }
        let py_depth = entry.depth - 1;
        if py_depth > max_depth {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if is_cloud_placeholder_from_meta(&meta) {
            continue;
        }
        let entry_path = entry.path();
        if is_disallowed_reparse(&meta, &entry_path) {
            continue;
        }
        let rel_path = match to_posix_rel(root, &entry_path) {
            Some(r) => r,
            None => continue,
        };

        let is_dir = meta.is_dir();
        if !is_dir && !meta.is_file() {
            continue;
        }

        let prev = seen_count.fetch_add(1, Ordering::Relaxed);
        if prev >= cap {
            truncated.store(true, Ordering::Relaxed);
            return (Vec::new(), true);
        }

        out.push(ScannedEntry {
            rel_path,
            kind: if is_dir {
                "dir".to_string()
            } else {
                "file".to_string()
            },
            size: if is_dir { 0 } else { meta.len() as i64 },
            mtime_ns: mtime_ns_from_meta(&meta),
            depth: py_depth,
        });
    }

    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    (out, false)
}
