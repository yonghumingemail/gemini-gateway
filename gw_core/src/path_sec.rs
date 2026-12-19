// === FILE: gw_core/src/path_sec.rs ===
// Windows 路径属性快检（零 isjunction syscall）与敏感路径判定，与 path_guard.py 保持 100% 规则同步。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

// Win32 文件属性位常量
#[cfg(windows)]
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[cfg(windows)]
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
#[cfg(windows)]
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
#[cfg(windows)]
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
#[cfg(windows)]
pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
pub const CLOUD_PLACEHOLDER_MASK: u32 =
    FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

// Win32 Reparse Tag 常量：仅符号链接与 NTFS 挂载点/联接点属于路径逃逸风险；
// OneDrive / ProjFS 云文件（IO_REPARSE_TAG_CLOUD* = 0x9000_001A 等）不应误判。
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// 仅当 Win32 reparse tag 为符号链接或 NTFS 挂载点/联接点时返回 true；
/// OneDrive / ProjFS 云占位符（IO_REPARSE_TAG_CLOUD* 等）返回 false。
#[inline]
pub fn is_link_or_mount_reparse_tag(tag: u32) -> bool {
    matches!(tag, IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT)
}

#[cfg(windows)]
mod win32_reparse {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use super::FILE_ATTRIBUTE_REPARSE_POINT;

    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct Win32FindDataW {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        n_file_size_high: u32,
        n_file_size_low: u32,
        dw_reserved0: u32,
        dw_reserved1: u32,
        c_file_name: [u16; 260],
        c_alternate_file_name: [u16; 14],
    }

    const FILE_ATTRIBUTE_TAG_INFO_CLASS: i32 = 9;

    #[repr(C)]
    struct FileAttributeTagInfo {
        file_attributes: u32,
        reparse_tag: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstFileW(
            lp_file_name: *const u16,
            lp_find_file_data: *mut Win32FindDataW,
        ) -> *mut c_void;
        fn FindClose(h_find_file: *mut c_void) -> i32;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            h_file: *mut c_void,
            file_information_class: i32,
            lp_file_information: *mut c_void,
            dw_buffer_size: u32,
        ) -> i32;
    }

    /// 通过已打开句柄直接读取属性与 reparse tag，避免路径二次解析引入 TOCTOU。
    pub(super) fn query_handle_reparse_tag(handle: *mut c_void) -> std::io::Result<Option<u32>> {
        let mut info = FileAttributeTagInfo {
            file_attributes: 0,
            reparse_tag: 0,
        };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_ATTRIBUTE_TAG_INFO_CLASS,
                (&mut info as *mut FileAttributeTagInfo).cast::<c_void>(),
                std::mem::size_of::<FileAttributeTagInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            Ok(Some(info.reparse_tag))
        } else {
            Ok(None)
        }
    }

    /// 读取已打开句柄的卷序列号与文件索引（Windows 下等效 inode 身份）。
    pub(super) fn query_handle_identity(handle: *mut c_void) -> std::io::Result<(u32, u32, u32)> {
        let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((
            info.dw_volume_serial_number,
            info.n_file_index_high,
            info.n_file_index_low,
        ))
    }

    /// 通过 Win32 FindFirstFileW 读取 WIN32_FIND_DATAW.dwReserved0 获取真实 reparse tag。
    /// 若目标不是重解析点或系统调用失败，返回 None。
    pub(super) fn query_reparse_tag(path: &Path) -> Option<u32> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        // FindFirstFileW 不接受非驱动器根目录的尾部路径分隔符
        while wide.len() > 3
            && (wide.last() == Some(&(b'\\' as u16)) || wide.last() == Some(&(b'/' as u16)))
        {
            wide.pop();
        }
        if wide.is_empty() {
            return None;
        }
        wide.push(0);

        let mut data: Win32FindDataW = unsafe { std::mem::zeroed() };
        let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        unsafe {
            FindClose(handle);
        }
        if (data.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            Some(data.dw_reserved0)
        } else {
            None
        }
    }
}

/// 编译期嵌入的单一事实源规则表（与 fs_common.py / path_guard.py 共享）
const SHARED_RULES_JSON: &str = include_str!("../shared_rules.json");

/// 放行的模板后缀白名单
const TEMPLATE_SUFFIXES: &[&str] = &[".example", ".sample", ".template"];

struct SharedRules {
    skip_dirs: Vec<String>,
    sensitive_exact_names: Vec<String>,
    sensitive_prefixes: Vec<String>,
    sensitive_suffixes: Vec<String>,
    sensitive_subpaths: Vec<(String, String)>,
}

static SHARED_RULES: OnceLock<SharedRules> = OnceLock::new();

/// 极简无依赖 JSON 解析器（UTF-8 安全、fail-closed）：仅解析顶层 `{ "key": ["str", ...] }` 结构（专供编译期嵌入的 shared_rules.json）。
fn parse_string_array_map(raw: &str) -> Result<HashMap<String, Vec<String>>, String> {
    fn skip_ws(bytes: &[u8], i: &mut usize) {
        while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
            *i += 1;
        }
    }
    fn read_json_str(bytes: &[u8], i: &mut usize) -> Result<String, String> {
        skip_ws(bytes, i);
        if *i >= bytes.len() || bytes[*i] != b'"' {
            return Err(format!("expected '\"' at byte offset {}", *i));
        }
        *i += 1;
        let mut buf: Vec<u8> = Vec::new();
        while *i < bytes.len() {
            let b = bytes[*i];
            *i += 1;
            if b == b'"' {
                return String::from_utf8(buf)
                    .map_err(|e| format!("invalid UTF-8 in JSON string: {e}"));
            }
            if b == b'\\' {
                if *i >= bytes.len() {
                    return Err("unterminated escape sequence in JSON string".to_string());
                }
                let esc = bytes[*i];
                *i += 1;
                match esc {
                    b'"' => buf.push(b'"'),
                    b'\\' => buf.push(b'\\'),
                    b'/' => buf.push(b'/'),
                    b'b' => buf.push(0x08),
                    b'f' => buf.push(0x0C),
                    b'n' => buf.push(b'\n'),
                    b'r' => buf.push(b'\r'),
                    b't' => buf.push(b'\t'),
                    _ => {
                        return Err(format!(
                            "unsupported JSON escape sequence '\\{}' at byte offset {}",
                            esc as char,
                            *i - 1
                        ));
                    }
                }
            } else if b < 0x20 {
                return Err(format!(
                    "unescaped control byte 0x{b:02x} at byte offset {}",
                    *i - 1
                ));
            } else {
                buf.push(b);
            }
        }
        Err("unterminated JSON string".to_string())
    }

    let mut map = HashMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    skip_ws(bytes, &mut i);
    if i >= bytes.len() || bytes[i] != b'{' {
        return Err(format!("expected '{{' at byte offset {i}"));
    }
    i += 1;
    let mut expect_comma_or_end = false;
    loop {
        skip_ws(bytes, &mut i);
        if i >= bytes.len() {
            return Err("unexpected EOF while parsing JSON object".to_string());
        }
        if bytes[i] == b'}' {
            i += 1;
            break;
        }
        if expect_comma_or_end {
            if bytes[i] != b',' {
                return Err(format!("expected ',' or '}}' at byte offset {i}"));
            }
            i += 1;
            skip_ws(bytes, &mut i);
        }
        let key = read_json_str(bytes, &mut i)?;
        skip_ws(bytes, &mut i);
        if i >= bytes.len() || bytes[i] != b':' {
            return Err(format!("expected ':' after key '{key}' at byte offset {i}"));
        }
        i += 1;
        skip_ws(bytes, &mut i);
        if i >= bytes.len() || bytes[i] != b'[' {
            return Err(format!("expected '[' for key '{key}' at byte offset {i}"));
        }
        i += 1;
        let mut items = Vec::new();
        let mut expect_item_comma = false;
        loop {
            skip_ws(bytes, &mut i);
            if i >= bytes.len() {
                return Err(format!("unexpected EOF while parsing array for key '{key}'"));
            }
            if bytes[i] == b']' {
                i += 1;
                break;
            }
            if expect_item_comma {
                if bytes[i] != b',' {
                    return Err(format!("expected ',' or ']' in key '{key}' at byte offset {i}"));
                }
                i += 1;
                skip_ws(bytes, &mut i);
            }
            items.push(read_json_str(bytes, &mut i)?);
            expect_item_comma = true;
        }
        map.insert(key, items);
        expect_comma_or_end = true;
    }
    skip_ws(bytes, &mut i);
    if i != bytes.len() {
        return Err(format!("unexpected trailing bytes at offset {i}"));
    }
    Ok(map)
}

fn shared_rules() -> &'static SharedRules {
    SHARED_RULES.get_or_init(|| {
        let mut parsed = parse_string_array_map(SHARED_RULES_JSON)
            .unwrap_or_else(|e| panic!("failed to parse embedded shared_rules.json: {e}"));
        let mut require_non_empty = |key: &str| -> Vec<String> {
            let vals = parsed
                .remove(key)
                .unwrap_or_else(|| panic!("shared_rules.json missing required key: {key}"));
            if vals.is_empty() {
                panic!("shared_rules.json key must not be empty: {key}");
            }
            vals
        };
        let skip_dirs = require_non_empty("skip_dirs");
        let sensitive_exact_names = require_non_empty("sensitive_exact_names");
        let sensitive_prefixes = require_non_empty("sensitive_prefixes");
        let sensitive_suffixes = require_non_empty("sensitive_suffixes");
        let sensitive_subpaths = require_non_empty("sensitive_subpaths")
            .into_iter()
            .map(|entry| {
                entry
                    .split_once('/')
                    .map(|(a, b)| (a.to_string(), b.to_string()))
                    .unwrap_or_else(|| {
                        panic!("shared_rules.json invalid sensitive_subpaths entry: {entry}")
                    })
            })
            .collect();
        SharedRules {
            skip_dirs,
            sensitive_exact_names,
            sensitive_prefixes,
            sensitive_suffixes,
            sensitive_subpaths,
        }
    })
}

/// 构造默认跳过目录集合（小写，源自编译期嵌入的 shared_rules.json）
pub fn default_skip_dirs_set() -> HashSet<String> {
    shared_rules().skip_dirs.iter().cloned().collect()
}

/// 清理单个路径段（去除 Windows ADS 冒号后缀、尾部点/空格并转小写）
#[inline]
fn clean_part_lower(part: &str) -> String {
    let base = match part.split_once(':') {
        Some((head, _)) => head,
        None => part,
    };
    base.trim_end_matches([' ', '.']).to_ascii_lowercase()
}

/// 通过 Win32 元数据快速判断是否为符号链接或目录型 NTFS 联接点
/// （仅持有 Metadata 时无法读取 dwReserved0：普通文件的非 symlink reparse point
/// 如 OneDrive/ProjFS 的 IO_REPARSE_TAG_CLOUD* 不再误判；精确校验 tag 请用 is_reparse_point_path）。
#[inline]
pub fn is_reparse_from_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        if meta.file_type().is_symlink() {
            return true;
        }
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        let attrs = meta.file_attributes();
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// 通过 Win32 属性位判断是否为未水合云占位符（OneDrive / iCloud / Files On-Demand）
#[inline]
pub fn is_cloud_placeholder_from_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        (meta.file_attributes() & CLOUD_PLACEHOLDER_MASK) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// 直接检查路径是否为未水合云占位符（不跟踪符号链接）
pub fn is_cloud_placeholder_path(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => is_cloud_placeholder_from_meta(&meta),
        Err(_) => false,
    }
}

/// 直接检查路径是否为符号链接或 NTFS 联接点（不跟踪符号链接）。
/// 与 `checked_reparse_point` 语义一致：元数据读取或 tag 查询失败时 fail-closed 返回 true。
pub fn is_reparse_point_path(path: &Path) -> bool {
    !matches!(checked_reparse_point(path), Ok(false))
}

/// 打开文件时不跟随重解析点（Windows 使用 `FILE_FLAG_OPEN_REPARSE_POINT`）。
pub fn open_no_follow(path: &Path) -> std::io::Result<fs::File> {
    #[cfg(windows)]
    {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        fs::File::open(path)
    }
}

/// 直接基于已打开句柄校验是否为 symlink/mount point，查询失败时返回 Err（fail-closed）。
pub fn checked_handle_is_reparse(file: &fs::File) -> std::io::Result<bool> {
    #[cfg(windows)]
    {
        match win32_reparse::query_handle_reparse_tag(file.as_raw_handle())? {
            Some(tag) => Ok(is_link_or_mount_reparse_tag(tag)),
            None => Ok(false),
        }
    }
    #[cfg(not(windows))]
    {
        Ok(is_reparse_from_meta(&file.metadata()?))
    }
}

/// 返回 Windows 已打开句柄的唯一文件身份（卷序列号, file_index_high, file_index_low）。
#[cfg(windows)]
pub fn handle_identity(file: &fs::File) -> std::io::Result<(u32, u32, u32)> {
    win32_reparse::query_handle_identity(file.as_raw_handle())
}

/// Unlike the compatibility bool API, metadata errors are distinct from false.
pub fn checked_reparse_point(path: &Path) -> std::io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            return Ok(false);
        }
        match win32_reparse::query_reparse_tag(path) {
            Some(tag) => Ok(is_link_or_mount_reparse_tag(tag)),
            None => Err(std::io::Error::other("Cannot read reparse tag")),
        }
    }
    #[cfg(not(windows))]
    {
        Ok(is_reparse_from_meta(&meta))
    }
}

/// 检查相对路径 `rel` 的每一级父目录（不含 `root` 本身、不含叶子文件）是否为 symlink/junction。
/// 元数据读取失败或无法判定 reparse tag 时 fail-closed 返回 true（拒绝访问）。
/// 使用调用方持有的单次操作级 `dir_cache` 避免对同一目录重复 syscall。
pub fn has_reparse_ancestor(
    root: &Path,
    rel: &str,
    dir_cache: &mut HashMap<PathBuf, bool>,
) -> bool {
    let mut cur = root.to_path_buf();
    let mut comps = Path::new(rel).components().peekable();
    while let Some(comp) = comps.next() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(name) => {
                // 仅检查祖先目录，叶子文件本身由 read_safe_bounded 校验
                if comps.peek().is_none() {
                    break;
                }
                cur.push(name);
                let is_bad = if let Some(&cached) = dir_cache.get(&cur) {
                    cached
                } else {
                    let bad = !matches!(checked_reparse_point(&cur), Ok(false));
                    dir_cache.insert(cur.clone(), bad);
                    bad
                };
                if is_bad {
                    return true;
                }
            }
            // 含 `..`、根路径或盘符前缀时保守拒绝
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

/// 对路径执行纯词法归约（不触盘）：遇到 `..` 弹出上一级，越过根锚点时返回 None 表示越界。
fn lexical_components(path: &Path) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut anchor_len: usize = 0;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                out.push(p.as_os_str().to_string_lossy().into_owned());
                anchor_len = out.len();
            }
            Component::RootDir => {
                out.push("/".to_string());
                anchor_len = out.len();
            }
            Component::CurDir => {}
            Component::Normal(os) => {
                out.push(os.to_string_lossy().into_owned());
            }
            Component::ParentDir => {
                if out.len() > anchor_len {
                    out.pop();
                } else {
                    return None;
                }
            }
        }
    }
    Some(out)
}

/// 检查目标路径是否位于网关受保护目录（data / data-* / runtime）或网关 config.local.json
fn is_protected_gateway_target(target: &Path, gateway_root: Option<&Path>) -> bool {
    let gw_root = match gateway_root {
        Some(r) => r,
        None => return false,
    };

    // 统一在 Windows 上进行大小写不敏感的前缀比较；遇到越界 `..` 无法安全归约时保守返回 true
    let Some(target_comps) = lexical_components(target) else {
        return true;
    };
    let Some(gw_comps) = lexical_components(gw_root) else {
        return true;
    };

    if gw_comps.is_empty() || target_comps.len() <= gw_comps.len() {
        return false;
    }

    for (a, b) in target_comps.iter().zip(gw_comps.iter()) {
        #[cfg(windows)]
        let eq = a.eq_ignore_ascii_case(b);
        #[cfg(not(windows))]
        let eq = a == b;
        if !eq {
            return false;
        }
    }

    let rel = &target_comps[gw_comps.len()..];
    if rel.is_empty() {
        return false;
    }
    let top = clean_part_lower(&rel[0]);
    if top == "data" || top.starts_with("data-") || top == "runtime" {
        return true;
    }
    if rel.len() == 1 && (top == "config.local.json" || top == "projects.json") {
        return true;
    }
    if rel.len() == 2 && top == "native-host" {
        // Both current and legacy Gateway registrations contain local paths and origins.
        let name = clean_part_lower(&rel[1]);
        return name == "com.gemini_gateway.host.json" || name.ends_with(".gemini_gateway.json");
    }
    false
}

/// 与 path_guard._is_sensitive_real_path 完全一致的敏感路径快检（无磁盘 I/O）
pub fn is_sensitive_walk_path(target: &Path, gateway_root: Option<&Path>) -> bool {
    if is_protected_gateway_target(target, gateway_root) {
        return true;
    }

    let mut parts_lower: Vec<String> = Vec::new();
    for comp in target.components() {
        if let Component::Normal(os) = comp {
            parts_lower.push(clean_part_lower(&os.to_string_lossy()));
        }
    }
    if parts_lower.is_empty() {
        return false;
    }
    let rules = shared_rules();
    let n = parts_lower.len();
    if n >= 2 {
        let parent = parts_lower[n - 2].as_str();
        let last = parts_lower[n - 1].as_str();
        if rules
            .sensitive_subpaths
            .iter()
            .any(|(p, f)| p == parent && f == last)
        {
            return true;
        }
    }
    if n >= 4 && parts_lower[n - 1] == "config" {
        for idx in 0..(n - 3) {
            if parts_lower[idx] == ".git" && parts_lower[idx + 1] == "modules" {
                return true;
            }
        }
    }

    let name = &parts_lower[n - 1];
    if rules.sensitive_exact_names.iter().any(|s| s == name) {
        return true;
    }
    if (name == ".env" || name.starts_with(".env."))
        && !TEMPLATE_SUFFIXES.iter().any(|suf| name.ends_with(suf))
    {
        return true;
    }
    if name.ends_with(".pub") {
        return false;
    }
    if rules
        .sensitive_prefixes
        .iter()
        .any(|p| name == p || (name.starts_with(p.as_str()) && name.as_bytes().get(p.len()) == Some(&b'.')))
    {
        return true;
    }
    if rules.sensitive_suffixes.iter().any(|suf| name.ends_with(suf.as_str())) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_link_or_mount_reparse_tag_accepts_symlink_and_mount_point() {
        assert!(is_link_or_mount_reparse_tag(IO_REPARSE_TAG_SYMLINK));
        assert!(is_link_or_mount_reparse_tag(IO_REPARSE_TAG_MOUNT_POINT));
    }

    #[test]
    fn test_is_link_or_mount_reparse_tag_rejects_cloud_and_other_tags() {
        // OneDrive / Cloud Files (IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_1..6)
        assert!(!is_link_or_mount_reparse_tag(0x9000_001A));
        assert!(!is_link_or_mount_reparse_tag(0x9000_101A));
        assert!(!is_link_or_mount_reparse_tag(0x9000_601A));
        // ProjFS (IO_REPARSE_TAG_PROJFS) & AppExecLink & zero
        assert!(!is_link_or_mount_reparse_tag(0x9000_001C));
        assert!(!is_link_or_mount_reparse_tag(0x8000_001B));
        assert!(!is_link_or_mount_reparse_tag(0));
    }

    #[test]
    fn test_is_reparse_point_path_fail_closed_for_missing_path() {
        let tmp = std::env::temp_dir();
        assert!(!is_reparse_point_path(&tmp));
        // 查询失败时 fail-closed 返回 true，与 checked_reparse_point 保持一致
        assert!(is_reparse_point_path(&tmp.join("__nonexistent_gw_core_reparse_test__")));
    }

    #[test]
    fn test_open_no_follow_and_handle_checks_on_regular_file() {
        let path = std::env::temp_dir().join(format!(
            "gw_core_handle_chk_{}.txt",
            std::process::id()
        ));
        fs::write(&path, b"hello").unwrap();
        let f = open_no_follow(&path).expect("open regular file");
        assert_eq!(checked_handle_is_reparse(&f).unwrap(), false);
        #[cfg(windows)]
        {
            let id1 = handle_identity(&f).unwrap();
            let id2 = handle_identity(&f).unwrap();
            assert_eq!(id1, id2);
        }
        drop(f);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_is_protected_gateway_target_handles_parent_dir_lexically() {
        let gw_root = Path::new("/workspace/gateway");
        // src/../data/secret.json 经词法归约后指向受保护目录 data，必须拦截
        assert!(is_protected_gateway_target(
            Path::new("/workspace/gateway/src/../data/secret.json"),
            Some(gw_root),
        ));
        assert!(is_protected_gateway_target(
            Path::new("/workspace/gateway/src/../config.local.json"),
            Some(gw_root),
        ));
        assert!(is_protected_gateway_target(
            Path::new("/workspace/gateway/src/../native-host/com.gemini_gateway.host.json"),
            Some(gw_root),
        ));
        // data/../src/main.rs 归约后落回普通源码目录，放行
        assert!(!is_protected_gateway_target(
            Path::new("/workspace/gateway/data/../src/main.rs"),
            Some(gw_root),
        ));
        // 越界 `..` 无法安全归约，必须保守返回 true
        assert!(is_protected_gateway_target(
            Path::new("../data/secret.json"),
            Some(gw_root),
        ));
        assert!(is_protected_gateway_target(
            Path::new("/workspace/gateway/../../../secret.json"),
            Some(gw_root),
        ));
    }

    #[test]
    fn test_has_reparse_ancestor_fail_closed_and_skips_leaf() {
        let base = std::env::temp_dir().join(format!(
            "gw_core_has_reparse_anc_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let sub = base.join("safe");
        fs::create_dir_all(&sub).unwrap();
        let mut cache = HashMap::new();
        // 普通父目录存在，叶子不存在也不应报错（不检查叶子）
        assert!(!has_reparse_ancestor(&base, "safe/missing_leaf.txt", &mut cache));
        assert_eq!(cache.get(&sub), Some(&false));
        // 缺失父目录按 fail-closed 视为拒绝
        assert!(has_reparse_ancestor(&base, "missing_dir/a.txt", &mut cache));
        assert_eq!(cache.get(&base.join("missing_dir")), Some(&true));
        // 含 .. 或绝对路径保守拒绝
        assert!(has_reparse_ancestor(&base, "../escape.txt", &mut cache));
        let _ = fs::remove_dir_all(&base);
    }
}
