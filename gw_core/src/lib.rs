// === FILE: gw_core/src/lib.rs ===
// PyO3 原生模块入口：暴露文件树扫描、Tree-sitter 符号提取、原生 Git 元数据、
// 单遍流式脱敏与 Win32 云占位符/reparse 快速判定。
// 铁律：所有重计算在 py.allow_threads(...) 中释放 GIL，严禁在持锁时获取 GIL 或回调 Python。

mod git_log;
mod git_native;
mod path_sec;
mod redact_native;
mod scanner;
mod search_native;
mod symbols;
mod trigram_index;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyString};
use std::borrow::Cow;
use std::collections::HashSet;
use std::path::PathBuf;

use crate::git_log::git_recent_log_fast_impl;
use crate::git_native::{
    compute_git_anchor_fingerprint, git_status_fast_native, worktree_dirs_mtime_sig as worktree_dirs_mtime_sig_native,
};
use crate::path_sec::is_cloud_placeholder_path;
use crate::redact_native::{
    normalize_and_redact_capped_native, redact_secrets_cow, redact_source_secrets_cow,
};
use crate::scanner::scan_tree_parallel;
use crate::search_native::{search_files_impl, SearchOutcome, SearchOutputMode};
use crate::symbols::extract_symbols_native;
use crate::trigram_index::{
    trigram_evict_impl, trigram_search_impl, trigram_stats_impl, trigram_update_impl,
};

type ScanRow = (String, String, i64, i64, usize);

/// 高性能多线程文件树扫描（释放 GIL），返回 ([(rel_path, kind, size, mtime_ns, depth), ...], truncated)
#[pyfunction]
#[pyo3(signature = (root, max_depth=64, max_entries=150000, skip_dirs=None, gateway_root=None))]
fn scan_tree(
    py: Python<'_>,
    root: String,
    max_depth: usize,
    max_entries: usize,
    skip_dirs: Option<Vec<String>>,
    gateway_root: Option<String>,
) -> PyResult<(Vec<ScanRow>, bool)> {
    let skip_set: Option<HashSet<String>> =
        skip_dirs.map(|v| v.into_iter().map(|s| s.to_ascii_lowercase()).collect());
    let root_path = PathBuf::from(root);
    let gw_path = gateway_root.map(PathBuf::from);

    let (entries, truncated) = py.allow_threads(move || {
        scan_tree_parallel(&root_path, max_depth, max_entries, skip_set, gw_path)
    });

    let py_entries = entries
        .into_iter()
        .map(|e| (e.rel_path, e.kind, e.size, e.mtime_ns, e.depth))
        .collect();
    Ok((py_entries, truncated))
}

/// 原生 tree-sitter 符号提取（零拷贝借用 PyBytes + 释放 GIL），返回 (symbols_list, total_lines) 或 None（不支持的语言）
#[pyfunction]
fn extract_symbols(
    py: Python<'_>,
    source_bytes: &Bound<'_, PyBytes>,
    ext: String,
    rel_path: String,
) -> PyResult<Option<(Py<PyList>, usize)>> {
    let keepalive: Py<PyBytes> = source_bytes.clone().unbind();
    let raw_slice: &[u8] = source_bytes.as_bytes();
    let res = py
        .allow_threads(|| extract_symbols_native(raw_slice, &ext, &rel_path))
        .map_err(PyValueError::new_err)?;
    drop(keepalive);

    let Some((syms, total_lines)) = res else {
        return Ok(None);
    };

    let k_rel_path = pyo3::intern!(py, "rel_path");
    let k_name = pyo3::intern!(py, "name");
    let k_qualified_name = pyo3::intern!(py, "qualified_name");
    let k_kind = pyo3::intern!(py, "kind");
    let k_start_line = pyo3::intern!(py, "start_line");
    let k_end_line = pyo3::intern!(py, "end_line");
    let k_signature = pyo3::intern!(py, "signature");

    let py_list = PyList::empty(py);
    for s in syms {
        let d = PyDict::new(py);
        d.set_item(k_rel_path, s.rel_path)?;
        d.set_item(k_name, s.name)?;
        d.set_item(k_qualified_name, s.qualified_name)?;
        d.set_item(k_kind, s.kind)?;
        d.set_item(k_start_line, s.start_line)?;
        d.set_item(k_end_line, s.end_line)?;
        d.set_item(k_signature, s.signature)?;
        py_list.append(d)?;
    }
    Ok(Some((py_list.unbind(), total_lines)))
}

/// 原生 Git 状态与元数据快检（禁用向上发现父仓库；LFS/submodule 返回 fallback=True）
#[pyfunction]
#[pyo3(signature = (root, include_log=false, log_limit=10))]
fn git_status_fast(
    py: Python<'_>,
    root: String,
    include_log: bool,
    log_limit: usize,
) -> PyResult<Py<PyDict>> {
    let p = PathBuf::from(root);
    let st = py.allow_threads(move || git_status_fast_native(&p, include_log, log_limit));
    let d = PyDict::new(py);
    d.set_item("ok", st.ok)?;
    d.set_item("fallback", st.fallback)?;
    d.set_item("fallback_reason", st.fallback_reason)?;
    d.set_item("error", st.error)?;
    d.set_item("branch", st.branch)?;
    d.set_item("detached", st.detached)?;
    d.set_item("head", st.head)?;
    d.set_item("anchor_fingerprint", st.anchor_fingerprint)?;
    d.set_item("clean_index", st.clean_index)?;

    d.set_item("commits", PyList::empty(py))?;
    Ok(d.unbind())
}

/// 计算 .git/ 锚点 mtime+size 指纹，供 Python 层缓存失效判断
#[pyfunction]
fn git_anchor_fingerprint(py: Python<'_>, root: String) -> String {
    let p = PathBuf::from(root);
    py.allow_threads(move || compute_git_anchor_fingerprint(&p))
}

/// 迭代式扫描工作区目录 mtime 摘要（跳过 symlink/junction 与忽略目录，超 max_dirs 返回 None，释放 GIL）
#[pyfunction]
#[pyo3(signature = (root, max_dirs=512))]
fn worktree_dirs_mtime_sig(py: Python<'_>, root: String, max_dirs: usize) -> Option<String> {
    let p = PathBuf::from(root);
    py.allow_threads(move || worktree_dirs_mtime_sig_native(&p, max_dirs))
}

/// 单遍流式凭据脱敏（aho-corasick 预筛 + 无反向引用正则，释放 GIL；无命中时零拷贝直接返回入参）
#[pyfunction]
fn redact_secrets(py: Python<'_>, text: &Bound<'_, PyString>) -> PyResult<Py<PyString>> {
    let keepalive: Py<PyString> = text.clone().unbind();
    let raw_str: &str = text.to_str()?;
    let replaced: Option<String> = py.allow_threads(|| match redact_secrets_cow(raw_str) {
        Cow::Borrowed(_) => None,
        Cow::Owned(s) => Some(s),
    });
    match replaced {
        Some(s) => Ok(PyString::new(py, &s).unbind()),
        None => Ok(keepalive),
    }
}

/// 源码强特征凭据脱敏（跳过宽泛 ENV_*/INLINE_*，无替换时零拷贝原样返回，释放 GIL）
#[pyfunction]
fn redact_source_secrets(py: Python<'_>, text: &Bound<'_, PyString>) -> PyResult<Py<PyString>> {
    let keepalive: Py<PyString> = text.clone().unbind();
    let raw_str: &str = text.to_str()?;
    let replaced: Option<String> = py.allow_threads(|| match redact_source_secrets_cow(raw_str) {
        Cow::Borrowed(_) => None,
        Cow::Owned(s) => Some(s),
    });
    match replaced {
        Some(s) => Ok(PyString::new(py, &s).unbind()),
        None => Ok(keepalive),
    }
}

/// 安全边界截断脱敏（不切穿 PEM 块与 [REDACTED] 标记，释放 GIL）
#[pyfunction]
#[pyo3(signature = (text, max_chars, margin=4096))]
fn normalize_and_redact_capped(
    py: Python<'_>,
    text: String,
    max_chars: usize,
    margin: usize,
) -> (String, bool) {
    py.allow_threads(move || normalize_and_redact_capped_native(&text, max_chars, margin))
}

/// Win32 属性位快速判断未水合云占位符（释放 GIL）
#[pyfunction]
fn is_cloud_placeholder(py: Python<'_>, path: String) -> bool {
    let p = PathBuf::from(path);
    py.allow_threads(move || is_cloud_placeholder_path(&p))
}

/// 高性能进程内并行搜索（释放 GIL），遇到 .gitignore（无索引时）/复杂正则/不支持 glob 返回 None 回退 rg.exe
#[pyfunction]
#[pyo3(signature = (root, pattern, subpath=None, is_regex=false, case_sensitive=false, include_assets=false, glob=None, max_results=50, max_file_bytes=2097152, output_mode="content", candidate_rel_paths=None, respect_gitignore=true, gateway_root=None))]
#[allow(clippy::too_many_arguments)]
fn search_files_native(
    py: Python<'_>,
    root: String,
    pattern: String,
    subpath: Option<String>,
    is_regex: bool,
    case_sensitive: bool,
    include_assets: bool,
    glob: Option<String>,
    max_results: usize,
    max_file_bytes: u64,
    output_mode: &str,
    candidate_rel_paths: Option<Vec<String>>,
    respect_gitignore: bool,
    gateway_root: Option<String>,
) -> PyResult<Option<Py<PyDict>>> {
    let Some(mode) = SearchOutputMode::parse(output_mode) else {
        return Ok(None);
    };
    let root_path = PathBuf::from(root);
    let gw_path = gateway_root.map(PathBuf::from);
    let outcome = py.allow_threads(move || {
        search_files_impl(
            &root_path,
            gw_path.as_deref(),
            &pattern,
            subpath.as_deref(),
            is_regex,
            case_sensitive,
            include_assets,
            glob.as_deref(),
            max_results,
            max_file_bytes,
            mode,
            candidate_rel_paths.as_deref(),
            respect_gitignore,
        )
    });
    let SearchOutcome::Done(report) = outcome else {
        return Ok(None);
    };

    Ok(Some(encode_search(py, report, false)?))
}

fn encode_search(py: Python<'_>, report: search_native::SearchReport, indexed: bool) -> PyResult<Py<PyDict>> {
    let k_matches = pyo3::intern!(py, "matches");
    let k_truncated = pyo3::intern!(py, "truncated");
    let k_engine = pyo3::intern!(py, "engine");
    let k_path = pyo3::intern!(py, "path");
    let k_line = pyo3::intern!(py, "line");
    let k_text = pyo3::intern!(py, "text");
    let k_count = pyo3::intern!(py, "count");

    let py_matches = PyList::empty(py);
    for m in report.matches {
        let item = PyDict::new(py);
        item.set_item(k_path, m.path)?;
        item.set_item(k_line, m.line)?;
        item.set_item(k_text, m.text)?;
        item.set_item(k_count, m.count)?;
        py_matches.append(item)?;
    }
    let res = PyDict::new(py);
    res.set_item(k_matches, py_matches)?;
    res.set_item(k_truncated, report.truncated)?;
    res.set_item("read_errors", report.read_errors)?;
    res.set_item("incomplete", report.read_errors > 0)?;
    if indexed {
        res.set_item(k_engine, "trigram")?;
    }
    Ok(res.unbind())
}

fn outcome<'py>(py: Python<'py>, kind: &str) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("kind", kind)?;
    d.set_item("engine", "rust_native")?;
    Ok(d)
}

fn unsupported(py: Python<'_>, reason: &str) -> PyResult<Py<PyDict>> {
    let d = outcome(py, "unsupported")?;
    d.set_item("reason", reason)?;
    Ok(d.unbind())
}

fn failed(py: Python<'_>, code: &str, message: &str) -> PyResult<Py<PyDict>> {
    let d = outcome(py, "failed")?;
    d.set_item("code", code)?;
    d.set_item("message", message)?;
    Ok(d.unbind())
}

/// Read only a Python-authorized regular file. Do not choose an encoding,
/// page records, or expose partial bytes when the source changes.
#[pyfunction]
fn read_file_fast(py: Python<'_>, path: String, max_bytes: u64) -> PyResult<Py<PyDict>> {
    let result = py.allow_threads(move || read_regular_bytes(&PathBuf::from(path), max_bytes));
    match result {
        Ok(Some(bytes)) => {
            let d = outcome(py, "result")?;
            d.set_item("data", PyBytes::new(py, &bytes))?;
            Ok(d.unbind())
        }
        Ok(None) => unsupported(py, "streaming_required"),
        Err(code) => failed(py, code, "Native read did not complete"),
    }
}

fn read_regular_bytes(path: &std::path::Path, max_bytes: u64) -> Result<Option<Vec<u8>>, &'static str> {
    use std::io::Read;
    const LIMIT: u64 = 4 * 1024 * 1024;
    let max_bytes = max_bytes.min(LIMIT);
    let before = std::fs::symlink_metadata(path).map_err(|_| "FILE_METADATA_FAILED")?;
    if !before.is_file() || path_sec::is_reparse_from_meta(&before)
        || path_sec::is_cloud_placeholder_from_meta(&before) {
        return Err("FILE_NOT_REGULAR");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (before.file_attributes() & path_sec::FILE_ATTRIBUTE_REPARSE_POINT) != 0
            && path_sec::is_reparse_point_path(path)
        {
            return Err("FILE_NOT_REGULAR");
        }
    }
    if before.len() > max_bytes {
        return Ok(None);
    }
    let mtime = before.modified().map_err(|_| "FILE_METADATA_FAILED")?;
    let mut file = path_sec::open_no_follow(path).map_err(|_| "FILE_OPEN_FAILED")?;
    match path_sec::checked_handle_is_reparse(&file) {
        Ok(false) => {}
        Ok(true) => return Err("FILE_NOT_REGULAR"),
        Err(_) => return Err("FILE_METADATA_FAILED"),
    }
    let opened = file.metadata().map_err(|_| "FILE_METADATA_FAILED")?;
    if !opened.is_file()
        || path_sec::is_cloud_placeholder_from_meta(&opened)
        || opened.len() != before.len()
        || opened.modified().ok() != Some(mtime)
    {
        return Err("FILE_CHANGED");
    }
    if opened.len() > max_bytes {
        return Ok(None);
    }
    #[cfg(windows)]
    let id_before = path_sec::handle_identity(&file).map_err(|_| "FILE_METADATA_FAILED")?;
    let mut bytes = Vec::with_capacity(before.len() as usize);
    (&mut file).take(max_bytes + 1).read_to_end(&mut bytes).map_err(|_| "FILE_READ_FAILED")?;
    let after = file.metadata().map_err(|_| "FILE_METADATA_FAILED")?;
    #[cfg(windows)]
    let id_after = path_sec::handle_identity(&file).map_err(|_| "FILE_METADATA_FAILED")?;
    if bytes.len() as u64 != before.len() || after.len() != before.len()
        || after.modified().ok() != Some(mtime)
    {
        return Err("FILE_CHANGED");
    }
    #[cfg(windows)]
    if id_after != id_before {
        return Err("FILE_CHANGED");
    }
    Ok(Some(bytes))
}

#[pyfunction]
fn is_reparse_point_v2(py: Python<'_>, path: String) -> PyResult<Py<PyDict>> {
    let result = py.allow_threads(move || path_sec::checked_reparse_point(&PathBuf::from(path)));
    match result {
        Ok(value) => {
            let d = outcome(py, "result")?;
            d.set_item("data", value)?;
            Ok(d.unbind())
        }
        Err(_) => failed(py, "REPARSE_METADATA_FAILED", "Cannot inspect the path"),
    }
}

#[pyfunction]
#[pyo3(signature = (root, pattern, subpath=None, is_regex=false, case_sensitive=false, include_assets=false, glob=None, max_results=50, max_file_bytes=2097152, output_mode="content", candidate_rel_paths=None, respect_gitignore=true, gateway_root=None))]
#[allow(clippy::too_many_arguments)]
fn trigram_search_v2(
    py: Python<'_>,
    root: String,
    pattern: String,
    subpath: Option<String>,
    is_regex: bool,
    case_sensitive: bool,
    include_assets: bool,
    glob: Option<String>,
    max_results: usize,
    max_file_bytes: u64,
    output_mode: &str,
    candidate_rel_paths: Option<Vec<String>>,
    respect_gitignore: bool,
    gateway_root: Option<String>,
) -> PyResult<Py<PyDict>> {
    let Some(mode) = SearchOutputMode::parse(output_mode) else {
        return failed(py, "INVALID_OUTPUT_MODE", "Unknown output mode");
    };
    let root_path = PathBuf::from(root);
    let gw_path = gateway_root.map(PathBuf::from);
    let outcome = py.allow_threads(move || {
        trigram_search_impl(
            &root_path,
            gw_path.as_deref(),
            &pattern,
            subpath.as_deref(),
            is_regex,
            case_sensitive,
            include_assets,
            glob.as_deref(),
            max_results,
            max_file_bytes,
            mode,
            candidate_rel_paths.as_deref(),
            respect_gitignore,
        )
    });
    match outcome {
        SearchOutcome::Done(report) => {
            let d = crate::outcome(py, "result")?;
            d.set_item("data", encode_search(py, report, true)?)?;
            Ok(d.unbind())
        }
        SearchOutcome::Fallback(reason) => match reason {
            "no_trigram_anchor" | "glob_unsupported" | "trigram_not_indexed" => unsupported(py, reason),
            _ => failed(py, "TRIGRAM_SEARCH_FAILED", reason),
        },
    }
}


/// 增量同步单个项目的 Trigram 倒排索引（RYOW，释放 GIL）
#[pyfunction]
#[pyo3(signature = (root, changed_rel_paths, deleted_rel_paths=None, max_file_bytes=2097152, gateway_root=None))]
fn trigram_update(
    py: Python<'_>,
    root: String,
    changed_rel_paths: Vec<String>,
    deleted_rel_paths: Option<Vec<String>>,
    max_file_bytes: u64,
    gateway_root: Option<String>,
) -> bool {
    let root_path = PathBuf::from(root);
    let gw_path = gateway_root.map(PathBuf::from);
    let deleted = deleted_rel_paths.unwrap_or_default();
    py.allow_threads(move || {
        trigram_update_impl(
            &root_path,
            &changed_rel_paths,
            &deleted,
            max_file_bytes,
            gw_path.as_deref(),
        )
    })
}

/// 驱逐指定项目（或传空串驱逐全部）的 Trigram 倒排索引并释放内存（释放 GIL）
#[pyfunction]
#[pyo3(signature = (root=""))]
fn trigram_evict(py: Python<'_>, root: &str) -> bool {
    let root_owned = root.to_string();
    py.allow_threads(move || trigram_evict_impl(&root_owned))
}

/// 查询当前 Trigram 倒排索引内存与文档统计（释放 GIL）
#[pyfunction]
fn trigram_stats(py: Python<'_>) -> PyResult<Py<PyDict>> {
    let st = py.allow_threads(trigram_stats_impl);
    let d = PyDict::new(py);
    d.set_item("projects", st.projects)?;
    d.set_item("total_docs", st.total_docs)?;
    d.set_item("alive_docs", st.alive_docs)?;
    d.set_item("total_trigrams", st.total_trigrams)?;
    d.set_item("cached_content_bytes", st.cached_content_bytes)?;
    Ok(d.unbind())
}

/// 进程内零子进程读取最近 N 条 Git 提交日志（释放 GIL），返回 [{"hash","summary","author","time"}, ...] 或 None
#[pyfunction]
#[pyo3(signature = (root, limit=10))]
fn git_recent_log_fast(
    py: Python<'_>,
    root: String,
    limit: usize,
) -> PyResult<Option<Py<PyList>>> {
    let root_path = PathBuf::from(root);
    let commits_opt = py.allow_threads(move || git_recent_log_fast_impl(&root_path, limit));
    let Some(commits) = commits_opt else {
        return Ok(None);
    };
    let out = PyList::empty(py);
    for c in commits {
        let d = PyDict::new(py);
        d.set_item("hash", c.hash)?;
        d.set_item("summary", c.summary)?;
        d.set_item("author", c.author)?;
        d.set_item("time", c.time)?;
        out.append(d)?;
    }
    Ok(Some(out.unbind()))
}

#[pyfunction]
fn build_info(py: Python<'_>) -> PyResult<Py<PyDict>> {
    let (src_hash, abi, profile) = py.allow_threads(|| {
        (env!("GW_CORE_SRC_HASH"), env!("GW_CORE_PY_ABI"), env!("GW_CORE_PROFILE"))
    });
    let info = PyDict::new(py);
    info.set_item("src_hash", src_hash)?;
    info.set_item("py_abi", abi)?;
    info.set_item("profile", profile)?;
    info.set_item("protocol_version", 1)?;
    Ok(info.unbind())
}

/// 统一 Rust 原生扩展模块入口
#[pymodule]
fn gw_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", "0.1.0")?;
    m.add_function(wrap_pyfunction!(build_info, m)?)?;
    m.add_function(wrap_pyfunction!(is_reparse_point_v2, m)?)?;
    m.add_function(wrap_pyfunction!(trigram_search_v2, m)?)?;
    m.add_function(wrap_pyfunction!(read_file_fast, m)?)?;
    m.add_function(wrap_pyfunction!(scan_tree, m)?)?;
    m.add_function(wrap_pyfunction!(extract_symbols, m)?)?;
    m.add_function(wrap_pyfunction!(git_status_fast, m)?)?;
    m.add_function(wrap_pyfunction!(git_recent_log_fast, m)?)?;
    m.add_function(wrap_pyfunction!(git_anchor_fingerprint, m)?)?;
    m.add_function(wrap_pyfunction!(worktree_dirs_mtime_sig, m)?)?;
    m.add_function(wrap_pyfunction!(search_files_native, m)?)?;
    m.add_function(wrap_pyfunction!(trigram_update, m)?)?;
    m.add_function(wrap_pyfunction!(trigram_evict, m)?)?;
    m.add_function(wrap_pyfunction!(trigram_stats, m)?)?;
    m.add_function(wrap_pyfunction!(redact_secrets, m)?)?;
    m.add_function(wrap_pyfunction!(redact_source_secrets, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_and_redact_capped, m)?)?;
    m.add_function(wrap_pyfunction!(is_cloud_placeholder, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_regular_bytes_basic_and_fail_closed() {
        let base = std::env::temp_dir().join(format!("gw_core_read_reg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let regular = base.join("ok.txt");
        std::fs::write(&regular, b"hello_regular").unwrap();
        assert_eq!(read_regular_bytes(&regular, 1024), Ok(Some(b"hello_regular".to_vec())));
        assert_eq!(read_regular_bytes(&regular, 4), Ok(None));

        let missing = base.join("missing.txt");
        assert_eq!(read_regular_bytes(&missing, 1024), Err("FILE_METADATA_FAILED"));
        assert_eq!(read_regular_bytes(&base, 1024), Err("FILE_NOT_REGULAR"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
