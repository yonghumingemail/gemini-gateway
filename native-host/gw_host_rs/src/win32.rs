//! Win32 原生系统调用封装：
//! - `iphlpapi.dll::GetExtendedTcpTable` 按端口查监听 PID（< 1ms，替代 netstat -ano）
//! - `OpenProcess` + `TerminateProcess` + `WaitForSingleObject` 停服（替代 taskkill）
//! - `CreateProcessW` 直启网关进程（CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP，
//!   hStdInput 显式指向 NUL 防止继承 Chrome Native Messaging stdin 管道导致挂死，
//!   hStdOutput/hStdError 重定向到 gateway.log，支持 GetExitCodeProcess 早退检测）

use std::collections::BTreeMap;
use std::ffi::{c_void, OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, SetHandleInformation, ERROR_INSUFFICIENT_BUFFER,
        ERROR_INVALID_PARAMETER, ERROR_SUCCESS, GENERIC_READ, HANDLE_FLAG_INHERIT,
        INVALID_HANDLE_VALUE, STILL_ACTIVE,
    },
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_LISTEN,
        TCP_TABLE_OWNER_PID_LISTENER,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_ALWAYS, OPEN_EXISTING, SYNCHRONIZE,
    },
    System::{
        Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
        Threading::{
            CreateProcessW, GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW,
            TerminateProcess, WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW,
            CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_TERMINATE, STARTF_USESTDHANDLES, STARTUPINFOW,
        },
    },
};

/// 判断 IPv4 本地监听地址是否为回环或通配（127.0.0.1 / 0.0.0.0）。
fn is_equiv_ipv4(dw_local_addr: u32) -> bool {
    let bytes = dw_local_addr.to_ne_bytes();
    bytes == [127, 0, 0, 1] || bytes == [0, 0, 0, 0]
}

/// 判断 IPv6 本地监听地址是否为回环、通配或 IPv4 映射回环/通配。
fn is_equiv_ipv6(addr: &[u8; 16]) -> bool {
    let is_unspecified = addr.iter().all(|&b| b == 0);
    let is_loopback = addr[..15].iter().all(|&b| b == 0) && addr[15] == 1;
    let is_v4_mapped_prefix = addr[..10].iter().all(|&b| b == 0) && addr[10] == 0xff && addr[11] == 0xff;
    let is_v4_mapped = is_v4_mapped_prefix
        && ((addr[12..16] == [127, 0, 0, 1]) || (addr[12..16] == [0, 0, 0, 0]));
    is_unspecified || is_loopback || is_v4_mapped
}

/// 从 `GetExtendedTcpTable` 拉取指定地址族的原始表缓冲。
fn query_tcp_table(af: u32) -> Option<Vec<u8>> {
    let mut size: u32 = 0;
    // 第一次调用获取所需缓冲大小
    let ret = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            af,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if ret != ERROR_INSUFFICIENT_BUFFER || size < 4 {
        return None;
    }

    for _ in 0..3 {
        let mut buf = vec![0u8; size as usize + 64];
        let mut buf_size = buf.len() as u32;
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut buf_size,
                0,
                af,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc == ERROR_SUCCESS {
            buf.truncate(buf_size as usize);
            return Some(buf);
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            size = buf_size;
            continue;
        }
        return None;
    }
    None
}

/// 查出所有在回环/通配地址上监听指定端口的进程 PID（去重）。
pub fn find_pids_by_port(port: u16) -> Vec<u32> {
    let mut pids = Vec::new();

    // 1) IPv4 监听表
    if let Some(buf) = query_tcp_table(u32::from(AF_INET)) {
        if buf.len() >= 4 {
            let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            let max_rows = (buf.len() - 4) / row_size;
            let n = count.min(max_rows);
            for i in 0..n {
                let ptr = unsafe { buf.as_ptr().add(4 + i * row_size) as *const MIB_TCPROW_OWNER_PID };
                let row = unsafe { std::ptr::read_unaligned(ptr) };
                let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                if row.dwState == MIB_TCP_STATE_LISTEN as u32
                    && local_port == port
                    && is_equiv_ipv4(row.dwLocalAddr)
                    && row.dwOwningPid != 0
                    && !pids.contains(&row.dwOwningPid)
                {
                    pids.push(row.dwOwningPid);
                }
            }
        }
    }

    // 2) IPv6 监听表
    if let Some(buf) = query_tcp_table(u32::from(AF_INET6)) {
        if buf.len() >= 4 {
            let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
            let max_rows = (buf.len() - 4) / row_size;
            let n = count.min(max_rows);
            for i in 0..n {
                let ptr = unsafe { buf.as_ptr().add(4 + i * row_size) as *const MIB_TCP6ROW_OWNER_PID };
                let row = unsafe { std::ptr::read_unaligned(ptr) };
                let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                if row.dwState == MIB_TCP_STATE_LISTEN as u32
                    && local_port == port
                    && is_equiv_ipv6(&row.ucLocalAddr)
                    && row.dwOwningPid != 0
                    && !pids.contains(&row.dwOwningPid)
                {
                    pids.push(row.dwOwningPid);
                }
            }
        }
    }

    pids
}

/// 返回监听指定端口的首个 PID。
pub fn find_pid_by_port(port: u16) -> Option<u32> {
    find_pids_by_port(port).into_iter().next()
}

/// 查询指定 PID 对应的完整可执行文件镜像路径（用于停机前身份校验，防止误杀无关进程）。
pub fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut buf_len: usize = 1024;
    let mut result = None;
    for _ in 0..2 {
        let mut buf = vec![0u16; buf_len];
        let mut size = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
        if ok != 0 && size > 0 {
            let os = OsString::from_wide(&buf[..size as usize]);
            result = Some(PathBuf::from(os));
            break;
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && buf_len < 32768 {
            buf_len = 32768;
            continue;
        }
        break;
    }

    unsafe {
        CloseHandle(handle);
    }
    result
}

/// 通过 Win32 OpenProcess + TerminateProcess + WaitForSingleObject 终止目标进程。
pub fn terminate_pid(pid: u32, wait_ms: u32) -> Result<(), String> {
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_INVALID_PARAMETER {
            // 进程已经退出
            return Ok(());
        }
        return Err(format!("OpenProcess(PID={}) 失败 (Win32 error={})", pid, err));
    }

    let result = terminate_handle(handle, wait_ms);
    unsafe { CloseHandle(handle) };
    result.map_err(|reason| format!("PID={} {}", pid, reason))
}

fn terminate_handle(handle: *mut c_void, wait_ms: u32) -> Result<(), String> {
    let ok = unsafe { TerminateProcess(handle, 1) };
    // 子进程可能在终止前自行退出，此时只有已发信号的句柄才算成功。
    let failure = (ok == 0).then(|| unsafe { GetLastError() });
    let wait = if failure.is_some() { 0 } else { wait_ms };
    match unsafe { WaitForSingleObject(handle, wait) } {
        0 => Ok(()),
        u32::MAX => {
            let err = unsafe { GetLastError() };
            Err(format!("WaitForSingleObject 失败 (Win32 error={})", err))
        }
        _ if failure.is_some() => Err(format!(
            "TerminateProcess 失败 (Win32 error={})", failure.unwrap()
        )),
        258 => Err(format!("等待进程退出超时 ({} ms)", wait)),
        other => Err(format!("WaitForSingleObject 返回异常值 {}", other)),
    }
}

/// 持有子进程句柄以便在就绪探测期间检查是否提前退出；Drop 时自动释放句柄（不杀子进程）。
pub struct SpawnedProcess {
    handle: *mut c_void,
}

impl SpawnedProcess {
    /// 若子进程已退出返回 `Some(exit_code)`，仍在运行返回 `None`。
    pub fn try_exit_code(&self) -> Option<u32> {
        let mut code: u32 = STILL_ACTIVE as u32;
        let ok = unsafe { GetExitCodeProcess(self.handle, &mut code) };
        if ok != 0 && code != STILL_ACTIVE as u32 {
            Some(code)
        } else {
            None
        }
    }

    /// 主动终止子进程并短暂等待其退出（供启动超时等异常路径清理孤儿进程；Drop 保持仅关句柄）。
    pub fn terminate(&self) -> Result<(), String> {
        terminate_handle(self.handle, 2000)
    }
}

impl Drop for SpawnedProcess {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// 按 Windows `CommandLineToArgvW` 规则转义单个命令行参数。
pub fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn fold_ascii_upper_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide()
        .map(|u| {
            if (b'a' as u16..=b'z' as u16).contains(&u) {
                u - 32
            } else {
                u
            }
        })
        .collect()
}

fn build_unicode_env_block_from_iter<I>(base: I, overrides: &[(&str, String)]) -> Vec<u16>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    // Windows 要求 CREATE_UNICODE_ENVIRONMENT 环境块按键名不区分大小写排序
    let mut merged: BTreeMap<Vec<u16>, (OsString, OsString)> = BTreeMap::new();
    for (k, v) in base {
        let k_wide: Vec<u16> = k.encode_wide().collect();
        if k_wide.is_empty() || k_wide.contains(&('=' as u16)) {
            continue;
        }
        merged.insert(fold_ascii_upper_wide(&k), (k, v));
    }
    for (k, v) in overrides {
        let os_k = OsString::from(k);
        merged.insert(fold_ascii_upper_wide(&os_k), (os_k, OsString::from(v)));
    }

    let mut block: Vec<u16> = Vec::new();
    for (_, (k, v)) in merged {
        block.extend(k.encode_wide());
        block.push('=' as u16);
        block.extend(v.encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn build_unicode_env_block(overrides: &[(&str, String)]) -> Vec<u16> {
    build_unicode_env_block_from_iter(std::env::vars_os(), overrides)
}

/// 使用 Win32 `CreateProcessW` 脱离进程组拉起子进程：
/// - `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT`
/// - `hStdInput` 显式指向 `NUL`，绝不继承 Chrome Native Messaging stdin 管道
/// - `hStdOutput` / `hStdError` 追加重定向到 `log_path`
pub fn spawn_detached_to_log(
    exe: &Path,
    args: &[String],
    cwd: &Path,
    env_overrides: &[(&str, String)],
    log_path: &Path,
) -> Result<SpawnedProcess, String> {
    // 关键：在 bInheritHandles=TRUE 之前，剥离宿主自身 stdin/stdout/stderr 管道的
    // HANDLE_FLAG_INHERIT 标志，防止常驻网关子进程意外继承 Chrome Native Messaging
    // 管道的读端/写端，导致 Chrome（或调用方）在宿主退出后永远等不到管道关闭。
    unsafe {
        for std_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let h = GetStdHandle(std_id);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };

    let nul_wide = to_wide_null(OsStr::new("NUL"));
    let nul_handle = unsafe {
        CreateFileW(
            nul_wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if nul_handle == INVALID_HANDLE_VALUE || nul_handle.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("打开 NUL 设备失败 (Win32 error={})", err));
    }

    let log_wide = to_wide_null(log_path.as_os_str());
    let log_handle = unsafe {
        CreateFileW(
            log_wide.as_ptr(),
            FILE_APPEND_DATA | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if log_handle == INVALID_HANDLE_VALUE || log_handle.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(nul_handle) };
        return Err(format!(
            "打开日志文件 {} 失败 (Win32 error={})",
            log_path.display(),
            err
        ));
    }

    let mut cmd_parts = Vec::with_capacity(args.len() + 1);
    cmd_parts.push(quote_win32_arg(&exe.to_string_lossy()));
    for a in args {
        cmd_parts.push(quote_win32_arg(a));
    }
    let cmd_str = cmd_parts.join(" ");
    let mut cmd_wide = to_wide_null(OsStr::new(&cmd_str));
    let app_wide = to_wide_null(exe.as_os_str());
    let cwd_wide = to_wide_null(cwd.as_os_str());
    let env_block = build_unicode_env_block(env_overrides);

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul_handle;
    si.hStdOutput = log_handle;
    si.hStdError = log_handle;

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT;

    let ok = unsafe {
        CreateProcessW(
            app_wide.as_ptr(),
            cmd_wide.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // bInheritHandles = TRUE（仅传入可继承的 NUL 与 log 句柄）
            flags,
            env_block.as_ptr() as *const c_void,
            cwd_wide.as_ptr(),
            &si,
            &mut pi,
        )
    };

    // CloseHandle 可能覆盖 CreateProcessW 的错误码。
    let spawn_error = (ok == 0).then(|| unsafe { GetLastError() });
    unsafe {
        CloseHandle(nul_handle);
        CloseHandle(log_handle);
    }

    if let Some(err) = spawn_error {
        return Err(format!("CreateProcessW 启动失败 (Win32 error={})", err));
    }

    unsafe {
        if !pi.hThread.is_null() {
            CloseHandle(pi.hThread);
        }
    }

    Ok(SpawnedProcess {
        handle: pi.hProcess,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn test_get_extended_tcp_table_finds_current_process() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let pid = find_pid_by_port(port);
        assert_eq!(pid, Some(std::process::id()));
        drop(listener);
    }

    #[test]
    fn test_quote_win32_arg_edge_cases() {
        assert_eq!(quote_win32_arg("plain"), "plain");
        assert_eq!(quote_win32_arg("a b"), "\"a b\"");
        assert_eq!(quote_win32_arg(r#"C:\path\to\dir with space\"#), r#""C:\path\to\dir with space\\""#);
        assert_eq!(quote_win32_arg(r#"say "hi""#), r#""say \"hi\"""#);
    }

    #[test]
    fn test_query_process_image_path_returns_current_exe() {
        let current = std::env::current_exe().expect("current_exe");
        let queried = query_process_image_path(std::process::id()).expect("query current pid");
        assert_eq!(
            queried.to_string_lossy().to_ascii_lowercase(),
            current.to_string_lossy().to_ascii_lowercase()
        );
    }

    #[test]
    fn test_build_unicode_env_block_handles_unpaired_utf16_without_panic() {
        let bad_val = OsString::from_wide(&[0xD800, 'A' as u16]);
        let block = build_unicode_env_block_from_iter(
            vec![(OsString::from("BAD_UTF16"), bad_val)],
            &[("PYTHONUTF8", "1".to_string())],
        );
        assert!(block.contains(&0xD800), "应保留原始 UTF-16 码元且不 panic");
        assert!(block.ends_with(&[0, 0]), "环境块必须以双 NUL 结尾");
    }
}
