//! 极简本机回环 HTTP/1.1 客户端（GET / POST）。
//! 直接连 127.0.0.1，彻底绕过 Windows 系统代理，零外部 HTTP 库依赖。

use serde_json::Value;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub admin_session: Option<String>,
}

/// 轻量 TCP 探活：判断 127.0.0.1:port 是否有监听者。
pub fn probe_tcp(port: u16, timeout_ms: u64) -> bool {
    if timeout_ms == 0 {
        return false;
    }
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).is_ok()
}

/// 向 127.0.0.1:port 发起直连 HTTP/1.1 请求（支持 GET / POST）。
/// 读取响应体时仅对 `ErrorKind::Interrupted` 重试，其余 I/O 错误一律返回 `None`，
/// 绝不把半截 body 当完整响应解析。
fn request_loopback(
    method: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout_ms: u64,
) -> Option<HttpResponse> {
    if timeout_ms == 0 {
        return None;
    }
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let timeout = Duration::from_millis(timeout_ms);
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let init_rem = deadline.checked_duration_since(Instant::now())?;
    if init_rem.is_zero() {
        return None;
    }
    stream.set_read_timeout(Some(init_rem)).ok()?;
    stream.set_write_timeout(Some(init_rem)).ok()?;

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nAccept: application/json\r\n",
        method, path, port
    );
    if !body.is_empty() || method.eq_ignore_ascii_case("POST") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    let mut req_bytes = req.into_bytes();
    if !body.is_empty() {
        req_bytes.extend_from_slice(body);
    }
    stream.write_all(&req_bytes).ok()?;
    let _ = stream.flush();

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    loop {
        let remaining = match deadline.checked_duration_since(Instant::now()) {
            Some(d) if !d.is_zero() => d,
            _ => return None,
        };
        stream.set_read_timeout(Some(remaining)).ok()?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 2 * 1024 * 1024 {
                    return None;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }

    let header_end = find_subslice(&raw, b"\r\n\r\n")?;
    let header_bytes = &raw[..header_end];
    let body_raw = &raw[header_end + 4..];

    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.lines();
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;

    let mut admin_session = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("set-cookie") {
                if let Some(value) = v.trim().strip_prefix("gw_admin_session=") {
                    admin_session = value.split(';').next().filter(|s| !s.is_empty()).map(str::to_owned);
                }
            }
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        decode_chunked(body_raw).unwrap_or_else(|| body_raw.to_vec())
    } else {
        body_raw.to_vec()
    };

    Some(HttpResponse { status, body, admin_session })
}

/// 向 127.0.0.1:port 发起直连 HTTP/1.1 GET 请求。
pub fn get_loopback(
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    timeout_ms: u64,
) -> Option<HttpResponse> {
    request_loopback("GET", port, path, headers, &[], timeout_ms)
}

/// 向 127.0.0.1:port 发起直连 HTTP/1.1 POST 请求（供优雅停机等轻量控制接口调用）。
pub fn post_loopback(
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout_ms: u64,
) -> Option<HttpResponse> {
    request_loopback("POST", port, path, headers, body, timeout_ms)
}

/// 发起 GET 并解析 JSON 响应体（仅在 2xx 时返回 Some）。
pub fn get_loopback_json(
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    timeout_ms: u64,
) -> Option<Value> {
    let resp = get_loopback(port, path, headers, timeout_ms)?;
    if !(200..300).contains(&resp.status) {
        return None;
    }
    serde_json::from_slice(&resp.body).ok()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = find_subslice(data, b"\r\n")?;
        let size_line = std::str::from_utf8(&data[..crlf]).ok()?.trim();
        let size_hex = size_line.split(';').next()?.trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).ok()?;
        data = &data[crlf + 2..];
        if chunk_size == 0 {
            break;
        }
        if data.len() < chunk_size {
            return None;
        }
        out.extend_from_slice(&data[..chunk_size]);
        data = &data[chunk_size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn test_post_loopback_sends_method_headers_and_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req_bytes = Vec::new();
            let mut buf = [0u8; 2048];
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&buf[..n]);
                if let Some(pos) = find_subslice(&req_bytes, b"\r\n\r\n") {
                    if req_bytes.len() >= pos + 4 + 2 {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&req_bytes).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            stream.write_all(resp.as_bytes()).unwrap();
            let _ = stream.flush();
            req
        });

        let resp = post_loopback(
            port,
            "/admin/api/shutdown",
            &[("X-Gateway-CSRF", "1")],
            b"{}",
            1500,
        )
        .expect("POST response expected");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{\"ok\":true}");

        let raw_req = handle.join().unwrap();
        assert!(raw_req.starts_with("POST /admin/api/shutdown HTTP/1.1\r\n"));
        assert!(raw_req.contains("X-Gateway-CSRF: 1\r\n"));
        assert!(raw_req.contains("Content-Length: 2\r\n"));
        assert!(raw_req.ends_with("\r\n\r\n{}"));
    }

    #[test]
    fn test_read_timeout_returns_none_instead_of_partial_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = stream.read(&mut req_buf);
            // 发送响应头和半截 body 后故意挂起，触发客户端读超时
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"partial\":");
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(600));
        });

        let resp = get_loopback(port, "/health", &[], 150);
        assert!(resp.is_none(), "读超时时必须返回 None，不能解析半截 body");
        let _ = handle.join();
    }

    #[test]
    fn test_zero_timeout_returns_none() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(!probe_tcp(port, 0));
        assert!(get_loopback(port, "/health", &[], 0).is_none());
    }

    #[test]
    fn test_overall_deadline_enforced_against_slow_trickle() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = stream.read(&mut req_buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n");
            let _ = stream.flush();
            for _ in 0..10 {
                thread::sleep(Duration::from_millis(50));
                if stream.write_all(b"x").is_err() {
                    break;
                }
                let _ = stream.flush();
            }
        });

        let started = Instant::now();
        let resp = get_loopback(port, "/health", &[], 180);
        let elapsed = started.elapsed();
        assert!(resp.is_none(), "慢速滴流超过整体 deadline 时必须返回 None");
        assert!(
            elapsed < Duration::from_millis(500),
            "整体 deadline 应尽早中止，实际耗时 {:?}",
            elapsed
        );
        let _ = handle.join();
    }
}
