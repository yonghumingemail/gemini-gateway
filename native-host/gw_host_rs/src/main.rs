//! Gemini Gateway Native Messaging Host 入口（Rust 原生静态版）。
//!
//! 协议：Chrome Native Messaging 4 字节小端长度前缀 + UTF-8 JSON。
//! 同时兼容：
//! - 单次请求模式（`chrome.runtime.sendNativeMessage`）：回写响应后读取到 stdin EOF 干净退出。
//! - 常驻长连接模式（`chrome.runtime.connectNative`）：循环处理带 `req_id` 的多帧请求并原样回传 `req_id`。
//! - 独占结构化日志：`data/logs/native-host.jsonl`（3MB × 2 轮转 + `panic::set_hook`）。

mod gateway;
mod http_client;
mod protocol;
mod sha256;
mod win32;

use gateway::{build_status, handle_request, GatewayConfig};
use protocol::{read_frame, write_frame, FrameRead};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const NATIVE_LOG_MAX_BYTES: u64 = 3 * 1024 * 1024;
const NATIVE_LOG_BACKUPS: usize = 2;

static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();

/// 将自 Unix 纪元以来的天数转换为公历 `(year, month, day)`（Howard Hinnant 算法，零外部依赖）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn now_iso_utc() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year, month, day, hour, minute, second, millis
    )
}

fn rotated_log_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{}", index));
    PathBuf::from(os)
}

/// 3MB × 2 滚动轮转：`.2` 删除 -> `.1` 移至 `.2` -> 当前日志移至 `.1`。
fn rotate_native_log_if_needed(log_path: &Path, max_bytes: u64, backups: usize) {
    let meta = match fs::metadata(log_path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.len() < max_bytes || backups == 0 {
        return;
    }
    let oldest = rotated_log_path(log_path, backups);
    let _ = fs::remove_file(&oldest);
    for idx in (1..backups).rev() {
        let src = rotated_log_path(log_path, idx);
        let dst = rotated_log_path(log_path, idx + 1);
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    let first = rotated_log_path(log_path, 1);
    let _ = fs::rename(log_path, &first);
}

fn write_log_record(log_path: &Path, record: &Value, max_bytes: u64, backups: usize) {
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    rotate_native_log_if_needed(log_path, max_bytes, backups);
    if let Ok(line) = serde_json::to_string(record) {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
            let _ = writeln!(f, "{}", line);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn log_event(
    log_path: &Path,
    level: &str,
    event: &str,
    req_id: Option<&Value>,
    action: Option<&str>,
    ok: Option<bool>,
    duration_ms: Option<u64>,
    error: Option<&str>,
) {
    let record = json!({
        "ts": now_iso_utc(),
        "pid": std::process::id(),
        "level": level,
        "event": event,
        "req_id": req_id,
        "action": action,
        "ok": ok,
        "duration_ms": duration_ms,
        "error": error,
    });
    write_log_record(log_path, &record, NATIVE_LOG_MAX_BYTES, NATIVE_LOG_BACKUPS);
}

fn install_panic_hook(log_path: PathBuf) {
    let _ = LOG_PATH.set(log_path);
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        let msg = format!("panic at {}: {}", location, payload);
        if let Some(path) = LOG_PATH.get() {
            log_event(path, "fatal", "panic", None, None, Some(false), None, Some(&msg));
        }
    }));
}

fn main() {
    let cfg = GatewayConfig::from_env();
    let native_log_path = cfg.data_dir_a.join("logs").join("native-host.jsonl");
    install_panic_hook(native_log_path.clone());

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    loop {
        match read_frame(&mut reader) {
            FrameRead::Eof => break,
            FrameRead::Message(req) => {
                let started = Instant::now();
                let req_id = req.as_object().and_then(|o| o.get("req_id")).cloned();
                let action = req
                    .as_object()
                    .and_then(|o| o.get("action"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);

                let resp = handle_request(&cfg, &req);
                let duration_ms = started.elapsed().as_millis() as u64;
                let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let err_str = resp
                    .get("error")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);

                log_event(
                    &native_log_path,
                    if ok { "info" } else { "error" },
                    "request",
                    req_id.as_ref(),
                    action.as_deref(),
                    Some(ok),
                    Some(duration_ms),
                    err_str.as_deref(),
                );

                if write_frame(&mut writer, &resp).is_err() {
                    break;
                }
            }
            FrameRead::RecoverableError(err) => {
                let msg = format!("读取请求失败(payload 截断或非合法 JSON): {}", err);
                log_event(
                    &native_log_path,
                    "error",
                    "frame_error",
                    None,
                    None,
                    Some(false),
                    None,
                    Some(&msg),
                );
                let resp = build_status(&cfg, false, Some(msg));
                if write_frame(&mut writer, &resp).is_err() {
                    break;
                }
            }
            FrameRead::FatalError(err) => {
                let msg = format!("读取请求失败: {}", err);
                log_event(
                    &native_log_path,
                    "error",
                    "frame_error",
                    None,
                    None,
                    Some(false),
                    None,
                    Some(&msg),
                );
                let resp = build_status(&cfg, false, Some(msg));
                let _ = write_frame(&mut writer, &resp);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_native_log_rotation_3mb_x2_and_jsonl_fields() {
        assert_eq!(NATIVE_LOG_MAX_BYTES, 3 * 1024 * 1024);
        assert_eq!(NATIVE_LOG_BACKUPS, 2);

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gw_host_rs_nlog_{}", nanos));
        let log_path = dir.join("logs").join("native-host.jsonl");

        // 用 64 字节小阈值验证 2 份滚动轮转（.1 / .2）
        for i in 0..4 {
            let rec = json!({
                "ts": now_iso_utc(),
                "pid": std::process::id(),
                "level": "info",
                "event": "request",
                "req_id": format!("r-{}", i),
                "action": "status",
                "ok": true,
                "duration_ms": 1,
                "error": Value::Null,
            });
            write_log_record(&log_path, &rec, 64, 2);
        }

        assert!(log_path.is_file());
        assert!(rotated_log_path(&log_path, 1).is_file());
        assert!(rotated_log_path(&log_path, 2).is_file());
        assert!(!rotated_log_path(&log_path, 3).exists());

        let content = fs::read_to_string(&log_path).unwrap();
        let parsed: Value = serde_json::from_str(content.lines().last().unwrap()).unwrap();
        assert_eq!(parsed["action"], "status");
        assert_eq!(parsed["pid"], std::process::id());
        assert!(parsed["ts"].as_str().unwrap().ends_with('Z'));

        let _ = fs::remove_dir_all(&dir);
    }
}
