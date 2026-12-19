//! Gemini Gateway Native Host：双通道共享 MCP 端口，管理会话独立。
//! 内置性能优化：
//! - 纯 v3 单端口（默认 8787）启停与探测，绝不探测旧 v2 8782 端口
//! - `start` 通过 Win32 CreateProcessW 直启 main_v3.py
//! - 5MB 日志轮转（gateway.log -> gateway.log.1）
//! - `tail_log` 使用 `SeekFrom::End` 尾部定长块读取
//! - 就绪探测采用指数退避（20ms -> 50ms -> 100ms -> 200ms）+ 早退检测
//! - 支持环境变量覆盖（GW_ROOT_DIR / GW_PORT_A 等）以便黑盒隔离测试

use crate::http_client::{get_loopback_json, post_loopback, probe_tcp};
use crate::sha256::sha256_hex;
use crate::win32::{
    find_pid_by_port, find_pids_by_port, query_process_image_path, spawn_detached_to_log,
    terminate_pid,
};
use serde_json::{json, Map, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

pub const CHANNEL_A: &str = "a";
pub const CHANNEL_B: &str = "b";
pub const COOKIE_A: &str = "gw_auth";
pub const COOKIE_B: &str = "gw_gpt_auth";
pub const LOG_ROTATE_BYTES: u64 = 5 * 1024 * 1024;

/// 指数退避序列（毫秒）：20 -> 50 -> 100 -> 200（上限 200ms）。
const BACKOFF_MS: [u64; 4] = [20, 50, 100, 200];

#[derive(Clone, Debug)]
pub struct GatewayConfig {
    pub root: PathBuf,
    pub venv_python: PathBuf,
    pub port_a: u16,
    pub data_dir_a: PathBuf,
    pub data_dir_b: PathBuf,
    pub start_timeout_ms: u64,
}

impl GatewayConfig {
    /// 从环境变量及当前可执行文件路径推导配置。
    pub fn from_env() -> Self {
        let root = std::env::var("GW_ROOT_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_gateway_root);

        let port_a = std::env::var("GW_PORT_A")
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(8787);

        let data_dir_a = std::env::var("GW_DATA_DIR_A")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("data"));

        let data_dir_b = std::env::var("GW_DATA_DIR_B")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("data-gpt"));

        let venv_python = std::env::var("GW_PYTHON_EXE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join(".venv").join("Scripts").join("python.exe"));

        let start_timeout_ms = std::env::var("GW_START_TIMEOUT_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(30_000);

        Self {
            root,
            venv_python,
            port_a,
            data_dir_a,
            data_dir_b,
            start_timeout_ms,
        }
    }

    fn admin_port(&self) -> u16 {
        std::env::var("GW_ADMIN_PORT").ok()
            .and_then(|s| s.trim().parse().ok()).filter(|p| *p > 0).unwrap_or(8788)
    }

    fn ticket_file(&self) -> PathBuf {
        self.data_dir_a.join("native-admin.ticket")
    }

    pub fn log_path_a(&self) -> PathBuf {
        self.data_dir_a.join("gateway.log")
    }

    pub fn log_path_b(&self) -> PathBuf {
        self.data_dir_b.join("gateway.log")
    }

    fn channel_data_dir(&self, channel: &str) -> &Path {
        if channel == CHANNEL_B {
            &self.data_dir_b
        } else {
            &self.data_dir_a
        }
    }

    fn channel_cookie_name(&self, channel: &str) -> &'static str {
        if channel == CHANNEL_B {
            COOKIE_B
        } else {
            COOKIE_A
        }
    }
}

fn default_gateway_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent1) = exe.parent() {
            if let Some(parent2) = parent1.parent() {
                return parent2.to_path_buf();
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// 写诊断日志到 gateway.log（绝不打印到 stdout 污染 Native Messaging 协议通道）。
fn append_log_line(log_path: &Path, line: &str) {
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(f, "{}", line);
    }
}

/// 启动前检查日志文件大小，超过阈值（默认 5MB）时轮转为 `<log>.1`。
pub fn rotate_log_if_needed(log_path: &Path, max_bytes: u64) {
    let meta = match fs::metadata(log_path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.len() < max_bytes {
        return;
    }
    let mut rotated = log_path.as_os_str().to_os_string();
    rotated.push(".1");
    let rotated_path = PathBuf::from(rotated);
    let _ = fs::remove_file(&rotated_path);
    let _ = fs::rename(log_path, &rotated_path);
}

/// 用 `SeekFrom::End` 尾部定长块读取日志末尾 `n_chars` 个字符，避免读取超大日志文件。
pub fn tail_log(log_path: &Path, n_chars: usize) -> String {
    let mut file = match File::open(log_path) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };
    let len = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => return String::new(),
    };
    if len == 0 || n_chars == 0 {
        return String::new();
    }

    // UTF-8 单字符最多 4 字节，按 n_chars * 4 取尾部窗口（至少 4KB）
    let max_bytes = (n_chars as u64).saturating_mul(4).max(4096);
    if len > max_bytes && file.seek(SeekFrom::End(-(max_bytes as i64))).is_err() {
        return String::new();
    }

    let mut buf = Vec::with_capacity(len.min(max_bytes) as usize);
    if file.read_to_end(&mut buf).is_err() {
        return String::new();
    }

    let text = String::from_utf8_lossy(&buf);
    let total_chars = text.chars().count();
    if total_chars <= n_chars {
        text.into_owned()
    } else {
        text.chars().skip(total_chars - n_chars).collect()
    }
}

/// 读取 `config.local.json` 中的 `public_base_url`（不触发 tailscale 子进程）。
fn local_public_base_url(root: &Path) -> String {
    if let Ok(env_url) = std::env::var("GW_PUBLIC_BASE_URL") {
        let trimmed = env_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let cfg_path = root.join("config.local.json");
    let content = match fs::read_to_string(cfg_path) {
        Ok(s) => s,
        Err(_) => return String::new(),
    };
    let val: Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(_) => return String::new(),
    };
    val.get("public_base_url")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .unwrap_or_default()
}

fn read_env_login_password() -> Option<String> {
    std::env::var("GATEWAY_LOGIN_PASSWORD")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

#[cfg(test)]
fn read_channel_cookie_value(cfg: &GatewayConfig, channel: &str) -> Option<String> {
    if let Some(password) = read_env_login_password() {
        return Some(sha256_hex(password.as_bytes()));
    }
    let cred_path = cfg.channel_data_dir(channel).join("credentials.json");
    let content = fs::read_to_string(cred_path).ok()?;
    let data: Value = serde_json::from_str(&content).ok()?;
    let password = data.get("login_password").and_then(Value::as_str)?;
    if password.is_empty() {
        return None;
    }
    Some(sha256_hex(password.as_bytes()))
}

fn fetch_health(port: u16) -> Option<Value> {
    get_loopback_json(port, "/health", &[], 1000)
}

fn is_health_ok(health: Option<&Value>) -> bool {
    health
        .and_then(|h| h.get("ok"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// 校验 /health 属于 Gemini Gateway 而非同端口其他仅返回 `{"ok": true}` 的服务。
fn is_gateway_health(health: Option<&Value>) -> bool {
    let Some(h) = health else {
        return false;
    };
    is_health_ok(Some(h))
        && (health_admin_port(h).is_some() || h.get("project_root").and_then(Value::as_str).is_some())
}

fn normalize_win_path_key(p: &Path) -> String {
    let raw = p.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.to_ascii_lowercase()
}

fn is_gateway_python_image(image_path: &Path, venv_python: &Path) -> bool {
    let img_key = normalize_win_path_key(image_path);
    let venv_key = normalize_win_path_key(venv_python);
    if !venv_key.is_empty() && img_key == venv_key {
        return true;
    }
    if let (Ok(img_canon), Ok(venv_canon)) =
        (fs::canonicalize(image_path), fs::canonicalize(venv_python))
    {
        if normalize_win_path_key(&img_canon) == normalize_win_path_key(&venv_canon) {
            return true;
        }
    }
    image_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("python.exe"))
        .unwrap_or(false)
}

struct ChannelSnapshot {
    admin_port: Option<u16>,
    running: bool,
    pid: Option<u32>,
    port: Option<u16>,
    project_root: Option<String>,
    public_url: Option<String>,
    log_path: String,
    single_port_v3: Option<bool>,
}

impl ChannelSnapshot {
    fn stopped(log_path: String) -> Self {
        Self {
            admin_port: None,
            running: false,
            pid: None,
            port: None,
            project_root: None,
            public_url: None,
            log_path,
            single_port_v3: None,
        }
    }

    fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("running".into(), Value::Bool(self.running));
        map.insert(
            "pid".into(),
            self.pid.map(|p| json!(p)).unwrap_or(Value::Null),
        );
        map.insert(
            "port".into(),
            self.port.map(|p| json!(p)).unwrap_or(Value::Null),
        );
        map.insert(
            "project_root".into(),
            self.project_root
                .as_ref()
                .map(|s| json!(s))
                .unwrap_or(Value::Null),
        );
        map.insert(
            "public_url".into(),
            self.public_url
                .as_ref()
                .map(|s| json!(s))
                .unwrap_or(Value::Null),
        );
        map.insert("log_path".into(), json!(self.log_path));
        if let Some(v3) = self.single_port_v3 {
            map.insert("single_port_v3".into(), Value::Bool(v3));
        }
        Value::Object(map)
    }
}

fn probe_v3_port(cfg: &GatewayConfig) -> ChannelSnapshot {
    let port = cfg.port_a;
    let log_path = cfg.log_path_a().to_string_lossy().into_owned();

    // 前置 Win32 TCP 表检查（<1ms）：无监听 PID 直接返回未运行，消除死端口等待
    let pid = find_pid_by_port(port);
    if pid.is_none() || !probe_tcp(port, 300) {
        return ChannelSnapshot::stopped(log_path);
    }

    health_snapshot(fetch_health(port), pid, port, log_path)
}

fn health_snapshot(
    health: Option<Value>,
    pid: Option<u32>,
    port: u16,
    log_path: String,
) -> ChannelSnapshot {
    if !is_health_ok(health.as_ref()) {
        return ChannelSnapshot::stopped(log_path);
    }

    let mut project_root = None;
    let mut public_url = None;
    let mut port_val = port;

    if let Some(h) = health.as_ref().and_then(Value::as_object) {
        project_root = h
            .get("project_root")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        public_url = h
            .get("public_url")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        if let Some(p) = h.get("port").and_then(Value::as_u64) {
            if let Ok(p16) = u16::try_from(p) {
                port_val = p16;
            }
        }
    }

    ChannelSnapshot {
        admin_port: health.as_ref().and_then(health_admin_port),
        running: true,
        pid,
        port: Some(port_val),
        project_root,
        public_url,
        log_path,
        single_port_v3: Some(true),
    }
}

/// 构造统一 status 响应（纯 v3 单端口模式：仅探测 port_a，绝不探测旧 v2 8782 端口）。
pub fn build_status(cfg: &GatewayConfig, ok: bool, error: Option<String>) -> Value {
    let a = probe_v3_port(cfg);
    let single_port_v3 = a.running;
    let b = if a.running {
        // 两个通道共用端口和进程，但必须由各自的健康接口报告项目目录。
        health_snapshot(
            get_loopback_json(cfg.port_a, "/gpt/health", &[], 1000),
            a.pid,
            cfg.port_a,
            cfg.log_path_b().to_string_lossy().into_owned(),
        )
    } else {
        ChannelSnapshot::stopped(cfg.log_path_b().to_string_lossy().into_owned())
    };

    json!({
        "ok": ok,
        "running": a.running,
        "pid": a.pid,
        "port": a.port,
        "admin_port": a.admin_port.unwrap_or_else(|| cfg.admin_port()),
        "project_root": a.project_root,
        "public_url": a.public_url,
        "log_path": a.log_path,
        "single_port_v3": single_port_v3,
        "a": a.to_json(),
        "b": b.to_json(),
        "error": error,
    })
}

fn health_admin_port(health: &Value) -> Option<u16> {
    u16::try_from(health["admin_port"].as_u64()?).ok().filter(|p| *p != 0)
}

fn ready_admin(port: u16) -> Option<u16> {
    let health = fetch_health(port)?;
    let admin = health_admin_port(&health)?;
    let pid = find_pid_by_port(port)?;
    (is_health_ok(Some(&health)) && admin != port && find_pid_by_port(admin) == Some(pid))
        .then_some(admin)
}

// 仅取本次启动的诊断行，避免整段历史日志和凭证流入网页面板。
fn startup_detail(log: &Path) -> Option<String> {
    let tail = tail_log(log, 4096);
    let current = tail.rsplit("==== [gw_host]").next()?;
    current.lines().rev().map(str::trim).find(|line| {
        let lower = line.to_lowercase();
        !line.is_empty() && !line.contains("====")
            && ["error", "fatal", "failed", "exception", "失败", "错误", "不存在", "拒绝", "无法"]
                .iter().any(|key| lower.contains(key))
            && !["password", "cookie", "token", "secret", "ticket", "authorization", "bearer", "口令", "密钥", "凭证"]
                .iter().any(|key| lower.contains(key))
    }).map(|line| line.chars().take(240).collect())
}

/// 指数退避等待端口就绪，同时检测子进程是否提前退出。
fn wait_until_ready(
    proc: &crate::win32::SpawnedProcess,
    port: u16,
    timeout_ms: u64,
    prefix: &str,
) -> Result<(), String> {
    let start = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    let mut step = 0usize;

    loop {
        if let Some(exit_code) = proc.try_exit_code() {
            return Err(format!("{}进程提前退出(exit={})", prefix, exit_code));
        }
        if probe_tcp(port, 150) && ready_admin(port).is_some() {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!("{}超时({}ms 内端口 {} 或管理端未就绪)", prefix, timeout_ms, port));
        }
        let sleep_ms = BACKOFF_MS[step.min(BACKOFF_MS.len() - 1)];
        step = step.saturating_add(1);
        thread::sleep(Duration::from_millis(sleep_ms));
    }
}

/// 构造 main_v3.py 启动参数；仅在本地已配置 public_base_url 时显式传递，
/// 为空时省略 `--public-base-url`，委托 main_v3.py 通过 Tailscale Named Pipe 快速探测。
fn build_v3_spawn_args(
    cfg: &GatewayConfig,
    main_v3: &Path,
    local_base: &str,
) -> Vec<String> {
    let mut args = vec![
        main_v3.to_string_lossy().into_owned(),
        // 清单不是显式 CLI 参数，目录校验和回退顺序由 Python 统一处理。
        "--projects-file".to_string(),
        cfg.root.join("projects.json").to_string_lossy().into_owned(),
        "--admin-port".to_string(),
        cfg.admin_port().to_string(),
        "--bootstrap-ticket-file".to_string(),
        cfg.ticket_file().to_string_lossy().into_owned(),
        "--port".to_string(),
        cfg.port_a.to_string(),
        "--data-dir".to_string(),
        cfg.data_dir_a.to_string_lossy().into_owned(),
        "--data-dir-b".to_string(),
        cfg.data_dir_b.to_string_lossy().into_owned(),
    ];
    if !local_base.is_empty() {
        args.push("--public-base-url".to_string());
        args.push(local_base.to_string());
    }
    args
}

/// 直启 main_v3.py（绕过 launch-v3.ps1 与 powershell.exe，显式解耦 agent-bridge）。
fn spawn_v3(cfg: &GatewayConfig) -> Result<(), String> {
    let main_v3 = cfg.root.join("main_v3.py");
    if !main_v3.exists() {
        return Err(format!("找不到 v3 入口文件: {}", main_v3.display()));
    }

    let local_base = local_public_base_url(&cfg.root);
    let _ = fs::create_dir_all(&cfg.data_dir_a);
    let _ = fs::create_dir_all(&cfg.data_dir_b);

    let log_path = cfg.log_path_a();
    rotate_log_if_needed(&log_path, LOG_ROTATE_BYTES);
    append_log_line(
        &log_path,
        &format!("==== [gw_host] 直启 v3 单进程 ({}) ====", cfg.port_a),
    );

    let args = build_v3_spawn_args(cfg, &main_v3, &local_base);

    let env_overrides = [
        ("PYTHONUNBUFFERED", "1".to_string()),
        ("PYTHONUTF8", "1".to_string()),
        ("PYTHONIOENCODING", "utf-8".to_string()),
        ("GATEWAY_SESSION_COOKIE", COOKIE_A.to_string()),
    ];

    let proc = spawn_detached_to_log(
        &cfg.venv_python,
        &args,
        &cfg.root,
        &env_overrides,
        &log_path,
    )
    .map_err(|e| format!("启动 v3 失败: {}", e))?;

    wait_until_ready(&proc, cfg.port_a, cfg.start_timeout_ms, "v3 启动").map_err(|err| {
        match proc.terminate() {
            Ok(()) => err,
            Err(reason) => format!("{}，子进程清理失败：{}", err, reason),
        }
    })
}

pub fn action_status(cfg: &GatewayConfig) -> Value {
    build_status(cfg, true, None)
}

pub fn action_start(cfg: &GatewayConfig, _mode: Option<&str>) -> Value {
    if !cfg.venv_python.exists() {
        return build_status(
            cfg,
            false,
            Some(format!("找不到 Python 解释器: {}", cfg.venv_python.display())),
        );
    }

    if probe_tcp(cfg.port_a, 300) {
        if ready_admin(cfg.port_a).is_some() {
            return build_status(cfg, true, None);
        }
        return build_status(
            cfg,
            false,
            Some(format!(
                "端口 {} 被占用或管理端未就绪，请核对两个监听端口",
                cfg.port_a
            )),
        );
    }

    match spawn_v3(cfg) {
        Ok(()) => build_status(cfg, true, None),
        Err(e) => {
            let detail = if e.starts_with("v3 启动") { startup_detail(&cfg.log_path_a()) } else { None };
            let mut result = build_status(cfg, false, Some(e.clone()));
            result["detail"] = json!(detail.unwrap_or(e));
            result
        }
    }
}

// 冷启动消费初始票，过期或重连时通过受保护目录请求新票。票据不进入扩展或日志。
fn admin_session(cfg: &GatewayConfig) -> Option<(u16, String)> {
    let port = ready_admin(cfg.port_a)?;
    let path = cfg.ticket_file();
    let origin = format!("http://127.0.0.1:{}", port);
    for refresh in [false, true] {
        if refresh {
            fs::write(path.with_extension("request"), b"").ok()?;
            let deadline = Instant::now() + Duration::from_secs(4);
            while !path.is_file() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
            }
        }
        let Ok(raw) = fs::read(&path) else { continue };
        fs::remove_file(&path).ok()?;
        let payload: Value = serde_json::from_slice(&raw).ok()?;
        let ticket = payload["ticket"].as_str()?;
        if ready_admin(cfg.port_a)? != port { return None; }
        let resp = post_loopback(port, "/bootstrap", &[
            ("Origin", &origin), ("Sec-Fetch-Site", "same-origin"),
            ("X-Gateway-CSRF", "1"), ("Content-Type", "application/json"),
        ], json!({"ticket":ticket}).to_string().as_bytes(), 2000)?;
        if resp.status == 200 {
            return Some((port, resp.admin_session?));
        }
    }
    None
}

fn request_graceful_shutdown(cfg: &GatewayConfig) -> bool {
    let Some((port, session)) = admin_session(cfg) else { return false };
    let origin = format!("http://127.0.0.1:{}", port);
    let cookie = format!("gw_admin_session={}", session);
    let headers = [
        ("Origin", origin.as_str()), ("Sec-Fetch-Site", "same-origin"),
        ("X-Gateway-CSRF", "1"), ("Content-Type", "application/json"),
        ("Cookie", cookie.as_str()),
    ];
    matches!(post_loopback(port, "/admin/api/shutdown", &headers, b"{}", 2000),
             Some(resp) if (200..300).contains(&resp.status))
}

/// 轮询等待端口释放（同时确认无监听 PID 且 TCP 不可连）。
fn wait_port_released(port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut step = 0usize;
    while Instant::now() < deadline {
        if find_pid_by_port(port).is_none() && !probe_tcp(port, 150) {
            return true;
        }
        let sleep_ms = BACKOFF_MS[step.min(BACKOFF_MS.len() - 1)];
        step = step.saturating_add(1);
        thread::sleep(Duration::from_millis(sleep_ms));
    }
    find_pid_by_port(port).is_none() && !probe_tcp(port, 150)
}

pub fn action_stop(cfg: &GatewayConfig) -> Value {
    let port = cfg.port_a;
    let initial_pids = find_pids_by_port(port);
    if initial_pids.is_empty() && !probe_tcp(port, 300) {
        return build_status(cfg, true, None);
    }

    // 身份校验 1：必须先通过 /health (ok == true 且含网关特有字段) 确认目标是 Gemini Gateway，否则拒绝发送凭据或强杀
    if !is_gateway_health(fetch_health(port).as_ref()) {
        return build_status(
            cfg,
            false,
            Some(format!(
                "Gemini: 端口 {} 未通过网关 /health 校验，拒绝发送凭据或终止非网关进程",
                port
            )),
        );
    }

    // 优先走回环优雅停机，等待最多 2.5s 让 uvicorn/SQLite WAL 干净落盘
    if request_graceful_shutdown(cfg)
        && wait_port_released(port, Duration::from_millis(2500))
    {
        return build_status(cfg, true, None);
    }

    // 优雅停机未被支持或 2.5s 超时仍未释放，降级为 terminate_pid 兜底（身份校验 2：核验进程镜像为网关 Python）
    let mut errors = Vec::new();
    let mut terminated_any = false;
    let pids = find_pids_by_port(port);
    if pids.is_empty() {
        if probe_tcp(port, 150) {
            errors.push(format!("Gemini: 端口 {} 在监听,但未能解析出对应的 PID", port));
        }
    } else {
        for pid in pids {
            match query_process_image_path(pid) {
                Some(img) if is_gateway_python_image(&img, &cfg.venv_python) => {
                    terminated_any = true;
                    if let Err(e) = terminate_pid(pid, 5000) {
                        errors.push(format!("Gemini: 终止 PID {} 失败: {}", pid, e));
                    }
                }
                Some(img) => {
                    errors.push(format!(
                        "Gemini: 拒绝终止 PID {}（进程镜像 {} 不属于网关 Python）",
                        pid,
                        img.display()
                    ));
                }
                None => {
                    errors.push(format!(
                        "Gemini: 拒绝终止 PID {}（无法获取进程镜像路径以校验身份）",
                        pid
                    ));
                }
            }
        }
        if terminated_any && !wait_port_released(port, Duration::from_secs(5)) {
            errors.push(format!(
                "Gemini: 已发送终止信号,但 5 秒内端口 {} 仍未释放",
                port
            ));
        }
    }

    if errors.is_empty() {
        build_status(cfg, true, None)
    } else {
        build_status(cfg, false, Some(errors.join("；")))
    }
}

pub fn action_token(cfg: &GatewayConfig, raw_channel: Option<&str>) -> Value {
    let channel = match raw_channel {
        Some(CHANNEL_B) => CHANNEL_B,
        _ => CHANNEL_A,
    };
    let cookie_name = cfg.channel_cookie_name(channel);
    let cred_path = cfg.channel_data_dir(channel).join("credentials.json");

    let local_base = local_public_base_url(&cfg.root);
    let public_url: Value = if local_base.is_empty() {
        Value::Null
    } else if channel == CHANNEL_B {
        json!(format!("{}/gpt", local_base))
    } else {
        json!(local_base)
    };

    if let Some(password) = read_env_login_password() {
        let cookie_value = sha256_hex(password.as_bytes());
        return json!({
            "ok": true,
            "cookie_name": cookie_name,
            "cookie_value": cookie_value,
            "channel": channel,
            "public_url": public_url,
            "error": Value::Null,
        });
    }

    if !cred_path.exists() {
        return json!({
            "ok": false,
            "cookie_name": cookie_name,
            "cookie_value": Value::Null,
            "channel": channel,
            "public_url": public_url,
            "error": format!("credentials.json 不存在: {}", cred_path.display()),
        });
    }

    let content = match fs::read_to_string(&cred_path) {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "ok": false,
                "cookie_name": cookie_name,
                "cookie_value": Value::Null,
                "channel": channel,
                "public_url": public_url,
                "error": format!("credentials.json 读取失败: {}", e),
            });
        }
    };

    let data: Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": false,
                "cookie_name": cookie_name,
                "cookie_value": Value::Null,
                "channel": channel,
                "public_url": public_url,
                "error": format!("credentials.json 解析失败: {}", e),
            });
        }
    };

    let password = data
        .get("login_password")
        .and_then(Value::as_str)
        .unwrap_or("");
    if password.is_empty() {
        return json!({
            "ok": false,
            "cookie_name": cookie_name,
            "cookie_value": Value::Null,
            "channel": channel,
            "public_url": public_url,
            "error": "credentials.json 中没有 login_password",
        });
    }

    let cookie_value = sha256_hex(password.as_bytes());
    json!({
        "ok": true,
        "cookie_name": cookie_name,
        "cookie_value": cookie_value,
        "channel": channel,
        "public_url": public_url,
        "error": Value::Null,
    })
}

/// 处理单条 Native Messaging JSON 请求；若请求含 `req_id`，在响应中原样回传。
pub fn handle_request(cfg: &GatewayConfig, request: &Value) -> Value {
    let req_id = request
        .as_object()
        .and_then(|o| o.get("req_id"))
        .filter(|v| !v.is_null())
        .cloned();

    let action = request
        .as_object()
        .and_then(|o| o.get("action"))
        .and_then(Value::as_str);
    let channel = request
        .as_object()
        .and_then(|o| o.get("channel"))
        .and_then(Value::as_str);
    let mode = request
        .as_object()
        .and_then(|o| o.get("mode"))
        .and_then(Value::as_str);

    let mut resp = match action {
        Some("status") => action_status(cfg),
        Some("start") => action_start(cfg, mode),
        Some("stop") => action_stop(cfg),
        Some("admin_session") => match admin_session(cfg) {
            Some((port, session)) => json!({"ok":true, "admin_port":port,
                "cookie_name":"gw_admin_session", "cookie_value":session}),
            None => json!({"ok":false, "error":"管理会话未就绪，请从面板启动网关或在管理页登录"}),
        },
        Some("token") => action_token(cfg, channel),
        other => build_status(
            cfg,
            false,
            Some(format!("未知的 action: {:?}", other)),
        ),
    };

    if let (Some(id), Some(obj)) = (req_id, resp.as_object_mut()) {
        obj.insert("req_id".to_string(), id);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gw_host_rs_{}_{}", tag, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_rotate_log_at_5mb_threshold() {
        let dir = make_temp_dir("rotate");
        let log_path = dir.join("gateway.log");
        let rotated = dir.join("gateway.log.1");

        // 小于阈值不轮转
        fs::write(&log_path, vec![b'a'; 1024]).unwrap();
        rotate_log_if_needed(&log_path, LOG_ROTATE_BYTES);
        assert!(log_path.exists());
        assert!(!rotated.exists());

        // 达到 5MB 阈值时轮转到 gateway.log.1
        fs::write(&log_path, vec![b'b'; LOG_ROTATE_BYTES as usize]).unwrap();
        rotate_log_if_needed(&log_path, LOG_ROTATE_BYTES);
        assert!(!log_path.exists());
        assert!(rotated.exists());
        assert_eq!(fs::metadata(&rotated).unwrap().len(), LOG_ROTATE_BYTES);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tail_log_seek_from_end_and_utf8_lossy() {
        let dir = make_temp_dir("tail");
        let log_path = dir.join("gateway.log");

        // 写入 64KB 前缀 + 尾部中文标记，验证 SeekFrom::End 精准读取尾部
        let mut data = vec![b'x'; 64 * 1024];
        data.extend_from_slice("结尾标记:启动成功\n".as_bytes());
        fs::write(&log_path, &data).unwrap();

        let tail = tail_log(&log_path, 20);
        assert!(tail.ends_with("结尾标记:启动成功\n"));
        assert_eq!(tail.chars().count(), 20);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_action_token_and_req_id_passthrough() {
        let dir = make_temp_dir("token");
        let data_a = dir.join("data");
        fs::create_dir_all(&data_a).unwrap();
        fs::write(
            data_a.join("credentials.json"),
            r#"{"login_password":"secret-password"}"#,
        )
        .unwrap();
        fs::write(
            dir.join("config.local.json"),
            r#"{"public_base_url":"https://demo.ts.net/"}"#,
        )
        .unwrap();

        let cfg = GatewayConfig {
            root: dir.clone(),
            venv_python: dir.join("python.exe"),
            port_a: 18787,
            data_dir_a: data_a,
            data_dir_b: dir.join("data-gpt"),
            start_timeout_ms: 1000,
        };

        let resp = handle_request(&cfg, &json!({"action": "token", "channel": "a", "req_id": "r-42"}));
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["cookie_name"], "gw_auth");
        assert_eq!(
            resp["cookie_value"],
            "d5adca02c9a46dae33101e9727798d0dd091e155cdfb83a851f9706a7d00eb7d"
        );
        assert_eq!(resp["public_url"], "https://demo.ts.net");
        assert_eq!(resp["req_id"], "r-42");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_build_v3_spawn_args_omits_public_base_url_when_empty() {
        let dir = make_temp_dir("v3args");
        let cfg = GatewayConfig {
            root: dir.clone(),
            venv_python: dir.join("python.exe"),
            port_a: 18787,
            data_dir_a: dir.join("data"),
            data_dir_b: dir.join("data-gpt"),
            start_timeout_ms: 1000,
        };
        let main_v3 = dir.join("main_v3.py");

        let args_empty = build_v3_spawn_args(&cfg, &main_v3, "");
        assert!(!args_empty.iter().any(|a| a == "--public-base-url"));

        let args_with_url = build_v3_spawn_args(&cfg, &main_v3, "https://demo.ts.net");
        let pos = args_with_url
            .iter()
            .position(|a| a == "--public-base-url")
            .expect("should include --public-base-url");
        assert_eq!(args_with_url[pos + 1], "https://demo.ts.net");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_is_gateway_python_image_matching() {
        let venv = Path::new(r"C:\path\to\proj\.venv\Scripts\python.exe");
        assert!(is_gateway_python_image(
            Path::new(r"c:\path\to\proj\.venv\scripts\python.exe"),
            venv
        ));
        assert!(is_gateway_python_image(
            Path::new(r"C:\path\to\Python312\PYTHON.EXE"),
            venv
        ));
        assert!(!is_gateway_python_image(
            Path::new(r"C:\path\to\notepad.exe"),
            venv
        ));
        assert!(!is_gateway_python_image(
            Path::new(r"C:\path\to\node.exe"),
            venv
        ));
    }

    #[test]
    fn test_probe_v3_port_returns_not_running_when_health_not_ok() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let dir = make_temp_dir("probe_non_gw");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handle = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_secs(3);
            while !stop_bg.load(Ordering::Relaxed) && Instant::now() < deadline {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"ok\":false}";
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        });

        let cfg = GatewayConfig {
            root: dir.clone(),
            venv_python: dir.join("python.exe"),
            port_a: port,
            data_dir_a: dir.join("data"),
            data_dir_b: dir.join("data-gpt"),
            start_timeout_ms: 1000,
        };
        let snap = probe_v3_port(&cfg);
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
        assert!(!snap.running, "非网关 /health (ok!=true) 时 running 必须为 false");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_action_stop_refuses_cookie_and_terminate_for_non_gateway() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        let dir = make_temp_dir("stop_non_gw");
        let data_a = dir.join("data");
        fs::create_dir_all(&data_a).unwrap();
        fs::write(
            data_a.join("credentials.json"),
            r#"{"login_password":"top-secret-password"}"#,
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let seen_reqs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = seen_reqs.clone();

        let handle = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_secs(3);
            while !stop_bg.load(Ordering::Relaxed) && Instant::now() < deadline {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut buf = [0u8; 2048];
                    if let Ok(n) = stream.read(&mut buf) {
                        seen_bg
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                    }
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        });

        let cfg = GatewayConfig {
            root: dir.clone(),
            venv_python: dir.join("python.exe"),
            port_a: port,
            data_dir_a: data_a,
            data_dir_b: dir.join("data-gpt"),
            start_timeout_ms: 1000,
        };

        let resp = action_stop(&cfg);
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

        assert_eq!(resp["ok"], false);
        let err = resp["error"].as_str().unwrap_or("");
        assert!(err.contains("/health"), "错误应说明未通过 /health 校验: {}", err);
        let reqs = seen_reqs.lock().unwrap();
        assert!(
            reqs.iter().all(|r| !r.contains("gw_auth") && !r.contains("/admin/api/shutdown")),
            "非网关端口绝不能收到 Cookie 或 shutdown 请求: {:?}",
            *reqs
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_action_stop_refuses_terminate_when_image_not_python() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let dir = make_temp_dir("stop_non_py");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();

        let handle = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !stop_bg.load(Ordering::Relaxed) && Instant::now() < deadline {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.starts_with("GET /health ") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 29\r\nConnection: close\r\n\r\n{\"ok\":true,\"admin_port\":8788}"
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                    };
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        });

        let cfg = GatewayConfig {
            root: dir.clone(),
            venv_python: dir.join("python.exe"),
            port_a: port,
            data_dir_a: dir.join("data"),
            data_dir_b: dir.join("data-gpt"),
            start_timeout_ms: 1000,
        };

        let resp = action_stop(&cfg);
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

        assert_eq!(resp["ok"], false);
        let err = resp["error"].as_str().unwrap_or("");
        assert!(
            err.contains("拒绝终止") && err.contains("Python"),
            "镜像不匹配时应拒绝强杀并返回明确错误: {}",
            err
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_action_stop_refuses_generic_ok_health_without_gateway_fields() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        let dir = make_temp_dir("stop_generic_ok");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let seen_reqs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = seen_reqs.clone();

        let handle = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_secs(3);
            while !stop_bg.load(Ordering::Relaxed) && Instant::now() < deadline {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut buf = [0u8; 2048];
                    if let Ok(n) = stream.read(&mut buf) {
                        seen_bg
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        });

        let cfg = GatewayConfig {
            root: dir.clone(),
            venv_python: dir.join("python.exe"),
            port_a: port,
            data_dir_a: dir.join("data"),
            data_dir_b: dir.join("data-gpt"),
            start_timeout_ms: 1000,
        };

        let resp = action_stop(&cfg);
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

        assert_eq!(resp["ok"], false);
        let err = resp["error"].as_str().unwrap_or("");
        assert!(err.contains("/health"), "仅返回 ok:true 时应在 /health 校验拦截: {}", err);
        let reqs = seen_reqs.lock().unwrap();
        assert!(
            reqs.iter().all(|r| !r.contains("/admin/api/shutdown")),
            "未含网关特有字段时不应触发优雅停机: {:?}",
            *reqs
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gateway_login_password_env_priority() {
        use std::sync::Mutex;
        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap();

        let dir = make_temp_dir("env_pw");
        let data_a = dir.join("data");
        fs::create_dir_all(&data_a).unwrap();
        fs::write(
            data_a.join("credentials.json"),
            r#"{"login_password":"file-password"}"#,
        )
        .unwrap();

        let cfg = GatewayConfig {
            root: dir.clone(),
            venv_python: dir.join("python.exe"),
            port_a: 18787,
            data_dir_a: data_a,
            data_dir_b: dir.join("data-gpt"),
            start_timeout_ms: 1000,
        };

        let prev = std::env::var_os("GATEWAY_LOGIN_PASSWORD");
        std::env::set_var("GATEWAY_LOGIN_PASSWORD", "env-priority-pw");
        let expected_env_hash = sha256_hex(b"env-priority-pw");

        let cookie = read_channel_cookie_value(&cfg, CHANNEL_A);
        let token_resp = action_token(&cfg, Some(CHANNEL_A));

        match prev {
            Some(v) => std::env::set_var("GATEWAY_LOGIN_PASSWORD", v),
            None => std::env::remove_var("GATEWAY_LOGIN_PASSWORD"),
        }

        assert_eq!(cookie.as_deref(), Some(expected_env_hash.as_str()));
        assert_eq!(token_resp["ok"], true);
        assert_eq!(token_resp["cookie_value"], expected_env_hash);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_wait_until_ready_detects_early_exit_even_if_port_is_open() {
        use std::net::TcpListener;

        let dir = make_temp_dir("wait_early_exit");
        let log_path = dir.join("gateway.log");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let cmd_exe = std::env::var_os("ComSpec")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cmd.exe"));
        let proc = spawn_detached_to_log(
            &cmd_exe,
            &["/c".to_string(), "exit".to_string(), "7".to_string()],
            &dir,
            &[],
            &log_path,
        )
        .expect("spawn cmd.exe");

        // 等待子进程退出后调用 wait_until_ready，验证先查 try_exit_code 而不会被非健康端口误判就绪
        thread::sleep(Duration::from_millis(150));
        let res = wait_until_ready(&proc, port, 500, "v3 启动");
        drop(listener);
        let err = res.expect_err("子进程提前退出必须返回 Err");
        assert!(err.contains("提前退出(exit=7)"), "错误信息不匹配: {}", err);
        let _ = fs::remove_dir_all(&dir);
    }
}
