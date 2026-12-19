// background.js
// MV3 service worker：转发面板请求、同步登录 Cookie，并在网关空闲时检查更新。
// Gemini 与 ChatGPT 共用进程、端口和 gw_auth；按通道区分面板数据与登录路径。

const NATIVE_HOST_NAME = "com.gemini_gateway.host";
const NATIVE_REQ_TIMEOUT_MS = 40000; // 等宿主的 30 秒就绪探测先返回真实原因。
const HEALTH_TIMEOUT_MS = 1500;
const COCKPIT_TIMEOUT_MS = 5000;
const START_READY_POLL_INTERVAL_MS = 250;
const START_READY_TIMEOUT_MS = 30000;
// 与服务端 login_post 的 cookie 寿命保持一致（30 天）；剩余不足 7 天时静默续签，
// 避免临期刚好撞上 OAuth 重连而弹窗要口令。
const COOKIE_TTL_S = 30 * 24 * 3600;
const COOKIE_REFRESH_MARGIN_S = 7 * 24 * 3600;
const COOKIE_FAIL_COOLDOWN_MS = 60 * 1000;
const LOGIN_REDIRECT_COOLDOWN_MS = 10 * 1000;
// 面板共用一条 core SSE 连接，最后一个面板断开时关闭。
const PANEL_PORT_NAME = "gw-panel";
// 订阅全通道快照（&channel=all），确保 Gemini 与 ChatGPT 标签页各自按通道隔离消费
let adminPort = 8788;
function selectAdminPort(state) {
  const port = Number(state?.admin_port);
  // 只采纳端口，不允许响应指定携带会话的目标主机。
  if (Number.isInteger(port) && port > 0 && port <= 65535 && port !== 8787) adminPort = port;
}
function adminUrl(suffix = "") {
  return "http://127.0.0.1:" + adminPort + "/admin" + suffix;
}
let lastStartError = "";
const SSE_RECONNECT_BASE_MS = 1000;
const SSE_RECONNECT_MAX_MS = 30000;
const SSE_HEARTBEAT_TIMEOUT_MS = 45000;
const SSE_401_REFRESH_COOLDOWN_MS = 30000;
// 公网域名不再写死，也不再按 .ts.net 后缀放行：
// 正常情况下由 resolvePublicOrigin / probeHealth 从网关 /health 返回的权威 public_url 获取并严格比对 origin。

// 公网 OAuth 与管理会话分别维护，管理会话只在 /admin 下有效。
// cookie 的 url 必须带 scheme 和末尾斜杠,否则会被当成不匹配
// host_permissions 的来源而静默失败。
const CHANNELS = {
  a: {
    label: "Gemini",
    health: "http://127.0.0.1:8787/health",
    origin: "http://127.0.0.1:8787/",
    cookieName: "gw_auth",
    loginPath: "/login",
    authorizePath: "/authorize",
  },
  b: {
    label: "ChatGPT",
    health: "http://127.0.0.1:8787/gpt/health",
    origin: "http://127.0.0.1:8787/",
    cookieName: "gw_auth",
    loginPath: "/gpt/login",
    authorizePath: "/gpt/authorize",
  },
};

const cookieSyncInFlight = {};
const cookieSyncFailedAt = {};
const loopbackCookieInFlight = {};
const loopbackCookieFailedAt = {};
const loginRedirectAt = {};

// 扩展自动更新检测：仅认网关回环 /health 返回的验收门禁印记 extension_stamp。
// 印记持久化在 chrome.storage.local（跨 reload() 不丢失）；首次留基线，后续按已受理的重载请求去重。
const EXT_STAMP_KEY = "gw_extension_stamp";
const EXT_RELOAD_AT_KEY = "gw_extension_reload_at";
const EXT_RELOAD_COOLDOWN_MS = 5000;
let lastExtensionStamp = "";
let autoReloadTriggered = false;
let autoReloadChecking = false;

function updateBusy(health) {
  return health.update_busy === true || health.mcp_busy === true || health.mcp_busy_30s === true ||
    Number(health.running_jobs_count) > 0;
}

async function maybeAutoReloadExtension(health, updated = false) {
  if (autoReloadTriggered || autoReloadChecking) return;
  const stamp = typeof health?.extension_stamp === "string" ? health.extension_stamp.trim() : "";
  if (!stamp || health.restart_pending || health.update_pending_fp) return;
  autoReloadChecking = true;
  try {
    const local = chrome.storage.local;
    if (!lastExtensionStamp) {
      lastExtensionStamp = (await local.get(EXT_STAMP_KEY))[EXT_STAMP_KEY] || "";
    }
    if (lastExtensionStamp === stamp) return;
    // 新 worker 的 onInstalled(update) 可接棒，旧 worker 可能在 reload 后立即退出。
    if (lastExtensionStamp && !updated) {
      if (updateBusy(health)) return;
      const lastAt = (await local.get(EXT_RELOAD_AT_KEY))[EXT_RELOAD_AT_KEY] || 0;
      if (Date.now() - lastAt < EXT_RELOAD_COOLDOWN_MS) return;
      await local.set({ [EXT_RELOAD_AT_KEY]: Date.now() });
      if (["waiting_idle", "countdown", "restarting"].includes(autoRestartState.status)) return;
      // reload() 返回 void。同步抛错时不要提前消费印记，下次原有轮询继续。
      chrome.runtime.reload();
      autoReloadTriggered = true;
    }
    await local.set({ [EXT_STAMP_KEY]: stamp });
    lastExtensionStamp = stamp;
  } catch (_err) {
    // 读取失败不能视为首次安装，也不能把新版本写进缓存。
  } finally {
    autoReloadChecking = false;
  }
}

// 后端空闲自动重启状态机（由 check.ps1 验收通过写入 restart_pending.json 驱动，
// 经 /health 透出 restart_pending + py_fingerprint，扩展独立于网关进程树承接 10s 可取消倒计时）。
const AUTO_RESTART_COUNTDOWN_S = 10;
const AUTO_RESTART_COOLDOWN_MS = 30000;
const AUTO_RESTART_WAIT_POLL_MS = 5000;
const AUTO_RESTART_CANCELLED_FP_KEY = "gw_auto_restart_cancelled_fp";
let autoRestartState = { status: "idle", fp: "", targetPid: 0, remainingS: 0, error: "" };
let autoRestartCountdownTimer = null;
let autoRestartWaitTimer = null;
let autoRestartCancelledFp = "";
let autoRestartLastAttemptAt = 0;

async function loadAutoRestartCancelledFp() {
  if (autoRestartCancelledFp) {
    return autoRestartCancelledFp;
  }
  try {
    if (
      typeof chrome !== "undefined" &&
      chrome.storage &&
      chrome.storage.session &&
      typeof chrome.storage.session.get === "function"
    ) {
      const bag = await chrome.storage.session.get(AUTO_RESTART_CANCELLED_FP_KEY);
      const val =
        bag && typeof bag[AUTO_RESTART_CANCELLED_FP_KEY] === "string"
          ? bag[AUTO_RESTART_CANCELLED_FP_KEY]
          : "";
      if (!autoRestartCancelledFp && val) {
        autoRestartCancelledFp = val;
      }
    }
  } catch (_err) {
    // ignore storage error
  }
  return autoRestartCancelledFp;
}

function saveAutoRestartCancelledFp(fp) {
  const val = String(fp || "");
  autoRestartCancelledFp = val;
  try {
    if (
      typeof chrome !== "undefined" &&
      chrome.storage &&
      chrome.storage.session &&
      typeof chrome.storage.session.set === "function"
    ) {
      Promise.resolve(
        chrome.storage.session.set({ [AUTO_RESTART_CANCELLED_FP_KEY]: val })
      ).catch(() => {});
    }
  } catch (_err) {
    // ignore storage error
  }
}

void loadAutoRestartCancelledFp();

function getAutoRestartSnapshot() {
  if (!autoRestartState || autoRestartState.status === "idle") {
    return null;
  }
  return {
    status: autoRestartState.status,
    remaining_s: autoRestartState.remainingS,
    error: autoRestartState.error || "",
    fp: autoRestartState.fp || "",
  };
}

function clearAutoRestartTimers() {
  if (autoRestartCountdownTimer) {
    clearInterval(autoRestartCountdownTimer);
    autoRestartCountdownTimer = null;
  }
  if (autoRestartWaitTimer) {
    clearTimeout(autoRestartWaitTimer);
    autoRestartWaitTimer = null;
  }
}

function broadcastAutoRestartState() {
  if (typeof broadcastToPanels === "function") {
    broadcastToPanels({ type: "auto_restart_state", data: getAutoRestartSnapshot() });
  }
}

function scheduleAutoRestartIdlePoll() {
  if (autoRestartWaitTimer) return;
  autoRestartWaitTimer = setTimeout(() => {
    autoRestartWaitTimer = null;
    if (autoRestartState.status !== "waiting_idle") return;
    void (async () => {
      const a = await probeHealth("a").catch(() => null);
      evaluateAutoRestart(a);
    })();
  }, AUTO_RESTART_WAIT_POLL_MS);
}

// v1 由保有旧进程句柄的发布脚本接手启动，扩展只授权本次空闲停机。
// 不能把新协议降级为旧的 native stop，也不能把健康探测失败当作进程退出。
function verifiedUpdate(health) {
  return health?.running && health.idle_shutdown_v1 === true && !health.restart_pending &&
    typeof health.update_pending_fp === "string" && /^[a-f0-9]{16}$/.test(health.update_pending_fp) &&
    typeof health.update_id === "string" && /^[a-f0-9]{16}$/.test(health.update_id) &&
    Number.isSafeInteger(health.pid) && health.pid > 0 &&
    typeof health.started_at === "string" && health.started_at && typeof health.update_busy === "boolean";
}

function sameUpdate(target, health) {
  return verifiedUpdate(health) && target.updateId === health.update_id &&
    target.fp === health.update_pending_fp && target.targetPid === health.pid &&
    target.targetStartedAt === health.started_at;
}

async function authorizeIdleShutdown(target, fresh) {
  const skipped = { ok: false, skipped: true };
  if (!sameUpdate(target, fresh)) {
    await evaluateAutoRestart(fresh);
    return skipped;
  }
  function finish(status, error = "") {
    autoRestartState = { ...target, status, remainingS: 0, error };
    broadcastAutoRestartState();
    if (status === "waiting_idle") scheduleAutoRestartIdlePoll();
    return { ok: false, busy: status === "waiting_idle", error };
  }
  if (updateBusy(fresh)) return finish("waiting_idle");
  const authorized = await ensureLoopbackCookie("a").catch(() => false);
  if (target !== autoRestartState || target.updateId === autoRestartCancelledFp) return skipped;
  if (!authorized) return finish("failed", "本地授权不可用，未发起更新");
  finish("restarting");
  const flight = autoRestartState;
  try {
    const response = await fetchWithTimeout(adminUrl("/api/action"), {
      method: "POST", credentials: "include", cache: "no-store", redirect: "error",
      headers: { "Content-Type": "application/json", "X-Gateway-CSRF": "1" },
      body: JSON.stringify({ op: "shutdown_if_idle", target_pid: target.targetPid,
        target_started_at: target.targetStartedAt, py_fingerprint: target.fp, update_id: target.updateId }),
    }, COCKPIT_TIMEOUT_MS);
    const data = await response.json();
    if (flight !== autoRestartState) return skipped;
    if (response.status === 409 && data?.code === "UPDATE_BUSY") return finish("waiting_idle");
    if (response.status === 200 && data?.ok === true && data.shutting_down === true) {
      return { ok: true, accepted: true };
    }
  } catch (_err) {
    // 未知响应不补发，是否切换成功看后续 /health，而不是用 native stop 兜底。
  }
  return flight === autoRestartState ? finish("failed", "本次更新未获确认") : skipped;
}

async function executeAutoRestart({ manualRetry = false } = {}) {
  const target = autoRestartState;
  // 自动调用绝不在 failed/error 态重发（避免丢失/被拒响应后盲目重试）；仅用户手动点击“重试”放行
  const allowedStatuses = manualRetry
    ? ["waiting_idle", "countdown", "failed", "error"]
    : ["waiting_idle", "countdown"];
  if (target.updateId && !allowedStatuses.includes(target.status)) {
    return { ok: false, skipped: true };
  }
  clearAutoRestartTimers();
  const fresh = await probeHealth("a").catch(() => null);
  if (target !== autoRestartState) return { ok: false, skipped: true };
  if (target.updateId) return authorizeIdleShutdown(target, fresh);
  if (fresh?.update_pending_fp || fresh?.update_id) return { ok: false, skipped: true };
  const runningJobs = Number(fresh && fresh.running_jobs_count) || 0;
  if (!fresh || !fresh.running || !fresh.restart_pending) {
    autoRestartState = { status: "idle", fp: "", targetPid: 0, remainingS: 0, error: "" };
    broadcastAutoRestartState();
    return { ok: true, skipped: true };
  }
  if (fresh.mcp_busy === true || fresh.mcp_busy_30s === true || runningJobs > 0) {
    autoRestartState.status = "waiting_idle";
    autoRestartState.remainingS = 0;
    broadcastAutoRestartState();
    scheduleAutoRestartIdlePoll();
    return { ok: false, busy: true };
  }
  autoRestartState.status = "restarting";
  autoRestartState.remainingS = 0;
  autoRestartState.error = "";
  autoRestartLastAttemptAt = Date.now();
  broadcastAutoRestartState();
  const res = await handleRestart({ force: false });
  if (res && res.ok !== false && isGatewayReady(res)) {
    autoRestartState = { status: "idle", fp: "", targetPid: 0, remainingS: 0, error: "" };
    broadcastAutoRestartState();
    return res;
  }
  if (res && res.busy) {
    autoRestartState.status = "waiting_idle";
    autoRestartState.remainingS = 0;
    broadcastAutoRestartState();
    scheduleAutoRestartIdlePoll();
    return res;
  }
  autoRestartState.status = "failed";
  autoRestartState.error = (res && res.error) || "自动重启失败";
  broadcastAutoRestartState();
  return res || { ok: false, error: autoRestartState.error };
}

async function evaluateAutoRestart(healthA) {
  const prior = autoRestartState;
  const v1 = verifiedUpdate(healthA);
  if (prior.updateId && prior.status === "restarting") {
    if (!healthA?.running || prior.targetPid === healthA.pid) return;
    const matched = healthA.started_at && healthA.started_at !== prior.targetStartedAt &&
      healthA.boot_py_fingerprint === prior.fp;
    autoRestartState = matched ? { status: "idle" } :
      { ...prior, status: "failed", error: "新进程版本未确认" };
    broadcastAutoRestartState();
    return;
  }
  if (!v1 && (!healthA?.running || !healthA.restart_pending || healthA.update_pending_fp || healthA.update_id)) {
    if (autoRestartState.status !== "idle" && autoRestartState.status !== "restarting") {
      clearAutoRestartTimers();
      autoRestartState = { status: "idle", fp: "", targetPid: 0, remainingS: 0, error: "" };
      broadcastAutoRestartState();
    }
    return;
  }
  const fp = v1 ? healthA.update_pending_fp : String(healthA.restart_pending_fp || "");
  const updateId = v1 ? healthA.update_id : "";
  if (v1 && prior.status === "failed" && prior.updateId === updateId) return;
  if (fp && (updateId || fp) === autoRestartCancelledFp) {
    return;
  }
  if (autoRestartState.status === "restarting") {
    return;
  }
  const runningJobs = Number(healthA.running_jobs_count) || 0;
  const busy = v1 ? updateBusy(healthA) :
    Boolean(healthA.mcp_busy || healthA.mcp_busy_30s || runningJobs > 0);
  if (prior !== autoRestartState) return;
  const identity = v1 ? { updateId, targetStartedAt: healthA.started_at } : {};
  if (busy) {
    const changed = autoRestartState.status !== "waiting_idle" || autoRestartState.fp !== fp;
    clearAutoRestartTimers();
    autoRestartState = {
      status: "waiting_idle",
      ...identity,
      fp: fp,
      targetPid: Number(healthA.pid) || 0,
      remainingS: 0,
      error: "",
    };
    if (changed) {
      broadcastAutoRestartState();
    }
    scheduleAutoRestartIdlePoll();
    return;
  }
  if (autoRestartState.status === "countdown" && autoRestartState.fp === fp &&
      (v1 ? sameUpdate(prior, healthA) : !prior.updateId)) {
    return;
  }
  if (Date.now() - autoRestartLastAttemptAt < AUTO_RESTART_COOLDOWN_MS) {
    return;
  }
  clearAutoRestartTimers();
  autoRestartState = {
    status: "countdown",
    ...identity,
    fp: fp,
    targetPid: Number(healthA.pid) || 0,
    remainingS: AUTO_RESTART_COUNTDOWN_S,
    error: "",
  };
  broadcastAutoRestartState();
  autoRestartCountdownTimer = setInterval(() => {
    if (autoRestartState.status !== "countdown") {
      clearAutoRestartTimers();
      return;
    }
    autoRestartState.remainingS = Math.max(0, autoRestartState.remainingS - 1);
    broadcastAutoRestartState();
    if (autoRestartState.remainingS <= 0) {
      clearAutoRestartTimers();
      void executeAutoRestart();
    }
  }, 1000);
}

function cancelAutoRestart() {
  if (autoRestartState.updateId && autoRestartState.status === "restarting") return { ok: false };
  clearAutoRestartTimers();
  if (autoRestartState.fp) {
    saveAutoRestartCancelledFp(autoRestartState.updateId || autoRestartState.fp);
  }
  autoRestartState = { status: "cancelled", fp: autoRestartState.fp, targetPid: 0, remainingS: 0, error: "" };
  broadcastAutoRestartState();
  return { ok: true };
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || COCKPIT_TIMEOUT_MS);
  try {
    return await fetch(url, Object.assign({}, options || {}, { signal: controller.signal }));
  } finally {
    clearTimeout(timer);
  }
}

function channelApiName(channel) {
  return channel === "b" ? "chatgpt" : "gemini";
}

// 最近一次从网关 /health 拿到的公网 origin。网关没返回 public_url 时用它顶上，
// 两者都没有就返回空串，由调用方跳过 cookie 同步（不再猜一个写死的域名）。
let lastKnownPublicOrigin = "";

function resolvePublicOrigin(data) {
  const raw = data && typeof data.public_url === "string" ? data.public_url.trim() : "";
  if (raw) {
    try {
      const origin = new URL(raw).origin + "/";
      lastKnownPublicOrigin = origin;
      return origin;
    } catch (_err) {
      // 解析失败就用上一次已知的，最后才退化成空串
    }
  }
  return lastKnownPublicOrigin;
}

async function setCookieForOrigin(originUrl, cookieName, cookieValue, sameSiteMode) {
  try {
    const isHttps = originUrl.startsWith("https://");
    const cookie = await chrome.cookies.set({
      url: originUrl,
      name: cookieName,
      value: cookieValue,
      path: "/",
      httpOnly: true,
      secure: isHttps,
      sameSite: sameSiteMode || "lax",
      expirationDate: Math.floor(Date.now() / 1000) + COOKIE_TTL_S,
    });
    return Boolean(cookie);
  } catch (_err) {
    return false;
  }
}

async function hasFreshCookie(url, name, allowSession, marginSeconds = COOKIE_REFRESH_MARGIN_S) {
  try {
    const cookie = await chrome.cookies.get({ url, name });
    if (!cookie?.value) return false;
    if (!cookie.expirationDate) return allowSession;
    return cookie.expirationDate - Math.floor(Date.now() / 1000) > marginSeconds;
  } catch (_err) {
    return false;
  }
}

function hasCookieToken(reply) {
  return reply && reply.ok !== false && reply.cookie_name && reply.cookie_value;
}

// 回环和公网共用刷新流程，但冷却、在途任务、会话 Cookie 与 SameSite 策略互相独立。
async function syncChannelCookie(channel, { loopback, healthData, force }) {
  const key = CHANNELS[channel] ? channel : "a";
  const cfg = CHANNELS[key];
  const origin = loopback ? adminUrl() : resolvePublicOrigin(healthData);
  if (!origin) return false;
  const failedAt = loopback ? loopbackCookieFailedAt : cookieSyncFailedAt;
  const inFlight = loopback ? loopbackCookieInFlight : cookieSyncInFlight;
  if (!force) {
    if (Date.now() - (failedAt[key] || 0) < COOKIE_FAIL_COOLDOWN_MS) return false;
    if (await hasFreshCookie(origin, loopback ? "gw_admin_session" : cfg.cookieName, loopback,
        loopback ? 60 : COOKIE_REFRESH_MARGIN_S)) return true;
  }
  if (inFlight[key]) return inFlight[key];

  async function refresh() {
    if (loopback) {
      const session = await sendNativeMessage({ action: "admin_session" });
      if (!hasCookieToken(session) || session.cookie_name !== "gw_admin_session") return false;
      selectAdminPort(session);
      return Boolean(await chrome.cookies.set({
        url: adminUrl(), name: session.cookie_name, value: session.cookie_value,
        path: "/admin", httpOnly: true, secure: false, sameSite: "strict",
      }));
    }
    const token = await sendNativeMessage({ action: "token", channel: key });
    if (!hasCookieToken(token)) return false;
    return setCookieForOrigin(resolvePublicOrigin(healthData || token), token.cookie_name, token.cookie_value);
  }
  inFlight[key] = refresh().catch(() => false).then((ok) => {
    if (ok) delete failedAt[key];
    else failedAt[key] = Date.now();
    return ok;
  }).finally(() => { delete inFlight[key]; });
  return inFlight[key];
}

async function ensureLoopbackCookie(channel, opts) {
  return syncChannelCookie(channel, { loopback: true, force: opts?.force });
}

async function ensurePublicCookie(channel, healthData, force) {
  return syncChannelCookie(channel, { loopback: false, healthData, force });
}

// 两种驾驶舱请求都使用通道 a 的宿主鉴权，和 SSE 共用一次 401 刷新冷却。
async function requestCockpit(channel, action, payload, preview = false) {
  const key = CHANNELS[channel] ? channel : "a";
  const apiChannel = channelApiName(key);
  if (!await ensureLoopbackCookie("a")) return { ok: false, error: "未获取到本地回环会话鉴权" };
  try {
    const path = preview ? "/api/backups/undo-last/preview"
      : action ? "/api/action" : "/live_state?channel=all";
    const headers = { "X-Gateway-CSRF": "1" };
    const options = { method: action ? "POST" : "GET", credentials: "include", headers };
    if (action) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(Object.assign({ channel: apiChannel }, payload || {}));
    } else {
      options.cache = "no-store";
    }
    const request = () => fetchWithTimeout(adminUrl(path), options, COCKPIT_TIMEOUT_MS);
    let resp = await request();
    if (resp?.status === 401 && !nativeUnavailable &&
        Date.now() - lastSse401RefreshAt >= SSE_401_REFRESH_COOLDOWN_MS) {
      lastSse401RefreshAt = Date.now();
      if (await ensureLoopbackCookie("a", { force: true }).catch(() => false)) resp = await request();
    }
    const data = await resp.json();
    if (action || !resp.ok || !data || data.ok === false || !data.channels || typeof data.channels !== "object") return data;
    const snap = data.channels[apiChannel];
    if (!snap || typeof snap !== "object") return Object.assign({}, data, { single_port_v3: true });
    const merged = Object.assign({}, snap, {
      ok: true, channel: apiChannel, single_port_v3: true, channels: data.channels, loop_lag: data.loop_lag || null,
    });
    for (const field of ["gateway_version", "git_sha"]) {
      if (data[field] !== undefined || snap[field] !== undefined) merged[field] = data[field] || snap[field] || null;
    }
    return merged;
  } catch (err) {
    const prefix = action ? "执行驾驶舱操作失败:" : "获取驾驶舱状态失败:";
    return { ok: false, error: prefix + (err?.message || String(err)) };
  }
}

async function handleCockpitState(channel) {
  return requestCockpit(channel, false);
}

async function handleCockpitAction(channel, payload) {
  return requestCockpit(channel, true, payload);
}

// 常驻 Native Messaging 长连接（Chrome 105+ connectNative 天然保活 SW，无需 offscreen）。
// 通过单调递增 req_id 将每次 postMessage 与 onMessage 响应精确关联，支持并发多请求复用同一 Rust 进程。
let nativePort = null;
let nativeReqSeq = 0;
const nativePending = new Map();
let nativeUnavailable = false;

function resetNativePort(reason, shouldDisconnect) {
  const oldPort = nativePort;
  nativePort = null;
  if (shouldDisconnect && oldPort && typeof oldPort.disconnect === "function") {
    try {
      oldPort.disconnect();
    } catch (_err) {
      // ignore
    }
  }
  const errMsg = reason || "Native host has exited";
  for (const [reqId, entry] of nativePending.entries()) {
    clearTimeout(entry.timer);
    nativePending.delete(reqId);
    entry.reject(new Error(errMsg));
  }
}

function ensureNativePort() {
  if (nativePort) {
    return nativePort;
  }
  if (
    typeof chrome === "undefined" ||
    !chrome.runtime ||
    typeof chrome.runtime.connectNative !== "function"
  ) {
    return null;
  }
  const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  port.onMessage.addListener((response) => {
    if (nativePort !== port) return;
    const reqId = response && response.req_id;
    if (reqId !== undefined && nativePending.has(reqId)) {
      const entry = nativePending.get(reqId);
      nativePending.delete(reqId);
      clearTimeout(entry.timer);
      entry.resolve(response);
      return;
    }
    // 兼容旧版不回传 req_id 的 host：仅当未携带 req_id 且当前仅有一条在途请求时匹配
    if (reqId === undefined && nativePending.size === 1) {
      const firstKey = nativePending.keys().next().value;
      const entry = nativePending.get(firstKey);
      nativePending.delete(firstKey);
      clearTimeout(entry.timer);
      entry.resolve(response);
    }
  });
  port.onDisconnect.addListener(() => {
    const lastError = chrome.runtime && chrome.runtime.lastError;
    const reason = (lastError && lastError.message) || "Native host has exited";
    if (
      reason.includes("Specified native messaging host not found") ||
      reason.includes("forbidden")
    ) {
      nativeUnavailable = true;
    }
    if (nativePort === port) {
      resetNativePort(reason, false);
    }
  });
  nativePort = port;
  nativeUnavailable = false;
  return port;
}

// 兼容兜底：当运行环境未提供 connectNative 时，回退至一次性 sendNativeMessage。
function sendNativeMessageOnce(request) {
  return new Promise((resolve, reject) => {
    if (
      typeof chrome === "undefined" ||
      !chrome.runtime ||
      typeof chrome.runtime.sendNativeMessage !== "function"
    ) {
      nativeUnavailable = true;
      reject(new Error("Native Messaging 不可用，已降级为低频健康探活模式"));
      return;
    }
    try {
      chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, request, (response) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) {
          reject(new Error(lastError.message || "Native Messaging 调用失败"));
          return;
        }
        if (!response) {
          reject(new Error("Native Host 未返回数据"));
          return;
        }
        resolve(response);
      });
    } catch (err) {
      reject(err);
    }
  });
}

function sendNativeMessage(request) {
  if (
    typeof chrome === "undefined" ||
    !chrome.runtime ||
    typeof chrome.runtime.connectNative !== "function"
  ) {
    return sendNativeMessageOnce(request);
  }
  return new Promise((resolve, reject) => {
    let port;
    try {
      port = ensureNativePort();
    } catch (err) {
      nativeUnavailable = true;
      reject(err);
      return;
    }
    if (!port) {
      sendNativeMessageOnce(request).then(resolve, reject);
      return;
    }
    const reqId = ++nativeReqSeq;
    const payload = Object.assign({}, request || {}, { req_id: reqId });
    const timer = setTimeout(() => {
      if (nativePending.has(reqId)) {
        const timeoutMsg = "Native Host 请求超时 (" + NATIVE_REQ_TIMEOUT_MS + "ms)";
        nativePending.delete(reqId);
        reject(new Error(timeoutMsg));
        if (nativePort === port) {
          resetNativePort(timeoutMsg, true);
        }
      }
    }, NATIVE_REQ_TIMEOUT_MS);
    nativePending.set(reqId, { resolve, reject, timer });
    try {
      port.postMessage(payload);
    } catch (_postErr) {
      // 端口已意外失效时自动清理并重连一次
      if (nativePending.has(reqId)) {
        clearTimeout(timer);
        nativePending.delete(reqId);
      }
      resetNativePort("Native Host 连接已重置", false);
      try {
        const retryPort = ensureNativePort();
        const retryTimer = setTimeout(() => {
          if (nativePending.has(reqId)) {
            const timeoutMsg = "Native Host 请求超时 (" + NATIVE_REQ_TIMEOUT_MS + "ms)";
            nativePending.delete(reqId);
            reject(new Error(timeoutMsg));
            if (nativePort === retryPort) {
              resetNativePort(timeoutMsg, true);
            }
          }
        }, NATIVE_REQ_TIMEOUT_MS);
        nativePending.set(reqId, { resolve, reject, timer: retryTimer });
        retryPort.postMessage(payload);
      } catch (retryErr) {
        if (nativePending.has(reqId)) {
          const entry = nativePending.get(reqId);
          clearTimeout(entry.timer);
          nativePending.delete(reqId);
        }
        reject(retryErr);
      }
    }
  });
}

// 把底层英文错误翻译成用户可以照着做的中文提示。
// 为什么单独抽函数:host 未注册是最常见的排错入口,错误文案需要
// 直接指向 register.ps1,而不是让用户去猜。
function translateNativeError(err) {
  const msg = (err && err.message) || String(err);
  if (msg.includes("Specified native messaging host not found")) {
    return "Native Host 未注册,请先运行 native-host/register.ps1";
  }
  if (msg.includes("Native host has exited")) {
    return "Native Host 进程已退出,请查看 data\\gateway.log 后重试";
  }
  if (msg.includes("Access to the specified native messaging host is forbidden")) {
    return "没有权限调用 Native Host,请检查注册时使用的扩展 ID 是否匹配";
  }
  return "Native Host 调用失败:" + msg;
}

// 轻量健康检查:优先走 HTTP,避免每次轮询都拉起 native host 子进程。
// 为什么要 AbortController:fetch 本身没有超时参数,网关未启动时
// 连接会直接被拒绝(很快失败),但网络异常时可能长时间挂起,
// 这里强制 1.5 秒截止,保证面板轮询不被卡住。
async function probeHealth(channel) {
  const cfg = CHANNELS[channel];
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), HEALTH_TIMEOUT_MS);
  try {
    const resp = await fetch(cfg.health, {
      cache: "no-store",
      signal: controller.signal,
    });
    if (!resp.ok) {
      let errBody = null;
      try {
        if (typeof resp.json === "function") {
          errBody = await resp.json();
        }
      } catch (_parseErr) {
        errBody = null;
      }
      const err = new Error(
        (errBody && typeof errBody.error === "string" && errBody.error) ||
          "health 接口返回 HTTP " + resp.status
      );
      err.status = resp.status;
      if (errBody && typeof errBody.error_code === "string" && errBody.error_code) {
        err.error_code = errBody.error_code;
      }
      throw err;
    }
    const data = await resp.json();
    if (data?.ok !== true || data.running === false) throw new Error("网关健康检查未通过");
    return Object.assign({}, data, { ok: true, running: true, channel: channel });
  } finally {
    clearTimeout(timer);
  }
}

// 公网隧道 /health 探针（30s 缓存、3s 超时、连续 2 次失败才标不可达，忽略回环 URL）
const PUBLIC_HEALTH_TTL_MS = 30000;
const PUBLIC_HEALTH_FAIL_TTL_MS = 5000;
const PUBLIC_HEALTH_TIMEOUT_MS = 3000;
const LAST_BOOT_KEY = "gw_last_boot_fingerprint";
let publicHealthCache = { url: "", ts: 0, value: null };
let publicHealthFailCount = 0;
let publicHealthInFlight = null; // { url: string, seq: number, promise: Promise<object|null> }
let publicHealthActiveUrl = "";
let publicHealthProbeSeq = 0;
let publicHealthPendingSnapshot = null;

function isLoopbackOrigin(rawUrl) {
  try {
    const h = new URL(rawUrl).hostname.toLowerCase();
    return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
  } catch (_err) {
    return true;
  }
}

function normalizePublicHealthUrl(publicUrl) {
  if (!publicUrl || typeof publicUrl !== "string" || isLoopbackOrigin(publicUrl)) {
    return "";
  }
  return publicUrl.replace(/\/+$/, "") + "/health";
}

function isPublicHealthCacheFresh(healthUrl, now) {
  if (!healthUrl || publicHealthCache.url !== healthUrl || !publicHealthCache.value) {
    return false;
  }
  // 成功结果缓存 30s；失败结果仅短缓存 5s，避免系统代理切换或瞬时抖动后 30s 内卡死不重试
  const ttlMs = publicHealthCache.value.error ? PUBLIC_HEALTH_FAIL_TTL_MS : PUBLIC_HEALTH_TTL_MS;
  return (now - publicHealthCache.ts) < ttlMs;
}

function hasPublicHealthChanged(prev, next) {
  if (!prev && !next) return false;
  if (!prev || !next) return true;
  return (
    prev.reachable !== next.reachable ||
    prev.error !== next.error ||
    prev.consecutive_failures !== next.consecutive_failures
  );
}

async function probePublicHealth(publicUrl, options) {
  const healthUrl = normalizePublicHealthUrl(publicUrl);
  if (!healthUrl) {
    return null;
  }
  const now = Date.now();
  const force = Boolean(options && options.force);
  if (healthUrl !== publicHealthActiveUrl) {
    publicHealthActiveUrl = healthUrl;
    publicHealthFailCount = 0;
  }
  if (!force && isPublicHealthCacheFresh(healthUrl, now)) {
    return publicHealthCache.value;
  }
  if (!force && publicHealthInFlight && publicHealthInFlight.url === healthUrl) {
    return publicHealthInFlight.promise;
  }
  const mySeq = ++publicHealthProbeSeq;
  const promise = (async () => {
    const t0 = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), PUBLIC_HEALTH_TIMEOUT_MS);
    function recordResult(rttMs, error) {
      if (mySeq !== publicHealthProbeSeq || healthUrl !== publicHealthActiveUrl) return null;
      publicHealthFailCount = error === null ? 0 : publicHealthFailCount + 1;
      const value = {
        reachable: publicHealthFailCount < 2,
        rtt_ms: rttMs,
        error,
        consecutive_failures: publicHealthFailCount,
        checked_at: Date.now(),
      };
      publicHealthCache = { url: healthUrl, ts: Date.now(), value };
      return value;
    }
    try {
      const resp = await fetch(healthUrl, { method: "GET", cache: "no-store", signal: controller.signal });
      const rttMs = Math.max(0, Date.now() - t0);
      return recordResult(rttMs, resp?.ok ? null : "HTTP " + (resp ? resp.status : "ERR"));
    } catch (err) {
      return recordResult(null, err?.name === "AbortError" ? "timeout" : (err?.message || "network_error"));
    } finally {
      clearTimeout(timer);
      if (publicHealthInFlight && publicHealthInFlight.seq === mySeq) {
        publicHealthInFlight = null;
      }
    }
  })();
  publicHealthInFlight = { url: healthUrl, seq: mySeq, promise };
  return promise;
}

function invalidatePublicHealthProbe() {
  publicHealthActiveUrl = "";
  publicHealthPendingSnapshot = null;
  publicHealthInFlight = null;
  publicHealthProbeSeq += 1;
}

// SWR（Stale-While-Revalidate）非阻塞公网探活：
// 缓存未过期直接返回；冷态或已过期立即返回当前缓存值（无缓存时返回 null），
// 并在后台去重刷新，结果变化且 URL 未切换时通过 broadcastToPanels 增量推送更新。
function getPublicHealthSWR(publicUrl, statusSnapshot) {
  const healthUrl = normalizePublicHealthUrl(publicUrl);
  if (!healthUrl) {
    invalidatePublicHealthProbe();
    return null;
  }
  if (healthUrl !== publicHealthActiveUrl) {
    publicHealthActiveUrl = healthUrl;
    publicHealthFailCount = 0;
    publicHealthPendingSnapshot = null;
  }
  const now = Date.now();
  if (isPublicHealthCacheFresh(healthUrl, now)) {
    return publicHealthCache.value;
  }
  const staleVal = (publicHealthCache.url === healthUrl && publicHealthCache.value)
    ? publicHealthCache.value
    : null;
  publicHealthPendingSnapshot = statusSnapshot || null;
  if (!(publicHealthInFlight && publicHealthInFlight.url === healthUrl)) {
    const expectedUrl = healthUrl;
    const prevVal = staleVal;
    const probePromise = probePublicHealth(publicUrl);
    const expectedSeq = publicHealthProbeSeq;
    void probePromise
      .then((freshVal) => {
        if (!freshVal || expectedSeq !== publicHealthProbeSeq || expectedUrl !== publicHealthActiveUrl) {
          return;
        }
        if (!hasPublicHealthChanged(prevVal, freshVal)) {
          return;
        }
        const base = publicHealthPendingSnapshot || statusSnapshot;
        publicHealthPendingSnapshot = null;
        if (base && typeof broadcastToPanels === "function") {
          broadcastToPanels({
            type: "status_push",
            data: Object.assign({}, base, { public_health: freshVal }),
          });
        }
      })
      .catch(() => {});
  }
  return staleVal;
}

async function trackBootFingerprint(pid, startedAt) {
  if (!pid && !startedAt) return null;
  const cur = { pid: pid || null, started_at: startedAt || null };
  try {
    if (!chrome.storage || !chrome.storage.session) return null;
    const stored = await chrome.storage.session.get(LAST_BOOT_KEY);
    const prev = stored && stored[LAST_BOOT_KEY];
    await chrome.storage.session.set({ [LAST_BOOT_KEY]: cur });
    if (prev && (prev.pid !== cur.pid || prev.started_at !== cur.started_at)) {
      return Date.now();
    }
  } catch (_err) {
    // ignore storage errors
  }
  return null;
}

const NATIVE_STATUS_CACHE_TTL_MS = 30 * 1000;
let nativeStatusCache = { ts: 0, value: null };

function clearNativeStatusCache() {
  nativeStatusCache = { ts: 0, value: null };
}

function isCredentialsMissingText(text) {
  if (!text) return false;
  const lower = String(text).toLowerCase();
  return (
    lower.includes("credentials_missing") ||
    lower.includes("credentials.json") ||
    lower.includes("login_password") ||
    lower.includes("口令缺失") ||
    lower.includes("缺少口令") ||
    lower.includes("未配置口令")
  );
}

// 分级诊断探活与 Native Host 失败态：清晰区分 401/403/Native 不可用/口令缺失/普通离线
function classifyStatusError(err, source) {
  const rawCode =
    err && typeof err.error_code === "string" ? err.error_code.trim().toUpperCase() : "";
  const status = err && typeof err.status === "number" ? err.status : 0;
  const msg =
    err && (err.error || err.message) ? String(err.error || err.message) : String(err || "");

  if (rawCode === "AUTH_REQUIRED" || status === 401 || /\bHTTP\s*401\b/i.test(msg)) {
    return {
      error_code: "AUTH_REQUIRED",
      error: "网关鉴权失败（HTTP 401），请点击「管理页」重新登录或同步口令",
      fatal_probe: true,
      native_unavailable: false,
    };
  }
  if (
    rawCode === "EXT_ID_NOT_REGISTERED" ||
    status === 403 ||
    /\bHTTP\s*403\b/i.test(msg) ||
    msg.includes("Access to the specified native messaging host is forbidden")
  ) {
    return {
      error_code: "EXT_ID_NOT_REGISTERED",
      error:
        source === "native"
          ? "没有权限调用 Native Host（扩展 ID 未注册，403），请检查扩展 ID 并重新运行 native-host/register.ps1"
          : "扩展 ID 未注册或来源被拒绝（HTTP 403），请重新运行 native-host/register.ps1",
      fatal_probe: true,
      native_unavailable: false,
    };
  }
  if (rawCode === "CREDENTIALS_MISSING" || isCredentialsMissingText(msg)) {
    return {
      error_code: "CREDENTIALS_MISSING",
      error:
        msg && isCredentialsMissingText(msg) && !/^[A-Z0-9_]+$/.test(msg.trim())
          ? "登录口令缺失：" + msg
          : "本地登录口令缺失（data/credentials.json 未配置 login_password），请先初始化网关口令",
      fatal_probe: true,
      native_unavailable: false,
    };
  }
  if (source === "native") {
    return {
      error_code: "NATIVE_UNAVAILABLE",
      error: translateNativeError(err),
      fatal_probe: false,
      native_unavailable: true,
    };
  }
  return {
    error_code: "GATEWAY_OFFLINE",
    error: msg ? "网关离线或探测失败：" + msg : "本地网关未运行或无法连接",
    fatal_probe: false,
    native_unavailable: false,
  };
}

function failedStatus(diag, response) {
  const result = Object.assign({
    running: false, single_port_v3: true, pid: null, project_root: null,
    a: { running: false, channel: "a" },
    b: { running: false, channel: "b" },
  }, response, { ok: false, error_code: diag.error_code, error: diag.error });
  if (diag.native_unavailable) result.native_unavailable = true;
  return result;
}

function cacheNativeStatus(value) {
  nativeStatusCache = { ts: Date.now(), value };
  return Object.assign({}, value);
}

// 统一单端口直连 127.0.0.1:8787 探测健康态；失败时保留 probeErr 分级诊断，
// 仅在 allowNativeFallback=true 时触发带 30s 缓存的 Native Host 探测。
async function handleStatus(options, updated = false) {
  const allowNativeFallback = Boolean(options && options.allowNativeFallback);
  let a = null;
  let probeErrA = null;
  try {
    a = await probeHealth("a");
  } catch (err) {
    probeErrA = err;
  }

  if (a && a.running) {
    lastStartError = "";
    selectAdminPort(a);
    clearNativeStatusCache();
    await loadAutoRestartCancelledFp();
    await evaluateAutoRestart(a);
    void maybeAutoReloadExtension(a, updated);
    void ensurePublicCookie("a", a, false);
    const restartedAt = await trackBootFingerprint(a.pid, a.started_at).catch(() => null);
    const b = await probeHealth("b").catch(() => null);
    const statusPayload = {
      ok: true,
      single_port_v3: true,
      admin_port: adminPort,
      a: Object.assign({}, a, { single_port_v3: true }),
      b: b?.running
        ? { ...b, single_port_v3: true }
        : { ok: false, channel: "b", running: false, project_root: null, single_port_v3: true },
      running: true,
      pid: a.pid || null,
      started_at: a.started_at || null,
      project_root: a.project_root || null,
      public_health: null,
      restarted_at: restartedAt,
      auto_restart: getAutoRestartSnapshot(),
    };
    if (a.public_url) {
      statusPayload.public_health = getPublicHealthSWR(a.public_url, statusPayload);
    } else {
      invalidatePublicHealthProbe();
      statusPayload.public_health = null;
    }
    return statusPayload;
  }

  invalidatePublicHealthProbe();
  const probeDiag = classifyStatusError(probeErrA || null, "probe");
  if (lastStartError && !probeDiag.fatal_probe) return failedStatus({ ...probeDiag, error: lastStartError });
  if (probeDiag.fatal_probe || !allowNativeFallback) return failedStatus(probeDiag);

  const now = Date.now();
  if (nativeStatusCache.value && now - nativeStatusCache.ts < NATIVE_STATUS_CACHE_TTL_MS) {
    return Object.assign({}, nativeStatusCache.value);
  }

  try {
    const resp = await sendNativeMessage({ action: "status" });
    if (resp && (resp.ok === false || resp.error || resp.error_code || resp.credentials_missing)) {
      const respDiag = classifyStatusError(
        resp.credentials_missing && !resp.error_code
          ? Object.assign({}, resp, { error_code: "CREDENTIALS_MISSING" })
          : resp,
        "native"
      );
      return cacheNativeStatus(failedStatus(respDiag, resp));
    }
    if (resp && !resp.running) return cacheNativeStatus(resp);
    clearNativeStatusCache();
    return resp;
  } catch (nativeErr) {
    return cacheNativeStatus(failedStatus(classifyStatusError(nativeErr, "native")));
  }
}

async function handleStart() {
  lastStartError = "";
  clearNativeStatusCache();
  try {
    const startResp = await sendNativeMessage({ action: "start", mode: "v3" });
    if (startResp && startResp.ok === false) {
      lastStartError = startResp.detail || startResp.last_error || startResp.error || "启动网关失败";
      return { ...startResp, error: lastStartError };
    }
    selectAdminPort(startResp);
    delete loopbackCookieFailedAt.a;
    // 直接返回最新运行态快照（若尚未就绪则等待就绪），消除前端固定 1000ms 空等
    const immediate = (startResp?.a && startResp?.b && isGatewayReady(startResp)) ? startResp : await handleStatus();
    const ready = isGatewayReady(immediate) ? immediate : await waitUntilRunning();
    broadcastToPanels({ type: "status_push", data: ready });
    if (isGatewayReady(ready) && panelPorts.size > 0 && !sseRunning) {
      void startSseStream();
    }
    return ready;
  } catch (err) {
    return { ok: false, error: translateNativeError(err) };
  }
}

async function handleStop() {
  clearNativeStatusCache();
  invalidatePublicHealthProbe();
  try {
    const stopResp = await sendNativeMessage({ action: "stop" });
    if (stopResp && stopResp.ok === false) {
      return stopResp;
    }
    // 停止后立刻探测一次最新状态并广播，前端直接消费返回值刷新 UI
    const snap = await handleStatus();
    const result = Object.assign({}, snap, {
      ok: true,
      stopped: true,
      error: null,
      error_code: null,
    });
    sseLastSnapshot = null;
    broadcastToPanels({ type: "status_push", data: result });
    return result;
  } catch (err) {
    return { ok: false, error: translateNativeError(err) };
  }
}

// 一键重启网关（用于后端代码更新后热生效）：
// 默认先探测 /health 的 mcp_busy，活跃时拦截防误杀；用户显式确认后传 force=true 强制重启。
async function handleRestart(options) {
  const force = Boolean(options && options.force);
  try {
    if (!force) {
      const healthA = await probeHealth("a").catch(() => null);
      const runningJobs = Number(healthA && healthA.running_jobs_count) || 0;
      if (healthA && (healthA.mcp_busy === true || runningJobs > 0)) {
        return {
          ok: false,
          busy: true,
          running_jobs_count: runningJobs,
          error: runningJobs > 0
            ? "当前有 " + runningJobs + " 个后台作业运行中，已阻止自动重启以免作业 orphaned"
            : "当前有活跃 MCP 请求（mcp_busy=true），已阻止自动重启以免中断对话",
        };
      }
    }
    const stopResp = await handleStop();
    if (stopResp && stopResp.ok === false) {
      return { ok: false, error: stopResp.error || "停止网关失败" };
    }
    const startResp = await handleStart();
    if (startResp && startResp.ok === false) {
      return { ok: false, error: startResp.error || "启动网关失败" };
    }
    return isGatewayReady(startResp) ? startResp : await waitUntilRunning();
  } catch (err) {
    return { ok: false, error: "重启流程异常:" + (err && err.message ? err.message : String(err)) };
  }
}

// 单通道就绪判定：v3 共用进程下仅需主通道在线即可就绪，不再强求 B 通道同时在线以免空等超时。
function isGatewayReady(s) {
  return Boolean(s && (s.running || s.a?.running || s.b?.running));
}

// 等到网关就绪（至少一条通道在线）或超时。为什么单独抽出来:
// handleLogin 和 content.js 里"启动后轮询"是同一件事,放在 background
// 做一次,content.js 就不用自己再轮询 start。
async function waitUntilRunning() {
  const deadline = Date.now() + START_READY_TIMEOUT_MS;
  let last = null;
  while (Date.now() < deadline) {
    last = await handleStatus();
    if (isGatewayReady(last)) {
      return last;
    }
    await new Promise((r) => setTimeout(r, START_READY_POLL_INTERVAL_MS));
  }
  return {
    ok: false,
    running: false,
    a: (last && last.a) || { running: false },
    b: (last && last.b) || { running: false },
    error: (last && last.error) || "等待网关就绪超时",
  };
}

// 「确保网关在跑 + 写入登录 cookie」的完整流程。
// 登录由后台处理：内容脚本无法访问 chrome.cookies。
// content script 里没有 chrome.cookies。
async function handleLogin(channel) {
  const key = CHANNELS[channel] ? channel : "a";
  try {
    let s = await handleStatus();
    if (!s.running && !s.a?.running) {
      const startResp = await handleStart();
      if (startResp && startResp.ok === false) {
        return { ok: false, error: startResp.error || "启动网关失败" };
      }
      s = startResp;
    }
    if (!s?.[key]?.running) {
      return { ok: false, error: "所选通道未通过健康检查" };
    }

    selectAdminPort(s);
    let hasValidLocalCookie = await hasFreshCookie(adminUrl(), "gw_admin_session", true, 60);
    if (hasValidLocalCookie) {
      // 浏览器中的旧 Cookie 可能比上一次进程活得更久。
      const check = await fetchWithTimeout(adminUrl("/live_state?channel=all"), {
        credentials: "include", redirect: "error", cache: "no-store", headers: { "X-Gateway-CSRF": "1" },
      }, COCKPIT_TIMEOUT_MS).catch(() => null);
      hasValidLocalCookie = check?.ok === true;
    }
    // 直接从后台开页，绝不把票据或管理员会话放进返回给网页的 URL。
    if (!hasValidLocalCookie) await ensureLoopbackCookie("a", { force: true });
    const target = adminUrl(key === "b" ? "?channel=chatgpt" : "");
    // 由 background.js 直接 chrome.tabs.create 打开，避免从 gemini.google.com 跨站发起导航时
    // 被 Chrome 拦截 SameSite=Strict 的回环 Cookie（同时彻底摆脱弹窗拦截与 about:blank 占位窗）。
    let opened = false;
    try {
      await chrome.tabs.create({ url: target, active: true });
      opened = true;
    } catch (_openErr) { /* 由前端使用 admin_url 打开 */ }
    return {
      ok: true, opened_by_bg: opened, admin_url: target, running: true,
      channel: key, single_port_v3: true, cookie_cached: hasValidLocalCookie,
    };
  } catch (err) {
    // 最后一道兜底,防止任何未预料的异常让这个流程卡死不返回。
    return { ok: false, error: "登录流程异常:" + (err && err.message ? err.message : String(err)) };
  }
}

// 周期性健康探活与扩展自动重载定时器
const HEALTH_ALARM_NAME = "gw_health_poll";

function ensureHealthAlarmRegistered() {
  try {
    if (typeof chrome !== "undefined" && chrome.alarms && chrome.alarms.create) {
      chrome.alarms.create(HEALTH_ALARM_NAME, { periodInMinutes: 0.5 });
    }
  } catch (_e) {}
}

// SSE 扇出引擎已拆分至 extension/bg_sse.js（保持与原位置一致的同步初始化顺序）
if (typeof importScripts === "function") {
  importScripts("bg_sse.js");
}

const cockpitActionRoute = (m, ch) => handleCockpitAction(ch, m.payload);
const messageRoutes = new Map([
  ["status", (m) => handleStatus(m)],
  ["start", () => handleStart()],
  ["stop", () => handleStop()],
  ["restart", (m) => handleRestart(m)],
  ["cancel_auto_restart", () => cancelAutoRestart()],
  ["trigger_auto_restart_now", () => {
    autoRestartLastAttemptAt = 0;
    return executeAutoRestart({ manualRetry: true });
  }],
  ["login", (_, ch) => handleLogin(ch)],
  ["cockpit_state", (_, ch) => handleCockpitState(ch)],
  ["cockpit_action", cockpitActionRoute],
  ["undo_preview", (_, ch) => requestCockpit(ch, true, {}, true)],
  ["action", cockpitActionRoute],
]);

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const type = message && message.type;
  const channel = message?.channel || "a";
  (async () => {
    let result;
    try {
      const handler = messageRoutes.get(type);
      result = handler ? await handler(message, channel, sender) : { ok: false, error: "未知的请求类型:" + String(type) };
    } catch (err) {
      result = { ok: false, error: "后台处理异常:" + (err?.message || String(err)) };
    }
    sendResponse(result);
  })();
  return true; // 保留 Chrome 异步响应通道
});

// Register synchronously so that idle updates do not require an open panel.
if (typeof chrome !== "undefined" && chrome.alarms && chrome.alarms.onAlarm && chrome.alarms.onAlarm.addListener) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === HEALTH_ALARM_NAME) {
      void (async () => {
        const a = await probeHealth("a").catch(() => null);
        if (a && a.running) {
          await loadAutoRestartCancelledFp();
          await evaluateAutoRestart(a);
          void maybeAutoReloadExtension(a);
        }
      })();
    }
  });
}

function isAllowedOAuthRedirectUri(rawUri) {
  if (typeof rawUri !== "string" || !rawUri.trim()) {
    return false;
  }
  let u;
  try {
    u = new URL(rawUri.trim());
  } catch (_err) {
    return false;
  }
  const proto = (u.protocol || "").toLowerCase();
  const host = (u.hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) {
    return false;
  }
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1";
  if (isLoopback) {
    return proto === "http:" || proto === "https:";
  }
  if (proto !== "https:") {
    return false;
  }
  if (
    host === "gemini.google.com" ||
    host === "chatgpt.com" ||
    host === "oauth-redirect.googleusercontent.com" ||
    host === "oauth-redirect-sandbox.googleusercontent.com" ||
    host === "oauth-redirect-test.googleusercontent.com" ||
    /^oauth-redirect-[a-z0-9-]+\.googleusercontent\.com$/.test(host)
  ) {
    return true;
  }
  return false;
}

function isSafeAutoLoginTarget(parsedUrl) {
  // 1) 校验顶层 redirect_uri：严禁 HPP 重复参数，且唯一值必须命中官方白名单；不得提前 return 跳过 next 校验
  const topRedirects = parsedUrl.searchParams.getAll("redirect_uri");
  if (topRedirects.length > 1) {
    return false;
  }
  if (topRedirects.length === 1 && !isAllowedOAuthRedirectUri(topRedirects[0])) {
    return false;
  }

  // 2) 校验 next 参数（后续跳转优先使用 next）：严禁 HPP 重复参数，且指向 /authorize 或含 redirect_uri 时严格校验
  const nextParams = parsedUrl.searchParams.getAll("next");
  if (nextParams.length > 1) {
    return false;
  }
  if (nextParams.length === 1) {
    const nextParam = nextParams[0];
    if (!nextParam.startsWith("/") || nextParam.startsWith("//") || nextParam.includes("\\")) {
      return false;
    }
    let nextUrl;
    try {
      nextUrl = new URL(nextParam, parsedUrl.origin);
    } catch (_err) {
      return false;
    }
    const nextPath = (nextUrl.pathname || "").replace(/\/+$/, "");
    const nextRedirects = nextUrl.searchParams.getAll("redirect_uri");
    if (nextRedirects.length > 1) {
      return false;
    }
    if (
      nextPath === "/authorize" ||
      nextPath === "/gpt/authorize" ||
      nextRedirects.length > 0
    ) {
      if (nextRedirects.length !== 1 || !isAllowedOAuthRedirectUri(nextRedirects[0])) {
        return false;
      }
    }
  }
  return true;
}

// 兜底：若用户尚未预种 cookie 或刚修改了口令，OAuth 跳转落到公网 /login（或 /gpt/login）时，
// 立刻向 native host 强制拉取最新口令摘要写入公网 cookie 并跳回 /authorize，实现全程免填口令。
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const rawUrl = changeInfo.url || (changeInfo.status === "loading" && tab && tab.url) || "";
  if (!rawUrl) {
    return;
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_err) {
    return;
  }
  // 同步阶段仅校验 https: 与登录路径；不在同步阶段强校验 lastKnownPublicOrigin，
  // 避免 MV3 Service Worker 冷启动（lastKnownPublicOrigin === ""）时误杀首次免登。
  if (parsed.protocol !== "https:") {
    return;
  }

  let matchedKey = null;
  if (parsed.pathname === CHANNELS.a.loginPath) {
    matchedKey = "a";
  } else if (parsed.pathname === CHANNELS.b.loginPath) {
    matchedKey = "b";
  }
  if (!matchedKey) {
    return;
  }

  // 防 0-Click OAuth 劫持：指向 /authorize 流程时必须校验 redirect_uri 命中官方白名单
  if (!isSafeAutoLoginTarget(parsed)) {
    return;
  }

  if (Date.now() - (loginRedirectAt[tabId] || 0) < LOGIN_REDIRECT_COOLDOWN_MS) {
    return;
  }

  const cfg = CHANNELS[matchedKey];
  const currentOrigin = parsed.origin + "/";
  (async () => {
    // 异步阶段严格比对权威公网 Origin：缓存为空或不匹配时实时查 /health，防止向非网关 .ts.net 域名种 Cookie
    let knownOrigin = lastKnownPublicOrigin;
    let probedHealth = null;
    if (!knownOrigin || knownOrigin !== currentOrigin) {
      knownOrigin = "";
      try {
        probedHealth = await probeHealth("a");
        const rawPub =
          probedHealth && typeof probedHealth.public_url === "string"
            ? probedHealth.public_url.trim()
            : "";
        if (rawPub) {
          knownOrigin = new URL(rawPub).origin + "/";
          lastKnownPublicOrigin = knownOrigin;
        }
      } catch (_err) {
        knownOrigin = "";
      }
    }
    if (!knownOrigin || currentOrigin !== knownOrigin) {
      return;
    }

    const lastAt = loginRedirectAt[tabId] || 0;
    if (Date.now() - lastAt < LOGIN_REDIRECT_COOLDOWN_MS) {
      return;
    }
    loginRedirectAt[tabId] = Date.now();

    const ok = await ensurePublicCookie("a", { public_url: knownOrigin }, true);
    if (!ok) {
      return;
    }
    const nextParam = parsed.searchParams.get("next");
    let targetUrl;
    if (nextParam && nextParam.startsWith("/") && !nextParam.startsWith("//")) {
      targetUrl = parsed.origin + nextParam;
    } else {
      targetUrl = parsed.origin + cfg.authorizePath + (parsed.search || "");
    }
    try {
      await chrome.tabs.update(tabId, { url: targetUrl });
    } catch (_err) {
      // 标签页已关闭则忽略
    }
  })();
});

if (typeof self !== "undefined" && typeof self.addEventListener === "function") {
  self.addEventListener("activate", ensureHealthAlarmRegistered);
}

chrome.runtime.onInstalled.addListener((details) => {
  ensureHealthAlarmRegistered();
  void handleStatus(undefined, details?.reason === "update");
});

chrome.runtime.onStartup.addListener(() => {
  ensureHealthAlarmRegistered();
  void handleStatus();
});
