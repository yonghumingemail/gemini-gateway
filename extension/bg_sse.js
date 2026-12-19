// === FILE: extension/bg_sse.js ===
// 由 extension/background.js 通过 MV3 importScripts() 同步加载的 SSE 扇出引擎模块。

// ==================== SW 单连 fetch SSE 扇出引擎 ====================
// 所有已打开的 Gemini / ChatGPT 标签页通过 chrome.runtime.connect({ name: "gw-panel" }) 连入 SW，
// SW 仅维护全局唯一 1 条 /admin/events?topics=core 长连接，并将 snapshot / update 扇出给所有标签页。
// 键为数字 tabId（兼容测试中无 sender 的 mock port，回退为 port 对象自身）。
const panelPorts = new Map();
let sseAbortController = null;
let sseRunning = false;
let sseReconnectTimer = null;
let sseWatchdogTimer = null;
let sseBackoffMs = SSE_RECONNECT_BASE_MS;
let sseLastSnapshot = null;
let lastSse401RefreshAt = 0;

function panelPortKey(port) {
  const tabId = port?.sender?.tab?.id;
  return typeof tabId === "number" ? tabId : port;
}

function removePanelPort(port, key = panelPortKey(port)) {
  if (panelPorts.get(key) === port) panelPorts.delete(key);
}

function postToPanel(key, port, msg) {
  try {
    port.postMessage(msg);
    return true;
  } catch (_err) {
    removePanelPort(port, key);
    return false;
  }
}

function broadcastToPanels(msg) {
  if (!panelPorts.size) return;
  for (const [key, port] of Array.from(panelPorts)) postToPanel(key, port, msg);
  if (!panelPorts.size) stopSseStream();
}

// 解析标准 SSE 文本流（支持 \r\n\r\n 与 \n\n 分隔、多行 data: 拼接、忽略 : keepalive 注释）
function parseSseFrames(rawBuffer, onEvent) {
  const normalized = rawBuffer.replace(/\r\n/g, "\n");
  const blocks = normalized.split("\n\n");
  const remainder = blocks.pop() || "";
  for (const block of blocks) {
    if (!block.trim()) {
      continue;
    }
    let eventName = "message";
    const dataLines = [];
    for (const line of block.split("\n")) {
      if (!line || line.startsWith(":")) {
        continue;
      }
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim() || "message";
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).replace(/^ /, ""));
      }
    }
    if (dataLines.length === 0) {
      continue;
    }
    const rawData = dataLines.join("\n");
    let parsed = rawData;
    try {
      parsed = JSON.parse(rawData);
    } catch (_jsonErr) {
      // 非 JSON 负载按纯文本原样透传
    }
    onEvent(eventName, parsed);
  }
  return remainder;
}

function publishPanelSnapshot(data) {
  sseLastSnapshot = data;
  broadcastToPanels({ type: "sse_event", event: "snapshot", data });
}

function mergePanelUpdate(base, channel, patch) {
  if (!base || typeof base !== "object") return base;
  if (!base.channels) return { ...base, ...patch };
  if (!channel) return base;
  return {
    ...base,
    ...(channel === (base.channel || "gemini") ? patch : null),
    channels: { ...base.channels, [channel]: { ...base.channels[channel], ...patch } },
  };
}

async function handleSseEvent(eventName, payload, active, stream) {
  if (eventName === "snapshot") {
    stream.resync = null;
    publishPanelSnapshot(payload);
    return;
  }
  const resync = eventName === "resync";
  if (!resync && eventName !== "update") return;
  if (resync) {
    // Keep at most one merged delta per channel while a replacement snapshot is in flight.
    // The request object also makes older fetches lose to a later resync or full SSE snapshot.
    stream.resync = { changes: stream.resync?.changes ?? new Map() };
  }
  const pending = stream.resync;
  const apply = (channel, patch) => {
    if (pending) pending.changes.set(channel, { ...pending.changes.get(channel), ...patch });
    sseLastSnapshot = mergePanelUpdate(sseLastSnapshot, channel, patch);
  };
  const inner = payload?.payload;
  const channel = inner?.channel || payload?.channel || null;
  if (inner?.snapshot && typeof inner.snapshot === "object") apply(channel, inner.snapshot);
  // Terminal events also update the last-task field shown by a full snapshot.
  const terminal = payload?.type === "agent_task_terminal" ? payload.task ?? payload
    : inner?.type === "agent_task_terminal" ? inner.task ?? inner : null;
  if (terminal?.task_id) apply(terminal.channel || channel || "gemini", { last_terminal_task: terminal });
  broadcastToPanels({ type: "sse_event", event: eventName, data: payload });
  if (!resync || !active()) return;
  try {
    let fresh = await handleCockpitState("a");
    if (!active() || stream.resync !== pending || !fresh || fresh.ok === false) return;
    for (const [ch, patch] of pending.changes) fresh = mergePanelUpdate(fresh, ch, patch);
    publishPanelSnapshot(fresh);
  } catch (_err) {
    // A failed fetch leaves the streamed state intact.
  } finally {
    if (stream.resync === pending) stream.resync = null;
  }
}

function clearStreamTimers() {
  if (sseReconnectTimer) clearTimeout(sseReconnectTimer);
  if (sseWatchdogTimer) clearTimeout(sseWatchdogTimer);
  sseReconnectTimer = null;
  sseWatchdogTimer = null;
}

function stopSseStream() {
  clearStreamTimers();
  if (sseAbortController) {
    try {
      sseAbortController.abort();
    } catch (_err) {
      // ignore
    }
    sseAbortController = null;
  }
  sseRunning = false;
  sseBackoffMs = SSE_RECONNECT_BASE_MS;
}

function scheduleSseReconnect() {
  if (sseReconnectTimer || !panelPorts.size) return;
  sseLastSnapshot = null;
  broadcastToPanels({ type: "sse_state", connected: false });
  if (!panelPorts.size) return;
  const baseDelay = sseBackoffMs;
  sseBackoffMs = Math.min(baseDelay * 2, SSE_RECONNECT_MAX_MS);
  const jittered = Math.round(baseDelay * (0.75 + Math.random() * 0.5));
  const delay = Math.max(250, Math.min(SSE_RECONNECT_MAX_MS, jittered));
  // 断连或无 Native Host 时，面板先消费一次轻量状态。
  void handleStatus().then((st) => {
    if (!panelPorts.size || !st) return;
    const data = nativeUnavailable ? Object.assign({}, st, { native_unavailable: true }) : st;
    broadcastToPanels({ type: "status_push", data });
  }).catch(() => {});
  sseReconnectTimer = setTimeout(() => {
    sseReconnectTimer = null;
    if (panelPorts.size && !sseRunning) void startSseStream();
  }, delay);
}

async function startSseStream() {
  if (sseRunning || !panelPorts.size) return;
  clearStreamTimers();
  sseRunning = true;
  const controller = new AbortController();
  sseAbortController = controller;
  const active = () => sseAbortController === controller && !controller.signal.aborted && panelPorts.size > 0;
  let watchdogTimer = null;
  const clearWatchdog = () => {
    if (watchdogTimer) {
      clearTimeout(watchdogTimer);
      if (sseWatchdogTimer === watchdogTimer) {
        sseWatchdogTimer = null;
      }
      watchdogTimer = null;
    }
  };
  const resetWatchdog = () => {
    clearWatchdog();
    watchdogTimer = setTimeout(() => {
      if (sseWatchdogTimer === watchdogTimer) {
        sseWatchdogTimer = null;
      }
      watchdogTimer = null;
      if (sseAbortController === controller && !controller.signal.aborted) {
        try {
          controller.abort();
        } catch (_err) {
          // ignore
        }
      }
    }, SSE_HEARTBEAT_TIMEOUT_MS);
    sseWatchdogTimer = watchdogTimer;
  };
  try {
    await ensureLoopbackCookie("a").catch(() => false);
    if (!active()) {
      return;
    }
    const fetchSse = () =>
      fetch(adminUrl("/events?topics=core&channel=all&client=extension"), {
        redirect: "error",
        method: "GET",
        headers: { "X-Gateway-CSRF": "1" },
        credentials: "include",
        cache: "no-store",
        signal: controller.signal,
      });
    resetWatchdog();
    let resp = await fetchSse();
    if (!active()) return;
    if (
      resp &&
      resp.status === 401 &&
      !nativeUnavailable &&
      Date.now() - lastSse401RefreshAt >= SSE_401_REFRESH_COOLDOWN_MS
    ) {
      lastSse401RefreshAt = Date.now();
      const refreshed = await ensureLoopbackCookie("a", { force: true }).catch(() => false);
      if (refreshed && active()) {
        resetWatchdog();
        resp = await fetchSse();
      }
    }
    if (!active() || !resp || !resp.ok || resp.redirected || !resp.body || typeof resp.body.getReader !== "function") {
      throw new Error("SSE 连接失败: HTTP " + (resp ? resp.status : "unknown"));
    }
    resetWatchdog();
    const reader = resp.body.getReader();
    const decoder = typeof TextDecoder !== "undefined" ? new TextDecoder("utf-8") : null;
    let buffer = "";
    let receivedValidFrame = false;
    const stream = { resync: null };
    while (active()) {
      const chunk = await reader.read();
      if (!active() || !chunk || chunk.done) {
        break;
      }
      resetWatchdog();
      const text =
        typeof chunk.value === "string"
          ? chunk.value
          : decoder
            ? decoder.decode(chunk.value, { stream: true })
            : String(chunk.value || "");
      buffer = parseSseFrames(buffer + text, (evName, evData) => {
        if (!active()) return;
        if (!receivedValidFrame) {
          receivedValidFrame = true;
          sseBackoffMs = SSE_RECONNECT_BASE_MS;
        }
        void handleSseEvent(evName, evData, active, stream);
      });
    }
  } catch (_err) {
    // Retry only if this stream still owns a live panel.
  } finally {
    clearWatchdog();
    if (!controller.signal.aborted) controller.abort();
    if (sseAbortController === controller) {
      sseAbortController = null;
      sseRunning = false;
      scheduleSseReconnect();
    }
  }
}

if (typeof chrome !== "undefined" && typeof chrome.runtime?.onConnect?.addListener === "function") {
  chrome.runtime.onConnect.addListener((port) => {
    if (!port || port.name !== PANEL_PORT_NAME) return;
    const pKey = panelPortKey(port);
    panelPorts.set(pKey, port);
    // 若 SW 已有最新快照，立刻回推首帧减少新开标签页首屏等待；
    if (sseLastSnapshot && !postToPanel(pKey, port, { type: "sse_event", event: "snapshot", data: sseLastSnapshot })) {
      if (!panelPorts.size) stopSseStream();
      else if (!sseRunning) void startSseStream();
      return;
    }
    if (typeof port.onDisconnect?.addListener === "function") {
      port.onDisconnect.addListener(() => {
        removePanelPort(port);
        if (!panelPorts.size) stopSseStream();
      });
    }
    if (panelPorts.size && !sseRunning) void startSseStream();
  });
}
