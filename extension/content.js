// content.js
// 在 gemini.google.com 注入一个常驻的网关状态面板。
// 采用 Shadow DOM 持久化骨架 + 细粒度 DOM diff（纯节点构建，不整块重建）+
// requestAnimationFrame GPU translate3d 零回流拖拽 + SW 单连 SSE Port 实时推送。
(function () {
  // 热重注入或 SPA 重复注入时先卸载旧实例与旧 DOM，避免残留双定时器或旧面板
  if (typeof window.__gwPanelTeardown === "function") {
    try {
      window.__gwPanelTeardown();
    } catch (_e) {}
  }
  const existingHost = document.getElementById("gw-panel-host");
  if (existingHost) {
    existingHost.remove();
  }
  const existingPanel = document.getElementById("gw-panel");
  if (existingPanel) {
    existingPanel.remove();
  }

  const POLL_INTERVAL_EXPANDED_MS = 5000;
  const POLL_INTERVAL_COLLAPSED_MS = 20000;
  const POLL_INTERVAL_OFFLINE_MS = 15000;
  const POLL_INTERVAL_SSE_FALLBACK_MS = 60000;
  const B_HEALTH_PROBE_THROTTLE_MS = 5000;
  const PORT_RECONNECT_BASE_MS = 1500;
  const PORT_RECONNECT_MAX_MS = 30000;
  const PANEL_PORT_NAME = "gw-panel";

  const SITE_CHANNEL = "a";
  const API_CHANNEL = "gemini";

  const CHANNEL_META = {
    a: { label: "Gemini", port: 8787 },
    b: { label: "Dot / GPT", port: 8787 },
  };

  // Shadow DOM 内部样式：语义化亮/暗色主题变量 + 彻底隔离宿主页面 CSS 干扰
  const SHADOW_DARK_VARS = `
  --gw-bg-surface: #121824;
  --gw-bg-surface-alt: #182030;
  --gw-bg-surface-hover: #212c40;
  --gw-bg-elevated: #1a2233;
  --gw-bg-term: #0f1520;
  --gw-border-subtle: #1e293b;
  --gw-border-default: #334155;
  --gw-border-strong: #475569;
  --gw-text-primary: #f1f5f9;
  --gw-text-secondary: #cbd5e1;
  --gw-text-muted: #94a3b8;
  --gw-text-inverse: #0f172a;
  --gw-accent-primary: #3b82f6;
  --gw-accent-primary-hover: #60a5fa;
  --gw-accent-soft: rgba(59, 130, 246, 0.18);
  --gw-status-ok: #4ade80;
  --gw-status-ok-bg: rgba(74, 222, 128, 0.16);
  --gw-status-warn: #fbbf24;
  --gw-status-warn-bg: rgba(251, 191, 36, 0.16);
  --gw-status-danger: #f87171;
  --gw-status-danger-bg: rgba(248, 113, 113, 0.18);
  --gw-status-info: #38bdf8;
  --gw-status-info-bg: rgba(56, 189, 248, 0.16);
  --gw-shadow-md: 0 8px 24px rgba(0, 0, 0, 0.45);`;
  const SHADOW_STYLES = `
:host {
  all: initial;
  display: block;
  color-scheme: light dark;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
  --gw-bg-surface: #ffffff;
  --gw-bg-surface-alt: #f0f3f8;
  --gw-bg-surface-hover: #e7ecf4;
  --gw-bg-elevated: #ffffff;
  --gw-bg-term: #f8fafc;
  --gw-border-subtle: #e2e8f0;
  --gw-border-default: #cbd5e1;
  --gw-border-strong: #94a3b8;
  --gw-text-primary: #0f172a;
  --gw-text-secondary: #475569;
  --gw-text-muted: #64748b;
  --gw-text-inverse: #ffffff;
  --gw-accent-primary: #2563eb;
  --gw-accent-primary-hover: #1d4ed8;
  --gw-accent-soft: rgba(37, 99, 235, 0.1);
  --gw-status-ok: #15803d;
  --gw-status-ok-bg: rgba(21, 128, 61, 0.12);
  --gw-status-warn: #b45309;
  --gw-status-warn-bg: rgba(180, 83, 9, 0.12);
  --gw-status-danger: #b91c1c;
  --gw-status-danger-bg: rgba(185, 28, 28, 0.12);
  --gw-status-info: #0369a1;
  --gw-status-info-bg: rgba(3, 105, 161, 0.12);
  --gw-shadow-md: 0 4px 14px rgba(15, 23, 42, 0.14);
}
:host([data-theme="dark"]),
.gw-panel[data-theme="dark"] {
${SHADOW_DARK_VARS}
}
@media (prefers-color-scheme: dark) {
  :host(:not([data-theme="light"])),
  .gw-panel:not([data-theme="light"]) {
${SHADOW_DARK_VARS}
  }
}
.gw-panel,
.gw-panel * {
  box-sizing: border-box;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
}
.gw-panel {
  display: block;
  background: var(--gw-bg-surface);
  border: 1px solid var(--gw-border-default);
  border-radius: 10px;
  box-shadow: var(--gw-shadow-md);
  color: var(--gw-text-primary);
  min-width: 56px;
  max-width: 296px;
  cursor: default;
  user-select: none;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
}
.gw-header {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 7px 11px;
  cursor: pointer;
}
.gw-dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}
.gw-dot-on { background: var(--gw-status-ok); box-shadow: 0 0 0 2px var(--gw-status-ok-bg); }
.gw-dot-warn { background: var(--gw-status-warn); box-shadow: 0 0 0 2px var(--gw-status-warn-bg); }
.gw-dot-err { background: var(--gw-status-danger); box-shadow: 0 0 0 2px var(--gw-status-danger-bg); }
.gw-dot-off { background: var(--gw-border-strong); }
.gw-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--gw-text-primary);
  white-space: nowrap;
  letter-spacing: 0.01em;
}
.gw-body {
  display: block;
  padding: 2px 10px 10px 10px;
  border-top: 1px solid var(--gw-border-subtle);
}
.gw-row {
  display: block;
  font-size: 12px;
  line-height: 18px;
  color: var(--gw-text-secondary);
  margin-top: 6px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.gw-chan {
  display: flex;
  align-items: center;
  gap: 6px;
}
.gw-dot-sm { width: 6px; height: 6px; }
.gw-chan-name { font-size: 12px; color: var(--gw-text-primary); font-weight: 500; white-space: nowrap; }
.gw-chan-state { margin-left: auto; font-size: 11px; color: var(--gw-text-muted); white-space: nowrap; }
.gw-path { color: var(--gw-text-muted); font-family: ui-monospace, Consolas, Menlo, monospace; font-size: 11px; }
.gw-error { color: var(--gw-status-danger); }
.gw-btn-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.gw-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 28px;
  padding: 0 10px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
  border: 1px solid transparent;
  background: transparent;
  transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
}
.gw-btn-primary { background: var(--gw-status-ok); color: #ffffff; }
.gw-btn-primary:hover:not(:disabled) { filter: brightness(1.06); }
.gw-btn-primary:disabled { opacity: 0.45; cursor: default; }
.gw-btn-secondary { background: var(--gw-bg-surface-alt); color: var(--gw-text-primary); border: 1px solid var(--gw-border-default); }
.gw-btn-secondary:hover:not(:disabled) { background: var(--gw-bg-surface-hover); }
.gw-btn-secondary:disabled { color: var(--gw-text-muted); border-color: var(--gw-border-subtle); opacity: 0.55; cursor: default; }
.gw-v2-links {
  display: flex;
  align-items: center;
  gap: 4px;
  margin-top: 6px;
  padding-top: 6px;
  border-top: 1px dashed var(--gw-border-subtle);
}
.gw-v2-link-btn {
  flex: 1;
  min-width: 0;
  height: 24px;
  padding: 0 6px;
  font-size: 11px;
  font-weight: 600;
  color: var(--gw-accent-primary);
  background: var(--gw-accent-soft);
  border: 1px solid transparent;
  border-radius: 5px;
}
.gw-v2-link-btn:hover {
  border-color: var(--gw-accent-primary);
}
.gw-cockpit {
  margin-top: 8px;
  padding-top: 8px;
  border-top: 1px dashed var(--gw-border-subtle);
}
.gw-cockpit-title { font-size: 11px; font-weight: 600; color: var(--gw-text-secondary); margin-bottom: 4px; }
.gw-cockpit-row { display: flex; align-items: center; gap: 6px; margin-top: 6px; }
.gw-select {
  flex: 1;
  min-width: 0;
  height: 24px;
  padding: 0 6px;
  font-size: 11px;
  color: var(--gw-text-primary);
  background: var(--gw-bg-surface-alt);
  border: 1px solid var(--gw-border-default);
  border-radius: 4px;
}
.gw-btn-xs { height: 24px; padding: 0 8px; font-size: 11px; }
.gw-btn-danger { background: var(--gw-status-danger); color: #ffffff; }
.gw-job-badge {
  flex: none;
  display: inline-flex;
  align-items: center;
  height: 16px;
  padding: 0 5px;
  border-radius: 4px;
  font-size: 10px;
  font-weight: 600;
  line-height: 1;
  white-space: nowrap;
}
.gw-job-badge-agent { background: var(--gw-status-info-bg); color: var(--gw-status-info); }
.gw-job-badge-verify { background: var(--gw-status-ok-bg); color: var(--gw-status-ok); }
.gw-job-badge-cmd { background: var(--gw-status-warn-bg); color: var(--gw-status-warn); }
.gw-job-txt {
  flex: 1;
  min-width: 0;
  font-size: 11px;
  color: var(--gw-text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.gw-proj-write {
  display: block;
  margin-top: 8px;
  padding-top: 6px;
  border-top: 1px dashed var(--gw-border-subtle);
}
.gw-proj-write-hdr {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  margin-bottom: 4px;
}
.gw-proj-write-hdr--toggle {
  cursor: pointer;
  user-select: none;
}
.gw-proj-write.is-collapsed .gw-proj-write-list {
  display: none;
}
.gw-footer-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  margin-top: 8px;
  padding-top: 6px;
  border-top: 1px dashed var(--gw-border-subtle);
}
.gw-theme-btn {
  height: 20px;
  padding: 0 6px;
  font-size: 10px;
  border-radius: 4px;
  flex-shrink: 0;
}
.gw-version-footer {
  flex: 1;
  min-width: 0;
  font-size: 10px;
  color: var(--gw-text-muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  text-align: right;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.gw-proj-write-title { font-size: 11px; font-weight: 600; color: var(--gw-text-secondary); }
.gw-proj-write-lock {
  font-size: 10px;
  color: var(--gw-status-warn);
  background: var(--gw-status-warn-bg);
  border: 1px solid var(--gw-status-warn);
  border-radius: 4px;
  padding: 0 5px;
  line-height: 16px;
  white-space: nowrap;
}
.gw-proj-write-list {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  max-height: 92px;
  overflow-y: auto;
  padding: 1px 0;
}
.gw-proj-chip {
  height: 24px;
  padding: 0 7px;
  gap: 4px;
  max-width: 100%;
  border-radius: 5px;
  font-size: 11px;
  line-height: 1.35;
}
.gw-proj-chip-name {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  line-height: 1.35;
}
.gw-proj-chip-state { flex-shrink: 0; font-size: 10px; opacity: 0.88; white-space: nowrap; }
.gw-proj-chip--current { font-weight: 600; }
.gw-proj-chip--muted { opacity: 0.65; }
.gw-term-bar {
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 5px 8px;
  border-top: 1px solid var(--gw-border-subtle);
  background: var(--gw-bg-term);
  border-radius: 0 0 10px 10px;
}
.gw-term-txt {
  flex: 1;
  min-width: 0;
  font-size: 11px;
  color: var(--gw-text-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.gw-term-btn {
  height: 20px;
  padding: 0 6px;
  font-size: 10px;
  border-radius: 4px;
  flex-shrink: 0;
}
.gw-term-btn-diff {
  background: var(--gw-accent-soft);
  color: var(--gw-accent-primary);
  border: 1px solid transparent;
}
.gw-term-btn-diff:hover {
  border-color: var(--gw-accent-primary);
}
.gw-term-close {
  width: 20px;
  height: 20px;
  padding: 0;
  font-size: 12px;
  line-height: 1;
  border-radius: 4px;
  flex-shrink: 0;
}
.gw-stale-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  margin: 6px 8px 0 8px;
  padding: 5px 8px;
  border-radius: 6px;
  background: var(--gw-status-warn-bg);
  border: 1px solid var(--gw-status-warn);
  color: var(--gw-status-warn);
  font-size: 11px;
  line-height: 1.35;
}
.gw-stale-banner-txt {
  color: var(--gw-status-warn);
  font-size: 11px;
  font-weight: 600;
}
`;

  const EXT_VERSION =
    typeof chrome !== "undefined" &&
    chrome.runtime &&
    typeof chrome.runtime.getManifest === "function" &&
    chrome.runtime.getManifest() &&
    chrome.runtime.getManifest().version
      ? String(chrome.runtime.getManifest().version)
      : "unknown";
  const PROJ_WRITE_COLLAPSE_KEY = "gw_ext_proj_write_collapsed";
  const THEME_STORAGE_KEY = "gw_ext_theme_mode_v1";
  const VALID_THEME_MODES = ["system", "dark", "light"];
  let themeMode = "system";
  let projWriteCollapsed = false;
  let projWriteUserToggled = false;

  function resolveThemeMode(mode) {
    if (mode === "light" || mode === "dark") {
      return mode;
    }
    try {
      if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
        const mql = window.matchMedia("(prefers-color-scheme: dark)");
        if (mql && mql.matches) {
          return "dark";
        }
      }
    } catch (_err) {}
    return "light";
  }

  function isSafeLoopbackBaseUrl(rawUrl) {
    if (typeof rawUrl !== "string") return false;
    const trimmed = rawUrl.trim();
    if (!trimmed || /[\s\r\n]/.test(trimmed)) return false;
    try {
      const u = new URL(trimmed);
      if (u.protocol !== "http:") return false;
      if (u.username || u.password) return false;
      if (u.hostname !== "127.0.0.1" && u.hostname !== "localhost") return false;
      if (!u.port || !/^\d+$/.test(u.port)) return false;
      const portNum = Number(u.port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
      return true;
    } catch (_err) {
      return false;
    }
  }

  function buildSafeAdminV2Url(baseUrl, routeHash) {
    if (!isSafeLoopbackBaseUrl(baseUrl)) {
      return "";
    }
    const u = new URL(String(baseUrl).trim());
    const cleanHash = String(routeHash || "")
      .replace(/^#+/, "")
      .replace(/[\r\n]/g, "")
      .trim();
    const base = u.origin + "/admin/v2";
    return cleanHash ? base + "#" + cleanHash : base;
  }

  let expanded = false;
  let status = null; // 最近一次的状态响应
  let cockpit = null; // 本地驾驶舱实时状态（经 SSE 推送或 background.js 获取）
  let pendingSelectedProject = null; // 用户在下拉框中已选但尚未点击“切项目”提交的项目名
  let starting = false;
  let stopping = false;
  let restarting = false;
  let cockpitBusy = false;
  let actionError = ""; // 独立保存驾驶舱动作错误（如 409 冲突），避免被后续 refreshStatus 覆盖
  let pollTimer = null;
  let pollingActive = false;
  let refreshSeq = 0;
  let cockpitSeq = 0;
  let statusProbesInFlight = 0;
  let lastStatusProbeAt = 0;
  let lastBReprobeAt = 0;

  // SW Port 实时推送连接状态
  let panelPort = null;
  let portConnected = false;
  let sseConnected = false;
  let bootAlertDismissed = false;
  let autoRestartInfo = null;
  let portReconnectTimer = null;
  let portBackoffMs = PORT_RECONNECT_BASE_MS;

  // 终态任务脉冲条状态（Wave 3.2：自包含摘要一键复制 + 工具指令；Wave 2：chrome.storage.local 持久关闭）
  const TERMINAL_DISMISS_LOCAL_KEY = "gw_dismissed_terminal_tasks_v1";
  const TERMINAL_DISMISS_MAX_PER_CHANNEL = 100;
  const TERMINAL_SUMMARY_MAX_BYTES = 6144;
  let terminalTask = null;
  let dismissedTerminalTaskId = "";
  const dismissedTerminalTaskIds = new Set();
  let pendingDismissQueue = [];
  let dismissFlushInFlight = false;
  let terminalCopyFeedback = ""; // "", "summary_ok", "summary_err", "cmd_ok", "cmd_err"
  let terminalCopyResetTimer = null;

  function normalizeDismissedBucket(rawList) {
    if (!Array.isArray(rawList)) {
      return [];
    }
    const seen = new Set();
    const out = [];
    for (let i = 0; i < rawList.length; i++) {
      const item = rawList[i] != null ? String(rawList[i]).trim() : "";
      if (!item || seen.has(item)) {
        continue;
      }
      seen.add(item);
      out.push(item);
    }
    if (out.length > TERMINAL_DISMISS_MAX_PER_CHANNEL) {
      return out.slice(out.length - TERMINAL_DISMISS_MAX_PER_CHANNEL);
    }
    return out;
  }

  function mergeDismissedFromBucket(bucketList) {
    const normalized = normalizeDismissedBucket(bucketList);
    for (let i = 0; i < normalized.length; i++) {
      dismissedTerminalTaskIds.add(normalized[i]);
    }
    if (terminalTask && terminalTask.task_id && dismissedTerminalTaskIds.has(String(terminalTask.task_id))) {
      terminalTask = null;
      terminalCopyFeedback = "";
      if (terminalCopyResetTimer) {
        clearTimeout(terminalCopyResetTimer);
        terminalCopyResetTimer = null;
      }
      if (typeof render === "function") {
        render();
      }
    }
  }

  function flushDismissedQueueToStorage() {
    if (dismissFlushInFlight || pendingDismissQueue.length === 0) {
      return;
    }
    if (
      typeof chrome === "undefined" ||
      !chrome.storage ||
      !chrome.storage.local ||
      typeof chrome.storage.local.get !== "function" ||
      typeof chrome.storage.local.set !== "function"
    ) {
      pendingDismissQueue = [];
      return;
    }
    dismissFlushInFlight = true;
    const batch = pendingDismissQueue.slice();
    pendingDismissQueue = [];
    const finish = () => {
      dismissFlushInFlight = false;
      if (pendingDismissQueue.length > 0) {
        flushDismissedQueueToStorage();
      }
    };
    try {
      chrome.storage.local.get(TERMINAL_DISMISS_LOCAL_KEY, (res) => {
        if (chrome.runtime && chrome.runtime.lastError) {
          finish();
          return;
        }
        const rawStore =
          res && res[TERMINAL_DISMISS_LOCAL_KEY] && typeof res[TERMINAL_DISMISS_LOCAL_KEY] === "object"
            ? res[TERMINAL_DISMISS_LOCAL_KEY]
            : {};
        const nextStore = {
          a: normalizeDismissedBucket(rawStore.a),
          b: normalizeDismissedBucket(rawStore.b),
        };
        let list = nextStore[SITE_CHANNEL];
        for (let i = 0; i < batch.length; i++) {
          const id = batch[i];
          list = list.filter((x) => x !== id);
          list.push(id);
        }
        if (list.length > TERMINAL_DISMISS_MAX_PER_CHANNEL) {
          list = list.slice(list.length - TERMINAL_DISMISS_MAX_PER_CHANNEL);
        }
        nextStore[SITE_CHANNEL] = list;
        let finished = false;
        let fallbackTimer = null;
        const done = () => {
          if (finished) return;
          finished = true;
          if (fallbackTimer !== null) {
            try { clearTimeout(fallbackTimer); } catch (_e) {}
            fallbackTimer = null;
          }
          finish();
        };
        try {
          if (typeof setTimeout === "function") {
            fallbackTimer = setTimeout(done, 500);
          }
          const setRet = chrome.storage.local.set({ [TERMINAL_DISMISS_LOCAL_KEY]: nextStore }, done);
          if (setRet && typeof setRet.then === "function") {
            setRet.then(done, done);
          }
        } catch (_e) {
          done();
        }
      });
    } catch (_err) {
      dismissFlushInFlight = false;
    }
  }

  function saveDismissedTerminalTaskId(taskId) {
    const tid = taskId ? String(taskId).trim() : "";
    dismissedTerminalTaskId = tid;
    if (tid) {
      dismissedTerminalTaskIds.add(tid);
      pendingDismissQueue.push(tid);
      flushDismissedQueueToStorage();
    }
  }

  function matchesCurrentChannel(task) {
    if (!task || typeof task !== "object") {
      return false;
    }
    if (!task.channel) {
      return true;
    }
    const ch = String(task.channel).trim().toLowerCase();
    return ch === API_CHANNEL || ch === SITE_CHANNEL;
  }

  function acceptTerminalTask(task) {
    if (!task || typeof task !== "object" || !task.task_id) {
      return false;
    }
    if (!matchesCurrentChannel(task)) {
      return false;
    }
    const tid = String(task.task_id);
    if (dismissedTerminalTaskIds.has(tid)) {
      return false;
    }
    terminalTask = task;
    terminalCopyFeedback = "";
    if (terminalCopyResetTimer) {
      clearTimeout(terminalCopyResetTimer);
      terminalCopyResetTimer = null;
    }
    return true;
  }

  function pickTerminalTaskFromSnapshot(snap, rootData) {
    return (
      (snap && snap.last_terminal_task && typeof snap.last_terminal_task === "object"
        ? snap.last_terminal_task
        : null) ||
      (rootData && rootData.last_terminal_task && typeof rootData.last_terminal_task === "object"
        ? rootData.last_terminal_task
        : null)
    );
  }

  function utf8ByteLength(str) {
    const s = String(str || "");
    if (typeof TextEncoder !== "undefined") {
      try {
        return new TextEncoder().encode(s).length;
      } catch (_err) {}
    }
    let bytes = 0;
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      if (code <= 0x7f) {
        bytes += 1;
      } else if (code <= 0x7ff) {
        bytes += 2;
      } else if (code >= 0xd800 && code <= 0xdbff) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 3;
      }
    }
    return bytes;
  }

  function truncateUtf8(str, maxBytes) {
    const s = String(str || "");
    if (maxBytes <= 0) {
      return "";
    }
    if (utf8ByteLength(s) <= maxBytes && s.length <= maxBytes) {
      return s;
    }
    let low = 0;
    let high = Math.min(s.length, maxBytes);
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      let slice = s.slice(0, mid);
      // 避免截断代理对高半部
      if (slice.length > 0) {
        const lastCode = slice.charCodeAt(slice.length - 1);
        if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
          slice = slice.slice(0, -1);
        }
      }
      if (utf8ByteLength(slice) <= maxBytes) {
        low = mid;
      } else {
        high = mid - 1;
      }
    }
    let out = s.slice(0, low);
    if (out.length > 0) {
      const lastCode = out.charCodeAt(out.length - 1);
      if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
        out = out.slice(0, -1);
      }
    }
    return out;
  }

  function formatCompactValue(val) {
    if (val == null) {
      return "";
    }
    if (typeof val === "string") {
      return val.trim();
    }
    if (typeof val === "number" || typeof val === "boolean") {
      return String(val);
    }
    try {
      return JSON.stringify(val);
    } catch (_err) {
      return String(val);
    }
  }

  const ERROR_CATEGORY_LABELS = {
    idle_stall: "静默卡死",
    repeat_tool_failure: "重复报错熔断",
    fatal_cli_error: "CLI 致命错误",
    timeout: "执行超时",
    verify_failed: "验收失败",
    scope_violation: "越界拦截",
    exit_error: "进程异常退出",
    cancelled: "已取消",
    orphaned: "进程孤儿回收",
  };

  function buildTerminalSummaryMarkdown(task) {
    const t = task && typeof task === "object" ? task : {};
    const taskId = String(t.task_id ?? "");
    const project = String(t.project ?? "");
    const state = String(t.state ?? "unknown");
    const summary = typeof t.structured_summary === "object" ? t.structured_summary : null;
    const digest = typeof summary?.digest === "object" ? summary.digest : null;
    const goal = formatCompactValue(digest?.goal_brief || summary?.goal_brief || "");
    const trim = (value) => value ? String(value).trim() : "";
    const code = (value) => "`" + String(value) + "`";
    const codeBlock = (value) => ["```text", value, "```"];

    // 优先保留元信息、目标、验证和根因。
    const meta = ["task_id: " + code(taskId), "project: " + code(project), "state: " + code(state)];
    if (t.exit_code != null) meta.push("exit_code: " + code(t.exit_code));
    if (trim(t.error_code)) meta.push("error_code: " + code(trim(t.error_code)));
    if (digest?.duration_s != null && digest.duration_s !== "") meta.push("duration_s: " + code(digest.duration_s));
    if (typeof t.head_changed === "boolean") meta.push("head_changed: " + code(t.head_changed));
    const header = ["## 本地任务完工摘要", "- " + meta.join(" | ")];
    if (goal) header.push("- **目标**: " + goal);

    const files = Array.isArray(t.changed_files) ? t.changed_files : [];
    const count = typeof t.changed_count === "number" ? t.changed_count : files.length;
    function formatChangedFilesLine(limit) {
      if (count <= 0 && !files.length) return "";
      const total = files.length ? Math.max(count, files.length) : count;
      const prefix = "- **变更文件** (" + total + "): ";
      if (!files.length) return prefix + "无列表";
      if (!limit) return prefix + "已折叠（省略 " + total + " 个文件）";
      const shown = files.slice(0, limit);
      const omitted = total - shown.length;
      return prefix + shown.join(", ") + (omitted > 0 ? " ...（省略 " + omitted + " 个文件）" : "");
    }
    const diff = trim(t.diff_stat);
    const fullDiffLines = diff ? ["", "### Diff Stat", ...codeBlock(diff)] : [];
    const foldedDiffLines = diff ? ["- **Diff Stat**: *(已折叠，超预算省略)*"] : [];

    const verify = [];
    if (t.verify_status) verify.push("- verify_status: " + code(t.verify_status));
    if (trim(t.verify_summary)) verify.push("- verify_summary: " + trim(t.verify_summary));
    for (const key of ["tests", "review", "failure_reason"]) {
      const value = formatCompactValue(digest?.[key]);
      if (value) verify.push("- " + key + ": " + value);
    }
    for (const key of ["scope_violations", "redline_hits"]) {
      if (Array.isArray(t[key]) && t[key].length) verify.push("- " + key + ": " + t[key].map(formatCompactValue).join("; "));
    }
    if (verify.length) verify.unshift("", "### 验证与审查结论");

    const isFailed = ["failed", "error", "timed_out", "killed"].includes(state.toLowerCase()) ||
      (typeof t.exit_code === "number" && t.exit_code !== 0) || String(t.verify_status || "").toLowerCase() === "failed";
    const err = t.error_summary;
    const errorLines = [];
    let errTailText = "";
    if (isFailed && err && typeof err === "object" && !Array.isArray(err)) {
      const category = String(err.category ?? "").trim();
      const label = category ? ERROR_CATEGORY_LABELS[category] || category : "";
      const errCode = String(err.code ?? "").trim();
      if (label || errCode) {
        errorLines.push("- **异常分类**: " + (label || "未知异常") + (errCode ? " (" + code(errCode) + ")" : ""));
      }
      if (trim(err.headline)) errorLines.push("- **摘要**: " + trim(err.headline));
      if (Number(err.idle_seconds) > 0) errorLines.push("- **静默时长**: " + String(err.idle_seconds) + "s");
      if (trim(err.failed_command)) errorLines.push("- **失败命令**: " + code(trim(err.failed_command)));
      if (Array.isArray(err.last_steps) && err.last_steps.length) {
        errorLines.push("- **最近步骤**:");
        for (const st of err.last_steps.slice(-5)) {
          if (!st || typeof st !== "object") continue;
          const idx = st.step_index != null ? "#" + String(st.step_index) + " " : "";
          const kind = st.kind ? "[" + String(st.kind) + "] " : "";
          const suffix = st.state ? " (" + String(st.state) + ")" : "";
          const detail = st.meta ? " — " + formatCompactValue(st.meta) : "";
          errorLines.push("  - " + idx + kind + String(st.title || "") + suffix + detail);
        }
      }
      errTailText = trim(err.stderr_tail);
    }
    if (errorLines.length || errTailText) errorLines.unshift("", "### 异常根因摘要");
    else if (isFailed && trim(t.log_tail)) {
      errorLines.push("", "### 失败日志尾段");
      errTailText = trim(t.log_tail);
    }

    const footer = '*仅当上述摘要不足以定论时，再调用一次 `get_task_status(task_id="' +
      taskId + '", project="' + project + '")`*';
    function fitsBudget(text) {
      return utf8ByteLength(text) <= TERMINAL_SUMMARY_MAX_BYTES && text.length <= TERMINAL_SUMMARY_MAX_BYTES;
    }
    function assembleSummary(filesLine, diffLines, tailText) {
      const lines = header.slice();
      if (filesLine) lines.push(filesLine);
      lines.push(...diffLines, ...verify);
      return lines.concat(errorLines, tailText ? codeBlock(tailText) : [], "", footer).join("\n");
    }

    // 先折叠 diff，再缩短文件列表，最后才裁剪日志。
    const candidates = [[30, fullDiffLines], ...[30, 5, 3, 1, 0].map((n) => [n, foldedDiffLines])];
    for (const [limit, diffLines] of candidates) {
      const candidate = assembleSummary(formatChangedFilesLine(limit), diffLines, errTailText);
      if (fitsBudget(candidate)) return candidate;
    }

    // 3) 若仍超预算且存在长 stderr/log_tail，裁剪日志尾段，确保元信息 + 验证结论 + 异常根因元数据保底完整
    if (errTailText) {
      const withoutTail = assembleSummary(formatChangedFilesLine(0), foldedDiffLines, "");
      const overhead = utf8ByteLength(withoutTail) + utf8ByteLength("\n```text\n...(已截断)\n```");
      const availTailBytes = Math.max(0, TERMINAL_SUMMARY_MAX_BYTES - overhead - 16);
      if (availTailBytes > 32) {
        const clippedTail = truncateUtf8(errTailText, availTailBytes) + "\n...(已截断)";
        const step3 = assembleSummary(formatChangedFilesLine(0), foldedDiffLines, clippedTail);
        if (fitsBudget(step3)) {
          return step3;
        }
      }
      if (fitsBudget(withoutTail)) {
        return withoutTail;
      }
    }

    // 4) 极端兜底截断
    const fallbackBody = assembleSummary(formatChangedFilesLine(0), [], "").slice(0, -(footer.length + 2));
    const truncNotice = "\n...(已截断)\n\n";
    const reserveBytes = utf8ByteLength(truncNotice) + utf8ByteLength(footer);
    const maxBodyBytes = Math.max(0, TERMINAL_SUMMARY_MAX_BYTES - reserveBytes);
    const clippedBody = truncateUtf8(fallbackBody, maxBodyBytes);
    return clippedBody + truncNotice + footer;
  }

  function buildTerminalToolCommand(task) {
    const t = task && typeof task === "object" ? task : {};
    const taskId = t.task_id != null ? String(t.task_id) : "";
    const project = t.project != null ? String(t.project) : "";
    return (
      "【本地任务完工验收】不要调用 workspace_snapshot / list_files，请直接只调用一次 " +
      'get_task_status(task_id="' +
      taskId +
      '", project="' +
      project +
      '")，基于返回的 review_bundle 给出验收结论与下一步建议。'
    );
  }

  async function copyTextToClipboard(text) {
    if (
      typeof navigator !== "undefined" &&
      navigator &&
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === "function"
    ) {
      try {
        await navigator.clipboard.writeText(String(text || ""));
        return true;
      } catch (_err) {
        return false;
      }
    }
    return false;
  }

  async function triggerTerminalCopy(kind) {
    if (!terminalTask) {
      return;
    }
    const text =
      kind === "cmd"
        ? buildTerminalToolCommand(terminalTask)
        : buildTerminalSummaryMarkdown(terminalTask);
    const ok = await copyTextToClipboard(text);
    terminalCopyFeedback = kind === "cmd" ? (ok ? "cmd_ok" : "cmd_err") : (ok ? "summary_ok" : "summary_err");
    render();
    if (terminalCopyResetTimer) {
      clearTimeout(terminalCopyResetTimer);
    }
    terminalCopyResetTimer = setTimeout(() => {
      terminalCopyResetTimer = null;
      terminalCopyFeedback = "";
      render();
    }, 1500);
  }

  // 零回流拖拽状态：pointerdown 时缓存容器与视口尺寸，pointermove 走 rAF + translate3d
  let dragging = false;
  let dragged = false;
  let dragPointerId = null;
  let dragStartX = 0;
  let dragStartY = 0;
  let dragOriginLeft = 0;
  let dragOriginTop = 0;
  let dragPanelWidth = 200;
  let dragPanelHeight = 40;
  let dragViewportWidth = 1280;
  let dragViewportHeight = 800;
  let dragRafId = 0;
  let pendingDragX = 0;
  let pendingDragY = 0;
  let currentX = 0;
  let currentY = 0;
  let positioned = false;
  let anchorPos = null;
  const DRAG_THRESHOLD_PX = 4;
  const CLAMP_MARGIN_PX = 4;
  const POS_STORAGE_KEY = "gw:pos:a";

  // 创建 Shadow DOM 宿主与内部持久化骨架
  const host = document.createElement("div");
  host.id = "gw-panel-host";
  host.className = "gw-panel-host";
  host.style.position = "fixed";
  host.style.top = "12px";
  host.style.right = "12px";
  host.style.zIndex = "2147483000";
  document.body.appendChild(host);

  const shadowRoot = typeof host.attachShadow === "function" ? host.attachShadow({ mode: "open" }) : host;
  if (shadowRoot !== host) {
    const styleEl = document.createElement("style");
    styleEl.textContent = SHADOW_STYLES;
    shadowRoot.appendChild(styleEl);
  }

  const panel = document.createElement("div");
  panel.id = "gw-panel";
  panel.className = "gw-panel";
  shadowRoot.appendChild(panel);

  let themeToggleBtn = null;

  function formatThemeLabel(mode) {
    if (mode === "dark") return "主题: 深色";
    if (mode === "light") return "主题: 亮色";
    return "主题: 自动";
  }

  function applyThemeToHost(nextMode) {
    const valid = VALID_THEME_MODES.indexOf(nextMode) >= 0 ? nextMode : "system";
    themeMode = valid;
    const resolved = resolveThemeMode(valid);
    if (typeof host.setAttribute === "function") {
      host.setAttribute("data-theme", resolved);
      host.setAttribute("data-theme-mode", valid);
    }
    if (typeof panel.setAttribute === "function") {
      panel.setAttribute("data-theme", resolved);
      panel.setAttribute("data-theme-mode", valid);
    }
    if (themeToggleBtn) {
      setText(themeToggleBtn, formatThemeLabel(valid));
      setTitle(themeToggleBtn, "切换主题（当前：" + valid + " / 解析：" + resolved + "）");
    }
    return { mode: valid, resolved };
  }

  function setThemeMode(nextMode) {
    const valid = VALID_THEME_MODES.indexOf(nextMode) >= 0 ? nextMode : "system";
    const applied = applyThemeToHost(valid);
    try {
      if (
        typeof chrome !== "undefined" &&
        chrome.storage &&
        chrome.storage.local &&
        typeof chrome.storage.local.set === "function"
      ) {
        chrome.storage.local.set({ [THEME_STORAGE_KEY]: valid });
      }
    } catch (_err) {}
    return applied;
  }

  function cycleThemeMode() {
    const idx = VALID_THEME_MODES.indexOf(themeMode);
    const next = VALID_THEME_MODES[(idx + 1) % VALID_THEME_MODES.length];
    return setThemeMode(next);
  }

  // 首帧同步应用主题（零 FOUC）
  applyThemeToHost(themeMode);

  function resolveGatewayBaseUrl() {
    const port = Number(status?.admin_port || status?.a?.admin_port || cockpit?.admin_port);
    return "http://127.0.0.1:" + (Number.isInteger(port) && port > 0 && port <= 65535 && port !== 8787 ? port : 8788);
  }

  function openSafeAdminV2(routeHash) {
    const targetUrl = buildSafeAdminV2Url(resolveGatewayBaseUrl(), routeHash);
    if (!targetUrl) {
      status = Object.assign({}, status, { error: "安全校验失败：仅允许回环 /admin/v2 深链" });
      render();
      return false;
    }
    if (typeof window !== "undefined" && typeof window.open === "function") {
      window.open(targetUrl, "_blank", "noopener,noreferrer");
    }
    return true;
  }

  // 细粒度 DOM diff 辅助函数：只在值变化时写入，避免无意义 DOM mutation
  function setText(el, val) {
    const next = val == null ? "" : String(val);
    if (el.textContent !== next) {
      el.textContent = next;
    }
  }
  function setClass(el, val) {
    if (el.className !== val) {
      el.className = val;
    }
  }
  function setTitle(el, val) {
    const next = val == null ? "" : String(val);
    if (el.title !== next) {
      el.title = next;
    }
  }
  function setDisabled(el, val) {
    const next = Boolean(val);
    if (el.disabled !== next) {
      el.disabled = next;
    }
  }
  function setVisible(el, visible, displayVal) {
    const next = visible ? (displayVal || "") : "none";
    if (el.style.display !== next) {
      el.style.display = next;
    }
  }

  function getDeepActiveElement() {
    if (shadowRoot && shadowRoot !== host && shadowRoot.activeElement) {
      return shadowRoot.activeElement;
    }
    return document.activeElement;
  }

  function isPanelFormControlFocused() {
    const activeEl = getDeepActiveElement();
    const activeTag = activeEl && activeEl.tagName ? String(activeEl.tagName).toUpperCase() : "";
    return Boolean(
      dragging ||
      (activeEl &&
        (panel.contains(activeEl) || (host.contains && host.contains(activeEl))) &&
        (activeTag === "SELECT" || activeTag === "INPUT" || activeTag === "TEXTAREA"))
    );
  }

  let extensionInvalidated = false;

  function markExtensionInvalidated() {
    if (!extensionInvalidated) {
      extensionInvalidated = true;
      stopPolling();
      disconnectPanelPort();
      render();
    }
  }

  function sendToBackground(message) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(message, (resp) => {
          const lastError = chrome.runtime.lastError;
          if (lastError) {
            const errMsg = lastError.message || "";
            if (errMsg.includes("Extension context invalidated")) {
              markExtensionInvalidated();
            }
            resolve({ ok: false, error: "与扩展后台通信失败:" + errMsg });
            return;
          }
          resolve(resp || { ok: false, error: "后台无响应" });
        });
      } catch (err) {
        const errMsg = err && err.message ? err.message : String(err);
        if (errMsg.includes("Extension context invalidated")) {
          markExtensionInvalidated();
        }
        resolve({ ok: false, error: "与扩展后台通信异常:" + errMsg });
      }
    });
  }

  // v3 双通道快照中，驾驶舱只读取 Gemini 通道，并保留 loop_lag；
  // 若不含 channels（单通道或兜底响应），原样返回。
  function extractCockpitSnapshot(raw) {
    if (!raw || typeof raw !== "object") {
      return raw;
    }
    if (raw.channels && typeof raw.channels === "object") {
      const snap = raw.channels[API_CHANNEL];
      if (snap && typeof snap === "object") {
        const merged = Object.assign({}, snap, {
          ok: true,
          channel: API_CHANNEL,
          single_port_v3: true,
          channels: raw.channels,
          loop_lag: raw.loop_lag || snap.loop_lag || null,
          runtime: raw.runtime || snap.runtime || null,
        });
        if (raw.gateway_version !== undefined || snap.gateway_version !== undefined) {
          merged.gateway_version = raw.gateway_version || snap.gateway_version || null;
        }
        if (raw.git_sha !== undefined || snap.git_sha !== undefined) {
          merged.git_sha = raw.git_sha || snap.git_sha || null;
        }
        const codeStale = raw.code_stale !== undefined ? raw.code_stale : snap.code_stale;
        if (codeStale !== undefined) {
          merged.code_stale = Boolean(codeStale);
        }
        const restartPending =
          raw.restart_pending !== undefined ? raw.restart_pending : snap.restart_pending;
        if (restartPending !== undefined) {
          merged.restart_pending = Boolean(restartPending);
        }
        return merged;
      }
    }
    return raw;
  }

  function formatLoopLagSummary(lag) {
    if (!lag || typeof lag !== "object") {
      return "";
    }
    const parts = [];
    if (typeof lag.latest_ms === "number" && Number.isFinite(lag.latest_ms)) {
      parts.push("latest " + lag.latest_ms.toFixed(1) + "ms");
    }
    if (typeof lag.p95_ms === "number" && Number.isFinite(lag.p95_ms)) {
      parts.push("p95 " + lag.p95_ms.toFixed(1) + "ms");
    }
    if (typeof lag.max_ms === "number" && Number.isFinite(lag.max_ms)) {
      parts.push("max " + lag.max_ms.toFixed(1) + "ms");
    }
    return parts.length > 0 ? "Loop Lag: " + parts.join(" · ") : "";
  }

  function channelState(channel) {
    const s = status && status[channel];
    if (!s) {
      return { known: false, running: false };
    }
    return {
      known: typeof s.running === "boolean",
      running: s.running === true,
      pid: s.pid,
      port: s.port,
      project_root: s.project_root,
      single_port_v3: Boolean(s.single_port_v3 || (status && status.single_port_v3)),
    };
  }

  function anyRunning() {
    return channelState("a").running || channelState("b").running;
  }

  function currentPollIntervalMs() {
    // 仅当 SW Port 与底层 SSE 均存活时降为 60s 低频兜底，断连时立即恢复三档自适应轮询
    if (portConnected && sseConnected) {
      return POLL_INTERVAL_SSE_FALLBACK_MS;
    }
    if (expanded) {
      return POLL_INTERVAL_EXPANDED_MS;
    }
    if (status && !anyRunning()) {
      return POLL_INTERVAL_OFFLINE_MS;
    }
    return POLL_INTERVAL_COLLAPSED_MS;
  }

  // 合并 SSE 推送的 snapshot / update 到本地 status 与 cockpit，减少额外轮询
  function applySsePush(msg) {
    if (!msg || typeof msg !== "object") {
      return;
    }
    if (msg.type === "sse_state") {
      sseConnected = Boolean(msg.connected);
      if (pollingActive) {
        scheduleNextPoll();
      }
      return;
    }
    if (msg.type === "auto_restart_state") {
      autoRestartInfo = msg.data && typeof msg.data === "object" ? msg.data : null;
      render();
      return;
    }
    if (msg.type === "status_push" && msg.data && typeof msg.data === "object") {
      ++refreshSeq;
      ++cockpitSeq;
      lastStatusProbeAt = Date.now();
      status = msg.data;
      if (!channelState(SITE_CHANNEL).running) {
        actionError = "";
        cockpit = null;
      }
      if (!isPanelFormControlFocused()) {
        render();
      }
      return;
    }
    if (msg.type !== "sse_event") {
      return;
    }
    // SSE 仅推进 cockpit 代次，不自增 refreshSeq，避免吞掉在途的真实健康探活
    ++cockpitSeq;
    sseConnected = true;
    if (msg.event === "snapshot" && msg.data && typeof msg.data === "object") {
      const snap = extractCockpitSnapshot(msg.data);
      if (snap && typeof snap === "object") {
        cockpit = Object.assign({ ok: true }, snap);
      }
      const snapTerminal = pickTerminalTaskFromSnapshot(snap, msg.data);
      if (snapTerminal) {
        acceptTerminalTask(snapTerminal);
      }
      if (msg.data.channels && typeof msg.data.channels === "object") {
        const gem = msg.data.channels.gemini || {};
        const gpt = msg.data.channels.chatgpt || {};
        const hasChatgpt = Boolean(msg.data.channels.chatgpt);
        const rt = msg.data.runtime && typeof msg.data.runtime === "object" ? msg.data.runtime : null;
        const prevB = status && status.b ? status.b : null;
        const prevBRunning = prevB && typeof prevB.running === "boolean" ? prevB.running : null;
        const prevBRoot = prevB && prevB.project_root ? prevB.project_root : null;
        const prevPid = status && status.pid ? status.pid : null;
        const nextPid = (rt && rt.pid) || prevPid || null;
        const nextBRoot = gpt.project_root || prevBRoot || null;
        const bContextChanged = Boolean(
          (gpt.project_root && gpt.project_root !== prevBRoot) ||
          (nextPid && prevPid && nextPid !== prevPid)
        );
        // PID 或项目根换代时重置旧实例的 B 通道健康态，并强制触发真实复查
        const nextBRunning = bContextChanged ? null : prevBRunning;
        status = {
          ok: true,
          running: true,
          single_port_v3: true,
          admin_port: status?.admin_port || status?.a?.admin_port,
          pid: nextPid,
          started_at: (rt && rt.started_at) || (status && status.started_at) || null,
          public_health: (status && status.public_health) || null,
          restarted_at: (status && status.restarted_at) || null,
          a: {
            running: Boolean(msg.data.channels.gemini),
            channel: "a",
            port: 8787,
            project_root: gem.project_root || (status && status.a && status.a.project_root) || null,
            single_port_v3: true,
          },
          b: {
            // B 通道运行态必须以真实探活为准，不得仅凭 chatgpt 配置存在推为 true
            running: hasChatgpt ? nextBRunning : false,
            channel: "b",
            port: 8787,
            project_root: nextBRoot,
            single_port_v3: true,
          },
        };
        // 若 B 配置存在且未验证或上次失败，按节流触发真实探活，避免瞬断后锁死 false 长达 60s
        const now = Date.now();
        const probeStale = lastStatusProbeAt === 0 || now - lastStatusProbeAt >= B_HEALTH_PROBE_THROTTLE_MS;
        const reprobeAllowed = now - lastBReprobeAt >= B_HEALTH_PROBE_THROTTLE_MS;
        if (hasChatgpt && nextBRunning !== true && statusProbesInFlight === 0 && (bContextChanged || (probeStale && reprobeAllowed))) {
          lastBReprobeAt = now;
          void refreshStatus();
        }
      }
      if (!isPanelFormControlFocused()) {
        render();
      }
      return;
    }
    if ((msg.event === "update" || msg.event === "resync") && msg.data && typeof msg.data === "object") {
      let needsRender = false;
      const evPayload = msg.data.payload && typeof msg.data.payload === "object" ? msg.data.payload : null;
      if (evPayload && evPayload.snapshot && typeof evPayload.snapshot === "object") {
        if (!evPayload.channel || evPayload.channel === API_CHANNEL) {
          cockpit = Object.assign({}, cockpit || {}, evPayload.snapshot, { ok: true });
          if (status && status[SITE_CHANNEL] && evPayload.snapshot.project_root) {
            status[SITE_CHANNEL] = Object.assign({}, status[SITE_CHANNEL], {
              project_root: evPayload.snapshot.project_root,
            });
          }
          needsRender = true;
        }
      }
      let termCandidate = null;
      if (msg.data.type === "agent_task_terminal") {
        termCandidate =
          msg.data.task && typeof msg.data.task === "object" ? msg.data.task : msg.data;
      } else if (evPayload && evPayload.type === "agent_task_terminal") {
        termCandidate =
          evPayload.task && typeof evPayload.task === "object" ? evPayload.task : evPayload;
      } else if (msg.data.last_terminal_task && typeof msg.data.last_terminal_task === "object") {
        termCandidate = msg.data.last_terminal_task;
      } else if (msg.event === "resync" && msg.data.channels && typeof msg.data.channels === "object") {
        const chSnap = msg.data.channels[API_CHANNEL];
        termCandidate = pickTerminalTaskFromSnapshot(chSnap, msg.data);
      }
      if (termCandidate && acceptTerminalTask(termCandidate)) {
        needsRender = true;
      }
      if (needsRender && !isPanelFormControlFocused()) {
        render();
      }
    }
  }

  function disconnectPanelPort() {
    if (portReconnectTimer) {
      clearTimeout(portReconnectTimer);
      portReconnectTimer = null;
    }
    if (panelPort) {
      try {
        panelPort.disconnect();
      } catch (_err) {}
      panelPort = null;
    }
    portConnected = false;
    sseConnected = false;
  }

  function schedulePortReconnect() {
    if (extensionInvalidated || portReconnectTimer) {
      return;
    }
    const delay = portBackoffMs;
    portBackoffMs = Math.min(portBackoffMs * 2, PORT_RECONNECT_MAX_MS);
    portReconnectTimer = setTimeout(() => {
      portReconnectTimer = null;
      if (!extensionInvalidated && !document.hidden) {
        connectPanelPort();
      }
    }, delay);
  }

  function connectPanelPort() {
    if (
      extensionInvalidated ||
      panelPort ||
      typeof chrome === "undefined" ||
      !chrome.runtime ||
      typeof chrome.runtime.connect !== "function"
    ) {
      return;
    }
    try {
      const port = chrome.runtime.connect({ name: PANEL_PORT_NAME });
      panelPort = port;
      portConnected = true;
      portBackoffMs = PORT_RECONNECT_BASE_MS;
      if (port.onMessage && typeof port.onMessage.addListener === "function") {
        port.onMessage.addListener((msg) => {
          applySsePush(msg);
        });
      }
      if (port.onDisconnect && typeof port.onDisconnect.addListener === "function") {
        port.onDisconnect.addListener(() => {
          const lastError = chrome.runtime && chrome.runtime.lastError;
          if (panelPort === port) {
            panelPort = null;
          }
          portConnected = false;
          if (
            lastError &&
            lastError.message &&
            lastError.message.includes("Extension context invalidated")
          ) {
            markExtensionInvalidated();
            return;
          }
          schedulePortReconnect();
        });
      }
    } catch (err) {
      const errMsg = err && err.message ? err.message : String(err);
      if (errMsg.includes("Extension context invalidated")) {
        markExtensionInvalidated();
      } else {
        schedulePortReconnect();
      }
    }
  }

  async function refreshStatus() {
    const seq = ++refreshSeq;
    const cSeq = ++cockpitSeq;
    ++statusProbesInFlight;
    let nextStatus;
    try {
      nextStatus = await sendToBackground({
        type: "status",
        allowNativeFallback: true,
      });
    } finally {
      --statusProbesInFlight;
    }
    if (seq !== refreshSeq) {
      return;
    }
    lastStatusProbeAt = Date.now();
    status = nextStatus;
    if (nextStatus && Object.prototype.hasOwnProperty.call(nextStatus, "auto_restart")) {
      autoRestartInfo = nextStatus.auto_restart || null;
    }
    if (!channelState(SITE_CHANNEL).running) {
      actionError = "";
      cockpit = null;
    } else if (expanded && cSeq === cockpitSeq) {
      const c = await sendToBackground({ type: "cockpit_state", channel: SITE_CHANNEL });
      if (cSeq !== cockpitSeq) {
        return;
      }
      if (c && c.ok) {
        cockpit = extractCockpitSnapshot(c);
      } else {
        cockpit = null;
      }
    }
    // 用户在面板内操作下拉框或输入框时跳过重绘，避免误抢焦点或打断输入
    if (isPanelFormControlFocused()) {
      return;
    }
    render();
  }

  async function runCockpitOp(payload) {
    if (cockpitBusy) {
      return false;
    }
    cockpitBusy = true;
    actionError = "";
    render();
    try {
      if (payload.op === "undo_last") {
        const preview = await sendToBackground({ type: "undo_preview", channel: SITE_CHANNEL });
        if (!preview?.ok || !preview.target_id) {
          actionError = preview?.error || "无法预览撤回目标";
          return false;
        }
        if (!window.confirm("确认撤回 " + preview.target_path + "？\n" + preview.diff_summary)) return false;
        payload.expected_target_id = preview.target_id;
      }
      const res = await sendToBackground({
        type: "cockpit_action",
        channel: SITE_CHANNEL,
        payload: payload,
      });
      const ok = !(res && res.ok === false);
      if (!ok) {
        actionError = (res && (res.detail || res.error)) || "操作失败";
      } else {
        actionError = "";
      }
      if (ok && payload && payload.op === "switch") {
        pendingSelectedProject = null;
      }
      // 优先直接消费后端动作响应内联的最新 snapshot，减少二次往返
      if (ok && res && res.snapshot && typeof res.snapshot === "object") {
        cockpit = Object.assign({}, cockpit || {}, res.snapshot, { ok: true });
      } else {
        await refreshStatus();
      }
      return ok;
    } finally {
      cockpitBusy = false;
      render();
    }
  }

  // ==================== 60/120fps 零回流拖拽（rAF + translate3d） ====================
  function clampWithCachedSize(left, top, width, height, vw, vh) {
    const maxLeft = Math.max(CLAMP_MARGIN_PX, vw - width - CLAMP_MARGIN_PX);
    const maxTop = Math.max(CLAMP_MARGIN_PX, vh - height - CLAMP_MARGIN_PX);
    return {
      left: Math.min(Math.max(left, CLAMP_MARGIN_PX), maxLeft),
      top: Math.min(Math.max(top, CLAMP_MARGIN_PX), maxTop),
    };
  }

  function applyTranslate(left, top) {
    host.style.right = "auto";
    host.style.left = "0px";
    host.style.top = "0px";
    host.style.transform = "translate3d(" + left + "px, " + top + "px, 0)";
    currentX = left;
    currentY = top;
    positioned = true;
  }

  function applyPosition(left, top) {
    const rect = host.getBoundingClientRect();
    const clamped = clampWithCachedSize(
      left,
      top,
      rect.width || dragPanelWidth,
      rect.height || dragPanelHeight,
      window.innerWidth,
      window.innerHeight
    );
    applyTranslate(clamped.left, clamped.top);
    return clamped;
  }

  function savePosition(left, top) {
    anchorPos = { left: left, top: top };
    const data = {};
    data[POS_STORAGE_KEY] = { left: left, top: top };
    try {
      chrome.storage.local.set(data);
    } catch (_err) {
      // 存储失败不影响当前拖拽体验
    }
  }

  function restorePanelState(res) {
    if (chrome.runtime?.lastError || !res) return;
    if (!projWriteUserToggled && res[PROJ_WRITE_COLLAPSE_KEY] === true) {
      projWriteCollapsed = true;
      permSec.classList.add("is-collapsed");
      permHdr.setAttribute("aria-expanded", "false");
      render();
    }
    const dismissed = res[TERMINAL_DISMISS_LOCAL_KEY];
    if (dismissed && typeof dismissed === "object") mergeDismissedFromBucket(dismissed[SITE_CHANNEL]);
    const saved = res[POS_STORAGE_KEY];
    if (saved && typeof saved.left === "number" && typeof saved.top === "number") {
      anchorPos = { left: saved.left, top: saved.top };
      applyPosition(saved.left, saved.top);
    }
  }

  const raf =
    typeof window.requestAnimationFrame === "function"
      ? window.requestAnimationFrame.bind(window)
      : (cb) => setTimeout(cb, 16);
  const cancelRaf =
    typeof window.cancelAnimationFrame === "function"
      ? window.cancelAnimationFrame.bind(window)
      : clearTimeout;

  function onHeaderPointerDown(e) {
    if (e.button !== undefined && e.button !== 0) {
      return;
    }
    dragging = true;
    dragged = false;
    dragPointerId = e.pointerId;
    // 仅在 pointerdown 读取一次几何信息并缓存，pointermove 全程零回流
    const rect = host.getBoundingClientRect();
    dragOriginLeft = rect.left;
    dragOriginTop = rect.top;
    dragPanelWidth = rect.width || 200;
    dragPanelHeight = rect.height || 40;
    dragViewportWidth = window.innerWidth;
    dragViewportHeight = window.innerHeight;
    dragStartX = e.clientX;
    dragStartY = e.clientY;
    pendingDragX = dragOriginLeft;
    pendingDragY = dragOriginTop;
    host.style.userSelect = "none";
    host.style.willChange = "transform";
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch (_err) {}
  }

  function onHeaderPointerMove(e) {
    if (!dragging || e.pointerId !== dragPointerId) {
      return;
    }
    const dx = e.clientX - dragStartX;
    const dy = e.clientY - dragStartY;
    if (!dragged && Math.hypot(dx, dy) > DRAG_THRESHOLD_PX) {
      dragged = true;
    }
    if (dragged) {
      if (typeof e.preventDefault === "function") {
        e.preventDefault();
      }
      const clamped = clampWithCachedSize(
        dragOriginLeft + dx,
        dragOriginTop + dy,
        dragPanelWidth,
        dragPanelHeight,
        dragViewportWidth,
        dragViewportHeight
      );
      pendingDragX = clamped.left;
      pendingDragY = clamped.top;
      if (!dragRafId) {
        dragRafId = raf(() => {
          dragRafId = 0;
          applyTranslate(pendingDragX, pendingDragY);
        });
      }
    }
  }

  function onHeaderPointerEnd(e) {
    if (!dragging || e.pointerId !== dragPointerId) {
      return;
    }
    dragging = false;
    if (dragRafId) {
      cancelRaf(dragRafId);
      dragRafId = 0;
      applyTranslate(pendingDragX, pendingDragY);
    }
    host.style.userSelect = "";
    host.style.willChange = "";
    if (dragged) {
      savePosition(currentX, currentY);
    }
    try {
      e.currentTarget.releasePointerCapture(e.pointerId);
    } catch (_err) {}
  }

  // ==================== 持久化 DOM 骨架构建（只执行一次） ====================
  // props 只由本文件定义；外部文本仅写入 textContent。
  function el(tag, props = {}, children = []) {
    const { style, attrs, click, ...fields } = props;
    const node = Object.assign(document.createElement(tag), fields);
    if (style) Object.assign(node.style, style);
    if (attrs) {
      for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
    }
    if (click) node.addEventListener("click", click);
    for (const child of children) node.appendChild(child);
    return node;
  }

  const hiddenStyle = { display: "none" };
  const div = (className, children, style) => el("div", { className, style }, children);
  const span = (className, textContent = "") => el("span", { className, textContent });
  const button = (className, textContent, click, title = "", style) =>
    el("button", { type: "button", className, textContent, title, style, click });
  const trusted = (action) => (e) => {
    if (e && e.isTrusted === false) return;
    return action(e);
  };
  const primary = "gw-btn gw-btn-primary";
  const secondary = "gw-btn gw-btn-secondary";
  const small = "gw-btn gw-btn-xs gw-btn-secondary";
  const smallPrimary = "gw-btn gw-btn-xs gw-btn-primary";

  function createChannelRowSkeleton() {
    const dot = span("gw-dot gw-dot-sm gw-dot-off");
    const name = span("gw-chan-name");
    const state = span("gw-chan-state");
    return { row: div("gw-row gw-chan", [dot, name, state]), dot, name, state };
  }

  const headerDot = span("gw-dot gw-dot-off");
  const headerLabel = span("gw-label", "Gateway");
  const header = el("div", { className: "gw-header", title: "点击展开/收起" }, [headerDot, headerLabel]);

  header.addEventListener("click", (e) => {
    if (dragged) {
      dragged = false;
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    expanded = !expanded;
    render();
    if (expanded) {
      refreshStatus().then(() => {
        if (pollingActive && !document.hidden) {
          scheduleNextPoll();
        }
      });
    } else if (pollingActive && !document.hidden) {
      scheduleNextPoll();
    }
  });
  header.addEventListener("pointerdown", onHeaderPointerDown);
  header.addEventListener("pointermove", onHeaderPointerMove);
  header.addEventListener("pointerup", onHeaderPointerEnd);
  header.addEventListener("pointercancel", onHeaderPointerEnd);
  panel.appendChild(header);

  const reloadBanner = button(primary, "扩展已自动更新 · 点此刷新页面",
    () => window.location.reload(), "", { ...hiddenStyle, width: "100%", marginTop: "6px" });
  panel.appendChild(reloadBanner);

  // 后端更新与扩展重载严格区分，折叠时也可见。
  const staleBackendText = span("gw-stale-banner-txt", "网关代码已更新，请重启网关服务");
  const staleRestartBtn = button(primary + " gw-btn-xs", "重启网关", trusted((e) => {
    e.stopPropagation();
    void onRestartClick();
  }));
  const staleBackendBanner = div("gw-stale-banner", [staleBackendText, staleRestartBtn], hiddenStyle);
  panel.appendChild(staleBackendBanner);

  const terminalDot = span("gw-dot gw-dot-sm gw-dot-on");
  const terminalText = span("gw-term-txt");
  function terminalCopyButton(kind, label, style, title) {
    return button(style + " gw-btn-xs gw-term-btn", label, (e) => {
      e.stopPropagation();
      void triggerTerminalCopy(kind);
    }, title);
  }
  const terminalCopySummaryBtn = terminalCopyButton("summary", "复制摘要", primary,
    "复制自包含脱敏 Markdown 摘要（新对话零工具调用直接验收）");
  const terminalCopyCmdBtn = terminalCopyButton("cmd", "工具指令", secondary,
    "复制单行 get_task_status 验收指令（禁 workspace_snapshot）");
  const terminalDiffBtn = button("gw-btn gw-btn-xs gw-term-btn gw-term-btn-diff", "Diff 审阅", trusted((e) => {
    e.stopPropagation();
    const tid = terminalTask && terminalTask.task_id ? String(terminalTask.task_id) : "";
    openSafeAdminV2(tid ? "task=" + encodeURIComponent(tid) : "tasks");
  }), "在 /admin/v2 中打开任务 Diff 审阅");
  const terminalDismissBtn = button(secondary + " gw-btn-xs gw-term-close", "×", (e) => {
    e.stopPropagation();
    if (terminalTask && terminalTask.task_id) {
      saveDismissedTerminalTaskId(String(terminalTask.task_id));
    }
    terminalTask = null;
    terminalCopyFeedback = "";
    if (terminalCopyResetTimer) {
      clearTimeout(terminalCopyResetTimer);
      terminalCopyResetTimer = null;
    }
    render();
  }, "关闭本次任务提示");
  const terminalBar = div("gw-term-bar", [
    terminalDot, terminalText, terminalCopySummaryBtn, terminalCopyCmdBtn, terminalDiffBtn, terminalDismissBtn,
  ], hiddenStyle);
  panel.appendChild(terminalBar);

  const chanRows = { a: createChannelRowSkeleton(), b: createChannelRowSkeleton() };
  const pathRow = div("gw-row gw-path");
  const errRow = div("gw-row gw-error", [], hiddenStyle);
  const startBtn = button(primary, "启动", onStartClick);
  const stopBtn = button(secondary, "停止", onStopClick);
  const restartBtn = button(secondary, "重启", onRestartClick, "重启网关以加载最新后端代码（自动检测活跃 MCP 请求）");
  const adminBtn = button(secondary, "管理页", onAdminClick, "打开 " + CHANNEL_META[SITE_CHANNEL].label + " 通道的管理页");
  const btnRow = div("gw-btn-row", [startBtn, stopBtn, restartBtn, adminBtn]);

  function adminLink(label, route, title) {
    return button("gw-btn gw-v2-link-btn", label, trusted(() => openSafeAdminV2(route)), title);
  }
  const v2HomeBtn = adminLink("/admin/v2", "", "安全打开 /admin/v2 新版控制台");
  const v2TasksBtn = adminLink("任务台", "tasks", "直达 /admin/v2#tasks");
  const v2MonitorBtn = adminLink("监控台", "monitor", "直达 /admin/v2#monitor");
  const v2LinksRow = div("gw-v2-links", [v2HomeBtn, v2TasksBtn, v2MonitorBtn]);
  const body = div("gw-body", [chanRows.a.row, chanRows.b.row, pathRow, errRow, btnRow, v2LinksRow], hiddenStyle);

  // 本地驾驶舱持久化骨架
  const cockpitTitle = div("gw-cockpit-title");
  const lagRow = div("gw-row gw-loop-lag", [], hiddenStyle);
  const tunnelRow = div("gw-row gw-loop-lag", [], hiddenStyle);
  const bootAlertRow = el("div", {
    className: "gw-row gw-error", style: { ...hiddenStyle, cursor: "pointer" }, title: "点击关闭提示",
    click() {
      bootAlertDismissed = true;
      setVisible(bootAlertRow, false, "block");
    },
  });
  const autoRestartText = el("span", { style: { fontSize: "11px", color: "#d97706" } });
  const autoRestartNowBtn = button(primary + " gw-btn-xs", "立即重启", trusted(() => {
    void sendToBackground({ type: "trigger_auto_restart_now" });
  }));
  const autoRestartCancelBtn = button(secondary + " gw-btn-xs", "取消", trusted(() => {
    autoRestartInfo = null;
    setVisible(autoRestartRow, false, "flex");
    void sendToBackground({ type: "cancel_auto_restart" });
  }));
  const autoRestartBtns = el("span", { style: { display: "inline-flex", gap: "4px" } },
    [autoRestartNowBtn, autoRestartCancelBtn]);
  const autoRestartRow = div("gw-cockpit-row", [autoRestartText, autoRestartBtns], {
    ...hiddenStyle, alignItems: "center", justifyContent: "space-between", gap: "6px",
  });

  const projSelect = el("select", { className: "gw-select" });
  projSelect.addEventListener("change", () => {
    pendingSelectedProject = projSelect.value;
  });
  const switchBtn = button(secondary + " gw-btn-xs", "切主项目", trusted(() => {
    void runCockpitOp({ op: "switch", name: projSelect.value });
  }), "切换整个通道的主项目，会影响其他对话");
  const projRow = div("gw-cockpit-row", [projSelect, switchBtn], hiddenStyle);

  // 项目提示只属于当前网页文档与对话，不改变 MCP 权限或通道主项目。
  function buildProjectHint(alias) {
    // Match the Gateway's favorite-name rules; serialize the value as one argument.
    if (typeof alias !== "string" || !alias.trim() ||
        Array.from(alias).length > 40 || /[\x00-\x1F\x7F\\/:]/.test(alias)) {
      return "";
    }
    return "本对话使用已授权的项目。调用 Gemini Gateway 的项目相关工具时，请显式传入 project=" +
      JSON.stringify(alias) + "。";
  }

  let chatProject = null;
  const chatProjectSelect = el("select", { className: "gw-select", attrs: { "aria-label": "本对话的项目提示" } });
  const chatProjectRow = div("gw-cockpit-row", [chatProjectSelect]);
  const chatProjectNote = el("div", { className: "gw-row", attrs: { role: "status" } });
  const cockpitBox = div("gw-cockpit", [
    cockpitTitle, lagRow, tunnelRow, bootAlertRow, autoRestartRow, projRow, chatProjectRow, chatProjectNote,
  ], hiddenStyle);

  function projectHintButton(text, title, action) {
    const node = button(secondary + " gw-btn-xs", text, (e) => {
      if (e.isTrusted) action();
    }, title);
    chatProjectRow.appendChild(node);
    return node;
  }
  const hintCopy = projectHintButton("复制", "复制本对话的项目提示", copyProjectHint);
  const hintClear = projectHintButton("解除", "只清除此处选择，不撤权，不改聊天记录", () => {
    chatProject = null;
    syncProjectHint();
  });

  function projectHintRoot(snap, name) {
    const root = snap?.project_paths?.[name];
    return snap?.ok && Array.isArray(snap.projects) && snap.projects.includes(name) &&
      typeof root === "string" ? root : "";
  }

  // 选项和它当时指向的目录一起更新。下拉框获焦时 SSE 可能只刷新 cockpit；
  // 路径只留在当前脚本内，绝不放进网页 DOM、提示或剪贴板。
  const chatMenuRoots = new Map();
  function syncChatMenu(reselect = false) {
    const names = Array.isArray(cockpit?.projects) ? cockpit.projects : [];
    if (!reselect && (getDeepActiveElement() === chatProjectSelect ||
        (names.length === chatMenuRoots.size &&
         names.every(n => chatMenuRoots.has(n) && chatMenuRoots.get(n) === cockpit.project_paths?.[n])))) return;
    chatMenuRoots.clear();
    while (chatProjectSelect.firstChild) chatProjectSelect.removeChild(chatProjectSelect.firstChild);
    for (const name of ["", ...names]) {
      chatProjectSelect.appendChild(el("option", {
        value: name, textContent: name || (reselect ? "项目已变更，请重选" : "选择本对话项目"),
      }));
      if (name) chatMenuRoots.set(name, cockpit.project_paths?.[name]);
    }
  }

  chatProjectSelect.addEventListener("change", (e) => {
    if (!e.isTrusted) return;
    const name = chatProjectSelect.value;
    const root = chatMenuRoots.get(name);
    const changed = name && (!root || root !== projectHintRoot(cockpit, name));
    chatProject = root && !changed ? { name, root, url: location.href } : null;
    if (changed) syncChatMenu(true);
    else if (chatProjectSelect.firstChild) setText(chatProjectSelect.firstChild, "选择本对话项目");
    syncProjectHint();
  });

  function syncProjectHint() {
    if (chatProject && (location.href !== chatProject.url ||
        projectHintRoot(cockpit, chatProject.name) !== chatProject.root)) chatProject = null;
    const choice = chatProject;
    const name = choice?.name || "";
    if (chatProjectSelect.value !== name) chatProjectSelect.value = name;
    setTitle(chatProjectSelect, name || "选择已授权项目，仅生成对话提示");
    setVisible(hintClear, choice, "inline-flex");
    setDisabled(hintCopy, !choice || choice.busy);
    setVisible(chatProjectNote, choice, "block");
    if (choice) {
      const writable = cockpit.allow_write && (name === cockpit.current_project ||
        cockpit.writable_projects?.includes(name));
      setText(chatProjectNote, (writable ? "可写" : "只读") + " · " +
        (choice.note || "复制提示后粘贴到对话"));
    }
  }

  async function copyProjectHint() {
    const choice = chatProject;
    if (!choice || choice.busy || choice.name !== chatProjectSelect.value) return;
    choice.busy = true;
    choice.note = "正在核对项目…";
    syncProjectHint();
    if (choice !== chatProject) return;
    try {
      // 面板列表可能因下拉框正获焦而延迟刷新。只读复核，不把本机路径写入提示。
      const live = await sendToBackground({ type: "cockpit_state", channel: SITE_CHANNEL });
      if (choice !== chatProject) return;
      if (document.hidden || extensionInvalidated) {
        choice.note = "操作已取消";
        return;
      }
      const snap = extractCockpitSnapshot(live);
      if (!live.ok || !snap?.ok || snap.channel !== API_CHANNEL) {
        choice.note = "无法核对项目，请重试";
        return;
      }
      if (choice.url !== location.href || choice.name !== chatProjectSelect.value ||
          projectHintRoot(snap, choice.name) !== choice.root ||
          projectHintRoot(cockpit, choice.name) !== choice.root) {
        chatProject = null;
        void refreshStatus();
        return;
      }
      const text = buildProjectHint(choice.name);
      choice.note = text && await copyTextToClipboard(text) ? "已复制项目提示" : "无法复制，请重试";
    } catch (_err) {
      choice.note = "提示未完成，请重试";
    } finally {
      choice.busy = false;
      syncProjectHint();
    }
  }

  function onProjectRouteChange() {
    if (chatProject && chatProject.url !== location.href) syncProjectHint();
  }
  window.navigation?.addEventListener?.("currententrychange", onProjectRouteChange);
  window.addEventListener("popstate", onProjectRouteChange);

  function cockpitAction(build, label = "", title = "") {
    return button(label ? secondary + " gw-btn-xs" : small, label, trusted(() => {
      if (cockpit) void runCockpitOp(build());
    }), title);
  }
  const writeBtn = cockpitAction(() => ({ op: "toggle_write", enabled: !writeBtn.isOn }));
  const execBtn = cockpitAction(() => ({ op: execBtn.isOn ? "exec_disarm" : "exec_arm" }));
  const undoBtn = cockpitAction(() => ({ op: "undo_last" }), "Undo", "撤回当前主项目最近一次写入");
  const ctrlRow = div("gw-btn-row", [writeBtn, execBtn, undoBtn]);
  cockpitBox.appendChild(ctrlRow);

  const permTitle = span("gw-proj-write-title", "项目写权限 ▾");
  const permLockTag = el("span", {
    className: "gw-proj-write-lock", textContent: "全局只读", style: hiddenStyle,
    title: "全局写总闸已关闭，需先开启「写:开」才允许写入",
  });
  const permHdr = el("div", {
    className: "gw-proj-write-hdr gw-proj-write-hdr--toggle",
    attrs: { role: "button", "aria-expanded": "true" },
  }, [permTitle, permLockTag]);
  const chipList = div("gw-proj-write-list");
  const permSec = div("gw-proj-write", [permHdr, chipList], hiddenStyle);
  cockpitBox.appendChild(permSec);
  permHdr.addEventListener("click", (e) => {
    e.stopPropagation();
    projWriteUserToggled = true;
    projWriteCollapsed = !projWriteCollapsed;
    permSec.classList.toggle("is-collapsed", projWriteCollapsed);
    permHdr.setAttribute("aria-expanded", projWriteCollapsed ? "false" : "true");
    try {
      chrome.storage?.local?.set?.({ [PROJ_WRITE_COLLAPSE_KEY]: projWriteCollapsed });
    } catch (_err) { /* 存储不可用时保留本页状态 */ }
    render();
  });
  const jobsWrap = div("gw-jobs-wrap");
  cockpitBox.appendChild(jobsWrap);

  body.appendChild(cockpitBox);

  themeToggleBtn = button(small + " gw-theme-btn", formatThemeLabel(themeMode),
    trusted(() => cycleThemeMode()), "切换亮/暗/跟随系统主题");
  const versionFooter = el("div", { className: "gw-version-footer", textContent: "EXT v" + EXT_VERSION });
  const footerRow = div("gw-footer-row", [themeToggleBtn, versionFooter]);
  body.appendChild(footerRow);
  panel.appendChild(body);

  // 列表复用缓存（仅 diff 增删改，绝不无条件清空重建）
  const projectOptionKeys = new Map();
  const chipNodeMap = new Map();
  const jobNodeMap = new Map();

  function updateChannelRow(channel) {
    const meta = CHANNEL_META[channel];
    const st = channelState(channel);
    const refs = chanRows[channel];
    const displayPort = st.single_port_v3 ? (st.port || 8787) : meta.port;

    setTitle(
      refs.row,
      meta.label + " 通道 · 127.0.0.1:" + displayPort + (st.single_port_v3 ? " (v3 单端口)" : "")
    );
    setClass(refs.dot, "gw-dot gw-dot-sm " + (st.running ? "gw-dot-on" : "gw-dot-off"));
    setText(refs.name, meta.label + " " + displayPort + (st.single_port_v3 ? " v3" : ""));
    setText(refs.state, !st.known ? "未知" : (st.running ? "运行中" : "未运行"));
  }

  function syncProjectSelect(select, projects, selected) {
    const key = projects.join("\0");
    if (key !== projectOptionKeys.get(select)) {
      projectOptionKeys.set(select, key);
      while (select.firstChild) select.removeChild(select.firstChild);
      for (const value of projects) select.appendChild(el("option", { value, textContent: value }));
    }
    if (selected != null && select.value !== selected) select.value = selected;
  }

  function syncProjectChips(projects, currentProject, writableSet, globalWriteOn) {
    const activeNames = new Set(projects);
    for (const [name, entry] of chipNodeMap.entries()) {
      if (!activeNames.has(name)) {
        if (entry.chip.parentNode === chipList) {
          chipList.removeChild(entry.chip);
        }
        chipNodeMap.delete(name);
      }
    }
    for (const pname of projects) {
      let entry = chipNodeMap.get(pname);
      if (!entry) {
        const chip = document.createElement("button");
        chip.type = "button";
        const nameSpan = document.createElement("span");
        nameSpan.className = "gw-proj-chip-name";
        nameSpan.textContent = pname;
        const stateSpan = document.createElement("span");
        stateSpan.className = "gw-proj-chip-state";
        chip.appendChild(nameSpan);
        chip.appendChild(stateSpan);
        chip.addEventListener("click", (e) => {
          if (e && e.isTrusted === false) return;
          if (!chip.disabled) void runCockpitOp(entry.request);
        });
        chipList.appendChild(chip);
        entry = { chip, nameSpan, stateSpan };
        chipNodeMap.set(pname, entry);
      }
      const isCurrent = pname === currentProject;
      const isWritable = writableSet.has(pname);
      // 节点复用且聚焦期间可能暂缓渲染，提交必须绑定上次实际展示的目录和权限。
      const root = cockpit.project_paths?.[pname];
      entry.chip.disabled = typeof root !== "string" || (!root && !isWritable);
      entry.request = { op: "toggle_project_write", name: pname, enabled: !isWritable,
        expected_enabled: isWritable, expected_root: root };
      const highlighted = isCurrent ? (isWritable || globalWriteOn) : isWritable;
      setClass(
        entry.chip,
        "gw-btn gw-btn-xs gw-proj-chip " +
          (highlighted ? "gw-btn-primary" : "gw-btn-secondary") +
          (isCurrent ? " gw-proj-chip--current" : "") +
          (!globalWriteOn ? " gw-proj-chip--muted" : "")
      );
      setText(
        entry.stateSpan,
        isCurrent
          ? (isWritable ? "主/可写" : (globalWriteOn ? "主" : "主/只读"))
          : (isWritable ? "可写" : "只读")
      );
      let tip = isCurrent
        ? pname +
          "（当前主项目，受全局写总闸控制）" +
          (isWritable
            ? "；已开启独立写权限（切走后仍可写），点击关闭"
            : "；点击可开启独立写权限（切走后仍可写）")
        : pname +
          (isWritable
            ? "：已开启独立写权限，点击切换为只读"
            : "：当前只读，点击开启独立写权限");
      if (!globalWriteOn) {
        tip += "｜当前处于全局只读总闸状态，写入均会被拦截";
      }
      setTitle(entry.chip, tip);
    }
  }

  function resolveRunningJobCategory(j) {
    const cat = String((j && j.category) || "").trim().toLowerCase();
    if (cat === "agent_task" || cat === "verify" || cat === "command") return cat;
    const kind = String((j && j.kind) || "").trim().toLowerCase();
    if (kind === "agent_task" || kind === "agent" || kind === "dispatch") return "agent_task";
    if (kind === "verify") return "verify";
    return "command";
  }

  function syncRunningJobs(jobs) {
    const rawList = Array.isArray(jobs) ? jobs : [];
    const list = rawList
      .map((j, idx) => ({ job: j, idx: idx, cat: resolveRunningJobCategory(j) }))
      .sort((a, b) => {
        const pa = a.cat === "agent_task" ? 0 : 1;
        const pb = b.cat === "agent_task" ? 0 : 1;
        if (pa !== pb) return pa - pb;
        return a.idx - b.idx;
      });
    const activeIds = new Set(list.map((it) => String(it.job.job_id)));
    for (const [jid, entry] of jobNodeMap.entries()) {
      if (!activeIds.has(jid)) {
        if (entry.row.parentNode === jobsWrap) {
          jobsWrap.removeChild(entry.row);
        }
        jobNodeMap.delete(jid);
      }
    }
    for (const item of list) {
      const j = item.job;
      const cat = item.cat;
      const jid = String(j.job_id);
      let entry = jobNodeMap.get(jid);
      if (!entry) {
        const jrow = document.createElement("div");
        jrow.className = "gw-cockpit-row";
        const jbadge = document.createElement("span");
        jbadge.className = "gw-job-badge";
        const jtxt = document.createElement("span");
        jtxt.className = "gw-job-txt";
        const kbtn = document.createElement("button");
        kbtn.type = "button";
        kbtn.className = "gw-btn gw-btn-danger gw-btn-xs";
        kbtn.textContent = "Kill";
        kbtn.addEventListener("click", (e) => {
          if (e && e.isTrusted === false) return;
          void runCockpitOp({ op: "kill_job", job_id: j.job_id });
        });
        jrow.appendChild(jbadge);
        jrow.appendChild(jtxt);
        jrow.appendChild(kbtn);
        entry = { row: jrow, badge: jbadge, txt: jtxt, btn: kbtn };
        jobNodeMap.set(jid, entry);
      }
      const badgeLabel = cat === "agent_task" ? "Agent" : (cat === "verify" ? "验收" : "命令");
      const badgeCls =
        cat === "agent_task"
          ? "gw-job-badge gw-job-badge-agent"
          : (cat === "verify" ? "gw-job-badge gw-job-badge-verify" : "gw-job-badge gw-job-badge-cmd");
      setText(entry.badge, badgeLabel);
      setClass(entry.badge, badgeCls);

      const projPrefix = j.project ? "[" + String(j.project) + "] " : "";
      const preset = j.preset ? String(j.preset).trim() : "";
      const title = j.task_title ? String(j.task_title).trim() : "";
      let detailText = "";
      if (preset && title) {
        detailText = projPrefix + preset + " · " + title;
      } else if (preset || title) {
        detailText = projPrefix + (preset || title);
      } else if (projPrefix) {
        detailText = projPrefix + String(j.command || j.job_id || "");
      } else {
        detailText = (j.kind || "cmd") + ": " + (j.command || j.job_id || "");
      }
      setText(entry.txt, detailText);
      setTitle(entry.txt, detailText);
      if (entry.row.parentNode === jobsWrap) {
        jobsWrap.removeChild(entry.row);
      }
      jobsWrap.appendChild(entry.row);
    }
  }

  function updateTerminalBar() {
    const show = Boolean(terminalTask && terminalTask.task_id);
    setVisible(terminalBar, show, "flex");
    if (!show) {
      return;
    }
    const st = String(terminalTask.state || "done").toLowerCase();
    const isOk = st === "succeeded" || st === "completed" || st === "ok" || st === "done";
    const isErr = st === "failed" || st === "error" || st === "timed_out" || st === "killed";
    const dotCls = isOk ? "gw-dot-on" : (isErr ? "gw-dot-err" : "gw-dot-warn");
    setClass(terminalDot, "gw-dot gw-dot-sm " + dotCls);

    const proj = terminalTask.project ? String(terminalTask.project) : "";
    const tid = String(terminalTask.task_id);
    const shortId = tid.length > 10 ? tid.slice(0, 10) : tid;
    const label = (proj ? proj + "·" : "") + shortId;
    setText(terminalText, label);
    setTitle(terminalText, (terminalTask.state || "") + " · " + (proj ? proj + " / " : "") + tid);

    setText(
      terminalCopySummaryBtn,
      terminalCopyFeedback === "summary_ok"
        ? "已复制"
        : (terminalCopyFeedback === "summary_err" ? "失败" : "复制摘要")
    );
    setText(
      terminalCopyCmdBtn,
      terminalCopyFeedback === "cmd_ok"
        ? "已复制"
        : (terminalCopyFeedback === "cmd_err" ? "失败" : "工具指令")
    );
  }

  const STATUS_ERROR_LABELS = {
    AUTH_REQUIRED: "鉴权失败",
    EXT_ID_NOT_REGISTERED: "扩展未注册",
    NATIVE_UNAVAILABLE: "Native 未就绪",
    CREDENTIALS_MISSING: "口令缺失",
    GATEWAY_OFFLINE: "网关离线",
  };

  function showDetail(node, value) {
    setVisible(node, Boolean(value), "block");
    if (!value) return;
    setText(node, value);
    setTitle(node, value);
  }

  function updateAutoRestart(ar) {
    setVisible(autoRestartRow, Boolean(ar), "flex");
    if (!ar) return;
    let message;
    switch (ar.status) {
      case "waiting_idle": message = "后端已更新 · 等待空闲后自动重启"; break;
      case "countdown": message = "后端已更新 · " + (Number(ar.remaining_s) || 0) + "s 后自动重启"; break;
      case "restarting": message = "后端已更新 · 正在自动重启网关..."; break;
      case "failed": message = "自动重启失败: " + (ar.error || "未知错误"); break;
      default: return;
    }
    setText(autoRestartText, message);
    if (ar.status !== "restarting") setText(autoRestartNowBtn, ar.status === "failed" ? "重试" : "立即重启");
    setVisible(autoRestartBtns, ar.status !== "restarting", "inline-flex");
  }

  function updateProjects() {
    const projects = Array.isArray(cockpit.projects) ? cockpit.projects : [];
    const hasProjects = projects.length > 0;
    setVisible(projRow, hasProjects, "flex");
    setVisible(chatProjectRow, hasProjects && cockpit.project_paths, "flex");
    if (hasProjects) {
      if (pendingSelectedProject && !projects.includes(pendingSelectedProject)) pendingSelectedProject = null;
      syncProjectSelect(projSelect, projects, pendingSelectedProject || cockpit.current_project);
    }
    syncChatMenu();
    syncProjectHint();
    for (const [btn, name, on] of [[writeBtn, "写", cockpit.allow_write], [execBtn, "Exec", cockpit.exec_armed]]) {
      btn.isOn = Boolean(on);
      setClass(btn, on ? smallPrimary : small);
      setText(btn, name + (on ? ":开" : ":关"));
    }
    setVisible(permSec, hasProjects, "block");
    if (hasProjects) {
      permSec.classList.toggle("is-collapsed", projWriteCollapsed);
      permHdr.setAttribute("aria-expanded", projWriteCollapsed ? "false" : "true");
      setText(permTitle, "项目写权限 (" + projects.length + ") " + (projWriteCollapsed ? "▸" : "▾"));
      const writable = new Set(Array.isArray(cockpit.writable_projects) ? cockpit.writable_projects : []);
      setVisible(permLockTag, !cockpit.allow_write, "inline");
      syncProjectChips(projects, cockpit.current_project, writable, Boolean(cockpit.allow_write));
    }
    syncRunningJobs(cockpit.running_jobs);
  }

  function render() {
    const st = channelState(SITE_CHANNEL);
    const pubH = status?.public_health;
    const rt = cockpit?.runtime;
    const funnelDown = rt?.funnel_ok === false;
    const funnelConfirmedOk = rt?.funnel_ok === true;
    const probeFailed = pubH?.reachable === false;
    // 宿主探测已确认 Funnel 正常时，不把浏览器侧探针失败（常见于系统代理/回环路由）误判为 Funnel 断开
    const tunnelBad = funnelDown || (!funnelConfirmedOk && probeFailed);
    const dotCls = !st.running ? "gw-dot-off" : (tunnelBad ? "gw-dot-warn" : "gw-dot-on");
    setClass(headerDot, "gw-dot " + dotCls);
    const gwVer = cockpit && cockpit.gateway_version ? "v" + String(cockpit.gateway_version) : "?";
    const gwSha = cockpit && cockpit.git_sha ? " (" + String(cockpit.git_sha) + ")" : "";
    const verSummary = "GW " + gwVer + gwSha + " · EXT v" + EXT_VERSION;
    setText(versionFooter, verSummary);
    setTitle(header, "点击展开/收起面板 · " + verSummary);
    setVisible(reloadBanner, extensionInvalidated, "inline-flex");
    const ar = autoRestartInfo;
    const activeRestart = ar && typeof ar === "object" && ar.status && !["idle", "cancelled"].includes(ar.status) ? ar : null;
    const showCockpit = Boolean(cockpit?.ok && st.running);
    const backendStale = showCockpit && (cockpit.code_stale || cockpit.restart_pending);
    const busy = restarting || starting || stopping;
    const showStaleBanner = !extensionInvalidated && Boolean(backendStale) && !(expanded && activeRestart);
    setVisible(staleBackendBanner, showStaleBanner, "flex");
    if (showStaleBanner) {
      setText(staleRestartBtn, restarting ? "重启中…" : "重启网关");
      setDisabled(staleRestartBtn, busy);
    }
    updateTerminalBar();
    setVisible(body, expanded, "block");
    if (!expanded) {
      if (positioned && !dragging) applyPosition(anchorPos ? anchorPos.left : currentX, anchorPos ? anchorPos.top : currentY);
      return;
    }

    updateChannelRow("a");
    updateChannelRow("b");
    const root = cockpit?.project_root || status?.[SITE_CHANNEL]?.project_root || "项目路径未知";
    setText(pathRow, root);
    setTitle(pathRow, root);
    let error = "";
    if (actionError) {
      error = String(actionError);
    } else if (status?.error || status?.detail || status?.last_error) {
      const key = typeof status.error_code === "string" ? status.error_code : "";
      const label = STATUS_ERROR_LABELS[key] || "状态异常";
      error = String(status.detail || status.last_error || status.error);
      if (!error.startsWith("【" + label + "】") && !error.startsWith("[" + label + "]")) error = "【" + label + "】" + error;
    }
    showDetail(errRow, error);

    const anyRun = anyRunning();
    setText(startBtn, starting ? "启动中…" : "启动");
    setDisabled(startBtn, busy || anyRun);
    setText(stopBtn, stopping ? "停止中…" : "停止");
    setDisabled(stopBtn, busy || !anyRun);
    setText(restartBtn, restarting ? "重启中…" : "重启");
    setDisabled(restartBtn, busy || !anyRun);
    setDisabled(adminBtn, starting || restarting);
    setVisible(cockpitBox, showCockpit, "block");
    if (showCockpit) {
      setText(cockpitTitle, "本地驾驶舱 (" + CHANNEL_META[SITE_CHANNEL].label + (cockpit.single_port_v3 ? " · v3" : "") + ")");
      showDetail(lagRow, formatLoopLagSummary(cockpit.loop_lag));
      let tunnelText = "";
      if (funnelDown) {
        tunnelText = "公网隧道异常（Funnel 已断开）";
      } else if (funnelConfirmedOk && probeFailed) {
        tunnelText = "公网隧道: Funnel 活跃（本机探针未通，可能受系统代理影响）";
      } else if (tunnelBad) {
        tunnelText = "公网隧道探针不可达（" + (pubH && pubH.error ? pubH.error : "network_error") + "）";
      } else if (pubH && pubH.reachable && typeof pubH.rtt_ms === "number") {
        tunnelText = "公网隧道: 正常 " + pubH.rtt_ms + "ms";
      } else if (funnelConfirmedOk) {
        tunnelText = "公网隧道: Funnel 活跃";
      }
      showDetail(tunnelRow, tunnelText);
      if (tunnelText) tunnelRow.style.color = tunnelBad ? "#d97706" : "";
      const orphanedN = (rt && Number(rt.orphaned_on_boot_count)) || 0;
      const restarted = Boolean(status && status.restarted_at);
      const showBootAlert = !bootAlertDismissed && (restarted || orphanedN > 0);
      setVisible(bootAlertRow, showBootAlert, "block");
      if (showBootAlert) {
        const parts = [];
        if (restarted) parts.push("网关刚刚重启");
        if (orphanedN > 0) parts.push(orphanedN + " 个作业 orphaned");
        setText(bootAlertRow, parts.join(" · ") + "（点击关闭）");
      }
      updateAutoRestart(activeRestart);
      updateProjects();
    }
    if (positioned && !dragging) applyPosition(currentX, currentY);
  }

  // 启停优先消费原生状态快照；无快照则补查状态并保留操作失败原因。
  async function gatewayTransition(type) {
    const reply = await sendToBackground({ type });
    if (reply?.ok === false && (reply.detail || reply.last_error)) {
      return { ...reply, error: reply.detail || reply.last_error };
    }
    if (reply?.a && reply.b) return reply;
    const fresh = await sendToBackground({ type: "status" });
    return reply?.ok === false && reply.error ? Object.assign({}, fresh, { error: reply.error }) : fresh;
  }

  async function onStartClick(e) {
    if (e?.isTrusted === false || starting) return;
    actionError = "";
    starting = true;
    render();
    try {
      status = await gatewayTransition("start");
      if (expanded && channelState(SITE_CHANNEL).running) {
        const c = await sendToBackground({ type: "cockpit_state", channel: SITE_CHANNEL });
        if (c?.ok) cockpit = extractCockpitSnapshot(c);
      }
    } finally {
      starting = false;
      render();
    }
  }

  async function onStopClick(e) {
    if (e?.isTrusted === false || stopping || starting || restarting) return;
    actionError = "";
    stopping = true;
    render();
    try {
      status = await gatewayTransition("stop");
      if (!channelState(SITE_CHANNEL).running) cockpit = null;
    } finally {
      stopping = false;
      render();
    }
  }

  async function onRestartClick(e) {
    if (e && e.isTrusted === false) return;
    if (restarting || starting || stopping) {
      return;
    }
    actionError = "";
    restarting = true;
    render();
    try {
      let resp = await sendToBackground({ type: "restart", force: false });
      if (resp && resp.busy) {
        const confirmed = window.confirm(
          "当前有活跃 MCP 请求（可能正在执行工具调用），强行重启会导致请求中断。\n\n是否仍要强制重启网关？"
        );
        if (confirmed) {
          resp = await sendToBackground({ type: "restart", force: true });
        } else {
          status = await sendToBackground({ type: "status" });
          return;
        }
      }
      if (resp && resp.a && resp.b) {
        status = resp;
      } else {
        status = await sendToBackground({ type: "status" });
      }
      if (resp && resp.ok === false && resp.error) {
        status = Object.assign({}, status, { error: resp.error });
      } else if (expanded) {
        await refreshStatus();
      }
    } finally {
      restarting = false;
      render();
    }
  }

  async function onAdminClick(e) {
    if (e && e.isTrusted === false) return;
    if (starting) {
      return;
    }
    actionError = "";
    starting = true;
    render();
    try {
      const r = await sendToBackground({ type: "login", channel: SITE_CHANNEL });
      status = await sendToBackground({
        type: "status",
        allowNativeFallback: true,
      });

      if (r && r.ok) {
        if (!r.opened_by_bg && r.admin_url) {
          window.open(r.admin_url, "_blank");
        }
      } else {
        const errMsg = r?.detail || r?.last_error || r?.error || "打开管理页失败";
        status = Object.assign({}, status, {
          error: errMsg,
          error_code: (r && r.error_code) || (status && status.error_code) || null,
        });
      }
    } finally {
      starting = false;
      render();
    }
  }

  function stopPollTimer() {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function scheduleNextPoll() {
    stopPollTimer();
    if (extensionInvalidated || !pollingActive || document.hidden) {
      return;
    }
    pollTimer = setTimeout(async () => {
      pollTimer = null;
      if (extensionInvalidated || !pollingActive || document.hidden) {
        return;
      }
      await refreshStatus();
      scheduleNextPoll();
    }, currentPollIntervalMs());
  }

  function startPolling() {
    if (extensionInvalidated) {
      return;
    }
    pollingActive = true;
    scheduleNextPoll();
  }

  function stopPolling() {
    pollingActive = false;
    stopPollTimer();
  }

  function onVisibilityChange() {
    if (extensionInvalidated) {
      return;
    }
    if (document.hidden) {
      stopPolling();
    } else {
      connectPanelPort();
      refreshStatus().then(() => {
        if (!extensionInvalidated && !document.hidden) {
          startPolling();
        }
      });
    }
  }
  document.addEventListener("visibilitychange", onVisibilityChange);

  function onWindowResize() {
    if (!positioned) {
      return;
    }
    applyPosition(currentX, currentY);
  }
  window.addEventListener("resize", onWindowResize);

  function onStorageChanged(changes, areaName) {
    if (areaName && areaName !== "local") return;
    const nextTheme = changes?.[THEME_STORAGE_KEY]?.newValue;
    if (VALID_THEME_MODES.includes(nextTheme)) applyThemeToHost(nextTheme);
    const dismissed = changes?.[TERMINAL_DISMISS_LOCAL_KEY]?.newValue;
    if (dismissed && typeof dismissed === "object") mergeDismissedFromBucket(dismissed[SITE_CHANNEL]);
  }

  if (typeof chrome !== "undefined") chrome.storage?.onChanged?.addListener?.(onStorageChanged);

  const themeMql =
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-color-scheme: dark)")
      : null;

  function onThemeMediaChange() {
    if (themeMode === "system") {
      applyThemeToHost("system");
    }
  }

  if (themeMql && typeof themeMql.addEventListener === "function") {
    themeMql.addEventListener("change", onThemeMediaChange);
  }

  let bfcacheSuspended = false;

  function onPageHide(ev) {
    chatProject = null;
    syncProjectHint();
    if (ev && ev.persisted) {
      bfcacheSuspended = true;
      stopPolling();
      disconnectPanelPort();
      return;
    }
    teardown();
  }

  function onPageShow(ev) {
    if (!bfcacheSuspended && !(ev && ev.persisted)) {
      return;
    }
    bfcacheSuspended = false;
    if (extensionInvalidated) {
      return;
    }
    connectPanelPort();
    refreshStatus().then(() => {
      if (!extensionInvalidated && !document.hidden) {
        startPolling();
      }
    });
  }

  function teardown() {
    chatProject = null;
    window.navigation?.removeEventListener?.("currententrychange", onProjectRouteChange);
    window.removeEventListener("popstate", onProjectRouteChange);
    bfcacheSuspended = false;
    stopPolling();
    disconnectPanelPort();
    if (terminalCopyResetTimer) {
      clearTimeout(terminalCopyResetTimer);
      terminalCopyResetTimer = null;
    }
    if (dragRafId) {
      cancelRaf(dragRafId);
      dragRafId = 0;
    }
    try {
      if (
        typeof chrome !== "undefined" &&
        chrome.storage &&
        chrome.storage.onChanged &&
        typeof chrome.storage.onChanged.removeListener === "function"
      ) {
        chrome.storage.onChanged.removeListener(onStorageChanged);
      }
    } catch (_err) {
      // ignore
    }
    document.removeEventListener("visibilitychange", onVisibilityChange);
    window.removeEventListener("resize", onWindowResize);
    window.removeEventListener("pagehide", onPageHide);
    window.removeEventListener("pageshow", onPageShow);
    if (themeMql && typeof themeMql.removeEventListener === "function") {
      themeMql.removeEventListener("change", onThemeMediaChange);
    }
    if (host && host.parentNode) {
      host.parentNode.removeChild(host);
    }
    if (window.__gwPanelTeardown === teardown) {
      delete window.__gwPanelTeardown;
    }
  }
  window.__gwPanelTeardown = teardown;
  window.addEventListener("pagehide", onPageHide);
  window.addEventListener("pageshow", onPageShow);

  render();
  try {
    const local = chrome.storage?.local;
    if (typeof local?.get === "function") {
      // 优先恢复主题，不等待其余面板状态及位置计算。
      local.get(THEME_STORAGE_KEY, (res) => {
        if (chrome.runtime?.lastError) return;
        const savedTheme = res?.[THEME_STORAGE_KEY];
        if (VALID_THEME_MODES.includes(savedTheme)) applyThemeToHost(savedTheme);
      });
      local.get([PROJ_WRITE_COLLAPSE_KEY, TERMINAL_DISMISS_LOCAL_KEY, POS_STORAGE_KEY], restorePanelState);
    }
  } catch (_err) { /* 保持默认布局和主题 */ }
  connectPanelPort();
  refreshStatus().then(() => {
    if (extensionInvalidated) {
      return;
    }
    if (!document.hidden) {
      startPolling();
    }
  });
})();
