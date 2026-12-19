// Monitor 全局日志工作台：250ms SSE 合批、多维筛选防乱序 (seq + AbortController)、加载更多与一键复制
import { el, div, button, setChildren } from "../../core/dom.js";
import { createRequestSlot } from "../../core/http.js";
import { copyText } from "../../core/format.js";

const DEFAULT_LIMIT = 100;
const DEFAULT_BATCH_MS = 250;
const MAX_LOG_ENTRIES = 1000;

const LEVEL_RANK = {
  DEBUG: 10,
  INFO: 20,
  WARNING: 30,
  WARN: 30,
  ERROR: 40,
  CRITICAL: 50,
};

// 将日志标量字段安全转为字符串，防止 null 或畸形对象渲染成 "[object Object]"
function safeText(value) {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return "";
}

function normalizeEntry(raw) {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const level = (safeText(raw.level) || "INFO").toUpperCase();
    const logger = safeText(raw.logger) || safeText(raw.module);
    const event = safeText(raw.event);
    const msg = safeText(raw.msg) || event;
    const ts = safeText(raw.ts);
    return { ts, level, logger, event, msg };
  }
  const text = safeText(raw);
  const m = text.match(/^(DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL)\b\s*(.*)$/i);
  if (m) {
    return { ts: "", level: m[1].toUpperCase(), logger: "", event: "", msg: m[2] || text };
  }
  return { ts: "", level: "INFO", logger: "", event: "", msg: text };
}

function formatEntryText(entry) {
  const parts = [];
  if (entry.ts) parts.push(entry.ts);
  if (entry.level) parts.push(`[${entry.level}]`);
  if (entry.logger) parts.push(entry.logger);
  if (entry.msg) parts.push(entry.msg);
  else if (entry.event) parts.push(entry.event);
  return parts.join(" ");
}

function getLevelPillClass(level) {
  const lvl = String(level || "INFO").toUpperCase();
  if (lvl === "ERROR" || lvl === "CRITICAL") return "gw-pill gw-pill--danger";
  if (lvl === "WARNING" || lvl === "WARN") return "gw-pill gw-pill--warn";
  if (lvl === "INFO") return "gw-pill gw-pill--info";
  return "gw-pill";
}

export function createGlobalLogsPanel(ctx = {}) {
  const { store, toast, freezeManager } = ctx;
  const batchIntervalMs =
    typeof ctx.batchIntervalMs === "number" && ctx.batchIntervalMs > 0 ? ctx.batchIntervalMs : DEFAULT_BATCH_MS;

  let channel = ctx.channel || "gemini";
  let level = "";
  let moduleFilter = "";
  let q = "";
  let hasMore = false;
  let entries = [];

  const reads = createRequestSlot();
  let batchTimer = null;
  let pendingSseLines = [];
  let unsubStore = null;
  let destroyed = false;

  let hostEl = null;
  let rootEl = null;
  let levelSelectEl = null;
  let moduleInputEl = null;
  let qInputEl = null;
  let countBadgeEl = null;
  let logListEl = null;
  let emptyNodeEl = null;
  let loadMoreBtn = null;

  function clearBatchTimer() {
    if (batchTimer !== null) {
      clearTimeout(batchTimer);
      batchTimer = null;
    }
  }

  function matchesActiveFilters(entry) {
    if (level) {
      const minRank = LEVEL_RANK[level.toUpperCase()] || 0;
      const entryRank = LEVEL_RANK[String(entry.level || "INFO").toUpperCase()] || 20;
      if (entryRank < minRank) return false;
    }
    if (moduleFilter) {
      const needle = moduleFilter.toLowerCase();
      if (!String(entry.logger || "").toLowerCase().includes(needle)) return false;
    }
    if (q) {
      const needle = q.toLowerCase();
      const hay = `${entry.msg} ${entry.event} ${entry.logger}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  }

  function buildEntryNode(entry) {
    return el(
      "div",
      { className: "gw-mon-log-row", "data-testid": "log-entry-row" },
      entry.ts ? el("span", { className: "gw-mon-log-ts mono" }, entry.ts) : null,
      el("span", { className: getLevelPillClass(entry.level) }, entry.level || "INFO"),
      entry.logger ? el("span", { className: "gw-mon-log-mod mono" }, entry.logger) : null,
      el("span", { className: "gw-mon-log-msg mono" }, entry.msg || entry.event || "")
    );
  }

  function syncMeta() {
    if (entries.length >= MAX_LOG_ENTRIES) hasMore = false;
    if (countBadgeEl) {
      countBadgeEl.textContent = `${entries.length} 条`;
    }
    if (loadMoreBtn) {
      loadMoreBtn.hidden = !hasMore;
      loadMoreBtn.disabled = !hasMore;
    }
  }

  function renderLogList() {
    if (!logListEl) return;
    if (entries.length === 0) {
      emptyNodeEl = el("div", { className: "gw-mon-empty", "data-testid": "logs-empty" }, "暂无匹配的日志记录");
      setChildren(logListEl, emptyNodeEl);
    } else {
      emptyNodeEl = null;
      setChildren(
        logListEl,
        entries.map((item) => buildEntryNode(item))
      );
    }
    syncMeta();
  }

  function appendSseLines(rawLines) {
    if (destroyed || !Array.isArray(rawLines) || rawLines.length === 0) return;
    const normalized = rawLines.map(normalizeEntry).filter(matchesActiveFilters);
    if (normalized.length === 0) return;

    if (emptyNodeEl && logListEl && emptyNodeEl.parentNode === logListEl) {
      logListEl.removeChild(emptyNodeEl);
      emptyNodeEl = null;
    }

    for (const item of normalized) {
      entries.push(item);
      if (logListEl) {
        logListEl.appendChild(buildEntryNode(item));
      }
    }

    if (entries.length > MAX_LOG_ENTRIES) {
      const overflow = entries.length - MAX_LOG_ENTRIES;
      entries.splice(0, overflow);
      if (logListEl) {
        for (let i = 0; i < overflow && logListEl.firstChild; i += 1) {
          logListEl.removeChild(logListEl.firstChild);
        }
      }
    }
    syncMeta();
  }

  function flushSseBatch() {
    batchTimer = null;
    const batch = pendingSseLines.splice(0, pendingSseLines.length);
    if (destroyed || batch.length === 0) return;
    const apply = () => {
      appendSseLines(batch);
    };
    if (freezeManager && typeof freezeManager.enqueue === "function") {
      freezeManager.enqueue(apply);
    } else {
      apply();
    }
  }

  async function fetchLogs(append = false) {
    if (destroyed || (append && !hasMore)) return;
    const params = new URLSearchParams();
    params.set("channel", channel);
    params.set("limit", String(DEFAULT_LIMIT));
    if (level) params.set("level", level);
    if (moduleFilter) params.set("module", moduleFilter);
    if (q) params.set("q", q);
    if (append) params.set("offset", String(entries.length));

    const url = `/admin/api/logs?${params.toString()}`;

    return reads.read(url, (res) => {
      const list = Array.isArray(res?.entries) ? res.entries.map(normalizeEntry) : [];
      entries = (append ? [...entries, ...list] : list).slice(0, MAX_LOG_ENTRIES);
      hasMore = list.length > 0 && Boolean(res?.has_more);
      renderLogList();
    }, (err) => toast?.error(err?.message || "加载全局日志失败"));
  }

  async function copyLogs() {
    const text = entries.map(formatEntryText).join("\n");
    const res = await copyText(text);
    if (toast) {
      if (res.ok) toast.success("已复制全局日志");
      else toast.error(res.error || "复制日志失败");
    }
    return res;
  }

  function mount(container) {
    hostEl = container;

    countBadgeEl = el("span", { className: "gw-badge mono", "data-testid": "logs-count-badge" }, "0 条");

    levelSelectEl = el(
      "select",
      {
        className: "gw-select gw-mon-logs-select",
        "data-testid": "logs-level-select",
        "aria-label": "日志级别",
        onChange: () => {
          level = String(levelSelectEl.value || "");
          fetchLogs(false);
        },
      },
      el("option", { value: "" }, "全部级别"),
      el("option", { value: "DEBUG" }, "DEBUG"),
      el("option", { value: "INFO" }, "INFO"),
      el("option", { value: "WARNING" }, "WARNING"),
      el("option", { value: "ERROR" }, "ERROR"),
      el("option", { value: "CRITICAL" }, "CRITICAL")
    );

    moduleInputEl = el("input", {
      type: "text",
      className: "gw-input gw-mon-logs-input",
      "data-testid": "logs-module-input",
      placeholder: "模块 (module)...",
      "aria-label": "模块筛选",
      onInput: () => {
        moduleFilter = String(moduleInputEl.value || "").trim();
        fetchLogs(false);
      },
    });

    qInputEl = el("input", {
      type: "search",
      className: "gw-input gw-mon-logs-search",
      "data-testid": "logs-search-input",
      placeholder: "日志关键词 / 事件 / 模块",
      "aria-label": "搜索日志关键词、事件或模块",
      onInput: () => {
        q = String(qInputEl.value || "").trim();
        fetchLogs(false);
      },
    });

    const refreshBtn = button("logs-refresh-btn", "查询", () => fetchLogs(false));

    const copyBtn = button("logs-copy-btn", "一键复制", copyLogs);

    loadMoreBtn = button("logs-load-more", "加载更多", () => fetchLogs(true), { hidden: true });

    logListEl = el("div", { className: "gw-mon-logs-list", "data-testid": "logs-list" });

    rootEl = el(
      "section",
      { className: "gw-card gw-mon-logs-card", "data-testid": "global-logs-panel" },
      div("gw-card__header gw-mon-logs-header",
        div("gw-mon-logs-title-group", el("h2", { className: "gw-card__title" }, "全局日志"), countBadgeEl),
        div("gw-mon-logs-toolbar", levelSelectEl, moduleInputEl, qInputEl, refreshBtn, copyBtn)
      ),
      logListEl,
      div("gw-mon-footer", loadMoreBtn)
    );

    setChildren(hostEl, rootEl);
    renderLogList();

    if (store && typeof store.subscribe === "function") {
      unsubStore = store.subscribe("global_logs", (envelope) => {
        if (destroyed || !envelope) return;
        if (envelope.op === "reset") {
          pendingSseLines.length = 0;
          clearBatchTimer();
          const applyReset = () => {
            if (destroyed) return;
            entries = [];
            renderLogList();
          };
          if (freezeManager && typeof freezeManager.enqueue === "function") {
            freezeManager.enqueue(applyReset);
          } else {
            applyReset();
          }
          return;
        }
        const lines = envelope.data && Array.isArray(envelope.data.lines) ? envelope.data.lines : [];
        if (lines.length === 0) return;
        pendingSseLines.push(...lines);
        if (batchTimer === null) {
          batchTimer = setTimeout(flushSseBatch, batchIntervalMs);
        }
      });
    }

    fetchLogs(false);
  }

  function setChannel(nextChannel) {
    const ch = nextChannel || "gemini";
    if (ch === channel) return;
    channel = ch;
    fetchLogs(false);
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    clearBatchTimer();
    reads.cancel();
    pendingSseLines.length = 0;
    if (unsubStore) {
      unsubStore();
      unsubStore = null;
    }
    if (hostEl) {
      setChildren(hostEl, null);
    }
    hostEl = null;
    rootEl = null;
    levelSelectEl = null;
    moduleInputEl = null;
    qInputEl = null;
    countBadgeEl = null;
    logListEl = null;
    emptyNodeEl = null;
    loadMoreBtn = null;
  }

  return {
    mount,
    fetchLogs,
    copyLogs,
    setChannel,
    destroy,
    getState: () => ({ channel, level, module: moduleFilter, q, hasMore, count: entries.length }),
  };
}
