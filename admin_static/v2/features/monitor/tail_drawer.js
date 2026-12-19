// Monitor 实时 Tail 输出抽屉：增量 offset 拉取、自动滚动联动 freezeManager 与 EOF 停止轮询
import { el, div, button, clear, setChildren } from "../../core/dom.js";
import { createRequestSlot } from "../../core/http.js";
import { fmtBytes, copyText } from "../../core/format.js";

const DEFAULT_MAX_BYTES = 32768;
const DEFAULT_POLL_MS = 1000;
const MAX_RETRY_BACKOFF_FACTOR = 8;
const MAX_BUFFER_LINES = 5000;

export function createTailDrawer(ctx = {}) {
  const { toast, freezeManager } = ctx;
  const pollIntervalMs = typeof ctx.pollIntervalMs === "number" && ctx.pollIntervalMs > 0 ? ctx.pollIntervalMs : DEFAULT_POLL_MS;

  let defaultChannel = ctx.channel || "gemini";
  let isOpen = false;
  let jobId = null;
  let jobChannel = defaultChannel;
  let jobState = "unknown";
  let offset = 0;
  let totalBytes = 0;
  let eof = false;
  let autoScroll = true;
  let lines = [];

  let pollTimer = null;
  let consecutiveErrors = 0;
  const reads = createRequestSlot();
  let destroyed = false;

  let hostEl = null;
  let rootEl = null;
  let titleEl = null;
  let stateBadgeEl = null;
  let offsetInfoEl = null;
  let scrollToggleBtn = null;
  let viewportEl = null;

  function clearTimer() {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function syncHeader() {
    const stateTextMap = {
      running: "运行中",
      completed: "已完成",
      succeeded: "已完成",
      failed: "执行失败",
      timeout: "执行超时",
      timed_out: "执行超时",
      killed: "已终止",
      cancelled: "已取消",
      idle: "空闲",
      unknown: "未知",
    };
    const stateLabel = stateTextMap[String(jobState || "").toLowerCase()] || jobState;
    if (titleEl) {
      titleEl.textContent = jobId ? `实时输出: ${jobId}` : "实时输出";
    }
    if (stateBadgeEl) {
      if (eof) {
        stateBadgeEl.className = "gw-pill";
        stateBadgeEl.textContent = `${stateLabel} (已结束)`;
      } else if (jobState === "running") {
        stateBadgeEl.className = "gw-pill gw-pill--ok";
        stateBadgeEl.textContent = "运行中";
      } else {
        stateBadgeEl.className = "gw-pill";
        stateBadgeEl.textContent = stateLabel;
      }
    }
    if (offsetInfoEl) {
      offsetInfoEl.textContent = `${fmtBytes(offset)} / ${fmtBytes(totalBytes)}`;
    }
    if (scrollToggleBtn) {
      scrollToggleBtn.textContent = autoScroll ? "暂停自动滚动" : "继续自动滚动";
      scrollToggleBtn.setAttribute("aria-pressed", autoScroll ? "false" : "true");
    }
  }

  function appendLines(newLines) {
    if (!Array.isArray(newLines) || newLines.length === 0) return;
    for (const raw of newLines) {
      const text = String(raw ?? "");
      lines.push(text);
      if (viewportEl) {
        viewportEl.appendChild(div("gw-mon-tail-line", text));
      }
    }
    if (lines.length > MAX_BUFFER_LINES) {
      const overflow = lines.length - MAX_BUFFER_LINES;
      lines.splice(0, overflow);
      if (viewportEl) {
        for (let i = 0; i < overflow && viewportEl.firstChild; i += 1) {
          viewportEl.removeChild(viewportEl.firstChild);
        }
      }
    }
    const frozen = Boolean(freezeManager && typeof freezeManager.isFrozen === "function" && freezeManager.isFrozen().frozen);
    if (autoScroll && !frozen && viewportEl) {
      viewportEl.scrollTop = viewportEl.scrollHeight;
    }
  }

  async function pollOnce() {
    clearTimer();
    if (destroyed || !isOpen || !jobId || eof) {
      return;
    }

    const url =
      `/admin/api/monitor/processes/${encodeURIComponent(jobId)}/tail` +
      `?offset=${offset}&max_bytes=${DEFAULT_MAX_BYTES}&channel=${encodeURIComponent(jobChannel)}`;

    const reqJobId = jobId;
    return reads.read(url, (res) => {
      if (destroyed || !isOpen || jobId !== reqJobId) return;
      consecutiveErrors = 0;
      if (Number.isFinite(res.next_offset)) offset = res.next_offset;
      if (Number.isFinite(res.total_bytes)) totalBytes = res.total_bytes;
      if (res.state) jobState = String(res.state);
      eof = Boolean(res.eof);
      if (Array.isArray(res.lines) && res.lines.length) appendLines(res.lines);
      syncHeader();
      if (!eof && isOpen && !destroyed) pollTimer = setTimeout(pollOnce, pollIntervalMs);
    }, (err) => {
      if (destroyed || !isOpen || eof || jobId !== reqJobId) return;
      consecutiveErrors += 1;
      // 仅在连续失败的首轮提示，避免瞬时抖动期间重复弹窗
      if (consecutiveErrors === 1) {
        toast?.error(err?.message || `读取实时输出失败: ${reqJobId}`);
      }
      // 保留 offset 并按有界指数退避继续轮询；401 登录失效则停止重试
      if (err?.status !== 401) {
        const delayMs = pollIntervalMs * Math.min(2 ** consecutiveErrors, MAX_RETRY_BACKOFF_FACTOR);
        pollTimer = setTimeout(pollOnce, delayMs);
      }
    });
  }

  function open(procOrJobId, opts = {}) {
    if (destroyed) return;
    clearTimer();
    reads.cancel();

    const proc = typeof procOrJobId === "object" && procOrJobId !== null ? procOrJobId : { job_id: String(procOrJobId || "") };
    jobId = String(proc.job_id || "").trim();
    if (!jobId) return;

    jobChannel = String(opts.channel || proc.channel || defaultChannel || "gemini");
    jobState = String(proc.state || "running");
    offset = 0;
    totalBytes = 0;
    eof = false;
    consecutiveErrors = 0;
    lines = [];
    isOpen = true;

    if (viewportEl) {
      clear(viewportEl);
    }
    if (rootEl) {
      rootEl.hidden = false;
    }
    syncHeader();
    pollOnce();
  }

  function close() {
    isOpen = false;
    consecutiveErrors = 0;
    clearTimer();
    reads.cancel();
    if (freezeManager && typeof freezeManager.unlock === "function") {
      freezeManager.unlock("tail_scroll");
    }
    autoScroll = true;
    if (rootEl) {
      rootEl.hidden = true;
    }
    syncHeader();
  }

  function toggleAutoScroll() {
    autoScroll = !autoScroll;
    if (freezeManager) {
      if (!autoScroll && typeof freezeManager.lock === "function") {
        freezeManager.lock("tail_scroll");
      } else if (autoScroll && typeof freezeManager.unlock === "function") {
        freezeManager.unlock("tail_scroll");
      }
    }
    if (autoScroll && viewportEl) {
      viewportEl.scrollTop = viewportEl.scrollHeight;
    }
    syncHeader();
  }

  function clearViewport() {
    lines = [];
    if (viewportEl) {
      clear(viewportEl);
    }
  }

  async function copyOutput() {
    const res = await copyText(lines.join("\n"));
    if (toast) {
      if (res.ok) toast.success("已复制输出内容");
      else toast.error(res.error || "复制失败");
    }
    return res;
  }

  function mount(container) {
    hostEl = container;
    titleEl = el("h3", { className: "gw-card__title", "data-testid": "tail-title" }, "实时输出");
    stateBadgeEl = el("span", { className: "gw-pill", "data-testid": "tail-state-badge" }, "空闲");
    offsetInfoEl = el("span", { className: "gw-badge mono", "data-testid": "tail-offset-info" }, "0 B / 0 B");

    scrollToggleBtn = button("tail-scroll-toggle", "暂停自动滚动", toggleAutoScroll, { "aria-pressed": "false" });

    const clearBtn = button("tail-clear-btn", "清空视口", clearViewport);

    const copyBtn = button("tail-copy-btn", "复制输出", copyOutput);

    const closeBtn = button("tail-close-btn", "关闭", close, { variant: "ghost" });

    viewportEl = el("pre", { className: "gw-mon-tail-viewport mono", "data-testid": "tail-viewport" });

    rootEl = el(
      "aside",
      { className: "gw-card gw-mon-tail-drawer", "data-testid": "tail-drawer", hidden: true },
      div("gw-card__header gw-mon-tail-header",
        div("gw-mon-tail-meta", titleEl, stateBadgeEl, offsetInfoEl),
        div("gw-mon-tail-actions", scrollToggleBtn, clearBtn, copyBtn, closeBtn)
      ),
      viewportEl
    );

    setChildren(hostEl, rootEl);
    syncHeader();
  }

  function setChannel(nextChannel) {
    defaultChannel = nextChannel || "gemini";
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    close();
    if (hostEl) {
      setChildren(hostEl, null);
    }
    hostEl = null;
    rootEl = null;
    titleEl = null;
    stateBadgeEl = null;
    offsetInfoEl = null;
    scrollToggleBtn = null;
    viewportEl = null;
  }

  return {
    mount,
    open,
    close,
    pollOnce,
    toggleAutoScroll,
    clearViewport,
    copyOutput,
    setChannel,
    destroy,
    getState: () => ({ isOpen, jobId, jobChannel, jobState, offset, totalBytes, eof, autoScroll, lineCount: lines.length }),
  };
}
