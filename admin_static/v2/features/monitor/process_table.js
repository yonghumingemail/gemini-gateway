// Monitor 进程监控表：订阅 processes 主题、分类筛选、KPI 汇总与行内操作
import { el, div, button, choiceButtons, setChildren } from "../../core/dom.js";
import { apiFetch, createRequestSlot } from "../../core/http.js";
import { fmtBytes, fmtDuration } from "../../core/format.js";

const KIND_TABS = [
  { id: "all", label: "全部" },
  { id: "agent_task", label: "Agent 任务" },
  { id: "verify", label: "验收检查" },
  { id: "command", label: "命令执行" },
];

const DEFAULT_LIMIT = 40;

const STATE_LABELS = {
  running: "运行中",
  completed: "已完成",
  succeeded: "已完成",
  failed: "执行失败",
  timeout: "执行超时",
  timed_out: "执行超时",
  killed: "已终止",
  cancelled: "已取消",
  orphaned: "孤儿进程",
  queued: "排队中",
  pending: "等待中",
  unknown: "未知",
};

const CATEGORY_LABELS = {
  agent_task: "代理任务",
  verify: "验收检查",
  command: "命令执行",
};

function formatStateLabel(state) {
  const s = String(state || "unknown").toLowerCase();
  return STATE_LABELS[s] || s;
}

function formatAnomalyItem(a) {
  if (a && typeof a === "object") {
    const label = a.label || a.message || a.reason || a.type || a.code || "未知异常";
    const detail = a.detail ? String(a.detail) : "";
    return { label: String(label), detail };
  }
  return { label: String(a ?? "未知异常"), detail: "" };
}

function hasNonZeroExitPill(proc) {
  const health = String(proc && proc.health_status ? proc.health_status : "healthy").toLowerCase();
  const state = String(proc && proc.state ? proc.state : "unknown").toLowerCase();
  return (
    health === "anomaly" &&
    state === "completed" &&
    proc &&
    proc.exit_code !== null &&
    proc.exit_code !== undefined &&
    proc.exit_code !== 0
  );
}

function isRedundantNonZeroExitAnomaly(anomaly, formatted) {
  const text = String((formatted && formatted.label) || "");
  if (text.includes("非零退出")) {
    return true;
  }
  if (anomaly && typeof anomaly === "object") {
    const keys = [anomaly.type, anomaly.code, anomaly.reason]
      .filter((v) => v !== null && v !== undefined)
      .map((v) => String(v).trim().toLowerCase());
    for (const k of keys) {
      if (
        k === "non_zero_exit" ||
        k === "nonzero_exit" ||
        k === "non-zero-exit" ||
        k === "nonzero-exit" ||
        k === "exit_code" ||
        k === "exit_nonzero" ||
        k.includes("非零退出")
      ) {
        return true;
      }
    }
  }
  return false;
}

function getHealthPillSpec(proc) {
  const health = String(proc && proc.health_status ? proc.health_status : "healthy").toLowerCase();
  const state = String(proc && proc.state ? proc.state : "unknown").toLowerCase();
  const stateLabel = formatStateLabel(state);
  if (health === "anomaly") {
    if (hasNonZeroExitPill(proc)) {
      return { cls: "gw-pill gw-pill--danger", text: `退出异常 (${proc.exit_code})` };
    }
    return { cls: "gw-pill gw-pill--danger", text: `异常 (${stateLabel})` };
  }
  if (health === "warning") {
    return { cls: "gw-pill gw-pill--warn", text: `警告 (${stateLabel})` };
  }
  if (state === "running") {
    return { cls: "gw-pill gw-pill--ok", text: "运行中" };
  }
  if (state === "completed" || state === "succeeded") {
    return { cls: "gw-pill gw-pill--ok", text: "已完成" };
  }
  return { cls: "gw-pill", text: stateLabel };
}

function computeSummaryFromList(items) {
  const list = Array.isArray(items) ? items : [];
  const counts = { total: list.length, running: 0, anomaly: 0, warning: 0, healthy: 0,
    recent_anomaly_finished: 0, by_category: { agent_task: 0, verify: 0, command: 0 } };
  for (const item of list) {
    if (!item) continue;
    const { state, health_status, category } = item;
    if (state === "running") {
      counts.running++;
      if (["anomaly", "warning", "healthy"].includes(health_status)) counts[health_status]++;
    } else if (health_status === "anomaly") counts.recent_anomaly_finished++;
    if (["agent_task", "verify", "command"].includes(category)) counts.by_category[category]++;
  }
  return counts;
}

export function createProcessTable(ctx = {}) {
  const { store, router, toast, freezeManager, onOpenTail, onSummaryUpdate } = ctx;

  let channel = ctx.channel || "gemini";
  let kind = "all";
  let limit = DEFAULT_LIMIT;
  let hasMore = false;
  let processes = [];
  let summary = computeSummaryFromList([]);
  const killingJobIds = new Set();

  const reads = createRequestSlot();
  let destroyed = false;
  let unsubStore = null;

  let hostEl = null;
  let rootEl = null;
  let summaryEl = null;
  let tbodyEl = null;
  let loadMoreBtn = null;
  let tabs = null;

  function renderSummary() {
    if (!summaryEl) return;
    const s = summary || computeSummaryFromList(processes);
    setChildren(summaryEl, [
      el("span", { className: "gw-pill gw-pill--ok", "data-testid": "proc-kpi-running" }, `运行中: ${s.running ?? 0}`),
      el(
        "span",
        {
          className: (s.anomaly || 0) > 0 ? "gw-pill gw-pill--danger" : "gw-pill",
          "data-testid": "proc-kpi-anomaly",
        },
        `异常: ${s.anomaly ?? 0}`
      ),
      el(
        "span",
        {
          className: (s.warning || 0) > 0 ? "gw-pill gw-pill--warn" : "gw-pill",
          "data-testid": "proc-kpi-warning",
        },
        `警告: ${s.warning ?? 0}`
      ),
      el("span", { className: "gw-pill", "data-testid": "proc-kpi-healthy" }, `健康: ${s.healthy ?? 0}`),
    ]);
    if (typeof onSummaryUpdate === "function") {
      onSummaryUpdate(s);
    }
  }

  async function handleKill(proc) {
    if (destroyed || !proc || !proc.job_id) return;
    const jobId = String(proc.job_id);
    if (killingJobIds.has(jobId)) {
      return;
    }
    killingJobIds.add(jobId);
    renderRows();

    try {
      await apiFetch("/admin/api/action", {
        method: "POST",
        body: {
          op: "kill_job",
          job_id: jobId,
          channel: proc.channel || channel,
        },
      });
      if (destroyed) return;
      if (toast) toast.success(`已发送终止信号: ${jobId}`);
      await refresh();
    } catch (err) {
      if (destroyed || (err && err.name === "AbortError")) return;
      if (toast) toast.error((err && err.message) || `终止进程失败: ${jobId}`);
    } finally {
      killingJobIds.delete(jobId);
      if (!destroyed) {
        renderRows();
      }
    }
  }

  function buildRow(proc) {
    const jobId = String(proc.job_id || "");
    const isRunning = proc.state === "running";
    const isKilling = killingJobIds.has(jobId);
    const pill = getHealthPillSpec(proc);
    const title = proc.task_title || proc.command || jobId;
    const cat = proc.category || proc.kind || "command";
    const canViewWorkflow = Boolean(proc.task_id || cat === "agent_task");

    const showNonZeroExitPill = hasNonZeroExitPill(proc);
    const visibleAnomalies = (Array.isArray(proc.anomalies) ? proc.anomalies : [])
      .map((a) => ({ raw: a, info: formatAnomalyItem(a) }))
      // 主胶囊已展示「退出异常 (exit_code)」时，过滤语义重复的非零退出徽章，避免状态列出现双红药丸
      .filter(({ raw, info }) => !(showNonZeroExitPill && isRedundantNonZeroExitAnomaly(raw, info)));

    const anomaliesNode =
      visibleAnomalies.length > 0
        ? el(
            "div",
            { className: "gw-mon-proc-anomalies" },
            visibleAnomalies.map(({ info }) =>
              el(
                "span",
                { className: "gw-badge gw-mon-badge--danger", title: info.detail || info.label },
                info.label
              )
            )
          )
        : null;

    const killBtn = button(`proc-kill-${jobId}`, isKilling ? "终止中..." : "终止进程", () => handleKill(proc), {
      variant: "danger",
      hidden: !isRunning,
      disabled: !isRunning || isKilling,
    });

    const tailBtn = button(`proc-tail-${jobId}`, "实时输出", () => {
      if (typeof onOpenTail === "function") {
        onOpenTail(proc);
      }
    });

    const workflowBtn = canViewWorkflow
      ? el(
          "button",
          {
            type: "button",
            className: "gw-btn gw-btn--sm gw-btn--ghost",
            "data-testid": `proc-workflow-${jobId}`,
            onClick: () => {
              const targetId = proc.task_id || jobId;
              if (router && typeof router.navigate === "function") {
                router.navigate(`#task=${encodeURIComponent(targetId)}`);
              }
            },
          },
          "查看工作流"
        )
      : null;

    const cpuText = typeof proc.cpu_pct === "number" ? `${proc.cpu_pct.toFixed(1)}%` : "-";
    const outText = fmtBytes(proc.output_bytes || 0);
    const durText = fmtDuration((Number(proc.duration_ms) || 0) / 1000);

    return el(
      "tr",
      { className: "gw-mon-proc-row", "data-testid": `proc-row-${jobId}`, "data-job-id": jobId },
      el(
        "td",
        { className: "gw-mon-proc-cell-main" },
        div("gw-mon-proc-title", String(title)),
        div("gw-mon-proc-meta mono",
          `${jobId} · ${CATEGORY_LABELS[cat] || cat}${proc.profile ? ` · ${proc.profile}` : ""}${proc.project ? ` · ${proc.project}` : ""}`
        )
      ),
      el(
        "td",
        { className: "gw-mon-proc-cell-status" },
        el("span", { className: pill.cls, "data-testid": `proc-status-${jobId}` }, pill.text),
        anomaliesNode
      ),
      el("td", { className: "mono gw-mon-proc-metrics" }, `CPU ${cpuText} · ${outText} · ${durText}`),
      // 保持 td 原生 table-cell 布局，将 flex 按钮容器放入内层 div
      el("td", { className: "gw-mon-proc-cell-actions" }, div("gw-mon-proc-actions", tailBtn, workflowBtn, killBtn))
    );
  }

  function renderRows() {
    if (!tbodyEl) return;
    if (!Array.isArray(processes) || processes.length === 0) {
      setChildren(
        tbodyEl,
        el(
          "tr",
          { "data-testid": "proc-empty-row" },
          el("td", { colSpan: "4", className: "gw-mon-empty" }, "暂无匹配的进程记录")
        )
      );
    } else {
      setChildren(
        tbodyEl,
        processes.map((p) => buildRow(p))
      );
    }
    if (loadMoreBtn) {
      loadMoreBtn.hidden = !hasMore;
      loadMoreBtn.disabled = !hasMore;
    }
  }

  function applyStoreProcesses() {
    if (destroyed || !store) return;
    const st = store.getState();
    const raw = (st && st.data && Array.isArray(st.data.processes) ? st.data.processes : []) || [];
    const filtered =
      kind === "all" ? raw : raw.filter((p) => p && (p.category === kind || p.kind === kind));
    processes = filtered.slice(0, limit);
    hasMore = filtered.length > processes.length;
    summary = computeSummaryFromList(filtered);
    renderSummary();
    renderRows();
  }

  async function refresh() {
    if (destroyed) return;
    const url =
      `/admin/api/monitor/processes?channel=${encodeURIComponent(channel)}` +
      `&kind=${encodeURIComponent(kind)}&limit=${limit}`;

    return reads.read(url, (res) => {
      processes = Array.isArray(res?.processes) ? res.processes : [];
      summary = res?.summary || computeSummaryFromList(processes);
      hasMore = Boolean(res?.has_more);
      renderSummary();
      renderRows();
    }, (err) => toast?.error(err?.message || "加载进程列表失败"));
  }

  function mount(container) {
    hostEl = container;
    summaryEl = el("div", { className: "gw-mon-proc-summary" });
    tbodyEl = el("tbody", { "data-testid": "proc-table-body" });

    tabs = choiceButtons(KIND_TABS, kind, (id) => {
      if (kind === id) return;
      kind = id;
      limit = DEFAULT_LIMIT;
      tabs?.select(kind);
      refresh();
    }, { prefix: "proc-filter-", className: "gw-channel-tab" });
    const tabsEl = el("div", { className: "gw-channel-tabs", role: "group", "aria-label": "进程分类筛选" }, tabs.nodes);

    const refreshBtn = button("proc-refresh-btn", "刷新", () => refresh());

    loadMoreBtn = button("proc-load-more", "加载更多", () => {
      limit += DEFAULT_LIMIT;
      refresh();
    }, { hidden: true });

    const table = el(
      "table",
      { className: "gw-mon-table", "data-testid": "proc-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", null, "进程 / 任务"),
          el("th", null, "状态"),
          el("th", null, "资源 / 耗时"),
          el("th", null, "操作")
        )
      ),
      tbodyEl
    );

    rootEl = el(
      "section",
      { className: "gw-card gw-mon-proc-card", "data-testid": "process-table-panel" },
      div("gw-card__header gw-mon-proc-header",
        div("gw-mon-proc-title-group", el("h2", { className: "gw-card__title" }, "进程监控"), summaryEl),
        div("gw-mon-proc-controls", tabsEl, refreshBtn)
      ),
      div("gw-mon-table-wrap", table),
      div("gw-mon-footer", loadMoreBtn)
    );

    setChildren(hostEl, rootEl);
    renderSummary();
    renderRows();

    if (store && typeof store.subscribe === "function") {
      unsubStore = store.subscribe("processes", () => {
        const apply = () => applyStoreProcesses();
        if (freezeManager && typeof freezeManager.enqueue === "function") {
          freezeManager.enqueue(apply);
        } else {
          apply();
        }
      });
    }

    refresh();
  }

  function setChannel(nextChannel) {
    const ch = nextChannel || "gemini";
    if (ch === channel) return;
    channel = ch;
    limit = DEFAULT_LIMIT;
    refresh();
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    reads.cancel();
    if (unsubStore) {
      unsubStore();
      unsubStore = null;
    }
    killingJobIds.clear();
    tabs = null;
    if (hostEl) {
      setChildren(hostEl, null);
    }
    hostEl = null;
    rootEl = null;
    summaryEl = null;
    tbodyEl = null;
    loadMoreBtn = null;
  }

  return {
    mount,
    refresh,
    setChannel,
    destroy,
    getState: () => ({ channel, kind, limit, hasMore, processes: [...processes], summary }),
  };
}
