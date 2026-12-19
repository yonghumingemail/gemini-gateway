// Monitor 工作台视图入口：顶部健康 KPI + 进程表 + 实时 Tail 抽屉 + 全局日志区
import { el, div, setChildren, button, card, settingsRow, settingsField, settingsActions } from "../../core/dom.js";
import { createRequestSlot } from "../../core/http.js";
import { createProcessTable } from "./process_table.js";
import { createTailDrawer } from "./tail_drawer.js";
import { createGlobalLogsPanel } from "./global_logs.js";

const LAG_INTERVAL_MS = 1000;

function nowMs() {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

// 手动刷新、仅展示已有证据；不轮询、不触发任务或连通性探测。
function governancePanel(channel) {
  const slot = createRequestSlot();
  const filters = { channel, project: "", since: "", until: "" };
  const body = el("div", { className: "gw-settings__list", "data-testid": "governance-body" });
  const inputs = div("gw-settings__form",
    settingsField(filters, "channel", "通道", "audit-channel", { choices: ["gemini", "chatgpt", "all"] }),
    settingsField(filters, "project", "项目（精确匹配）", "audit-project"),
    settingsField(filters, "since", "开始（本机时间）", "audit-since", { type: "datetime-local" }),
    settingsField(filters, "until", "截止（本机时间）", "audit-until", { type: "datetime-local" })
  );
  const fields = el("div", null, inputs, settingsActions(
    button("audit-apply", "筛选", () => audit(false)),
    button("audit-export", "导出筛选结果（JSON）", () => audit(true))
  ));
  fields.hidden = true;

  const note = (text) => div("gw-settings__row-meta", text);
  const error = (err) => setChildren(body, note(err.message || "读取失败"));
  function audit(download) {
    fields.hidden = false;
    const query = new URLSearchParams(filters);
    if (download) query.set("export", "1");
    setChildren(body, note("正在读取审计记录…"));
    return slot.read("/admin/api/exec-audit?" + query, (data) => {
      if (download) {
        const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
        const link = el("a", { download: "exec-audit.json", href: url });
        try { link.click(); } finally { URL.revokeObjectURL(url); }
      }
      const rows = data.entries || [];
      setChildren(body, [
        note((download ? "已生成导出文件 · " : "") + rows.length + " 条 · 当前 exec_audit.log 与近期数据库记录，省略命令和参数。"
          + (data.has_more ? "仅显示部分记录，请缩小筛选范围。" : "")),
        rows.map((r) => note([r.ts, r.channel, r.project || "项目未知", r.event, r.job_id,
          r.decision, r.state, r.exit_code != null && "退出码 " + r.exit_code, r.source].filter(Boolean).join(" · "))),
      ]);
    }, error);
  }

  function workflows() {
    fields.hidden = true;
    setChildren(body, note("正在检查本地工作流…"));
    return slot.read("/admin/api/workflows/check", (data) => {
      const rows = data.workflows || [];
      setChildren(body, rows.length ? rows.map((r) => {
        const status = r.error ? (r.error_line ? "第 " + r.error_line + " 行：" : "") + r.error
          : !r.effective ? "被覆盖" : r.overrides ? "覆盖同名工作流并生效" : "已生效";
        return note([r.source === "user" ? "用户" : "内置", r.file, r.name, status].filter(Boolean).join(" · "));
      }) : note("未找到工作流。"));
    }, error);
  }

  function waves() {
    fields.hidden = true;
    setChildren(body, note("正在汇总波次证据…"));
    return slot.read("/admin/api/wave-board?channel=" + encodeURIComponent(channel), (data) => {
      const rows = data.waves || [];
      const modes = { read_only: "只读", unrestricted: "未限定", unknown: "无证据" };
      setChildren(body, [
        note("Wave Board · " + channel + " · 只读快照，仅按已有证据展示，未记录不代表通过。"),
        data.has_more && note("仅汇总最近 100 个任务。"),
        !rows.length && note(data.available === false ? "任务记录不可用。" : "暂无带波次的任务。"),
        rows.map((wave) => div("gw-settings__list", el("h3", null, wave.wave_id + " · " + wave.tasks.length + " 路"),
          wave.tasks.map((t) => {
            const scope = t.scope === "limited" ? t.write_files.join("、") + (t.scope_partial ? "（部分隐藏）" : "")
              : modes[t.scope] || modes.unknown;
            return settingsRow("wave-task-" + t.task_id, [t.owner ? "负责人/预设：" + t.owner : "未记录负责人", t.model, t.task_id].filter(Boolean).join(" · "),
              [note([t.project, t.state, "写域：" + scope].filter(Boolean).join(" · ")),
               note("验收：" + t.verify_status + " · 复核：" + t.review_status)]);
          })
        )),
      ]);
    }, error);
  }

  return {
    el: card("governance-card", "安全审计与任务证据", settingsActions(
      button("governance-audit", "安全审计", () => audit(false)),
      button("governance-waves", "波次看板", waves),
      button("governance-workflows", "工作流校验", workflows)
    ), fields, body),
    destroy: slot.cancel,
  };
}

export function createMonitorView(ctx = {}) {
  let hostEl = null;
  let kpiRunningEl = null;
  let kpiAnomalyEl = null;
  let kpiLagEl = null;
  let lagTimer = null;
  let destroyed = false;

  let processTable = null;
  let tailDrawer = null;
  let globalLogs = null;
  let governance = null;
  let governanceSlot = null;
  let currentChannel = "gemini";
  let lastRouteJob = "";

  function openRouteJob(routeState) {
    const job = String(routeState?.params?.job || "").trim();
    if (!job || !tailDrawer) {
      lastRouteJob = "";
      return;
    }
    const cur = tailDrawer.getState?.();
    if (job === lastRouteJob && cur?.isOpen && cur?.jobId === job && cur?.jobChannel === currentChannel) {
      return;
    }
    lastRouteJob = job;
    tailDrawer.open(job, { channel: currentChannel });
  }

  function updateSummaryKpi(summary) {
    if (!summary || destroyed) return;
    const running = Number(summary.running || 0);
    const anomaly = Number(summary.anomaly || 0);
    if (kpiRunningEl) {
      kpiRunningEl.textContent = String(running);
    }
    if (kpiAnomalyEl) {
      kpiAnomalyEl.textContent = String(anomaly);
      kpiAnomalyEl.className = anomaly > 0 ? "gw-mon-kpi__value gw-mon-kpi__value--danger" : "gw-mon-kpi__value";
    }
  }

  function startLagMonitor() {
    stopLagMonitor();
    let expected = nowMs() + LAG_INTERVAL_MS;
    lagTimer = setInterval(() => {
      if (destroyed) return;
      const current = nowMs();
      const lag = Math.max(0, Math.round(current - expected));
      expected = current + LAG_INTERVAL_MS;
      if (kpiLagEl) {
        kpiLagEl.textContent = `${lag} ms`;
      }
    }, LAG_INTERVAL_MS);
  }

  function stopLagMonitor() {
    if (lagTimer !== null) {
      clearInterval(lagTimer);
      lagTimer = null;
    }
  }

  function mount(container, routeStateOrCtx = {}) {
    if (!container) {
      throw new Error("createMonitorView.mount 需要有效的容器元素");
    }
    if (destroyed) {
      destroyed = false;
    }
    hostEl = container;

    const isShellArg = Boolean(
      routeStateOrCtx &&
        typeof routeStateOrCtx === "object" &&
        ("routeState" in routeStateOrCtx || "store" in routeStateOrCtx)
    );
    const mergedCtx = isShellArg ? { ...ctx, ...routeStateOrCtx } : { ...ctx };
    const routeState = isShellArg ? routeStateOrCtx.routeState || {} : routeStateOrCtx || {};

    const store = mergedCtx.store;
    const router = mergedCtx.router;
    const toast = mergedCtx.toast;
    const freezeManager = mergedCtx.freezeManager;
    currentChannel = String(
      routeState.channel || (router && typeof router.getState === "function" && router.getState().channel) || "gemini"
    );

    kpiRunningEl = el("div", { className: "gw-mon-kpi__value", "data-testid": "kpi-running" }, "0");
    kpiAnomalyEl = el("div", { className: "gw-mon-kpi__value", "data-testid": "kpi-anomaly" }, "0");
    kpiLagEl = el("div", { className: "gw-mon-kpi__value mono", "data-testid": "kpi-event-loop-lag" }, "0 ms");

    const kpiStrip = el(
      "div",
      { className: "gw-mon-kpi-strip", "data-testid": "monitor-kpi-strip" },
      div("gw-card gw-mon-kpi",
        div("gw-mon-kpi__label", "运行中进程"),
        kpiRunningEl
      ),
      div("gw-card gw-mon-kpi",
        div("gw-mon-kpi__label", "异常告警"),
        kpiAnomalyEl
      ),
      div("gw-card gw-mon-kpi",
        div("gw-mon-kpi__label", "事件循环延迟"),
        kpiLagEl
      )
    );

    const procSlot = el("div", { className: "gw-mon-slot-proc" });
    const tailSlot = el("div", { className: "gw-mon-slot-tail" });
    const logsSlot = el("div", { className: "gw-mon-slot-logs" });
    governance = governancePanel(currentChannel);
    governanceSlot = el("div", null, governance.el);

    const rootEl = el(
      "div",
      { className: "gw-mon-view", "data-testid": "monitor-view" },
      kpiStrip,
      div("gw-mon-main-grid", procSlot, tailSlot),
      governanceSlot,
      logsSlot
    );

    setChildren(hostEl, rootEl);

    tailDrawer = createTailDrawer({
      toast,
      freezeManager,
      channel: currentChannel,
      pollIntervalMs: mergedCtx.tailPollIntervalMs,
    });
    tailDrawer.mount(tailSlot);
    lastRouteJob = "";
    // 兼容从验证面板等位置带 #monitor?job=<id> 深链跳转，直接展开对应任务的实时输出抽屉
    openRouteJob(routeState);

    processTable = createProcessTable({
      store,
      router,
      toast,
      freezeManager,
      channel: currentChannel,
      onOpenTail: (proc) => {
        if (tailDrawer) {
          tailDrawer.open(proc, { channel: proc.channel || currentChannel });
        }
      },
      onSummaryUpdate: updateSummaryKpi,
    });
    processTable.mount(procSlot);

    globalLogs = createGlobalLogsPanel({
      store,
      toast,
      freezeManager,
      channel: currentChannel,
      batchIntervalMs: mergedCtx.logBatchIntervalMs,
    });
    globalLogs.mount(logsSlot);

    startLagMonitor();

    return {
      update,
      destroy,
      unmount: destroy,
    };
  }

  function update(routeState = {}) {
    if (destroyed) return;
    const nextChannel = String(routeState.channel || currentChannel || "gemini");
    if (nextChannel !== currentChannel) {
      currentChannel = nextChannel;
      if (processTable) processTable.setChannel(currentChannel);
      if (tailDrawer) tailDrawer.setChannel(currentChannel);
      if (globalLogs) globalLogs.setChannel(currentChannel);
      if (governanceSlot) {
        governance.destroy();
        governance = governancePanel(currentChannel);
        setChildren(governanceSlot, governance.el);
      }
    }
    openRouteJob(routeState);
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    lastRouteJob = "";
    stopLagMonitor();
    if (processTable) {
      processTable.destroy();
      processTable = null;
    }
    if (tailDrawer) {
      tailDrawer.destroy();
      tailDrawer = null;
    }
    if (globalLogs) {
      globalLogs.destroy();
      globalLogs = null;
    }
    governance?.destroy();
    governance = governanceSlot = null;
    if (hostEl) {
      setChildren(hostEl, null);
    }
    hostEl = null;
    kpiRunningEl = null;
    kpiAnomalyEl = null;
    kpiLagEl = null;
  }

  return {
    mount,
    update,
    destroy,
    unmount: destroy,
  };
}
