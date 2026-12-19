// Workflow & 日志降级面板：步骤时间线、耗时/Token 指标、异常横幅、404/501 降级反向分页日志、取消与人工复审
import { el, div, button, setChildren } from "../../core/dom.js";
import { apiFetch } from "../../core/http.js";
import { copyText, fmtDuration } from "../../core/format.js";

const ACTIVE_STATES = new Set(["queued", "running", "pending"]);

function fmtTokens(val) {
  const num = Number(val);
  if (!Number.isFinite(num) || num <= 0) return "0";
  if (num >= 1000000) return `${(num / 1000000).toFixed(2)}M`;
  if (num >= 1000) return `${(num / 1000).toFixed(1)}k`;
  return String(Math.round(num));
}

function getStepStatePill(state) {
  const s = String(state || "").toUpperCase();
  if (s === "DONE" || s === "SUCCEEDED") return "gw-pill gw-pill--ok";
  if (s === "RUNNING") return "gw-pill gw-pill--info";
  if (s === "ERROR" || s === "FAILED") return "gw-pill gw-pill--danger";
  return "gw-pill";
}

export function createWorkflowPanel(options = {}) {
  const { toast = null, onTaskMutated = null } = options;

  let currentTask = null;
  let currentChannel = options.channel || "gemini";
  let activeAbort = null;
  let loadSeq = 0;
  let destroyed = false;

  // 日志降级状态
  let logChunks = [];
  let logEarliestOffset = 0;
  let logHasMoreEarlier = false;
  let logLoadingMore = false;

  const rootEl = el("div", {
    className: "gw-workflow-panel",
    "data-testid": "workflow-panel",
  });

  function renderEmpty(msg) {
    setChildren(
      rootEl,
      el("div", { className: "gw-tasks-empty", "data-testid": "workflow-empty" }, msg || "请选择任务查看工作流")
    );
  }

  function artifactQuery(task) {
    return task?.client_request_id ? `&client_request_id=${encodeURIComponent(task.client_request_id)}` : "";
  }

  function buildAlertBanners(workflowData, taskObj) {
    const banners = [];
    const baseline = taskObj?.baseline_status ?? workflowData?.baseline_status;
    if (baseline === "stale" || baseline === "unknown") {
      banners.push(el("div", { className: "gw-banner gw-banner--warn", "data-testid": "workflow-baseline-banner" },
        baseline === "stale" ? "任务结束后工作区已变化。当前差异仅供参考，可重新运行验证。" : "缺少可靠基线，无法确认差异是否全部来自本次任务。"));
    }
    const errSummary = (workflowData && workflowData.error_summary) || (taskObj && taskObj.error_summary);
    if (errSummary) {
      banners.push(
        el("div", { className: "gw-banner gw-banner--danger", "data-testid": "workflow-error-banner" }, `错误摘要：${errSummary}`)
      );
    }

    const scopeViolations =
      (workflowData && workflowData.scope_violations) || (taskObj && taskObj.scope_violations) || [];
    if (Array.isArray(scopeViolations) && scopeViolations.length > 0) {
      banners.push(
        el(
          "div",
          { className: "gw-banner gw-banner--warn", "data-testid": "workflow-scope-banner" },
          `写域越界（${scopeViolations.length}）：${scopeViolations.join(", ")}`
        )
      );
    }

    const redlineHits = (workflowData && workflowData.redline_hits) || (taskObj && taskObj.redline_hits) || [];
    if (Array.isArray(redlineHits) && redlineHits.length > 0) {
      banners.push(
        el(
          "div",
          { className: "gw-banner gw-banner--danger", "data-testid": "workflow-redline-banner" },
          `红线命中（${redlineHits.length}）：${redlineHits.join(", ")}`
        )
      );
    }
    return banners;
  }

  function buildActionBar(taskId, state, reviewStatus) {
    const isRunning = ACTIVE_STATES.has(String(state || "").toLowerCase());

    const cancelBtn = button("workflow-cancel-btn", "取消任务", async () => {
      if (cancelBtn.disabled || destroyed) return;
      cancelBtn.disabled = true;
      try {
        await apiFetch(`/admin/api/tasks/${encodeURIComponent(taskId)}/cancel?channel=${encodeURIComponent(currentChannel)}`, {
          method: "POST",
        });
        toast?.success(`已发送取消信号：${taskId}`);
        if (typeof onTaskMutated === "function") onTaskMutated(taskId, "cancel");
      } catch (err) {
        cancelBtn.disabled = false;
        toast?.error(err?.message || "取消任务失败");
      }
    }, { variant: "danger", disabled: !isRunning });

    const actions = div("gw-workflow-actions", cancelBtn);
    if (reviewStatus === "pending_review") {
      // Bind to the row the user actually saw, never to a later selection or refreshed version.
      const requestId = currentTask?.client_request_id;
      const expected = currentTask?.revision;
      const generation = loadSeq;
      const valid = Boolean(requestId) && Number.isSafeInteger(expected) && expected > 0 &&
        currentTask?.task_id === taskId;
      const reviewBtn = button("workflow-review-btn", valid ? "标记已复审" : "缺少版本，请刷新后复审", async () => {
        if (!valid || destroyed || generation !== loadSeq || reviewBtn.disabled) return;
        reviewBtn.disabled = true;
        let response;
        try {
          response = await apiFetch(`/admin/api/tasks/${encodeURIComponent(taskId)}/review`, {
            method: "POST",
            body: { client_request_id: requestId, expected_rev: expected },
          });
        } catch (err) {
          if (destroyed || generation !== loadSeq) return;
          const conflict = err?.status === 409;
          reviewBtn.disabled = conflict;
          if (conflict) reviewBtn.textContent = "版本已变化，请刷新后复审";
          if (toast) toast.error(err?.message || "标记复审失败");
          return;
        }
        if (destroyed || generation !== loadSeq) return;
        if (response?.task_id !== taskId || response.client_request_id !== requestId ||
            response.review_status !== "reviewed" || response.revision !== expected + 1 || response.changed !== true) {
          reviewBtn.textContent = "复审结果待核对，请刷新";
          return;
        }
        if (response.baseline_status === "stale") {
          if (toast?.warn) toast.warn("已记录复审。工作区在任务结束后有变化，建议重新验证。");
        } else if (toast) {
          toast.success(`已复审：${taskId}`);
        }
        reviewBtn.textContent = "已复审";
        if (typeof onTaskMutated === "function") onTaskMutated(taskId, "review");
      }, { variant: "primary", disabled: !valid });
      actions.appendChild(reviewBtn);
    } else if (reviewStatus === "reviewed") {
      actions.appendChild(el("span", { className: "gw-pill gw-pill--ok" }, "已复审"));
    }
    return actions;
  }

  function renderWorkflow(data) {
    if (destroyed) return;
    const taskId = data.task_id || (currentTask && currentTask.task_id) || "";
    const reviewStatus = currentTask?.review_status ?? data.review_status;
    const metrics = data.metrics || {};
    const steps = Array.isArray(data.steps) ? data.steps : [];

    const nodes = [
      div("gw-workflow-header",
        div("gw-workflow-title-group",
          el("span", { className: "gw-card__title" }, data.title || taskId),
          data.live_activity && data.live_activity.label
            ? el("span", { className: "gw-pill gw-pill--info", "data-testid": "workflow-live-activity" }, data.live_activity.label)
            : null
        ),
        buildActionBar(taskId, data.state, reviewStatus)
      ),
      ...buildAlertBanners(data, currentTask),
      el(
        "div",
        { className: "gw-workflow-metrics", "data-testid": "workflow-metrics" },
        div("gw-metric-card", el("span", { className: "gw-metric-label" }, "耗时"), el("strong", null, fmtDuration(metrics.duration_s || 0))),
        div("gw-metric-card", el("span", { className: "gw-metric-label" }, "总 Token"), el("strong", null, fmtTokens(metrics.total_tokens))),
        div("gw-metric-card", el("span", { className: "gw-metric-label" }, "缓存命中"), el("strong", null, metrics.cache_hit_pct !== undefined && metrics.cache_hit_pct !== null ? `${Number(metrics.cache_hit_pct).toFixed(1)}%` : "-")),
        div("gw-metric-card", el("span", { className: "gw-metric-label" }, "吞吐 TPS"), el("strong", null, metrics.tps ? `${Number(metrics.tps).toFixed(1)}/s` : "-")),
        div("gw-metric-card", el("span", { className: "gw-metric-label" }, "工具调用"), el("strong", null, `${metrics.tool_count || 0} (错 ${metrics.tool_error_count || 0})`))
      ),
    ];

    if (steps.length === 0) {
      nodes.push(div("gw-tasks-empty", "暂无结构化步骤"));
    } else {
      const timeline = el(
        "div",
        { className: "gw-workflow-steps", "data-testid": "workflow-steps" },
        steps.map((step) =>
          el(
            "div",
            {
              className: step.anomaly_kind ? "gw-workflow-step gw-workflow-step--anomaly" : "gw-workflow-step",
              "data-testid": `workflow-step-${step.step_index}`,
            },
            div("gw-workflow-step__head",
              el("span", { className: "mono gw-workflow-step__idx" }, `#${step.step_index}`),
              el("span", { className: "gw-workflow-step__title" }, step.title || step.kind || "步骤"),
              step.anomaly_kind
                ? el("span", { className: "gw-pill gw-pill--danger" }, step.anomaly_kind)
                : null,
              el("span", { className: getStepStatePill(step.state) }, step.state || "DONE"),
              step.duration_s !== undefined && step.duration_s !== null
                ? el("span", { className: "mono gw-workflow-step__dur" }, fmtDuration(step.duration_s))
                : null
            ),
            step.params_summary
              ? div("mono gw-workflow-step__params", step.params_summary)
              : null,
            step.text ? div("gw-workflow-step__text", step.text) : null,
            step.output ? el("pre", { className: "mono gw-workflow-step__output" }, step.output) : null
          )
        )
      );
      nodes.push(timeline);
    }

    setChildren(rootEl, nodes);
  }

  function renderLogFallback(taskObj, firstPayload) {
    if (destroyed) return;
    const taskId = taskObj.task_id;
    logChunks = [String((firstPayload && firstPayload.log) || "")];
    logEarliestOffset = Number((firstPayload && (firstPayload.start_offset ?? firstPayload.offset)) || 0);
    logHasMoreEarlier = Boolean(firstPayload && (firstPayload.has_more_earlier || logEarliestOffset > 0));
    logLoadingMore = false;

    const logPre = el("pre", { className: "gw-log-pre mono", "data-testid": "workflow-log-content" }, logChunks.join(""));

    const earlierBtn = button("workflow-log-earlier-btn", "加载更早日志", async () => {
      if (logLoadingMore || !logHasMoreEarlier || logEarliestOffset <= 0) return;
      logLoadingMore = true;
      earlierBtn.disabled = true;
      earlierBtn.textContent = "加载中...";
      try {
        const url = `/admin/api/tasks/${encodeURIComponent(taskId)}/log?reverse=1&end_offset=${logEarliestOffset}&max_bytes=65536&channel=${encodeURIComponent(currentChannel)}${artifactQuery(taskObj)}`;
        const prevData = await apiFetch(url, {
          method: "GET",
          signal: activeAbort ? activeAbort.signal : undefined,
        });
        if (destroyed) return;
        const prevLog = String((prevData && prevData.log) || "");
        if (prevLog) {
          logChunks.unshift(prevLog);
          logPre.textContent = logChunks.join("");
        }
        logEarliestOffset = Number((prevData && (prevData.start_offset ?? prevData.offset)) || 0);
        logHasMoreEarlier = Boolean(prevData && (prevData.has_more_earlier || logEarliestOffset > 0));
        earlierBtn.hidden = !logHasMoreEarlier;
      } catch (err) {
        if (toast) toast.error((err && err.message) || "加载更早日志失败");
      } finally {
        logLoadingMore = false;
        earlierBtn.disabled = false;
        earlierBtn.textContent = "加载更早日志";
      }
    }, { hidden: !logHasMoreEarlier });

    const copyBtn = button("workflow-log-copy-btn", "复制日志", async () => {
      const res = await copyText(logChunks.join(""));
      if (toast) {
        if (res.ok) toast.success("日志已复制到剪贴板");
        else toast.error(res.error || "复制失败");
      }
    });

    const downloadUrl = `/admin/api/tasks/${encodeURIComponent(taskId)}/log?download=1&channel=${encodeURIComponent(currentChannel)}${artifactQuery(taskObj)}`;
    // 下载日志需携带 CSRF 头与同源凭据，不能依赖原生 <a download> 导航绕过。
    const downloadBtn = button("workflow-log-download-btn", "下载日志", async () => {
      downloadBtn.disabled = true;
      try {
        const res = await fetch(downloadUrl, {
          method: "GET",
          headers: {
            "X-Gateway-CSRF": "1",
            "X-Requested-With": "fetch",
          },
          credentials: "same-origin",
          signal: activeAbort ? activeAbort.signal : undefined,
        });
        if (!res.ok) {
          throw new Error(`下载日志失败 (HTTP ${res.status})`);
        }
        const blob =
          typeof res.blob === "function"
            ? await res.blob()
            : typeof Blob === "function"
              ? new Blob([typeof res.text === "function" ? await res.text() : ""], {
                  type: "text/plain;charset=utf-8",
                })
              : (typeof res.text === "function" ? await res.text() : "");
        const blobUrl = URL.createObjectURL(blob);
        const link = el("a", { download: `${taskId}.log`, href: blobUrl });
        try {
          link.click();
        } finally {
          URL.revokeObjectURL(blobUrl);
        }
      } catch (err) {
        if (err && err.name === "AbortError") return;
        if (toast) toast.error((err && err.message) || "下载日志失败");
      } finally {
        if (!destroyed) downloadBtn.disabled = false;
      }
    });

    setChildren(rootEl, [
      div("gw-workflow-header",
        el("span", { className: "gw-card__title" }, `${taskObj.title || taskId} · 原始日志`),
        buildActionBar(
          taskId,
          firstPayload?.state || taskObj.state,
          taskObj.review_status ?? firstPayload?.review_status
        )
      ),
      ...buildAlertBanners(firstPayload, taskObj),
      el(
        "div",
        { className: "gw-banner gw-banner--info", "data-testid": "workflow-log-fallback" },
        "该任务暂无结构化 Workflow 数据，已自动降级为反向分页日志视图。"
      ),
      div("gw-log-toolbar", earlierBtn, copyBtn, downloadBtn),
      logPre,
    ]);
  }

  function renderLoadError(task, message) {
    // A log/workflow failure must not hide a confirmed pending review.
    const pending = task.review_status === "pending_review";
    setChildren(rootEl, [
      pending ? buildActionBar(task.task_id, task.state, task.review_status) : null,
      ...buildAlertBanners(null, task),
      el("div", { className: "gw-tasks-empty gw-tasks-empty--error", "data-testid": "workflow-error" }, message),
    ]);
  }

  async function load(taskObj, opts = {}) {
    if (destroyed) return;
    if (!taskObj || !taskObj.task_id) {
      clear();
      return;
    }

    currentTask = { ...taskObj };
    if (opts.channel !== undefined) currentChannel = opts.channel || "gemini";

    if (activeAbort) {
      activeAbort.abort();
    }
    const controller = new AbortController();
    activeAbort = controller;
    const seq = ++loadSeq;

    setChildren(rootEl, el("div", { className: "gw-tasks-empty", "data-testid": "workflow-loading" }, "正在加载工作流..."));

    try {
      const wfUrl = `/admin/api/tasks/${encodeURIComponent(taskObj.task_id)}/workflow?channel=${encodeURIComponent(currentChannel)}${artifactQuery(currentTask)}`;
      const wfData = await apiFetch(wfUrl, { method: "GET", signal: controller.signal });
      if (destroyed || seq !== loadSeq) return;
      renderWorkflow(wfData || {});
    } catch (err) {
      if (destroyed || seq !== loadSeq || (err && err.name === "AbortError")) return;
      if (err && (err.status === 404 || err.status === 501)) {
        try {
          const logUrl = `/admin/api/tasks/${encodeURIComponent(taskObj.task_id)}/log?reverse=1&max_bytes=65536&channel=${encodeURIComponent(currentChannel)}${artifactQuery(currentTask)}`;
          const logData = await apiFetch(logUrl, { method: "GET", signal: controller.signal });
          if (destroyed || seq !== loadSeq) return;
          renderLogFallback(currentTask, logData || {});
          return;
        } catch (logErr) {
          if (destroyed || seq !== loadSeq || (logErr && logErr.name === "AbortError")) return;
          if (logErr?.status === 409) renderEmpty(logErr.message);
          else renderLoadError(currentTask, logErr?.message || "加载日志失败");
          return;
        }
      }
      if (err?.status === 409) renderEmpty(err.message);
      else renderLoadError(currentTask, err?.message || "加载工作流失败");
    }
  }

  function clear() {
    ++loadSeq;
    activeAbort?.abort();
    activeAbort = null;
    currentTask = null;
    renderEmpty("请选择任务查看工作流");
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    if (activeAbort) {
      activeAbort.abort();
      activeAbort = null;
    }
    currentTask = null;
    logChunks = [];
    setChildren(rootEl, null);
  }

  renderEmpty("请选择任务查看工作流");

  return {
    el: rootEl,
    load,
    clear,
    destroy,
  };
}
