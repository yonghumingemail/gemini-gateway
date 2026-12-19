// Tasks 左侧任务列表：store.tasks 订阅、分页加载、#task=<id> 深链兜底、筛选/搜索、签名去重与 FreezeManager 暂存
import { el, div, button, choiceButtons, setChildren } from "../../core/dom.js";
import { apiFetch } from "../../core/http.js";
import { fmtRelativeTime } from "../../core/format.js";

const DEFAULT_LIMIT = 50;

const STATUS_FILTERS = [
  { id: "all", label: "全部" },
  { id: "pending_review", label: "待复审" },
  { id: "running", label: "运行中" },
  { id: "succeeded", label: "已完成" },
  { id: "failed", label: "失败" },
  { id: "scope_violation", label: "越界" },
];

const RUNNING_STATES = new Set(["queued", "running", "pending"]);
const SUCCEEDED_STATES = new Set(["succeeded", "completed"]);
const FAILED_STATES = new Set(["failed", "timed_out", "cancelled", "verify_failed", "orphaned"]);

function getStateBadgeClass(state) {
  const s = String(state || "").toLowerCase();
  if (SUCCEEDED_STATES.has(s)) return "gw-pill gw-pill--ok";
  if (RUNNING_STATES.has(s)) return "gw-pill gw-pill--info";
  if (s === "scope_violation") return "gw-pill gw-pill--warn";
  if (FAILED_STATES.has(s)) return "gw-pill gw-pill--danger";
  return "gw-pill";
}

function getStateLabel(state) {
  const s = String(state || "").toLowerCase();
  const map = {
    queued: "排队中",
    running: "运行中",
    pending: "等待中",
    succeeded: "已完成",
    completed: "已完成",
    failed: "失败",
    timed_out: "超时",
    cancelled: "已取消",
    verify_failed: "验收失败",
    scope_violation: "越界",
    orphaned: "孤儿进程",
  };
  return map[s] || s || "未知";
}

function matchesStatusFilter(task, filterId) {
  if (!task || filterId === "all") return true;
  const s = String(task.state || "").toLowerCase();
  if (filterId === "pending_review") return task.review_status === "pending_review";
  if (filterId === "running") return RUNNING_STATES.has(s);
  if (filterId === "succeeded") return SUCCEEDED_STATES.has(s);
  if (filterId === "failed") return FAILED_STATES.has(s);
  if (filterId === "scope_violation") {
    return (
      s === "scope_violation" ||
      (Array.isArray(task.scope_violations) && task.scope_violations.length > 0)
    );
  }
  return true;
}

function matchesSearch(task, query) {
  if (!query) return true;
  const q = query.toLowerCase();
  const hay = [
    task.task_id,
    task.title,
    task.goal,
    task.project,
    task.preset,
    task.model,
    task.state,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(q);
}

function taskPresentation(t) {
  return [
    t.task_id, t.client_request_id, t.revision, t.state, t.status, t.review_status,
    t.baseline_status, t.title, t.goal, t.project, t.preset, t.model, t.channel,
    t.created_at, t.updated_at, t.finished_at, t.error_summary, t.scope_violations, t.redline_hits,
  ];
}

function isTerminalTask(task) {
  const state = String(task?.state || task?.status || "").toLowerCase();
  return SUCCEEDED_STATES.has(state) || FAILED_STATES.has(state) || state === "scope_violation";
}

function hasReviewVersion(task) {
  return Boolean(task?.task_id && task.client_request_id) &&
    Number.isSafeInteger(task.revision) && task.revision > 0 &&
    ["none", "pending_review", "reviewed"].includes(task.review_status);
}

function buildListSignature(items, selectedId, hasMore, loading) {
  return JSON.stringify([selectedId, hasMore, loading, items.map(taskPresentation)]);
}

export function createTaskList(options = {}) {
  const { store = null, freezeManager = null, onSelect = null } = options;

  let currentChannel = options.channel || "gemini";
  let currentLimit = DEFAULT_LIMIT;
  let tasks = [];
  let selectedId = null;
  let selectedRequest = null;
  const isSelectedRow = (t) => t.task_id === selectedId && (!selectedRequest || t.client_request_id === selectedRequest);
  let deepLinkId = null;
  let statusFilter = "all";
  let searchQuery = "";
  let hasMore = false;
  let loading = false;
  let loadError = "";
  let lastRenderedSignature = "";
  let lastSelectedTerminal = null;
  let lastPendingSnapshot = null;
  let loadSeq = 0;
  let activeAbort = null;
  let destroyed = false;
  let pendingFreezeTasks = null;

  const searchInput = el("input", {
    type: "search",
    className: "gw-input gw-tasks-search",
    placeholder: "搜索任务 ID / 标题 / 项目 / 模型...",
    "aria-label": "搜索任务",
    "data-testid": "tasks-search-input",
    onInput: (e) => {
      searchQuery = String((e && e.target && e.target.value) || "").trim();
      renderList();
    },
  });

  let filters = choiceButtons(STATUS_FILTERS, statusFilter, (id) => {
    const reload = (statusFilter === "pending_review") !== (id === "pending_review");
    statusFilter = id;
    filters?.select(id);
    if (reload) {
      deepLinkId = null;
      load({ limit: DEFAULT_LIMIT });
    } else {
      renderList();
    }
  }, { prefix: "tasks-filter-", className: "gw-tasks-filter-btn" });
  const filterBar = el("div", { className: "gw-tasks-filters", role: "group", "aria-label": "任务状态筛选" }, filters.nodes);

  const listBodyEl = el("div", {
    className: "gw-tasks-list-body",
    role: "listbox",
    "aria-label": "任务列表",
    "data-testid": "tasks-list-body",
  });

  const loadMoreBtn = button("tasks-load-more", "加载更多", () => {
    if (loading) return;
    load({ channel: currentChannel, limit: currentLimit + DEFAULT_LIMIT });
  }, { className: "gw-btn gw-btn--sm gw-tasks-load-more", hidden: true });

  const footerEl = div("gw-tasks-list-footer", loadMoreBtn);
  const rootEl = el(
    "section",
    { className: "gw-tasks-list-pane", "data-testid": "tasks-list-pane" },
    div("gw-tasks-list-controls", searchInput, filterBar),
    listBodyEl,
    footerEl
  );

  function getFilteredTasks() {
    return tasks.filter((t) => matchesStatusFilter(t, statusFilter) && matchesSearch(t, searchQuery));
  }

  function terminalPresentation(task) {
    return isTerminalTask(task) && hasReviewVersion(task)
      ? JSON.stringify([currentChannel, taskPresentation(task)])
      : null;
  }

  function emitSelect(task) {
    lastSelectedTerminal = terminalPresentation(task);
    if (typeof onSelect === "function") {
      onSelect(task || null);
    }
  }

  function selectTask(taskId, opts = {}) {
    const cleanId = taskId ? String(taskId) : null;
    const prevId = selectedId;
    const prevRequest = selectedRequest;
    if (cleanId !== deepLinkId) deepLinkId = null;
    selectedId = cleanId;
    const found = cleanId ? tasks.find((t) => t.task_id === cleanId &&
      (!opts.requestId || t.client_request_id === opts.requestId)) || null : null;
    selectedRequest = found?.client_request_id || null;
    if (selectedRequest) deepLinkId = null;
    if (prevId !== selectedId || prevRequest !== selectedRequest || opts.forceNotify) {
      renderList({ force: true });
      emitSelect(found);
    }
    return found;
  }

  function renderList(opts = {}) {
    if (destroyed) return;
    if (loadError && tasks.length === 0) {
      lastRenderedSignature = "";
      setChildren(
        listBodyEl,
        el(
          "div",
          { className: "gw-tasks-empty gw-tasks-empty--error", "data-testid": "tasks-list-error" },
          el("p", null, loadError),
          button("tasks-retry-btn", "重试", () => load({ channel: currentChannel, limit: currentLimit }))
        )
      );
      loadMoreBtn.hidden = true;
      return;
    }

    const filtered = getFilteredTasks();
    const sig = buildListSignature(filtered, selectedId, hasMore, loading);
    if (!opts.force && sig === lastRenderedSignature) {
      return;
    }
    lastRenderedSignature = sig;

    loadMoreBtn.hidden = !hasMore;
    loadMoreBtn.disabled = loading;
    loadMoreBtn.textContent = loading ? "加载中..." : "加载更多";

    if (filtered.length === 0) {
      setChildren(
        listBodyEl,
        el(
          "div",
          { className: "gw-tasks-empty", "data-testid": "tasks-list-empty" },
          loading ? "正在加载任务..." : "暂无匹配任务"
        )
      );
      return;
    }

    const nodes = filtered.map((t) => {
      const isSelected = isSelectedRow(t);
      const titleText = t.title || t.goal || t.task_id;
      const metaParts = [t.preset, t.project, t.model].filter(Boolean).join(" · ");
      const timeText = fmtRelativeTime(t.finished_at || t.created_at);

      return el(
        "button",
        {
          type: "button",
          role: "option",
          className: isSelected ? "gw-task-item is-selected" : "gw-task-item",
          "aria-selected": isSelected ? "true" : "false",
          "data-task-id": t.task_id,
          "data-testid": `task-item-${t.task_id}`,
          "data-request-id": t.client_request_id || "",
          onClick: () => selectTask(t.task_id, { forceNotify: true, requestId: t.client_request_id }),
        },
        div("gw-task-item__top",
          el("span", { className: "gw-task-item__title" }, titleText),
          el("span", { className: getStateBadgeClass(t.state) }, getStateLabel(t.state))
        ),
        div("gw-task-item__bottom",
          el("span", { className: "mono gw-task-item__id" }, t.task_id),
          t.baseline_status === "stale"
            ? el("span", { className: "gw-pill gw-pill--warn" }, "工作区已变化")
            : null,
          t.review_status === "pending_review"
            ? el("span", { className: "gw-pill gw-pill--warn" }, "待复审")
            : null
        ),
        div("gw-task-item__meta",
          el("span", null, metaParts || t.channel || "-"),
          el("span", null, timeText)
        )
      );
    });

    setChildren(listBodyEl, nodes);
  }

  function flushTasksSnapshot(snapshot) {
    if (destroyed) return;
    tasks = snapshot;
    if (selectedId) {
      const updated = tasks.find(isSelectedRow);
      if (updated) {
        const next = terminalPresentation(updated);
        // Only a known, unchanged terminal row can reuse the selected detail.
        // Running tasks may have new workflow steps without a new task revision.
        if (next === null || next !== lastSelectedTerminal) emitSelect(updated);
      }
    }
    renderList();
  }

  function applyTasksWithFreeze(nextTasks) {
    const snapshot = Array.isArray(nextTasks) ? [...nextTasks] : [];
    if (freezeManager && freezeManager.isFrozen().frozen) {
      // 冻结期间用单一变量覆盖待应用快照，解冻时仅消费最新一帧
      const shouldEnqueue = pendingFreezeTasks === null;
      pendingFreezeTasks = snapshot;
      if (shouldEnqueue) {
        freezeManager.enqueue(() => {
          const latest = pendingFreezeTasks;
          pendingFreezeTasks = null;
          if (latest !== null) flushTasksSnapshot(latest);
        });
      }
      return;
    }
    pendingFreezeTasks = null;
    flushTasksSnapshot(snapshot);
  }

  async function ensureDeepLinkTask(taskId, signal) {
    if (!taskId || destroyed) return;
    const existing = tasks.find((t) => t.task_id === taskId);
    if (existing) {
      selectTask(taskId, { forceNotify: true });
      return;
    }
    try {
      const res = await apiFetch(`/admin/api/tasks/${encodeURIComponent(taskId)}?channel=all`, {
        method: "GET",
        signal,
      });
      if (destroyed || taskId !== deepLinkId || signal?.aborted) return;
      const detail = res && res.task ? res.task : null;
      if (detail && detail.task_id) {
        if (!tasks.some((t) => t.task_id === detail.task_id)) {
          tasks = [detail, ...tasks];
        }
        renderList({ force: true });
        selectTask(detail.task_id, { forceNotify: true });
      }
    } catch (_err) {
      // 深链单查失败时不破坏主列表
    }
  }

  async function load(opts = {}) {
    if (destroyed) return;
    const ch = opts.channel !== undefined ? opts.channel : currentChannel;
    const lim = opts.limit !== undefined ? opts.limit : currentLimit;
    if (!opts.terminal || (ch || "gemini") !== currentChannel) lastPendingSnapshot = null;
    currentChannel = ch || "gemini";
    currentLimit = Math.min(500, Math.max(DEFAULT_LIMIT, Number(lim) || DEFAULT_LIMIT));

    if (activeAbort) {
      activeAbort.abort();
    }
    const controller = new AbortController();
    activeAbort = controller;
    const seq = ++loadSeq;

    loading = true;
    loadError = "";
    renderList();

    try {
      const channel = encodeURIComponent(currentChannel);
      const filter = statusFilter === "pending_review" ? "&review_status=pending_review" : "";
      const url = `/admin/api/tasks?channel=${channel}&limit=${currentLimit}&include_bundle=0${filter}`;
      const selection = selectedId;
      const requestId = selectedRequest;
      const identity = requestId ? `&client_request_id=${encodeURIComponent(requestId)}` : "";
      const request = { method: "GET", signal: controller.signal };
      // Terminal events are notifications, not complete task rows. A selected task may be off-page.
      const refreshDetail = opts.terminal && selection;
      const [listResult, detailResult] = await Promise.allSettled([
        apiFetch(url, request),
        refreshDetail
          ? apiFetch(`/admin/api/tasks/${encodeURIComponent(selection)}?channel=${channel}&include_bundle=0${identity}`, request)
          : null,
      ]);
      if (destroyed || seq !== loadSeq) return;

      const previous = tasks.find(isSelectedRow);
      const candidate = detailResult.value?.task;
      const detail = !requestId || candidate?.client_request_id === requestId ? candidate : null;
      if (listResult.status === "fulfilled") {
        tasks = Array.isArray(listResult.value?.tasks) ? listResult.value.tasks : [];
        hasMore = currentLimit < 500 && tasks.length >= currentLimit;
      } else {
        // A duplicate snapshot must be able to retry a failed filtered list read.
        lastPendingSnapshot = null;
        if (!detail || detail.task_id !== selection) throw listResult.reason;
      }
      loading = false;
      if (refreshDetail && detail?.task_id === selection) {
        const idx = tasks.findIndex((t) => t.task_id === selection && (!requestId || t.client_request_id === requestId));
        if (idx >= 0) {
          if (!(tasks[idx].revision > detail.revision)) tasks[idx] = { ...tasks[idx], ...detail };
        }
        else if (!filter || detail.review_status === "pending_review") tasks = [detail, ...tasks];
      }
      if (opts.terminal && (selection !== selectedId || requestId !== selectedRequest)) {
        if (previous && !tasks.some(isSelectedRow)) tasks = [previous, ...tasks];
        renderList();
        return;
      }

      if (deepLinkId && !refreshDetail) {
        const targetId = deepLinkId;
        await ensureDeepLinkTask(targetId, controller.signal);
      } else if (selectedId) {
        const current = tasks.find(isSelectedRow) || null;
        if (current) {
          emitSelect(current);
        } else if (tasks.length > 0) {
          selectTask(tasks[0].task_id, { forceNotify: true });
          return;
        } else {
          selectTask(null);
        }
      } else if (tasks.length > 0) {
        selectTask(tasks[0].task_id, { forceNotify: true });
        return;
      }

      renderList({ force: true });
    } catch (err) {
      if (destroyed || seq !== loadSeq || (err && err.name === "AbortError")) {
        return;
      }
      loading = false;
      loadError = (err && err.message) || "加载任务列表失败";
      renderList({ force: true });
    }
  }

  function setDeepLinkTask(taskId) {
    deepLinkId = taskId ? String(taskId) : null;
    if (!deepLinkId) return;
    const existing = tasks.find((t) => t.task_id === deepLinkId);
    if (existing) {
      selectTask(deepLinkId, { forceNotify: true });
    } else if (!loading) {
      ensureDeepLinkTask(deepLinkId, activeAbort ? activeAbort.signal : undefined);
    }
  }

  function moveSelection(delta) {
    const filtered = getFilteredTasks();
    if (filtered.length === 0) return null;
    const idx = filtered.findIndex(isSelectedRow);
    let nextIdx = 0;
    if (idx >= 0) {
      nextIdx = Math.max(0, Math.min(filtered.length - 1, idx + delta));
    }
    return selectTask(filtered[nextIdx].task_id, { forceNotify: true, requestId: filtered[nextIdx].client_request_id });
  }

  function matchesChannel(event) {
    const channel = event?.data?.channel || event?.channel;
    return !channel || currentChannel === "all" || currentChannel === channel;
  }

  function refreshTerminal() {
    const channel = currentChannel;
    const seq = loadSeq;
    const reload = () => {
      if (!destroyed && channel === currentChannel && seq === loadSeq) load({ terminal: true });
    };
    if (freezeManager?.isFrozen().frozen) freezeManager.enqueue(reload);
    else reload();
  }

  let unsubStore = null;
  let unsubCore = null;
  if (store && typeof store.subscribe === "function") {
    // StateEventBus publishes terminal notifications on core, not the tasks snapshot topic.
    unsubCore = store.subscribe("core", (event) => {
      if (matchesChannel(event) && (event?.op === "agent_task_terminal" || event?.type === "agent_task_terminal")) {
        lastPendingSnapshot = null;
        refreshTerminal();
      }
    });
    unsubStore = store.subscribe("tasks", (event) => {
      if (!matchesChannel(event)) return;
      const snapshot = event?.op === "snapshot" && Array.isArray(event.data?.tasks) ? event.data.tasks : null;
      if (event && statusFilter === "pending_review") {
        // The SSE snapshot isn't server-filtered or paginated. Its first change
        // still reloads the authoritative list; repeating that same snapshot does not.
        const signature = snapshot && snapshot.every(hasReviewVersion)
          ? JSON.stringify(snapshot.map(taskPresentation))
          : null;
        if (signature !== null && signature === lastPendingSnapshot) return;
        lastPendingSnapshot = signature;
        refreshTerminal();
        return;
      }
      const row = snapshot ? snapshot.find(isSelectedRow) : event?.data;
      if (event && (event.op === "agent_task_terminal" ||
          (isTerminalTask(row) && (event.op === "upsert" || !row.review_status)))) {
        refreshTerminal();
        return;
      }
      const st = store.getState();
      const storeTasks = st && st.data && Array.isArray(st.data.tasks) ? st.data.tasks : [];
      applyTasksWithFreeze(storeTasks);
    });
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    pendingFreezeTasks = null;
    if (activeAbort) {
      activeAbort.abort();
      activeAbort = null;
    }
    if (unsubCore) unsubCore();
    if (unsubStore) {
      unsubStore();
      unsubStore = null;
    }
    filters = null;
    setChildren(listBodyEl, null);
    setChildren(rootEl, null);
  }

  return {
    el: rootEl,
    load,
    selectTask,
    setDeepLinkTask,
    moveSelection,
    getTasks: () => [...tasks],
    getFilteredTasks,
    getSelectedTask: () => tasks.find(isSelectedRow) || null,
    getSelectedId: () => selectedId,
    destroy,
  };
}
