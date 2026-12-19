// Tasks Diff 审阅工作台主入口：主从分栏 IDE 布局、Tab 切换、键盘上下切换任务与完整生命周期管理
import { el, div, button, setChildren } from "../../core/dom.js";
import { createTaskList } from "./task_list.js";
import { createDiffViewer } from "./diff_viewer.js";
import { createWorkflowPanel } from "./workflow_panel.js";
import { openDispatchModal } from "./dispatch_modal.js";

const EDITABLE_TAGS = new Set(["INPUT", "TEXTAREA", "SELECT"]);

export function createTasksView(initialCtx = {}) {
  let ctx = { ...initialCtx };
  let containerEl = null;
  let rootEl = null;
  let taskList = null;
  let diffViewer = null;
  let workflowPanel = null;
  let activeTab = "diff";
  let currentChannel = "gemini";
  let selectedTask = null;
  let destroyed = false;

  let diffTabBtn = null;
  let workflowTabBtn = null;
  let summaryTitleEl = null;
  let summaryMetaEl = null;

  function syncTabUi() {
    if (!diffTabBtn || !workflowTabBtn || !diffViewer || !workflowPanel) return;
    const isDiff = activeTab === "diff";
    diffTabBtn.setAttribute("aria-selected", isDiff ? "true" : "false");
    workflowTabBtn.setAttribute("aria-selected", isDiff ? "false" : "true");
    diffViewer.el.hidden = !isDiff;
    workflowPanel.el.hidden = isDiff;
  }

  function loadDetailForSelected(task) {
    selectedTask = task || null;
    if (summaryTitleEl) {
      summaryTitleEl.textContent = task ? task.title || task.goal || task.task_id : "未选择任务";
    }
    if (summaryMetaEl) {
      summaryMetaEl.textContent = task
        ? [task.task_id, task.preset, task.project, task.model, task.state].filter(Boolean).join(" · ")
        : "从左侧列表选择任务以查看变更对比或工作流";
    }

    if (!task || !task.task_id) {
      if (diffViewer) diffViewer.clear();
      if (workflowPanel) workflowPanel.clear();
      return;
    }

    if (activeTab === "diff") {
      diffViewer.load(task.task_id, { channel: currentChannel, relPath: "", requestId: task.client_request_id, baseline: task.baseline_status });
    } else {
      workflowPanel.load(task, { channel: currentChannel });
    }
  }

  function switchTab(nextTab) {
    if (activeTab === nextTab) return;
    activeTab = nextTab;
    syncTabUi();
    if (selectedTask && selectedTask.task_id) {
      if (activeTab === "diff") {
        diffViewer.load(selectedTask.task_id, { channel: currentChannel, relPath: "", requestId: selectedTask.client_request_id, baseline: selectedTask.baseline_status });
      } else {
        workflowPanel.load(selectedTask, { channel: currentChannel });
      }
    }
  }

  function onKeyDown(e) {
    if (destroyed || !taskList || !e) return;
    const target = e.target;
    const tag = target && target.tagName ? String(target.tagName).toUpperCase() : "";
    if (EDITABLE_TAGS.has(tag) || (target && target.isContentEditable)) {
      return;
    }
    if (e.key === "ArrowDown" || e.key === "j") {
      if (typeof e.preventDefault === "function") e.preventDefault();
      taskList.moveSelection(1);
    } else if (e.key === "ArrowUp" || e.key === "k") {
      if (typeof e.preventDefault === "function") e.preventDefault();
      taskList.moveSelection(-1);
    }
  }

  function mount(targetContainer, routeStateOrCtx) {
    if (!targetContainer) {
      throw new Error("createTasksView.mount 需要有效的容器元素");
    }
    if (rootEl) {
      destroy();
    }
    destroyed = false;
    containerEl = targetContainer;

    // 兼容 shell.js 传入 { store, router, theme, toast, freezeManager, palette, routeState } 或直接传入 routeState
    let routeState = routeStateOrCtx || {};
    if (
      routeStateOrCtx &&
      typeof routeStateOrCtx === "object" &&
      ("routeState" in routeStateOrCtx || "store" in routeStateOrCtx || "router" in routeStateOrCtx)
    ) {
      ctx = { ...ctx, ...routeStateOrCtx };
      routeState = routeStateOrCtx.routeState || {};
    }

    currentChannel = routeState.channel || (ctx.router && ctx.router.getState().channel) || "gemini";
    const deepTaskId = routeState.params && routeState.params.task ? String(routeState.params.task) : null;

    taskList = createTaskList({
      store: ctx.store || null,
      freezeManager: ctx.freezeManager || null,
      channel: currentChannel,
      onSelect: (task) => loadDetailForSelected(task),
    });

    diffViewer = createDiffViewer({ channel: currentChannel });
    workflowPanel = createWorkflowPanel({
      toast: ctx.toast || null,
      channel: currentChannel,
      onTaskMutated: () => {
        if (taskList) taskList.load({ channel: currentChannel });
      },
    });

    summaryTitleEl = el("h2", { className: "gw-tasks-detail__title", "data-testid": "tasks-detail-title" }, "未选择任务");
    summaryMetaEl = el("div", { className: "gw-tasks-detail__meta mono", "data-testid": "tasks-detail-meta" }, "从左侧列表选择任务以查看变更对比或工作流");

    diffTabBtn = button("tab-diff", "变更对比",
      () => switchTab("diff"), { role: "tab", className: "gw-tasks-tab-btn", "aria-selected": "true" });

    workflowTabBtn = button("tab-workflow", "工作流与日志",
      () => switchTab("workflow"), { role: "tab", className: "gw-tasks-tab-btn", "aria-selected": "false" });

    const dispatchBtn = button("tasks-dispatch-btn", "派发任务", () => {
      openDispatchModal({
        channel: currentChannel,
        toast: ctx.toast || null,
        onDispatched: (res) => {
          if (taskList) {
            if (res && res.task_id) taskList.setDeepLinkTask(res.task_id);
            taskList.load({ channel: currentChannel });
          }
        },
      });
    }, { variant: "primary" });

    const refreshBtn = button("tasks-refresh-btn", "刷新", () => taskList && taskList.load({ channel: currentChannel }));

    const topHeader = div("gw-tasks-topbar",
      div("gw-tasks-topbar__left", el("h1", { className: "gw-tasks-heading" }, "任务工作台")),
      div("gw-tasks-topbar__actions", refreshBtn, dispatchBtn)
    );

    const detailPane = el(
      "section",
      { className: "gw-tasks-detail-pane", "data-testid": "tasks-detail-pane" },
      div("gw-tasks-detail__header",
        div("gw-tasks-detail__summary", summaryTitleEl, summaryMetaEl),
        el("div", { className: "gw-tasks-tabs", role: "tablist", "aria-label": "任务详情视图" }, diffTabBtn, workflowTabBtn)
      ),
      div("gw-tasks-detail__body", diffViewer.el, workflowPanel.el)
    );

    rootEl = el(
      "div",
      {
        className: "gw-tasks-workbench",
        tabindex: "0",
        "data-testid": "tasks-workbench",
        onKeydown: onKeyDown,
      },
      topHeader,
      div("gw-tasks-split", taskList.el, detailPane)
    );

    syncTabUi();
    setChildren(containerEl, rootEl);

    if (deepTaskId) {
      taskList.setDeepLinkTask(deepTaskId);
    }
    taskList.load({ channel: currentChannel });

    return {
      update,
      destroy,
      unmount: destroy,
    };
  }

  function update(routeState = {}) {
    if (destroyed || !rootEl) return;
    const nextChannel = routeState.channel || currentChannel;
    const channelChanged = nextChannel !== currentChannel;
    currentChannel = nextChannel;
    const deepTaskId = routeState.params && routeState.params.task ? String(routeState.params.task) : null;
    if (deepTaskId && taskList) {
      taskList.setDeepLinkTask(deepTaskId);
    }
    if (channelChanged && taskList) {
      taskList.load({ channel: currentChannel });
    }
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    if (rootEl) {
      rootEl.removeEventListener("keydown", onKeyDown);
    }
    if (taskList) {
      taskList.destroy();
      taskList = null;
    }
    if (diffViewer) {
      diffViewer.destroy();
      diffViewer = null;
    }
    if (workflowPanel) {
      workflowPanel.destroy();
      workflowPanel = null;
    }
    if (containerEl) {
      setChildren(containerEl, null);
      containerEl = null;
    }
    rootEl = null;
    selectedTask = null;
    diffTabBtn = null;
    workflowTabBtn = null;
    summaryTitleEl = null;
    summaryMetaEl = null;
  }

  return {
    mount,
    update,
    destroy,
    unmount: destroy,
  };
}
