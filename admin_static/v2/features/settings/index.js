// Settings 配置中心工作台：统一子标签导航与视图生命周期管理
import { el, choiceButtons, setChildren } from "../../core/dom.js";
import { createProjectsPanel } from "./projects_panel.js";
import { createVerifyPanel } from "./verify_panel.js";
import { createCliPresetsPanel } from "./cli_presets_panel.js";
import { createWorkflowsPanel } from "./workflows_panel.js";
import { createBackupsOauthPanel } from "./backups_oauth_panel.js";

const SETTINGS_TABS = [
  { id: "projects", label: "项目与权限", create: createProjectsPanel },
  { id: "verify", label: "验收预设", create: createVerifyPanel },
  { id: "cli", label: "CLI 预设", create: createCliPresetsPanel },
  { id: "workflows", label: "团队预设", create: createWorkflowsPanel },
  { id: "backups", label: "备份与 OAuth", create: createBackupsOauthPanel },
];

function resolveTabId(routeState) {
  const raw = routeState && routeState.params && routeState.params.tab ? String(routeState.params.tab) : "";
  return SETTINGS_TABS.some((t) => t.id === raw) ? raw : SETTINGS_TABS[0].id;
}

export function createSettingsView(initialCtx = {}) {
  let ctx = { ...initialCtx };
  let containerEl = null;
  let bodySlotEl = null;
  let activeTabId = SETTINGS_TABS[0].id;
  let activePanel = null;
  let destroyed = false;
  let tabs = null;
  let activeState = {};

  function openSettingsTab(id) {
    if (ctx.routeState && ctx.router?.navigate) ctx.router.navigate("#settings?tab=" + id);
    else mountPanel(id);
  }

  function mountPanel(tabId) {
    if (!bodySlotEl || destroyed) return;
    if (activePanel && typeof activePanel.destroy === "function") {
      activePanel.destroy();
    }
    activePanel = null;
    activeTabId = SETTINGS_TABS.some((t) => t.id === tabId) ? tabId : SETTINGS_TABS[0].id;

    tabs?.select(activeTabId);

    const spec = SETTINGS_TABS.find((t) => t.id === activeTabId) || SETTINGS_TABS[0];
    activePanel = spec.create({ ...ctx, routeState: activeState, openSettingsTab });
    activePanel.mount(bodySlotEl);
  }

  function mount(container, routeStateOrCtx = {}) {
    // 兼容 shell.js 传入 { store, router, ..., routeState } 以及测试直接传入 routeState
    let routeState = routeStateOrCtx;
    if (routeStateOrCtx && typeof routeStateOrCtx === "object" && ("store" in routeStateOrCtx || "routeState" in routeStateOrCtx)) {
      ctx = { ...ctx, ...routeStateOrCtx };
      routeState = routeStateOrCtx.routeState || {};
    }

    activeState = routeState;
    destroyed = false;
    containerEl = container;
    activeTabId = resolveTabId(routeState);

    tabs = choiceButtons(SETTINGS_TABS, activeTabId, openSettingsTab,
      { prefix: "settings-tab-", className: "gw-settings__tab", role: "tab" });
    const tabsNav = el("div", { className: "gw-settings__tabs", role: "tablist", "aria-label": "配置中心分类" }, tabs.nodes);

    bodySlotEl = el("div", { className: "gw-settings__panel-slot", "data-testid": "settings-panel-slot" });

    const root = el(
      "section",
      { className: "gw-settings", "data-testid": "settings-view" },
      el(
        "div",
        { className: "gw-settings__header" },
        el("h1", { className: "gw-card__title" }, "控制台总览与设置"),
        tabsNav
      ),
      bodySlotEl
    );

    setChildren(containerEl, root);
    mountPanel(activeTabId);

    return {
      update,
      unmount: destroy,
      destroy,
    };
  }

  function update(routeState = {}) {
    if (destroyed) return;
    const nextTab = routeState && routeState.params && routeState.params.tab ? resolveTabId(routeState) : activeTabId;
    if (nextTab !== activeTabId) {
      mountPanel(nextTab);
    } else if (activePanel && typeof activePanel.update === "function") {
      activePanel.update(routeState);
    }
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    if (activePanel && typeof activePanel.destroy === "function") {
      activePanel.destroy();
    }
    activePanel = null;
    tabs = null;
    if (containerEl) setChildren(containerEl, null);
    containerEl = null;
    bodySlotEl = null;
  }

  return {
    mount,
    update,
    destroy,
  };
}
