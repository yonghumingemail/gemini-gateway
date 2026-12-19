// IDE App Shell：Top Status Bar + Left Rail 导航 + Main Workspace 视图插槽
import { el, setChildren } from "../core/dom.js";
import { apiFetch } from "../core/http.js";

const NAV_ITEMS = [
  { id: "settings", label: "总览与设置", desc: "当前项目、权限开关、预设与安全策略" },
  { id: "tasks", label: "任务调度", desc: "任务调度与执行流" },
  { id: "monitor", label: "进程监控", desc: "进程监控与实时日志" },
];

function renderPlaceholderView(route, state) {
  const item = NAV_ITEMS.find((n) => n.id === route) || NAV_ITEMS[0];
  return el(
    "section",
    {
      className: "gw-view-placeholder gw-card",
      "data-testid": `placeholder-view-${route}`,
    },
    el(
      "div",
      { className: "gw-card__header" },
      el("h1", { className: "gw-card__title" }, `${item.label} 工作区`)
    ),
    el("p", null, item.desc),
    state.params && state.params.task
      ? el("p", { className: "mono", "data-testid": "deep-link-task" }, `深链任务: ${state.params.task}`)
      : null
  );
}

function getSseBadgeSpec(connectionState) {
  switch (connectionState) {
    case "connected":
      return { cls: "gw-pill gw-pill--ok", text: "SSE 已连接" };
    case "follower":
      return { cls: "gw-pill gw-pill--info", text: "SSE 从属同步" };
    case "connecting":
    case "reconnecting":
      return { cls: "gw-pill gw-pill--warn", text: "SSE 重连中" };
    case "auth_error":
      return { cls: "gw-pill gw-pill--danger", text: "鉴权失效" };
    default:
      return { cls: "gw-pill", text: "SSE 未连接" };
  }
}

export function createAppShell(deps = {}) {
  const { store, router, theme, toast, freezeManager, palette, views = {}, api = {} } = deps;

  let rootEl = null;
  let mainEl = null;
  let projectBadgeEl = null;
  let ssePillEl = null;
  let freezePillEl = null;
  let writeSwitchBtn = null;
  let execSwitchBtn = null;
  let themeBtn = null;
  const navButtons = new Map();
  const unsubs = [];

  let activeViewHandle = null;
  let activeRoute = null;
  let writeEnabled = false;
  let execArmed = false;

  async function handleToggleWrite() {
    if (writeSwitchBtn?.disabled) return;
    const next = !writeEnabled;
    try {
      let res = null;
      if (typeof api.setAllowWrite === "function") {
        await api.setAllowWrite(next);
      } else {
        res = await apiFetch("/admin/api/action", {
          method: "POST",
          body: { op: "toggle_write", enabled: next, channel: "gemini" },
        });
      }
      writeEnabled = res && typeof res.allow_write === "boolean" ? res.allow_write : next;
      syncSwitches();
      if (toast) toast.success(writeEnabled ? "已开启全局写权限" : "已关闭全局写权限");
    } catch (err) {
      if (toast) toast.error(err && err.message ? err.message : "切换写权限失败");
    }
  }

  async function handleToggleExec() {
    if (execSwitchBtn?.disabled) return;
    const next = !execArmed;
    try {
      let res = null;
      if (typeof api.setExecArmed === "function") {
        await api.setExecArmed(next);
      } else {
        res = await apiFetch("/admin/api/action", {
          method: "POST",
          body: { op: next ? "exec_arm" : "exec_disarm", channel: "gemini" },
        });
      }
      execArmed = res && typeof res.exec_armed === "boolean" ? res.exec_armed : next;
      syncSwitches();
      if (toast) toast.warn(execArmed ? "已解除命令执行锁定" : "已触发命令执行急停");
    } catch (err) {
      if (toast) toast.error(err && err.message ? err.message : "切换执行开关失败");
    }
  }

  function syncSwitches() {
    if (writeSwitchBtn) {
      writeSwitchBtn.setAttribute("aria-checked", writeEnabled ? "true" : "false");
    }
    if (execSwitchBtn) {
      execSwitchBtn.setAttribute("aria-checked", execArmed ? "true" : "false");
    }
  }

  function syncLiveState(live) {
    if (!live || typeof live !== "object") return;
    const projName = live.current_project || live.project_name;
    if (projectBadgeEl && projName) {
      projectBadgeEl.textContent = String(projName);
    }
    if (typeof live.allow_write === "boolean") {
      if (writeSwitchBtn) writeSwitchBtn.disabled = false;
      writeEnabled = live.allow_write;
    }
    if (typeof live.exec_armed === "boolean") {
      if (execSwitchBtn) execSwitchBtn.disabled = false;
      execArmed = live.exec_armed;
    }
    syncSwitches();
  }

  function syncSsePill(connectionState) {
    if (!ssePillEl) return;
    const spec = getSseBadgeSpec(connectionState);
    ssePillEl.className = spec.cls;
    ssePillEl.textContent = spec.text;
  }

  function syncFreezePill(status) {
    if (!freezePillEl || !status) return;
    if (status.frozen || status.pendingCount > 0) {
      freezePillEl.className = "gw-pill gw-pill--warn";
      freezePillEl.textContent = `已暂停更新（${status.pendingCount} 条待同步）`;
    } else {
      freezePillEl.className = "gw-pill";
      freezePillEl.textContent = "实时同步中";
    }
  }

  function syncThemeButton(themeState) {
    if (!themeBtn || !themeState) return;
    const labels = { light: "浅色", dark: "深色", system: "跟随系统" };
    themeBtn.textContent = `主题: ${labels[themeState.mode] || themeState.mode}`;
  }

  function renderWorkspace(routeState) {
    if (!mainEl) return;
    const route = routeState.route;
    if (activeViewHandle && typeof activeViewHandle.unmount === "function") {
      activeViewHandle.unmount();
    }
    activeViewHandle = null;
    activeRoute = route;

    for (const [id, btn] of navButtons.entries()) {
      if (id === route) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    }

    const viewDef = views[route];
    if (viewDef && typeof viewDef.mount === "function") {
      setChildren(mainEl, null);
      activeViewHandle = viewDef.mount(mainEl, { store, router, theme, toast, freezeManager, palette, routeState }) || null;
      return;
    }
    setChildren(mainEl, renderPlaceholderView(route, routeState));
  }

  function mount(targetEl) {
    rootEl = targetEl;
    if (router.getState().channel !== "gemini") {
      router.setChannel("gemini");
      store?.switchChannel?.("gemini");
    }
    const initialRoute = router.getState();

    projectBadgeEl = el("span", { className: "gw-badge mono", "data-testid": "current-project-badge" }, "未选择项目");
    ssePillEl = el("span", { className: "gw-pill", "data-testid": "sse-status-pill" }, "SSE 未连接");
    freezePillEl = el(
      "button",
      {
        type: "button",
        className: "gw-pill",
        "data-testid": "freeze-status-pill",
        onClick: () => {
          if (!freezeManager) return;
          const locked = freezeManager.toggleManualLock();
          if (!locked) freezeManager.flush(true);
        },
      },
      "实时同步中"
    );

    writeSwitchBtn = el(
      "button",
      {
        type: "button",
        role: "switch",
        disabled: Boolean(store),
        "aria-checked": "false",
        "aria-label": "全局写权限",
        className: "gw-switch__btn",
        "data-testid": "toggle-allow-write",
        onClick: handleToggleWrite,
      },
      el("span", { className: "gw-switch__thumb" })
    );

    execSwitchBtn = el(
      "button",
      {
        type: "button",
        role: "switch",
        disabled: Boolean(store),
        "aria-checked": "false",
        "aria-label": "命令执行开关",
        className: "gw-switch__btn gw-switch__btn--danger",
        "data-testid": "toggle-exec-armed",
        onClick: handleToggleExec,
      },
      el("span", { className: "gw-switch__thumb" })
    );

    themeBtn = el(
      "button",
      {
        type: "button",
        className: "gw-btn gw-btn--sm",
        "data-testid": "theme-toggle-btn",
        onClick: () => theme && theme.cycleTheme(),
      },
      "主题: 跟随系统"
    );

    const topbar = el(
      "header",
      { className: "gw-topbar" },
      el(
        "div",
        { className: "gw-topbar__inner" },
        el(
          "div",
          { className: "gw-topbar__left" },
          el("span", { className: "gw-brand" }, "Gateway 控制台")
        ),
        el(
          "div",
          { className: "gw-topbar__right" },
          ssePillEl,
          el(
            "button",
            {
              type: "button",
              className: "gw-btn gw-btn--sm",
              "data-testid": "open-palette-btn",
              onClick: () => palette && palette.open(),
            },
            "Ctrl+K"
          ),
          themeBtn
        )
      )
    );

    const navList = el(
      "nav",
      { className: "gw-nav", "aria-label": "主导航" },
      NAV_ITEMS.map((item) => {
        const btn = el(
          "button",
          {
            type: "button",
            className: "gw-nav__item",
            "data-testid": `nav-${item.id}`,
            onClick: () => router.navigate(`#${item.id}`),
          },
          el("span", null, item.label)
        );
        navButtons.set(item.id, btn);
        return btn;
      })
    );

    const railControls = el(
      "div",
      { className: "gw-rail__controls" },
      projectBadgeEl,
      el("label", { className: "gw-switch" }, el("span", null, "写权限"), writeSwitchBtn),
      el("label", { className: "gw-switch" }, el("span", null, "执行急停"), execSwitchBtn),
      freezePillEl
    );

    const rail = el(
      "aside",
      { className: "gw-rail" },
      el("div", { className: "gw-rail__inner" }, navList, railControls)
    );
    mainEl = el("main", { className: "gw-main", "data-testid": "workspace-slot" });

    const shell = el("div", { className: "gw-shell", "data-testid": "gw-app-shell" }, topbar, rail, mainEl);
    setChildren(rootEl, shell);

    if (router) {
      unsubs.push(router.subscribe((st) => renderWorkspace(st)));
      renderWorkspace(initialRoute);
    }
    if (theme) {
      unsubs.push(theme.subscribe((st) => syncThemeButton(st)));
      syncThemeButton(theme.getTheme());
    }
    if (freezeManager) {
      unsubs.push(freezeManager.subscribe((st) => syncFreezePill(st)));
      syncFreezePill(freezeManager.getStatus());
    }
    if (store) {
      unsubs.push(store.subscribe("connection", (st) => syncSsePill(st.connectionState)));
      unsubs.push(
        store.subscribe("live_state", (env) => {
          const apply = () => syncLiveState(env?.data);
          if (freezeManager) freezeManager.enqueue(apply);
          else apply();
        })
      );
      const st = store.getState();
      syncSsePill(st.connectionState);
      if (st.data && st.data.live_state) syncLiveState(st.data.live_state);
    }

    return shell;
  }

  function destroy() {
    while (unsubs.length > 0) {
      const fn = unsubs.pop();
      fn();
    }
    if (activeViewHandle && typeof activeViewHandle.unmount === "function") {
      activeViewHandle.unmount();
    }
    activeViewHandle = null;
    activeRoute = null;
    navButtons.clear();
    if (rootEl) setChildren(rootEl, null);
    rootEl = null;
    mainEl = null;
  }

  return {
    mount,
    destroy,
    getActiveRoute: () => activeRoute,
  };
}
