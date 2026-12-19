// Gateway 控制台 v2 零构建 ESM 装配入口
import { setAuthExpiredHandler, apiFetch } from "./core/http.js";
import { createRouter } from "./core/router.js";
import { createThemeManager } from "./core/theme.js";
import { FreezeManager } from "./store/freeze_manager.js";
import { RealtimeStore } from "./store/realtime_store.js";
import { ToastManager } from "./components/toast.js";
import { createCommandPalette } from "./components/command_palette.js";
import { createAppShell } from "./components/shell.js";
import { createTasksView } from "./features/tasks/index.js";
import { createMonitorView } from "./features/monitor/index.js";
import { createSettingsView } from "./features/settings/index.js";

export function mountApp(rootEl, deps = {}) {
  if (!rootEl) {
    throw new Error("mountApp 需要有效的挂载根节点");
  }

  const router = deps.router || createRouter({ defaultRoute: "settings" });
  const theme = deps.theme || createThemeManager({ defaultMode: "light" });
  const toast = deps.toast || new ToastManager();
  const freezeManager = deps.freezeManager || new FreezeManager();
  freezeManager.bindDomGuards();

  const store =
    deps.store ||
    new RealtimeStore({
      channel: router.getState().channel,
      enableLeaderElection: deps.enableLeaderElection !== false,
      onAuthError: () => {
        toast.error("登录态已失效，请刷新页面重新登录");
      },
    });

  setAuthExpiredHandler(() => {
    toast.error("登录状态已过期，请重新登录");
  });

  const palette =
    deps.palette ||
    createCommandPalette({
      getItems: () => {
        const items = [
          { id: "nav-tasks", label: "跳转到 任务调度", category: "导航", action: () => router.navigate("#tasks") },
          { id: "nav-monitor", label: "跳转到 进程监控", category: "导航", action: () => router.navigate("#monitor") },
          { id: "nav-settings", label: "跳转到 系统设置", category: "导航", action: () => router.navigate("#settings") },
          { id: "theme-cycle", label: "切换主题 (浅色/深色/系统)", category: "外观", action: () => theme.cycleTheme() },
        ];
        const live = store.getState().data.live_state;
        const projects = live && Array.isArray(live.projects) ? live.projects : [];
        for (const proj of projects) {
          items.push({
            id: `proj-${proj}`,
            label: `切换项目: ${proj}`,
            category: "项目",
            action: () => {
              if (typeof deps.onSelectProject === "function") {
                deps.onSelectProject(proj);
                return;
              }
              const ch = router.getState().channel;
              apiFetch("/admin/api/action", {
                method: "POST",
                body: { op: "switch", name: proj, channel: ch },
              })
                .then((res) => {
                  if (res && res.snapshot && typeof store._applyEnvelope === "function") {
                    store._applyEnvelope({
                      v: 1,
                      channel: ch,
                      topic: "live_state",
                      op: "snapshot",
                      data: res.snapshot,
                    });
                  }
                  toast.success(`已切换项目: ${proj}`);
                })
                .catch((err) => {
                  toast.error(err && err.message ? err.message : `切换项目失败: ${proj}`);
                });
            },
          });
        }
        return items;
      },
    });

  const defaultViews = {
    tasks: createTasksView({ store, router, theme, toast, freezeManager, palette }),
    monitor: createMonitorView({ store, router, theme, toast, freezeManager, palette }),
    settings: createSettingsView({ store, router, theme, toast, freezeManager, palette }),
  };

  const shell = createAppShell({
    store,
    router,
    theme,
    toast,
    freezeManager,
    palette,
    views: { ...defaultViews, ...(deps.views || {}) },
    api: deps.api || {},
  });

  shell.mount(rootEl);

  if (deps.autoStart !== false) {
    store.start();
  }

  return {
    router,
    theme,
    toast,
    freezeManager,
    store,
    palette,
    shell,
    destroy() {
      setAuthExpiredHandler(null);
      store.stop();
      shell.destroy();
      palette.destroy();
      freezeManager.destroy();
      toast.destroy();
      theme.destroy();
      router.destroy();
    },
  };
}

export function mountAdminV2() {
  const root = typeof document !== "undefined" ? document.getElementById("gw-v2-root") : null;
  if (!root) return null;
  return mountApp(root);
}

if (typeof document !== "undefined") {
  const autoRoot = document.getElementById("gw-v2-root");
  if (autoRoot) {
    mountApp(autoRoot);
  }
}
