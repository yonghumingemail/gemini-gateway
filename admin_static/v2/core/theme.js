// 零 FOUC 主题管理器：light / dark / system + matchMedia 动态响应

export const VALID_THEMES = ["light", "dark", "system"];
const DEFAULT_STORAGE_KEY = "gw_v2_theme";

function getThemeTarget() {
  if (typeof document === "undefined") return null;
  return document.documentElement || document.body || null;
}

export function createThemeManager(options = {}) {
  const storageKey = options.storageKey || DEFAULT_STORAGE_KEY;
  const listeners = new Set();
  let destroyed = false;

  const mql =
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-color-scheme: dark)")
      : null;

  const fallbackMode = VALID_THEMES.includes(options.defaultMode) ? options.defaultMode : "system";
  let mode = fallbackMode;
  try {
    const saved = typeof localStorage !== "undefined" ? localStorage.getItem(storageKey) : null;
    if (saved && VALID_THEMES.includes(saved)) {
      mode = saved;
    }
  } catch (_err) {
    // 隐私模式或禁用存储时回落到默认模式
  }

  function resolveTheme(currentMode) {
    if (currentMode === "light" || currentMode === "dark") {
      return currentMode;
    }
    return mql && mql.matches ? "dark" : "light";
  }

  function applyTheme() {
    const resolved = resolveTheme(mode);
    const target = getThemeTarget();
    if (target) {
      target.setAttribute("data-theme", resolved);
      if (target.dataset) {
        target.dataset.themeMode = mode;
      }
    }
    return { mode, resolved };
  }

  function emit(state) {
    for (const fn of Array.from(listeners)) {
      fn(state);
    }
  }

  function onMediaChange() {
    if (destroyed || mode !== "system") return;
    const state = applyTheme();
    emit(state);
  }

  if (mql && typeof mql.addEventListener === "function") {
    mql.addEventListener("change", onMediaChange);
  }

  // 首帧同步应用
  applyTheme();

  return {
    getTheme() {
      return { mode, resolved: resolveTheme(mode) };
    },
    setTheme(nextMode) {
      if (destroyed) return this.getTheme();
      if (!VALID_THEMES.includes(nextMode)) {
        return this.getTheme();
      }
      mode = nextMode;
      try {
        if (typeof localStorage !== "undefined") {
          localStorage.setItem(storageKey, mode);
        }
      } catch (_err) {
        // 忽略存储异常
      }
      const state = applyTheme();
      emit(state);
      return state;
    },
    cycleTheme() {
      const idx = VALID_THEMES.indexOf(mode);
      const next = VALID_THEMES[(idx + 1) % VALID_THEMES.length];
      return this.setTheme(next);
    },
    subscribe(fn) {
      if (typeof fn !== "function") return () => {};
      listeners.add(fn);
      return () => {
        listeners.delete(fn);
      };
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      if (mql && typeof mql.removeEventListener === "function") {
        mql.removeEventListener("change", onMediaChange);
      }
      listeners.clear();
    },
  };
}
