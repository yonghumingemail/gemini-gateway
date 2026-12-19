// Hash 路由器：支持 #tasks / #monitor / #settings 及深链 #task=<id>

export const VALID_ROUTES = ["tasks", "monitor", "settings"];
export const VALID_CHANNELS = ["gemini", "chatgpt", "all"];

export function parseHash(rawHash, defaultRoute = "tasks") {
  const cleaned = String(rawHash || "").replace(/^#/, "").trim();
  if (!cleaned) {
    return { route: defaultRoute, params: {}, hash: `#${defaultRoute}` };
  }

  // 深链快捷格式：#task=<id>
  if (cleaned.startsWith("task=")) {
    const rawId = cleaned.slice(5);
    let taskId;
    try {
      taskId = decodeURIComponent(rawId);
    } catch (_err) {
      // 畸形百分号编码回退原串，防止 SPA 初始化崩溃
      taskId = rawId;
    }
    return {
      route: "tasks",
      params: taskId ? { task: taskId } : {},
      hash: `#${cleaned}`,
    };
  }

  const [pathPart, queryPart = ""] = cleaned.split("?");
  const candidate = pathPart.split("/")[0].trim();
  const route = VALID_ROUTES.includes(candidate) ? candidate : defaultRoute;
  const params = {};
  if (queryPart) {
    const sp = new URLSearchParams(queryPart);
    for (const [k, v] of sp.entries()) {
      params[k] = v;
    }
  }
  return { route, params, hash: `#${cleaned}` };
}

function readInitialChannel(defaultChannel) {
  try {
    const search = (typeof window !== "undefined" && window.location && window.location.search) || "";
    const sp = new URLSearchParams(search);
    const ch = sp.get("channel");
    if (ch && VALID_CHANNELS.includes(ch)) {
      return ch;
    }
  } catch (_err) {
    // 忽略无效 search
  }
  return VALID_CHANNELS.includes(defaultChannel) ? defaultChannel : "gemini";
}

export function createRouter(options = {}) {
  const defaultRoute = VALID_ROUTES.includes(options.defaultRoute) ? options.defaultRoute : "tasks";
  const initialHash =
    options.initialHash !== undefined
      ? options.initialHash
      : (typeof window !== "undefined" && window.location && window.location.hash) || "";

  let parsed = parseHash(initialHash, defaultRoute);
  let channel = readInitialChannel(options.defaultChannel || "gemini");
  const listeners = new Set();
  let destroyed = false;

  function snapshot() {
    return {
      route: parsed.route,
      params: { ...parsed.params },
      channel,
      hash: parsed.hash,
    };
  }

  function emit() {
    const state = snapshot();
    for (const fn of Array.from(listeners)) {
      fn(state);
    }
  }

  function applyHash(nextHash) {
    const normalized = String(nextHash || "").startsWith("#") ? String(nextHash) : `#${nextHash}`;
    const nextParsed = parseHash(normalized, defaultRoute);
    const changed =
      nextParsed.route !== parsed.route ||
      nextParsed.hash !== parsed.hash ||
      JSON.stringify(nextParsed.params) !== JSON.stringify(parsed.params);
    parsed = nextParsed;
    if (changed) {
      emit();
    }
  }

  function onHashChange() {
    if (destroyed) return;
    const h = (typeof window !== "undefined" && window.location && window.location.hash) || "";
    applyHash(h);
  }

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("hashchange", onHashChange);
  }

  return {
    navigate(hash) {
      if (destroyed) return;
      const normalized = String(hash || "").startsWith("#") ? String(hash) : `#${hash || defaultRoute}`;
      if (typeof window !== "undefined" && window.location) {
        try {
          window.location.hash = normalized;
        } catch (_err) {
          // 某些只读 location 环境下允许继续更新内部状态
        }
      }
      applyHash(normalized);
    },
    setChannel(nextChannel) {
      if (destroyed) return;
      if (!VALID_CHANNELS.includes(nextChannel) || nextChannel === channel) {
        return;
      }
      channel = nextChannel;
      emit();
    },
    getState() {
      return snapshot();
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
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener("hashchange", onHashChange);
      }
      listeners.clear();
    },
  };
}
