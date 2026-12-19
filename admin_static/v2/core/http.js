// 统一 HTTP 客户端：CSRF 头、AbortSignal 与超时、error_envelope 解析与 401 防重入回调

export class ApiError extends Error {
  constructor(code, message, status = 0, payload = null) {
    super(message || code || "请求失败");
    this.name = "ApiError";
    this.code = String(code || "INTERNAL_ERROR");
    this.status = Number(status) || 0;
    this.payload = payload;
  }
}

let authExpiredHandler = null;
let authExpiredNotified = false;

export function setAuthExpiredHandler(fn) {
  authExpiredHandler = typeof fn === "function" ? fn : null;
  authExpiredNotified = false;
}

export function resetAuthExpiredGuard() {
  authExpiredNotified = false;
}

function notifyAuthExpired(err) {
  if (authExpiredNotified) return;
  authExpiredNotified = true;
  if (typeof authExpiredHandler === "function") {
    authExpiredHandler(err);
  }
}

export function createLinkedRequestController(externalSignal, timeoutMs) {
  const hasTimeout = typeof timeoutMs === "number" && timeoutMs > 0;
  const controller = new AbortController();
  let timerId = null;

  const onExternalAbort = () => {
    controller.abort(externalSignal.reason);
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason);
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  if (hasTimeout) {
    timerId = setTimeout(() => {
      const timeoutErr = new Error(`请求超时 (${timeoutMs}ms)`);
      timeoutErr.name = "TimeoutError";
      controller.abort(timeoutErr);
    }, timeoutMs);
  }

  return {
    controller,
    signal: controller.signal,
    cleanup() {
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    },
  };
}

export async function apiFetch(url, opts = {}) {
  const {
    method = "GET",
    headers = {},
    body,
    signal: externalSignal,
    timeoutMs = 15000,
    credentials = "same-origin",
    ...rest
  } = opts;

  const mergedHeaders = {
    "X-Gateway-CSRF": "1",
    "X-Requested-With": "fetch",
    ...headers,
  };

  let finalBody = body;
  if (
    body !== undefined &&
    body !== null &&
    typeof body === "object" &&
    !(typeof FormData !== "undefined" && body instanceof FormData) &&
    !(body instanceof Uint8Array)
  ) {
    if (!mergedHeaders["Content-Type"] && !mergedHeaders["content-type"]) {
      mergedHeaders["Content-Type"] = "application/json";
    }
    finalBody = JSON.stringify(body);
  }

  const { signal, cleanup } = externalSignal || (typeof timeoutMs === "number" && timeoutMs > 0)
    ? createLinkedRequestController(externalSignal, timeoutMs)
    : { signal: undefined, cleanup: () => {} };

  try {
    const res = await fetch(url, {
      ...rest,
      method,
      headers: mergedHeaders,
      body: finalBody,
      credentials,
      signal,
    });

    let payload = null;
    let parseErr = null;
    if (res.status !== 204) {
      try {
        if (typeof res.json === "function") {
          payload = await res.json();
        }
      } catch (err) {
        parseErr = err;
        payload = null;
      }
    }

    if (res.status === 401) {
      const code = (payload && payload.code) || "SESSION_EXPIRED";
      const msg = (payload && payload.error) || "登录状态已失效，请重新登录";
      const err = new ApiError(code, msg, 401, payload);
      notifyAuthExpired(err);
      throw err;
    }

    if (!res.ok || (payload && payload.ok === false)) {
      const code = (payload && payload.code) || `HTTP_${res.status || 500}`;
      const msg = (payload && payload.error) || `请求失败 (HTTP ${res.status})`;
      throw new ApiError(code, msg, res.status, payload);
    }

    if (parseErr) {
      // 2xx（非 204）响应体无法解析为 JSON，不得静默返回 null 触发假成功
      throw new ApiError(
        "INVALID_JSON_RESPONSE",
        `响应解析失败 (HTTP ${res.status})`,
        res.status,
        null
      );
    }

    return payload;
  } finally {
    cleanup();
  }
}

export function channelOf({ router, store }, fallback = "gemini") {
  const source = typeof router?.getState === "function" ? router : store;
  return typeof source?.getState === "function" ? source.getState()?.channel || "gemini" : fallback;
}

// 每个请求槽只允许最后一次读取回填；即使底层请求忽略 abort，也不能覆盖新结果。
export function createRequestSlot() {
  let active = null;
  function cancel() {
    const previous = active;
    active = null;
    previous?.cleanup();
    previous?.controller.abort();
  }
  function start(parentSignal) {
    cancel();
    const linked = createLinkedRequestController(parentSignal);
    active = linked;
    return {
      signal: linked.signal,
      current: () => active === linked && !linked.signal.aborted,
      finish() {
        if (active === linked) active = null;
        linked.cleanup();
      },
    };
  }
  async function read(url, onData, onError) {
    const slot = start();
    try {
      const data = await apiFetch(url, { signal: slot.signal });
      if (slot.current()) return onData(data);
    } catch (err) {
      if (slot.current() && err?.name !== "AbortError") return onError(err);
    } finally {
      slot.finish();
    }
    return null;
  }

  return { start, read, cancel, get pending() { return !!active; } };
}

// 面板内：刷新可抢占上次读取；提交互斥；卸载统一中断请求、取消订阅。
export function createRemotePanel({ store, toast }, { render, load, init, subscriptions = {} }) {
  const reads = createRequestSlot();
  const unsubs = [];
  let container = null;
  let lifecycle = null;
  let busy = false;

  function update() {
    if (container) render(container, { loading: reads.pending, busy });
  }

  async function request(url, { method, body, read = false, error, success, failure, prepare }) {
    if (!lifecycle || (!read && busy)) return;
    const signal = lifecycle.signal;
    const slot = read ? reads.start(signal) : null;
    const current = () => slot ? slot.current() : !signal.aborted;
    if (!read) busy = true;
    try {
      prepare?.();
      update();
      const data = await apiFetch(url, {
        signal: slot?.signal ?? signal,
        method: method ?? (body === undefined ? "GET" : "POST"),
        body,
      });
      if (current()) success(data);
    } catch (err) {
      if (!current() || err?.name === "AbortError") return;
      const msg = err?.message || error;
      const notice = failure?.(msg, err) || msg;
      toast?.error(notice);
    } finally {
      const repaint = current();
      slot?.finish();
      if (!read && !signal.aborted) busy = false;
      if (repaint) update();
    }
  }

  function destroy() {
    lifecycle?.abort();
    lifecycle = null;
    reads.cancel();
    busy = false;
    while (unsubs.length) unsubs.pop()();
    if (container) render(container, null);
    container = null;
  }

  function mount(target) {
    if (lifecycle) destroy();
    lifecycle = new AbortController();
    container = target;
    init?.();
    if (typeof store?.subscribe === "function") {
      for (const [topic, handler] of Object.entries(subscriptions)) {
        unsubs.push(store.subscribe(topic, handler));
      }
    }
    load();
  }

  return {
    mount, update, destroy, request,
    get ready() { return !!lifecycle && !busy; },
    get signal() { return lifecycle?.signal; },
  };
}
