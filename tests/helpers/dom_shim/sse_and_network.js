/* === FILE: tests/helpers/dom_shim/sse_and_network.js === */
/* SSE 与网络桩：MockEventSource、MockFetch（含 AbortSignal 与 ReadableStream SSE 分块） */
"use strict";

function _makeAbortError() {
  const err = new Error("The operation was aborted.");
  err.name = "AbortError";
  return err;
}

class MockEventSource {
  constructor(url, init = {}, registry = null) {
    this.CONNECTING = 0;
    this.OPEN = 1;
    this.CLOSED = 2;
    this.url = String(url || "");
    this.withCredentials = Boolean(init && init.withCredentials);
    this.readyState = MockEventSource.CONNECTING;
    this.lastEventId = "";
    this.onopen = null;
    this.onmessage = null;
    this.onerror = null;
    this._listeners = {};
    if (Array.isArray(registry)) {
      registry.push(this);
    }
  }

  addEventListener(type, fn, opts) {
    if (typeof fn !== "function") return;
    const once = Boolean(opts && typeof opts === "object" && opts.once);
    const signal = opts && typeof opts === "object" ? opts.signal : null;
    if (signal && signal.aborted) return;
    const rec = { fn, once, signal, abortHandler: null };
    if (signal && typeof signal.addEventListener === "function") {
      rec.abortHandler = () => this.removeEventListener(type, fn);
      signal.addEventListener("abort", rec.abortHandler, { once: true });
    }
    (this._listeners[type] ||= []).push(rec);
  }

  removeEventListener(type, fn) {
    const list = this._listeners[type];
    if (!list) return;
    const idx = list.findIndex((r) => r.fn === fn);
    if (idx >= 0) {
      const [removed] = list.splice(idx, 1);
      if (removed.signal && removed.abortHandler && typeof removed.signal.removeEventListener === "function") {
        removed.signal.removeEventListener("abort", removed.abortHandler);
      }
    }
  }

  dispatchEvent(evObj) {
    const type = typeof evObj === "string" ? evObj : evObj && evObj.type;
    if (!type) return true;
    const ev = typeof evObj === "string" ? { type } : evObj;
    ev.target = this;
    ev.currentTarget = this;

    if (type === "open" && typeof this.onopen === "function") {
      this.onopen(ev);
    } else if (type === "message" && typeof this.onmessage === "function") {
      this.onmessage(ev);
    } else if (type === "error" && typeof this.onerror === "function") {
      this.onerror(ev);
    }

    const list = (this._listeners[type] || []).slice();
    for (const rec of list) {
      if (rec.once) {
        this.removeEventListener(type, rec.fn);
      }
      rec.fn.call(this, ev);
    }
    return true;
  }

  open() {
    if (this.readyState === MockEventSource.CLOSED) return;
    if (this.readyState === MockEventSource.OPEN) return;
    this.readyState = MockEventSource.OPEN;
    this.dispatchEvent({ type: "open" });
  }

  emit(eventOrData, dataMaybe, opts = {}) {
    if (this.readyState === MockEventSource.CLOSED) return;
    if (this.readyState === MockEventSource.CONNECTING) {
      this.open();
    }
    let type = "message";
    let rawData;
    let id = opts && opts.id !== undefined ? opts.id : opts && opts.lastEventId;

    if (arguments.length >= 2) {
      type = String(eventOrData || "message");
      rawData = dataMaybe;
    } else if (eventOrData && typeof eventOrData === "object" && Object.prototype.hasOwnProperty.call(eventOrData, "data")) {
      type = String(eventOrData.type || "message");
      rawData = eventOrData.data;
      if (eventOrData.id !== undefined) id = eventOrData.id;
      else if (eventOrData.lastEventId !== undefined) id = eventOrData.lastEventId;
    } else {
      rawData = eventOrData;
    }

    if (id !== undefined && id !== null) {
      this.lastEventId = String(id);
    }
    const data = typeof rawData === "string" ? rawData : JSON.stringify(rawData);
    this.dispatchEvent({
      type,
      data,
      lastEventId: this.lastEventId,
      origin: this.url,
    });
  }

  triggerError(extra = {}) {
    const ev = Object.assign({ type: "error" }, extra || {});
    if (extra && extra.close) {
      this.readyState = MockEventSource.CLOSED;
    }
    this.dispatchEvent(ev);
  }

  close() {
    this.readyState = MockEventSource.CLOSED;
  }
}

MockEventSource.CONNECTING = 0;
MockEventSource.OPEN = 1;
MockEventSource.CLOSED = 2;

function createMockEventSourceClass(registry) {
  class BoundMockEventSource extends MockEventSource {
    constructor(url, init) {
      super(url, init, registry);
    }
  }
  BoundMockEventSource.CONNECTING = 0;
  BoundMockEventSource.OPEN = 1;
  BoundMockEventSource.CLOSED = 2;
  return BoundMockEventSource;
}

function createSSEStream() {
  const encoder = new TextEncoder();
  let ctrl = null;
  let closed = false;
  const stream = new ReadableStream({
    start(controller) {
      ctrl = controller;
    },
    cancel() {
      closed = true;
    },
  });
  return {
    stream,
    push(chunk) {
      if (closed || !ctrl) return;
      const bytes = chunk instanceof Uint8Array ? chunk : encoder.encode(String(chunk));
      ctrl.enqueue(bytes);
    },
    close() {
      if (closed || !ctrl) return;
      closed = true;
      ctrl.close();
    },
    error(err) {
      if (closed || !ctrl) return;
      closed = true;
      ctrl.error(err instanceof Error ? err : new Error(String(err || "Stream error")));
    },
  };
}

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function _wrapStreamWithAbort(stream, signal) {
  if (!stream || !signal || typeof stream.getReader !== "function") return stream;
  return {
    getReader() {
      const reader = stream.getReader();
      return {
        read() {
          if (signal.aborted) {
            return Promise.reject(_makeAbortError());
          }
          return new Promise((resolve, reject) => {
            const onAbort = () => {
              try {
                reader.cancel(_makeAbortError()).catch(() => {});
              } catch (_err) {}
              reject(_makeAbortError());
            };
            if (typeof signal.addEventListener === "function") {
              signal.addEventListener("abort", onAbort, { once: true });
            }
            reader.read().then(
              (res) => {
                if (typeof signal.removeEventListener === "function") {
                  signal.removeEventListener("abort", onAbort);
                }
                resolve(res);
              },
              (err) => {
                if (typeof signal.removeEventListener === "function") {
                  signal.removeEventListener("abort", onAbort);
                }
                reject(err);
              }
            );
          });
        },
        cancel(reason) {
          return reader.cancel(reason);
        },
        releaseLock() {
          return reader.releaseLock();
        },
      };
    },
  };
}

function _normalizeFetchResponse(raw, signal = null) {
  if (raw && typeof raw.json === "function" && typeof raw.status === "number") {
    return raw;
  }
  const status = raw && typeof raw.status === "number" ? raw.status : 200;
  const ok = raw && typeof raw.ok === "boolean" ? raw.ok : status >= 200 && status < 300;
  const bodyObj = raw && Object.prototype.hasOwnProperty.call(raw, "body") ? raw.body : raw;
  const headersMap = (raw && raw.headers) || {};
  const rawStream = raw && (raw.streamBody || (bodyObj && typeof bodyObj.getReader === "function" ? bodyObj : null));
  const streamBody = _wrapStreamWithAbort(rawStream, signal);

  return {
    status,
    ok,
    headers: {
      get(k) {
        const lower = String(k || "").toLowerCase();
        for (const [hk, hv] of Object.entries(headersMap)) {
          if (hk.toLowerCase() === lower) return hv;
        }
        return null;
      },
    },
    async json() {
      return bodyObj;
    },
    async text() {
      return typeof bodyObj === "string" ? bodyObj : JSON.stringify(bodyObj);
    },
    async blob() {
      const txt = typeof bodyObj === "string" ? bodyObj : JSON.stringify(bodyObj);
      return { size: txt.length, type: "text/plain", text: async () => txt };
    },
    body: streamBody || null,
  };
}

function _resolveRouteHandler(fetchRoutes, url) {
  if (!fetchRoutes) return null;
  if (typeof fetchRoutes === "function") return fetchRoutes;
  if (Object.prototype.hasOwnProperty.call(fetchRoutes, url)) {
    return fetchRoutes[url];
  }
  const pathOnly = String(url).split("?")[0];
  if (Object.prototype.hasOwnProperty.call(fetchRoutes, pathOnly)) {
    return fetchRoutes[pathOnly];
  }
  for (const [pattern, handler] of Object.entries(fetchRoutes)) {
    if (pattern.endsWith("*") && String(url).startsWith(pattern.slice(0, -1))) {
      return handler;
    }
  }
  return null;
}

function createMockFetch({ fetchRoutes, fetchCalls = [] } = {}) {
  return async (url, fetchOpts = {}) => {
    const reqUrl = String(url);
    const signal = fetchOpts && fetchOpts.signal;
    const callRecord = { url: reqUrl, options: fetchOpts, signal: signal || null };
    fetchCalls.push(callRecord);

    if (signal && signal.aborted) {
      throw _makeAbortError();
    }

    const handler = _resolveRouteHandler(fetchRoutes, reqUrl);
    if (!handler) {
      throw new Error(`Unexpected fetch URL in mock env: ${reqUrl}`);
    }

    const resPromise = Promise.resolve(
      typeof handler === "function" ? handler(reqUrl, fetchOpts, callRecord) : handler
    );

    const rawRes = await new Promise((resolve, reject) => {
      const onAbort = () => reject(_makeAbortError());
      if (signal && typeof signal.addEventListener === "function") {
        signal.addEventListener("abort", onAbort);
      }
      resPromise.then(
        (val) => {
          if (signal && typeof signal.removeEventListener === "function") {
            signal.removeEventListener("abort", onAbort);
          }
          if (signal && signal.aborted) reject(_makeAbortError());
          else resolve(val);
        },
        (err) => {
          if (signal && typeof signal.removeEventListener === "function") {
            signal.removeEventListener("abort", onAbort);
          }
          reject(err);
        }
      );
    });

    return _normalizeFetchResponse(rawRes, signal);
  };
}

module.exports = {
  MockEventSource,
  createMockEventSourceClass,
  createSSEStream,
  createDeferred,
  createMockFetch,
  _makeAbortError,
  _normalizeFetchResponse,
  _resolveRouteHandler,
};
