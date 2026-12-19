/* === FILE: tests/helpers/dom_shim.js === */
/* 共享轻量浏览器 DOM / Fetch / Storage / Event 沙箱模拟底座（兼容外观入口） */
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const {
  MockClassList,
  MockEvent,
  MockCustomEvent,
  MockAbortSignal,
  MockAbortController,
  MockEl,
  createSemanticQueries,
} = require("./dom_shim/dom_core");
const { MockDialogEl, handleDialogEscapeKey } = require("./dom_shim/html_dialog");
const {
  MockEventSource,
  createMockEventSourceClass,
  createSSEStream,
  createDeferred,
  createMockFetch,
} = require("./dom_shim/sse_and_network");
const {
  createMatchMedia,
  createMockClipboard,
  MockResizeObserver,
  MockIntersectionObserver,
  createChannelStorage,
} = require("./dom_shim/env_apis");
const {
  flushMicrotasks,
  createVirtualClock,
  createLeakDetector,
} = require("./dom_shim/virtual_clock");

class MockURL extends URL {
  static createObjectURL() { return "blob:mock-url"; }
  static revokeObjectURL() {}
}

function _attachListenerTarget(listenerMap) {
  const recordsMap = {};
  return {
    addEventListener(ev, fn, opts) {
      if (typeof fn !== "function") return;
      const once = Boolean(opts && typeof opts === "object" && opts.once);
      const signal = opts && typeof opts === "object" ? opts.signal : null;
      if (signal && signal.aborted) return;
      const rec = { fn, once, signal, abortHandler: null };
      if (signal && typeof signal.addEventListener === "function") {
        rec.abortHandler = () => this.removeEventListener(ev, fn);
        signal.addEventListener("abort", rec.abortHandler, { once: true });
      }
      (recordsMap[ev] ||= []).push(rec);
      (listenerMap[ev] ||= []).push(fn);
    },
    removeEventListener(ev, fn) {
      const recs = recordsMap[ev];
      if (recs) {
        const idx = recs.findIndex((r) => r.fn === fn);
        if (idx >= 0) {
          const [removed] = recs.splice(idx, 1);
          if (removed.signal && removed.abortHandler && typeof removed.signal.removeEventListener === "function") {
            removed.signal.removeEventListener("abort", removed.abortHandler);
          }
        }
      }
      const list = listenerMap[ev];
      if (list) {
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
      }
    },
    _recordsMap: recordsMap,
  };
}

function createMockBrowserEnv(options = {}) {
  const channel = options.channel !== undefined ? String(options.channel) : "gemini";
  const fetchCalls = [];
  const dispatchedEvents = [];
  const winListeners = {};
  const docListeners = {};
  const eventSources = [];

  const clock = createVirtualClock({ now: options.now });
  const { storageData, localStorage, sessionStorage } = createChannelStorage(
    channel,
    options.localStorage || {},
    options.sharedStorageStore || null
  );
  const { matchMedia, setMatchMedia } = createMatchMedia(options.mediaMatches || {});
  const clipboard = createMockClipboard({
    initialText: options.clipboardText,
    clipboardDenied: options.clipboardDenied,
  });
  const BoundEventSource = createMockEventSourceClass(eventSources);

  const docListenerTarget = _attachListenerTarget(docListeners);
  const winListenerTarget = _attachListenerTarget(winListeners);

  const doc = {
    _idMap: new Map(),
    _openModalDialogs: [],
    _listenerRecords: docListenerTarget._recordsMap,
    listeners: docListeners,
    readyState: options.readyState || "complete",
    hidden: false,
    body: null,
    createElement(tag) {
      const lower = String(tag || "div").toLowerCase();
      if (lower === "dialog") {
        return new MockDialogEl("dialog", "", doc);
      }
      return new MockEl(tag, "", doc);
    },
    createTextNode(text) {
      return { nodeType: 3, textContent: String(text === undefined || text === null ? "" : text) };
    },
    getElementById(id) {
      return doc._idMap.get(String(id)) || null;
    },
    querySelector(sel) {
      if (String(sel || "").includes('meta[name="gw-channel"]')) {
        return { getAttribute: (k) => (k === "content" ? channel : null) };
      }
      return doc.body ? doc.body.querySelector(sel) : null;
    },
    querySelectorAll(sel) {
      return doc.body ? doc.body.querySelectorAll(sel) : [];
    },
    addEventListener(ev, fn, opts) {
      docListenerTarget.addEventListener.call(doc, ev, fn, opts);
    },
    removeEventListener(ev, fn) {
      docListenerTarget.removeEventListener.call(doc, ev, fn);
    },
    dispatchEvent(evObj) {
      const ev = typeof evObj === "string" ? new MockEvent(evObj) : evObj;
      const type = ev && ev.type;
      if (!type) return true;
      const recs = (docListenerTarget._recordsMap[type] || []).slice();
      for (const rec of recs) {
        if (rec.once) doc.removeEventListener(type, rec.fn);
        rec.fn.call(doc, ev);
      }
      if (type === "keydown") {
        handleDialogEscapeKey(doc, ev);
      }
      return !ev.defaultPrevented;
    },
    async trigger(ev, extra) {
      const evObj =
        ev instanceof MockEvent
          ? ev
          : new MockEvent(ev, Object.assign({ bubbles: true, cancelable: true }, extra || {}));
      const recs = (docListenerTarget._recordsMap[evObj.type] || []).slice();
      for (const rec of recs) {
        if (rec.once) doc.removeEventListener(evObj.type, rec.fn);
        await rec.fn.call(doc, evObj);
      }
      if (evObj.type === "keydown") {
        handleDialogEscapeKey(doc, evObj);
      }
      return evObj;
    },
  };

  const body = new MockEl("body", "", doc);
  body.dataset.channel = channel;
  doc.body = body;
  // 与浏览器一致：document.activeElement 初始指向 body，避免移除焦点前读到 undefined
  doc.activeElement = body;

  const semanticQueries = createSemanticQueries(body, doc);
  Object.assign(doc, semanticQueries);

  const elements = {};
  if (options.elements && typeof options.elements === "object") {
    for (const [id, tagOrSpec] of Object.entries(options.elements)) {
      const tag = typeof tagOrSpec === "string" ? tagOrSpec : (tagOrSpec && tagOrSpec.tag) || "div";
      const node =
        String(tag).toLowerCase() === "dialog"
          ? new MockDialogEl("dialog", id, doc)
          : new MockEl(tag, id, doc);
      if (tagOrSpec && typeof tagOrSpec === "object") {
        if (tagOrSpec.className) node.className = tagOrSpec.className;
        if (tagOrSpec.hidden !== undefined) node.hidden = Boolean(tagOrSpec.hidden);
        if (tagOrSpec.open !== undefined) node.open = Boolean(tagOrSpec.open);
        if (tagOrSpec.value !== undefined) node.value = String(tagOrSpec.value);
        if (tagOrSpec.textContent !== undefined) node.textContent = tagOrSpec.textContent;
        if (tagOrSpec.attrs) {
          for (const [ak, av] of Object.entries(tagOrSpec.attrs)) {
            node.setAttribute(ak, av);
          }
        }
      }
      body.appendChild(node);
      elements[id] = node;
    }
  }

  const win = {
    localStorage,
    sessionStorage,
    location: { href: "http://127.0.0.1:8788/admin", origin: "http://127.0.0.1:8788", search: "" },
    confirm: typeof options.confirm === "function" ? options.confirm : () => options.confirmResult !== false,
    matchMedia,
    navigator: { clipboard },
    addEventListener(ev, fn, opts) {
      winListenerTarget.addEventListener.call(win, ev, fn, opts);
    },
    removeEventListener(ev, fn) {
      winListenerTarget.removeEventListener.call(win, ev, fn);
    },
    dispatchEvent(evObj) {
      dispatchedEvents.push(evObj);
      const type = typeof evObj === "string" ? evObj : evObj && evObj.type;
      const recs = (winListenerTarget._recordsMap[type] || []).slice();
      for (const rec of recs) {
        if (rec.once) win.removeEventListener(type, rec.fn);
        rec.fn.call(win, evObj);
      }
      return true;
    },
    requestAnimationFrame: clock.requestAnimationFrame,
    cancelAnimationFrame: clock.cancelAnimationFrame,
  };

  const fetchImpl = createMockFetch({
    fetchRoutes: options.fetchRoutes,
    fetchCalls,
  });

  const leakDetector = createLeakDetector({
    timers: clock.timers,
    eventSources,
    winListeners,
    docListeners,
  });

  const sandbox = {
    window: win,
    document: doc,
    localStorage,
    sessionStorage,
    fetch: fetchImpl,
    AbortController: MockAbortController,
    AbortSignal: MockAbortSignal,
    Event: MockEvent,
    CustomEvent: MockCustomEvent,
    EventSource: BoundEventSource,
    ResizeObserver: MockResizeObserver,
    IntersectionObserver: MockIntersectionObserver,
    ReadableStream,
    URL: MockURL,
    URLSearchParams,
    TextDecoder,
    TextEncoder,
    navigator: {
      clipboard,
    },
    matchMedia,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    setInterval: clock.setInterval,
    clearInterval: clock.clearInterval,
    requestAnimationFrame: clock.requestAnimationFrame,
    cancelAnimationFrame: clock.cancelAnimationFrame,
    console,
    Promise,
    JSON,
    Map,
    Set,
    Array,
    Object,
    RegExp,
    Date: clock.MockDate,
    Math,
    Number,
    String,
    Boolean,
    Error,
    encodeURIComponent,
    decodeURIComponent,
    __GW_TEST__: {},
  };
  sandbox.globalThis = sandbox;
  win.window = win;
  win.document = doc;
  win.Event = MockEvent;
  win.CustomEvent = MockCustomEvent;
  win.AbortController = MockAbortController;
  win.AbortSignal = MockAbortSignal;
  win.EventSource = BoundEventSource;
  win.ResizeObserver = MockResizeObserver;
  win.IntersectionObserver = MockIntersectionObserver;

  function loadScript(filePath, transformFn) {
    let src = fs.readFileSync(filePath, "utf8");
    if (typeof transformFn === "function") {
      src = transformFn(src);
    }
    vm.runInNewContext(src, sandbox, { filename: path.basename(filePath) });
    return sandbox;
  }

  return Object.assign(
    {
      sandbox,
      window: win,
      document: doc,
      body,
      elements,
      fetchCalls,
      dispatchedEvents,
      storageData,
      timers: clock.timers,
      clock,
      eventSources,
      clipboard,
      matchMedia,
      setMatchMedia,
      createSSEStream,
      createDeferred,
      createMockFetch,
      createChannelStorage,
      markListenerBaseline: leakDetector.markListenerBaseline,
      assertNoLeaks: leakDetector.assertNoLeaks,
      loadScript,
      flushMicrotasks,
      MockEl,
      MockDialogEl,
      MockEventSource: BoundEventSource,
      MockEvent,
      MockCustomEvent,
      MockAbortController,
      MockResizeObserver,
      MockIntersectionObserver,
    },
    semanticQueries
  );
}

module.exports = {
  MockClassList,
  MockEl,
  MockDialogEl,
  MockEvent,
  MockCustomEvent,
  MockAbortSignal,
  MockAbortController,
  MockEventSource,
  MockResizeObserver,
  MockIntersectionObserver,
  createMockBrowserEnv,
  createSSEStream,
  createDeferred,
  flushMicrotasks,
};
