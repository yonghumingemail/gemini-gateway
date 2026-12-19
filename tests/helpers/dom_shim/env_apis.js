/* === FILE: tests/helpers/dom_shim/env_apis.js === */
/* 浏览器环境 API 桩：matchMedia、clipboard、ResizeObserver/IntersectionObserver、按 channel 隔离的 Storage */
"use strict";

function createMatchMedia(initialMatches = {}) {
  const state = new Map();
  const lists = new Map();

  for (const [q, val] of Object.entries(initialMatches || {})) {
    state.set(String(q), Boolean(val));
  }

  function matchMedia(query) {
    const q = String(query || "");
    if (!lists.has(q)) {
      const listeners = [];
      const mql = {
        media: q,
        get matches() {
          return Boolean(state.get(q));
        },
        onchange: null,
        addEventListener(ev, fn, opts) {
          if (ev !== "change" || typeof fn !== "function") return;
          const once = Boolean(opts && typeof opts === "object" && opts.once);
          listeners.push({ fn, once });
        },
        removeEventListener(ev, fn) {
          if (ev !== "change") return;
          const idx = listeners.findIndex((r) => r.fn === fn);
          if (idx >= 0) listeners.splice(idx, 1);
        },
        addListener(fn) {
          mql.addEventListener("change", fn);
        },
        removeListener(fn) {
          mql.removeEventListener("change", fn);
        },
        dispatchEvent(evObj) {
          const ev = Object.assign({ type: "change", media: q, matches: mql.matches }, evObj || {});
          if (typeof mql.onchange === "function") {
            mql.onchange(ev);
          }
          for (const rec of listeners.slice()) {
            if (rec.once) mql.removeEventListener("change", rec.fn);
            rec.fn.call(mql, ev);
          }
          return true;
        },
      };
      lists.set(q, mql);
    }
    return lists.get(q);
  }

  function setMatchMedia(query, matches) {
    const q = String(query || "");
    const next = Boolean(matches);
    const prev = Boolean(state.get(q));
    state.set(q, next);
    if (lists.has(q) && prev !== next) {
      lists.get(q).dispatchEvent({ type: "change", media: q, matches: next });
    }
  }

  return { matchMedia, setMatchMedia };
}

function createMockClipboard(options = {}) {
  let buffer = options.initialText !== undefined ? String(options.initialText) : "";
  let denied = Boolean(options.clipboardDenied);

  function _permissionError() {
    const err = new Error("Clipboard permission denied.");
    err.name = "NotAllowedError";
    return err;
  }

  return {
    async writeText(text) {
      if (denied) throw _permissionError();
      buffer = String(text === undefined || text === null ? "" : text);
    },
    async readText() {
      if (denied) throw _permissionError();
      return buffer;
    },
    setPermissionDenied(val) {
      denied = Boolean(val);
    },
    getText() {
      return buffer;
    },
  };
}

class MockResizeObserver {
  constructor(callback) {
    this._callback = typeof callback === "function" ? callback : () => {};
    this._targets = new Set();
    MockResizeObserver.instances.push(this);
  }
  observe(target) {
    if (target) this._targets.add(target);
  }
  unobserve(target) {
    this._targets.delete(target);
  }
  disconnect() {
    this._targets.clear();
  }
  trigger(target, contentRect = { width: 800, height: 600 }) {
    if (!this._targets.has(target)) return;
    this._callback([{ target, contentRect }], this);
  }
}
MockResizeObserver.instances = [];

class MockIntersectionObserver {
  constructor(callback, options = {}) {
    this._callback = typeof callback === "function" ? callback : () => {};
    this.options = options;
    this._targets = new Set();
    MockIntersectionObserver.instances.push(this);
  }
  observe(target) {
    if (target) this._targets.add(target);
  }
  unobserve(target) {
    this._targets.delete(target);
  }
  disconnect() {
    this._targets.clear();
  }
  trigger(target, isIntersecting = true, extra = {}) {
    if (!this._targets.has(target)) return;
    this._callback(
      [Object.assign({ target, isIntersecting, intersectionRatio: isIntersecting ? 1 : 0 }, extra || {})],
      this
    );
  }
}
MockIntersectionObserver.instances = [];

function createStorageInstance(backingObj = {}) {
  const data = backingObj;
  return {
    _data: data,
    get length() {
      return Object.keys(data).length;
    },
    key(index) {
      const keys = Object.keys(data);
      return index >= 0 && index < keys.length ? keys[index] : null;
    },
    getItem(k) {
      const key = String(k);
      return Object.prototype.hasOwnProperty.call(data, key) ? String(data[key]) : null;
    },
    setItem(k, v) {
      data[String(k)] = String(v);
    },
    removeItem(k) {
      delete data[String(k)];
    },
    clear() {
      for (const k of Object.keys(data)) delete data[k];
    },
  };
}

function createChannelStorage(channel, initialData = {}, sharedStore = null) {
  const ch = String(channel || "gemini");
  let backing;
  if (sharedStore && typeof sharedStore.get === "function" && typeof sharedStore.set === "function") {
    if (!sharedStore.has(ch)) {
      sharedStore.set(ch, Object.assign({}, initialData || {}));
    } else if (initialData && typeof initialData === "object") {
      Object.assign(sharedStore.get(ch), initialData);
    }
    backing = sharedStore.get(ch);
  } else {
    backing = Object.assign({}, initialData || {});
  }
  return {
    storageData: backing,
    localStorage: createStorageInstance(backing),
    sessionStorage: createStorageInstance({}),
  };
}

module.exports = {
  createMatchMedia,
  createMockClipboard,
  MockResizeObserver,
  MockIntersectionObserver,
  createStorageInstance,
  createChannelStorage,
};
