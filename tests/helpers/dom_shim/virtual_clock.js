/* === FILE: tests/helpers/dom_shim/virtual_clock.js === */
/* 可控虚拟时钟（setTimeout/setInterval/rAF/Date.now）与 assertNoLeaks 自动泄漏检测 */
"use strict";

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
    await new Promise((resolve) => setImmediate(resolve));
  }
}

function createVirtualClock(options = {}) {
  let nowMs = typeof options.now === "number" ? options.now : 1700000000000;
  const timers = {
    nextId: 1,
    timeouts: new Map(),
    intervals: new Map(),
    rafs: new Map(),
  };

  function setTimeoutMock(fn, ms, ...args) {
    const id = timers.nextId++;
    const delay = Math.max(0, Number(ms) || 0);
    timers.timeouts.set(id, {
      id,
      fn,
      ms: delay,
      runAt: nowMs + delay,
      args,
    });
    return id;
  }

  function clearTimeoutMock(id) {
    timers.timeouts.delete(id);
  }

  function setIntervalMock(fn, ms, ...args) {
    const id = timers.nextId++;
    const interval = Math.max(1, Number(ms) || 0);
    timers.intervals.set(id, {
      id,
      fn,
      ms: interval,
      runAt: nowMs + interval,
      args,
    });
    return id;
  }

  function clearIntervalMock(id) {
    timers.intervals.delete(id);
  }

  function requestAnimationFrameMock(fn) {
    const id = timers.nextId++;
    timers.rafs.set(id, {
      id,
      fn,
      runAt: nowMs + 16,
    });
    return id;
  }

  function cancelAnimationFrameMock(id) {
    timers.rafs.delete(id);
  }

  function _findNextDue(targetMs) {
    let best = null;
    for (const [id, rec] of timers.timeouts.entries()) {
      if (rec.runAt <= targetMs && (!best || rec.runAt < best.runAt || (rec.runAt === best.runAt && id < best.id))) {
        best = { kind: "timeout", id, runAt: rec.runAt, rec };
      }
    }
    for (const [id, rec] of timers.intervals.entries()) {
      if (rec.runAt <= targetMs && (!best || rec.runAt < best.runAt || (rec.runAt === best.runAt && id < best.id))) {
        best = { kind: "interval", id, runAt: rec.runAt, rec };
      }
    }
    for (const [id, rec] of timers.rafs.entries()) {
      if (rec.runAt <= targetMs && (!best || rec.runAt < best.runAt || (rec.runAt === best.runAt && id < best.id))) {
        best = { kind: "raf", id, runAt: rec.runAt, rec };
      }
    }
    return best;
  }

  async function advance(ms) {
    const delta = Math.max(0, Number(ms) || 0);
    const targetMs = nowMs + delta;
    let steps = 0;
    const MAX_STEPS = 10000;

    while (steps < MAX_STEPS) {
      await flushMicrotasks(2);
      const next = _findNextDue(targetMs);
      if (!next) break;
      steps += 1;
      nowMs = next.runAt;

      if (next.kind === "timeout") {
        timers.timeouts.delete(next.id);
        if (typeof next.rec.fn === "function") {
          await next.rec.fn(...(next.rec.args || []));
        }
      } else if (next.kind === "raf") {
        timers.rafs.delete(next.id);
        if (typeof next.rec.fn === "function") {
          await next.rec.fn(nowMs);
        }
      } else if (next.kind === "interval") {
        // 先推进下一次触发时间，回调内部若 clearInterval 则可安全取消
        next.rec.runAt = nowMs + next.rec.ms;
        if (typeof next.rec.fn === "function") {
          await next.rec.fn(...(next.rec.args || []));
        }
      }
    }

    if (steps >= MAX_STEPS) {
      throw new Error(`VirtualClock.advance(${ms}) exceeded ${MAX_STEPS} timer steps (possible infinite timer loop)`);
    }

    nowMs = targetMs;
    await flushMicrotasks(4);
    return nowMs;
  }

  function now() {
    return nowMs;
  }

  function setNow(ms) {
    nowMs = Number(ms) || 0;
  }

  class MockDate extends Date {
    constructor(...args) {
      if (args.length === 0) {
        super(nowMs);
      } else {
        super(...args);
      }
    }
    static now() {
      return nowMs;
    }
  }

  return {
    timers,
    now,
    setNow,
    advance,
    flushMicrotasks,
    setTimeout: setTimeoutMock,
    clearTimeout: clearTimeoutMock,
    setInterval: setIntervalMock,
    clearInterval: clearIntervalMock,
    requestAnimationFrame: requestAnimationFrameMock,
    cancelAnimationFrame: cancelAnimationFrameMock,
    MockDate,
  };
}

function createLeakDetector({ timers, eventSources, winListeners, docListeners }) {
  const baseline = {
    win: new Map(),
    doc: new Map(),
  };

  function markListenerBaseline() {
    baseline.win.clear();
    baseline.doc.clear();
    for (const [ev, list] of Object.entries(winListeners || {})) {
      baseline.win.set(ev, Array.isArray(list) ? list.length : 0);
    }
    for (const [ev, list] of Object.entries(docListeners || {})) {
      baseline.doc.set(ev, Array.isArray(list) ? list.length : 0);
    }
  }

  function assertNoLeaks(opts = {}) {
    const leaks = [];
    const ignoreEvents = new Set(Array.isArray(opts.ignoreEvents) ? opts.ignoreEvents : []);

    // 1. 检查未关闭的 MockEventSource
    if (Array.isArray(eventSources)) {
      const openSources = eventSources.filter((es) => es && es.readyState !== 2);
      if (openSources.length > 0) {
        const desc = openSources.map((es) => `${es.url} (readyState=${es.readyState})`).join(", ");
        leaks.push(`Unclosed EventSource(${openSources.length}): ${desc}`);
      }
    }

    // 2. 检查残留活跃定时器
    if (timers) {
      if (timers.timeouts && timers.timeouts.size > 0) {
        leaks.push(`Active setTimeout timers: ${timers.timeouts.size}`);
      }
      if (timers.intervals && timers.intervals.size > 0) {
        leaks.push(`Active setInterval timers: ${timers.intervals.size}`);
      }
      if (timers.rafs && timers.rafs.size > 0) {
        leaks.push(`Active requestAnimationFrame callbacks: ${timers.rafs.size}`);
      }
    }

    // 3. 检查未清理的孤儿全局监听器
    if (opts.checkGlobalListeners !== false) {
      for (const [ev, list] of Object.entries(winListeners || {})) {
        if (ignoreEvents.has(ev)) continue;
        const baseCount = baseline.win.get(ev) || 0;
        const curCount = Array.isArray(list) ? list.length : 0;
        if (curCount > baseCount) {
          leaks.push(`Orphan window listener "${ev}": ${curCount - baseCount} (total=${curCount}, baseline=${baseCount})`);
        }
      }
      for (const [ev, list] of Object.entries(docListeners || {})) {
        if (ignoreEvents.has(ev)) continue;
        const baseCount = baseline.doc.get(ev) || 0;
        const curCount = Array.isArray(list) ? list.length : 0;
        if (curCount > baseCount) {
          leaks.push(`Orphan document listener "${ev}": ${curCount - baseCount} (total=${curCount}, baseline=${baseCount})`);
        }
      }
    }

    if (leaks.length > 0) {
      const err = new Error(`Resource leaks detected:\n- ${leaks.join("\n- ")}`);
      err.name = "LeakAssertionError";
      err.leaks = leaks;
      throw err;
    }
  }

  return {
    markListenerBaseline,
    assertNoLeaks,
  };
}

module.exports = {
  flushMicrotasks,
  createVirtualClock,
  createLeakDetector,
};
