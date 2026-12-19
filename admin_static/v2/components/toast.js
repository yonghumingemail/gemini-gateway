// ToastManager：无障碍实时通知栈（role="status" / aria-live="polite"）
import { el } from "../core/dom.js";

const VALID_LEVELS = new Set(["info", "success", "warn", "error"]);

export class ToastManager {
  constructor(options = {}) {
    this._container = options.container || null;
    this._defaultDurationMs = options.durationMs ?? 4000;
    this._timers = new Map();
    this._toasts = new Map();
    this._nextId = 1;
    this._ownRegion = false;
  }

  _ensureRegion() {
    if (this._container) return this._container;
    const region = el("div", {
      className: "gw-toast-region",
      role: "status",
      "aria-live": "polite",
      "data-testid": "toast-region",
    });
    if (document.body) {
      document.body.appendChild(region);
    }
    this._container = region;
    this._ownRegion = true;
    return region;
  }

  show(message, level = "info", opts = {}) {
    const safeLevel = VALID_LEVELS.has(level) ? level : "info";
    const durationMs = opts.durationMs !== undefined ? opts.durationMs : this._defaultDurationMs;
    const id = `toast_${this._nextId++}`;
    const region = this._ensureRegion();

    const closeBtn = el(
      "button",
      {
        type: "button",
        className: "gw-btn gw-btn--ghost gw-btn--sm",
        "aria-label": "关闭通知",
        onClick: () => this.dismiss(id),
      },
      "×"
    );

    const node = el(
      "div",
      {
        className: `gw-toast gw-toast--${safeLevel}`,
        dataset: { toastId: id, level: safeLevel },
      },
      el("span", { className: "gw-toast__msg" }, String(message || "")),
      closeBtn
    );

    region.appendChild(node);
    this._toasts.set(id, node);

    if (typeof durationMs === "number" && durationMs > 0) {
      const timerId = setTimeout(() => {
        this._timers.delete(id);
        this.dismiss(id);
      }, durationMs);
      this._timers.set(id, timerId);
    }

    return id;
  }

  info(msg, opts) { return this.show(msg, "info", opts); }
  success(msg, opts) { return this.show(msg, "success", opts); }
  warn(msg, opts) { return this.show(msg, "warn", opts); }
  error(msg, opts) { return this.show(msg, "error", opts); }

  dismiss(id) {
    const timerId = this._timers.get(id);
    if (timerId !== undefined) {
      clearTimeout(timerId);
      this._timers.delete(id);
    }
    const node = this._toasts.get(id);
    if (node) {
      this._toasts.delete(id);
      if (node.parentNode) {
        node.parentNode.removeChild(node);
      }
    }
  }

  clearAll() {
    for (const id of Array.from(this._toasts.keys())) {
      this.dismiss(id);
    }
  }

  destroy() {
    this.clearAll();
    if (this._ownRegion && this._container && this._container.parentNode) {
      this._container.parentNode.removeChild(this._container);
    }
    this._container = null;
    this._ownRegion = false;
  }
}
