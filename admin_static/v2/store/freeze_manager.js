// FreezeManager：在选区、表单输入、模态框打开或手动锁定时暂存渲染补丁，解除后合批刷新

const EDITABLE_TAGS = new Set(["INPUT", "TEXTAREA", "SELECT"]);

function defaultIsSelectionActive() {
  if (typeof document === "undefined" || typeof document.getSelection !== "function") {
    return false;
  }
  const sel = document.getSelection();
  return Boolean(sel && !sel.isCollapsed && String(sel.toString() || "").length > 0);
}

function defaultIsEditableFocused() {
  if (typeof document === "undefined") return false;
  const active = document.activeElement;
  if (!active) return false;
  const tag = String(active.tagName || "").toUpperCase();
  if (EDITABLE_TAGS.has(tag)) return true;
  return Boolean(active.isContentEditable);
}

function defaultIsDialogOpen() {
  if (typeof document === "undefined") return false;
  if (Array.isArray(document._openModalDialogs) && document._openModalDialogs.length > 0) {
    return true;
  }
  if (typeof document.querySelector === "function") {
    return Boolean(document.querySelector("dialog[open]"));
  }
  return false;
}

export class FreezeManager {
  constructor(options = {}) {
    this._isSelectionActive = options.isSelectionActive || defaultIsSelectionActive;
    this._isEditableFocused = options.isEditableFocused || defaultIsEditableFocused;
    this._isDialogOpen = options.isDialogOpen || defaultIsDialogOpen;

    this._manualLocks = new Set();
    this._pendingQueue = [];
    this._listeners = new Set();
    this._domBound = false;
    this._onDomActivity = () => {
      this.checkAndFlush();
    };
  }

  getReasons() {
    const reasons = [];
    if (this._manualLocks.size > 0) reasons.push("manual");
    if (this._isSelectionActive()) reasons.push("selection");
    if (this._isEditableFocused()) reasons.push("editing");
    if (this._isDialogOpen()) reasons.push("dialog");
    return reasons;
  }

  isFrozen() {
    const reasons = this.getReasons();
    return {
      frozen: reasons.length > 0,
      reasons,
    };
  }

  getStatus() {
    const { frozen, reasons } = this.isFrozen();
    return {
      frozen,
      reasons,
      pendingCount: this._pendingQueue.length,
      manualLocked: this._manualLocks.size > 0,
    };
  }

  _notify() {
    const status = this.getStatus();
    for (const fn of Array.from(this._listeners)) {
      fn(status);
    }
  }

  lock(reason = "manual") {
    this._manualLocks.add(String(reason || "manual"));
    this._notify();
  }

  unlock(reason = "manual") {
    this._manualLocks.delete(String(reason || "manual"));
    this.checkAndFlush();
    this._notify();
  }

  toggleManualLock() {
    if (this._manualLocks.has("manual")) {
      this.unlock("manual");
      return false;
    }
    this.lock("manual");
    return true;
  }

  enqueue(patchFn) {
    if (typeof patchFn !== "function") return false;
    const { frozen } = this.isFrozen();
    if (!frozen && this._pendingQueue.length === 0) {
      patchFn();
      return true;
    }
    this._pendingQueue.push(patchFn);
    this._notify();
    return false;
  }

  flush(force = false) {
    if (!force && this.isFrozen().frozen) {
      return 0;
    }
    const batch = this._pendingQueue.splice(0, this._pendingQueue.length);
    for (const fn of batch) {
      fn();
    }
    this._notify();
    return batch.length;
  }

  checkAndFlush() {
    if (this._pendingQueue.length === 0) {
      return 0;
    }
    if (!this.isFrozen().frozen) {
      return this.flush(false);
    }
    this._notify();
    return 0;
  }

  subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    this._listeners.add(fn);
    return () => {
      this._listeners.delete(fn);
    };
  }

  bindDomGuards() {
    if (this._domBound || typeof document === "undefined" || typeof document.addEventListener !== "function") {
      return;
    }
    this._domBound = true;
    document.addEventListener("selectionchange", this._onDomActivity);
    document.addEventListener("focusin", this._onDomActivity);
    document.addEventListener("focusout", this._onDomActivity);
  }

  destroy() {
    if (this._domBound && typeof document !== "undefined" && typeof document.removeEventListener === "function") {
      document.removeEventListener("selectionchange", this._onDomActivity);
      document.removeEventListener("focusin", this._onDomActivity);
      document.removeEventListener("focusout", this._onDomActivity);
    }
    this._domBound = false;
    this._manualLocks.clear();
    this._pendingQueue.length = 0;
    this._listeners.clear();
  }
}
