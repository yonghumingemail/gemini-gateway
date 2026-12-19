/* === FILE: tests/helpers/dom_shim/html_dialog.js === */
/* HTMLDialogElement 状态机：open/returnValue/show/showModal/close、cancel/close 事件与 Esc 处理 */
"use strict";

const { MockEl, MockEvent } = require("./dom_core");

class MockDialogEl extends MockEl {
  constructor(tag, id, ownerDoc) {
    super(tag || "dialog", id, ownerDoc);
    this.returnValue = "";
    this._isModal = false;
  }

  _removeFromModalStack() {
    const stack = this._ownerDoc && this._ownerDoc._openModalDialogs;
    if (!Array.isArray(stack)) return;
    const idx = stack.indexOf(this);
    if (idx >= 0) stack.splice(idx, 1);
  }

  show() {
    if (this.open) return;
    this._isModal = false;
    this.setAttribute("open", "");
    this.open = true;
  }

  showModal() {
    if (this.open) {
      const err = new Error("Failed to execute 'showModal' on 'HTMLDialogElement': The element already has an 'open' attribute.");
      err.name = "InvalidStateError";
      throw err;
    }
    this._isModal = true;
    this.setAttribute("open", "");
    this.open = true;
    if (this._ownerDoc) {
      this._ownerDoc._openModalDialogs ||= [];
      if (!this._ownerDoc._openModalDialogs.includes(this)) {
        this._ownerDoc._openModalDialogs.push(this);
      }
    }
  }

  close(returnValue) {
    if (!this.open) return;
    if (returnValue !== undefined) {
      this.returnValue = String(returnValue);
    }
    this._isModal = false;
    this.removeAttribute("open");
    this.open = false;
    this._removeFromModalStack();
    this.dispatchEvent(new MockEvent("close", { bubbles: false, cancelable: false }));
  }
}

function handleDialogEscapeKey(doc, evObj) {
  if (!doc || !Array.isArray(doc._openModalDialogs) || doc._openModalDialogs.length === 0) {
    return;
  }
  const key = evObj && (evObj.key || evObj.code);
  const keyCode = evObj && evObj.keyCode;
  if (key !== "Escape" && key !== "Esc" && keyCode !== 27) {
    return;
  }
  if (evObj && evObj.defaultPrevented) return;

  // 取栈顶仍处于 open 且 _isModal 的 dialog
  for (let i = doc._openModalDialogs.length - 1; i >= 0; i -= 1) {
    const dlg = doc._openModalDialogs[i];
    if (dlg && dlg.open && dlg._isModal) {
      const cancelEv = new MockEvent("cancel", { bubbles: false, cancelable: true });
      const notCancelled = dlg.dispatchEvent(cancelEv);
      if (notCancelled && !cancelEv.defaultPrevented) {
        dlg.close();
      }
      break;
    }
  }
}

module.exports = {
  MockDialogEl,
  handleDialogEscapeKey,
};
