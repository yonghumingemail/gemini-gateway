// 两类确认共用弹窗生命周期。返回 false 表示保留弹窗，继续下一步或重试。
import { el, div, button } from "../core/dom.js";

function runDialogSession({
  id, title, content, cancelText, confirmText, confirmVariant = "primary",
  showCancel = true, showClose = false, actionId, onAction, onDismiss,
}) {
  return new Promise((resolve) => {
    let settled = false;
    const dismiss = (reason) => finish(onDismiss(reason));
    const onClose = () => dismiss(dialog.returnValue || "close");
    const onCancel = () => dismiss("cancel");
    const closeBtn = showClose && button(null, "×", () => dismiss("close"), {
      variant: "ghost", "aria-label": "关闭弹窗",
    });
    const cancelBtn = showCancel && button("modal-cancel", cancelText, onCancel, { small: false });
    const confirmBtn = button(actionId, confirmText, act, { variant: confirmVariant, small: false });
    const bodyEl = div("gw-dialog__body", content);
    const dialog = el("dialog", { className: "gw-dialog", "aria-modal": "true", "data-testid": id },
      div("gw-dialog__header", el("h2", { className: "gw-dialog__title" }, title), closeBtn),
      bodyEl,
      div("gw-dialog__footer", cancelBtn, confirmBtn)
    );

    async function act() {
      if (settled || confirmBtn.disabled) return;
      confirmBtn.disabled = true;
      try {
        const outcome = await onAction({ dialog, confirmBtn, bodyEl });
        if (outcome !== false) finish(outcome);
      } finally {
        if (!settled) confirmBtn.disabled = false;
      }
    }

    function finish(outcome) {
      if (settled) return;
      settled = true;
      dialog.removeEventListener("close", onClose);
      dialog.removeEventListener("cancel", onCancel);
      if (dialog.open) dialog.close?.(outcome.confirmed ? "confirm" : "cancel");
      dialog.parentNode?.removeChild(dialog);
      resolve(outcome);
    }

    dialog.addEventListener("close", onClose);
    dialog.addEventListener("cancel", onCancel);
    document.body?.appendChild(dialog);
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.open = true;
  });
}

export function openModal({
  title = "确认操作", content = null, confirmText = "确认", cancelText = "取消",
  confirmVariant = "primary", showCancel = true, onConfirm = null,
} = {}) {
  return runDialogSession({
    id: "gw-modal", actionId: "modal-confirm", title, content,
    confirmText, cancelText, confirmVariant, showCancel, showClose: true,
    onDismiss: (value) => ({ confirmed: false, value }),
    async onAction(context) {
      const value = typeof onConfirm === "function" ? await onConfirm(context) : "confirm";
      return value === false ? false : { confirmed: true, value };
    },
  });
}

export function openTwoStageConfirm({
  title = "危险操作二次确认",
  description = "请先预览本次操作的影响范围，再决定是否继续执行。",
  previewText = "预览影响范围", confirmText = "确认执行", cancelText = "取消",
  previewFn, confirmFn,
} = {}) {
  let stage = "preview";
  let preview = null;
  const previewBox = el("pre", {
    className: "gw-dialog__preview", "data-testid": "two-stage-preview", hidden: true,
  });
  function showPreview(text) {
    previewBox.textContent = text;
    previewBox.hidden = false;
    previewBox.removeAttribute("hidden");
  }

  return runDialogSession({
    id: "two-stage-dialog", actionId: "modal-action", title, cancelText,
    confirmText: previewText,
    content: [el("p", { "data-testid": "two-stage-desc" }, description), previewBox],
    onDismiss: () => ({ confirmed: false, stage, preview }),
    async onAction({ confirmBtn }) {
      try {
        if (stage === "preview") {
          preview = typeof previewFn === "function" ? await previewFn() : { summary: "无额外变更" };
          showPreview(typeof preview === "string" ? preview : JSON.stringify(preview, null, 2));
          stage = "confirm";
          confirmBtn.textContent = confirmText;
          confirmBtn.className = "gw-btn gw-btn--danger";
          return false;
        }
        const result = typeof confirmFn === "function" ? await confirmFn(preview) : true;
        return { confirmed: true, stage: "done", preview, result };
      } catch (err) {
        showPreview(`执行失败: ${err?.message || String(err)}`);
        return false;
      }
    },
  });
}
