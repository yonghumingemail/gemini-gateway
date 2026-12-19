// 团队预设面板：统一展示内置协议与自定义团队预设摘要，支持调用本机默认程序打开编辑与用户预设二次确认删除（无网页新建/编辑表单）
import { el, panelRenderer, div, button, card, settingsActions, settingsRow } from "../../core/dom.js";
import { createRemotePanel } from "../../core/http.js";
import { openModal } from "../../components/modal.js";

function statusBadge(wf) {
  if (wf.error) return { cls: "gw-pill gw-pill--danger", text: "格式错误" };
  if (wf.effective && wf.overrides) return { cls: "gw-pill gw-pill--warn", text: "覆盖内置并生效" };
  if (wf.effective) return { cls: "gw-pill gw-pill--ok", text: "已生效" };
  return { cls: "gw-pill", text: "已被覆盖" };
}

export function createWorkflowsPanel(ctx = {}) {
  const { toast } = ctx;
  let workflows = [];
  let loaded = false;
  let loadError = null;
  let actionAlert = null;
  let confirmOpen = false;
  let mountGen = 0;
  let dataVersion = 0;

  const panel = createRemotePanel(ctx, {
    render: panelRenderer(view),
    load: loadWorkflows,
    init() {
      mountGen += 1;
      dataVersion += 1;
      loaded = false;
      loadError = null;
      actionAlert = null;
      confirmOpen = false;
    },
  });

  function loadWorkflows() {
    const ver = ++dataVersion;
    return panel.request("/admin/api/workflows", {
      read: true,
      error: "加载团队预设失败",
      prepare() {
        loadError = null;
      },
      success(res) {
        if (ver !== dataVersion) return;
        workflows = Array.isArray(res?.workflows) ? res.workflows : [];
        loaded = true;
        loadError = null;
      },
      failure(message) {
        if (ver !== dataVersion) return;
        loadError = message;
      },
    });
  }

  function findFallbackUserWorkflow(list, target) {
    if (!target?.name || !Array.isArray(list)) return null;
    // 与后端加载覆盖顺序一致：取除目标文件外最后一个同名合法用户预设作为接替项
    let fallback = null;
    for (const item of list) {
      if (
        item &&
        item.source === "user" &&
        item.file &&
        item.file !== target.file &&
        !item.error &&
        item.name === target.name
      ) {
        fallback = item;
      }
    }
    return fallback;
  }

  function deleteWorkflow(wf) {
    const ver = ++dataVersion;
    return panel.request("/admin/api/workflows/delete", {
      body: { file: wf.file },
      error: "删除团队预设失败",
      prepare() {
        actionAlert = null;
      },
      success(res) {
        if (ver !== dataVersion) return;
        const nextList = Array.isArray(res?.workflows) ? res.workflows : null;
        if (nextList) {
          workflows = nextList;
          loaded = true;
          loadError = null;
        } else {
          loadWorkflows();
        }
        // 以服务端最新列表中该 name 实际生效项动态生成提示，准确区分恢复内置与其他用户预设接替
        const active =
          nextList && wf.name
            ? nextList.find((item) => item && item.name === wf.name && item.effective)
            : null;
        let msg = `已删除自定义团队预设 ${wf.file}`;
        if (wf.effective && active) {
          if (active.source === "builtin") {
            msg = `已删除 ${wf.file}，已恢复使用内置 ${active.name || wf.name || ""} 预设`;
          } else if (active.source === "user" && active.file) {
            msg = `已删除 ${wf.file}，已由自定义团队预设 ${active.file} 接替生效`;
          }
        } else if (!nextList && wf.overrides) {
          msg = `已删除 ${wf.file}，已恢复使用内置 ${wf.name || ""} 预设`;
        }
        actionAlert = { kind: "ok", message: msg };
        toast?.success(msg);
      },
      failure(message) {
        if (ver !== dataVersion) return;
        actionAlert = { kind: "danger", message };
      },
    });
  }

  function openWorkflow(wf) {
    if (!wf?.source || !wf?.file) return;
    const ver = ++dataVersion;
    return panel.request("/admin/api/workflows/open", {
      body: { source: wf.source, file: wf.file },
      error: "打开团队预设文档失败",
      prepare() {
        actionAlert = null;
      },
      success(res) {
        if (ver !== dataVersion) return;
        if (Array.isArray(res?.workflows)) {
          workflows = res.workflows;
          loaded = true;
          loadError = null;
        }
        const msg = res?.created_override
          ? `已复制内置预设到用户目录并打开 ${wf.file}（保存后自动覆盖生效，删除即可恢复内置）`
          : `已调用本机默认程序打开 ${wf.file}（保存后自动热生效）`;
        actionAlert = { kind: "ok", message: msg };
        toast?.success(msg);
      },
      failure(message) {
        if (ver !== dataVersion) return;
        actionAlert = { kind: "danger", message };
      },
    });
  }

  async function confirmDelete(wf) {
    // 防止面板销毁后、重复点击或非用户预设触发删除
    if (!panel.ready || confirmOpen || !wf?.deletable || wf.source !== "user" || !wf.file) return;
    const gen = mountGen;
    const signal = panel.signal;
    confirmOpen = true;
    actionAlert = null;
    panel.update();

    const fallbackUser = wf.effective ? findFallbackUserWorkflow(workflows, wf) : null;
    const confirmMessage = fallbackUser
      ? `删除 ${wf.file} 后，将由同名的自定义团队预设 ${fallbackUser.file} 接替生效。`
      : wf.overrides
        ? `删除 ${wf.file} 后将恢复使用内置 ${wf.name || wf.file} 预设。`
        : `确定删除自定义团队预设 ${wf.file}？此操作不可撤销。`;

    let outcome = null;
    try {
      outcome = await openModal({
        title: wf.overrides ? "删除覆盖预设" : "删除自定义团队预设",
        content: el("p", { "data-testid": "workflow-delete-confirm-msg" }, confirmMessage),
        confirmText: "确认删除",
        cancelText: "取消",
        confirmVariant: "danger",
      });
    } finally {
      if (gen === mountGen) {
        confirmOpen = false;
        panel.update();
      }
    }

    // 确认对话框打开期间若切换了页签或卸载了面板，禁止发送旧删除请求
    if (!outcome?.confirmed || gen !== mountGen || signal?.aborted || !panel.ready) return;
    return deleteWorkflow(wf);
  }

  function workflowRow(wf, busy) {
    const isUser = wf.source === "user";
    const canDelete = Boolean(wf.deletable) && isUser;
    const file = String(wf.file || "");
    const title = String(wf.name || file || "未命名团队预设");
    const status = statusBadge(wf);

    const details = [];
    if (wf.error) {
      const errText = wf.error_line != null ? `第 ${wf.error_line} 行：${wf.error}` : String(wf.error);
      details.push(
        el(
          "div",
          {
            className: "gw-settings__row-meta",
            style: { color: "var(--status-danger)" },
            "data-testid": `workflow-error-${wf.source}-${file}`,
          },
          errText
        )
      );
      if (isUser && wf.name && file) {
        details.push(div("gw-settings__row-meta mono", file));
      }
    } else {
      details.push(
        el(
          "div",
          {
            className: "gw-settings__row-meta",
            "data-testid": `workflow-summary-${wf.source}-${file}`,
          },
          wf.summary || "（无摘要）"
        )
      );
      if (isUser && file) {
        details.push(div("gw-settings__row-meta mono", file));
      }
    }

    const editBtn = file
      ? button(`workflow-edit-${wf.source}-${file}`, "编辑", () => openWorkflow(wf), {
          disabled: busy || confirmOpen,
        })
      : null;

    const controls = canDelete
      ? settingsActions(
          editBtn,
          button(`workflow-delete-${file}`, "删除", () => confirmDelete(wf), {
            disabled: busy || confirmOpen,
            variant: "danger",
          })
        )
      : settingsActions(
          editBtn,
          el("span", { className: "gw-badge", "data-testid": `workflow-readonly-${file}` }, "内置只读")
        );

    return settingsRow(
      `workflow-row-${wf.source}-${file}`,
      [
        el("span", null, title),
        el("span", { className: isUser ? "gw-pill gw-pill--info" : "gw-badge" }, isUser ? "自定义" : "内置"),
        el("span", { className: status.cls }, status.text),
      ],
      details,
      controls
    );
  }

  function view({ loading, busy }) {
    const notice = actionAlert && el(
      "div",
      {
        className: `gw-settings__alert gw-settings__alert--${actionAlert.kind}`,
        "data-testid": "workflows-alert",
      },
      actionAlert.message
    );

    const errorBanner = loadError && el(
      "div",
      {
        className: "gw-settings__alert gw-settings__alert--danger",
        "data-testid": "workflows-error",
      },
      el("span", null, loadError),
      button("workflows-retry-btn", "重试", loadWorkflows, { disabled: busy, variant: "primary" })
    );

    let listBody;
    if (workflows.length > 0) {
      listBody = div("gw-settings__list", workflows.map((wf) => workflowRow(wf, busy)));
    } else if (loading && !loaded) {
      listBody = div("gw-settings__empty", "正在加载团队预设…");
    } else if (loadError) {
      listBody = div("gw-settings__empty", "未能加载团队预设列表，请点击重试。");
    } else {
      listBody = el("div", { className: "gw-settings__empty", "data-testid": "workflows-empty" }, "暂无已加载的团队预设。");
    }

    const headerActions = settingsActions(
      el("span", { className: "gw-badge" }, `${workflows.length} 个`),
      button("workflows-refresh-btn", loading ? "刷新中…" : "刷新", loadWorkflows, { disabled: busy })
    );

    const mainCard = card(
      "workflows-card",
      "团队预设",
      headerActions,
      el(
        "div",
        { className: "gw-settings__row-meta", style: { marginBottom: "var(--space-3)" } },
        "展示当前已加载的内置协议与自定义团队预设（具体工作流由团队预设或使用时决定）。如需新增或修改，可通过 Skill 按工作链规范生成。"
      ),
      listBody
    );

    return el(
      "div",
      { className: "gw-settings__body", "data-testid": "panel-workflows" },
      notice,
      errorBanner,
      mainCard
    );
  }

  return {
    mount: panel.mount,
    update: panel.update,
    destroy() {
      mountGen += 1;
      dataVersion += 1;
      confirmOpen = false;
      panel.destroy();
    },
  };
}
