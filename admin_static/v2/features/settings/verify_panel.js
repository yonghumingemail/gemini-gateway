// 验收预设面板：Verify Profiles CRUD、异步执行、EXEC_NOT_ARMED 403 提示与 SSE 自动刷新
import { el, panelRenderer, div, button, card, settingsActions, settingsRow, settingsForm, settingsField } from "../../core/dom.js";
import { channelOf, createRemotePanel } from "../../core/http.js";

const EMPTY = { name: "", command: "" };

export function createVerifyPanel(ctx = {}) {
  const { router, toast } = ctx;
  const panel = createRemotePanel(ctx, {
    render: panelRenderer(view), load: loadProfiles, subscriptions: { verify_profiles_updated: loadProfiles },
  });
  let profiles = [];
  let alert = null;
  let form = { ...EMPTY };

  function loadProfiles() {
    const channel = encodeURIComponent(channelOf(ctx));
    return panel.request(`/admin/api/verify_profiles?channel=${channel}`, {
      read: true, error: "加载验收预设失败",
      success(res) {
        profiles = Array.isArray(res?.profiles) ? res.profiles : [];
      },
    });
  }

  function submit(url, options) {
    return panel.request(url, {
      prepare() { alert = null; },
      failure(message, err) {
        alert = { kind: "danger", message: err?.code ? `[${err.code}] ${message}` : message };
      },
      ...options,
    });
  }

  function save(event) {
    event?.preventDefault?.();
    if (!panel.ready) return;
    const name = form.name.trim();
    const command = form.command.trim();
    if (!name || !command) return toast?.warn("预设名称与命令不能为空");
    const body = { name, command, channel: channelOf(ctx) };
    return submit("/admin/api/verify_profiles", {
      body, error: "保存验收预设失败",
      success(res) {
        if (res?.profile) {
          const idx = profiles.findIndex((p) => p.name === res.profile.name);
          if (idx >= 0) profiles[idx] = res.profile;
          else profiles.push(res.profile);
        }
        form = { ...EMPTY };
        toast?.success(`已保存验收预设 ${name}`);
      },
    });
  }

  function remove(name) {
    const channel = encodeURIComponent(channelOf(ctx));
    return submit(`/admin/api/verify_profiles/${encodeURIComponent(name)}?channel=${channel}`, {
      method: "DELETE", error: "删除验收预设失败",
      success() {
        profiles = profiles.filter((p) => p.name !== name);
        toast?.success(`已删除验收预设 ${name}`);
      },
    });
  }

  function run(name) {
    return submit(`/admin/api/verify_profiles/${encodeURIComponent(name)}/run`, {
      body: { channel: channelOf(ctx) }, error: "执行验收失败",
      success(res) {
        const jobId = String(res?.job_id || "");
        const message = `已启动验收 ${name}${jobId ? ` (任务 ID: ${jobId})` : ""}`;
        alert = { kind: "ok", message, jobId };
        toast?.success(`已触发验收 ${name}`);
      },
      failure(message, err) {
        if (err?.code === "EXEC_NOT_ARMED") {
          message = "EXEC_NOT_ARMED：命令执行当前处于锁定状态，请先在顶部状态栏开启执行开关。";
        } else if (err?.code === "WRITE_DISABLED") {
          message = "WRITE_DISABLED：当前通道或项目未开启写权限。";
        }
        alert = { kind: "danger", message };
        return message;
      },
    });
  }

  function row(p, busy) {
    function edit() {
      form = { name: String(p.name || ""), command: String(p.command || "") };
      panel.update();
    }
    return settingsRow(`verify-row-${p.name}`, [
      el("span", null, p.name),
    ], [
      div("gw-settings__row-meta mono", p.command),
    ], settingsActions(
      button(`verify-run-${p.name}`, "Run", () => run(p.name), { disabled: busy, variant: "primary" }),
      button(`verify-edit-${p.name}`, "编辑", edit, { disabled: busy }),
      button(`verify-delete-${p.name}`, "删除", () => remove(p.name), { disabled: busy, variant: "danger" })
    ));
  }

  function view({ busy, loading }) {
    const job = alert?.jobId;
    const notice = alert && el("div", {
      className: `gw-settings__alert gw-settings__alert--${alert.kind}`, "data-testid": "verify-alert",
    }, el("span", null, alert.message),
      job && button("verify-goto-monitor", "查看实时输出",
        () => router?.navigate?.(`#monitor?job=${encodeURIComponent(job)}`), { variant: "primary" })
    );
    const editor = card("verify-form-card", "新增 / 更新验收预设", null,
      settingsForm("verify-save-btn", "保存预设", save, busy,
        settingsField(form, "name", "预设名称", "verify-input-name", { placeholder: "如 unit_fast" }),
        settingsField(form, "command", "执行命令", "verify-input-command", {
          full: true, mono: true, placeholder: "如 .venv\\Scripts\\python.exe -m unittest",
        }),
      )
    );
    const content = profiles.length ? profiles.map((p) => row(p, busy))
      : div("gw-settings__empty", loading ? "正在加载验收预设…" : "当前项目暂无验收预设。");
    const list = card("verify-list-card", "已配置验收预设",
      button("verify-refresh-btn", "刷新", loadProfiles, { disabled: loading }),
      div("gw-settings__list", content)
    );
    return el("div", { className: "gw-settings__body", "data-testid": "panel-verify" }, notice, editor, list);
  }

  return panel;
}
