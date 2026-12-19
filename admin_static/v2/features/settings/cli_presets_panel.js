// CLI 预设面板：展示已登记 CLI 预设，支持连通性测试、模型列表刷新与删除（无本机探测与新建/编辑表单）
import { el, panelRenderer, div, button, card, settingsActions, settingsRow } from "../../core/dom.js";
import { channelOf, createRemotePanel } from "../../core/http.js";

function resolveChannel(ctx) {
  const raw = channelOf(ctx);
  return raw === "all" ? "gemini" : raw;
}

export function createCliPresetsPanel(ctx = {}) {
  const { toast } = ctx;
  const modelsMap = new Map();
  let presets = {};
  let loaded = false;
  let testStatus = null;
  let loadError = "";

  const panel = createRemotePanel(ctx, {
    render: panelRenderer(view),
    load: loadPresets,
    init() {
      loaded = false;
      loadError = "";
      testStatus = null;
    },
  });

  function loadPresets() {
    return panel.request("/admin/api/cli_presets/discover", {
      read: true,
      error: "加载 CLI 预设失败",
      prepare() {
        loadError = "";
      },
      success(res) {
        loadError = "";
        loaded = true;
        presets = res?.presets && typeof res.presets === "object" ? { ...res.presets } : {};
      },
      failure(message) {
        loadError = message || "加载 CLI 预设失败";
      },
    });
  }

  function deletePreset(name) {
    return panel.request("/admin/api/cli_presets/delete", {
      body: { name },
      error: "删除 CLI 预设失败",
      success(res) {
        if (res?.presets) presets = { ...res.presets };
        else delete presets[name];
        toast?.success(`已删除 CLI 预设 ${name}`);
      },
    });
  }

  function testPreset(name) {
    return panel.request("/admin/api/cli_presets/test", {
      body: { name, channel: resolveChannel(ctx) },
      error: "测试连通性失败",
      success(res) {
        const ok = !!res?.ok;
        const message = res?.message || res?.version || res?.error || (ok ? "连通性正常" : "连通性异常");
        testStatus = { name, ok, message };
        if (ok) toast?.success(`${name} 连通性测试通过`);
        else toast?.warn(`${name}: ${message}`);
      },
      failure(message) {
        testStatus = { name, ok: false, message };
      },
    });
  }

  function refreshModels(name) {
    const q = new URLSearchParams({ name, refresh: "1", channel: resolveChannel(ctx) });
    return panel.request(`/admin/api/cli_presets/models?${q}`, {
      error: "刷新模型列表失败",
      success(res) {
        const models = Array.isArray(res?.models) ? res.models : [];
        modelsMap.set(name, { models, default_model: res?.default_model || "", source: res?.source || "probe" });
        toast?.success(`已刷新 ${name} 模型列表 (${models.length} 个)`);
      },
    });
  }

  function resolveDefaultModels(cfg) {
    if (Array.isArray(cfg?.default_models) && cfg.default_models.length > 0) {
      return cfg.default_models.map((m) => String(m || "").trim()).filter(Boolean);
    }
    const single = String(cfg?.default_model || "").trim();
    return single ? [single] : [];
  }

  function presetRow([name, cfg], busy) {
    const info = modelsMap.get(name);
    const argsList = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
    const argsPreview = argsList.join(" ");
    const promptMode = cfg.prompt_mode || "stdin";
    const defaultModels = resolveDefaultModels(cfg);
    return settingsRow(`cli-preset-${name}`, [
      el("span", null, name),
      el("span", { className: "gw-badge" }, promptMode),
      defaultModels.length > 1 && el("span", { className: "gw-pill gw-pill--info" }, `默认派发 ${defaultModels.length} 个模型`),
    ], [
      div("gw-settings__row-meta mono", `${cfg.exe || ""} ${argsPreview}`.trim()),
      el(
        "div",
        { className: "gw-settings__row-meta", "data-testid": `cli-default-models-${name}` },
        defaultModels.length > 0
          ? [
              el("span", null, defaultModels.length > 1 ? "默认派发模型：" : "默认派发模型："),
              ...defaultModels.map((m) =>
                el("span", { className: "gw-pill gw-pill--info", style: { marginRight: "4px" } }, m)
              ),
            ]
          : "默认派发模型：未设置（使用 CLI 默认）"
      ),
      info && el("div", { className: "gw-settings__row-meta", "data-testid": `cli-models-${name}` },
        `模型(${info.source}): ${info.models.map((m) => m.label || m.id).join(", ") || "无"}`),
    ], settingsActions(
      button(`cli-test-${name}`, "测试连通", () => testPreset(name), { disabled: busy }),
      button(`cli-models-btn-${name}`, "刷新模型", () => refreshModels(name), { disabled: busy }),
      button(`cli-delete-${name}`, "删除", () => deletePreset(name), { disabled: busy, variant: "danger" })
    ));
  }

  function view({ loading, busy }) {
    const entries = Object.entries(presets);
    const status = testStatus && el("div", {
      className: `gw-settings__alert gw-settings__alert--${testStatus.ok ? "ok" : "danger"}`,
      "data-testid": "cli-test-status",
    }, `${testStatus.name}: ${testStatus.message}`);
    const errorBanner = loadError && el("div", {
      className: "gw-settings__alert gw-settings__alert--danger",
      "data-testid": "cli-presets-error",
    }, `加载 CLI 预设失败：${loadError}`);

    let listBody;
    if (entries.length > 0) {
      listBody = div("gw-settings__list", entries.map((entry) => presetRow(entry, busy)));
    } else if (loading && !loaded) {
      listBody = el("div", { className: "gw-settings__empty", "data-testid": "cli-presets-loading" }, "正在加载已登记 CLI 预设…");
    } else if (loadError) {
      listBody = div("gw-settings__empty", "未能加载已登记 CLI 预设，请点击刷新重试。");
    } else {
      listBody = el("div", { className: "gw-settings__empty", "data-testid": "cli-presets-empty" }, "暂无已登记 CLI 预设。");
    }

    const headerActions = settingsActions(
      el("span", { className: "gw-badge" }, `${entries.length} 个`),
      button("cli-refresh-btn", loading ? "刷新中…" : "刷新", loadPresets, { disabled: loading || busy })
    );

    const list = card(
      "cli-presets-card",
      "已登记 CLI 预设",
      headerActions,
      el(
        "div",
        {
          className: "gw-settings__row-meta",
          style: { marginBottom: "var(--space-3)" },
          "data-testid": "cli-presets-hint",
        },
        "可通过agent对话要求其添加或修改指定cli预设，cli预设可设置默认派发模型"
      ),
      listBody
    );
    return el("div", { className: "gw-settings__body", "data-testid": "panel-cli" }, status, errorBanner, list);
  }

  return panel;
}
