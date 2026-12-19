// 新任务派发弹窗：基于原生 <dialog> (modal.js)，加载 presets 与模型列表并提交 POST /admin/api/tasks
import { el, div, setChildren } from "../../core/dom.js";
import { apiFetch, createRequestSlot } from "../../core/http.js";
import { openModal } from "../../components/modal.js";

function parseAllowedFiles(raw) {
  const text = String(raw || "").trim();
  if (!text) return undefined;
  const items = text
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

export function openDispatchModal(options = {}) {
  const { channel = "gemini", toast = null, onDispatched = null } = options;

  const statusBannerEl = el("div", {
    className: "gw-banner gw-banner--warn",
    "data-testid": "dispatch-status-banner",
    hidden: true,
  });

  const errorEl = el("div", {
    className: "gw-banner gw-banner--danger",
    "data-testid": "dispatch-error-banner",
    hidden: true,
  });

  const presetSelect = el("select", {
    className: "gw-select",
    "data-testid": "dispatch-preset-select",
    "aria-label": "Preset",
  });

  const modelSelect = el("select", {
    className: "gw-select",
    "data-testid": "dispatch-model-select",
    "aria-label": "Model",
  });

  const projectSelect = el("select", {
    className: "gw-select",
    "data-testid": "dispatch-project-select",
    "aria-label": "Project",
  });

  const titleInput = el("input", {
    type: "text",
    className: "gw-input",
    placeholder: "可选任务标题",
    "data-testid": "dispatch-title-input",
  });

  const goalInput = el("input", {
    type: "text",
    className: "gw-input",
    placeholder: "任务目标（可选）",
    "data-testid": "dispatch-goal-input",
  });

  const promptTextarea = el("textarea", {
    className: "gw-input gw-dispatch-textarea",
    rows: "4",
    placeholder: "输入给本地 Agent 的执行指令...",
    "data-testid": "dispatch-prompt-input",
  });

  const allowedTextarea = el("textarea", {
    className: "gw-input gw-dispatch-textarea mono",
    rows: "2",
    placeholder: "允许写入的文件路径（每行或逗号分隔，留空则不限制）",
    "data-testid": "dispatch-allowed-files-input",
  });

  const modelsRequest = createRequestSlot();
  const presetAbort = new AbortController();

  function setError(msg) {
    if (!msg) {
      errorEl.hidden = true;
      errorEl.textContent = "";
      return;
    }
    errorEl.textContent = String(msg);
    errorEl.hidden = false;
  }

  async function loadModelsForPreset(presetName) {
    if (!presetName) {
      modelsRequest.cancel();
      setChildren(modelSelect, el("option", { value: "" }, "(默认模型)"));
      return;
    }
    setChildren(modelSelect, el("option", { value: "" }, "加载模型中..."));
    const url = `/admin/api/cli_presets/models?name=${encodeURIComponent(presetName)}&channel=${encodeURIComponent(channel)}`;
    return modelsRequest.read(url, (res) => {
      const models = Array.isArray(res?.models) ? res.models : [];
      const defaultModel = String(res?.default_model || "");
      const defaultModels = Array.isArray(res?.default_models)
        ? res.default_models.map((m) => String(m || "").trim()).filter(Boolean)
        : (defaultModel ? [defaultModel] : []);
      const opts = [];
      if (defaultModels.length > 1) {
        opts.push(el("option", { value: "", selected: true }, `默认并发 (${defaultModels.join(", ")})`));
      }
      for (const model of models) {
        const val = typeof model === "string" ? model : String(model?.id || model?.name || "");
        if (!val) continue;
        const label = typeof model === "string" ? model : String(model?.label || model?.name || model?.id || val);
        opts.push(el("option", { value: val, selected: defaultModels.length <= 1 && val === defaultModel }, label));
      }
      if (!opts.length) opts.push(el("option", { value: defaultModel }, defaultModel || "(默认模型)"));
      setChildren(modelSelect, opts);
      if (defaultModels.length > 1) {
        modelSelect.value = "";
      } else if (defaultModel && opts.some((o) => o.value === defaultModel)) {
        modelSelect.value = defaultModel;
      }
    }, () => setChildren(modelSelect, el("option", { value: "" }, "(使用预设默认模型)")));
  }

  presetSelect.addEventListener("change", () => {
    loadModelsForPreset(presetSelect.value);
  });

  async function loadPresets() {
    try {
      const res = await apiFetch(`/admin/api/tasks/presets?channel=${encodeURIComponent(channel)}`, {
        method: "GET",
        signal: presetAbort.signal,
      });
      if (presetAbort.signal.aborted) return;

      const warnings = [];
      if (res && res.enable_dispatch === false) {
        warnings.push("当前通道未开启派发功能（enable_dispatch=false）");
      }
      if (res && res.exec_armed === false) {
        warnings.push("当前通道执行急停已锁定（exec_armed=false）");
      }
      if (warnings.length > 0) {
        statusBannerEl.textContent = warnings.join("；");
        statusBannerEl.hidden = false;
      } else {
        statusBannerEl.hidden = true;
      }

      const presetNames = Object.keys((res && res.agent_presets) || {});
      if (presetNames.length > 0) {
        setChildren(
          presetSelect,
          presetNames.map((name) => el("option", { value: name }, name))
        );
        await loadModelsForPreset(presetNames[0]);
      } else {
        setChildren(presetSelect, el("option", { value: "" }, "(无可用 Preset)"));
        setChildren(modelSelect, el("option", { value: "" }, "(默认模型)"));
      }

      const projects = Array.isArray(res && res.projects) ? res.projects : [];
      if (projects.length > 0) {
        setChildren(
          projectSelect,
          projects.map((p) => {
            const label = p.is_primary ? `${p.name} (主项目)` : p.name;
            return el("option", { value: p.name, selected: Boolean(p.is_primary) }, label);
          })
        );
      } else {
        setChildren(projectSelect, el("option", { value: "" }, "(无可用项目)"));
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      setError((err && err.message) || "加载预设配置失败");
    }
  }

  const formContent = el(
    "div",
    { className: "gw-dispatch-form", "data-testid": "dispatch-form" },
    statusBannerEl,
    errorEl,
    div("gw-dispatch-grid",
      el("label", { className: "gw-field" }, el("span", { className: "gw-field__label" }, "Preset"), presetSelect),
      el("label", { className: "gw-field" }, el("span", { className: "gw-field__label" }, "Model"), modelSelect),
      el("label", { className: "gw-field" }, el("span", { className: "gw-field__label" }, "Project"), projectSelect),
      el("label", { className: "gw-field" }, el("span", { className: "gw-field__label" }, "标题"), titleInput)
    ),
    el("label", { className: "gw-field" }, el("span", { className: "gw-field__label" }, "目标 (Goal)"), goalInput),
    el("label", { className: "gw-field" }, el("span", { className: "gw-field__label" }, "指令 (Prompt) *"), promptTextarea),
    el("label", { className: "gw-field" }, el("span", { className: "gw-field__label" }, "写域白名单 (allowed_write_files)"), allowedTextarea)
  );

  loadPresets();

  return openModal({
    title: "派发新任务",
    content: formContent,
    confirmText: "派发任务",
    cancelText: "取消",
    onConfirm: async () => {
      setError("");
      const preset = String(presetSelect.value || "").trim();
      const model = String(modelSelect.value || "").trim();
      const project = String(projectSelect.value || "").trim();
      const title = String(titleInput.value || "").trim();
      const goal = String(goalInput.value || "").trim();
      const prompt = String(promptTextarea.value || "").trim();
      const allowed_write_files = parseAllowedFiles(allowedTextarea.value);

      if (!preset) {
        setError("请选择 Preset");
        return false;
      }
      if (!project) {
        setError("请选择目标 Project");
        return false;
      }
      if (!prompt) {
        setError("请输入执行指令 Prompt");
        return false;
      }

      const payload = {
        preset,
        model,
        project,
        title,
        goal,
        prompt,
      };
      if (allowed_write_files) {
        payload.allowed_write_files = allowed_write_files;
      }

      try {
        const res = await apiFetch(`/admin/api/tasks?channel=${encodeURIComponent(channel)}`, {
          method: "POST",
          body: payload,
        });
        const hasSingleTaskId = Boolean(res && typeof res.task_id === "string" && res.task_id.trim());
        const hasMultiTaskIds = Boolean(
          res &&
          Array.isArray(res.task_ids) &&
          res.task_ids.length > 0 &&
          res.task_ids.every((id) => typeof id === "string" && id.trim())
        );
        if (!hasSingleTaskId && !hasMultiTaskIds) {
          // 回执缺少 task_id / task_ids 时不得弹绿色成功提示
          const msg = "派发回执缺失，结果未知，请刷新任务列表核实";
          setError(msg);
          if (toast && typeof toast.warn === "function") toast.warn(msg);
          return false;
        }
        if (toast) {
          const msg = res.multi_model && hasMultiTaskIds
            ? `已派发 ${res.task_ids.length} 个任务：${res.task_ids.join(", ")}`
            : `任务已派发：${hasSingleTaskId ? res.task_id : res.task_ids.join(", ")}`;
          toast.success(msg);
        }
        if (typeof onDispatched === "function") onDispatched(res);
        return res;
      } catch (err) {
        if (err && err.code === "INVALID_JSON_RESPONSE") {
          const msg = "派发响应解析失败，结果未知，请刷新任务列表核实";
          setError(msg);
          if (toast && typeof toast.warn === "function") toast.warn(msg);
          return false;
        }
        setError((err && err.message) || "派发任务失败");
        return false;
      }
    },
  }).finally(() => {
    presetAbort.abort();
    modelsRequest.cancel();
  });
}
