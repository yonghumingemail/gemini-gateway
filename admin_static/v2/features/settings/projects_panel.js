// 项目与权限面板：当前/默认/常用项目管理、通道共用项目写名单与全局策略设置
import { el, div, button, card, settingsActions, settingsRow, setChildren } from "../../core/dom.js";
import { apiFetch, channelOf, createRequestSlot } from "../../core/http.js";

// 仅在项目写权限受限或状态未确认时展示单条精简提示；正常状态不追加冗余能力芯片行。
function projectWriteNotice(confirmed, { isWritable, inherited, stale, effective }) {
  if (!confirmed || confirmed.listOnly || stale) return null;
  const writeCap = effective?.write;
  if (typeof writeCap !== "boolean") {
    return {
      state: "unknown",
      text: "写权限待确认",
      title: "未能确认本项目的实际写权限",
    };
  }
  if ((isWritable || inherited) && writeCap === false) {
    const reason = confirmed.allow_write === false
      ? "顶栏写入总开关已关闭"
      : confirmed.migration_required
        ? "旧网页连接尚未迁移至通道共用名单"
        : "并非所有有效网页连接均允许写入";
    return {
      state: "restricted",
      text: `写入受限 · ${reason}`,
      title: `写入受限：${reason}`,
    };
  }
  return null;
}

class LegacyProjectPolicy extends Error {}

async function requestProjectPolicy(channel, signal, revision) {
  const value = revision
    ? await apiFetch("/admin/api/web_fs_access/migrate?channel=" + channel, {
        method: "POST", body: { revision }, signal,
      })
    : await apiFetch("/admin/api/web_fs_access?channel=" + channel, { signal, cache: "no-store" });
  const invalid = "未收到当前通道的有效权限信息，请刷新。";
  if (value?.ok !== true || value.channel !== channel || typeof value.allow_write !== "boolean" ||
      !Array.isArray(value.projects) || !value.projects.every((p) => p?.name && p.root)) {
    throw new Error(invalid);
  }
  // 旧版按连接返回整套写配置；缺一个新版字段、空列表或网络故障都不足以判断版本。
  if (!revision && Array.isArray(value.connections) && value.connections.length && value.connections.every((c) =>
        typeof c?.write_enabled === "boolean" && Array.isArray(c.writable_projects) &&
        Array.isArray(c.inherited_projects) && Array.isArray(c.stale_projects)) &&
      ["writable_projects", "inherited_projects", "stale_projects", "migration_required",
        "migration_revision", "migration_changes"].every((key) => !(key in value))) {
    throw new LegacyProjectPolicy("网关仍运行旧版；更新并重启后刷新管理台");
  }
  if (typeof value.migration_required !== "boolean" || typeof value.migration_revision !== "string" ||
      !Array.isArray(value.migration_changes) ||
      (value.migration_required && (!value.migration_revision || !value.migration_changes.length)) ||
      !value.migration_changes.every((c) => typeof c?.connection_id === "string" &&
        Array.isArray(c.added_projects) && Array.isArray(c.removed_projects) && Array.isArray(c.stale_projects)) ||
      !Array.isArray(value.writable_projects) || !Array.isArray(value.inherited_projects) ||
      !Array.isArray(value.stale_projects)) {
    throw new Error(invalid);
  }
  return value;
}

// 迁移旧记录不应改写本通道的项目清单、目录绑定或写入总开关。
function sameWriteScope(before, after) {
  const same = (a, b) => a.length === b.length && a.every((name) => b.includes(name));
  const roots = new Map(after.projects.map((p) => [p.name, p.root]));
  return before.allow_write === after.allow_write &&
    same(before.writable_projects, after.writable_projects) &&
    same(before.inherited_projects, after.inherited_projects) &&
    same(before.stale_projects, after.stale_projects) &&
    before.writable_projects.every((name) => roots.get(name) === before.projects.find((p) => p.name === name)?.root);
}

function currentScope(preview) {
  const projects = preview.projects.filter((p) => preview.writable_projects.includes(p.name));
  if (!projects.length) return el("p", null, "当前通道尚无明确授权的可写项目。");
  return el("ul", { className: "gw-settings__web-fs-projects" },
    projects.map((p) => el("li", null, p.name + (p.is_current ? "（当前根目录）" : "") + "：" + p.root)));
}

// Dot 派发依赖双通道写入总开关。
function collectDualWriteIssues(state) {
  const issues = [];
  for (const [key, name] of [["gemini", "Gemini"], ["chatgpt", "ChatGPT"]]) {
    const ch = state?.channels?.[key];
    if (!ch || ch.ok === false) continue;
    if (ch.allow_write === false) issues.push(name + " 通道的写入总开关已关闭");
  }
  return issues;
}

function fetchWriteState(signal) {
  return apiFetch("/admin/live_state?channel=all&topics=projects", {
    signal, cache: "no-store", timeoutMs: 3500,
  });
}

// 主请求与写开关诊断并行；刷新、切通道和卸载时一起取消，诊断绝不触发写重试。
function wakeupRequests(isCurrent, parentSignal) {
  const main = createRequestSlot();
  const diagnosis = createRequestSlot();

  async function check(onRead) {
    const slot = diagnosis.start(parentSignal);
    try {
      const state = await fetchWriteState(slot.signal);
      if (isCurrent() && slot.current()) onRead(state);
    } catch (err) {
      // 写权限诊断失败不影响读取 Dot 配置与急停。
    } finally {
      slot.finish();
    }
  }

  return {
    check,
    start() {
      diagnosis.cancel();
      return main.start(parentSignal);
    },
    cancel() {
      main.cancel();
      diagnosis.cancel();
    },
  };
}

function renderWakeupToggle(toggle, enabled) {
  toggle.className = enabled ? "gw-btn gw-btn--danger" : "gw-btn gw-btn--primary";
  toggle.textContent = enabled ? "关闭" : "开启";
}

const DOT_TTL_OPTIONS = [
  { value: "7200", label: "2 小时" },
  { value: "28800", label: "8 小时" },
  { value: "", label: "手动关闭前一直有效" },
];

function parseDotTtl(raw) {
  if (raw === "" || raw === null || raw === undefined || raw === "null") return null;
  const num = Number(raw);
  if (num === 7200 || num === 28800) return num;
  return 7200;
}

function formatDotExpiry(expiresAt) {
  if (expiresAt === null || expiresAt === undefined) return "";
  const num = Number(expiresAt);
  if (!Number.isFinite(num) || num <= 0) return "";
  // 兼容秒级与毫秒级 Unix 时间戳
  const ms = num > 1e12 ? num : num * 1000;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (v) => String(v).padStart(2, "0");
  const text = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return ms <= Date.now() ? `${text}（已过期）` : text;
}

function resolveDotTtlSelectValue(next, currentVal) {
  if (next.has_ttl_s) {
    if (next.ttl_s === null) return "";
    if (next.ttl_s === 7200) return "7200";
    if (next.ttl_s === 28800) return "28800";
    // 兼容服务端其他正数 TTL：大于 2h 时归档到 8h 选项，避免刷新再保存时静默缩短
    return next.ttl_s > 7200 ? "28800" : "7200";
  }
  if (next.enabled && next.expires_at === null) {
    return "";
  }
  if (next.enabled && typeof next.expires_at === "number" && next.expires_at > 0) {
    const expMs = next.expires_at > 1e12 ? next.expires_at : next.expires_at * 1000;
    const remainingS = (expMs - Date.now()) / 1000;
    if (remainingS > 7200) return "28800";
    return currentVal;
  }
  return currentVal;
}

async function dotWakeupFailure(err, nextEnabled, signal) {
  const code = err?.payload?.error_code || err?.payload?.code || err?.code;
  if (err?.status === 401) return "登录已过期，请重新登录。";
  if (code === "DOT_SETTING_UNAVAILABLE") {
    return "网关暂时无法读写 Dot 唤醒设置。";
  }
  if (code === "INVALID_DOT_SETTING") {
    return "网关不接受当前 Dot 唤醒配置（TTL/参数无效），请核对后重试。";
  }
  if (code === "DOT_DENIED" || err?.status === 403) {
    if (nextEnabled !== true) {
      return "网关拒绝了请求，请使用本机管理控制台重试。";
    }
    try {
      const state = await fetchWriteState(signal);
      const issues = collectDualWriteIssues(state);
      if (issues.length) {
        return { message: issues.join("；") + "。请在对应通道的「项目与权限」中核对。", dualState: state };
      }
    } catch { /* 诊断失败不阻塞主错误回显，严禁自动重试写操作 */ }
    return "网关拒绝开启，请核对 Gemini、ChatGPT 两端的写入总开关与本机控制台权限。";
  }
  if (err?.name === "TimeoutError") return "网关响应超时，请稍后重试。";
  if (err?.status) return "网关请求失败（HTTP " + err.status + "）。";
  return "未收到有效的网关确认，请检查网络连接。";
}

function dotWakeupCard(isCurrent, parentSignal, initialLiveState, workspaceChannel) {
  let confirmed = null;
  let pendingRead = false;
  let pendingWrite = false;
  const requests = wakeupRequests(isCurrent, parentSignal);
  let ttlDirty = false;
  // 分别缓存两端写入开关状态，支持 /admin/live_state?channel=all 与单通道 SSE 实时联动
  const channelWrites = { gemini: null, chatgpt: null };
  const permissionList = div("gw-settings__list");
  const permissionStatus = el("p", { role: "status", "data-testid": "dot-write-feedback" });
  const dotPolicyReads = createRequestSlot();
  let dotPolicy = null;
  let policyVersion = 0;
  let changingPermission = false;

  async function refreshDotPolicy(migration = null) {
    if (migration && (changingPermission || !migration.migration_required || migration !== dotPolicy)) return;
    const version = ++policyVersion;
    const slot = dotPolicyReads.start(parentSignal);
    const active = () => isCurrent() && slot.current() && version === policyVersion;
    if (migration) {
      changingPermission = true;
      permissionStatus.textContent = "";
      renderPermissions();
    }
    try {
      const value = await requestProjectPolicy("chatgpt", slot.signal, migration?.migration_revision);
      if (!active()) return;
      if (migration) {
        if (value.migration_required || value.migration_changes.length || !sameWriteScope(migration, value)) {
          throw new Error("Dot 项目写权限与预览不一致，请刷新核对。");
        }
        permissionStatus.textContent = "已改用 Dot 通道共用写名单";
      }
      dotPolicy = value;
    } catch (err) {
      if (active()) {
        dotPolicy = null;
        if (migration) permissionStatus.textContent = err?.message || "未能确认 Dot 旧授权已切换，请刷新核对。";
      }
    } finally {
      slot.finish();
      if (migration && isCurrent()) changingPermission = false;
      if (active()) renderPermissions();
    }
  }

  async function setDotPermission(fields) {
    if (changingPermission || !isCurrent()) return;
    changingPermission = true;
    policyVersion++;
    permissionStatus.textContent = "";
    renderPermissions();
    try {
      const res = await apiFetch("/admin/api/action", {
        method: "POST", body: { ...fields, channel: "chatgpt" }, signal: parentSignal,
      });
      if (!isCurrent()) return;
      const matched = fields.op === "toggle_write" ? res?.allow_write === fields.enabled
        : res?.name === fields.name && Array.isArray(res?.writable_projects) &&
          res.writable_projects.includes(fields.name) === fields.enabled;
      if (res?.ok !== true || res.channel !== "chatgpt" || res.op !== fields.op || !matched)
        throw new Error("未能确认 Dot 写权限，请刷新核对。");
      if (fields.op === "toggle_write") channelWrites.chatgpt = res.allow_write;
      permissionStatus.textContent = "Dot 写权限已更新";
    } catch (err) {
      if (isCurrent()) {
        if (err?.status === 409 && (err.code === "WEB_FS_STALE" || err.payload?.error_code === "WEB_FS_STALE")) {
          permissionStatus.textContent = "Dot 项目或写权限已变化，本次未写入，已刷新最新状态。";
        } else {
          permissionStatus.textContent = err?.message || "Dot 写权限更新失败";
        }
      }
    } finally {
      if (isCurrent()) {
        await Promise.all([refreshDotPolicy(), requests.check((state) => applyWriteStateFromLive(state))]);
        if (isCurrent()) { changingPermission = false; syncControls(); }
      }
    }
  }

  function renderPermissions() {
    const allowed = channelWrites.chatgpt;
    const checked = (value, off) => ({ role: "switch", "aria-checked": String(value === true),
      disabled: changingPermission || off });
    const global = button("dot-toggle-write", allowed == null ? "状态未确认" : allowed ? "关闭总开关" : "开启总开关",
      () => setDotPermission({ op: "toggle_write", enabled: !allowed }), checked(allowed, typeof allowed !== "boolean"));
    const policy = dotPolicy;
    const names = (items) => items.join("、") || "无";
    const staleNotice = policy?.stale_projects.length
      ? el("p", { className: "gw-settings__row-meta", "data-testid": "dot-stale-notice" },
          "已失效的 Dot 授权未计入可写范围：" + names(policy.stale_projects))
      : null;
    const migrationNotice = policy?.migration_required
      ? el("div", { className: "gw-settings__alert", "data-testid": "dot-project-migration" },
          el("strong", null, "确认将旧 Dot/ChatGPT 连接的写权限改为通道共用名单"),
          el("ul", null, policy.migration_changes.map((row) => el("li", null,
            "连接 …" + row.connection_id.slice(-8) + "：新增 " + names(row.added_projects) +
            "；移除 " + names(row.removed_projects) + "；已失效 " + names(row.stale_projects)))),
          el("button", { type: "button", className: "gw-btn gw-btn--primary", disabled: changingPermission,
            "data-testid": "dot-project-migrate", onClick: () => refreshDotPolicy(policy),
          }, "确认改用 Dot 通道名单"))
      : null;
    const projects = policy?.projects.map(({name, root}) => {
      const stale = policy.stale_projects.includes(name);
      const enabled = policy.writable_projects.includes(name) || stale;
      const btnLabel = stale ? "移出失效项" : enabled ? "关闭写授权" : "开启写授权";
      return settingsRow(null, name, root, button("dot-toggle-project-write-" + name, btnLabel,
        () => { if (dotPolicy === policy) return setDotPermission({ op: "toggle_project_write", name,
          expected_enabled: enabled, expected_root: root, enabled: !enabled }); }, checked(enabled, policy.project_write_cas !== true)));
    });
    setChildren(permissionList, [settingsRow(null, "Dot / GPT 写入总开关", "/gpt/mcp", global),
      staleNotice, migrationNotice,
      ...(projects || [el("p", null, "未确认 Dot 项目写权限，请刷新状态。")])]);
  }

  const status = el("span", {
    role: "status",
    "aria-atomic": "true",
    className: "gw-pill gw-pill--info",
    "data-testid": "dot-wakeup-status",
  }, "读取中…");
  const detail = el("div", {
    role: "alert",
    className: "gw-settings__row-meta gw-settings__dot-error",
    "data-testid": "dot-wakeup-detail",
  });
  const meta = el("div", {
    className: "gw-settings__row-meta",
    "data-testid": "dot-wakeup-meta",
  });
  const writeGuard = el("div", {
    role: "alert",
    className: "gw-settings__alert gw-settings__dot-guard",
    hidden: true,
    "data-testid": "dot-wakeup-write-guard",
  });
  const ttlSelect = el(
    "select",
    {
      className: "gw-select",
      "aria-label": "Dot 唤醒有效期",
      "data-testid": "dot-wakeup-ttl",
      onChange: () => {
        ttlDirty = true;
        syncControls();
      },
    },
    DOT_TTL_OPTIONS.map((opt) =>
      el("option", { value: opt.value, selected: opt.value === "7200" }, opt.label)
    )
  );
  // 显式在子节点挂载后设置默认值，确保真实浏览器与 DOM shim 选中项一致
  ttlSelect.value = "7200";

  const toggle = el("button", {
    type: "button",
    role: "switch",
    "aria-checked": "false",
    className: "gw-btn gw-btn--primary",
    disabled: true,
    "data-testid": "dot-wakeup-toggle",
    onClick: () => {
      if (toggle.disabled || pendingWrite || !confirmed) return;
      submitConfig(!confirmed.enabled);
    },
  }, "切换");
  const saveBtn = el("button", {
    type: "button",
    className: "gw-btn",
    disabled: true,
    "data-testid": "dot-wakeup-save",
    onClick: () => {
      if (saveBtn.disabled || pendingWrite || !confirmed) return;
      submitConfig(confirmed.enabled);
    },
  }, "保存配置");
  const refresh = el("button", {
    type: "button",
    className: "gw-btn",
    "data-testid": "dot-wakeup-refresh",
    onClick: () => loadStatus({ forceSyncTtl: true }),
  }, "刷新状态");

  function setStatus(label, tone) {
    status.className = "gw-pill gw-pill--" + tone;
    status.textContent = label;
  }

  function applyWriteStateFromLive(state) {
    if (!state || typeof state !== "object") return;
    if (state.channels && typeof state.channels === "object") {
      for (const key of ["gemini", "chatgpt"]) {
        const ch = state.channels[key];
        if (ch && ch.ok !== false && typeof ch.allow_write === "boolean") {
          channelWrites[key] = ch.allow_write;
        }
      }
    } else if (typeof state.allow_write === "boolean") {
      // 单通道快照只代表实际发出它的工作区通道。
      channelWrites[state.channel || workspaceChannel] = state.allow_write;
    }
  }

  function getDualWriteIssues() {
    const issues = [];
    if (channelWrites.gemini === false) issues.push("Gemini 通道的写入总开关已关闭");
    if (channelWrites.chatgpt === false) issues.push("ChatGPT 通道的写入总开关已关闭");
    return issues;
  }

  function renderConfirmedMeta() {
    if (!confirmed) {
      meta.textContent = "";
      return;
    }
    const parts = ["投递方式：官方 MCP 事件"];
    if (confirmed.enabled) {
      const expText = formatDotExpiry(confirmed.expires_at);
      parts.push(expText ? `有效期至：${expText}` : "有效期：手动关闭前一直有效");
    } else {
      parts.push("当前未开启 Gemini 到 Dot 的唤醒派发");
    }
    if (typeof confirmed.max_turns === "number" && confirmed.max_turns > 0) {
      parts.push(`单次对话上限 ${confirmed.max_turns} 轮`);
    }
    if (confirmed.allowed_client_id) {
      parts.push(`允许客户端：${confirmed.allowed_client_id}`);
    }
    meta.textContent = parts.join("；");
  }

  function syncControls() {
    renderPermissions();
    const writeIssues = getDualWriteIssues();
    const writeBlocked = writeIssues.length > 0;
    const isEnabled = Boolean(confirmed && confirmed.enabled);

    if (writeBlocked) {
      writeGuard.hidden = false;
      writeGuard.textContent = isEnabled
        ? `检测到双通道写权限未同时开启（${writeIssues.join("；")}）。当前仍可点击「关闭」实现 0ms 急停。`
        : `无法开启：${writeIssues.join("；")}。请先同时开启 Gemini 与 ChatGPT 通道的写入总开关。`;
    } else {
      writeGuard.hidden = true;
      writeGuard.textContent = "";
    }

    const busyNow = pendingWrite || (pendingRead && confirmed === null);
    ttlSelect.disabled = pendingWrite;
    refresh.disabled = pendingWrite;

    if (!confirmed) {
      toggle.setAttribute("aria-checked", "false");
      toggle.className = "gw-btn gw-btn--primary";
      toggle.textContent = "切换";
      toggle.disabled = true;
      saveBtn.disabled = true;
      return;
    }

    toggle.setAttribute("aria-checked", isEnabled ? "true" : "false");
    renderWakeupToggle(toggle, isEnabled);
    if (isEnabled) {
      // 写入总开关关闭也不能阻塞 0ms 急停。
      toggle.disabled = pendingWrite;
    } else {
      toggle.disabled = busyNow || writeBlocked;
    }

    // 若当前已开启且双通道写关闭，仅允许急停关闭。
    saveBtn.disabled = busyNow || (isEnabled && writeBlocked);
  }

  function parseDotResponse(res, expectedEnabled) {
    if (!res || res.ok !== true || typeof res.enabled !== "boolean") {
      throw new Error("Unexpected dot wakeup state");
    }
    if (typeof expectedEnabled === "boolean" && res.enabled !== expectedEnabled) {
      throw new Error("Dot wakeup state mismatch");
    }
    const hasTtl = Object.prototype.hasOwnProperty.call(res, "ttl_s");
    const ttlValid = Number.isFinite(res.ttl_s) && res.ttl_s > 0;
    return {
      enabled: res.enabled,
      expires_at: typeof res.expires_at === "number" && Number.isFinite(res.expires_at) ? res.expires_at : null,
      has_ttl_s: hasTtl && (res.ttl_s === null || ttlValid),
      ttl_s: hasTtl && ttlValid ? res.ttl_s : null,
      allowed_client_id: typeof res.allowed_client_id === "string" ? res.allowed_client_id : "",
      max_turns: typeof res.max_turns === "number" && Number.isFinite(res.max_turns) ? res.max_turns : null,
    };
  }

  function loadStatus({ forceSyncTtl = false } = {}) {
    refreshDotPolicy();
    return requestConfig({ op: "get_dot_wakeup", channel: "chatgpt" }, forceSyncTtl);
  }

  function submitConfig(nextEnabled) {
    if (!isCurrent() || pendingWrite || !confirmed) return;
    const writeIssues = getDualWriteIssues();
    // 关闭时忽略尚未提交的有效期，直接急停。
    const stopping = confirmed.enabled && !nextEnabled;
    if (nextEnabled && writeIssues.length > 0) {
      detail.textContent = "开启已拦截：" + writeIssues.join("；") + "。";
      return syncControls();
    }
    return requestConfig({
      op: "set_dot_wakeup", channel: "chatgpt", enabled: nextEnabled,
      ttl_s: stopping ? null : parseDotTtl(ttlSelect.value),
    }, true);
  }

  async function requestConfig(body, forceSyncTtl) {
    if (!isCurrent() || pendingWrite) return;
    const writing = body.op === "set_dot_wakeup";
    const slot = requests.start();
    const current = () => isCurrent() && slot.current();
    pendingRead = !writing;
    pendingWrite = writing;
    detail.textContent = "";
    setStatus(writing ? "保存中…" : "读取中…", "info");
    syncControls();
    if (!writing) {
      requests.check((live) => {
        applyWriteStateFromLive(live);
        syncControls();
      });
    }

    try {
      const res = await apiFetch("/admin/api/action", {
        method: "POST", body, signal: slot.signal, cache: "no-store",
      });
      if (!current()) return;
      const next = parseDotResponse(res, body.enabled);
      confirmed = next;
      if (forceSyncTtl || !ttlDirty) {
        ttlSelect.value = resolveDotTtlSelectValue(next, ttlSelect.value);
        ttlDirty = false;
      }
      setStatus(next.enabled ? "已开启" : "已关闭", next.enabled ? "ok" : "warn");
      renderConfirmedMeta();
    } catch (err) {
      if (!current() || err?.name === "AbortError") return;
      setStatus(writing ? "保存失败" : "状态未知", "danger");
      const last = confirmed === null ? "" : "上次确认：" + (confirmed.enabled ? "已开启" : "已关闭") + "。";
      detail.textContent = last + "正在核对原因…";
      if (writing) renderConfirmedMeta();
      const diag = await dotWakeupFailure(err, body.enabled ?? null, slot.signal);
      if (!current()) return;
      if (diag?.dualState) applyWriteStateFromLive(diag.dualState);
      detail.textContent = last + (typeof diag === "string" ? diag : diag.message);
    } finally {
      if (slot.current()) {
        pendingRead = pendingWrite = false;
        if (isCurrent()) syncControls();
      }
      slot.finish();
    }
  }

  applyWriteStateFromLive(initialLiveState);
  syncControls();

  // 卡片挂载后再拉取初始状态；已切换通道或卸载时跳过。
  Promise.resolve()
    .then(() => Promise.resolve())
    .then(() => {
      if (isCurrent()) loadStatus();
    });

  const element = el("section", { className: "gw-card", "data-testid": "dot-wakeup-card" },
    div("gw-settings__row",
      div("gw-settings__row-main",
        settingsActions(el("h2", { className: "gw-card__title" }, "允许 Gemini 唤起 Dot"), status),
        detail, meta,
        div("gw-settings__row-meta", "review_kind 为工作流约定，服务端不逐工具拦截。plan / review 只读，execute 限授权读写与验证，禁止递归派发。"),
        div("gw-settings__row-meta",
          "启用需同时开启 Gemini 和 ChatGPT 写入总开关。派发仅通过官方 MCP 事件，需有效订阅。")
      ),
      settingsActions(toggle, refresh)
    ),
    writeGuard, permissionList, permissionStatus,
    div("gw-settings__form gw-settings__dot-form",
      el("label", { className: "gw-settings__field" },
        el("span", { className: "gw-settings__label" }, "自动失效时长 (TTL)"), ttlSelect),
      div("gw-settings__field gw-settings__dot-save-field",
        el("span", { className: "gw-settings__label" }, "配置操作"), saveBtn)
    )
  );

  return {
    element,
    syncLiveState(state) {
      applyWriteStateFromLive(state);
      syncControls();
    },
    refreshPolicy() {
      return refreshDotPolicy();
    },
    cancelPending() {
      requests.cancel();
      dotPolicyReads.cancel();
    },
  };
}

export function createProjectsPanel(ctx = {}) {
  const { store, router, toast } = ctx;

  let containerEl = null;
  let destroyed = false;
  let busy = false;
  let abortController = null;
  const unsubs = [];

  let liveState = null;
  let projectsSnapshot = null;
  let addPathInput = null;
  let addNameInput = null;
  let draftChannel = null;
  let wakeup = null;
  const liveReads = createRequestSlot();
  let policy = null;
  let policyRequest = 0;
  let migrating = false;
  let policyMessage = "";

  const getChannel = () => channelOf(ctx, ctx.routeState?.channel || "gemini");

  function syncFromStore() {
    if (!store || typeof store.getState !== "function") return;
    const snapshot = store.getState();
    // 顶栏先改路由再切换 store；不能取上个通道的写名单画当前开关。
    if (snapshot.channel && snapshot.channel !== getChannel()) return;
    const data = snapshot.data || {};
    if (data.live_state) {
      liveState = { ...data.live_state };
    }
    if (data.projects) {
      projectsSnapshot = { ...data.projects };
    }
  }

  function applySnapshot(snap) {
    if (!snap || typeof snap !== "object") return;
    liveState = { ...(liveState || {}), ...snap };
  }

  async function runAction(body, successMsg) {
    if (destroyed || busy) return null;
    const channel = getChannel();
    busy = true;
    render();
    try {
      const res = await apiFetch("/admin/api/action", {
        method: "POST",
        body: { channel, ...body },
        signal: abortController?.signal,
      });
      if (destroyed || getChannel() !== channel) return null;
      if (body.op === "toggle_project_write") {
        const matches = (names) => Array.isArray(names) && names.includes(body.name) === body.enabled;
        if (res?.ok !== true || res.channel !== channel || res.op !== body.op || res.name !== body.name ||
            !matches(res.writable_projects) || !matches(res.snapshot?.writable_projects)) {
          throw new Error("未能确认当前通道的项目写权限，请刷新核对。");
        }
      }
      if (res && res.snapshot) {
        applySnapshot(res.snapshot);
      } else if (res) {
        applySnapshot(res);
      }
      if (["toggle_project_write", "remove_project", "switch"].includes(body.op)) {
        refreshPolicy();
        if (body.op !== "toggle_project_write") wakeup?.refreshPolicy?.();
      }
      if (toast && successMsg) toast.success(successMsg);
      return res;
    } catch (err) {
      if (err && err.name === "AbortError") return null;
      if (body.op === "toggle_project_write" && !destroyed && getChannel() === channel) {
        if (err?.status === 409 && (err.code === "WEB_FS_STALE" || err.payload?.error_code === "WEB_FS_STALE")) {
          await refreshPolicy();
          if (!destroyed && getChannel() === channel && toast) toast.error("项目或写权限已变化，本次未写入。请核对最新状态。");
          return null;
        }
        policyRequest += 1;
        policy = null;
        policyMessage = "未能确认本通道的写名单，请刷新核对。";
      }
      if (toast) toast.error(err && err.message ? err.message : "操作失败");
      return null;
    } finally {
      busy = false;
      if (!destroyed) render();
    }
  }

  async function refreshLiveState() {
    if (destroyed) return;
    const channel = getChannel();
    const slot = liveReads.start(abortController.signal);
    try {
      const res = await apiFetch(`/admin/live_state?channel=${encodeURIComponent(channel)}`, { signal: slot.signal });
      if (slot.current() && channel === getChannel() && res && typeof res === "object") {
        liveState = res;
        render();
      }
    } catch { /* 依赖后续 SSE 推送 */ }
    finally { slot.finish(); }
  }

  function runPickFolder(op) {
    return submitFolder({ op });
  }

  function runAddProject(pathVal, nameVal) {
    const path = String(pathVal || "").trim();
    const name = String(nameVal || "").trim();
    if (!path) return toast?.warn("请先输入目录路径");
    return submitFolder(name ? { path, name } : { path });
  }

  async function submitFolder(fields) {
    if (destroyed || busy) return;
    const picking = !!fields.op;
    const original = getChannel();
    const channel = original && original !== "all" ? original : "gemini";
    const signal = abortController.signal;
    const current = () => !signal.aborted && original === getChannel();
    busy = true;
    render();
    try {
      const res = await apiFetch(picking ? "/admin/pick_folder" : "/admin/add_project", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ ...fields, channel }).toString(),
        timeoutMs: picking ? 0 : undefined,
        signal,
      });
      if (!current()) return;
      if (picking && res?.cancelled) return toast?.info("已取消选择文件夹");
      if (!picking && draftChannel === original) {
        addPathInput.value = addNameInput.value = "";
      }
      if (picking && res?.snapshot) applySnapshot(res.snapshot);
      else await refreshLiveState();
      if (!current()) return;
      refreshPolicy();
      wakeup?.refreshPolicy?.();
      if (fields.op === "switch") toast?.success(`已切换当前目录: ${res?.path || ""}`);
      else if (picking && res?.already_exists) toast?.info(`该目录已在常用项目中: ${res.name || res.path}`);
      else {
        const item = picking ? res?.name || res?.path || "" : fields.name || fields.path;
        toast?.success(`已加入常用项目: ${item}`);
      }
    } catch (err) {
      if (current() && err?.name !== "AbortError") {
        toast?.error(err?.message || (picking ? "选择文件夹失败" : "添加常用项目失败"));
      }
    } finally {
      if (!signal.aborted) {
        busy = false;
        render();
      }
    }
  }

  // 查询通道与项目的生效能力。旧授权有差异时，只在用户确认完整预览后迁移。
  async function refreshPolicy(migration = null) {
    const channel = getChannel();
    if (destroyed || migrating || !["gemini", "chatgpt"].includes(channel)) return;
    if (migration && (busy || !migration.migration_required || migration !== policy || migration.channel !== channel)) return;
    const seq = ++policyRequest;
    const signal = abortController.signal;
    const active = () => !destroyed && !signal.aborted && getChannel() === channel && seq === policyRequest;
    policyMessage = "";
    if (migration) {
      migrating = true;
      busy = true;
    } else {
      policy = null;
    }
    render();
    try {
      const result = await requestProjectPolicy(channel, signal, migration?.migration_revision);
      if (!active()) return;
      if (migration) {
        if (result.migration_required || result.migration_changes.length || !sameWriteScope(migration, result)) {
          throw new Error("项目写权限与预览不一致");
        }
        if (toast) toast.success("已改用本通道的项目写名单");
      }
      policy = result;
    } catch (err) {
      if (!active()) return;
      policy = null;
      policyMessage = err instanceof LegacyProjectPolicy ? err.message
        : migration ? "未能确认旧授权已切换，请刷新核对。" : "未能读取网页代理的写权限状态。";
      if (!migration) {
        // 旧服务或网页授权暂不可用时，单独核实当前通道的原名单，不猜网页写入结果。
        render();
        try {
          const live = await apiFetch("/admin/live_state?channel=" + channel + "&topics=projects", { signal, cache: "no-store" });
          if (active() && live?.ok === true && !live.channels && (live.channel ?? "gemini") === channel &&
              Array.isArray(live.projects) && live.project_paths && Array.isArray(live.writable_projects)) {
            policy = { channel, listOnly: true, writable_projects: live.writable_projects,
              projects: live.projects.map((name) => ({ name, root: live.project_paths[name] })),
              stale_projects: [], inherited_projects: [] };
          }
        } catch { /* 两份状态都未确认，保留刷新提示。 */ }
      }
    } finally {
      if (migration) migrating = busy = false;
      if (active()) render();
    }
  }

  function refreshIfScopeChanged(previous, incoming) {
    const changed = ["writable_projects", "projects", "project_paths", "project_root", "current_project",
      "allow_write", "exec_armed", "enable_dispatch", "verify_profiles"]
      .some((key) => key in incoming && JSON.stringify(previous?.[key]) !== JSON.stringify(incoming[key]));
    if (changed) refreshPolicy();
  }

  function writeTarget(channel) {
    const preview = policy?.channel === channel ? policy : null;
    const label = channel === "chatgpt" ? "ChatGPT" : "Gemini";
    const names = (items) => items.join("、") || "无";
    return el("section", { className: "gw-settings__list", "data-testid": "project-write-target" },
      settingsActions(
        el("strong", null, label + " · 通道共用规则"),
        button("project-policy-refresh", "刷新权限", () => refreshPolicy(), { disabled: busy || (!preview && !policyMessage) })
      ),
      el("p", { className: "gw-settings__row-meta" },
        "开关只调整本项目的直接写授权；实际写入还受顶栏写入总开关、父项目授权及有效网页连接状态影响。"),
      policyMessage ? el("div", { className: "gw-settings__alert", role: "alert", "data-testid": "project-policy-error" },
        policyMessage) : null,
      preview && !policyMessage && preview.project_write_cas !== true
        ? el("p", { className: "gw-settings__alert" }, "网关暂不支持校验项目写权限变更，请更新并重启后刷新管理台。") : null,
      preview?.stale_projects.length ? el("p", { className: "gw-settings__row-meta" },
        "已失效的项目未计入可写范围：" + names(preview.stale_projects)) : null,
      preview?.migration_required ? el("div", { className: "gw-settings__alert", "data-testid": "project-migration" },
        el("strong", null, "确认将旧网页连接的写权限改为 " + label + " 通道共用名单"),
        el("p", null, "确认前，旧连接只能写原授权和本名单都允许的范围，部分项目可能暂时不可写。确认后，以本名单及实际子目录为准，不必重新关联。"),
        currentScope(preview),
        el("p", null, "以下变化按项目范围计算，不含顶栏总开关的影响："),
        el("ul", null, preview.migration_changes.map((row) => el("li", null,
          "连接 …" + row.connection_id.slice(-8) + "：新增 " + names(row.added_projects) +
          "；移除 " + names(row.removed_projects) + "；已失效 " + names(row.stale_projects)))),
        el("button", { type: "button", className: "gw-btn gw-btn--primary", disabled: busy,
          "data-testid": "project-migrate", onClick: () => refreshPolicy(preview),
        }, "确认改用本通道名单")
      ) : null
    );
  }

  function syncWakeup(channel) {
    if (wakeup?.channel !== channel) {
      wakeup?.cancelPending();
      wakeup = null;
      const current = () => !destroyed && getChannel() === channel && wakeup === ctrl;
      const ctrl = { channel, ...dotWakeupCard(current, abortController.signal, liveState, channel) };
      wakeup = ctrl;
    } else {
      wakeup.syncLiveState(liveState);
    }
  }

  function overviewRow(label, value, testId) {
    return div("gw-settings__row", div("gw-settings__row-main",
      el("span", { className: "gw-settings__label" }, label),
      el("span", { className: "gw-settings__row-meta mono", "data-testid": testId }, value)
    ));
  }

  function render() {
    if (!containerEl || destroyed) return;

    const channel = getChannel();
    const hasChannel = channel === "gemini" || channel === "chatgpt";
    const state = liveState || {};
    const projSnap = projectsSnapshot || {};
    const currentProject = state.current_project || projSnap.current_project || "未选择";
    const projectRoot = state.project_root || "";
    const defaultProject = state.default_project || "未设置";
    const projects = Array.isArray(state.projects)
      ? state.projects
      : Array.isArray(projSnap.projects)
        ? projSnap.projects
        : [];
    const projectPaths = state.project_paths || projSnap.project_paths || {};
    // store.switchChannel 暂时保留上一通道的项目缓存，不能据此反转当前通道的真实权限。
    const confirmed = policy?.channel === channel ? policy : null;
    const writableSet = new Set(confirmed?.writable_projects);
    const staleSet = new Set(confirmed?.stale_projects);
    const inheritedSet = new Set(confirmed?.inherited_projects);
    const confirmedProjects = new Map(confirmed?.projects.map((p) => [p.name, p]));

    const autoKill = Boolean(state.auto_kill_anomalies);
    const timeoutMax = Number(state.job_timeout_max_s ?? 7200);
    const timeoutMin = Number(state.job_timeout_min_s ?? 60);
    const timeoutHardMax = Number(state.job_timeout_hard_max_s ?? 7200);

    // Keep the current draft through SSE rerenders and failed submissions, not channel changes.
    const sameChannel = draftChannel === channel;
    draftChannel = channel;
    const pathDraft = sameChannel ? addPathInput?.value || "" : "";
    const nameDraft = sameChannel ? addNameInput?.value || "" : "";
    const focused = sameChannel && (document.activeElement === addPathInput || document.activeElement === addNameInput)
      ? document.activeElement : null;
    const focusPath = focused === addPathInput;

    const overviewCard = el("section", { className: "gw-card gw-card--hero", "data-testid": "projects-overview-card" },
      div("gw-card__header",
        el("h2", { className: "gw-card__title" }, "当前与默认项目"),
        settingsActions(
          el("span", { className: "gw-badge mono", "data-testid": "settings-current-project" }, currentProject),
          button("btn-pick-switch-project", "更换目录", () => runPickFolder("switch"), { disabled: busy || !hasChannel })
        )
      ),
      div("gw-settings__list",
        overviewRow("当前工作目录 (project_root)", projectRoot || "未绑定，请添加合法目录并切换到该项目"),
        overviewRow("默认启动项目 (default_project)", defaultProject, "settings-default-project")
      )
    );

    function projectRow(name) {
      const path = projectPaths[name] || "";
      const isCurrent = name === currentProject;
      const isWritable = writableSet.has(name);
      const stale = staleSet.has(name);
      const inherited = inheritedSet.has(name);
      const onList = isWritable || stale;
      const project = confirmedProjects.get(name);
      const expectedRoot = project?.root || "";
      const effective = project?.capabilities;
      const canWrite = effective?.write === true;
      const readOnly = effective?.read === true && effective.write === false && !confirmed?.migration_required;
      const known = confirmed && (expectedRoot !== "" || stale);
      const editable = known && confirmed.project_write_cas === true;
      const writableLabel = !known ? "状态未确认"
        : confirmed.listOnly ? (onList ? "已列入名单" : "未列入名单")
        : stale ? (inherited ? "原授权已失效 · 继承父项目" : "原授权已失效")
        : isWritable ? (inherited ? "已列入名单 · 亦继承父项目" : canWrite ? "可写" : "已列入名单")
        : inherited ? "继承父项目" : readOnly ? "只读" : "未列入名单";
      const isDefault = Boolean(path && defaultProject && path === defaultProject);
      function toggleWrite() {
        if (!editable || getChannel() !== channel || policy !== confirmed) return;
        return runAction({
          op: "toggle_project_write", name, enabled: !onList, expected_enabled: onList, expected_root: expectedRoot,
        }, `${name} 已${onList ? "移出" : "加入"}本通道写名单`);
      }

      const badgeClass = stale ? "gw-pill gw-pill--warn"
        : canWrite ? "gw-pill gw-pill--ok" : "gw-pill";
      const writeText = !known ? "待核对" : stale ? "移出失效项" : isWritable ? "关闭写权限" : "开启写权限";
      const title = [
        el("span", null, name),
        isCurrent && el("span", { className: "gw-pill gw-pill--ok" }, "当前"),
        isDefault && el("span", { className: "gw-pill gw-pill--info" }, "默认"),
        el("span", { className: badgeClass, "data-testid": `project-write-badge-${name}` },
          hasChannel ? writableLabel : "未选通道"),
      ];
      const controls = settingsActions(
        button(`btn-switch-project-${name}`, isCurrent ? "当前项目" : "切换",
          () => runAction({ op: "switch", name }, `已切换项目至 ${name}`), { disabled: busy || isCurrent }),
        button(`btn-default-project-${name}`, "设为默认",
          () => runAction({ op: "set_default", name, path }, `已将 ${name} 设为默认项目`), { disabled: busy || isDefault }),
        hasChannel && button(`btn-toggle-project-write-${name}`, writeText, toggleWrite, {
          role: stale || !known ? "button" : "switch",
          "aria-checked": stale || !known ? null : String(isWritable),
          disabled: busy || !editable, variant: isWritable && "primary",
        }),
        button(`btn-remove-project-${name}`, "删除",
          () => runAction({ op: "remove_project", name }, `已移除常用项目 ${name}`), { disabled: busy, variant: "danger" })
      );
      const notice = hasChannel && known
        ? projectWriteNotice(confirmed, { isWritable, inherited, stale, effective })
        : null;
      const details = [
        div("gw-settings__row-meta mono", expectedRoot || path || "路径未知"),
        notice && div("gw-settings__row-meta", el("span", {
          className: "gw-pill gw-pill--warn",
          "data-testid": `project-write-notice-${name}`,
          "data-state": notice.state,
          title: notice.title,
        }, notice.text)),
      ];
      return settingsRow(`project-row-${name}`, title, details, controls, isCurrent);
    }

    addPathInput = el("input", {
      type: "text", className: "gw-input gw-settings__inline-path mono", disabled: busy, value: pathDraft,
      placeholder: "输入或粘贴目录路径，如 C:\\Work\\my-app",
      "aria-label": "常用项目目录路径", "data-testid": "input-add-project-path",
    });
    addNameInput = el("input", {
      type: "text", className: "gw-input gw-settings__inline-name", disabled: busy, value: nameDraft,
      placeholder: "别名（可选）", "aria-label": "常用项目别名", "data-testid": "input-add-project-name",
    });
    const addProjectForm = el("form", {
      className: "gw-settings__inline-add", "data-testid": "form-add-project",
      onSubmit(event) {
        event?.preventDefault?.();
        runAddProject(addPathInput.value, addNameInput.value);
      },
    }, addPathInput, addNameInput, button("btn-add-project-submit", "添加路径", null, { disabled: busy, type: "submit" }));

    const listCard = el("section", { className: "gw-card", "data-testid": "projects-list-card" },
      div("gw-card__header",
        settingsActions(
          el("h2", { className: "gw-card__title" }, "常用项目与写权限"),
          el("span", { className: "gw-badge" }, `共 ${projects.length} 个`)
        ),
        settingsActions(
          button("btn-pick-add-project", "+ 选择文件夹", () => runPickFolder("add"), { disabled: busy, variant: "primary" })
        )
      ),
      addProjectForm,
      hasChannel ? writeTarget(channel) : null,
      div("gw-settings__list", projects.length ? projects.map(projectRow)
        : div("gw-settings__empty", "暂无常用项目，可通过下方或工作区添加。"))
    );

    const timeoutInput = el("input", {
      type: "number", className: "gw-input", value: String(timeoutMax), min: String(timeoutMin),
      max: String(timeoutHardMax), style: { width: "110px" }, "data-testid": "input-job-timeout-max",
    });
    const saveTimeout = () => {
      const val = Number(timeoutInput.value);
      runAction({ op: "set_job_timeout", job_timeout_max_s: val }, `超时上限已更新为 ${val}s`);
    };
    const toggleAutoKill = () => runAction(
      { op: "set_auto_kill_anomalies", enabled: !autoKill }, `异常自动熔断已${!autoKill ? "开启" : "关闭"}`
    );
    const policyCard = card("projects-policy-card", "全局安全与运行策略", null,
      div("gw-settings__list",
        settingsRow(null, "异常进程自动熔断 (auto_kill_anomalies)",
          div("gw-settings__row-meta", "高置信度死锁/失控进程自动终止，关闭时仅告警"),
          button("btn-toggle-auto-kill", autoKill ? "已开启" : "已关闭", toggleAutoKill, {
            role: "switch", "aria-checked": String(autoKill), variant: autoKill && "danger", disabled: busy,
          })),
        settingsRow(null, "后台任务超时上限 (job_timeout_max_s)",
          div("gw-settings__row-meta", `允许范围：${timeoutMin} ~ ${timeoutHardMax} 秒`),
          settingsActions(timeoutInput, button("btn-save-job-timeout", "保存", saveTimeout,
            { disabled: busy, variant: "primary" })))
      )
    );

    syncWakeup(channel);
    const priorFocus = wakeup?.element.contains?.(document.activeElement) ? document.activeElement : null;
    setChildren(containerEl, el("div", { className: "gw-settings__body", "data-testid": "panel-projects" },
      overviewCard, listCard, wakeup?.element, policyCard));
    priorFocus?.focus();
    if (focused && !busy) {
      const next = focusPath ? addPathInput : addNameInput;
      next.focus();
      next.setSelectionRange?.(focused.selectionStart, focused.selectionEnd);
    }
  }

  return {
    mount(container) {
      destroyed = false;
      containerEl = container;
      abortController = new AbortController();
      policy = null;
      policyMessage = "";
      migrating = false;
      syncFromStore();
      if (store && typeof store.subscribe === "function") {
        // 首屏为 live_state，真实项目操作由 core 事件携带 data.snapshot。
        const acceptLive = (env, snap) => {
          const channel = getChannel();
          if (!snap || typeof snap !== "object" || (env.channel && env.channel !== channel) ||
              (env.data?.channel && env.data.channel !== channel)) return;
          if (env.op === "toggle_project_write") refreshPolicy();
          else refreshIfScopeChanged(liveState, snap);
          applySnapshot(snap);
          render();
        };
        unsubs.push(store.subscribe("live_state", (env) => acceptLive(env, env?.data)));
        unsubs.push(store.subscribe("core", (env) => acceptLive(env, env?.data?.snapshot)));
        unsubs.push(
          store.subscribe("projects", (env) => {
            if (env?.data && (!env.channel || env.channel === getChannel())) {
              refreshIfScopeChanged(projectsSnapshot, env.data);
              projectsSnapshot = { ...env.data };
              render();
            }
          })
        );
      }
      render();
      refreshPolicy();
      if (!liveState) refreshLiveState();
    },
    update() {
      render();
    },
    destroy() {
      destroyed = true;
      if (abortController) {
        abortController.abort();
        abortController = null;
      }
      while (unsubs.length > 0) {
        const fn = unsubs.pop();
        fn();
      }
      if (containerEl) setChildren(containerEl, null);
      containerEl = null;
      addPathInput = addNameInput = null;
      draftChannel = null;
      liveReads.cancel();
      wakeup?.cancelPending();
      wakeup = null;
    },
  };
}
