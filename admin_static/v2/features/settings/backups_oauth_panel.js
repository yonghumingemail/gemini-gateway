// 备份回滚与 OAuth 客户端管理面板：强制两段式高危确认流（先预览影响范围，再二次确认）
import { el, panelRenderer, div, button, card, settingsActions, settingsRow } from "../../core/dom.js";
import { apiFetch, channelOf, createRemotePanel } from "../../core/http.js";
import { openTwoStageConfirm } from "../../components/modal.js";

export function createBackupsOauthPanel(ctx = {}) {
  const { store, toast } = ctx;
  const panel = createRemotePanel(ctx, {
    render: panelRenderer(view), load: loadOauthClients, init: syncBackups,
    subscriptions: { backups: onBackups, live_state: onBackups },
  });
  let backups = [];
  let oauthClients = {};
  let diagnostics = [];
  let loadId = 0;
  let host = null;
  let mountedChannel = null;

  function syncBackups() {
    const data = store?.getState?.()?.data;
    const items = Array.isArray(data?.backups) && data.backups.length
      ? data.backups : data?.live_state?.recent_backups;
    if (Array.isArray(items)) backups = [...items];
  }

  function onBackups(env) {
    const list = env?.data?.recent_backups;
    if (Array.isArray(list)) {
      backups = [...list];
      panel.update();
    }
  }

  async function loadOauthClients() {
    const id = ++loadId;
    diagnostics = [];
    oauthClients = {};
    const channel = channelOf(ctx);
    for (const target of ["gemini", "chatgpt"]) {
      if (id !== loadId || !panel.ready || channelOf(ctx) !== channel) return;
      await panel.request(`/admin/api/oauth/clients?channel=${target}`, {
        read: true, error: "加载 OAuth 客户端失败",
        success(res) {
          if (res?.channel && res.channel !== target) return;
          oauthClients[target] = Array.isArray(res?.clients) ? res.clients : [];
        },
      });
    }
    if (id !== loadId || !panel.ready || channelOf(ctx) !== channel) return;
    await panel.request("/admin/api/oauth/diagnostics", {
      read: true, error: "读取通道诊断失败",
      success(res) { diagnostics = Array.isArray(res?.channels) ? res.channels : []; },
    });
  }

  // 捕获同一个通道和挂载周期；关闭或切换面板后不再提交旧弹窗。
  async function confirmAction({ previewUrl, previewBody = {}, preview, url, body, targetChannel = mountedChannel, ...labels }) {
    if (!panel.ready || mountedChannel !== channelOf(ctx)) return;
    const channel = mountedChannel;
    const signal = panel.signal;
    function post(endpoint, fields) {
      if (signal.aborted || channelOf(ctx) !== channel) throw new Error("当前通道已变化，请重新预览");
      return apiFetch(endpoint, { method: "POST", body: { ...fields, channel: targetChannel }, signal });
    }
    const outcome = await openTwoStageConfirm({
      ...labels,
      previewFn: async () => {
        const result = await post(previewUrl, previewBody);
        if (body.op === "undo_last") {
          if (!result.target_id) throw new Error("未获取撤回目标，请重新预览");
          body.expected_target_id = result.target_id;
        }
        return preview(result);
      },
      confirmFn: () => post(url, body),
    });
    if (!signal.aborted && outcome.confirmed) return outcome;
  }

  async function restore(backupId = null) {
    const undo = backupId === null;
    if (!undo && !backupId) return;
    const outcome = await confirmAction({
      title: undo ? "撤回最近一次修改（两段式确认）" : `还原备份 ${backupId}（两段式确认）`,
      description: undo ? "请先预览最近一次备份的恢复范围，确认无误后再执行撤回。"
        : "请先预览该备份的目标文件与差异摘要，再决定是否覆盖当前磁盘内容。",
      confirmText: undo ? "确认撤回" : "确认还原",
      previewUrl: undo ? "/admin/api/backups/undo-last/preview"
        : `/admin/api/backups/${encodeURIComponent(backupId)}/preview`,
      preview: ({ backup_id, project, target_path, exists_on_disk, diff_summary }) =>
        ({ backup_id, project, target_path, exists_on_disk, diff_summary }),
      url: "/admin/api/action",
      body: undo ? { op: "undo_last" } : { op: "restore_backup", backup_id: backupId },
    });
    if (!outcome) return;
    const recent = outcome.result?.snapshot?.recent_backups;
    if (Array.isArray(recent)) backups = [...recent];
    toast?.success(undo ? "已撤回最近一次修改" : `已还原备份 ${backupId}`);
    panel.update();
  }

  async function revoke(channel, clientId, grant = null) {
    if (!clientId || (grant && !grant.grant_id)) return;
    const body = { client_id: clientId };
    if (grant) body.grant_id = grant.grant_id;
    const label = grant ? "撤销单条授权" : "撤销整个客户端的授权";
    const outcome = await confirmAction({
      targetChannel: channel,
      title: label,
      description: grant ? "仅使这条连接的访问令牌和刷新令牌失效，保留同一客户端的其他现有授权；同一客户端正并发换票或刷新时可能需要重试。"
        : "使当前通道该客户端的全部连接失效，保留客户端注册信息。",
      confirmText: "确认" + label,
      previewUrl: "/admin/api/oauth/revoke-all/preview",
      previewBody: body,
      preview({ channel: resChannel, token_count }) {
        if (resChannel && resChannel !== channel) throw new Error("通道与预览不一致，请刷新后重试");
        if (!Number.isInteger(token_count) || (grant && !token_count)) throw new Error("授权不可用，请刷新后重试");
        return { 范围: label, 通道: resChannel || channel, 客户端: clientId, 授权: grant?.grant_id || "全部", 有效令牌数: token_count };
      },
      url: grant ? "/admin/api/oauth/revoke-grant" : "/admin/api/oauth/revoke",
      body,
    });
    if (!outcome) return;
    toast?.success(label + "成功");
    await loadOauthClients();
  }

  function diagnosticRow(item, busy) {
    const grants = item.grants;
    const last = item.last_call;
    const call = last ? (last.ok ? "成功" : "失败") + " · " + new Date(last.ts * 1000).toLocaleString()
      : "暂无记录";
    const info = [
      item.local === "mounted" ? "本地服务已挂载（未探测端口）" : "本地存活未知",
      item.public_entry ? "公网入口 " + item.public_entry + "（未实测）" : "无可用公网入口配置",
      Array.isArray(grants) ? "OAuth 有效授权组 " + grants.length : "OAuth 状态未知",
      "最近工具调用：" + call,
    ];
    const channel = item.channel;
    const active = channel === "gemini" || channel === "chatgpt";
    const rows = active && Array.isArray(grants) && grants.map((g) => {
      const issued = g.issued_at && new Date(g.issued_at * 1000).toLocaleString();
      return settingsRow("oauth-grant-" + (channel === "gemini" ? "" : channel + "-") + (g.grant_id || g.client_id),
        [el("span", { className: "mono" }, g.client_id), issued || ""],
        div("gw-settings__row-meta mono", g.grant_id || "旧授权无连接 ID，仅可按客户端撤销"),
        g.grant_id && button("btn-revoke-grant-" + (channel === "gemini" ? "" : channel + "-") + g.grant_id, "撤销单条授权", () => revoke(channel, g.client_id, g),
          { disabled: busy, variant: "danger" }));
    });
    return div("gw-settings__list", el("h3", null, item.channel),
      info.map((s) => div("gw-settings__row-meta", s)), rows);
  }

  async function revokeAll(channel) {
    const outcome = await confirmAction({
      targetChannel: channel,
      title: `全部吊销 ${channel} OAuth 令牌（两段式确认）`,
      description: "此操作将使当前通道所有已授权客户端失效，请先预览受影响范围。",
      previewText: "预览受影响客户端与 Token",
      confirmText: "确认全部吊销",
      previewUrl: "/admin/api/oauth/revoke-all/preview",
      preview: ({ channel: resChannel, client_count, token_count, clients }) => {
        if (resChannel && resChannel !== channel) throw new Error("通道与预览不一致，请刷新后重试");
        return { channel: resChannel || channel, client_count, token_count, clients: Array.isArray(clients) ? clients : [] };
      },
      url: "/admin/api/oauth/revoke",
      body: { all: true },
    });
    if (!outcome) return;
    toast?.warn(`已吊销 ${channel === "chatgpt" ? "Dot / ChatGPT" : "Gemini"} 通道全部 OAuth 令牌`);
    await loadOauthClients();
  }

  function backupRow(b, busy) {
    const bid = String(b.id || b.backup_id || "");
    const ts = String(b.created_at || b.ts || "");
    return settingsRow(`backup-row-${bid}`, [
      el("span", { className: "mono" }, bid),
      el("span", { className: "gw-badge" }, String(b.action || "edit")),
    ], [
      div("gw-settings__row-meta mono", String(b.rel_path || b.target_path || "")),
      ts && div("gw-settings__row-meta", ts),
    ], button(`btn-restore-backup-${bid}`, "还原", () => restore(bid), { disabled: busy || !bid }));
  }

  function clientRow(channel, client, busy) {
    const fieldId = (channel === "gemini" ? "" : channel + "-") + client.client_id;
    const uris = client.redirect_uris;
    const details = Array.isArray(uris) && uris.length > 0 && div("gw-settings__row-meta mono", uris.join(", "));
    return settingsRow(`oauth-client-${fieldId}`, [
      el("span", null, client.client_name || "未命名客户端"),
      el("span", { className: "gw-badge mono" }, client.client_id),
    ], details, button(`btn-revoke-oauth-${fieldId}`, "撤销整个客户端的授权", () => revoke(channel, client.client_id),
      { disabled: busy, variant: "danger" }));
  }

  function view({ loading, busy }) {
    const danger = { disabled: busy, variant: "danger" };
    const history = card("backups-card", "文件备份与安全回滚",
      button("btn-undo-last", "撤回最近一次修改", () => restore(), danger),
      backups.length ? div("gw-settings__list", backups.map((b) => backupRow(b, busy)))
        : div("gw-settings__empty", "暂无最近备份记录。")
    );
    const refresh = button("btn-refresh-oauth", "刷新", loadOauthClients, { disabled: loading || busy });
    const oauth = card("oauth-card", "OAuth 客户端管理", refresh, ["gemini", "chatgpt"].map((channel) => {
      const clients = oauthClients[channel];
      const label = channel === "gemini" ? "Gemini (/mcp)" : "Dot (/gpt/mcp)";
      return div("gw-settings__list", el("h3", null, label),
        button(channel === "gemini" ? "btn-revoke-all-oauth" : "btn-revoke-all-dot-oauth",
          "全部吊销 " + label, () => revokeAll(channel), { ...danger, disabled: busy || !clients }),
        clients?.length ? clients.map((c) => clientRow(channel, c, busy))
          : div("gw-settings__empty", clients ? "暂无已注册 OAuth 客户端。" : "尚未取得客户端列表。"));
    }));
    const checks = card("oauth-diagnostics", "双通道诊断与逐条授权管理", null,
      div("gw-settings__row-meta", "历史调用不能证明当前公网连通。"),
      diagnostics.length ? diagnostics.map((item) => diagnosticRow(item, busy || loading))
        : div("gw-settings__empty", loading ? "正在读取…" : "暂无诊断证据。"));
    return el("div", { className: "gw-settings__body", "data-testid": "panel-backups" }, history, oauth, checks);
  }

  // Settings 同页切换通道时只调用 update。重新挂载会使旧列表请求和确认弹窗一起失效。
  function mount(target) {
    host = target;
    mountedChannel = channelOf(ctx);
    backups = [];
    panel.mount(target);
  }

  return {
    mount,
    update() {
      if (host && mountedChannel !== channelOf(ctx)) mount(host);
      else panel.update();
    },
    destroy() {
      host = mountedChannel = null;
      panel.destroy();
    },
  };
}
