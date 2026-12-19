// Unified Diff 审阅器：安全解析 diff --git / @@ hunk / +/- 行，文件折叠卡片、head_changed 与 truncated 警示
import { el, div, button, setChildren } from "../../core/dom.js";
import { createRequestSlot } from "../../core/http.js";

const HUNK_HEADER_RE = /^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$/;
const DIFF_GIT_RE = /^diff --git a\/(.+?) b\/(.+?)$/;

export function parseUnifiedDiff(diffText) {
  const raw = String(diffText || "");
  if (!raw.trim()) return [];

  const lines = raw.split(/\r?\n/);
  const files = [];
  let currentFile = null;
  let currentHunk = null;
  let oldLineNo = 0;
  let newLineNo = 0;
  let oldRemaining = 0;
  let newRemaining = 0;

  function ensureFile(fallbackPath = "(unknown)") {
    if (!currentFile) {
      currentFile = {
        oldPath: fallbackPath,
        newPath: fallbackPath,
        displayPath: fallbackPath,
        hunks: [],
        additions: 0,
        deletions: 0,
      };
      files.push(currentFile);
    }
    return currentFile;
  }

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (i === lines.length - 1 && line === "") {
      continue;
    }

    const gitMatch = DIFF_GIT_RE.exec(line);
    if (gitMatch) {
      currentFile = {
        oldPath: gitMatch[1],
        newPath: gitMatch[2],
        displayPath: gitMatch[2] || gitMatch[1],
        hunks: [],
        additions: 0,
        deletions: 0,
      };
      files.push(currentFile);
      currentHunk = null;
      oldRemaining = 0;
      newRemaining = 0;
      continue;
    }

    // hunk 正文尚未耗尽新/旧行数时，避免把删除的 `-- ` 或新增的 `++ ` 误判为文件头
    const inHunkBody = currentHunk !== null && (oldRemaining > 0 || newRemaining > 0);

    if (!inHunkBody && line.startsWith("--- ")) {
      const f = ensureFile();
      const p = line.slice(4).trim();
      if (p !== "/dev/null") {
        f.oldPath = p.startsWith("a/") ? p.slice(2) : p;
      }
      currentHunk = null;
      continue;
    }

    if (!inHunkBody && line.startsWith("+++ ")) {
      const f = ensureFile();
      const p = line.slice(4).trim();
      if (p !== "/dev/null") {
        const clean = p.startsWith("b/") ? p.slice(2) : p;
        f.newPath = clean;
        f.displayPath = clean;
      }
      currentHunk = null;
      continue;
    }

    if (!inHunkBody) {
      const hunkMatch = HUNK_HEADER_RE.exec(line);
      if (hunkMatch) {
        const f = ensureFile();
        oldLineNo = Number.parseInt(hunkMatch[1], 10);
        newLineNo = Number.parseInt(hunkMatch[3], 10);
        const oldCount = hunkMatch[2] !== undefined ? Number.parseInt(hunkMatch[2], 10) : 1;
        const newCount = hunkMatch[4] !== undefined ? Number.parseInt(hunkMatch[4], 10) : 1;
        oldRemaining = oldCount;
        newRemaining = newCount;
        currentHunk = {
          header: line,
          oldStart: oldLineNo,
          oldCount,
          newStart: newLineNo,
          newCount,
          lines: [],
        };
        f.hunks.push(currentHunk);
        continue;
      }
    }

    if (!currentHunk) {
      continue;
    }

    if (line.startsWith("+")) {
      currentFile.additions += 1;
      currentHunk.lines.push({
        type: "add",
        text: line.slice(1),
        oldLine: null,
        newLine: newLineNo,
      });
      newLineNo += 1;
      if (newRemaining > 0) newRemaining -= 1;
    } else if (line.startsWith("-")) {
      currentFile.deletions += 1;
      currentHunk.lines.push({
        type: "del",
        text: line.slice(1),
        oldLine: oldLineNo,
        newLine: null,
      });
      oldLineNo += 1;
      if (oldRemaining > 0) oldRemaining -= 1;
    } else if (line.startsWith("\\")) {
      currentHunk.lines.push({
        type: "meta",
        text: line,
        oldLine: null,
        newLine: null,
      });
    } else {
      const content = line.startsWith(" ") ? line.slice(1) : line;
      currentHunk.lines.push({
        type: "ctx",
        text: content,
        oldLine: oldLineNo,
        newLine: newLineNo,
      });
      oldLineNo += 1;
      newLineNo += 1;
      if (oldRemaining > 0) oldRemaining -= 1;
      if (newRemaining > 0) newRemaining -= 1;
    }
  }

  return files;
}

export function createDiffViewer(options = {}) {
  let currentTaskId = null;
  let currentRequestId = null;
  let currentBaseline = null;
  let currentChannel = options.channel || "gemini";
  let currentRelPath = "";
  const reads = createRequestSlot();
  let destroyed = false;

  const rootEl = el("div", {
    className: "gw-diff-viewer",
    "data-testid": "diff-viewer",
  });

  function renderEmpty(message) {
    setChildren(
      rootEl,
      el("div", { className: "gw-tasks-empty", "data-testid": "diff-empty" }, message || "请选择任务查看 Diff")
    );
  }

  function renderFileCard(fileObj) {
    let expanded = true;
    const bodyEl = el("div", { className: "gw-diff-file__body" });

    const hunkNodes = fileObj.hunks.map((hunk) => {
      const lineNodes = hunk.lines.map((ln) => {
        const rowCls =
          ln.type === "add"
            ? "gw-diff-line gw-diff-line--add"
            : ln.type === "del"
              ? "gw-diff-line gw-diff-line--del"
              : ln.type === "meta"
                ? "gw-diff-line gw-diff-line--meta"
                : "gw-diff-line";
        const marker = ln.type === "add" ? "+" : ln.type === "del" ? "-" : ln.type === "meta" ? "\\" : " ";

        return el(
          "div",
          { className: rowCls, "data-line-type": ln.type },
          el("span", { className: "gw-diff-ln mono" }, ln.oldLine !== null ? String(ln.oldLine) : ""),
          el("span", { className: "gw-diff-ln mono" }, ln.newLine !== null ? String(ln.newLine) : ""),
          el("span", { className: "gw-diff-marker mono" }, marker),
          el("span", { className: "gw-diff-code mono" }, ln.text)
        );
      });

      return div("gw-diff-hunk",
        div("gw-diff-hunk__header mono", hunk.header),
        div("gw-diff-hunk__lines", lineNodes)
      );
    });

    setChildren(bodyEl, hunkNodes);

    const toggleBtn = el(
      "button",
      {
        type: "button",
        className: "gw-diff-file__toggle",
        "aria-expanded": "true",
        "data-testid": `diff-file-toggle-${fileObj.displayPath}`,
        onClick: () => {
          expanded = !expanded;
          toggleBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
          bodyEl.hidden = !expanded;
        },
      },
      el("span", { className: "mono gw-diff-file__path" }, fileObj.displayPath),
      el(
        "span",
        { className: "gw-diff-file__counts mono" },
        el("span", { className: "gw-diff-count--add" }, `+${fileObj.additions}`),
        " ",
        el("span", { className: "gw-diff-count--del" }, `-${fileObj.deletions}`)
      )
    );

    return el(
      "div",
      { className: "gw-diff-file", "data-testid": `diff-file-${fileObj.displayPath}` },
      toggleBtn,
      bodyEl
    );
  }

  function renderPayload(data) {
    if (destroyed) return;
    const nodes = [];

    if (currentBaseline === "stale" || currentBaseline === "unknown") {
      nodes.push(el("div", { className: "gw-banner gw-banner--warn", "data-testid": "diff-baseline-banner" },
        currentBaseline === "stale" ? "任务结束后工作区已变化。当前差异仅供参考，可重新运行验证。" : "缺少可靠基线，不能将当前差异全部归因于本次任务。"));
    }
    if (data.head_changed) {
      nodes.push(
        el(
          "div",
          { className: "gw-banner gw-banner--warn", "data-testid": "diff-head-changed-banner" },
          "警告：仓库 HEAD 在任务执行期间或之后发生变化，当前 Diff 仅供参考。"
        )
      );
    }

    if (data.truncated) {
      nodes.push(
        el(
          "div",
          { className: "gw-banner gw-banner--info", "data-testid": "diff-truncated-banner" },
          "提示：Diff 输出已达到长度上限并被截断，可通过下方文件列表按单文件过滤查看。"
        )
      );
    }

    const changedFiles = Array.isArray(data.changed_files) ? data.changed_files : [];
    if (changedFiles.length > 0) {
      const chip = (id, label, relPath) => button(id, label,
        () => load(currentTaskId, { channel: currentChannel, relPath }), {
          className: relPath ? "gw-tasks-filter-btn mono" : "gw-tasks-filter-btn",
          "aria-pressed": String(currentRelPath === relPath),
        });
      const chips = [
        chip("diff-filter-all", `全部文件 (${changedFiles.length})`, ""),
        ...changedFiles.map((path) => chip(`diff-filter-file-${path}`, path, path)),
      ];
      nodes.push(el("div", { className: "gw-diff-changed-files", "data-testid": "diff-changed-files" }, chips));
    }

    if (data.diff_stat) {
      nodes.push(el("pre", { className: "gw-diff-stat mono", "data-testid": "diff-stat" }, String(data.diff_stat)));
    }

    const parsedFiles = parseUnifiedDiff(data.diff || "");
    if (parsedFiles.length === 0) {
      nodes.push(el("div", { className: "gw-tasks-empty", "data-testid": "diff-no-changes" }, "当前任务无工作区 Diff 变更"));
    } else {
      nodes.push(div("gw-diff-files", parsedFiles.map(renderFileCard)));
    }

    setChildren(rootEl, nodes);
  }

  async function load(taskId, opts = {}) {
    if (destroyed) return;
    if (!taskId) return clear();

    if (opts.requestId !== undefined || taskId !== currentTaskId || "baseline" in opts) {
      currentRequestId = opts.requestId || null;
      currentBaseline = opts.baseline || null;
    }
    currentTaskId = String(taskId);
    if (opts.channel !== undefined) currentChannel = opts.channel || "gemini";
    if (opts.relPath !== undefined) currentRelPath = String(opts.relPath || "");

    setChildren(rootEl, el("div", { className: "gw-tasks-empty", "data-testid": "diff-loading" }, "正在加载 Diff..."));

    let url = `/admin/api/tasks/${encodeURIComponent(currentTaskId)}/diff?channel=${encodeURIComponent(currentChannel)}`;
    if (currentRequestId) url += `&client_request_id=${encodeURIComponent(currentRequestId)}`;
    if (currentRelPath) {
      url += `&rel_path=${encodeURIComponent(currentRelPath)}`;
    }
    return reads.read(url, (data) => renderPayload(data || {}), (err) => {
      setChildren(
        rootEl,
        el(
          "div",
          { className: "gw-tasks-empty gw-tasks-empty--error", "data-testid": "diff-error" },
          el("p", null, (err && err.message) || "加载 Diff 失败"),
          button(null, "重试", () => load(currentTaskId, { channel: currentChannel, relPath: currentRelPath }))
        )
      );
    });
  }

  function clear() {
    reads.cancel();
    currentTaskId = null;
    currentRelPath = "";
    renderEmpty("请选择任务查看 Diff");
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    reads.cancel();
    setChildren(rootEl, null);
  }

  renderEmpty("请选择任务查看 Diff");

  return {
    el: rootEl,
    load,
    clear,
    destroy,
  };
}
