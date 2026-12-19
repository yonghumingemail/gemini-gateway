// 全局命令面板：Ctrl+K / Cmd+K 唤起，模糊过滤 + 键盘上下/Enter/Esc 导航
import { el, setChildren } from "../core/dom.js";

function fuzzyMatch(query, text) {
  const q = String(query || "").trim().toLowerCase();
  if (!q) return true;
  const hay = String(text || "").toLowerCase();
  if (hay.includes(q)) return true;
  let qi = 0;
  for (let i = 0; i < hay.length && qi < q.length; i += 1) {
    if (hay[i] === q[qi]) qi += 1;
  }
  return qi === q.length;
}

export function createCommandPalette(options = {}) {
  const getItems = typeof options.getItems === "function" ? options.getItems : () => [];
  let isOpen = false;
  let query = "";
  let selectedIndex = 0;
  let filteredItems = [];
  let overlayEl = null;
  let inputEl = null;
  let listEl = null;
  let destroyed = false;

  function renderList() {
    if (!listEl) return;
    const allItems = getItems() || [];
    filteredItems = allItems.filter((item) => {
      const searchText = `${item.label || ""} ${item.category || ""} ${item.keywords || ""}`;
      return fuzzyMatch(query, searchText);
    });
    if (selectedIndex >= filteredItems.length) {
      selectedIndex = Math.max(0, filteredItems.length - 1);
    }

    if (filteredItems.length === 0) {
      setChildren(listEl, el("div", { className: "gw-palette__empty" }, "没有匹配的命令"));
      return;
    }

    const nodes = filteredItems.map((item, idx) =>
      el(
        "button",
        {
          type: "button",
          className: "gw-palette__item",
          role: "option",
          "aria-selected": idx === selectedIndex ? "true" : "false",
          "data-testid": `palette-item-${item.id || idx}`,
          onClick: () => executeItem(item),
        },
        el("span", null, item.label || ""),
        el("span", { className: "gw-palette__meta" }, item.category || "")
      )
    );
    setChildren(listEl, nodes);
  }

  function executeItem(item) {
    close();
    if (item && typeof item.action === "function") {
      item.action();
    }
  }

  function open() {
    if (destroyed || isOpen) return;
    isOpen = true;
    query = "";
    selectedIndex = 0;

    inputEl = el("input", {
      type: "text",
      className: "gw-input",
      placeholder: "输入命令、项目名或页面名称…",
      "aria-label": "命令面板搜索",
      "data-testid": "palette-input",
      onInput: (ev) => {
        query = ev && ev.target ? ev.target.value : "";
        selectedIndex = 0;
        renderList();
      },
      onKeydown: onInputKeydown,
    });

    listEl = el("div", {
      className: "gw-palette__list",
      role: "listbox",
      "data-testid": "palette-list",
    });

    overlayEl = el(
      "div",
      {
        className: "gw-palette-overlay",
        "data-testid": "command-palette",
        onClick: (ev) => {
          if (ev && ev.target === overlayEl) {
            close();
          }
        },
      },
      el(
        "div",
        { className: "gw-palette", role: "dialog", "aria-label": "命令面板" },
        el("div", { className: "gw-palette__input-wrap" }, inputEl),
        listEl
      )
    );

    if (document.body) {
      document.body.appendChild(overlayEl);
    }
    renderList();
    if (typeof inputEl.focus === "function") {
      inputEl.focus();
    }
  }

  function close() {
    if (!isOpen) return;
    isOpen = false;
    if (overlayEl && overlayEl.parentNode) {
      overlayEl.parentNode.removeChild(overlayEl);
    }
    overlayEl = null;
    inputEl = null;
    listEl = null;
    filteredItems = [];
  }

  function onInputKeydown(ev) {
    if (!isOpen) return;
    const key = ev && ev.key;
    if (key === "ArrowDown") {
      if (typeof ev.preventDefault === "function") ev.preventDefault();
      if (filteredItems.length > 0) {
        selectedIndex = (selectedIndex + 1) % filteredItems.length;
        renderList();
      }
    } else if (key === "ArrowUp") {
      if (typeof ev.preventDefault === "function") ev.preventDefault();
      if (filteredItems.length > 0) {
        selectedIndex = (selectedIndex - 1 + filteredItems.length) % filteredItems.length;
        renderList();
      }
    } else if (key === "Enter") {
      if (typeof ev.preventDefault === "function") ev.preventDefault();
      const target = filteredItems[selectedIndex];
      if (target) executeItem(target);
    } else if (key === "Escape") {
      if (typeof ev.preventDefault === "function") ev.preventDefault();
      close();
    }
  }

  function onGlobalKeydown(ev) {
    if (destroyed || !ev) return;
    const key = String(ev.key || "").toLowerCase();
    if ((ev.ctrlKey || ev.metaKey) && key === "k") {
      if (typeof ev.preventDefault === "function") ev.preventDefault();
      if (isOpen) close();
      else open();
      return;
    }
    if (isOpen && ev.key === "Escape") {
      if (typeof ev.preventDefault === "function") ev.preventDefault();
      close();
    }
  }

  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("keydown", onGlobalKeydown);
  }

  return {
    open,
    close,
    isOpen: () => isOpen,
    getFilteredItems: () => [...filteredItems],
    getSelectedIndex: () => selectedIndex,
    destroy() {
      if (destroyed) return;
      destroyed = true;
      close();
      if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
        document.removeEventListener("keydown", onGlobalKeydown);
      }
    },
  };
}
