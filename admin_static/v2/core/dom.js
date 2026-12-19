// 安全声明式 DOM 构建器：严禁 innerHTML / outerHTML / insertAdjacentHTML / on* 字符串属性

const FORBIDDEN_ATTRS = new Set(["innerhtml", "outerhtml", "insertadjacenthtml"]);
const UNSAFE_URL_RE = /^\s*(javascript|vbscript):/i;
const BOOLEAN_ATTRS = new Set([
  "disabled",
  "hidden",
  "checked",
  "selected",
  "open",
  "readOnly",
  "readonly",
  "required",
  "multiple",
]);

function appendChildSafe(parent, child) {
  if (child === null || child === undefined || child === false || child === true) {
    return;
  }
  if (Array.isArray(child)) {
    for (const item of child) {
      appendChildSafe(parent, item);
    }
    return;
  }
  if (typeof child === "object" && typeof child.nodeType === "number") {
    parent.appendChild(child);
    return;
  }
  parent.appendChild(document.createTextNode(String(child)));
}

function applyAttribute(node, key, val) {
  if (val === undefined || val === null) {
    return;
  }
  const lowerKey = String(key).toLowerCase();
  if (FORBIDDEN_ATTRS.has(lowerKey)) {
    throw new TypeError(`禁止使用危险 DOM 属性: ${key}`);
  }
  if (key === "ref" && typeof val === "function") {
    val(node);
    return;
  }
  if (key === "class" || key === "className") {
    const cls = Array.isArray(val) ? val.filter(Boolean).join(" ") : String(val);
    node.className = cls;
    return;
  }
  if (key === "textContent") {
    node.textContent = String(val);
    return;
  }
  if (key === "value" && "value" in node) {
    node.value = String(val);
    return;
  }
  if ((key === "style" || key === "dataset") && typeof val === "object") {
    for (const [name, value] of Object.entries(val)) {
      if (value != null) node[key][name] = String(value);
    }
    return;
  }
  if (key === "on" && typeof val === "object") {
    for (const [evName, handler] of Object.entries(val)) {
      if (typeof handler !== "function") {
        throw new TypeError(`事件处理器 ${evName} 必须为函数`);
      }
      node.addEventListener(evName, handler);
    }
    return;
  }
  if (lowerKey.startsWith("on") && lowerKey.length > 2) {
    if (typeof val !== "function") {
      throw new TypeError(`禁止使用字符串事件属性 ${key}，请传入函数`);
    }
    const evName = lowerKey.slice(2);
    node.addEventListener(evName, val);
    return;
  }
  if (BOOLEAN_ATTRS.has(key)) {
    const boolVal = Boolean(val);
    if (["hidden", "disabled", "checked", "selected", "open"].includes(key)) {
      node[key] = boolVal;
    }
    if (boolVal) {
      node.setAttribute(key.toLowerCase(), "");
    } else {
      node.removeAttribute(key.toLowerCase());
    }
    return;
  }
  const strVal = String(val);
  if (
    (lowerKey === "href" || lowerKey === "src") &&
    UNSAFE_URL_RE.test(strVal.replace(/[\u0000-\u0020]+/g, ""))
  ) {
    throw new TypeError(`禁止使用危险 URL 协议属性 ${key}: ${strVal}`);
  }
  node.setAttribute(key, strVal);
}

export function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs && typeof attrs === "object") {
    for (const [key, val] of Object.entries(attrs)) {
      applyAttribute(node, key, val);
    }
  }
  for (const child of children) {
    appendChildSafe(node, child);
  }
  return node;
}

export function clear(node) {
  if (!node) return;
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function setChildren(node, children) {
  clear(node);
  appendChildSafe(node, children);
  return node;
}

export function qs(selector, root = document) {
  return root ? root.querySelector(selector) : null;
}

export function qsa(selector, root = document) {
  return root ? Array.from(root.querySelectorAll(selector)) : [];
}

export function div(className, ...children) {
  return el("div", { className }, ...children);
}

export function button(testId, label, onClick, { variant, small = true, ...attrs } = {}) {
  return el("button", {
    type: "button",
    className: ["gw-btn", variant && `gw-btn--${variant}`, small && "gw-btn--sm"],
    "data-testid": testId,
    onClick,
    ...attrs,
  }, label);
}

// Tabs and filters keep distinct ARIA semantics; only their button bookkeeping is shared.
export function choiceButtons(items, active, onChoose, { prefix, className, role }) {
  const attr = role === "tab" ? "aria-selected" : "aria-pressed";
  const nodes = items.map(({ id, label }) =>
    button(prefix + id, label, () => onChoose(id), { role, className, [attr]: String(id === active) }));
  return { nodes, select(id) {
    items.forEach((item, i) => nodes[i].setAttribute(attr, String(item.id === id)));
  } };
}

export function card(testId, title, actions, ...body) {
  return el("section", { className: "gw-card", "data-testid": testId },
    div("gw-card__header", el("h2", { className: "gw-card__title" }, title), actions),
    ...body
  );
}

export function settingsRow(testId, title, details, controls, active = false) {
  return el("div", {
    className: ["gw-settings__row", active && "is-active"],
    "data-testid": testId,
  }, div("gw-settings__row-main", div("gw-settings__row-title", title), details), controls);
}

export function settingsActions(...controls) {
  return div("gw-settings__actions", ...controls);
}

// 同一表单描述可以绑定文本、数值或选择项，控件 ID 独立于后端字段名。
export function settingsField(state, key, label, testId, options = {}) {
  const { full, mono, type = "text", placeholder, choices, rows } = options;
  const value = state[key];
  const change = (event) => { state[key] = event.target?.value ?? choices?.[0] ?? ""; };
  const attrs = { value, "data-testid": testId };
  const control = choices
    ? el("select", { ...attrs, className: "gw-select", onChange: change },
        choices.map((v) => el("option", { value: v, selected: v === value }, v)))
    : type === "textarea"
      ? el("textarea", { ...attrs, rows: rows || 3, placeholder, className: ["gw-input", mono && "mono"], onInput: change })
      : el("input", { ...attrs, type, placeholder, className: ["gw-input", mono && "mono"], onInput: change });
  return el("label", { className: ["gw-settings__field", full && "gw-settings__field--full"] },
    el("span", { className: "gw-settings__label" }, label), control
  );
}

export function settingsForm(testId, label, save, busy, ...fields) {
  return el("form", { className: "gw-settings__form", onSubmit: save },
    fields,
    div("gw-settings__actions gw-settings__field--full",
      button(testId, label, null, { type: "submit", variant: "primary", small: false, disabled: busy }))
  );
}

export function panelRenderer(view) {
  return (container, state) => setChildren(container, state ? view(state) : null);
}
