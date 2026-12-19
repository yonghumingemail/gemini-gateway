/* === FILE: tests/helpers/dom_shim/dom_core.js === */
/* DOM 核心：MockEl、事件捕获/冒泡（once/signal）、增强选择器引擎与语义查询器 */
"use strict";

class MockClassList {
  constructor(owner) {
    this._owner = owner;
    this._set = new Set();
  }
  _syncFromClassName(val) {
    this._set.clear();
    for (const part of String(val || "").split(/\s+/)) {
      if (part) this._set.add(part);
    }
  }
  _syncToOwner() {
    this._owner._className = Array.from(this._set).join(" ");
  }
  add(...names) {
    for (const n of names) {
      if (n) this._set.add(String(n));
    }
    this._syncToOwner();
  }
  remove(...names) {
    for (const n of names) {
      this._set.delete(String(n));
    }
    this._syncToOwner();
  }
  contains(name) {
    return this._set.has(String(name));
  }
  toggle(name, force) {
    const key = String(name);
    if (force === undefined) {
      if (this._set.has(key)) {
        this._set.delete(key);
        this._syncToOwner();
        return false;
      }
      this._set.add(key);
      this._syncToOwner();
      return true;
    }
    if (force) {
      this._set.add(key);
      this._syncToOwner();
      return true;
    }
    this._set.delete(key);
    this._syncToOwner();
    return false;
  }
}

class MockEvent {
  constructor(type, init = {}) {
    this.type = String(type || "");
    this.bubbles = Boolean(init && init.bubbles !== undefined ? init.bubbles : true);
    this.cancelable = Boolean(init && init.cancelable !== undefined ? init.cancelable : true);
    this.defaultPrevented = false;
    this.cancelBubble = false;
    this._stopPropagation = false;
    this._stopImmediatePropagation = false;
    this.target = null;
    this.currentTarget = null;
    this.eventPhase = 0; // 0: NONE, 1: CAPTURING, 2: AT_TARGET, 3: BUBBLING
    if (init && typeof init === "object") {
      for (const [k, v] of Object.entries(init)) {
        if (!(k in this)) this[k] = v;
      }
    }
  }
  preventDefault() {
    if (this.cancelable) {
      this.defaultPrevented = true;
    }
  }
  stopPropagation() {
    this._stopPropagation = true;
    this.cancelBubble = true;
  }
  stopImmediatePropagation() {
    this._stopPropagation = true;
    this._stopImmediatePropagation = true;
    this.cancelBubble = true;
  }
}

class MockCustomEvent extends MockEvent {
  constructor(type, init) {
    super(type, init);
    this.detail = init && Object.prototype.hasOwnProperty.call(init, "detail") ? init.detail : null;
  }
}

class MockAbortSignal {
  constructor() {
    this.aborted = false;
    this.reason = undefined;
    this._records = [];
  }
  addEventListener(ev, fn, opts) {
    if (ev !== "abort" || typeof fn !== "function") return;
    if (this.aborted) return;
    const once = Boolean(opts && typeof opts === "object" && opts.once);
    this._records.push({ fn, once });
  }
  removeEventListener(ev, fn) {
    if (ev !== "abort") return;
    this._records = this._records.filter((r) => r.fn !== fn);
  }
  throwIfAborted() {
    if (this.aborted) {
      throw this.reason !== undefined ? this.reason : new Error("Aborted");
    }
  }
  _fireAbort(reason) {
    if (this.aborted) return;
    this.aborted = true;
    this.reason = reason !== undefined ? reason : Object.assign(new Error("The operation was aborted."), { name: "AbortError" });
    const snapshot = this._records.slice();
    this._records = snapshot.filter((r) => !r.once);
    for (const rec of snapshot) {
      try {
        rec.fn({ type: "abort", target: this });
      } catch (_err) {}
    }
  }
}

class MockAbortController {
  constructor() {
    this.signal = new MockAbortSignal();
  }
  abort(reason) {
    this.signal._fireAbort(reason);
  }
}

// --- 选择器解析与匹配 ---

function _splitTopLevel(str, delimiterChar) {
  const parts = [];
  let depthParen = 0;
  let depthBracket = 0;
  let quote = null;
  let current = "";
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (quote) {
      current += ch;
      if (ch === quote && str[i - 1] !== "\\") quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "(") depthParen += 1;
    else if (ch === ")") depthParen = Math.max(0, depthParen - 1);
    else if (ch === "[") depthBracket += 1;
    else if (ch === "]") depthBracket = Math.max(0, depthBracket - 1);
    else if (depthParen === 0 && depthBracket === 0 && ch === delimiterChar) {
      if (current.trim()) parts.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function _tokenizeComplexSelector(sel) {
  // 拆分为 [{ combinator: null | ' ' | '>', compound: '...' }, ...]
  const tokens = [];
  let i = 0;
  const s = String(sel || "").trim();
  let pendingComb = null;

  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) {
      if (pendingComb === null && tokens.length > 0) pendingComb = " ";
      i += 1;
    }
    if (i >= s.length) break;
    if (s[i] === ">") {
      pendingComb = ">";
      i += 1;
      while (i < s.length && /\s/.test(s[i])) i += 1;
      continue;
    }
    // 读取一个 compound selector（直到顶层空白或 >）
    let depthParen = 0;
    let depthBracket = 0;
    let quote = null;
    let start = i;
    while (i < s.length) {
      const ch = s[i];
      if (quote) {
        if (ch === quote && s[i - 1] !== "\\") quote = null;
        i += 1;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        i += 1;
        continue;
      }
      if (ch === "(") depthParen += 1;
      else if (ch === ")") depthParen = Math.max(0, depthParen - 1);
      else if (ch === "[") depthBracket += 1;
      else if (ch === "]") depthBracket = Math.max(0, depthBracket - 1);
      else if (depthParen === 0 && depthBracket === 0 && (/\s/.test(ch) || ch === ">")) {
        break;
      }
      i += 1;
    }
    const compound = s.slice(start, i);
    if (compound) {
      tokens.push({ combinator: pendingComb, compound });
      pendingComb = null;
    }
  }
  return tokens;
}

function _matchAttr(node, attrExpr) {
  const m = /^([a-zA-Z0-9_:-]+)(?:\s*([\^$*]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\]]*)))?$/.exec(attrExpr.trim());
  if (!m) return false;
  const name = m[1];
  const op = m[2];
  const val = m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : m[5] !== undefined ? m[5].trim() : undefined;
  const actual = node.getAttribute ? node.getAttribute(name) : null;
  if (!op) {
    return actual !== null && actual !== undefined;
  }
  if (actual === null || actual === undefined) return false;
  if (op === "=") return actual === val;
  if (op === "^=") return val !== "" && actual.startsWith(val);
  if (op === "$=") return val !== "" && actual.endsWith(val);
  if (op === "*=") return val !== "" && actual.includes(val);
  return false;
}

function _matchCompound(node, compound) {
  if (!node || node.nodeType !== 1) return false;
  let i = 0;
  const s = compound.trim();
  if (!s) return false;
  if (s === "*") return true;

  // 可选开头的 tag 名
  if (i < s.length && /[a-zA-Z*]/.test(s[i])) {
    let start = i;
    while (i < s.length && /[a-zA-Z0-9_-]/.test(s[i])) i += 1;
    const tag = s.slice(start, i);
    if (tag !== "*" && node.tagName !== tag.toUpperCase()) return false;
  }

  while (i < s.length) {
    const ch = s[i];
    if (ch === "#") {
      i += 1;
      const start = i;
      while (i < s.length && /[a-zA-Z0-9_-]/.test(s[i])) i += 1;
      const id = s.slice(start, i);
      if (node.id !== id) return false;
    } else if (ch === ".") {
      i += 1;
      const start = i;
      while (i < s.length && /[a-zA-Z0-9_-]/.test(s[i])) i += 1;
      const cls = s.slice(start, i);
      if (!node.classList || !node.classList.contains(cls)) return false;
    } else if (ch === "[") {
      i += 1;
      const start = i;
      let quote = null;
      while (i < s.length) {
        if (quote) {
          if (s[i] === quote && s[i - 1] !== "\\") quote = null;
        } else if (s[i] === '"' || s[i] === "'") {
          quote = s[i];
        } else if (s[i] === "]") {
          break;
        }
        i += 1;
      }
      const attrExpr = s.slice(start, i);
      i += 1; // skip ']'
      if (!_matchAttr(node, attrExpr)) return false;
    } else if (ch === ":") {
      i += 1;
      const start = i;
      while (i < s.length && /[a-zA-Z0-9_-]/.test(s[i])) i += 1;
      const pseudo = s.slice(start, i);
      let arg = "";
      if (s[i] === "(") {
        i += 1;
        let depth = 1;
        const argStart = i;
        while (i < s.length && depth > 0) {
          if (s[i] === "(") depth += 1;
          else if (s[i] === ")") depth -= 1;
          if (depth > 0) i += 1;
        }
        arg = s.slice(argStart, i);
        i += 1; // skip ')'
      }
      if (pseudo === "not") {
        if (_matchesSelector(node, arg)) return false;
      } else if (pseudo === "has") {
        const trimmedArg = arg.trim();
        if (trimmedArg.startsWith(">")) {
          const sub = trimmedArg.slice(1).trim();
          const hit = (node.children || []).some(
            (chNode) => chNode && chNode.nodeType === 1 && _matchesSelector(chNode, sub)
          );
          if (!hit) return false;
        } else {
          const hits = node.querySelectorAll ? node.querySelectorAll(trimmedArg) : [];
          if (!hits || hits.length === 0) return false;
        }
      } else if (pseudo === "disabled") {
        if (!node.disabled) return false;
      } else if (pseudo === "checked") {
        if (!node.checked) return false;
      } else if (pseudo === "first-child") {
        if (!node.parentNode || node.parentNode.children[0] !== node) return false;
      } else if (pseudo === "last-child") {
        if (!node.parentNode || node.parentNode.children[node.parentNode.children.length - 1] !== node) {
          return false;
        }
      } else {
        return false;
      }
    } else {
      return false;
    }
  }
  return true;
}

function _matchesComplex(node, tokens, idx) {
  if (idx < 0) return true;
  if (!node || node.nodeType !== 1) return false;
  const tok = tokens[idx];
  if (!_matchCompound(node, tok.compound)) return false;
  if (idx === 0) return true;

  if (tok.combinator === ">") {
    return _matchesComplex(node.parentNode, tokens, idx - 1);
  }
  // 后代组合器 ' '
  let cur = node.parentNode;
  while (cur && cur.nodeType === 1) {
    if (_matchesComplex(cur, tokens, idx - 1)) return true;
    cur = cur.parentNode;
  }
  return false;
}

function _matchesSelector(node, selector) {
  const groups = _splitTopLevel(String(selector || ""), ",");
  for (const grp of groups) {
    const tokens = _tokenizeComplexSelector(grp);
    if (tokens.length > 0 && _matchesComplex(node, tokens, tokens.length - 1)) {
      return true;
    }
  }
  return false;
}

// --- 语义查询辅助 ---

function _getImplicitRole(node) {
  if (!node || node.nodeType !== 1) return null;
  const explicit = node.getAttribute("role");
  if (explicit) return explicit.trim();
  const tag = node.tagName;
  if (tag === "BUTTON") return "button";
  if (tag === "A" && node.getAttribute("href") !== null) return "link";
  if (tag === "INPUT") {
    const t = String(node.getAttribute("type") || "text").toLowerCase();
    if (t === "checkbox") return "checkbox";
    if (t === "radio") return "radio";
    if (t === "button" || t === "submit" || t === "reset") return "button";
    return "textbox";
  }
  if (tag === "TEXTAREA") return "textbox";
  if (tag === "SELECT") return "combobox";
  if (tag === "DIALOG") return "dialog";
  if (/^H[1-6]$/.test(tag)) return "heading";
  if (tag === "UL" || tag === "OL") return "list";
  if (tag === "LI") return "listitem";
  if (tag === "NAV") return "navigation";
  if (tag === "MAIN") return "main";
  if (tag === "FORM") return "form";
  if (tag === "TABLE") return "table";
  if (tag === "TR") return "row";
  if (tag === "TH") return "columnheader";
  if (tag === "TD") return "cell";
  return null;
}

function _isRegExp(val) {
  return Boolean(val && typeof val === "object" && Object.prototype.toString.call(val) === "[object RegExp]");
}

function _matchText(actual, expected) {
  if (expected === undefined || expected === null) return true;
  const text = String(actual || "").trim();
  if (_isRegExp(expected)) return expected.test(text);
  return text === String(expected).trim() || text.includes(String(expected).trim());
}

function _getAccessibleName(node, rootDoc) {
  const ariaLabel = node.getAttribute("aria-label");
  if (ariaLabel) return ariaLabel;
  const labelledBy = node.getAttribute("aria-labelledby");
  if (labelledBy && rootDoc && typeof rootDoc.getElementById === "function") {
    const labelParts = labelledBy
      .split(/\s+/)
      .map((id) => rootDoc.getElementById(id))
      .filter(Boolean)
      .map((el) => el.textContent || "");
    if (labelParts.length > 0) return labelParts.join(" ").trim();
  }
  const title = node.getAttribute("title");
  if (title) return title;
  const alt = node.getAttribute("alt");
  if (alt) return alt;
  return (node.textContent || "").trim();
}

function createSemanticQueries(rootNode, ownerDoc) {
  function getAllByRole(role, opts = {}) {
    const targetRole = String(role || "").toLowerCase();
    return rootNode.findAll((node) => {
      if (node === rootNode || node.nodeType !== 1) return false;
      const r = _getImplicitRole(node);
      if (!r || r.toLowerCase() !== targetRole) return false;
      if (opts && opts.name !== undefined) {
        const accName = _getAccessibleName(node, ownerDoc);
        return _matchText(accName, opts.name);
      }
      return true;
    });
  }

  function queryByRole(role, opts = {}) {
    const hits = getAllByRole(role, opts);
    if (hits.length > 1) {
      throw new Error(`Found multiple elements with role "${role}" (${hits.length})`);
    }
    return hits[0] || null;
  }

  function getByRole(role, opts = {}) {
    const hits = getAllByRole(role, opts);
    if (hits.length === 0) {
      throw new Error(`Unable to find element with role "${role}"`);
    }
    if (hits.length > 1) {
      throw new Error(`Found multiple elements with role "${role}" (${hits.length})`);
    }
    return hits[0];
  }

  function getAllByTestId(testId) {
    return rootNode.findAll((node) => {
      if (node === rootNode || node.nodeType !== 1) return false;
      const attr = node.getAttribute("data-testid");
      if (attr === null) return false;
      if (_isRegExp(testId)) return testId.test(attr);
      return attr === String(testId);
    });
  }

  function queryByTestId(testId) {
    const hits = getAllByTestId(testId);
    if (hits.length > 1) {
      throw new Error(`Found multiple elements with data-testid="${testId}" (${hits.length})`);
    }
    return hits[0] || null;
  }

  function getByTestId(testId) {
    const hits = getAllByTestId(testId);
    if (hits.length === 0) {
      throw new Error(`Unable to find element with data-testid="${testId}"`);
    }
    if (hits.length > 1) {
      throw new Error(`Found multiple elements with data-testid="${testId}" (${hits.length})`);
    }
    return hits[0];
  }

  function getAllByLabelText(text) {
    const results = [];
    const seen = new Set();
    const pushUnique = (el) => {
      if (el && !seen.has(el)) {
        seen.add(el);
        results.push(el);
      }
    };
    const labels = rootNode.findAll(
      (node) => node !== rootNode && node.tagName === "LABEL" && _matchText(node.textContent, text)
    );
    for (const lbl of labels) {
      const forId = lbl.getAttribute("for");
      if (forId && ownerDoc && typeof ownerDoc.getElementById === "function") {
        const target = ownerDoc.getElementById(forId);
        if (target) pushUnique(target);
      } else {
        const control = lbl.findAll(
          (n) => n !== lbl && ["INPUT", "SELECT", "TEXTAREA", "BUTTON"].includes(n.tagName)
        )[0];
        if (control) pushUnique(control);
      }
    }
    const ariaLabeled = rootNode.findAll((node) => {
      if (node === rootNode || node.nodeType !== 1) return false;
      const aria = node.getAttribute("aria-label");
      return aria !== null && _matchText(aria, text);
    });
    for (const el of ariaLabeled) pushUnique(el);
    return results;
  }

  function queryByLabelText(text) {
    const hits = getAllByLabelText(text);
    if (hits.length > 1) {
      throw new Error(`Found multiple elements with label "${text}" (${hits.length})`);
    }
    return hits[0] || null;
  }

  function getByLabelText(text) {
    const hits = getAllByLabelText(text);
    if (hits.length === 0) {
      throw new Error(`Unable to find element with label "${text}"`);
    }
    if (hits.length > 1) {
      throw new Error(`Found multiple elements with label "${text}" (${hits.length})`);
    }
    return hits[0];
  }

  return {
    getByRole,
    queryByRole,
    getAllByRole,
    getByLabelText,
    queryByLabelText,
    getAllByLabelText,
    getByTestId,
    queryByTestId,
    getAllByTestId,
  };
}

class MockEl {
  constructor(tag, id, ownerDoc) {
    this.tagName = String(tag || "div").toUpperCase();
    this.nodeType = 1;
    this._id = "";
    this._ownerDoc = ownerDoc || null;
    this.children = [];
    this.parentNode = null;
    this.attrs = {};
    this.dataset = {};
    this.style = {};
    this.listeners = {};
    this._listenerRecords = {};
    this._text = "";
    this._className = "";
    this.classList = new MockClassList(this);
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.open = false;
    this.href = "";
    this.download = "";
    this.scrollTop = 0;
    this.scrollHeight = 500;
    this.clientHeight = 200;
    if (id) {
      this.id = id;
    }
  }

  get id() {
    return this._id;
  }
  set id(v) {
    const next = String(v || "");
    if (this._ownerDoc && this._id && this._ownerDoc._idMap.get(this._id) === this) {
      this._ownerDoc._idMap.delete(this._id);
    }
    this._id = next;
    this.attrs.id = next;
    if (this._ownerDoc && next) {
      this._ownerDoc._idMap.set(next, this);
    }
  }

  get className() {
    return this._className;
  }
  set className(v) {
    this._className = String(v || "");
    this.classList._syncFromClassName(this._className);
  }

  get textContent() {
    if (this.children.length === 0) return this._text;
    const parts = [];
    if (this._text) parts.push(this._text);
    for (const c of this.children) {
      if (typeof c === "string") parts.push(c);
      else if (c && typeof c.textContent === "string") parts.push(c.textContent);
    }
    return parts.join("");
  }
  set textContent(v) {
    // 清空子节点时同步清理落在已移除子树内的焦点，与 removeChild 行为一致
    if (
      this._ownerDoc &&
      this._ownerDoc.activeElement &&
      this._ownerDoc.activeElement !== this &&
      this.contains(this._ownerDoc.activeElement)
    ) {
      this._ownerDoc.activeElement = this._ownerDoc.body;
    }
    this._text = String(v === undefined || v === null ? "" : v);
    this.children = [];
  }

  get firstChild() {
    return this.children[0] || null;
  }

  get nextSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    if (idx < 0 || idx + 1 >= this.parentNode.children.length) return null;
    return this.parentNode.children[idx + 1];
  }

  get options() {
    if (this.tagName === "SELECT" || this.tagName === "DATALIST") {
      return this.children.filter((c) => c && c.tagName === "OPTION");
    }
    return [];
  }

  _registerSubtree(node) {
    if (!this._ownerDoc || !node || typeof node !== "object") return;
    node._ownerDoc = this._ownerDoc;
    if (node._id) {
      this._ownerDoc._idMap.set(node._id, node);
    }
    if (Array.isArray(node.children)) {
      for (const ch of node.children) {
        this._registerSubtree(ch);
      }
    }
  }

  appendChild(c) {
    if (c && typeof c === "object") {
      if (c.parentNode && c.parentNode !== this && typeof c.parentNode.removeChild === "function") {
        c.parentNode.removeChild(c);
      }
      c.parentNode = this;
      this._registerSubtree(c);
    }
    this.children.push(c);
    if (this.tagName === "SELECT" && c && c.tagName === "OPTION" && this.children.length === 1) {
      this.value = String(c.value || "");
    }
    return c;
  }

  append(...items) {
    for (const it of items) {
      if (it === undefined || it === null) continue;
      this.appendChild(it);
    }
  }

  insertBefore(newNode, refNode) {
    if (newNode && typeof newNode === "object") {
      if (newNode.parentNode && newNode.parentNode !== this && typeof newNode.parentNode.removeChild === "function") {
        newNode.parentNode.removeChild(newNode);
      }
      newNode.parentNode = this;
      this._registerSubtree(newNode);
    }
    const idx = refNode ? this.children.indexOf(refNode) : -1;
    if (idx < 0) {
      this.children.push(newNode);
    } else {
      this.children.splice(idx, 0, newNode);
    }
    return newNode;
  }

  focus() {
    if (this._ownerDoc && !this.disabled) this._ownerDoc.activeElement = this;
  }

  removeChild(c) {
    const idx = this.children.indexOf(c);
    if (idx >= 0) {
      if (this._ownerDoc && c?.contains?.(this._ownerDoc.activeElement)) {
        this._ownerDoc.activeElement = this._ownerDoc.body;
      }
      this.children.splice(idx, 1);
      if (c && typeof c === "object") c.parentNode = null;
    }
    return c;
  }

  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  setAttribute(k, v) {
    const key = String(k);
    const val = String(v);
    this.attrs[key] = val;
    if (key === "id") this.id = val;
    else if (key === "class") this.className = val;
    else if (key === "value") this.value = val;
    else if (key === "hidden") this.hidden = val !== "false";
    else if (key === "disabled") this.disabled = val !== "false";
    else if (key === "open") this.open = val !== "false";
    else if (key === "type") this.type = val;
    else if (key === "href") this.href = val;
    else if (key === "download") this.download = val;
    else if (key.startsWith("data-")) {
      const camel = key.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      this.dataset[camel] = val;
    }
  }

  getAttribute(k) {
    const key = String(k);
    return Object.prototype.hasOwnProperty.call(this.attrs, key) ? this.attrs[key] : null;
  }

  hasAttribute(k) {
    return Object.prototype.hasOwnProperty.call(this.attrs, String(k));
  }

  removeAttribute(k) {
    const key = String(k);
    delete this.attrs[key];
    if (key === "hidden") this.hidden = false;
    else if (key === "disabled") this.disabled = false;
    else if (key === "open") this.open = false;
    else if (key === "type") this.type = "";
    else if (key.startsWith("data-")) {
      const camel = key.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      delete this.dataset[camel];
    }
  }

  addEventListener(ev, fn, opts) {
    if (typeof fn !== "function") return;
    const capture = typeof opts === "boolean" ? opts : Boolean(opts && opts.capture);
    const once = Boolean(opts && typeof opts === "object" && opts.once);
    const signal = opts && typeof opts === "object" ? opts.signal : null;
    if (signal && signal.aborted) return;

    const record = { fn, capture, once, signal, abortHandler: null };
    if (signal && typeof signal.addEventListener === "function") {
      record.abortHandler = () => {
        this.removeEventListener(ev, fn, { capture });
      };
      signal.addEventListener("abort", record.abortHandler, { once: true });
    }
    (this._listenerRecords[ev] ||= []).push(record);
    (this.listeners[ev] ||= []).push(fn);
  }

  removeEventListener(ev, fn, opts) {
    const capture = typeof opts === "boolean" ? opts : Boolean(opts && opts.capture);
    const recs = this._listenerRecords[ev];
    if (recs) {
      const idx = recs.findIndex((r) => r.fn === fn && r.capture === capture);
      if (idx >= 0) {
        const [removed] = recs.splice(idx, 1);
        if (removed.signal && removed.abortHandler && typeof removed.signal.removeEventListener === "function") {
          removed.signal.removeEventListener("abort", removed.abortHandler);
        }
      }
    }
    const list = this.listeners[ev];
    if (list) {
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    }
  }

  _getPropagationPath() {
    const path = [];
    let cur = this;
    while (cur) {
      path.push(cur);
      cur = cur.parentNode || null;
    }
    if (this._ownerDoc && path[path.length - 1] !== this._ownerDoc) {
      path.push(this._ownerDoc);
    }
    return path; // [target, parent, ..., body, document]
  }

  _collectPhaseRecords(targetNode, evType, isCapturePhase, isAtTarget) {
    const recs = (targetNode._listenerRecords && targetNode._listenerRecords[evType]) || [];
    if (recs.length === 0) return [];
    return recs.filter((r) => (isAtTarget ? true : r.capture === isCapturePhase)).slice();
  }

  _submitTarget(event) {
    if (event.type !== "click" || event.defaultPrevented || this.disabled) return null;
    // 仅允许表单提交控件触发隐式 submit，避免普通容器元素误带 type 属性时触发提交
    if (this.tagName !== "BUTTON" && this.tagName !== "INPUT") return null;
    const type = this.type || this.getAttribute("type") || (this.tagName === "BUTTON" ? "submit" : "");
    if (String(type).toLowerCase() !== "submit") return null;
    let form = this.parentNode;
    while (form && form.tagName !== "FORM") form = form.parentNode;
    return form;
  }

  trigger(ev, extra) {
    const eventObj =
      ev instanceof MockEvent
        ? ev
        : new MockEvent(ev, Object.assign({ bubbles: true, cancelable: true }, extra || {}));
    eventObj.target = this;
    const path = this._getPropagationPath();

    // 构建按顺序待执行的阶段队列：[[node, phase, isCapture, isAtTarget], ...]
    const phases = [];
    for (let i = path.length - 1; i >= 1; i -= 1) {
      phases.push({ node: path[i], phase: 1, isCapture: true, isAtTarget: false });
    }
    phases.push({ node: this, phase: 2, isCapture: false, isAtTarget: true });
    if (eventObj.bubbles) {
      for (let i = 1; i < path.length; i += 1) {
        phases.push({ node: path[i], phase: 3, isCapture: false, isAtTarget: false });
      }
    }

    const runStep = (pIdx, rIdx, recs) => {
      while (pIdx < phases.length) {
        const st = phases[pIdx];
        if (eventObj._stopPropagation) break;
        if (!recs) {
          recs = this._collectPhaseRecords(st.node, eventObj.type, st.isCapture, st.isAtTarget);
          rIdx = 0;
        }
        eventObj.eventPhase = st.phase;
        eventObj.currentTarget = st.node;
        while (rIdx < recs.length) {
          if (eventObj._stopImmediatePropagation) break;
          const rec = recs[rIdx++];
          if (rec.once) {
            st.node.removeEventListener(eventObj.type, rec.fn, { capture: rec.capture });
          }
          const ret = rec.fn.call(st.node, eventObj);
          if (ret && typeof ret.then === "function") {
            return ret.then(() => runStep(pIdx, rIdx, recs));
          }
        }
        pIdx += 1;
        recs = null;
        rIdx = 0;
      }
      eventObj.eventPhase = 0;
      eventObj.currentTarget = null;
      return eventObj;
    };

    const result = runStep(0, 0, null);
    const activate = event => {
      const form = this._submitTarget(event);
      return form ? form.trigger("submit", { submitter: this }).then(() => event) : event;
    };
    return result?.then ? result.then(activate) : Promise.resolve(activate(result));
  }

  dispatchEvent(evObj) {
    const eventObj =
      typeof evObj === "string"
        ? new MockEvent(evObj)
        : evObj instanceof MockEvent
          ? evObj
          : new MockEvent(evObj && evObj.type, evObj || {});
    if (!eventObj.type) return true;
    eventObj.target = this;

    const path = this._getPropagationPath();
    const runSyncPhase = (targetNode, isCapturePhase, isAtTarget) => {
      const recs = (targetNode._listenerRecords && targetNode._listenerRecords[eventObj.type]) || [];
      const matching = recs
        .filter((r) => (isAtTarget ? true : r.capture === isCapturePhase))
        .slice();
      eventObj.currentTarget = targetNode;
      for (const rec of matching) {
        if (eventObj._stopImmediatePropagation) break;
        if (rec.once) {
          targetNode.removeEventListener(eventObj.type, rec.fn, { capture: rec.capture });
        }
        rec.fn.call(targetNode, eventObj);
      }
    };

    eventObj.eventPhase = 1;
    for (let i = path.length - 1; i >= 1; i -= 1) {
      if (eventObj._stopPropagation) break;
      runSyncPhase(path[i], true, false);
    }
    if (!eventObj._stopPropagation) {
      eventObj.eventPhase = 2;
      runSyncPhase(this, false, true);
    }
    if (eventObj.bubbles && !eventObj._stopPropagation) {
      eventObj.eventPhase = 3;
      for (let i = 1; i < path.length; i += 1) {
        if (eventObj._stopPropagation) break;
        runSyncPhase(path[i], false, false);
      }
    }
    eventObj.eventPhase = 0;
    eventObj.currentTarget = null;
    this._submitTarget(eventObj)?.dispatchEvent(new MockEvent("submit", {
      bubbles: true, cancelable: true, submitter: this,
    }));
    return !eventObj.defaultPrevented;
  }

  click() {
    return this.trigger("click");
  }

  findAll(pred, out = []) {
    if (pred(this)) out.push(this);
    for (const c of this.children) {
      if (c && typeof c.findAll === "function") {
        c.findAll(pred, out);
      }
    }
    return out;
  }

  matches(selector) {
    return _matchesSelector(this, selector);
  }

  closest(selector) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (_matchesSelector(cur, selector)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }

  _matchesSimple(selector) {
    return _matchesSelector(this, selector);
  }

  querySelectorAll(selector) {
    return this.findAll((node) => node !== this && _matchesSelector(node, selector));
  }

  querySelector(selector) {
    const hits = this.querySelectorAll(selector);
    return hits.length > 0 ? hits[0] : null;
  }
}

module.exports = {
  MockClassList,
  MockEvent,
  MockCustomEvent,
  MockAbortSignal,
  MockAbortController,
  MockEl,
  createSemanticQueries,
  _matchesSelector,
};
