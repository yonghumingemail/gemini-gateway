// === FILE: tests/helpers/vm_import_scripts_preload.js ===
// Node VM 测试预加载器：为 extension/background.js 提供与 Chrome MV3 Service Worker
// 语义一致的同步 importScripts(...) 支持，并保留完整文件路径以供 NODE_V8_COVERAGE 精准采集。
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const EXT_DIR = path.resolve(__dirname, "..", "..", "extension");
const BG_FILENAME_RE = /(?:^|[\\/])background\.js$/i;

const origRunInContext = vm.runInContext.bind(vm);
const origRunInNewContext = vm.runInNewContext.bind(vm);

function extractFilename(options) {
  if (typeof options === "string") return options;
  if (options && typeof options === "object" && typeof options.filename === "string") {
    return options.filename;
  }
  return "";
}

function attachImportScripts(ctx) {
  if (!ctx || typeof ctx !== "object" || typeof ctx.importScripts === "function") {
    return;
  }
  // 普通回归无需等待真实发送间隔，节拍用例自行指定时钟和间隔。
  ctx.WAKEUP_GLOBAL_PACING_MIN_MS ??= 0;
  ctx.WAKEUP_GLOBAL_PACING_MAX_MS ??= 0;
  ctx.importScripts = function importScripts(...relPaths) {
    for (const rel of relPaths) {
      const fullPath = path.resolve(EXT_DIR, String(rel));
      const relCheck = path.relative(EXT_DIR, fullPath);
      if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
        throw new Error(`importScripts path escapes extension dir: ${rel}`);
      }
      const modCode = fs.readFileSync(fullPath, "utf8");
      origRunInContext(modCode, ctx, { filename: fullPath });
    }
  };
}

vm.runInContext = function patchedRunInContext(code, contextifiedObject, options) {
  if (BG_FILENAME_RE.test(extractFilename(options))) {
    attachImportScripts(contextifiedObject);
  }
  return origRunInContext(code, contextifiedObject, options);
};

vm.runInNewContext = function patchedRunInNewContext(code, contextObject, options) {
  if (BG_FILENAME_RE.test(extractFilename(options))) {
    const target = contextObject && typeof contextObject === "object" ? contextObject : {};
    const ctx = vm.isContext(target) ? target : vm.createContext(target);
    attachImportScripts(ctx);
    return origRunInContext(code, ctx, options);
  }
  return origRunInNewContext(code, contextObject, options);
};
