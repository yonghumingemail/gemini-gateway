/* 常驻 ESM Node Worker：通过共用的 ESM 浏览器环境运行 NDJSON 测试请求。 */
import path from "node:path";
import vm from "node:vm";
import assert from "node:assert";
import readline from "node:readline";
import { pathToFileURL } from "node:url";
import { createEsmBrowser } from "./esm_browser.mjs";

async function handleRunEsmTest(params = {}) {
  const { baseDir, env, context, logs, loadModule, importModule } = createEsmBrowser(params);

  let entryNamespace = null;
  if (params.entryPath) {
    const entryMod = await loadModule(params.entryPath, path.join(baseDir, "__entry__.mjs"));
    await entryMod.evaluate();
    entryNamespace = entryMod.namespace;
  }

  let testResult = null;
  if (params.testCode) {
    if (params.testAsModule) {
      env.sandbox.__ESM_ENV__ = env;
      env.sandbox.__ESM_ASSERT__ = assert;
      env.sandbox.__ESM_ENTRY_NS__ = entryNamespace;
      const testMod = new vm.SourceTextModule(String(params.testCode), {
        context,
        identifier: path.join(baseDir, "__test_entry__.mjs"),
        initializeImportMeta(meta) {
          meta.url = pathToFileURL(path.join(baseDir, "__test_entry__.mjs")).href;
        },
      });
      await testMod.link(async (depSpec, referencingMod) => {
        return loadModule(depSpec, referencingMod.identifier);
      });
      await testMod.evaluate();
      testResult = testMod.namespace && testMod.namespace.default !== undefined ? testMod.namespace.default : null;
    } else {
      const wrapped = `(async function __runEsmTest(env, assert, ns, importModule) {\n${params.testCode}\n})`;
      const fn = vm.runInContext(wrapped, context, {
        filename: params.testFilename || "esm_test_case.js",
      });
      testResult = await fn(env, assert, entryNamespace, importModule);
    }
  }

  const exportedKeys = entryNamespace ? Object.keys(entryNamespace) : [];
  return {
    result: testResult === undefined ? null : testResult,
    logs,
    exportedKeys,
  };
}

function sendResponse(payload) {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

let lineQueue = Promise.resolve();

async function handleLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch (err) {
    sendResponse({
      id: null,
      ok: false,
      error: { name: "SyntaxError", message: `Invalid JSON-RPC request: ${err.message}` },
    });
    return;
  }

  const id = req.id !== undefined ? req.id : null;
  const method = req.method;
  const params = req.params || {};

  try {
    if (method === "ping") {
      sendResponse({
        id,
        ok: true,
        result: { pid: process.pid, node: process.version },
      });
    } else if (method === "shutdown") {
      sendResponse({ id, ok: true, result: { bye: true } });
      process.exit(0);
    } else if (method === "run_esm_test") {
      const res = await handleRunEsmTest(params);
      sendResponse({ id, ok: true, result: res });
    } else {
      sendResponse({
        id,
        ok: false,
        error: { name: "MethodNotFound", message: `Unknown method: ${method}` },
      });
    }
  } catch (err) {
    sendResponse({
      id,
      ok: false,
      error: {
        name: (err && err.name) || "Error",
        message: (err && err.message) || String(err),
        stack: (err && err.stack) || "",
      },
    });
  }
}

rl.on("line", (line) => {
  // 串行化 NDJSON 请求，避免并发行互相踩踏或在 close 时被提前退出截断
  lineQueue = lineQueue.then(() => handleLine(line));
});

rl.on("close", () => {
  lineQueue.finally(() => {
    process.exit(0);
  });
});
