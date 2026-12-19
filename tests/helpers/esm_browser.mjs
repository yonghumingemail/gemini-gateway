import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createMockBrowserEnv } from "./dom_shim.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const DEFAULT_BASE_DIR = path.join(REPO_ROOT, "admin_static");

function _resolveVirtualKey(specifier, refIdentifier, moduleSources) {
  if (!moduleSources || typeof moduleSources !== "object") return null;
  if (Object.prototype.hasOwnProperty.call(moduleSources, specifier)) {
    return specifier;
  }
  if (specifier.startsWith("./") || specifier.startsWith("../")) {
    const refDir = refIdentifier ? path.posix.dirname(refIdentifier.replace(/\\/g, "/")) : ".";
    const joined = path.posix.normalize(path.posix.join(refDir, specifier));
    if (Object.prototype.hasOwnProperty.call(moduleSources, joined)) {
      return joined;
    }
    const withJs = joined.endsWith(".js") || joined.endsWith(".mjs") ? joined : `${joined}.js`;
    if (Object.prototype.hasOwnProperty.call(moduleSources, withJs)) {
      return withJs;
    }
  }
  return null;
}

function _resolveFilePath(specifier, refIdentifier, baseDir) {
  const refDir =
    refIdentifier && path.isAbsolute(refIdentifier) ? path.dirname(refIdentifier) : baseDir;
  let candidate;
  if (path.isAbsolute(specifier)) {
    candidate = path.normalize(specifier);
  } else {
    candidate = path.resolve(refDir, specifier);
  }

  if (!fs.existsSync(candidate) || fs.statSync(candidate).isDirectory()) {
    if (fs.existsSync(`${candidate}.js`)) candidate = `${candidate}.js`;
    else if (fs.existsSync(`${candidate}.mjs`)) candidate = `${candidate}.mjs`;
  }

  const rel = path.relative(REPO_ROOT, candidate);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`ESM import path escapes repository root: ${specifier} -> ${candidate}`);
  }
  if (!fs.existsSync(candidate)) {
    throw new Error(`ESM module not found: ${specifier} (resolved: ${candidate})`);
  }
  return candidate;
}

export function createEsmBrowser(params = {}) {
  const baseDir = params.baseDir ? path.resolve(REPO_ROOT, params.baseDir) : DEFAULT_BASE_DIR;
  const moduleSources = params.moduleSources && typeof params.moduleSources === "object" ? params.moduleSources : null;
  const envOptions = Object.assign({ preloadCommon: false }, params.envOptions || {});
  const env = createMockBrowserEnv(envOptions);
  const logs = [];

  // 捕获沙箱 console 输出，便于测试断言与失败排错
  env.sandbox.console = {
    log: (...args) => logs.push(args.map((a) => String(a)).join(" ")),
    info: (...args) => logs.push(args.map((a) => String(a)).join(" ")),
    warn: (...args) => logs.push(args.map((a) => String(a)).join(" ")),
    error: (...args) => logs.push(args.map((a) => String(a)).join(" ")),
  };

  const context = vm.createContext(env.sandbox);
  const moduleCache = new Map();

  async function loadModule(specifier, refIdentifier) {
    const virtualKey = _resolveVirtualKey(specifier, refIdentifier, moduleSources);
    const cacheKey = virtualKey !== null ? `virtual:${virtualKey}` : _resolveFilePath(specifier, refIdentifier, baseDir);

    if (moduleCache.has(cacheKey)) {
      return moduleCache.get(cacheKey);
    }

    const code =
      virtualKey !== null
        ? String(moduleSources[virtualKey])
        : fs.readFileSync(cacheKey, "utf8");
    const identifier = virtualKey !== null ? virtualKey : cacheKey;

    const mod = new vm.SourceTextModule(code, {
      context,
      identifier,
      initializeImportMeta(meta) {
        meta.url = virtualKey !== null ? `virtual:///${virtualKey}` : pathToFileURL(cacheKey).href;
      },
    });
    moduleCache.set(cacheKey, mod);

    try {
      await mod.link(async (depSpec, referencingMod) => {
        return loadModule(depSpec, referencingMod.identifier);
      });
    } catch (err) {
      // link 失败时清理未完成缓存条目，防止后续导入复用损坏模块
      moduleCache.delete(cacheKey);
      throw err;
    }
    return mod;
  }

  async function importModule(specifier) {
    const mod = await loadModule(specifier, path.join(baseDir, "__importer__.mjs"));
    await mod.evaluate();
    return mod.namespace;
  }

  return { baseDir, env, context, logs, loadModule, importModule };
}
