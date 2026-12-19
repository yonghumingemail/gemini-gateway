from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

from tests.helpers.node_vm_harness import VM_PRELOAD_PATH, require_node

ROOT_DIR = Path(__file__).resolve().parents[1]
BG_JS_PATH = ROOT_DIR / "extension" / "background.js"


class TestWave1ExtensionOrigin(unittest.TestCase):
    """W1-C (P1-3): extension/background.js 公网 Origin 严格校验回归测试。"""

    def test_background_js_strict_public_origin_validation(self) -> None:
        node_bin = require_node()

        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const bgPath = process.argv[1];
const code = fs.readFileSync(bgPath, "utf8");

function flushAsync() {
  return new Promise((resolve) => setTimeout(resolve, 25));
}

function createHarness(opts) {
  const options = opts || {};
  const storageState = {};
  const healthCalls = [];
  const cookiesSet = [];
  const tabsUpdated = [];
  const nativeMessages = [];
  let onUpdatedListener = null;
  const noopListener = { addListener() {} };

  const sandbox = {
    console,
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
    Date,
    Math,
    JSON,
    Object,
    Boolean,
    String,
    Promise,
    fetch: async (url) => {
      if (url.endsWith("/health")) {
        healthCalls.push(url);
        if (options.healthThrows) {
          throw new Error("gateway offline");
        }
        const status = options.healthStatus || 200;
        return {
          status,
          ok: status >= 200 && status < 300,
          json: async () => (options.healthBody || {}),
        };
      }
      return {
        status: 200,
        ok: true,
        json: async () => ({}),
      };
    },
    chrome: {
      cookies: {
        get: async () => null,
        set: async (details) => {
          cookiesSet.push(details);
          return details;
        },
      },
      storage: {
        session: {
          get: async (key) => ({ [key]: storageState[key] }),
          set: async (obj) => {
            Object.assign(storageState, obj);
          },
        },
        local: {
          get: async () => ({}),
          set: async () => {},
        },
      },
      runtime: {
        onMessage: noopListener,
        onConnect: noopListener,
        onInstalled: noopListener,
        onStartup: noopListener,
        connectNative: () => {
          const msgListeners = [];
          const discListeners = [];
          return {
            onMessage: { addListener(fn) { msgListeners.push(fn); } },
            onDisconnect: { addListener(fn) { discListeners.push(fn); } },
            postMessage(msg) {
              nativeMessages.push(msg);
              const resp = {
                ok: true,
                req_id: msg.req_id,
                cookie_name: msg.channel === "b" ? "gw_gpt_auth" : "gw_auth",
                cookie_value: "secret-digest-token",
              };
              setTimeout(() => msgListeners.forEach((fn) => fn(resp)), 0);
            },
            disconnect() {
              discListeners.forEach((fn) => fn());
            },
          };
        },
        sendNativeMessage: (_host, msg, cb) => {
          nativeMessages.push(msg);
          cb({
            ok: true,
            cookie_name: msg.channel === "b" ? "gw_gpt_auth" : "gw_auth",
            cookie_value: "secret-digest-token",
          });
        },
        lastError: null,
      },
      tabs: {
        onUpdated: {
          addListener(fn) {
            onUpdatedListener = fn;
          },
        },
        update: async (tabId, updateProps) => {
          tabsUpdated.push({ tabId, updateProps });
        },
      },
    },
  };

  vm.createContext(sandbox);
  vm.runInContext(
    code +
      "\n;globalThis.__testHooks = {" +
      " getLastKnownPublicOrigin: () => lastKnownPublicOrigin," +
      " setLastKnownPublicOrigin: (v) => { lastKnownPublicOrigin = v; }," +
      " getLoginRedirectAt: () => Object.assign({}, loginRedirectAt)" +
      "};",
    sandbox,
    { filename: bgPath }
  );

  assert.strictEqual(typeof onUpdatedListener, "function", "必须注册 chrome.tabs.onUpdated 监听");

  return {
    triggerUpdate(tabId, url) {
      onUpdatedListener(tabId, { url, status: "loading" }, { id: tabId, url });
    },
    healthCalls,
    cookiesSet,
    tabsUpdated,
    nativeMessages,
    hooks: sandbox.__testHooks,
  };
}

async function main() {
  // 场景 1：非网关 .ts.net 域名访问 /login，绝不触发 cookies.set，也不写 loginRedirectAt
  {
    const h = createHarness({
      healthBody: { ok: true, public_url: "https://my-gw.tail123.test.ts.net" },
    });
    h.triggerUpdate(101, "https://other-host.tail999.test.ts.net/login");
    await flushAsync();
    assert.strictEqual(h.healthCalls.length, 1, "冷启动访问未知域名应调用 probeHealth 校验");
    assert.strictEqual(h.cookiesSet.length, 0, "非网关 .ts.net 域名绝不能触发 cookies.set");
    assert.strictEqual(h.nativeMessages.length, 0, "非网关 .ts.net 域名绝不能拉起 native host");
    assert.strictEqual(h.tabsUpdated.length, 0, "非网关 .ts.net 域名绝不能重定向");
    assert.strictEqual(
      h.hooks.getLoginRedirectAt()[101],
      undefined,
      "非网关 .ts.net 域名绝不能写入 loginRedirectAt"
    );
  }

  // 场景 2：MV3 冷启动（lastKnownPublicOrigin === ""）访问真实网关 /login，通过 probeHealth 后正常免登
  {
    const h = createHarness({
      healthBody: { ok: true, public_url: "https://my-gw.tail123.test.ts.net" },
    });
    assert.strictEqual(h.hooks.getLastKnownPublicOrigin(), "", "冷启动初始 lastKnownPublicOrigin 应为空");
    h.triggerUpdate(202, "https://my-gw.tail123.test.ts.net/login");
    await flushAsync();
    assert.strictEqual(h.healthCalls.length, 1, "冷启动应实时调用 probeHealth 获取权威 public_url");
    assert.strictEqual(h.hooks.getLastKnownPublicOrigin(), "https://my-gw.tail123.test.ts.net/");
    assert.strictEqual(h.cookiesSet.length, 1, "真实网关应成功写入公网 cookie");
    assert.strictEqual(h.cookiesSet[0].url, "https://my-gw.tail123.test.ts.net/");
    assert.strictEqual(h.cookiesSet[0].name, "gw_auth");
    assert.ok(h.hooks.getLoginRedirectAt()[202] > 0, "匹配后应写入 loginRedirectAt");
    assert.strictEqual(h.tabsUpdated.length, 1);
    assert.strictEqual(h.tabsUpdated[0].updateProps.url, "https://my-gw.tail123.test.ts.net/authorize");
  }

  // 场景 3：已有 lastKnownPublicOrigin 匹配时直接免登（无需重新 probeHealth）
  {
    const h = createHarness({
      healthBody: { ok: true, public_url: "https://my-gw.tail123.test.ts.net" },
    });
    h.hooks.setLastKnownPublicOrigin("https://my-gw.tail123.test.ts.net/");
    h.triggerUpdate(303, "https://my-gw.tail123.test.ts.net/login?next=%2Fadmin");
    await flushAsync();
    assert.strictEqual(h.healthCalls.length, 0, "已有匹配的 lastKnownPublicOrigin 时无需重复 probeHealth");
    assert.strictEqual(h.cookiesSet.length, 1);
    assert.strictEqual(h.cookiesSet[0].url, "https://my-gw.tail123.test.ts.net/");
    assert.ok(h.hooks.getLoginRedirectAt()[303] > 0);
    assert.strictEqual(h.tabsUpdated.length, 1);
    assert.strictEqual(h.tabsUpdated[0].updateProps.url, "https://my-gw.tail123.test.ts.net/admin");
  }

  // 场景 4a：已有 lastKnownPublicOrigin 不匹配，重新 probeHealth 后发现网关已切换新域名 -> 放行并更新缓存
  {
    const h = createHarness({
      healthBody: { ok: true, public_url: "https://new-gw.tail123.test.ts.net" },
    });
    h.hooks.setLastKnownPublicOrigin("https://old-gw.tail123.test.ts.net/");
    h.triggerUpdate(404, "https://new-gw.tail123.test.ts.net/login");
    await flushAsync();
    assert.strictEqual(h.healthCalls.length, 1, "origin 不匹配时必须重新调用 probeHealth");
    assert.strictEqual(h.hooks.getLastKnownPublicOrigin(), "https://new-gw.tail123.test.ts.net/");
    assert.strictEqual(h.cookiesSet.length, 1);
    assert.strictEqual(h.cookiesSet[0].url, "https://new-gw.tail123.test.ts.net/");
    assert.ok(h.hooks.getLoginRedirectAt()[404] > 0);
    assert.strictEqual(h.tabsUpdated.length, 1);
  }

  // 场景 4b：已有 lastKnownPublicOrigin 不匹配，重新 probeHealth 后仍不匹配（伪造 .ts.net）-> 拦截
  {
    const h = createHarness({
      healthBody: { ok: true, public_url: "https://my-gw.tail123.test.ts.net" },
    });
    h.hooks.setLastKnownPublicOrigin("https://my-gw.tail123.test.ts.net/");
    h.triggerUpdate(405, "https://evil.tail123.test.ts.net/gpt/login");
    await flushAsync();
    assert.strictEqual(h.healthCalls.length, 1, "origin 不匹配时重新 probeHealth 校验");
    assert.strictEqual(h.cookiesSet.length, 0, "伪造 .ts.net 域名绝不能写入 cookie");
    assert.strictEqual(h.hooks.getLoginRedirectAt()[405], undefined, "校验失败绝不能写 loginRedirectAt");
    assert.strictEqual(h.tabsUpdated.length, 0);
  }

  // 场景 5：异常防护（probeHealth 失败 / public_url 缺失或非法 / 非 https 协议）
  {
    const hOffline = createHarness({ healthThrows: true });
    hOffline.triggerUpdate(501, "https://my-gw.tail123.test.ts.net/login");
    await flushAsync();
    assert.strictEqual(hOffline.cookiesSet.length, 0);
    assert.strictEqual(hOffline.hooks.getLoginRedirectAt()[501], undefined);

    const hBadPub = createHarness({ healthBody: { ok: true, public_url: "not-a-valid-url" } });
    hBadPub.triggerUpdate(502, "https://my-gw.tail123.test.ts.net/login");
    await flushAsync();
    assert.strictEqual(hBadPub.cookiesSet.length, 0);
    assert.strictEqual(hBadPub.hooks.getLoginRedirectAt()[502], undefined);

    const hHttp = createHarness({
      healthBody: { ok: true, public_url: "https://my-gw.tail123.test.ts.net" },
    });
    hHttp.triggerUpdate(503, "http://my-gw.tail123.test.ts.net/login");
    await flushAsync();
    assert.strictEqual(hHttp.healthCalls.length, 0, "http:// 应在同步阶段直接过滤");
    assert.strictEqual(hHttp.cookiesSet.length, 0);
  }

  // 场景 6：防 0-Click OAuth 劫持 —— /login 携带非法 redirect_uri 或 next=/authorize?redirect_uri=evil 时拒绝自动种 Cookie
  {
    const h = createHarness({
      healthBody: { ok: true, public_url: "https://my-gw.tail123.test.ts.net" },
    });
    h.hooks.setLastKnownPublicOrigin("https://my-gw.tail123.test.ts.net/");

    // 6a) 直接携带非白名单 redirect_uri -> 拒绝
    h.triggerUpdate(
      601,
      "https://my-gw.tail123.test.ts.net/login?response_type=code&client_id=c1&redirect_uri=https%3A%2F%2Fevil.example%2Fsteal"
    );
    await flushAsync();
    assert.strictEqual(h.cookiesSet.length, 0, "非法 redirect_uri 绝不能触发自动种 Cookie");
    assert.strictEqual(h.tabsUpdated.length, 0, "非法 redirect_uri 绝不能触发自动跳转");
    assert.strictEqual(h.hooks.getLoginRedirectAt()[601], undefined);

    // 6b) next 指向 /authorize 且含非白名单 redirect_uri -> 拒绝
    h.triggerUpdate(
      602,
      "https://my-gw.tail123.test.ts.net/login?next=%2Fauthorize%3Fclient_id%3Dc1%26redirect_uri%3Dhttps%253A%252F%252Fevil.example%252Fsteal"
    );
    await flushAsync();
    assert.strictEqual(h.cookiesSet.length, 0, "next=/authorize 含非法 redirect_uri 绝不能种 Cookie");
    assert.strictEqual(h.tabsUpdated.length, 0);

    // 6c) 携带官方白名单 redirect_uri -> 正常放行
    h.triggerUpdate(
      603,
      "https://my-gw.tail123.test.ts.net/login?response_type=code&client_id=c1&redirect_uri=https%3A%2F%2Foauth-redirect.googleusercontent.com%2Fr%2Fok"
    );
    await flushAsync();
    assert.strictEqual(h.cookiesSet.length, 1, "官方白名单 redirect_uri 应正常自动种 Cookie");
    assert.strictEqual(h.tabsUpdated.length, 1);

    // 6d) chatgpt.com 白名单在 /gpt/login 下正常放行
    h.triggerUpdate(
      604,
      "https://my-gw.tail123.test.ts.net/gpt/login?response_type=code&client_id=c2&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector_platform_oauth_redirect"
    );
    await flushAsync();
    assert.strictEqual(h.cookiesSet.length, 2, "chatgpt.com 白名单在 /gpt/login 应正常放行");
    assert.strictEqual(h.tabsUpdated.length, 2);

    // 6e) 参数优先级绕过防护：顶层 redirect_uri 合法但 next=/authorize 含非法 redirect_uri -> 必须拒绝
    h.triggerUpdate(
      605,
      "https://my-gw.tail123.test.ts.net/login?redirect_uri=https%3A%2F%2Fchatgpt.com%2Fok&next=%2Fauthorize%3Fclient_id%3Dc1%26redirect_uri%3Dhttps%253A%252F%252Fevil.example%252Fsteal"
    );
    await flushAsync();
    assert.strictEqual(h.cookiesSet.length, 2, "顶层合法 redirect_uri 不得绕过 next 校验");
    assert.strictEqual(h.tabsUpdated.length, 2);

    // 6f) HPP 重复 redirect_uri（首个合法、第二个非法）-> 必须拒绝
    h.triggerUpdate(
      606,
      "https://my-gw.tail123.test.ts.net/login?redirect_uri=https%3A%2F%2Fchatgpt.com%2Fok&redirect_uri=https%3A%2F%2Fevil.example%2Fsteal"
    );
    await flushAsync();
    assert.strictEqual(h.cookiesSet.length, 2, "重复 redirect_uri (HPP) 必须被拒绝");
    assert.strictEqual(h.tabsUpdated.length, 2);

    // 6g) next 内含重复 redirect_uri (HPP) -> 必须拒绝
    h.triggerUpdate(
      607,
      "https://my-gw.tail123.test.ts.net/login?next=%2Fauthorize%3Fredirect_uri%3Dhttps%253A%252F%252Fchatgpt.com%252Fok%26redirect_uri%3Dhttps%253A%252F%252Fevil.example%252Fsteal"
    );
    await flushAsync();
    assert.strictEqual(h.cookiesSet.length, 2, "next 内重复 redirect_uri (HPP) 必须被拒绝");
    assert.strictEqual(h.tabsUpdated.length, 2);
  }

  console.log("ALL_ORIGIN_CHECKS_PASSED");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""

        proc = subprocess.run(
            [node_bin, "-r", str(VM_PRELOAD_PATH), "-e", js_harness, str(BG_JS_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("ALL_ORIGIN_CHECKS_PASSED", proc.stdout)


if __name__ == "__main__":
    unittest.main()
