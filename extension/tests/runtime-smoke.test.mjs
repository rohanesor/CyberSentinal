import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { webcrypto } from "node:crypto";

const testsDirectory = dirname(fileURLToPath(import.meta.url));
const extensionDirectory = dirname(testsDirectory);
const listeners = {};
const menuItems = [];
const openedTabs = [];
const fetchTargets = [];
let removeAllCalls = 0;

function event(name) {
  return {
    addListener(listener) {
      listeners[name] = listener;
    },
  };
}

const apiResult = {
  risk_level: "HIGH",
  risk_score: 60,
  confidence: 0,
  verdict: "PHISHING",
  summary: "Mocked API result.",
  indicators: [],
  analysis: {
    text_analyzed: true,
    url_analyzed: true,
    heuristics_used: true,
    ml_used: true,
    llm_used: false,
  },
};

const context = vm.createContext({
  console,
  URL,
  AbortController,
  DOMException,
  crypto: webcrypto,
  Math,
  Date,
  Promise,
  self: null,
  setTimeout: () => 1,
  clearTimeout: () => {},
  fetch: async (url) => {
    fetchTargets.push(url);
    if (url.endsWith("/health")) {
      return { ok: true, status: 200, json: async () => ({ status: "ok", service: "cybersentinel" }) };
    }
    return { ok: true, status: 200, json: async () => apiResult };
  },
  chrome: {
    runtime: {
      id: "test-extension-id",
      lastError: null,
      onInstalled: event("installed"),
      onStartup: event("startup"),
      onMessage: event("message"),
      getURL: (path) => `chrome-extension://test-extension-id/${path}`,
    },
    contextMenus: {
      onClicked: event("context-clicked"),
      removeAll(callback) {
        removeAllCalls += 1;
        menuItems.length = 0;
        callback();
      },
      create(item) {
        menuItems.push(item);
      },
    },
    tabs: {
      query(query, callback) {
        callback([{ id: 7, url: "https://page.example/login?token=not-displayed" }]);
      },
      create(options) {
        openedTabs.push(options);
      },
    },
    scripting: {
      async executeScript() {
        return [{ result: { text: "Visible page message", extractedChars: 20, truncated: false } }];
      },
    },
  },
});
context.self = context;
context.importScripts = (...names) => {
  for (const name of names) {
    vm.runInContext(readFileSync(join(extensionDirectory, name), "utf8"), context, { filename: name });
  }
};

vm.runInContext(readFileSync(join(extensionDirectory, "background.js"), "utf8"), context, {
  filename: "background.js",
});

listeners.installed();
assert.equal(removeAllCalls, 1);
assert.equal(menuItems.length, 2);
listeners.startup();
assert.equal(removeAllCalls, 2);
assert.equal(menuItems.length, 2, "Menu initialization must replace, not duplicate, entries");

function send(message) {
  return new Promise((resolve) => {
    const keepChannelOpen = listeners.message(
      message,
      { id: "test-extension-id" },
      resolve,
    );
    assert.equal(keepChannelOpen, true);
  });
}

const health = await send({ type: "HEALTH_CHECK" });
assert.equal(health.ok, true);

const page = await send({ type: "SCAN_PAGE" });
assert.equal(page.ok, true);
assert.equal(page.result.risk_score, 60);
assert.equal(page.context.extractedChars, 20);
assert.equal(page.context.target, "page.example/login", "Displayed target must omit query data");

listeners["context-clicked"]({
  menuItemId: "cybersentinel-scan-link",
  linkUrl: "https://target.example/path?private=value",
});
assert.equal(openedTabs.length, 1);
assert.match(openedTabs[0].url, /^chrome-extension:\/\/test-extension-id\/result\.html\?scan=/);
const scanId = new URL(openedTabs[0].url).searchParams.get("scan");
const link = await send({ type: "GET_CONTEXT_RESULT", scanId });
assert.equal(link.ok, true);
assert.equal(link.context.target, "target.example/path");

assert(fetchTargets.length >= 3);
assert(fetchTargets.every((target) => target.startsWith("https://kldiu1rxb5.execute-api.us-east-1.amazonaws.com/")));
assert(fetchTargets.every((target) => !target.includes("target.example")));
assert(fetchTargets.every((target) => !target.includes("page.example")));

console.log("Extension runtime smoke checks passed.");
