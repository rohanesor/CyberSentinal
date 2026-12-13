import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const testsDirectory = dirname(fileURLToPath(import.meta.url));
const extensionDirectory = dirname(testsDirectory);
const read = (name) => readFileSync(join(extensionDirectory, name), "utf8");
const manifest = JSON.parse(read("manifest.json"));
const scripts = readdirSync(extensionDirectory)
  .filter((name) => name.endsWith(".js"))
  .map((name) => [name, read(name)]);
const productionJavaScript = scripts.map(([, source]) => source).join("\n");
const html = [read("popup.html"), read("result.html"), read("offscreen.html")].join("\n");

assert.equal(manifest.manifest_version, 3, "Manifest V3 is required");
assert.deepEqual(
  [...manifest.permissions].sort(),
  ["activeTab", "contextMenus", "offscreen", "scripting"].sort(),
  "Only user-initiated scan permissions should be requested",
);
assert.equal("content_scripts" in manifest, false, "No broad persistent content script");
assert.equal(manifest.permissions.includes("storage"), false, "Analyzed content must not be stored");
assert.equal(manifest.permissions.includes("tabs"), false, "Broad tabs permission is unnecessary");
assert.equal(manifest.permissions.includes("notifications"), false, "Detailed results use an extension view");
assert.deepEqual(manifest.host_permissions, [
  "https://kldiu1rxb5.execute-api.us-east-1.amazonaws.com/*",
]);
assert.equal(manifest.host_permissions.includes("<all_urls>"), false);
assert.match(manifest.content_security_policy.extension_pages, /script-src 'self'/);
// Only WebAssembly compilation is allowed (needed by the packaged Tesseract.js OCR);
// JavaScript eval and inline scripts stay blocked.
assert.doesNotMatch(
  manifest.content_security_policy.extension_pages.replace("'wasm-unsafe-eval'", ""),
  /unsafe-eval|unsafe-inline/,
);
assert.doesNotMatch(manifest.content_security_policy.extension_pages, /https?:|\*/, "No remote script sources");

// Third-party OCR files must match the pinned hashes in vendor/tesseract/VERSIONS.json.
{
  const { createHash } = await import("node:crypto");
  const pinned = JSON.parse(read("vendor/tesseract/VERSIONS.json"));
  for (const [file, expected] of Object.entries(pinned.files)) {
    const actual = createHash("sha256").update(readFileSync(join(extensionDirectory, "vendor/tesseract", file))).digest("hex");
    assert.equal(actual, expected, `vendor/tesseract/${file} does not match its pinned hash`);
  }
}

for (const [name, source] of scripts) {
  assert.doesNotMatch(source, /\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/, `${name}: unsafe HTML sink`);
  assert.doesNotMatch(source, /\beval\s*\(|new\s+Function\b/, `${name}: dynamic code execution`);
  assert.doesNotMatch(source, /\b(?:localStorage|sessionStorage|indexedDB|document\.cookie)\b/, `${name}: persistent sensitive state`);
  assert.doesNotMatch(source, /sk-ant-[A-Za-z0-9_-]{16,}|AKIA[A-Z0-9]{16}/, `${name}: secret-like value`);
}
assert.doesNotMatch(html, /<script[^>]*>\s*[^<]/, "Executable scripts must be packaged files");
assert.doesNotMatch(html, /\son[a-z]+\s*=/i, "Inline event handlers violate the extension CSP");
assert.match(productionJavaScript, /textContent/, "Untrusted values must use text DOM APIs");

assert.equal(
  scripts.filter(([, source]) => source.includes("kldiu1rxb5.execute-api.us-east-1.amazonaws.com")).length,
  1,
  "The production API origin must be centralized in config.js",
);
const background = read("background.js");
const fetchCalls = [...background.matchAll(/fetch\s*\(/g)];
assert.equal(fetchCalls.length, 2, "Only health and CyberSentinel analysis requests are expected");
assert.equal((background.match(/fetch\(apiUrl\(/g) || []).length, 2, "Every fetch must target the configured API");
assert.doesNotMatch(productionJavaScript, /http:\/\/localhost:8000/);
assert.match(background, /pageTextMaxChars/);
assert.match(background, /INPUT[\s\S]*TEXTAREA[\s\S]*SELECT/);
assert.match(background, /contextMenus\.removeAll/);
assert.match(background, /contexts:\s*\["selection"\]/);
assert.match(background, /contexts:\s*\["link"\]/);

for (const messageType of [
  "HEALTH_CHECK",
  "GET_CURRENT_TAB",
  "SCAN_PAGE",
  "GET_CONTEXT_RESULT",
]) {
  assert.match(background, new RegExp(`case ["']${messageType}["']`));
}

console.log("Extension static/security checks passed.");
