// Browser-extension end-to-end: loads the unpacked extension into Chromium and
// drives the popup, the context-menu result page and on-page highlighting
// against the real backend.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { chromium } from "playwright";
import { buildTestExtension, FIXTURE_URL, removeDirectory, startEnvironment } from "../support/env.mjs";

let environment;
let context;
let extensionDirectory;
let profileDirectory;
let worker;
let extensionId;

before(async () => {
  environment = await startEnvironment();
  extensionDirectory = buildTestExtension();
  profileDirectory = mkdtempSync(join(tmpdir(), "cybersentinel-profile-"));
  context = await chromium.launchPersistentContext(profileDirectory, {
    channel: "chromium",
    headless: process.env.E2E_HEADED ? false : true,
    args: [`--disable-extensions-except=${extensionDirectory}`, `--load-extension=${extensionDirectory}`],
    permissions: ["clipboard-read", "clipboard-write"],
    acceptDownloads: true,
  });
  worker = context.serviceWorkers()[0] || (await context.waitForEvent("serviceworker"));
  extensionId = new URL(worker.url()).host;
});

after(async () => {
  await context?.close();
  environment?.stop();
  if (extensionDirectory) removeDirectory(extensionDirectory);
  if (profileDirectory) removeDirectory(profileDirectory);
});

async function openPopup() {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await popup.waitForSelector("#service-status.status-ready");
  return popup;
}

describe("extension", () => {
  test("manifest ships brand icons and minimal permissions", async () => {
    const manifest = await worker.evaluate(() => chrome.runtime.getManifest());
    assert.deepEqual([...manifest.permissions].sort(), ["activeTab", "contextMenus", "offscreen", "scripting"]);
    assert.equal(manifest.icons["128"], "icons/icon-128.png");
  });

  test("Check a message: scam SMS → 'Likely scam' with Scam Replay and share", async () => {
    const popup = await openPopup();
    await popup.click("#mode-message");
    await popup.fill(
      "#message-input",
      "Dear customer, your SBI KYC is expired. Update your KYC today or your account will be suspended. Share the OTP immediately.",
    );
    await popup.click("#scan-message-button");
    await popup.waitForSelector("#result-view:not([hidden])");
    assert.equal((await popup.textContent('[data-ui="plain-title"]')).trim(), "Likely scam");
    assert.ok(["HIGH", "CRITICAL"].includes((await popup.textContent('[data-ui="risk-level"]')).trim()));
    const marks = await popup.locator('[data-ui="replay"] mark.replay-mark').allTextContents();
    assert.ok(marks.length >= 2, marks.join(" | "));
    assert.ok(marks.some((text) => /update your kyc/i.test(text)));
    assert.equal(await popup.isHidden("#highlight-button"), true, "no page highlight for pasted text");

    await popup.click('[data-ui="share-copy"]');
    assert.match(await popup.evaluate(() => navigator.clipboard.readText()), /LIKELY SCAM/);
    const [download] = await Promise.all([popup.waitForEvent("download"), popup.click('[data-ui="share-save"]')]);
    assert.equal(download.suggestedFilename(), "cybersentinel-warning.png");
    await popup.close();
  });

  test("Check a message: normal message → 'No scam signs found'", async () => {
    const popup = await openPopup();
    await popup.click("#mode-message");
    await popup.fill("#message-input", "Hi team, the sprint review moved to Thursday 3 pm. Agenda is in the shared doc.");
    await popup.click("#scan-message-button");
    await popup.waitForSelector("#result-view:not([hidden])");
    assert.equal((await popup.textContent('[data-ui="plain-title"]')).trim(), "No scam signs found");
    assert.equal(await popup.isHidden('[data-ui="replay-section"]'), true);
    await popup.close();
  });

  test("Scan this page + Highlight on this page marks risky phrases in the real page", async () => {
    const page = await context.newPage();
    await page.goto(`${FIXTURE_URL}/scam-page.html`);
    await page.bringToFront();
    const scan = await worker.evaluate(() => handleMessage({ type: "SCAN_PAGE" }));
    assert.equal(scan.ok, true);
    assert.equal(scan.context.kind, "page");
    assert.ok(["HIGH", "CRITICAL"].includes(scan.result.risk_level), scan.result.risk_level);
    const types = scan.result.indicators.map((indicator) => indicator.type);
    assert.ok(types.includes("kyc_update_scam"), types.join(","));

    const snippets = scan.result.indicators
      .flatMap((indicator) => indicator.evidence.map((snippet) => ({ snippet, severity: indicator.severity })))
      .slice(0, 20);
    const highlight = await worker.evaluate((payload) => handleMessage({ type: "HIGHLIGHT_PAGE", snippets: payload }), snippets);
    assert.ok(highlight.count >= 2, `highlighted ${highlight.count}`);
    const marked = await page.locator("mark[data-cybersentinel-highlight]").allTextContents();
    assert.ok(marked.some((text) => /update your kyc/i.test(text)), marked.join(" | "));
    assert.equal(await page.locator("input[name=otp]").inputValue(), "", "form fields are untouched");

    await page.click("[data-cybersentinel-highlight=banner] button");
    assert.equal(await page.locator("[data-cybersentinel-highlight]").count(), 0, "Clear removes all highlights");
    await page.close();
  });

  test("a safe page stays LOW", async () => {
    const page = await context.newPage();
    await page.goto(`${FIXTURE_URL}/safe-page.html`);
    await page.bringToFront();
    const scan = await worker.evaluate(() => handleMessage({ type: "SCAN_PAGE" }));
    assert.equal(scan.result.risk_level, "LOW");
    await page.close();
  });

  test("right-click 'Scan selection' opens a report with Scam Replay", async () => {
    const reportPromise = context.waitForEvent("page", (p) => p.url().includes("/result.html"));
    await worker.evaluate(() => {
      startContextScan(
        { text: "This is CBI cyber cell. An arrest warrant is issued in your name. Join the video call now and do not tell anyone." },
        {
          kind: "selection",
          target: "Selected page text",
          extractedChars: 110,
          truncated: false,
          replayText: "This is CBI cyber cell. An arrest warrant is issued in your name. Join the video call now and do not tell anyone.",
        },
      );
    });
    const report = await reportPromise;
    await report.waitForSelector("#result-content:not([hidden])");
    assert.equal((await report.textContent('[data-ui="risk-level"]')).trim(), "CRITICAL");
    const marks = await report.locator('[data-ui="replay"] mark').allTextContents();
    assert.ok(marks.some((text) => /arrest warrant/i.test(text)), marks.join(" | "));
    await report.close();
  });

  test("right-click 'Scan link' never visits the link and flags look-alike domains", async () => {
    const reportPromise = context.waitForEvent("page", (p) => p.url().includes("/result.html"));
    await worker.evaluate(() => {
      startContextScan(
        { url: "http://paytm-kyc-verify.top/login" },
        { kind: "link", target: "http://paytm-kyc-verify.top/login", extractedChars: 0, truncated: false },
      );
    });
    const report = await reportPromise;
    await report.waitForSelector("#result-content:not([hidden])");
    assert.match(await report.textContent('[data-ui="extraction"]'), /DESTINATION NOT VISITED/);
    const snippets = await report.locator('[data-ui="snippets"] .snippet').allTextContents();
    assert.ok(snippets.some((text) => text.includes("paytm-kyc-verify.top")), snippets.join(" | "));
    await report.close();
  });

  test("API down: popup shows a clear error, not a fake verdict", async () => {
    const popup = await openPopup();
    await popup.route("**/*", (route) => route.continue());
    await worker.evaluate(() => {
      self.__originalFetch = self.fetch;
      self.fetch = () => Promise.reject(new TypeError("offline"));
    });
    await popup.click("#mode-message");
    await popup.fill("#message-input", "Update your KYC now");
    await popup.click("#scan-message-button");
    await popup.waitForSelector("#error-view:not([hidden])");
    await worker.evaluate(() => {
      self.fetch = self.__originalFetch;
    });
    await popup.close();
  });
});
