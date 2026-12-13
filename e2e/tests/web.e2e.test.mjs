// Web app end-to-end: real backend, real browser, real clicks.
import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { chromium } from "playwright";
import { startEnvironment, WEB_URL } from "../support/env.mjs";

const ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
let environment;
let browser;
let page;

before(async () => {
  environment = await startEnvironment();
  browser = await chromium.launch();
  const context = await browser.newContext({ acceptDownloads: true, permissions: ["clipboard-read", "clipboard-write"] });
  page = await context.newPage();
  await page.goto(WEB_URL);
});

after(async () => {
  await browser?.close();
  environment?.stop();
});

async function runSample(sample) {
  await page.click(`[data-sample="${sample}"]`);
  await page.click("#analyze-button");
  await page.waitForSelector("#result-panel:not([hidden])");
  await page.waitForFunction(() => document.querySelector("#analyze-button").disabled === false);
  return {
    level: (await page.textContent("#risk-level")).trim(),
    plain: (await page.textContent('[data-ui="plain-title"]')).trim(),
    marks: await page.locator("#replay-text mark.replay-mark").count(),
  };
}

describe("web app", () => {
  test("health check shows the service is ready", async () => {
    await page.waitForSelector("#service-status.status-ready");
  });

  for (const [sample, minimum] of [["kyc", "CRITICAL"], ["delivery", "HIGH"], ["ceo", "HIGH"], ["arrest", "CRITICAL"]]) {
    test(`scam sample "${sample}" is flagged at least ${minimum} with Scam Replay`, async () => {
      const result = await runSample(sample);
      assert.ok(ORDER.indexOf(result.level) >= ORDER.indexOf(minimum), `${sample}: ${result.level}`);
      assert.equal(result.plain, "Likely scam");
      assert.ok(result.marks > 0, "risky phrases are highlighted in the original message");
      assert.equal(await page.isHidden("#safety-recommendation"), false);
    });
  }

  test("a normal message is LOW with no highlights", async () => {
    const result = await runSample("safe");
    assert.equal(result.level, "LOW");
    assert.equal(result.plain, "No scam signs found");
    assert.equal(result.marks, 0);
    assert.equal(await page.isHidden("#replay-panel"), true);
  });

  test("replay highlights the exact words, never injects HTML", async () => {
    await page.fill("#message-input", "<img src=x onerror=alert(1)> URGENT: update your KYC today or your account will be suspended");
    await page.fill("#url-input", "");
    await page.click("#analyze-button");
    await page.waitForSelector("#replay-text mark.replay-mark");
    assert.equal(await page.locator("#replay-text img").count(), 0, "message text is rendered as text");
    const marked = await page.locator("#replay-text mark").allTextContents();
    assert.ok(marked.some((text) => /update your KYC/i.test(text)), marked.join(" | "));
  });

  test("share: copy warning text and save the warning card", async () => {
    await runSample("kyc");
    await page.click('[data-ui="share-copy"]');
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    assert.match(copied, /LIKELY SCAM/);
    assert.match(copied, /Checked with CyberSentinel/);
    const [download] = await Promise.all([page.waitForEvent("download"), page.click('[data-ui="share-save"]')]);
    assert.equal(download.suggestedFilename(), "cybersentinel-warning.png");
  });

  test("empty input shows a validation error and sends nothing", async () => {
    await page.click("#clear-button");
    await page.click("#analyze-button");
    assert.match(await page.textContent("#form-error"), /Enter a suspicious message/);
  });
});
