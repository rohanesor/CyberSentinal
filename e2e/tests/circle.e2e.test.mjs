// Circle to Check end-to-end: draw around part of a real page with the mouse,
// get the verdict card in the page, highlight, open the full report.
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
    viewport: { width: 1280, height: 800 },
    args: [`--disable-extensions-except=${extensionDirectory}`, `--load-extension=${extensionDirectory}`],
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

async function openChat() {
  const page = await context.newPage();
  await page.goto(`${FIXTURE_URL}/chat-page.html`);
  await page.bringToFront();
  const started = await worker.evaluate(() => handleMessage({ type: "CIRCLE_START" }));
  assert.equal(started.ok, true);
  await page.waitForSelector('[data-cybersentinel-circle="overlay"]');
  return page;
}

/** Draw a loose ellipse (a real "circle" gesture) around an element. */
async function circleAround(page, selector, padding = 14) {
  const box = await page.locator(selector).boundingBox();
  const cx = box.x + box.width / 2;
  const cy = box.y + box.height / 2;
  const rx = box.width / 2 + padding;
  const ry = box.height / 2 + padding;
  await page.mouse.move(cx + rx, cy);
  await page.mouse.down();
  for (let step = 1; step <= 36; step += 1) {
    const angle = (step / 36) * Math.PI * 2 + 0.2;
    await page.mouse.move(cx + Math.cos(angle) * rx, cy + Math.sin(angle) * ry);
  }
  await page.mouse.up();
}

describe("Circle to Check", () => {
  test("manifest registers the Alt+Shift+S shortcut", async () => {
    const manifest = await worker.evaluate(() => chrome.runtime.getManifest());
    assert.equal(manifest.commands["circle-to-check"].suggested_key.default, "Alt+Shift+S");
  });

  test("circling a scam message shows 'Likely scam' next to it, highlights, opens the full report", async () => {
    const page = await openChat();
    await circleAround(page, "#scam");
    const card = page.locator('[data-cybersentinel-circle="card"]');
    await card.waitFor();
    await page.waitForFunction(() => document.querySelector('[data-cybersentinel-circle="card"]')?.dataset.risk);
    assert.ok(["HIGH", "CRITICAL"].includes(await card.getAttribute("data-risk")));
    const text = await card.textContent();
    assert.match(text, /Likely scam/);
    assert.match(text, /RISK \d+\/100/);
    assert.match(text, /Brand impersonation|Fake KYC/);
    assert.equal(await page.locator('[data-cybersentinel-circle="overlay"]').count(), 0, "overlay is gone after drawing");

    await page.click('[data-cybersentinel-circle="highlight"]');
    await page.waitForSelector("mark[data-cybersentinel-highlight]");
    const marked = await page.locator("#scam mark[data-cybersentinel-highlight]").allTextContents();
    assert.equal(await page.locator(".from mark").count(), 0, "no partial-word highlight inside VK-SBIBNK");
    assert.ok(marked.some((value) => /update your kyc/i.test(value)), marked.join(" | "));

    const reportPromise = context.waitForEvent("page", (p) => p.url().includes("/result.html"));
    await page.click('[data-cybersentinel-circle="report"]');
    const report = await reportPromise;
    await report.waitForSelector("#result-content:not([hidden])");
    assert.match(await report.textContent('[data-ui="extraction"]'), /CIRCLED ON THE PAGE/);
    const replay = await report.textContent('[data-ui="replay"]');
    assert.match(replay, /Update your KYC/);
    assert.doesNotMatch(replay, /SECRET-OTP-123/, "form field values are never read");
    assert.ok((await report.locator('[data-ui="replay"] mark').count()) >= 2);
    await report.close();
    await page.close();
  });

  test("circling a normal message shows 'No scam signs found'", async () => {
    const page = await openChat();
    await circleAround(page, "#normal");
    const card = page.locator('[data-cybersentinel-circle="card"][data-risk]');
    await card.waitFor();
    assert.equal(await card.getAttribute("data-risk"), "LOW");
    assert.match(await card.textContent(), /No scam signs found/);
    await page.close();
  });

  test("circling empty space explains there is nothing to check", async () => {
    const page = await openChat();
    await circleAround(page, "#empty", 4);
    const card = page.locator('[data-cybersentinel-circle="card"]');
    await card.waitFor();
    assert.match(await card.textContent(), /No text or link inside that circle/);
    await page.close();
  });

  test("a tiny scribble keeps the overlay open; Esc cancels cleanly", async () => {
    const page = await openChat();
    await page.mouse.move(300, 300);
    await page.mouse.down();
    await page.mouse.move(305, 303);
    await page.mouse.up();
    assert.match(await page.textContent('[data-cybersentinel-circle="overlay"]'), /Draw a bigger circle/);
    await page.keyboard.press("Escape");
    assert.equal(await page.locator("[data-cybersentinel-circle]").count(), 0);
    await page.close();
  });

  test("starting twice does not stack overlays", async () => {
    const page = await openChat();
    const again = await worker.evaluate(() => handleMessage({ type: "CIRCLE_START" }));
    assert.equal(again.state, "already-active");
    assert.equal(await page.locator('[data-cybersentinel-circle="overlay"]').count(), 1);
    await page.keyboard.press("Escape");
    await page.close();
  });

  test("popup shows the Circle to Check button", async () => {
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extensionId}/popup.html`);
    await popup.waitForSelector("#circle-button");
    assert.match(await popup.textContent("#circle-button"), /Circle to Check/);
    await popup.close();
  });
});
