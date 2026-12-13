// Circle to Check on images: circling a screenshot runs on-device OCR
// (Tesseract.js, packaged in the extension) and checks the recognised text.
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

before(async () => {
  environment = await startEnvironment();
  extensionDirectory = buildTestExtension();
  profileDirectory = mkdtempSync(join(tmpdir(), "cybersentinel-profile-"));
  context = await chromium.launchPersistentContext(profileDirectory, {
    channel: "chromium",
    headless: process.env.E2E_HEADED ? false : true,
    viewport: { width: 1400, height: 820 },
    args: [`--disable-extensions-except=${extensionDirectory}`, `--load-extension=${extensionDirectory}`],
  });
  worker = context.serviceWorkers()[0] || (await context.waitForEvent("serviceworker"));
});

after(async () => {
  await context?.close();
  environment?.stop();
  if (extensionDirectory) removeDirectory(extensionDirectory);
  if (profileDirectory) removeDirectory(profileDirectory);
});

async function circleImage(selector) {
  const page = await context.newPage();
  await page.goto(`${FIXTURE_URL}/image-page.html`);
  await page.waitForFunction(() => [...document.images].every((image) => image.complete && image.naturalWidth));
  await page.bringToFront();
  await worker.evaluate(() => handleMessage({ type: "CIRCLE_START" }));
  await page.waitForSelector('[data-cybersentinel-circle="overlay"]');
  const box = await page.locator(selector).boundingBox();
  const cx = box.x + box.width / 2;
  const cy = box.y + box.height / 2;
  const rx = box.width / 2 + 10;
  const ry = box.height / 2 + 10;
  await page.mouse.move(cx + rx, cy);
  await page.mouse.down();
  for (let step = 1; step <= 36; step += 1) {
    const angle = (step / 36) * Math.PI * 2;
    await page.mouse.move(cx + Math.cos(angle) * rx, cy + Math.sin(angle) * ry);
  }
  await page.mouse.up();
  const card = page.locator('[data-cybersentinel-circle="card"][data-risk]');
  await card.waitFor({ timeout: 90_000 });
  return { page, card };
}

describe("Circle to Check — on-device OCR", { timeout: 240_000 }, () => {
  test("an English scam SMS screenshot is read and flagged", async () => {
    const { page, card } = await circleImage("#scam-en");
    assert.ok(["HIGH", "CRITICAL"].includes(await card.getAttribute("data-risk")), await card.textContent());
    const text = await card.textContent();
    assert.match(text, /Likely scam/);
    assert.match(text, /TEXT READ FROM IMAGE ON YOUR DEVICE/);

    const reportPromise = context.waitForEvent("page", (p) => p.url().includes("/result.html"));
    await page.click('[data-cybersentinel-circle="report"]');
    const report = await reportPromise;
    await report.waitForSelector("#result-content:not([hidden])");
    assert.match(await report.textContent('[data-ui="result-target"]'), /read on your device/);
    assert.match(await report.textContent('[data-ui="replay"]'), /KYC/);
    await report.close();
    await page.close();
  });

  test("a Hindi scam SMS screenshot is read and flagged", async () => {
    const { page, card } = await circleImage("#scam-hi");
    assert.ok(["HIGH", "CRITICAL"].includes(await card.getAttribute("data-risk")), await card.textContent());
    await page.close();
  });

  test("a normal SMS screenshot stays LOW", async () => {
    const { page, card } = await circleImage("#normal");
    assert.equal(await card.getAttribute("data-risk"), "LOW", await card.textContent());
    await page.close();
  });

  test("the OCR engine is packaged locally, nothing is loaded from the internet", async () => {
    const manifest = await worker.evaluate(() => chrome.runtime.getManifest());
    assert.match(manifest.content_security_policy.extension_pages, /^script-src 'self' 'wasm-unsafe-eval'; object-src 'self'$/);
    assert.ok(manifest.permissions.includes("offscreen"));
  });
});
