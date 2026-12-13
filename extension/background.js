"use strict";

importScripts("config.js", "ui.js");

const MENU_SELECTION = "cybersentinel-scan-selection";
const MENU_LINK = "cybersentinel-scan-link";
const RESULT_TTL_MS = 60_000;
const pendingContextScans = new Map();

class SafeAnalysisError extends Error {}

function apiUrl(path) {
  const base = self.CYBERSENTINEL_CONFIG.apiBaseUrl.trim().replace(/\/$/, "");
  return `${base}${path}`;
}

function isHttpUrl(value) {
  if (typeof value !== "string") {
    return false;
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function safeDisplayUrl(value) {
  if (!isHttpUrl(value)) {
    return "Unsupported page";
  }
  const parsed = new URL(value);
  const path = parsed.pathname === "/" ? "" : parsed.pathname;
  const display = `${parsed.hostname}${path}`;
  return display.length > 72 ? `${display.slice(0, 69)}…` : display;
}

function queryActiveTab() {
  return new Promise((resolve, reject) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (chrome.runtime.lastError) {
        reject(new SafeAnalysisError("Unable to access the active tab."));
        return;
      }
      const tab = tabs[0];
      if (!tab || typeof tab.id !== "number") {
        reject(new SafeAnalysisError("No active browser tab is available."));
        return;
      }
      resolve(tab);
    });
  });
}

async function readSafeResponse(response) {
  if (response.ok) {
    const result = await response.json();
    if (
      !result ||
      typeof result !== "object" ||
      typeof result.risk_level !== "string" ||
      !Number.isFinite(Number(result.risk_score)) ||
      typeof result.verdict !== "string" ||
      typeof result.summary !== "string" ||
      !Array.isArray(result.indicators) ||
      !result.analysis ||
      typeof result.analysis !== "object"
    ) {
      throw new SafeAnalysisError("The analysis service returned an invalid response.");
    }
    return result;
  }

  if ([400, 415, 422].includes(response.status)) {
    throw new SafeAnalysisError("The selected content could not be analyzed.");
  }
  if (response.status === 413) {
    throw new SafeAnalysisError("The selected content is too large to analyze.");
  }
  if (response.status === 429) {
    throw new SafeAnalysisError("Too many requests. Please wait and try again.");
  }
  if (response.status >= 500) {
    throw new SafeAnalysisError("CyberSentinel encountered an analysis service error.");
  }
  throw new SafeAnalysisError("CyberSentinel could not complete the analysis.");
}

async function requestAnalysis(payload) {
  const text = typeof payload?.text === "string" ? payload.text.trim() : "";
  const url = isHttpUrl(payload?.url) ? payload.url : "";
  const requestBody = {};
  if (text) {
    requestBody.text = text.slice(0, 100_000);
  }
  if (url) {
    requestBody.url = url;
  }
  if (!requestBody.text && !requestBody.url) {
    throw new SafeAnalysisError("No meaningful text or HTTP(S) URL was available to analyze.");
  }

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(),
    self.CYBERSENTINEL_CONFIG.requestTimeoutMs,
  );
  try {
    const response = await fetch(apiUrl("/api/v1/analyze"), {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(requestBody),
      signal: controller.signal,
    });
    return await readSafeResponse(response);
  } catch (error) {
    if (error instanceof SafeAnalysisError) {
      throw error;
    }
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new SafeAnalysisError("Analysis timed out. Try again.");
    }
    throw new SafeAnalysisError("CyberSentinel service unavailable.");
  } finally {
    clearTimeout(timeout);
  }
}

async function requestHealth() {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4_000);
  try {
    const response = await fetch(apiUrl("/health"), {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });
    if (!response.ok) {
      return false;
    }
    const body = await response.json();
    return body?.status === "ok" && body?.service === "cybersentinel";
  } catch {
    return false;
  } finally {
    clearTimeout(timeout);
  }
}

function extractVisiblePageText(maxCharacters) {
  const excludedTags = new Set([
    "INPUT",
    "TEXTAREA",
    "SELECT",
    "OPTION",
    "BUTTON",
    "SCRIPT",
    "STYLE",
    "NOSCRIPT",
    "TEMPLATE",
    "SVG",
    "CANVAS",
  ]);
  const root = document.body;
  if (!root) {
    return { text: "", extractedChars: 0, truncated: false };
  }

  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const chunks = [];
  let length = 0;
  let truncated = false;
  let node;

  while ((node = walker.nextNode())) {
    const parent = node.parentElement;
    if (!parent || excludedTags.has(parent.tagName)) {
      continue;
    }
    if (
      parent.closest(
        "input, textarea, select, option, button, script, style, noscript, template, [hidden], [aria-hidden='true']",
      )
    ) {
      continue;
    }
    const style = window.getComputedStyle(parent);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.opacity === "0" ||
      parent.getClientRects().length === 0
    ) {
      continue;
    }
    const normalized = (node.textContent || "").replace(/\s+/g, " ").trim();
    if (!normalized) {
      continue;
    }

    const separatorLength = chunks.length ? 1 : 0;
    const available = maxCharacters - length - separatorLength;
    if (available <= 0) {
      truncated = true;
      break;
    }
    const chunk = normalized.slice(0, available);
    chunks.push(chunk);
    length += chunk.length + separatorLength;
    if (chunk.length < normalized.length) {
      truncated = true;
      break;
    }
  }

  return { text: chunks.join("\n"), extractedChars: length, truncated };
}

async function scanCurrentPage() {
  const tab = await queryActiveTab();
  if (!isHttpUrl(tab.url)) {
    throw new SafeAnalysisError("This browser page cannot be analyzed. Open an HTTP(S) page first.");
  }

  let extraction = { text: "", extractedChars: 0, truncated: false, unavailable: false };
  try {
    const injection = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: extractVisiblePageText,
      args: [self.CYBERSENTINEL_CONFIG.pageTextMaxChars],
    });
    const value = injection?.[0]?.result;
    if (value && typeof value.text === "string") {
      extraction = {
        text: value.text,
        extractedChars: Number(value.extractedChars) || 0,
        truncated: value.truncated === true,
        unavailable: false,
      };
    }
  } catch {
    extraction.unavailable = true;
  }

  const result = await requestAnalysis({ text: extraction.text, url: tab.url });
  return {
    result,
    context: {
      kind: "page",
      target: safeDisplayUrl(tab.url),
      extractedChars: extraction.extractedChars,
      truncated: extraction.truncated,
      extractionUnavailable: extraction.unavailable,
    },
  };
}


const SEVERITY_NAMES = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
const MAX_HIGHLIGHT_SNIPPETS = 20;

function sanitizeSnippets(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .filter((item) => item && typeof item.snippet === "string" && item.snippet.trim())
    .slice(0, MAX_HIGHLIGHT_SNIPPETS)
    .map((item) => ({
      snippet: item.snippet.trim().slice(0, 160),
      severity: SEVERITY_NAMES.has(item.severity) ? item.severity : "MEDIUM",
    }));
}

async function scanPastedText(text) {
  const message = typeof text === "string" ? text.trim() : "";
  if (!message) {
    throw new SafeAnalysisError("Paste a message to check first.");
  }
  const max = self.CYBERSENTINEL_CONFIG.pageTextMaxChars;
  const result = await requestAnalysis({ text: message.slice(0, max) });
  return {
    result,
    context: {
      kind: "message",
      target: "Pasted message",
      extractedChars: Math.min(message.length, max),
      truncated: message.length > max,
      replayText: message.slice(0, max),
    },
  };
}

// Runs inside the page only after the user presses "Highlight on this page".
// Wraps matching visible text in <mark> elements using DOM APIs and adds a
// small dismissible banner. Nothing is read back or sent anywhere.
function highlightSnippetsInPage(snippets) {
  const ATTRIBUTE = "data-cybersentinel-highlight";
  const COLORS = { LOW: "#00e58a", MEDIUM: "#f5c542", HIGH: "#ff8a3d", CRITICAL: "#ff4d6d" };
  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEXTAREA", "INPUT", "SELECT", "OPTION", "MARK"]);
  const MAX_MARKS = 80;

  for (const old of document.querySelectorAll(`[${ATTRIBUTE}]`)) {
    if (old.tagName === "MARK") {
      old.replaceWith(document.createTextNode(old.textContent));
    } else {
      old.remove();
    }
  }
  document.body.normalize();

  const escape = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const patterns = [];
  for (const item of snippets) {
    const words = item.snippet.split(/\s+/).filter(Boolean).map(escape);
    if (words.length) {
      patterns.push({
        regex: new RegExp(`(?<![\\p{L}\\p{N}])${words.join("[\\s.:\\-\u2013\u2014'\u2019]+")}(?![\\p{L}\\p{N}])`, "iu"),
        severity: item.severity,
      });
    }
  }

  let count = 0;
  let first = null;
  for (const { regex, severity } of patterns) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        const parent = node.parentElement;
        if (!parent || SKIP.has(parent.tagName) || parent.closest("[contenteditable='true'], [" + ATTRIBUTE + "]")) {
          return NodeFilter.FILTER_REJECT;
        }
        return regex.test(node.nodeValue) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP;
      },
    });
    const nodes = [];
    while (walker.nextNode() && nodes.length < MAX_MARKS) {
      nodes.push(walker.currentNode);
    }
    for (const node of nodes) {
      if (count >= MAX_MARKS) {
        break;
      }
      const match = regex.exec(node.nodeValue);
      if (!match) {
        continue;
      }
      const target = node.splitText(match.index);
      target.splitText(match[0].length);
      const mark = document.createElement("mark");
      mark.setAttribute(ATTRIBUTE, severity);
      mark.title = "Flagged by CyberSentinel";
      mark.style.cssText = `background:${COLORS[severity]}33;color:inherit;border-bottom:3px solid ${COLORS[severity]};border-radius:3px;padding:0 2px;box-decoration-break:clone;`;
      mark.textContent = target.nodeValue;
      target.replaceWith(mark);
      first = first || mark;
      count += 1;
    }
  }

  const banner = document.createElement("div");
  banner.setAttribute(ATTRIBUTE, "banner");
  banner.setAttribute("role", "status");
  banner.style.cssText = "position:fixed;z-index:2147483647;right:16px;bottom:16px;display:flex;gap:12px;align-items:center;padding:12px 14px;border-radius:12px;background:#07090d;color:#e6edf3;font:600 14px/1.3 system-ui,sans-serif;box-shadow:0 10px 30px rgba(0,0,0,.35);border:1px solid #2d3848;";
  const label = document.createElement("span");
  label.textContent = count
    ? `CyberSentinel highlighted ${count} risky phrase${count === 1 ? "" : "s"}`
    : "CyberSentinel found no matching phrases on this page";
  const clear = document.createElement("button");
  clear.type = "button";
  clear.textContent = "Clear";
  clear.style.cssText = "border:1px solid #2d3848;background:transparent;color:#00e58a;border-radius:8px;padding:6px 10px;font:700 13px system-ui,sans-serif;cursor:pointer;";
  clear.addEventListener("click", () => {
    for (const old of document.querySelectorAll(`[${ATTRIBUTE}]`)) {
      if (old.tagName === "MARK") {
        old.replaceWith(document.createTextNode(old.textContent));
      } else {
        old.remove();
      }
    }
    document.body.normalize();
  });
  banner.append(label, clear);
  document.body.append(banner);
  if (first) {
    first.scrollIntoView({ block: "center", behavior: "smooth" });
  }
  return count;
}

async function highlightActivePage(snippets) {
  const tab = await queryActiveTab();
  if (!isHttpUrl(tab.url)) {
    throw new SafeAnalysisError("Highlights work on normal web pages only.");
  }
  const safeSnippets = sanitizeSnippets(snippets);
  if (!safeSnippets.length) {
    return 0;
  }
  const injection = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: highlightSnippetsInPage,
    args: [safeSnippets],
  });
  return Number(injection?.[0]?.result) || 0;
}

// ---------------------------------------------------------------------------
// Circle to Check (like "Circle to Search"): the user draws around anything on
// the page; we read only the visible text and links inside the drawn area.
// Injected on a user gesture (popup button or keyboard shortcut) via activeTab.
// ---------------------------------------------------------------------------
const MAX_CIRCLE_TEXT = 5_000;

function circleToCheckInPage() {
  const ROOT_ATTRIBUTE = "data-cybersentinel-circle";
  if (document.querySelector(`[${ROOT_ATTRIBUTE}="overlay"]`)) {
    return "already-active";
  }
  for (const old of document.querySelectorAll(`[${ROOT_ATTRIBUTE}]`)) {
    old.remove();
  }

  const SIGNAL = "#00e58a";
  const style = (element, css) => {
    element.style.cssText = css;
    return element;
  };
  const overlay = style(document.createElement("div"),
    "position:fixed;inset:0;z-index:2147483646;cursor:crosshair;background:rgba(7,9,13,.28);touch-action:none;");
  overlay.setAttribute(ROOT_ATTRIBUTE, "overlay");
  const canvas = style(document.createElement("canvas"), "position:absolute;inset:0;width:100%;height:100%;");
  const pill = style(document.createElement("div"),
    "position:fixed;left:50%;top:18px;transform:translateX(-50%);padding:10px 16px;border-radius:999px;background:#07090d;color:#e6edf3;font:600 14px/1.2 system-ui,sans-serif;border:1px solid #2d3848;box-shadow:0 8px 24px rgba(0,0,0,.35);pointer-events:none;");
  pill.textContent = "Circle anything suspicious · Esc to cancel";
  overlay.append(canvas, pill);
  document.documentElement.append(overlay);

  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.round(window.innerWidth * ratio);
  canvas.height = Math.round(window.innerHeight * ratio);
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  ctx.lineWidth = 5;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.strokeStyle = SIGNAL;

  const points = [];
  let drawing = false;

  function cleanup() {
    document.removeEventListener("keydown", onKey, true);
    overlay.remove();
  }
  function onKey(event) {
    if (event.key === "Escape") {
      event.preventDefault();
      cleanup();
    }
  }
  document.addEventListener("keydown", onKey, true);

  overlay.addEventListener("pointerdown", (event) => {
    drawing = true;
    points.length = 0;
    points.push([event.clientX, event.clientY]);
    overlay.setPointerCapture(event.pointerId);
    ctx.clearRect(0, 0, window.innerWidth, window.innerHeight);
    ctx.beginPath();
    ctx.moveTo(event.clientX, event.clientY);
  });
  overlay.addEventListener("pointermove", (event) => {
    if (!drawing) {
      return;
    }
    points.push([event.clientX, event.clientY]);
    ctx.lineTo(event.clientX, event.clientY);
    ctx.stroke();
  });
  overlay.addEventListener("pointerup", () => {
    if (!drawing) {
      return;
    }
    drawing = false;
    const xs = points.map((p) => p[0]);
    const ys = points.map((p) => p[1]);
    const box = {
      left: Math.min(...xs),
      top: Math.min(...ys),
      right: Math.max(...xs),
      bottom: Math.max(...ys),
    };
    if (box.right - box.left < 24 || box.bottom - box.top < 16) {
      pill.textContent = "Draw a bigger circle around the text · Esc to cancel";
      return;
    }
    cleanup();
    finish(box);
  });

  function intersects(rect, box) {
    return rect.width > 0 && rect.height > 0 && rect.right >= box.left && rect.left <= box.right &&
      rect.bottom >= box.top && rect.top <= box.bottom;
  }

  function collect(box) {
    const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEXTAREA", "INPUT", "SELECT", "OPTION"]);
    const parts = [];
    let length = 0;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    while (walker.nextNode() && length < 5000) {
      const node = walker.currentNode;
      const parent = node.parentElement;
      if (!parent || SKIP.has(parent.tagName) || parent.closest(`[${ROOT_ATTRIBUTE}],[contenteditable='true'],[type=password]`)) {
        continue;
      }
      const value = node.nodeValue.replace(/\s+/g, " ").trim();
      if (!value) {
        continue;
      }
      range.selectNodeContents(node);
      if ([...range.getClientRects()].some((rect) => intersects(rect, box))) {
        parts.push(value);
        length += value.length + 1;
      }
    }
    let link = "";
    for (const anchor of document.querySelectorAll("a[href]")) {
      if (/^https?:/i.test(anchor.href) && intersects(anchor.getBoundingClientRect(), box)) {
        link = anchor.href;
        break;
      }
    }
    for (const image of document.images) {
      if (image.alt && intersects(image.getBoundingClientRect(), box) && length < 5000) {
        parts.push(image.alt.trim());
        length += image.alt.length + 1;
      }
    }
    const visual = [...document.querySelectorAll("img, canvas, video, svg, picture")].some((element) =>
      intersects(element.getBoundingClientRect(), box) && !element.closest(`[${ROOT_ATTRIBUTE}]`));
    return { text: parts.join(" ").slice(0, 5000), url: link, hasImage: visual };
  }

  function el(tag, css, text) {
    const element = style(document.createElement(tag), css);
    if (text !== undefined) {
      element.textContent = text;
    }
    return element;
  }

  function finish(box) {
    const frame = el("div",
      `position:fixed;z-index:2147483646;left:${box.left - 6}px;top:${box.top - 6}px;width:${box.right - box.left + 12}px;height:${box.bottom - box.top + 12}px;border:3px dashed ${SIGNAL};border-radius:18px;pointer-events:none;`);
    frame.setAttribute(ROOT_ATTRIBUTE, "frame");
    const cardWidth = 320;
    const spaceRight = window.innerWidth - box.right;
    const left = spaceRight > cardWidth + 24 ? box.right + 16 : Math.max(12, Math.min(box.left, window.innerWidth - cardWidth - 12));
    const top = spaceRight > cardWidth + 24 ? Math.max(12, box.top) : Math.min(box.bottom + 16, window.innerHeight - 260);
    const card = el("div",
      `position:fixed;z-index:2147483647;left:${left}px;top:${top}px;width:${cardWidth}px;box-sizing:border-box;padding:14px;border-radius:16px;background:#07090d;color:#e6edf3;font:14px/1.45 system-ui,sans-serif;border:1px solid #2d3848;box-shadow:0 14px 40px rgba(0,0,0,.45);`);
    card.setAttribute(ROOT_ATTRIBUTE, "card");
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-label", "CyberSentinel result");
    const brand = el("div", "font:700 12px/1 ui-monospace,monospace;color:#00e58a;letter-spacing:.06em;margin-bottom:8px;", "CYBERSENTINEL · CIRCLE TO CHECK");
    const body = el("div", "", "Checking what you circled…");
    card.append(brand, body);
    document.documentElement.append(frame, card);

    function close() {
      frame.remove();
      card.remove();
      document.removeEventListener("keydown", escClose, true);
    }
    function escClose(event) {
      if (event.key === "Escape") {
        close();
      }
    }
    document.addEventListener("keydown", escClose, true);

    const captured = collect(box);
    if (!captured.text && !captured.url && !captured.hasImage) {
      body.textContent = "No text or link inside that circle. Try circling the message itself.";
      const dismiss = el("button", "margin-top:10px;border:1px solid #2d3848;background:transparent;color:#e6edf3;border-radius:9px;padding:7px 12px;font:700 13px system-ui;cursor:pointer;", "Close");
      dismiss.addEventListener("click", close);
      card.append(dismiss);
      return;
    }

    if (captured.hasImage) {
      body.textContent = "Reading the image on your device…";
    }
    chrome.runtime.sendMessage({
      type: "CIRCLE_ANALYZE",
      text: captured.text,
      url: captured.url,
      ocr: captured.hasImage,
      box: { left: box.left, top: box.top, width: box.right - box.left, height: box.bottom - box.top },
      viewport: { width: window.innerWidth, height: window.innerHeight },
    }, (response) => {
      body.replaceChildren();
      if (chrome.runtime.lastError || !response?.ok) {
        body.textContent = response?.error || "CyberSentinel couldn't check this right now.";
        return;
      }
      const view = response.view;
      const color = { LOW: "#00e58a", MEDIUM: "#f5c542", HIGH: "#ff8a3d", CRITICAL: "#ff4d6d" }[view.riskLevel] || "#00e58a";
      card.style.borderColor = color;
      card.setAttribute("data-risk", view.riskLevel);
      body.append(
        el("div", `font:800 22px/1.15 system-ui,sans-serif;color:${color};`, view.title),
        el("div", "font:700 12px/1.6 ui-monospace,monospace;color:#8a96a6;", `RISK ${view.score}/100 · ${view.riskLevel}`),
        el("div", "margin:6px 0 8px;color:#c3ccd7;font-size:13px;", view.advice),
      );
      if (view.reasons.length) {
        const list = el("ul", "margin:0 0 10px;padding-left:18px;font-size:13px;");
        for (const reason of view.reasons) {
          list.append(el("li", "", reason));
        }
        body.append(list);
      }
      if (view.ocrUsed) {
        body.append(el("div", "margin:-4px 0 8px;font:600 11px/1.4 ui-monospace,monospace;color:#8a96a6;", "TEXT READ FROM IMAGE ON YOUR DEVICE"));
      }
      const row = el("div", "display:flex;gap:8px;flex-wrap:wrap;");
      const button = (label, primary) => el("button",
        `border:${primary ? "0" : "1px solid #2d3848"};background:${primary ? "#00e58a" : "transparent"};color:${primary ? "#02170e" : "#e6edf3"};border-radius:9px;padding:8px 12px;font:700 13px system-ui,sans-serif;cursor:pointer;`, label);
      if (view.snippets.length) {
        const highlight = button("Highlight risky words", true);
        highlight.setAttribute(ROOT_ATTRIBUTE, "highlight");
        highlight.addEventListener("click", () => {
          chrome.runtime.sendMessage({ type: "HIGHLIGHT_PAGE", snippets: view.snippets }, (reply) => {
            highlight.textContent = reply?.ok ? `Highlighted ${reply.count}` : "Couldn't highlight";
          });
        });
        row.append(highlight);
      }
      const report = button("Full report", false);
      report.setAttribute(ROOT_ATTRIBUTE, "report");
      report.addEventListener("click", () => chrome.runtime.sendMessage({ type: "OPEN_REPORT", scanId: response.scanId }));
      const closeButton = button("Close", false);
      closeButton.addEventListener("click", close);
      row.append(report, closeButton);
      body.append(row);
    });
  }
  return "started";
}

async function startCircleToCheck() {
  const tab = await queryActiveTab();
  if (!isHttpUrl(tab.url)) {
    throw new SafeAnalysisError("Circle to Check works on normal web pages only.");
  }
  const injection = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: circleToCheckInPage,
  });
  return injection?.[0]?.result || "started";
}

function circleView(result) {
  const ui = self.CyberSentinelUI;
  const levels = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
  const riskLevel = levels.has(result?.risk_level) ? result.risk_level : "LOW";
  const verdict = ui.plainVerdict(riskLevel);
  const reasons = (Array.isArray(result?.indicators) ? [...result.indicators] : [])
    .sort((a, b) => Number(b?.score || 0) - Number(a?.score || 0))
    .slice(0, 3)
    .map((indicator) => ui.indicatorName(indicator?.type));
  return {
    riskLevel,
    score: Math.round(Number(result?.risk_score) || 0),
    title: verdict.title,
    advice: verdict.advice,
    reasons,
    snippets: ui.highlightPayload(result?.indicators),
  };
}

let creatingOffscreen = null;

async function ensureOffscreenDocument() {
  const url = chrome.runtime.getURL("offscreen.html");
  if (chrome.runtime.getContexts) {
    const contexts = await chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"], documentUrls: [url] });
    if (contexts.length) {
      return;
    }
  }
  if (!creatingOffscreen) {
    creatingOffscreen = chrome.offscreen
      .createDocument({
        url: "offscreen.html",
        reasons: ["WORKERS"],
        justification: "Run on-device OCR (Tesseract.js) for images the user circled.",
      })
      .catch((error) => {
        if (!String(error?.message || "").includes("single offscreen")) {
          throw error;
        }
      })
      .finally(() => {
        creatingOffscreen = null;
      });
  }
  await creatingOffscreen;
}

function clampBox(box, viewport) {
  const number = (value) => (Number.isFinite(Number(value)) ? Number(value) : 0);
  const width = Math.max(1, number(viewport?.width));
  const height = Math.max(1, number(viewport?.height));
  const left = Math.min(Math.max(0, number(box?.left)), width - 1);
  const top = Math.min(Math.max(0, number(box?.top)), height - 1);
  return {
    left,
    top,
    width: Math.max(1, Math.min(number(box?.width), width - left)),
    height: Math.max(1, Math.min(number(box?.height), height - top)),
    viewportWidth: width,
    viewportHeight: height,
  };
}

/** Screenshot the visible tab, crop to the circle, upscale small crops for OCR. */
async function captureCircleImage(sender, box, viewport) {
  const shot = await chrome.tabs.captureVisibleTab(sender.tab.windowId, { format: "png" });
  // Decode the data URL locally (no network request).
  const base64 = shot.slice(shot.indexOf(",") + 1);
  const raw = atob(base64);
  const pngBytes = new Uint8Array(raw.length);
  for (let index = 0; index < raw.length; index += 1) {
    pngBytes[index] = raw.charCodeAt(index);
  }
  const bitmap = await createImageBitmap(new Blob([pngBytes], { type: "image/png" }));
  const area = clampBox(box, viewport);
  const scaleX = bitmap.width / area.viewportWidth;
  const scaleY = bitmap.height / area.viewportHeight;
  const sx = Math.round(area.left * scaleX);
  const sy = Math.round(area.top * scaleY);
  const sw = Math.max(1, Math.round(area.width * scaleX));
  const sh = Math.max(1, Math.round(area.height * scaleY));
  const upscale = Math.min(3, Math.max(1, 1200 / Math.max(sw, sh)));
  const canvas = new OffscreenCanvas(Math.round(sw * upscale), Math.round(sh * upscale));
  const ctx = canvas.getContext("2d");
  ctx.imageSmoothingQuality = "high";
  ctx.drawImage(bitmap, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);
  const blob = await canvas.convertToBlob({ type: "image/png" });
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let binary = "";
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  }
  return `data:image/png;base64,${btoa(binary)}`;
}

async function ocrCircle(sender, box, viewport) {
  const image = await captureCircleImage(sender, box, viewport);
  await ensureOffscreenDocument();
  const response = await chrome.runtime.sendMessage({ target: "offscreen", type: "OCR", image });
  if (!response?.ok) {
    throw new SafeAnalysisError(response?.error || "Couldn't read text from the image.");
  }
  return response.text || "";
}

async function analyzeCircle(message, sender) {
  if (!sender?.tab || !isHttpUrl(sender.tab.url)) {
    throw new SafeAnalysisError("Circle to Check runs only inside a web page.");
  }
  let text = typeof message.text === "string" ? message.text.trim().slice(0, MAX_CIRCLE_TEXT) : "";
  const url = isHttpUrl(message.url) ? message.url : "";
  let ocrUsed = false;
  if (message.ocr === true) {
    const recognised = await ocrCircle(sender, message.box, message.viewport);
    if (recognised) {
      ocrUsed = true;
      text = `${text}\n${recognised}`.trim().slice(0, MAX_CIRCLE_TEXT);
    }
  }
  if (!text && !url) {
    throw new SafeAnalysisError("No readable text in that circle. Try circling the message itself.");
  }
  const payload = {};
  if (text) {
    payload.text = text;
  }
  if (url) {
    payload.url = url;
  }
  const result = await requestAnalysis(payload);
  const context = {
    kind: "circle",
    target: url ? safeDisplayUrl(url) : ocrUsed ? "Circled image (read on your device)" : "Circled on the page",
    extractedChars: text.length,
    truncated: false,
    replayText: text,
  };
  const scanId = createScanId();
  pendingContextScans.set(scanId, Promise.resolve({ ok: true, result, context }));
  setTimeout(() => pendingContextScans.delete(scanId), RESULT_TTL_MS);
  return { ok: true, scanId, view: { ...circleView(result), ocrUsed } };
}

function openReport(scanId) {
  if (typeof scanId !== "string" || !pendingContextScans.has(scanId)) {
    throw new SafeAnalysisError("This result has expired. Circle it again.");
  }
  chrome.tabs.create({ url: chrome.runtime.getURL(`result.html?scan=${encodeURIComponent(scanId)}`) });
  return { ok: true };
}

chrome.commands?.onCommand.addListener((command) => {
  if (command === "circle-to-check") {
    startCircleToCheck().catch(() => {});
  }
});

function initializeContextMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_SELECTION,
      title: "Scan selection with CyberSentinel",
      contexts: ["selection"],
    });
    chrome.contextMenus.create({
      id: MENU_LINK,
      title: "Scan link with CyberSentinel",
      contexts: ["link"],
    });
  });
}

chrome.runtime.onInstalled.addListener(initializeContextMenus);
chrome.runtime.onStartup.addListener(initializeContextMenus);

function createScanId() {
  return typeof crypto.randomUUID === "function"
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function startContextScan(payload, context) {
  const scanId = createScanId();
  const promise = requestAnalysis(payload)
    .then((result) => ({ ok: true, result, context }))
    .catch((error) => ({
      ok: false,
      error: error instanceof SafeAnalysisError
        ? error.message
        : "CyberSentinel could not complete the analysis.",
    }));
  pendingContextScans.set(scanId, promise);
  setTimeout(() => pendingContextScans.delete(scanId), RESULT_TTL_MS);
  chrome.tabs.create({ url: chrome.runtime.getURL(`result.html?scan=${encodeURIComponent(scanId)}`) });
}

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === MENU_SELECTION) {
    const selection = typeof info.selectionText === "string" ? info.selectionText.trim() : "";
    if (!selection) {
      return;
    }
    const max = self.CYBERSENTINEL_CONFIG.pageTextMaxChars;
    startContextScan(
      { text: selection.slice(0, max) },
      {
        kind: "selection",
        target: "Selected page text",
        extractedChars: Math.min(selection.length, max),
        truncated: selection.length > max,
        // Kept in memory only so the result view can replay highlights; never stored.
        replayText: selection.slice(0, max),
      },
    );
    return;
  }

  if (info.menuItemId === MENU_LINK && isHttpUrl(info.linkUrl)) {
    startContextScan(
      { url: info.linkUrl },
      { kind: "link", target: safeDisplayUrl(info.linkUrl), extractedChars: 0, truncated: false },
    );
  }
});

async function handleMessage(message, sender) {
  if (!message || typeof message !== "object" || typeof message.type !== "string") {
    throw new SafeAnalysisError("Invalid extension message.");
  }

  switch (message.type) {
    case "HEALTH_CHECK":
      return { ok: await requestHealth() };
    case "GET_CURRENT_TAB": {
      const tab = await queryActiveTab();
      return {
        ok: true,
        supported: isHttpUrl(tab.url),
        target: safeDisplayUrl(tab.url),
      };
    }
    case "SCAN_PAGE":
      return { ok: true, ...(await scanCurrentPage()) };
    case "SCAN_TEXT":
      return { ok: true, ...(await scanPastedText(message.text)) };
    case "CIRCLE_START":
      return { ok: true, state: await startCircleToCheck() };
    case "CIRCLE_ANALYZE":
      return analyzeCircle(message, sender);
    case "OPEN_REPORT":
      return openReport(message.scanId);
    case "HIGHLIGHT_PAGE":
      return { ok: true, count: await highlightActivePage(message.snippets) };
    case "GET_CONTEXT_RESULT": {
      if (typeof message.scanId !== "string" || !pendingContextScans.has(message.scanId)) {
        throw new SafeAnalysisError(
          "This temporary result is no longer available. Run the scan again.",
        );
      }
      const pending = pendingContextScans.get(message.scanId);
      const response = await pending;
      pendingContextScans.delete(message.scanId);
      return response;
    }
    default:
      throw new SafeAnalysisError("Unsupported extension message type.");
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: "Untrusted message source." });
    return false;
  }
  handleMessage(message, sender)
    .then(sendResponse)
    .catch((error) => sendResponse({
      ok: false,
      error: error instanceof SafeAnalysisError
        ? error.message
        : "CyberSentinel could not complete the request.",
    }));
  return true;
});
