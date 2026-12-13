"use strict";

const scanView = document.querySelector("#scan-view");
const loadingView = document.querySelector("#loading-view");
const errorView = document.querySelector("#error-view");
const resultView = document.querySelector("#result-view");
const scanButton = document.querySelector("#scan-page-button");
const scanAgainButton = document.querySelector("#scan-again-button");
const tryAgainButton = document.querySelector("#try-again-button");
const currentTarget = document.querySelector("#current-target");
const errorMessage = document.querySelector("#error-message");
const serviceStatus = document.querySelector("#service-status");
const serviceStatusText = document.querySelector("#service-status-text");
let scanInProgress = false;
let pageSupported = false;

function sendMessage(message) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(message, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error("Extension service worker unavailable."));
        return;
      }
      resolve(response);
    });
  });
}

function setServiceStatus(ready) {
  serviceStatus.classList.remove("status-checking", "status-ready", "status-unavailable");
  serviceStatus.classList.add(ready ? "status-ready" : "status-unavailable");
  serviceStatusText.textContent = ready ? "READY" : "OFFLINE";
}

function showView(view) {
  scanView.hidden = view !== "scan";
  loadingView.hidden = view !== "loading";
  errorView.hidden = view !== "error";
  resultView.hidden = view !== "result";
}

function showError(message) {
  errorMessage.textContent = typeof message === "string" && message
    ? message
    : "CyberSentinel could not complete this analysis.";
  showView("error");
}

async function initializePopup() {
  const [health, tab] = await Promise.allSettled([
    sendMessage({ type: "HEALTH_CHECK" }),
    sendMessage({ type: "GET_CURRENT_TAB" }),
  ]);

  setServiceStatus(health.status === "fulfilled" && health.value?.ok === true);
  if (tab.status === "fulfilled" && tab.value?.ok === true) {
    pageSupported = tab.value.supported === true;
    currentTarget.textContent = tab.value.target || "Unsupported page";
    currentTarget.title = currentTarget.textContent;
    scanButton.disabled = !pageSupported;
    circleButton.disabled = !pageSupported;
    if (!pageSupported) {
      currentTarget.textContent = "Open an HTTP(S) page to scan it.";
    }
  } else {
    currentTarget.textContent = "Unable to read the active tab.";
    scanButton.disabled = true;
  }
}

async function scanPage() {
  if (scanInProgress || !pageSupported) {
    return;
  }
  scanInProgress = true;
  scanButton.disabled = true;
  showView("loading");

  try {
    const response = await sendMessage({ type: "SCAN_PAGE" });
    if (!response?.ok || !response.result) {
      showError(response?.error);
      return;
    }
    showResult(response);
  } catch {
    showError("CyberSentinel service unavailable.");
  } finally {
    scanInProgress = false;
    scanButton.disabled = !pageSupported;
  }
}

function resetScan() {
  if (scanInProgress) {
    return;
  }
  highlightButton.textContent = "Highlight on this page";
  showView("scan");
  scanButton.focus();
}

const modePageButton = document.querySelector("#mode-page");
const modeMessageButton = document.querySelector("#mode-message");
const pagePanel = document.querySelector("#page-panel");
const messagePanel = document.querySelector("#message-panel");
const messageInput = document.querySelector("#message-input");
const scanMessageButton = document.querySelector("#scan-message-button");
const highlightButton = document.querySelector("#highlight-button");
const circleButton = document.querySelector("#circle-button");
let lastResult = null;
let lastContext = null;
let currentMode = "page";

function setMode(mode) {
  const isMessage = mode === "message";
  currentMode = isMessage ? "message" : "page";
  pagePanel.hidden = isMessage;
  messagePanel.hidden = !isMessage;
  modePageButton.classList.toggle("is-active", !isMessage);
  modeMessageButton.classList.toggle("is-active", isMessage);
  modePageButton.setAttribute("aria-selected", String(!isMessage));
  modeMessageButton.setAttribute("aria-selected", String(isMessage));
  (isMessage ? messageInput : scanButton).focus();
}

function showResult(response) {
  lastResult = response.result;
  lastContext = response.context || {};
  self.CyberSentinelUI.renderResult(response.result, lastContext, document);
  // On-page highlighting only makes sense for a page scan with risky phrases.
  const payload = self.CyberSentinelUI.highlightPayload(response.result?.indicators);
  highlightButton.hidden = !(lastContext.kind === "page" && payload.length > 0);
  showView("result");
}

async function scanMessage() {
  if (scanInProgress) {
    return;
  }
  const text = messageInput.value.trim();
  if (!text) {
    messageInput.focus();
    return;
  }
  scanInProgress = true;
  scanMessageButton.disabled = true;
  showView("loading");
  try {
    const response = await sendMessage({ type: "SCAN_TEXT", text });
    if (!response?.ok || !response.result) {
      showError(response?.error);
      return;
    }
    showResult(response);
  } catch {
    showError("CyberSentinel service unavailable.");
  } finally {
    scanInProgress = false;
    scanMessageButton.disabled = false;
  }
}

async function highlightOnPage() {
  if (!lastResult) {
    return;
  }
  highlightButton.disabled = true;
  const status = document.querySelector('[data-ui="share-status"]');
  try {
    const response = await sendMessage({
      type: "HIGHLIGHT_PAGE",
      snippets: self.CyberSentinelUI.highlightPayload(lastResult.indicators),
    });
    highlightButton.textContent = response?.ok
      ? `Highlighted ${response.count} on the page`
      : "Couldn't highlight this page";
  } catch {
    highlightButton.textContent = "Couldn't highlight this page";
  } finally {
    highlightButton.disabled = false;
    if (status) {
      status.textContent = "";
    }
  }
}

async function startCircle() {
  if (!pageSupported) {
    return;
  }
  circleButton.disabled = true;
  try {
    const response = await sendMessage({ type: "CIRCLE_START" });
    if (!response?.ok) {
      showError(response?.error);
      return;
    }
    // The popup closes so the page is free to draw on.
    window.close();
  } catch {
    showError("Couldn't start Circle to Check on this page.");
  } finally {
    circleButton.disabled = !pageSupported;
  }
}

circleButton.addEventListener("click", startCircle);
modePageButton.addEventListener("click", () => setMode("page"));
modeMessageButton.addEventListener("click", () => setMode("message"));
scanMessageButton.addEventListener("click", scanMessage);
messageInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
    scanMessage();
  }
});
highlightButton.addEventListener("click", highlightOnPage);
self.CyberSentinelUI.wireShare(document, () => lastResult, "icons/icon-128.png");
scanButton.addEventListener("click", scanPage);
scanAgainButton.addEventListener("click", resetScan);
tryAgainButton.addEventListener("click", () => (currentMode === "message" ? scanMessage() : scanPage()));
initializePopup();
