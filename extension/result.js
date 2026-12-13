"use strict";

const loading = document.querySelector("#result-loading");
const errorView = document.querySelector("#result-error");
const errorMessage = document.querySelector("#result-error-message");
const content = document.querySelector("#result-content");
const closeButton = document.querySelector("#close-result-button");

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

function showError(message) {
  loading.hidden = true;
  content.hidden = true;
  errorMessage.textContent = typeof message === "string" && message
    ? message
    : "This temporary analysis could not be completed. Run the scan again.";
  errorView.hidden = false;
}

async function loadTemporaryResult() {
  const scanId = new URLSearchParams(window.location.search).get("scan");
  if (!scanId || scanId.length > 100 || !/^[a-zA-Z0-9-]+$/.test(scanId)) {
    showError("This result link is invalid. Run the scan again.");
    return;
  }

  try {
    const response = await sendMessage({ type: "GET_CONTEXT_RESULT", scanId });
    if (!response?.ok || !response.result) {
      showError(response?.error);
      return;
    }
    lastResult = response.result;
    self.CyberSentinelUI.renderResult(response.result, response.context, document);
    loading.hidden = true;
    errorView.hidden = true;
    content.hidden = false;
    content.focus({ preventScroll: true });
  } catch {
    showError("CyberSentinel service unavailable. Run the scan again when it is reachable.");
  }
}

let lastResult = null;
self.CyberSentinelUI.wireShare(document, () => lastResult, "icons/icon-128.png");
closeButton.addEventListener("click", () => window.close());
loadTemporaryResult();
