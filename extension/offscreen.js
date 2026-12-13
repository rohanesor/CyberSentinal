"use strict";

// On-device OCR for Circle to Check. Runs Tesseract.js (Apache-2.0) from files
// packaged inside the extension: the image never leaves this computer, only
// the recognised text is sent to the CyberSentinel API by the service worker.
const OCR_LANGUAGES = "eng+hin+tam";
const MAX_OCR_CHARS = 5_000;
let workerPromise = null;

function getWorker() {
  if (!workerPromise) {
    workerPromise = self.Tesseract.createWorker(OCR_LANGUAGES, 1, {
      workerPath: chrome.runtime.getURL("vendor/tesseract/worker.min.js"),
      // One packaged build (SIMD + LSTM); every current Chromium supports WebAssembly SIMD.
      corePath: chrome.runtime.getURL("vendor/tesseract/core/tesseract-core-simd-lstm.wasm.js"),
      langPath: chrome.runtime.getURL("vendor/tesseract/lang"),
      workerBlobURL: false,
      cacheMethod: "none",
      gzip: true,
    }).catch((error) => {
      workerPromise = null;
      throw error;
    });
  }
  return workerPromise;
}

async function recognise(image) {
  if (typeof image !== "string" || !image.startsWith("data:image/png;base64,")) {
    throw new Error("Unsupported image.");
  }
  const worker = await getWorker();
  const { data } = await worker.recognize(image);
  const text = typeof data?.text === "string" ? data.text : "";
  return {
    text: text.replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim().slice(0, MAX_OCR_CHARS),
    confidence: Number(data?.confidence) || 0,
  };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || message?.target !== "offscreen" || message.type !== "OCR") {
    return false;
  }
  recognise(message.image)
    .then((result) => sendResponse({ ok: true, ...result }))
    .catch((error) => sendResponse({ ok: false, error: "Couldn't read text from the image.", detail: String(error?.message || error).slice(0, 300) }));
  return true;
});
