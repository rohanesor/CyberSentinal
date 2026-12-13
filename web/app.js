"use strict";

const MAX_TEXT_CHARACTERS = 100_000;
const REQUEST_TIMEOUT_MS = 30_000;
const HEALTH_TIMEOUT_MS = 10_000;

const apiMeta = document.querySelector('meta[name="cybersentinel-api-base"]');
const runtimeApiBase = window.CYBERSENTINEL_CONFIG?.apiBaseUrl;
const configuredApiBase = typeof runtimeApiBase === "string"
  ? runtimeApiBase
  : apiMeta?.content || "";
const isLocalPage = ["", "localhost", "127.0.0.1"].includes(window.location.hostname);
const API_BASE_URL = (configuredApiBase || (isLocalPage ? "http://localhost:8000" : ""))
  .trim()
  .replace(/\/$/, "");

const form = document.querySelector("#analysis-form");
const messageInput = document.querySelector("#message-input");
const urlInput = document.querySelector("#url-input");
const characterCount = document.querySelector("#character-count");
const analyzeButton = document.querySelector("#analyze-button");
const analyzeButtonLabel = analyzeButton.querySelector(".button-label");
const clearButton = document.querySelector("#clear-button");
const exampleButton = document.querySelector("#example-button");
const sampleButtons = document.querySelectorAll("[data-sample]");
const formError = document.querySelector("#form-error");
const emptyState = document.querySelector("#empty-state");
const loadingState = document.querySelector("#loading-state");
const serviceError = document.querySelector("#service-error");
const serviceErrorMessage = document.querySelector("#service-error-message");
const resultPanel = document.querySelector("#result-panel");
const resultAnnouncer = document.querySelector("#result-announcer");
const serviceStatus = document.querySelector("#service-status");
const serviceStatusText = document.querySelector("#service-status-text");

let activeRequestController = null;
let requestSequence = 0;
let lastSubmittedText = "";
let lastResult = null;
const UI = window.CyberSentinelUI;

function apiUrl(path) {
  return `${API_BASE_URL}${path}`;
}

function updateCharacterCount() {
  const count = messageInput.value.length;
  characterCount.textContent = `${count.toLocaleString()} / ${MAX_TEXT_CHARACTERS.toLocaleString()}`;
}

function setServiceStatus(state, label) {
  serviceStatus.classList.remove("status-checking", "status-ready", "status-unavailable");
  serviceStatus.classList.add(`status-${state}`);
  serviceStatusText.textContent = label;
}

async function checkServiceHealth() {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), HEALTH_TIMEOUT_MS);
  try {
    const response = await fetch(apiUrl("/health"), {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error("Health check failed");
    }
    const payload = await response.json();
    if (payload?.status !== "ok" || payload?.service !== "cybersentinel") {
      throw new Error("Unexpected health response");
    }
    setServiceStatus("ready", "System Ready");
  } catch {
    setServiceStatus("unavailable", "Service unavailable");
  } finally {
    window.clearTimeout(timeout);
  }
}

function showFormError(message) {
  formError.textContent = message;
  formError.hidden = false;
}

function clearFormError() {
  formError.textContent = "";
  formError.hidden = true;
}

function setLoading(isLoading) {
  form.setAttribute("aria-busy", String(isLoading));
  analyzeButton.disabled = isLoading;
  sampleButtons.forEach((button) => { button.disabled = isLoading; });
  analyzeButton.classList.toggle("is-loading", isLoading);
  analyzeButtonLabel.textContent = isLoading ? "Analyzing…" : "Analyze Threat";
  loadingState.hidden = !isLoading;
  if (isLoading) {
    emptyState.hidden = true;
    serviceError.hidden = true;
    resultPanel.hidden = true;
  }
}

function showServiceError(message) {
  emptyState.hidden = true;
  loadingState.hidden = true;
  resultPanel.hidden = true;
  serviceErrorMessage.textContent = message;
  serviceError.hidden = false;
  resultAnnouncer.textContent = `Analysis failed. ${message}`;
}

function safeString(value, fallback = "Unavailable") {
  return typeof value === "string" && value.trim() ? value : fallback;
}

function safeNumber(value, fallback = 0) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function humanizeIndicatorType(type) {
  const displayNames = {
    credential_harvesting: "Credential harvesting",
    urgency_language: "Urgency language",
    financial_request: "Financial request",
    account_threat: "Account threat",
    authority_impersonation: "Authority impersonation",
    brand_impersonation: "Brand impersonation",
    insecure_url: "Insecure URL",
    ip_address_url: "IP address URL",
    punycode_domain: "Punycode domain",
    excessive_subdomains: "Excessive subdomains",
    suspicious_url_structure: "Suspicious URL structure",
    shortened_url: "Shortened URL",
    suspicious_tld: "Higher-risk domain ending",
    url_obfuscation: "URL obfuscation",
    ml_phishing_probability: "ML phishing signal",
    llm_social_engineering_signal: "Social-engineering signal",
  };
  if (displayNames[type]) {
    return displayNames[type];
  }
  if (UI) {
    return UI.indicatorName(type);
  }
  return safeString(type, "Detection indicator")
    .replaceAll("_", " ")
    .replace(/^./, (character) => character.toUpperCase());
}

function createBadge(text) {
  const badge = document.createElement("span");
  badge.className = "meta-badge";
  badge.textContent = text;
  return badge;
}

function renderIndicators(indicators) {
  const list = document.querySelector("#indicator-list");
  const count = document.querySelector("#indicator-count");
  list.replaceChildren();

  const safeIndicators = Array.isArray(indicators) ? [...indicators] : [];
  safeIndicators.sort((first, second) => safeNumber(second?.score) - safeNumber(first?.score));
  count.textContent = `${safeIndicators.length} ${safeIndicators.length === 1 ? "indicator" : "indicators"}`;

  if (safeIndicators.length === 0) {
    const empty = document.createElement("p");
    empty.className = "no-indicators";
    empty.textContent = "No contributing indicators were returned for this assessment.";
    list.append(empty);
    return;
  }

  const validSeverities = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
  for (const indicator of safeIndicators) {
    const severity = validSeverities.has(indicator?.severity) ? indicator.severity : "LOW";
    const card = document.createElement("article");
    card.className = `indicator-card severity-${severity.toLowerCase()}`;

    const topLine = document.createElement("div");
    topLine.className = "indicator-topline";
    const title = document.createElement("h4");
    title.className = "indicator-title";
    title.textContent = humanizeIndicatorType(indicator?.type);
    const score = document.createElement("span");
    score.className = "indicator-score";
    score.textContent = `+${safeNumber(indicator?.score).toLocaleString()}`;
    topLine.append(title, score);

    const metadata = document.createElement("div");
    metadata.className = "indicator-meta";
    metadata.append(
      createBadge(severity),
      createBadge(safeString(indicator?.source, "UNKNOWN")),
    );

    const explanation = document.createElement("p");
    explanation.className = "indicator-explanation";
    explanation.textContent = safeString(
      indicator?.explanation,
      "No additional explanation was provided.",
    );

    card.append(topLine, metadata, explanation);
    list.append(card);
  }
}

function createStatusItem(label, wasUsed) {
  const item = document.createElement("div");
  item.className = `status-item ${wasUsed ? "is-used" : "is-unused"}`;
  const name = document.createElement("span");
  name.textContent = label;
  const status = document.createElement("span");
  status.textContent = wasUsed ? "USED" : "NOT USED";
  item.append(name, status);
  return item;
}

function renderAnalysisMetadata(analysis) {
  const metadata = analysis && typeof analysis === "object" ? analysis : {};
  const layers = document.querySelector("#layer-list");
  const coverage = document.querySelector("#coverage-list");
  layers.replaceChildren(
    createStatusItem("Heuristics", metadata.heuristics_used === true),
    createStatusItem("Machine learning", metadata.ml_used === true),
    createStatusItem("Semantic LLM", metadata.llm_used === true),
  );
  coverage.replaceChildren(
    createStatusItem("Message text", metadata.text_analyzed === true),
    createStatusItem("URL structure", metadata.url_analyzed === true),
  );
}

function renderResult(result) {
  const validRiskLevels = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
  const riskLevel = validRiskLevels.has(result?.risk_level) ? result.risk_level : "LOW";
  const rawScore = safeNumber(result?.risk_score);
  const boundedScore = Math.min(Math.max(rawScore, 0), 100);
  const displayedScore = Number.isInteger(rawScore) ? rawScore : rawScore.toFixed(1);

  const riskCard = document.querySelector("#risk-card");
  riskCard.classList.remove("risk-low", "risk-medium", "risk-high", "risk-critical");
  riskCard.classList.add(`risk-${riskLevel.toLowerCase()}`);

  document.querySelector("#risk-level").textContent = riskLevel;
  document.querySelector("#risk-score").textContent = String(displayedScore);
  document.querySelector("#verdict").textContent = safeString(result?.verdict, "UNKNOWN");
  document.querySelector("#result-summary").textContent = safeString(
    result?.summary,
    "The service did not provide a summary.",
  );

  const meter = document.querySelector("#risk-meter");
  meter.setAttribute("aria-valuenow", String(boundedScore));
  meter.setAttribute("aria-valuetext", `${riskLevel}, ${displayedScore} out of 100`);
  document.querySelector("#risk-meter-fill").style.width = `${boundedScore}%`;
  const dialFill = document.querySelector("#dial-fill");
  if (dialFill) {
    dialFill.setAttribute("stroke-dasharray", "0 100");
    window.requestAnimationFrame(() => {
      dialFill.setAttribute("stroke-dasharray", `${boundedScore} ${100 - boundedScore}`);
      dialFill.style.opacity = boundedScore > 0 ? "1" : "0";
    });
  }

  const recommendation = document.querySelector("#safety-recommendation");
  recommendation.hidden = !["HIGH", "CRITICAL"].includes(riskLevel);

  lastResult = result;
  if (UI) {
    const plainCopy = UI.plainVerdict(riskLevel);
    document.querySelector('[data-ui="plain-title"]').textContent = plainCopy.title;
    document.querySelector('[data-ui="plain-advice"]').textContent = plainCopy.advice;
    const marks = UI.renderReplay(
      document.querySelector("#replay-text"),
      lastSubmittedText,
      result?.indicators,
      20000,
    );
    document.querySelector("#replay-count").textContent =
      `${marks} risky ${marks === 1 ? "phrase" : "phrases"}`;
    document.querySelector("#replay-panel").hidden = marks === 0;
    document.querySelector('[data-ui="share-status"]').textContent = "";
  }

  renderIndicators(result?.indicators);
  renderAnalysisMetadata(result?.analysis);

  emptyState.hidden = true;
  loadingState.hidden = true;
  serviceError.hidden = true;
  resultPanel.hidden = false;
  resultAnnouncer.textContent = `${riskLevel} risk. Score ${displayedScore} out of 100. Verdict ${safeString(result?.verdict, "UNKNOWN")}.`;

  resultPanel.focus({ preventScroll: true });
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  resultPanel.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
}

async function extractValidationMessage(response) {
  try {
    const payload = await response.json();
    if (typeof payload?.detail === "string") {
      return payload.detail;
    }
    if (Array.isArray(payload?.detail) && typeof payload.detail[0]?.msg === "string") {
      return payload.detail[0].msg;
    }
  } catch {
    // Deliberately fall through to a generic, non-sensitive message.
  }
  return "The submitted content was not accepted by the analysis service.";
}

async function messageForErrorResponse(response) {
  if (response.status === 400 || response.status === 415 || response.status === 422) {
    return extractValidationMessage(response);
  }
  if (response.status === 413) {
    return "Input is too large.";
  }
  if (response.status === 429) {
    return "Too many requests. Please try again shortly.";
  }
  if (response.status >= 500) {
    return "The analysis service encountered an error. Your input was not analyzed.";
  }
  return "The analysis request could not be completed.";
}

function validateAndBuildPayload() {
  clearFormError();
  const rawText = messageInput.value;
  const meaningfulText = rawText.trim();
  const url = urlInput.value.trim();

  if (!meaningfulText && !url) {
    showFormError("Enter a suspicious message, a URL, or both before analyzing.");
    messageInput.focus();
    return null;
  }
  if (rawText.length > MAX_TEXT_CHARACTERS) {
    showFormError("Message text cannot exceed 100,000 characters.");
    messageInput.focus();
    return null;
  }
  if (url) {
    let parsedUrl;
    try {
      parsedUrl = new URL(url);
    } catch {
      showFormError("Enter a complete HTTP or HTTPS URL, including the hostname.");
      urlInput.focus();
      return null;
    }
    if (!["http:", "https:"].includes(parsedUrl.protocol)) {
      showFormError("Only HTTP and HTTPS URLs can be analyzed.");
      urlInput.focus();
      return null;
    }
  }

  const payload = {};
  if (meaningfulText) {
    payload.text = rawText;
  }
  lastSubmittedText = meaningfulText ? rawText : "";
  if (url) {
    payload.url = url;
  }
  return payload;
}

async function submitAnalysis(event) {
  event.preventDefault();
  const payload = validateAndBuildPayload();
  if (!payload) {
    return;
  }

  if (activeRequestController) {
    activeRequestController.abort();
  }
  const controller = new AbortController();
  activeRequestController = controller;
  const sequence = ++requestSequence;
  const timeout = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  setLoading(true);

  try {
    const response = await fetch(apiUrl("/api/v1/analyze"), {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    if (!response.ok) {
      showServiceError(await messageForErrorResponse(response));
      return;
    }
    const result = await response.json();
    if (sequence === requestSequence) {
      renderResult(result);
    }
  } catch (error) {
    if (sequence !== requestSequence) {
      return;
    }
    const timedOut = error instanceof DOMException && error.name === "AbortError";
    showServiceError(
      timedOut
        ? "The analysis request timed out. Please try again."
        : "Unable to reach the analysis service. Check your connection and try again.",
    );
  } finally {
    window.clearTimeout(timeout);
    if (sequence === requestSequence) {
      activeRequestController = null;
      setLoading(false);
    }
  }
}

function clearAnalysis() {
  requestSequence += 1;
  if (activeRequestController) {
    activeRequestController.abort();
    activeRequestController = null;
  }
  form.reset();
  clearFormError();
  setLoading(false);
  serviceError.hidden = true;
  serviceErrorMessage.textContent = "";
  resultPanel.hidden = true;
  emptyState.hidden = false;
  resultAnnouncer.textContent = "Analysis cleared.";
  updateCharacterCount();
  messageInput.focus();
}

const SAMPLES = {
  kyc: {
    text: "URGENT: Your SBI account will be blocked today. Verify your KYC now and enter your password and OTP at the link to avoid suspension.",
    url: "http://sbi-kyc-update.xyz/login",
  },
  delivery: {
    text: "India Post: Your parcel is held due to an incomplete address. Pay Rs 25 redelivery fee within 12 hours or it will be returned.",
    url: "https://indiapost-redelivery.top/pay",
  },
  ceo: {
    text: "Hi, it's your manager. I'm in a meeting and need you to buy 5 Amazon gift cards urgently for a client. Keep this confidential and send me the codes.",
    url: "",
  },
  arrest: {
    text: "This is CBI cyber cell. A parcel in your name contains drugs. An arrest warrant is issued. Join the video call now and do not tell anyone.",
    url: "",
  },
  safe: {
    text: "Hi team, the sprint review moved to Thursday 3 pm. Agenda is in the shared doc. See you there.",
    url: "",
  },
};

function populateExample(key = "kyc") {
  const sample = SAMPLES[key] || SAMPLES.kyc;
  clearFormError();
  messageInput.value = sample.text;
  urlInput.value = sample.url;
  updateCharacterCount();
  messageInput.focus();
  resultAnnouncer.textContent = "Synthetic example loaded. Select Analyze Threat to submit it.";
}

messageInput.addEventListener("input", updateCharacterCount);
form.addEventListener("submit", submitAnalysis);
clearButton.addEventListener("click", clearAnalysis);
sampleButtons.forEach((button) => {
  button.addEventListener("click", () => populateExample(button.dataset.sample));
});

if (UI) {
  UI.wireShare(document, () => lastResult, "logo.svg");
}

updateCharacterCount();
checkServiceHealth();
