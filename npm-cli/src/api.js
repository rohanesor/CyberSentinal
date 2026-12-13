const PRODUCTION_API_URL = "https://kldiu1rxb5.execute-api.us-east-1.amazonaws.com";
const DEFAULT_TIMEOUT_SECONDS = 30;
const MAX_RESPONSE_BYTES = 2_000_000;

export class CliError extends Error {}

export function resolveApiUrl(explicitUrl) {
  const value = (explicitUrl !== undefined ? explicitUrl : (process.env.CYBERSENTINEL_API_URL || PRODUCTION_API_URL))
    .trim()
    .replace(/\/$/, "");
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new CliError("API URL must be a complete HTTP(S) URL.");
  }
  if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
    throw new CliError("API URL must be a complete HTTP(S) URL.");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new CliError("API URL contains unsupported components.");
  }
  return value;
}

export function resolveTimeout(explicitTimeout) {
  const raw = explicitTimeout ?? process.env.CYBERSENTINEL_API_TIMEOUT ?? DEFAULT_TIMEOUT_SECONDS;
  const timeout = Number(raw);
  if (!Number.isFinite(timeout) || timeout <= 0 || timeout > 300) {
    throw new CliError("Timeout must be a positive number no greater than 300 seconds.");
  }
  return timeout;
}

function validationDetail(body) {
  try {
    const payload = JSON.parse(body);
    if (typeof payload?.detail === "string" && payload.detail.trim()) return payload.detail.trim();
    if (Array.isArray(payload?.detail) && typeof payload.detail[0]?.msg === "string") {
      return payload.detail[0].msg.trim();
    }
  } catch {
    // Use a generic message for malformed provider responses.
  }
  return null;
}

export function validateResponse(payload) {
  const riskLevels = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
  const verdicts = new Set(["SAFE", "SUSPICIOUS", "PHISHING", "UNKNOWN"]);
  const severities = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
  const sources = new Set(["HEURISTIC", "ML", "LLM"]);
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new CliError("Invalid response received from CyberSentinel API.");
  }
  if (!riskLevels.has(payload.risk_level) || !verdicts.has(payload.verdict)) {
    throw new CliError("Invalid response received from CyberSentinel API.");
  }
  if (typeof payload.risk_score !== "number" || !Number.isFinite(payload.risk_score) || payload.risk_score < 0 || payload.risk_score > 100) {
    throw new CliError("Invalid response received from CyberSentinel API.");
  }
  if (typeof payload.confidence !== "number" || !Number.isFinite(payload.confidence) || payload.confidence < 0 || payload.confidence > 1) {
    throw new CliError("Invalid response received from CyberSentinel API.");
  }
  if (typeof payload.summary !== "string" || !payload.summary.trim() || !Array.isArray(payload.indicators)) {
    throw new CliError("Invalid response received from CyberSentinel API.");
  }
  for (const indicator of payload.indicators) {
    if (!indicator || typeof indicator !== "object" || typeof indicator.type !== "string" || !indicator.type.trim() || !severities.has(indicator.severity) || !sources.has(indicator.source) || typeof indicator.score !== "number" || !Number.isFinite(indicator.score) || indicator.score < 0 || typeof indicator.explanation !== "string" || !indicator.explanation.trim()) {
      throw new CliError("Invalid response received from CyberSentinel API.");
    }
  }
  const fields = ["text_analyzed", "url_analyzed", "heuristics_used", "ml_used", "llm_used"];
  if (!fields.every((field) => typeof payload.analysis?.[field] === "boolean")) {
    throw new CliError("Invalid response received from CyberSentinel API.");
  }
  return payload;
}

export async function analyze({ text, url, apiUrl, timeoutSeconds, fetchImpl = globalThis.fetch }) {
  const body = {};
  if (typeof text === "string" && text.trim()) body.text = text;
  if (typeof url === "string" && url.trim()) body.url = url;
  if (!Object.keys(body).length) throw new CliError("At least one meaningful input is required.");
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), resolveTimeout(timeoutSeconds) * 1000);
  try {
    const response = await fetchImpl(`${resolveApiUrl(apiUrl)}/api/v1/analyze`, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: controller.signal,
      redirect: "error",
    });
    const raw = await response.text();
    if (!response.ok) {
      if (response.status === 413) throw new CliError("Input is too large.");
      if (response.status === 429) throw new CliError("CyberSentinel API rate limit reached.");
      if (response.status >= 500) throw new CliError("CyberSentinel API returned an internal error.");
      if (response.status >= 400) throw new CliError(validationDetail(raw) || "The submitted content could not be analyzed.");
      throw new CliError("CyberSentinel API rejected the request.");
    }
    if (new TextEncoder().encode(raw).byteLength > MAX_RESPONSE_BYTES) throw new CliError("Invalid response received from CyberSentinel API.");
    try {
      return validateResponse(JSON.parse(raw));
    } catch (error) {
      if (error instanceof CliError) throw error;
      throw new CliError("Invalid response received from CyberSentinel API.");
    }
  } catch (error) {
    if (error instanceof CliError) throw error;
    if (error?.name === "AbortError") throw new CliError("CyberSentinel API request timed out.");
    throw new CliError("Unable to reach CyberSentinel API.");
  } finally {
    clearTimeout(timeout);
  }
}
