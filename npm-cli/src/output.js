export const EXIT_CODES = Object.freeze({ SAFE: 0, SUSPICIOUS: 1, PHISHING: 2, ERROR: 3 });

export function sanitizeTerminal(value) {
  let output = "";
  for (const character of String(value)) {
    const code = character.codePointAt(0);
    const control = (code >= 0 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f) || (code >= 0x200b && code <= 0x200f) || (code >= 0x202a && code <= 0x202e) || (code >= 0x2060 && code <= 0x2064) || code === 0x2066 || code === 0x2067 || code === 0x2069 || code === 0xfeff;
    output += control ? `\\u${code.toString(16).padStart(4, "0")}` : character;
  }
  return output;
}

function indicatorName(type) {
  return sanitizeTerminal(type).replaceAll("_", " ").replace(/^./, (character) => character.toUpperCase());
}

function displayNumber(value) {
  return Number.isInteger(value) ? String(value) : Number(value).toFixed(1);
}

export function renderJson(result, stream = process.stdout) {
  stream.write(`${JSON.stringify(result, null, 2)}\n`);
}

export function renderHuman(result, stream = process.stdout) {
  const lines = [
    "CyberSentinel",
    "=".repeat(32),
    "",
    `Risk       ${sanitizeTerminal(result.risk_level)}`,
    `Score      ${displayNumber(result.risk_score)} / 100`,
    `Verdict    ${sanitizeTerminal(result.verdict)}`,
    "",
    "Summary",
    "-".repeat(32),
    sanitizeTerminal(result.summary),
    "",
    "Indicators",
    "-".repeat(32),
  ];
  if (!result.indicators.length) lines.push("No contributing indicators returned.");
  for (const indicator of [...result.indicators].sort((a, b) => b.score - a.score)) {
    lines.push(`[${sanitizeTerminal(indicator.severity)}] ${indicatorName(indicator.type)}  +${displayNumber(indicator.score)}  ${sanitizeTerminal(indicator.source)}`);
    lines.push(`  ${sanitizeTerminal(indicator.explanation)}`, "");
  }
  lines.push("Detection Layers", "-".repeat(32));
  for (const [label, field] of [["Heuristics", "heuristics_used"], ["ML", "ml_used"], ["LLM", "llm_used"]]) lines.push(`${result.analysis[field] ? "[x]" : "[ ]"} ${label}`);
  lines.push("", "Analyzed", "-".repeat(32));
  for (const [label, field] of [["Text", "text_analyzed"], ["URL", "url_analyzed"]]) lines.push(`${result.analysis[field] ? "[x]" : "[ ]"} ${label}`);
  stream.write(`${lines.join("\n").trimEnd()}\n`);
}

export function exitCodeFor(result) {
  if (result.verdict === "SAFE") return EXIT_CODES.SAFE;
  if (result.verdict === "SUSPICIOUS" || result.verdict === "UNKNOWN") return EXIT_CODES.SUSPICIOUS;
  if (result.verdict === "PHISHING") return EXIT_CODES.PHISHING;
  return EXIT_CODES.ERROR;
}
