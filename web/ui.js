"use strict";

(() => {
  const RISK_LEVELS = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
  const SEVERITIES = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);

  function text(value, fallback = "Unavailable") {
    return typeof value === "string" && value.trim() ? value : fallback;
  }

  function number(value, fallback = 0) {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : fallback;
  }

  function indicatorName(type) {
    const labels = {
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
      llm_social_engineering_signal: "Semantic social-engineering signal",
      digital_arrest_threat: "Fake police / \"digital arrest\" threat",
      upi_pin_request: "UPI PIN or QR to 'receive' money",
      gift_card_request: "Gift-card request",
      advance_fee_request: "Upfront fee request",
      kyc_update_scam: "Fake KYC / PAN / Aadhaar update",
      job_task_scam: "Easy-money job or task",
      prize_lottery_scam: "Prize or lottery you never entered",
      utility_disconnection_threat: "Power / utility cut-off threat",
      secrecy_pressure: "Asks you to keep it secret",
    };
    if (labels[type]) {
      return labels[type];
    }
    return text(type, "Detection indicator")
      .replaceAll("_", " ")
      .replace(/^./, (character) => character.toUpperCase());
  }


  const SEVERITY_RANK = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
  const PLAIN_VERDICT = {
    CRITICAL: { title: "Likely scam", advice: "Don't reply, pay, tap links or share any code." },
    HIGH: { title: "Likely scam", advice: "Don't reply, pay, tap links or share any code." },
    MEDIUM: { title: "Be careful", advice: "Something looks off. Check with the sender another way." },
    LOW: { title: "No scam signs found", advice: "Still never share OTPs, PINs or passwords." },
  };

  function escapeRegExp(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  /** Build a tolerant matcher: words in order, any spacing or . : - between them. */
  function snippetPattern(snippet) {
    const words = text(snippet, "").split(/\s+/).filter(Boolean).map(escapeRegExp);
    if (!words.length) {
      return null;
    }
    try {
      // Whole words only: "sbi" must not light up inside "VK-SBIBNK".
      return new RegExp(`(?<![\\p{L}\\p{N}])${words.join("[\\s.:\\-\u2013\u2014'\u2019]+")}(?![\\p{L}\\p{N}])`, "giu");
    } catch {
      return null;
    }
  }

  /** Flatten indicators into {snippet, severity, label} entries, strongest first. */
  function evidenceEntries(indicators) {
    const entries = [];
    for (const indicator of Array.isArray(indicators) ? indicators : []) {
      const severity = SEVERITIES.has(indicator?.severity) ? indicator.severity : "LOW";
      for (const snippet of Array.isArray(indicator?.evidence) ? indicator.evidence : []) {
        if (typeof snippet === "string" && snippet.trim()) {
          entries.push({ snippet: snippet.trim(), severity, label: indicatorName(indicator?.type) });
        }
      }
    }
    entries.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
    return entries;
  }

  /** Find highlight ranges in the original text; overlapping ranges keep the higher severity. */
  function findRanges(source, indicators) {
    const ranges = [];
    for (const entry of evidenceEntries(indicators)) {
      const pattern = snippetPattern(entry.snippet);
      if (!pattern) {
        continue;
      }
      for (const match of source.matchAll(pattern)) {
        if (!match[0]) {
          continue;
        }
        ranges.push({ start: match.index, end: match.index + match[0].length, ...entry });
      }
    }
    ranges.sort((a, b) => a.start - b.start || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
    const merged = [];
    for (const range of ranges) {
      const last = merged[merged.length - 1];
      if (last && range.start < last.end) {
        if (range.end > last.end) {
          last.end = range.end;
        }
        if (SEVERITY_RANK[range.severity] > SEVERITY_RANK[last.severity]) {
          last.severity = range.severity;
          last.label = range.label;
        }
        continue;
      }
      merged.push({ ...range });
    }
    return merged;
  }

  /** Scam Replay: original text with risky phrases marked, built only with DOM text nodes. */
  function renderReplay(container, source, indicators, maxChars = 4000) {
    if (!container) {
      return 0;
    }
    container.replaceChildren();
    const original = typeof source === "string" ? source.slice(0, maxChars) : "";
    if (!original.trim()) {
      return 0;
    }
    const ranges = findRanges(original, indicators);
    let cursor = 0;
    for (const range of ranges) {
      if (range.start > cursor) {
        container.append(document.createTextNode(original.slice(cursor, range.start)));
      }
      const mark = document.createElement("mark");
      mark.className = `replay-mark sev-${range.severity.toLowerCase()}`;
      mark.title = range.label;
      mark.textContent = original.slice(range.start, range.end);
      container.append(mark);
      cursor = range.end;
    }
    if (cursor < original.length) {
      container.append(document.createTextNode(original.slice(cursor)));
    }
    if (typeof source === "string" && source.length > maxChars) {
      const more = document.createElement("span");
      more.className = "replay-more";
      more.textContent = " … (showing the first part)";
      container.append(more);
    }
    return ranges.length;
  }

  /** Compact list of the risky phrases (used when the full text is a whole web page). */
  function renderSnippets(container, indicators) {
    if (!container) {
      return 0;
    }
    container.replaceChildren();
    const seen = new Set();
    for (const entry of evidenceEntries(indicators)) {
      const key = entry.snippet.toLowerCase();
      if (seen.has(key) || seen.size >= 8) {
        continue;
      }
      seen.add(key);
      const chip = document.createElement("span");
      chip.className = `snippet sev-${entry.severity.toLowerCase()}`;
      chip.title = entry.label;
      chip.textContent = `“${entry.snippet}”`;
      container.append(chip);
    }
    return seen.size;
  }

  function highlightPayload(indicators) {
    return evidenceEntries(indicators)
      .slice(0, 20)
      .map((entry) => ({ snippet: entry.snippet.slice(0, 160), severity: entry.severity }));
  }

  function plainVerdict(riskLevel) {
    return PLAIN_VERDICT[RISK_LEVELS.has(riskLevel) ? riskLevel : "LOW"];
  }

  /** A shareable warning, as plain text for WhatsApp/SMS. */
  function shareText(result) {
    const riskLevel = RISK_LEVELS.has(result?.risk_level) ? result.risk_level : "LOW";
    const verdict = plainVerdict(riskLevel);
    const reasons = (Array.isArray(result?.indicators) ? [...result.indicators] : [])
      .sort((a, b) => number(b?.score) - number(a?.score))
      .slice(0, 3)
      .map((indicator) => `• ${indicatorName(indicator?.type)}`);
    return [
      `⚠️ ${verdict.title.toUpperCase()} — risk ${Math.round(number(result?.risk_score))}/100 (${riskLevel})`,
      ...reasons,
      verdict.advice,
      "Checked with CyberSentinel",
    ].join("\n");
  }

  /** Draw the share card on a canvas. Only text and the packaged logo are drawn. */
  async function drawShareCard(canvas, result, logoUrl) {
    const riskLevel = RISK_LEVELS.has(result?.risk_level) ? result.risk_level : "LOW";
    const colors = { LOW: "#00e58a", MEDIUM: "#f5c542", HIGH: "#ff8a3d", CRITICAL: "#ff4d6d" };
    const accent = colors[riskLevel];
    const verdict = plainVerdict(riskLevel);
    const width = 1080;
    const height = 1080;
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#07090d";
    ctx.fillRect(0, 0, width, height);
    ctx.strokeStyle = accent;
    ctx.lineWidth = 12;
    ctx.strokeRect(36, 36, width - 72, height - 72);

    if (logoUrl) {
      try {
        const logo = new Image();
        logo.src = logoUrl;
        await logo.decode();
        ctx.drawImage(logo, 90, 90, 96, 96);
      } catch {
        // The card is still useful without the logo.
      }
    }
    ctx.fillStyle = "#e6edf3";
    ctx.font = "800 44px system-ui, sans-serif";
    ctx.fillText("CyberSentinel", 206, 152);

    ctx.fillStyle = accent;
    ctx.font = "900 112px system-ui, sans-serif";
    ctx.fillText(verdict.title, 90, 340);
    ctx.font = "700 44px ui-monospace, monospace";
    ctx.fillText(`RISK ${Math.round(number(result?.risk_score))}/100 · ${riskLevel}`, 90, 420);

    ctx.fillStyle = "#e6edf3";
    ctx.font = "600 40px system-ui, sans-serif";
    const reasons = (Array.isArray(result?.indicators) ? [...result.indicators] : [])
      .sort((a, b) => number(b?.score) - number(a?.score))
      .slice(0, 4);
    let y = 530;
    for (const indicator of reasons) {
      ctx.fillStyle = accent;
      ctx.fillRect(90, y - 30, 14, 34);
      ctx.fillStyle = "#e6edf3";
      ctx.fillText(indicatorName(indicator?.type).slice(0, 38), 126, y);
      y += 74;
    }
    ctx.fillStyle = "#8a96a6";
    ctx.font = "500 34px system-ui, sans-serif";
    ctx.fillText(verdict.advice.slice(0, 60), 90, height - 150);
    ctx.font = "600 30px ui-monospace, monospace";
    ctx.fillText("Analyze before you trust.", 90, height - 96);
    return canvas;
  }

  function badge(label, className = "") {
    const element = document.createElement("span");
    element.className = `badge ${className}`.trim();
    element.textContent = label;
    return element;
  }

  function renderIndicators(container, indicators) {
    container.replaceChildren();
    const items = Array.isArray(indicators) ? [...indicators] : [];
    items.sort((a, b) => number(b?.score) - number(a?.score));

    if (!items.length) {
      const empty = document.createElement("p");
      empty.className = "empty-evidence";
      empty.textContent = "No contributing indicators were returned.";
      container.append(empty);
      return;
    }

    for (const indicator of items) {
      const severity = SEVERITIES.has(indicator?.severity) ? indicator.severity : "LOW";
      const card = document.createElement("article");
      card.className = `finding severity-${severity.toLowerCase()}`;

      const heading = document.createElement("div");
      heading.className = "finding-heading";
      const title = document.createElement("h3");
      title.textContent = indicatorName(indicator?.type);
      const score = document.createElement("strong");
      score.textContent = `+${number(indicator?.score).toLocaleString()}`;
      heading.append(title, score);

      const metadata = document.createElement("div");
      metadata.className = "finding-metadata";
      metadata.append(
        badge(severity, `badge-${severity.toLowerCase()}`),
        badge(text(indicator?.source, "UNKNOWN")),
      );

      const explanation = document.createElement("p");
      explanation.textContent = text(
        indicator?.explanation,
        "No additional explanation was provided.",
      );
      card.append(heading, metadata, explanation);
      container.append(card);
    }
  }

  function statusItem(label, active) {
    const item = document.createElement("div");
    item.className = `layer-status ${active ? "is-active" : "is-inactive"}`;
    const name = document.createElement("span");
    name.textContent = label;
    const state = document.createElement("strong");
    state.textContent = active ? "✓ USED" : "— NOT USED";
    item.append(name, state);
    return item;
  }

  function renderLayers(container, analysis) {
    const metadata = analysis && typeof analysis === "object" ? analysis : {};
    container.replaceChildren(
      statusItem("HEURISTICS", metadata.heuristics_used === true),
      statusItem("ML", metadata.ml_used === true),
      statusItem("LLM", metadata.llm_used === true),
    );
  }

  function renderResult(result, context = {}, root = document) {
    const riskLevel = RISK_LEVELS.has(result?.risk_level) ? result.risk_level : "LOW";
    const riskScore = number(result?.risk_score);
    const boundedScore = Math.min(Math.max(riskScore, 0), 100);
    const displayScore = Number.isInteger(riskScore) ? riskScore : riskScore.toFixed(1);

    const risk = root.querySelector('[data-ui="risk"]');
    risk.classList.remove("risk-low", "risk-medium", "risk-high", "risk-critical");
    risk.classList.add(`risk-${riskLevel.toLowerCase()}`);
    root.querySelector('[data-ui="risk-level"]').textContent = riskLevel;
    root.querySelector('[data-ui="risk-score"]').textContent = String(displayScore);
    root.querySelector('[data-ui="verdict"]').textContent = text(result?.verdict, "UNKNOWN");
    root.querySelector('[data-ui="summary"]').textContent = text(
      result?.summary,
      "No summary was returned.",
    );

    const meter = root.querySelector('[data-ui="meter"]');
    meter.setAttribute("aria-valuenow", String(boundedScore));
    meter.setAttribute("aria-valuetext", `${riskLevel}, ${displayScore} out of 100`);
    root.querySelector('[data-ui="meter-fill"]').style.width = `${boundedScore}%`;

    const plain = root.querySelector('[data-ui="plain-verdict"]');
    if (plain) {
      const verdictCopy = plainVerdict(riskLevel);
      plain.querySelector('[data-ui="plain-title"]').textContent = verdictCopy.title;
      plain.querySelector('[data-ui="plain-advice"]').textContent = verdictCopy.advice;
    }

    const replayBox = root.querySelector('[data-ui="replay"]');
    const replaySection = root.querySelector('[data-ui="replay-section"]');
    const snippetBox = root.querySelector('[data-ui="snippets"]');
    if (replaySection) {
      const hasReplayText = typeof context.replayText === "string" && context.replayText.trim();
      let marks = 0;
      if (hasReplayText) {
        marks = renderReplay(replayBox, context.replayText, result?.indicators);
        snippetBox?.replaceChildren();
      } else {
        replayBox?.replaceChildren();
        marks = renderSnippets(snippetBox, result?.indicators);
      }
      replaySection.hidden = marks === 0;
    }

    const recommendation = root.querySelector('[data-ui="recommendation"]');
    recommendation.hidden = !["HIGH", "CRITICAL"].includes(riskLevel);

    renderIndicators(root.querySelector('[data-ui="indicators"]'), result?.indicators);
    renderLayers(root.querySelector('[data-ui="layers"]'), result?.analysis);

    const target = root.querySelector('[data-ui="result-target"]');
    if (target) {
      target.textContent = text(context.target, "Submitted content");
      target.title = target.textContent;
    }
    const extraction = root.querySelector('[data-ui="extraction"]');
    if (extraction) {
      if (context.kind === "circle") {
        extraction.textContent = `CIRCLED ON THE PAGE: ${number(context.extractedChars).toLocaleString()} CHARACTERS`;
      } else if (context.kind === "page" || context.kind === "selection") {
        const count = number(context.extractedChars).toLocaleString();
        const qualifier = context.truncated ? " (limited to extraction maximum)" : "";
        extraction.textContent = `PAGE TEXT ANALYZED: ${count} CHARACTERS${qualifier}`;
      } else if (context.kind === "link") {
        extraction.textContent = "URL STRUCTURE ANALYZED · DESTINATION NOT VISITED";
      } else {
        extraction.textContent = "CYBERSENTINEL API ASSESSMENT";
      }
      if (context.extractionUnavailable) {
        extraction.textContent = "PAGE TEXT UNAVAILABLE · URL STRUCTURE ANALYZED";
      }
    }

    const announcer = root.querySelector('[data-ui="announcer"]');
    if (announcer) {
      announcer.textContent = `${riskLevel} risk, ${displayScore} out of 100, ${text(result?.verdict, "UNKNOWN")}.`;
    }
  }

  /** Wire the "Copy warning" and "Save card" buttons inside a result root. */
  function wireShare(root, getResult, logoUrl) {
    const copyButton = root.querySelector('[data-ui="share-copy"]');
    const saveButton = root.querySelector('[data-ui="share-save"]');
    const status = root.querySelector('[data-ui="share-status"]');
    const say = (message) => {
      if (status) {
        status.textContent = message;
      }
    };
    copyButton?.addEventListener("click", async () => {
      const result = getResult();
      if (!result) {
        return;
      }
      try {
        await navigator.clipboard.writeText(shareText(result));
        say("Warning copied. Paste it in WhatsApp or SMS.");
      } catch {
        say("Couldn't copy. Select and copy the result instead.");
      }
    });
    saveButton?.addEventListener("click", async () => {
      const result = getResult();
      if (!result) {
        return;
      }
      const canvas = document.createElement("canvas");
      await drawShareCard(canvas, result, logoUrl);
      canvas.toBlob((blob) => {
        if (!blob) {
          say("Couldn't create the image.");
          return;
        }
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "cybersentinel-warning.png";
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10_000);
        say("Card saved. Share it with family or friends.");
      }, "image/png");
    });
  }

  self.CyberSentinelUI = Object.freeze({
    indicatorName,
    wireShare,
    renderResult,
    renderReplay,
    findRanges,
    highlightPayload,
    shareText,
    drawShareCard,
    plainVerdict,
  });
})();
