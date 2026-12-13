"""Human and machine-readable rendering for canonical API responses."""

import json
import unicodedata
from collections.abc import Mapping
from typing import Any, TextIO

EXIT_SAFE = 0
EXIT_SUSPICIOUS = 1
EXIT_PHISHING = 2
EXIT_ERROR = 3


def sanitize_terminal(value: object) -> str:
    """Escape control/format characters that could manipulate an analyst terminal."""
    text = str(value)
    safe: list[str] = []
    for character in text:
        category = unicodedata.category(character)
        if category.startswith("C"):
            codepoint = ord(character)
            safe.append(f"\\x{codepoint:02x}" if codepoint <= 0xFF else f"\\u{codepoint:04x}")
        else:
            safe.append(character)
    return "".join(safe)


def _display_number(value: object) -> str:
    number = float(value)
    return str(int(number)) if number.is_integer() else f"{number:.1f}"


def _indicator_name(value: object) -> str:
    name = sanitize_terminal(value).replace("_", " ")
    return name[:1].upper() + name[1:]


def render_json(result: Mapping[str, Any], stream: TextIO) -> None:
    """Write only canonical JSON to stdout-compatible output."""
    json.dump(result, stream, ensure_ascii=False, indent=2, allow_nan=False)
    stream.write("\n")


def render_human(result: Mapping[str, Any], stream: TextIO) -> None:
    """Write a compact analyst report without echoing submitted content."""
    risk = sanitize_terminal(result["risk_level"])
    score = _display_number(result["risk_score"])
    verdict = sanitize_terminal(result["verdict"])
    summary = sanitize_terminal(result["summary"])

    lines = [
        "CyberSentinel Analysis",
        "=" * 32,
        "",
        f"Risk       {risk}",
        f"Score      {score} / 100",
        f"Verdict    {verdict}",
        "",
        "Summary",
        "-" * 32,
        summary,
        "",
        "Indicators",
        "-" * 32,
    ]

    indicators = result.get("indicators", [])
    if not indicators:
        lines.append("No contributing indicators returned.")
    for indicator in indicators:
        severity = sanitize_terminal(indicator["severity"])
        name = _indicator_name(indicator["type"])
        contribution = _display_number(indicator["score"])
        source = sanitize_terminal(indicator["source"])
        explanation = sanitize_terminal(indicator["explanation"])
        lines.extend(
            [
                f"[{severity}] {name}  +{contribution}  {source}",
                f"  {explanation}",
                "",
            ]
        )

    analysis = result["analysis"]
    lines.extend(["Detection Layers", "-" * 32])
    for label, field in (
        ("Heuristics", "heuristics_used"),
        ("ML", "ml_used"),
        ("LLM", "llm_used"),
    ):
        marker = "[x]" if analysis[field] else "[ ]"
        lines.append(f"{marker} {label}")

    lines.extend(["", "Analyzed", "-" * 32])
    for label, field in (("Text", "text_analyzed"), ("URL", "url_analyzed")):
        marker = "[x]" if analysis[field] else "[ ]"
        lines.append(f"{marker} {label}")
    stream.write("\n".join(lines).rstrip() + "\n")


def exit_code_for_result(result: Mapping[str, Any]) -> int:
    verdict = result.get("verdict")
    if verdict == "SAFE":
        return EXIT_SAFE
    if verdict in {"SUSPICIOUS", "UNKNOWN"}:
        return EXIT_SUSPICIOUS
    if verdict == "PHISHING":
        return EXIT_PHISHING
    return EXIT_ERROR
