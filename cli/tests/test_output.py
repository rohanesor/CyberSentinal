import json
from io import StringIO
from typing import Any

import pytest

from cybersentinel.output import (
    EXIT_PHISHING,
    EXIT_SAFE,
    EXIT_SUSPICIOUS,
    exit_code_for_result,
    render_human,
    render_json,
    sanitize_terminal,
)
from conftest import detection_response


def test_human_output_contains_canonical_assessment(phishing_response: dict[str, Any]) -> None:
    stream = StringIO()

    render_human(phishing_response, stream)
    output = stream.getvalue()

    assert "Risk       HIGH" in output
    assert "Score      65 / 100" in output
    assert "Verdict    PHISHING" in output
    assert "Canonical backend summary." in output
    assert "[MEDIUM] Urgency language  +15  HEURISTIC" in output
    assert "The message pressures the recipient to act quickly." in output
    assert "[x] Heuristics" in output
    assert "[x] ML" in output
    assert "[ ] LLM" in output
    assert "[x] Text" in output
    assert "[ ] URL" in output


def test_json_output_is_faithful_and_parseable(phishing_response: dict[str, Any]) -> None:
    stream = StringIO()

    render_json(phishing_response, stream)

    assert json.loads(stream.getvalue()) == phishing_response
    assert stream.getvalue().lstrip().startswith("{")


@pytest.mark.parametrize(
    ("verdict", "expected"),
    [
        ("SAFE", EXIT_SAFE),
        ("SUSPICIOUS", EXIT_SUSPICIOUS),
        ("UNKNOWN", EXIT_SUSPICIOUS),
        ("PHISHING", EXIT_PHISHING),
    ],
)
def test_exit_codes_are_deterministic(verdict: str, expected: int) -> None:
    assert exit_code_for_result({"verdict": verdict}) == expected


def test_terminal_control_sequences_are_escaped() -> None:
    malicious = detection_response(verdict="SUSPICIOUS", risk_level="MEDIUM", risk_score=20)
    malicious["summary"] = "safe\x1b[2J\x1b]0;owned\x07\rforged"
    malicious["indicators"][0]["explanation"] = "<script>alert(1)</script>\n\x1b[31mred"
    stream = StringIO()

    render_human(malicious, stream)
    output = stream.getvalue()

    assert "\x1b" not in output
    assert "\r" not in output
    assert "\x07" not in output
    assert "\\x1b[2J" in output
    assert "\\x0a" in output
    assert "<script>alert(1)</script>" in output


def test_json_serializer_escapes_control_characters() -> None:
    malicious = detection_response()
    malicious["summary"] = "value\x1b[2J"
    stream = StringIO()

    render_json(malicious, stream)
    raw = stream.getvalue()

    assert "\x1b" not in raw
    assert json.loads(raw)["summary"] == "value\x1b[2J"


def test_sanitize_terminal_escapes_bidi_format_controls() -> None:
    assert sanitize_terminal("safe\u202eevil") == "safe\\u202eevil"
