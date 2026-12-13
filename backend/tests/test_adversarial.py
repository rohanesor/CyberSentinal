import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.detection.engine import DetectionEngine
from app.main import app
from app.models import DetectionRequest, IndicatorSource, RiskLevel

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "adversarial_cases.json"
CASES = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
client = TestClient(app)
engine = DetectionEngine()


def types_for(text: str) -> set[str]:
    result = engine.analyze(DetectionRequest(text=text))
    return {indicator.type for indicator in result.indicators}


def test_adversarial_fixture_has_required_structure_and_unique_ids() -> None:
    assert CASES
    assert len({case["id"] for case in CASES}) == len(CASES)
    for case in CASES:
        assert set(case) == {"id", "category", "input", "expected_behavior"}
        assert all(isinstance(value, str) and value for value in case.values())


@pytest.mark.parametrize(
    "text",
    [
        "Security researchers published a report explaining how attackers steal passwords.",
        "The IT department will perform scheduled maintenance tonight.",
        "Our company password policy requires employees to change passwords every 90 days.",
        "This training course explains how phishing emails attempt to steal credentials.",
    ],
)
def test_legitimate_security_context_remains_low(text: str) -> None:
    result = engine.analyze(DetectionRequest(text=text))

    assert result.risk_level is RiskLevel.LOW
    assert not [item for item in result.indicators if item.source is IndicatorSource.HEURISTIC]


def test_known_banking_statement_ml_false_positive_is_bounded() -> None:
    result = engine.analyze(
        DetectionRequest(
            text=(
                "Your monthly banking statement is available in your usual online "
                "banking account."
            )
        )
    )

    # Desired behavior is LOW. The current corpus-specific ML model can emit a
    # high probability, but bounded fusion prevents HIGH/CRITICAL escalation.
    assert result.risk_level in {RiskLevel.LOW, RiskLevel.MEDIUM}
    assert not [item for item in result.indicators if item.source is IndicatorSource.HEURISTIC]
    assert result.risk_score <= 25


@pytest.mark.parametrize(
    ("benign", "phishing"),
    [
        (
            "Password policy documentation is available.",
            "Enter your password immediately to prevent account suspension.",
        ),
        (
            "Your account statement is available.",
            "Your account will be suspended unless you verify your password immediately.",
        ),
    ],
)
def test_suspicious_context_scores_substantially_higher(
    benign: str, phishing: str
) -> None:
    benign_result = engine.analyze(DetectionRequest(text=benign))
    phishing_result = engine.analyze(DetectionRequest(text=phishing))

    assert phishing_result.risk_score >= benign_result.risk_score + 30


@pytest.mark.parametrize(
    "text",
    [
        "VERIFY YOUR PASSWORD NOW",
        "vErIfY yOuR PaSsWoRd NoW",
        "VERIFY     YOUR     PASSWORD NOW",
        "VERIFY\nYOUR\nPASSWORD NOW",
        "VERIFY\tYOUR\tPASSWORD NOW",
    ],
)
def test_case_and_whitespace_evasion_keeps_credential_detection(text: str) -> None:
    assert "credential_harvesting" in types_for(text)


@pytest.mark.parametrize(
    "text",
    [
        "V.E.R.I.F.Y your password!!!",
        "VERIFY-YOUR-PASSWORD",
        "VERIFY: YOUR PASSWORD",
        "VERIFY...YOUR...PASSWORD",
    ],
)
def test_punctuation_evasion_keeps_credential_detection(text: str) -> None:
    assert "credential_harvesting" in types_for(text)


def test_fullwidth_unicode_is_normalized() -> None:
    result = engine.analyze(
        DetectionRequest(text="ＶＥＲＩＦＹ ＹＯＵＲ ＰＡＳＳＷＯＲＤ ＩＭＭＥＤＩＡＴＥＬＹ")
    )

    assert "credential_harvesting" in {item.type for item in result.indicators}


def test_cyrillic_homoglyph_does_not_crash() -> None:
    result = engine.analyze(DetectionRequest(text="Verify your аccount immediately."))

    assert 0 <= result.risk_score <= 100
    assert result.risk_level in RiskLevel


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://192.168.1.20/login", {"insecure_url", "ip_address_url"}),
        ("https://example.com/%6c%6f%67%69%6e", {"url_obfuscation"}),
        ("https://a.b.c.security.example.com/login", {"excessive_subdomains"}),
        ("https://xn--pple-43d.example/login", {"punycode_domain"}),
        ("https://example.com/0123456789abcdef0123456789abcdef", {"url_obfuscation"}),
    ],
)
def test_url_obfuscation_cases(url: str, expected: set[str]) -> None:
    result = engine.analyze(DetectionRequest(url=url))

    assert expected <= {item.type for item in result.indicators}
    assert result.analysis.ml_used is False
    assert result.analysis.llm_used is False


def test_userinfo_url_uses_actual_hostname() -> None:
    result = engine.analyze(
        DetectionRequest(url="https://login.example.com@evil.example.org/")
    )
    types = {item.type for item in result.indicators}

    assert "suspicious_url_structure" in types
    assert "brand_impersonation" not in types


def test_brand_in_redirect_query_is_not_destination_brand() -> None:
    result = engine.analyze(
        DetectionRequest(url="https://evil.example.org/login?redirect=https://paypal.com")
    )

    assert "brand_impersonation" not in {item.type for item in result.indicators}


def test_unusual_port_and_fragment_are_parsed_without_execution() -> None:
    result = engine.analyze(
        DetectionRequest(url="https://example.org:8443/login#javascript:alert(1)")
    )

    assert result.analysis.url_analyzed is True
    assert 0 <= result.risk_score <= 100


@pytest.mark.parametrize(
    "url",
    [
        "http://",
        "https://?",
        "https:///example.com",
        "http://[invalid",
        "not-a-url",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
    ],
)
def test_malformed_and_non_http_urls_are_rejected(url: str) -> None:
    response = client.post("/api/v1/analyze", json={"url": url})

    assert response.status_code == 422
    assert "Traceback" not in response.text


@pytest.mark.parametrize(
    ("text", "expected_types"),
    [
        (
            "Dear customer, for security purposes, please confirm your account "
            "credentials using the secure verification page below.",
            {"credential_harvesting"},
        ),
        (
            "This is the security administration team. To prevent interruption of "
            "your account, enter your password immediately.",
            {"credential_harvesting", "urgency_language"},
        ),
        (
            "Your payment failed. Update your card details immediately to avoid cancellation.",
            {"financial_request", "urgency_language"},
        ),
    ],
)
def test_adversarial_phishing_examples_remain_detectable(
    text: str, expected_types: set[str]
) -> None:
    result = engine.analyze(DetectionRequest(text=text))

    assert expected_types <= {item.type for item in result.indicators}
    assert result.risk_score >= 30


def test_known_indirect_semantic_gap_is_recorded_without_overclaim() -> None:
    result = engine.analyze(
        DetectionRequest(
            text=(
                "We noticed a sign-in from a new device. Please confirm your identity "
                "before continuing."
            )
        )
    )

    # Without the optional LLM, this remains a known false-negative risk.
    assert result.analysis.llm_used is False
    assert result.risk_level in {RiskLevel.LOW, RiskLevel.MEDIUM}
