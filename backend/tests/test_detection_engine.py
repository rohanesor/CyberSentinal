import socket

import pytest
from fastapi.testclient import TestClient

from app.detection.scoring import calculate_score, risk_level_for_score, verdict_for_risk
from app.main import app
from app.models import RiskLevel, Verdict

client = TestClient(app)


def analyze(payload: dict[str, str]) -> dict:
    response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    return response.json()


def indicator_types(result: dict) -> set[str]:
    return {indicator["type"] for indicator in result["indicators"]}


def test_benign_text_has_low_risk() -> None:
    result = analyze(
        {
            "text": (
                "Your monthly account statement is now available. "
                "You can review it during your normal banking session."
            )
        }
    )

    assert result["risk_level"] == "LOW"
    assert 0 <= result["risk_score"] <= 19
    assert result["verdict"] == "SAFE"
    assert not [
        item for item in result["indicators"] if item["source"] == "HEURISTIC"
    ]


def test_normalized_urgency_language_is_detected() -> None:
    result = analyze({"text": "  URGENT:\n\tVerify your account IMMEDIATELY.  "})

    assert "urgency_language" in indicator_types(result)


def test_credential_harvesting_is_detected() -> None:
    result = analyze({"text": "Please enter your password to continue."})

    assert "credential_harvesting" in indicator_types(result)


def test_financial_request_is_contextual() -> None:
    suspicious = analyze({"text": "Provide your credit card number to fix payment failed."})
    benign = analyze({"text": "Your monthly bank statement is available."})

    assert "financial_request" in indicator_types(suspicious)
    assert "financial_request" not in indicator_types(benign)


def test_account_threat_is_detected() -> None:
    result = analyze({"text": "Your account will be suspended. Restore access now."})

    assert "account_threat" in indicator_types(result)


def test_combined_social_engineering_produces_multiple_indicators() -> None:
    result = analyze(
        {
            "text": (
                "URGENT: Your Microsoft account will be suspended today. "
                "Verify your password immediately to restore access."
            ),
            "url": "https://microsoft-login-security.example.com/verify",
        }
    )

    types = indicator_types(result)
    assert {
        "urgency_language",
        "credential_harvesting",
        "account_threat",
        "authority_impersonation",
        "brand_impersonation",
        "suspicious_url_structure",
    } <= types
    assert result["risk_level"] == "CRITICAL"
    assert result["risk_score"] == 100


def test_http_url_is_a_small_signal() -> None:
    result = analyze({"url": "http://example.com/"})

    assert indicator_types(result) == {"insecure_url"}
    assert result["risk_level"] == "LOW"


def test_ip_address_url_is_detected() -> None:
    result = analyze({"url": "http://192.168.10.15/login/verify"})

    assert {"insecure_url", "ip_address_url"} <= indicator_types(result)


def test_punycode_domain_is_detected() -> None:
    result = analyze({"url": "https://xn--pple-43d.example/"})

    assert "punycode_domain" in indicator_types(result)


def test_excessive_subdomains_are_detected() -> None:
    result = analyze({"url": "https://login.verify.security.example.com/"})

    assert "excessive_subdomains" in indicator_types(result)


def test_suspicious_url_structure_is_detected() -> None:
    result = analyze({"url": "https://login-account-security.example.com/account/verify"})

    assert "suspicious_url_structure" in indicator_types(result)


def test_url_shortener_is_detected_without_high_risk() -> None:
    result = analyze({"url": "https://bit.ly/example"})

    assert "shortened_url" in indicator_types(result)
    assert result["risk_level"] == "LOW"


def test_suspicious_tld_is_only_a_small_signal() -> None:
    result = analyze({"url": "https://ordinary-name.xyz/"})

    assert "suspicious_tld" in indicator_types(result)
    assert result["risk_level"] == "LOW"


def test_brand_impersonation_uses_hostname() -> None:
    result = analyze({"url": "https://paypal.verify-account.example.org/login"})

    assert "brand_impersonation" in indicator_types(result)


def test_legitimate_brand_domain_is_not_impersonation() -> None:
    result = analyze({"url": "https://login.microsoftonline.com/"})

    assert "brand_impersonation" not in indicator_types(result)


def test_brand_in_query_is_not_domain_impersonation() -> None:
    result = analyze({"url": "https://example.com/?redirect=paypal.com"})

    assert "brand_impersonation" not in indicator_types(result)


def test_url_obfuscation_is_detected_conservatively() -> None:
    result = analyze({"url": "https://example.com/%76%65%72%69%66%79/account"})

    assert "url_obfuscation" in indicator_types(result)


def test_authority_name_alone_does_not_raise_indicator() -> None:
    result = analyze({"text": "Microsoft published product documentation."})

    assert "authority_impersonation" not in indicator_types(result)


def test_repeated_matches_create_one_indicator_per_category() -> None:
    result = analyze({"text": "Act now. Act now. Final warning. Verify your account."})
    types = [indicator["type"] for indicator in result["indicators"]]

    assert len(types) == len(set(types))


def test_every_indicator_is_explainable_and_heuristic_sources_are_correct() -> None:
    result = analyze(
        {
            "text": "Urgent: enter your password immediately.",
            "url": "http://185.23.44.10/login",
        }
    )

    assert result["indicators"]
    heuristic_indicators = [
        indicator
        for indicator in result["indicators"]
        if indicator["source"] == "HEURISTIC"
    ]
    assert heuristic_indicators
    for indicator in result["indicators"]:
        assert set(indicator) == {"type", "severity", "score", "source", "explanation", "evidence"}
        assert indicator["score"] >= 0
        assert indicator["explanation"].strip()
    assert all(item["source"] == "HEURISTIC" for item in heuristic_indicators)


def test_score_is_clamped_to_public_range() -> None:
    assert calculate_score([80, 80]) == 100
    assert calculate_score([-20]) == 0


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, RiskLevel.LOW),
        (19, RiskLevel.LOW),
        (20, RiskLevel.MEDIUM),
        (49, RiskLevel.MEDIUM),
        (50, RiskLevel.HIGH),
        (74, RiskLevel.HIGH),
        (75, RiskLevel.CRITICAL),
        (100, RiskLevel.CRITICAL),
    ],
)
def test_risk_level_thresholds(score: float, expected: RiskLevel) -> None:
    assert risk_level_for_score(score) is expected


@pytest.mark.parametrize(
    ("risk_level", "expected"),
    [
        (RiskLevel.LOW, Verdict.SAFE),
        (RiskLevel.MEDIUM, Verdict.SUSPICIOUS),
        (RiskLevel.HIGH, Verdict.PHISHING),
        (RiskLevel.CRITICAL, Verdict.PHISHING),
    ],
)
def test_verdict_mapping(risk_level: RiskLevel, expected: Verdict) -> None:
    assert verdict_for_risk(risk_level) is expected


@pytest.mark.parametrize(
    ("payload", "text_analyzed", "url_analyzed"),
    [
        ({"text": "Hello"}, True, False),
        ({"url": "https://example.com"}, False, True),
        ({"text": "Hello", "url": "https://example.com"}, True, True),
    ],
)
def test_analysis_metadata(
    payload: dict[str, str], text_analyzed: bool, url_analyzed: bool
) -> None:
    metadata = analyze(payload)["analysis"]

    assert metadata == {
        "text_analyzed": text_analyzed,
        "url_analyzed": url_analyzed,
        "heuristics_used": True,
        "ml_used": text_analyzed,
        "llm_used": False,
    }


def test_analysis_does_not_open_network_connections(monkeypatch: pytest.MonkeyPatch) -> None:
    def reject_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("Detection attempted an outbound network connection")

    monkeypatch.setattr(socket, "create_connection", reject_network)

    result = analyze({"url": "https://arbitrary-untrusted.example/login"})
    assert result["analysis"]["url_analyzed"] is True
