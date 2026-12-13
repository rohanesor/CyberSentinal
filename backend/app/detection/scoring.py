"""Central heuristic weights, score thresholds, and verdict mapping.

Weights are deterministic evidence contributions, not probabilities or model
outputs. Contributions are summed and clamped to the public 0-100 score range.
"""

from app.models import (
    Indicator,
    IndicatorSeverity,
    IndicatorSource,
    RiskLevel,
    Verdict,
)

INDICATOR_WEIGHTS: dict[str, float] = {
    "digital_arrest_threat": 50,
    "upi_pin_request": 30,
    "gift_card_request": 25,
    "advance_fee_request": 25,
    "kyc_update_scam": 20,
    "job_task_scam": 20,
    "prize_lottery_scam": 20,
    "utility_disconnection_threat": 30,
    "secrecy_pressure": 15,
    "credential_harvesting": 30,
    "brand_impersonation": 25,
    "punycode_domain": 25,
    "account_threat": 20,
    "financial_request": 20,
    "ip_address_url": 20,
    "url_obfuscation": 15,
    "urgency_language": 15,
    "suspicious_url_structure": 15,
    "authority_impersonation": 10,
    "excessive_subdomains": 10,
    "shortened_url": 10,
    "insecure_url": 5,
    "suspicious_tld": 5,
}

INDICATOR_SEVERITIES: dict[str, IndicatorSeverity] = {
    "digital_arrest_threat": IndicatorSeverity.CRITICAL,
    "upi_pin_request": IndicatorSeverity.HIGH,
    "gift_card_request": IndicatorSeverity.HIGH,
    "advance_fee_request": IndicatorSeverity.HIGH,
    "kyc_update_scam": IndicatorSeverity.HIGH,
    "job_task_scam": IndicatorSeverity.HIGH,
    "prize_lottery_scam": IndicatorSeverity.HIGH,
    "utility_disconnection_threat": IndicatorSeverity.HIGH,
    "secrecy_pressure": IndicatorSeverity.MEDIUM,
    "credential_harvesting": IndicatorSeverity.HIGH,
    "brand_impersonation": IndicatorSeverity.HIGH,
    "punycode_domain": IndicatorSeverity.HIGH,
    "account_threat": IndicatorSeverity.HIGH,
    "financial_request": IndicatorSeverity.HIGH,
    "ip_address_url": IndicatorSeverity.HIGH,
    "url_obfuscation": IndicatorSeverity.MEDIUM,
    "urgency_language": IndicatorSeverity.MEDIUM,
    "suspicious_url_structure": IndicatorSeverity.MEDIUM,
    "authority_impersonation": IndicatorSeverity.MEDIUM,
    "excessive_subdomains": IndicatorSeverity.MEDIUM,
    "shortened_url": IndicatorSeverity.MEDIUM,
    "insecure_url": IndicatorSeverity.LOW,
    "suspicious_tld": IndicatorSeverity.LOW,
}


def heuristic_indicator(
    indicator_type: str,
    explanation: str,
    evidence: list[str] | None = None,
) -> Indicator:
    """Build an indicator from the centralized heuristic configuration.

    ``evidence`` holds the exact matched phrases (deduplicated, at most five,
    each trimmed to 160 characters) so clients can highlight them.
    """
    snippets: list[str] = []
    for snippet in evidence or []:
        cleaned = snippet.strip()[:160]
        if cleaned and cleaned not in snippets:
            snippets.append(cleaned)
        if len(snippets) == 5:
            break
    return Indicator(
        type=indicator_type,
        severity=INDICATOR_SEVERITIES[indicator_type],
        score=INDICATOR_WEIGHTS[indicator_type],
        source=IndicatorSource.HEURISTIC,
        explanation=explanation,
        evidence=snippets,
    )


def calculate_score(scores: list[float]) -> float:
    """Sum non-negative contributions and clamp the result to 0-100."""
    return min(max(sum(scores), 0.0), 100.0)


def risk_level_for_score(score: float) -> RiskLevel:
    """Map 0-19 LOW, 20-49 MEDIUM, 50-74 HIGH, and 75-100 CRITICAL."""
    if score < 20:
        return RiskLevel.LOW
    if score < 50:
        return RiskLevel.MEDIUM
    if score < 75:
        return RiskLevel.HIGH
    return RiskLevel.CRITICAL


def verdict_for_risk(risk_level: RiskLevel) -> Verdict:
    """Map heuristic risk bands to the canonical verdict vocabulary."""
    if risk_level is RiskLevel.LOW:
        return Verdict.SAFE
    if risk_level is RiskLevel.MEDIUM:
        return Verdict.SUSPICIOUS
    return Verdict.PHISHING
