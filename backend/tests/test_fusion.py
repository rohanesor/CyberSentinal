import math

import pytest

from app.detection.engine import DetectionEngine
from app.detection.fusion import FusionResult, fuse_risk
from app.ml.classifier import MLPrediction
from app.models import (
    DetectionRequest,
    Indicator,
    IndicatorSeverity,
    IndicatorSource,
    RiskLevel,
    Verdict,
)


def fuse(heuristic_score: float, ml_probability: float | None) -> FusionResult:
    return fuse_risk(
        heuristic_score=heuristic_score,
        heuristic_indicators=[],
        ml_probability=ml_probability,
        ml_available=ml_probability is not None,
        text_analyzed=ml_probability is not None,
        url_analyzed=False,
    )


@pytest.mark.parametrize(
    ("heuristic_score", "expected_level", "expected_verdict"),
    [
        (0, RiskLevel.LOW, Verdict.SAFE),
        (15, RiskLevel.LOW, Verdict.SAFE),
        (30, RiskLevel.MEDIUM, Verdict.SUSPICIOUS),
        (60, RiskLevel.HIGH, Verdict.PHISHING),
        (80, RiskLevel.CRITICAL, Verdict.PHISHING),
    ],
)
def test_fusion_without_ml(
    heuristic_score: float, expected_level: RiskLevel, expected_verdict: Verdict
) -> None:
    result = fuse(heuristic_score, None)

    assert result.final_score == heuristic_score
    assert result.ml_contribution == 0
    assert result.risk_level is expected_level
    assert result.verdict is expected_verdict


@pytest.mark.parametrize(
    ("probability", "expected_contribution"),
    [
        (0.49, 0),
        (0.50, 5),
        (0.69, 5),
        (0.70, 15),
        (0.89, 15),
        (0.90, 25),
        (1.00, 25),
    ],
)
def test_ml_contribution_bands(
    probability: float, expected_contribution: float
) -> None:
    result = fuse(0, probability)

    assert result.ml_contribution == expected_contribution
    assert result.final_score == expected_contribution


@pytest.mark.parametrize(
    ("heuristic_score", "probability", "final_score", "risk_level", "verdict"),
    [
        (15, 0.60, 20, RiskLevel.MEDIUM, Verdict.SUSPICIOUS),
        (30, 0.80, 45, RiskLevel.MEDIUM, Verdict.SUSPICIOUS),
        (50, 0.80, 65, RiskLevel.HIGH, Verdict.PHISHING),
        (60, 0.95, 85, RiskLevel.CRITICAL, Verdict.PHISHING),
    ],
)
def test_combined_scoring(
    heuristic_score: float,
    probability: float,
    final_score: float,
    risk_level: RiskLevel,
    verdict: Verdict,
) -> None:
    result = fuse(heuristic_score, probability)

    assert result.final_score == final_score
    assert result.risk_level is risk_level
    assert result.verdict is verdict


@pytest.mark.parametrize("heuristic_score", [0, 10, 20, 30, 40])
def test_ml_cannot_independently_create_critical(heuristic_score: float) -> None:
    result = fuse(heuristic_score, 1.0)

    assert result.risk_level is not RiskLevel.CRITICAL
    assert result.final_score < 75


@pytest.mark.parametrize(
    ("heuristic_score", "probability", "final_score", "risk_level"),
    [
        (70, 0.10, 70, RiskLevel.HIGH),
        (80, 0.10, 80, RiskLevel.CRITICAL),
        (65, 0.20, 65, RiskLevel.HIGH),
    ],
)
def test_weak_ml_does_not_reduce_strong_heuristics(
    heuristic_score: float,
    probability: float,
    final_score: float,
    risk_level: RiskLevel,
) -> None:
    result = fuse(heuristic_score, probability)

    assert result.final_score == final_score
    assert result.risk_level is risk_level


@pytest.mark.parametrize(
    ("score", "risk_level"),
    [
        (19, RiskLevel.LOW),
        (20, RiskLevel.MEDIUM),
        (49, RiskLevel.MEDIUM),
        (50, RiskLevel.HIGH),
        (74, RiskLevel.HIGH),
        (75, RiskLevel.CRITICAL),
        (100, RiskLevel.CRITICAL),
    ],
)
def test_fusion_preserves_risk_boundaries(score: float, risk_level: RiskLevel) -> None:
    assert fuse(score, None).risk_level is risk_level


def test_fused_score_never_exceeds_100() -> None:
    result = fuse(100, 1.0)

    assert result.final_score == 100


@pytest.mark.parametrize("invalid_score", [-1, 101, math.nan, math.inf, -math.inf])
def test_invalid_heuristic_scores_are_rejected(invalid_score: float) -> None:
    with pytest.raises(ValueError, match="heuristic_score"):
        fuse(invalid_score, None)


@pytest.mark.parametrize("invalid_probability", [-0.01, 1.01, math.nan, math.inf])
def test_invalid_ml_probabilities_are_rejected(invalid_probability: float) -> None:
    with pytest.raises(ValueError, match="ml_probability"):
        fuse(0, invalid_probability)


def test_unavailable_ml_is_distinct_from_zero_probability() -> None:
    with pytest.raises(ValueError, match="must be None"):
        fuse_risk(
            heuristic_score=0,
            heuristic_indicators=[],
            ml_probability=0.0,
            ml_available=False,
            text_analyzed=True,
            url_analyzed=False,
        )


def test_non_heuristic_indicator_is_rejected_from_heuristic_input() -> None:
    ml_indicator = Indicator(
        type="ml_phishing_probability",
        severity=IndicatorSeverity.HIGH,
        score=15,
        source=IndicatorSource.ML,
        explanation="Statistical evidence.",
    )

    with pytest.raises(ValueError, match="HEURISTIC"):
        fuse_risk(
            heuristic_score=0,
            heuristic_indicators=[ml_indicator],
            ml_probability=None,
            ml_available=False,
            text_analyzed=False,
            url_analyzed=True,
        )


def test_strong_heuristic_and_strong_ml_explanation() -> None:
    result = fuse(60, 0.95)

    assert "independently identified strong phishing characteristics" in result.explanation


def test_strong_heuristic_and_weak_ml_conflict_explanation() -> None:
    result = fuse(65, 0.10)

    assert "despite weak statistical phishing evidence" in result.explanation


def test_weak_heuristic_and_strong_ml_explanation() -> None:
    result = fuse(5, 0.95)

    assert "few explicit phishing indicators" in result.explanation


def test_heuristics_only_explanation() -> None:
    result = fuse(30, None)

    assert "ML classifier was unavailable or not applicable" in result.explanation


def test_no_evidence_explanation() -> None:
    assert fuse(0, None).explanation == "No strong phishing indicators were detected."


def test_llm_unavailable_preserves_heuristic_and_ml_fusion() -> None:
    result = fuse_risk(
        heuristic_score=50,
        heuristic_indicators=[],
        ml_probability=0.80,
        ml_available=True,
        text_analyzed=True,
        url_analyzed=False,
        llm_signal=None,
        llm_available=False,
    )

    assert result.final_score == 65
    assert result.risk_level is RiskLevel.HIGH
    assert "without semantic LLM analysis" in result.explanation


@pytest.mark.parametrize(
    ("signal", "contribution"),
    [
        (0.49, 0),
        (0.50, 5),
        (0.69, 5),
        (0.70, 10),
        (0.89, 10),
        (0.90, 15),
        (1.00, 15),
    ],
)
def test_llm_contribution_bands(signal: float, contribution: float) -> None:
    result = fuse_risk(
        heuristic_score=0,
        heuristic_indicators=[],
        ml_probability=None,
        ml_available=False,
        text_analyzed=True,
        url_analyzed=False,
        llm_signal=signal,
        llm_available=True,
    )

    assert result.llm_contribution == contribution
    assert result.final_score == contribution


@pytest.mark.parametrize(
    ("heuristic", "ml", "llm", "expected", "level", "verdict"),
    [
        (10, None, 0.95, 25, RiskLevel.MEDIUM, Verdict.SUSPICIOUS),
        (60, None, 0.95, 75, RiskLevel.CRITICAL, Verdict.PHISHING),
        (65, 0.95, 0.95, 100, RiskLevel.CRITICAL, Verdict.PHISHING),
        (5, 0.20, 0.20, 5, RiskLevel.LOW, Verdict.SAFE),
    ],
)
def test_llm_fusion_scenarios(
    heuristic: float,
    ml: float | None,
    llm: float,
    expected: float,
    level: RiskLevel,
    verdict: Verdict,
) -> None:
    result = fuse_risk(
        heuristic_score=heuristic,
        heuristic_indicators=[],
        ml_probability=ml,
        ml_available=ml is not None,
        text_analyzed=True,
        url_analyzed=False,
        llm_signal=llm,
        llm_available=True,
    )

    assert result.final_score == expected
    assert result.risk_level is level
    assert result.verdict is verdict


def test_llm_cannot_independently_create_critical() -> None:
    result = fuse_risk(
        heuristic_score=49,
        heuristic_indicators=[],
        ml_probability=None,
        ml_available=False,
        text_analyzed=True,
        url_analyzed=False,
        llm_signal=1.0,
        llm_available=True,
    )

    assert result.final_score == 64
    assert result.risk_level is RiskLevel.HIGH


@pytest.mark.parametrize("invalid_signal", [-0.01, 1.01, math.nan, math.inf])
def test_invalid_llm_signals_are_rejected(invalid_signal: float) -> None:
    with pytest.raises(ValueError, match="llm_signal"):
        fuse_risk(
            heuristic_score=0,
            heuristic_indicators=[],
            ml_probability=None,
            ml_available=False,
            text_analyzed=True,
            url_analyzed=False,
            llm_signal=invalid_signal,
            llm_available=True,
        )


def test_all_layer_agreement_has_semantic_summary() -> None:
    result = fuse_risk(
        heuristic_score=65,
        heuristic_indicators=[],
        ml_probability=0.95,
        ml_available=True,
        text_analyzed=True,
        url_analyzed=False,
        llm_signal=0.95,
        llm_available=True,
    )

    assert "statistical and semantic analysis" in result.explanation


def test_credential_phishing_combines_heuristics_and_real_ml() -> None:
    result = DetectionEngine().analyze(
        DetectionRequest(
            text=(
                "URGENT: Your account will be suspended today. "
                "Verify your password immediately."
            )
        )
    )
    types = {indicator.type for indicator in result.indicators}

    assert {"urgency_language", "account_threat", "credential_harvesting"} <= types
    assert "ml_phishing_probability" in types
    assert result.analysis.ml_used is True
    assert result.risk_score >= 65


def test_suspicious_url_uses_fusion_without_text_ml() -> None:
    result = DetectionEngine().analyze(
        DetectionRequest(url="http://192.168.10.15/login/verify")
    )

    assert {"insecure_url", "ip_address_url"} <= {
        indicator.type for indicator in result.indicators
    }
    assert result.analysis.ml_used is False
    assert all(indicator.source is IndicatorSource.HEURISTIC for indicator in result.indicators)


def test_text_and_url_preserve_all_sources_through_fusion() -> None:
    result = DetectionEngine().analyze(
        DetectionRequest(
            text="Urgent: verify your password immediately.",
            url="https://paypal.verify-account.example.org/login",
        )
    )
    types = {indicator.type for indicator in result.indicators}

    assert {"urgency_language", "credential_harvesting", "brand_impersonation"} <= types
    assert "ml_phishing_probability" in types
    assert {indicator.source for indicator in result.indicators} == {
        IndicatorSource.HEURISTIC,
        IndicatorSource.ML,
    }


def test_high_heuristics_remain_dominant_when_classifier_disagrees() -> None:
    class LowProbabilityClassifier:
        available = True

        def predict(self, text: str) -> MLPrediction:
            return MLPrediction(predicted_class=0, phishing_probability=0.10)

    result = DetectionEngine(LowProbabilityClassifier()).analyze(  # type: ignore[arg-type]
        DetectionRequest(
            text=(
                "URGENT: Your account will be suspended. "
                "Verify your password immediately to restore access."
            )
        )
    )

    assert result.risk_score == 65
    assert result.risk_level is RiskLevel.HIGH
    assert result.verdict is Verdict.PHISHING
    assert "despite weak statistical phishing evidence" in result.summary
