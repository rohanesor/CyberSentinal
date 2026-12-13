"""Deterministic fusion of heuristic, statistical, and semantic evidence."""

import math
from dataclasses import dataclass
from numbers import Real
from typing import Sequence

from app.detection.scoring import risk_level_for_score, verdict_for_risk
from app.llm.config import LLM_EVIDENCE_BANDS
from app.ml.config import ML_EVIDENCE_BANDS
from app.models import Indicator, IndicatorSource, RiskLevel, Verdict


@dataclass(frozen=True)
class FusionResult:
    """Internal risk assessment; separate from the public API response model."""

    heuristic_score: float
    ml_probability: float | None
    ml_contribution: float
    llm_signal: float | None
    llm_contribution: float
    final_score: float
    risk_level: RiskLevel
    verdict: Verdict
    explanation: str


def _bounded_number(value: object, name: str, lower: float, upper: float) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError(f"{name} must be a number between {lower} and {upper}.")
    number = float(value)
    if not math.isfinite(number) or not lower <= number <= upper:
        raise ValueError(f"{name} must be finite and between {lower} and {upper}.")
    return number


def _validate_inputs(
    heuristic_score: object,
    heuristic_indicators: Sequence[Indicator],
    ml_probability: object,
    ml_available: bool,
    text_analyzed: bool,
    url_analyzed: bool,
    llm_signal: object,
    llm_available: bool,
) -> tuple[float, float | None, float | None]:
    score = _bounded_number(heuristic_score, "heuristic_score", 0, 100)
    if type(ml_available) is not bool:
        raise ValueError("ml_available must be a boolean.")
    if type(text_analyzed) is not bool or type(url_analyzed) is not bool:
        raise ValueError("Analysis flags must be booleans.")

    for indicator in heuristic_indicators:
        if not isinstance(indicator, Indicator):
            raise ValueError("heuristic_indicators must contain Indicator models.")
        validated = Indicator.model_validate(indicator.model_dump())
        if validated.source is not IndicatorSource.HEURISTIC:
            raise ValueError("heuristic_indicators may contain only HEURISTIC evidence.")
        _bounded_number(validated.score, "indicator score", 0, 100)

    if not ml_available:
        if ml_probability is not None:
            raise ValueError("ml_probability must be None when ML was not used.")
        probability = None
    else:
        if ml_probability is None:
            raise ValueError("ml_probability is required when ML was used.")
        probability = _bounded_number(ml_probability, "ml_probability", 0, 1)

    if type(llm_available) is not bool:
        raise ValueError("llm_available must be a boolean.")
    if not llm_available:
        if llm_signal is not None:
            raise ValueError("llm_signal must be None when LLM was not used.")
        semantic_signal = None
    else:
        if llm_signal is None:
            raise ValueError("llm_signal is required when LLM was used.")
        semantic_signal = _bounded_number(llm_signal, "llm_signal", 0, 1)
    return score, probability, semantic_signal


def _ml_contribution(probability: float | None) -> float:
    if probability is None:
        return 0.0
    for band in ML_EVIDENCE_BANDS:
        if probability >= band.minimum_probability:
            return float(band.score)
    return 0.0


def _llm_contribution(signal: float | None) -> float:
    if signal is None:
        return 0.0
    for band in LLM_EVIDENCE_BANDS:
        if signal >= band.minimum_signal:
            return float(band.contribution)
    return 0.0


def _note_llm_unavailable(explanation: str, llm_signal: float | None) -> str:
    if llm_signal is None:
        return (
            f"{explanation} Risk assessment was generated without semantic LLM "
            "analysis because the optional layer was unavailable or not applicable."
        )
    return explanation


def _explanation(
    heuristic_score: float,
    ml_probability: float | None,
    ml_contribution: float,
    llm_signal: float | None,
    llm_contribution: float,
) -> str:
    if heuristic_score == 0 and ml_contribution == 0 and llm_contribution == 0:
        if llm_signal is not None:
            return (
                "No strong phishing indicators were detected; semantic analysis did "
                "not identify a strong social-engineering signal."
            )
        return "No strong phishing indicators were detected."
    if (
        heuristic_score >= 50
        and ml_probability is not None
        and ml_probability >= 0.70
        and llm_signal is not None
        and llm_signal >= 0.70
    ):
        return (
            "Multiple explicit phishing indicators were detected, reinforced by "
            "statistical and semantic analysis."
        )
    if llm_contribution > 0:
        return (
            "Semantic analysis identified social-engineering characteristics in "
            "addition to the detected phishing indicators."
        )
    if llm_signal is not None:
        return (
            "Semantic analysis did not identify a strong social-engineering signal; "
            "the risk remains based on explicit and statistical evidence."
        )
    if ml_probability is None:
        return _note_llm_unavailable(
            "Risk assessment is based on explicit heuristic indicators because "
            "the ML classifier was unavailable or not applicable.",
            llm_signal,
        )
    if heuristic_score >= 50 and ml_probability >= 0.70:
        return _note_llm_unavailable(
            "Multiple explicit phishing indicators were detected and the text "
            "classifier independently identified strong phishing characteristics.",
            llm_signal,
        )
    if heuristic_score >= 50 and ml_probability < 0.50:
        return _note_llm_unavailable(
            "Strong phishing indicators were detected from the supplied content or "
            "URL, despite weak statistical phishing evidence from the text classifier.",
            llm_signal,
        )
    if heuristic_score < 20 and ml_probability >= 0.90:
        return _note_llm_unavailable(
            "The text classifier detected strong similarity to phishing messages, "
            "but few explicit phishing indicators were found.",
            llm_signal,
        )
    if ml_contribution > 0:
        return _note_llm_unavailable(
            "Suspicious characteristics were detected, with bounded supporting "
            "evidence from the text classifier.",
            llm_signal,
        )
    return _note_llm_unavailable(
        "The risk assessment is based on explicit phishing indicators.", llm_signal
    )


def fuse_risk(
    *,
    heuristic_score: float,
    heuristic_indicators: Sequence[Indicator],
    ml_probability: float | None,
    ml_available: bool,
    text_analyzed: bool,
    url_analyzed: bool,
    llm_signal: float | None = None,
    llm_available: bool = False,
) -> FusionResult:
    """Combine bounded evidence without treating model signals as risk scores."""
    score, probability, semantic_signal = _validate_inputs(
        heuristic_score,
        heuristic_indicators,
        ml_probability,
        ml_available,
        text_analyzed,
        url_analyzed,
        llm_signal,
        llm_available,
    )
    contribution = _ml_contribution(probability)
    semantic_contribution = _llm_contribution(semantic_signal)
    candidate = min(score + contribution + semantic_contribution, 100.0)
    if score < 50:
        candidate = min(candidate, 74.0)

    risk_level = risk_level_for_score(candidate)
    return FusionResult(
        heuristic_score=score,
        ml_probability=probability,
        ml_contribution=contribution,
        llm_signal=semantic_signal,
        llm_contribution=semantic_contribution,
        final_score=candidate,
        risk_level=risk_level,
        verdict=verdict_for_risk(risk_level),
        explanation=_explanation(
            score,
            probability,
            contribution,
            semantic_signal,
            semantic_contribution,
        ),
    )
