"""Strict CyberSentinel-owned schemas for untrusted LLM output."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models import IndicatorSeverity, RiskLevel

LLMIndicatorType = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=100,
        pattern=r"^[a-z][a-z0-9_]*$",
    ),
]
ConciseText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1_000)]


class LLMSemanticIndicator(BaseModel):
    """One concise semantic observation returned by the provider."""

    model_config = ConfigDict(extra="forbid")

    type: LLMIndicatorType
    severity: IndicatorSeverity
    explanation: ConciseText


class LLMAnalysisResult(BaseModel):
    """Validated semantic risk signal independent of Anthropic SDK response types."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    risk_signal: RiskLevel
    probability: float = Field(ge=0, le=1)
    indicators: list[LLMSemanticIndicator] = Field(min_length=1, max_length=5)
    summary: ConciseText
