"""Canonical response models shared by all CyberSentinel clients."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import RiskLevel, Verdict
from app.models.indicators import Indicator

Summary = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class AnalysisMetadata(BaseModel):
    """Records which inputs and analysis components actually contributed."""

    model_config = ConfigDict(extra="forbid")

    text_analyzed: bool
    url_analyzed: bool
    heuristics_used: bool
    ml_used: bool
    llm_used: bool


class DetectionResponse(BaseModel):
    """The single detection result contract consumed by every client."""

    model_config = ConfigDict(extra="forbid")

    risk_level: RiskLevel
    risk_score: float = Field(ge=0, le=100)
    confidence: float = Field(ge=0, le=1)
    verdict: Verdict
    summary: Summary
    indicators: list[Indicator]
    analysis: AnalysisMetadata
