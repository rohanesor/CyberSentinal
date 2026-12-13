"""Explainable evidence models for detection results."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import IndicatorSeverity, IndicatorSource

IndicatorType = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=100,
        pattern=r"^[a-z][a-z0-9_]*$",
    ),
]
Explanation = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
EvidenceSnippet = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
MAX_EVIDENCE_SNIPPETS = 5


class Indicator(BaseModel):
    """A scored, human-readable piece of evidence contributing to a verdict."""

    model_config = ConfigDict(extra="forbid")

    type: IndicatorType
    severity: IndicatorSeverity
    score: float = Field(ge=0)
    source: IndicatorSource
    explanation: Explanation
    evidence: list[EvidenceSnippet] = Field(
        default_factory=list,
        max_length=MAX_EVIDENCE_SNIPPETS,
        description=(
            "Exact phrases or URL parts (normalized, lower-case) that triggered this "
            "indicator, so clients can highlight them in the original input."
        ),
    )
