"""Optional semantic-analysis orchestration and indicator conversion."""

from app.llm.client import AnthropicLLMClient, LLMTransport
from app.llm.config import LLM_EVIDENCE_BANDS, LLMSettings
from app.llm.schemas import LLMAnalysisResult
from app.models import Indicator, IndicatorSource


class LLMAnalyzer:
    """Run at most one bounded LLM call and gracefully reject any failure."""

    def __init__(
        self,
        settings: LLMSettings | None = None,
        transport: LLMTransport | None = None,
    ) -> None:
        self.settings = settings or LLMSettings.from_environment()
        self._transport: LLMTransport | None = None

        if not self.settings.enabled or self.settings.api_key is None:
            return
        try:
            self._transport = transport or AnthropicLLMClient(self.settings)
        except Exception:
            # Optional-provider setup must never disable local detection layers.
            self._transport = None

    @property
    def available(self) -> bool:
        return self._transport is not None

    def analyze(self, text: str) -> LLMAnalysisResult | None:
        """Return validated semantic evidence, or None on any provider failure."""
        if self._transport is None:
            return None
        bounded_text = text[: self.settings.max_chars]
        try:
            raw_response = self._transport.complete(bounded_text)
            return LLMAnalysisResult.model_validate_json(raw_response)
        except Exception:
            # Includes timeout, rate limiting, provider 5xx, network errors, and
            # malformed model output. Raw provider details are not exposed.
            return None


def indicator_for_analysis(analysis: LLMAnalysisResult) -> Indicator | None:
    """Create one aggregate LLM indicator from a validated positive signal."""
    for band in LLM_EVIDENCE_BANDS:
        if analysis.probability >= band.minimum_signal:
            explanations = [item.explanation for item in analysis.indicators[:2]]
            return Indicator(
                type="llm_social_engineering_signal",
                severity=band.severity,
                score=band.contribution,
                source=IndicatorSource.LLM,
                explanation=" ".join(explanations),
            )
    return None
