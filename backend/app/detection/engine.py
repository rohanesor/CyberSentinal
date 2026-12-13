"""Orchestration for the local, deterministic detection pipeline."""

from app.detection.fusion import fuse_risk
from app.detection.normalizer import normalize_text
from app.detection.scoring import calculate_score
from app.detection.text_rules import analyze_text
from app.detection.url_rules import analyze_url
from app.llm import LLMAnalyzer, indicator_for_analysis
from app.ml import PhishingClassifier, indicator_for_prediction, text_classifier
from app.models import AnalysisMetadata, DetectionRequest, DetectionResponse, Indicator

semantic_analyzer = LLMAnalyzer()


class DetectionEngine:
    """Coordinate normalization, independent rules, and explainable scoring."""

    def __init__(
        self,
        classifier: PhishingClassifier = text_classifier,
        llm_analyzer: LLMAnalyzer = semantic_analyzer,
    ) -> None:
        self.classifier = classifier
        self.llm_analyzer = llm_analyzer

    def analyze(self, request: DetectionRequest) -> DetectionResponse:
        heuristic_indicators: list[Indicator] = []
        ml_indicators: list[Indicator] = []
        llm_indicators: list[Indicator] = []
        text_analyzed = request.text is not None
        url_analyzed = request.url is not None
        ml_used = False
        ml_probability: float | None = None
        llm_used = False
        llm_signal: float | None = None

        if request.text is not None:
            normalized_text = normalize_text(request.text)
            heuristic_indicators.extend(analyze_text(normalized_text))
            if self.classifier.available:
                try:
                    prediction = self.classifier.predict(normalized_text)
                except Exception:
                    # Optional ML failures must not disable deterministic analysis.
                    pass
                else:
                    ml_used = True
                    ml_probability = prediction.phishing_probability
                    ml_indicator = indicator_for_prediction(prediction)
                    if ml_indicator is not None:
                        ml_indicators.append(ml_indicator)
            if self.llm_analyzer.available:
                semantic_analysis = self.llm_analyzer.analyze(normalized_text)
                if semantic_analysis is not None:
                    llm_used = True
                    llm_signal = semantic_analysis.probability
                    llm_indicator = indicator_for_analysis(semantic_analysis)
                    if llm_indicator is not None:
                        llm_indicators.append(llm_indicator)
        if request.url is not None:
            heuristic_indicators.extend(analyze_url(str(request.url)))

        heuristic_score = calculate_score(
            [indicator.score for indicator in heuristic_indicators]
        )
        fusion = fuse_risk(
            heuristic_score=heuristic_score,
            heuristic_indicators=heuristic_indicators,
            ml_probability=ml_probability,
            ml_available=ml_used,
            text_analyzed=text_analyzed,
            url_analyzed=url_analyzed,
            llm_signal=llm_signal,
            llm_available=llm_used,
        )
        indicators = heuristic_indicators + ml_indicators + llm_indicators

        return DetectionResponse(
            risk_level=fusion.risk_level,
            risk_score=fusion.final_score,
            confidence=0.0,
            verdict=fusion.verdict,
            summary=fusion.explanation,
            indicators=indicators,
            analysis=AnalysisMetadata(
                text_analyzed=text_analyzed,
                url_analyzed=url_analyzed,
                heuristics_used=True,
                ml_used=ml_used,
                llm_used=llm_used,
            ),
        )


detection_engine = DetectionEngine()
