"""Load-once inference adapter for the trusted phishing text artifact."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

from app.ml.config import DEFAULT_MODEL_PATH, ML_EVIDENCE_BANDS
from app.models import Indicator, IndicatorSource


@dataclass(frozen=True)
class MLPrediction:
    predicted_class: int
    phishing_probability: float


class PhishingClassifier:
    """Provide deterministic inference from a trusted, pre-trained pipeline."""

    def __init__(self, model_path: str | Path = DEFAULT_MODEL_PATH) -> None:
        self.model_path = Path(model_path)
        self._pipeline: Any | None = None

    @property
    def available(self) -> bool:
        return self._pipeline is not None

    def load(self) -> bool:
        """Load once; a missing/unreadable artifact leaves ML safely disabled.

        joblib deserialization can execute code. The path is application
        configuration, never request input, and must point only to a trusted
        CyberSentinel training artifact.
        """
        if self._pipeline is not None:
            return True
        try:
            pipeline = joblib.load(self.model_path)
            if not all(
                hasattr(pipeline, attribute)
                for attribute in ("predict", "predict_proba", "classes_")
            ):
                raise ValueError("Artifact does not implement the classifier interface.")
            self._pipeline = pipeline
        except Exception as e:  # Model availability must never disable heuristics.
            import traceback
            traceback.print_exc()
            self._pipeline = None
        return self.available

    def predict(self, text: str) -> MLPrediction:
        """Return class and phishing-class probability for message text."""
        if self._pipeline is None:
            raise RuntimeError("The phishing text model is unavailable.")
        probabilities = self._pipeline.predict_proba([text])[0]
        classes = list(self._pipeline.classes_)
        phishing_probability = float(probabilities[classes.index(1)])
        predicted_class = int(self._pipeline.predict([text])[0])
        return MLPrediction(
            predicted_class=predicted_class,
            phishing_probability=min(max(phishing_probability, 0.0), 1.0),
        )


def indicator_for_prediction(prediction: MLPrediction) -> Indicator | None:
    """Map ML probability to bounded evidence without treating it as risk points."""
    for band in ML_EVIDENCE_BANDS:
        if prediction.phishing_probability >= band.minimum_probability:
            percentage = prediction.phishing_probability * 100
            return Indicator(
                type="ml_phishing_probability",
                severity=band.severity,
                score=band.score,
                source=IndicatorSource.ML,
                explanation=(
                    "The trained text classifier assigns a "
                    f"{percentage:.1f}% ML probability that this message resembles "
                    "phishing. This is statistical evidence, not a definitive verdict."
                ),
            )
    return None
