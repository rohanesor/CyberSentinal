"""Lightweight statistical text classification for CyberSentinel."""

from app.ml.classifier import MLPrediction, PhishingClassifier, indicator_for_prediction

text_classifier = PhishingClassifier()
text_classifier.load()

__all__ = [
    "MLPrediction",
    "PhishingClassifier",
    "indicator_for_prediction",
    "text_classifier",
]
