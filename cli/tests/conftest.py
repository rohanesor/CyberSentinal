from typing import Any

import pytest


def detection_response(
    *,
    verdict: str = "SAFE",
    risk_level: str = "LOW",
    risk_score: float = 0,
) -> dict[str, Any]:
    return {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "confidence": 0.0,
        "verdict": verdict,
        "summary": "Canonical backend summary.",
        "indicators": [
            {
                "type": "urgency_language",
                "severity": "MEDIUM",
                "score": 15,
                "source": "HEURISTIC",
                "explanation": "The message pressures the recipient to act quickly.",
            }
        ] if risk_score else [],
        "analysis": {
            "text_analyzed": True,
            "url_analyzed": False,
            "heuristics_used": True,
            "ml_used": True,
            "llm_used": False,
        },
    }


@pytest.fixture
def safe_response() -> dict[str, Any]:
    return detection_response()


@pytest.fixture
def phishing_response() -> dict[str, Any]:
    return detection_response(verdict="PHISHING", risk_level="HIGH", risk_score=65)
