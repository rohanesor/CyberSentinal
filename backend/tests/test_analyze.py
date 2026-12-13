import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.main import app
from app.models import DetectionResponse, Indicator

client = TestClient(app)


def test_analyze_accepts_text() -> None:
    response = client.post(
        "/api/v1/analyze",
        json={"text": "Verify your account immediately."},
    )

    assert response.status_code == 200
    result = DetectionResponse.model_validate(response.json())
    assert result.analysis.heuristics_used is True


def test_analyze_accepts_url() -> None:
    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com/login"},
    )

    assert response.status_code == 200
    DetectionResponse.model_validate(response.json())


def test_analyze_accepts_text_and_url() -> None:
    response = client.post(
        "/api/v1/analyze",
        json={
            "text": "Verify your account immediately.",
            "url": "https://example.com/login",
        },
    )

    assert response.status_code == 200
    DetectionResponse.model_validate(response.json())


def test_analyze_rejects_empty_request() -> None:
    response = client.post("/api/v1/analyze", json={})

    assert response.status_code == 422
    assert "At least one of text or url must be provided." in response.text


def test_analyze_rejects_whitespace_only_input() -> None:
    response = client.post("/api/v1/analyze", json={"text": "   "})

    assert response.status_code == 422


def test_indicator_rejects_negative_score() -> None:
    with pytest.raises(ValidationError):
        Indicator.model_validate(
            {
                "type": "credential_harvesting",
                "severity": "HIGH",
                "score": -1,
                "source": "HEURISTIC",
                "explanation": "The content requests account credentials.",
            }
        )


def test_analyze_response_has_canonical_schema() -> None:
    response = client.post("/api/v1/analyze", json={"text": "Hello"})

    assert response.status_code == 200
    assert set(response.json()) == {
        "risk_level",
        "risk_score",
        "confidence",
        "verdict",
        "summary",
        "indicators",
        "analysis",
    }
