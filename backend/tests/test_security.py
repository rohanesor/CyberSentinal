import json
import math
import random
import re
import socket
import time
from pathlib import Path

import joblib
import pytest
from fastapi.testclient import TestClient

from app.detection.engine import DetectionEngine
from app.detection.fusion import fuse_risk
from app.llm.analyzer import LLMAnalyzer
from app.llm.config import LLMSettings
from app.main import app
from app.ml.classifier import MLPrediction, PhishingClassifier
from app.ml.config import DEFAULT_MODEL_PATH
from app.models import DetectionRequest, IndicatorSeverity, IndicatorSource, RiskLevel
from app.models.requests import MAX_TEXT_CHARS

client = TestClient(app)
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_MODEL_SHA256 = "87dac6c5a2572f1caf630b2dd4be7cdd650707f820ca9655e1baf788c13a6e1c"


class UnavailableClassifier:
    available = False


class UnavailableLLM:
    available = False


def test_ssrf_targets_are_never_resolved_or_connected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reject_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("Detection attempted network access")

    monkeypatch.setattr(socket, "getaddrinfo", reject_network)
    monkeypatch.setattr(socket, "create_connection", reject_network)
    monkeypatch.setattr(socket.socket, "connect", reject_network)
    engine = DetectionEngine(UnavailableClassifier(), UnavailableLLM())  # type: ignore[arg-type]

    for url in (
        "http://127.0.0.1",
        "http://localhost",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1",
        "http://192.168.1.1",
    ):
        result = engine.analyze(DetectionRequest(url=url))
        assert result.analysis.url_analyzed is True
        assert result.analysis.ml_used is False
        assert result.analysis.llm_used is False


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"text": None},
        {"url": None},
        {"text": []},
        {"text": {}},
        {"url": ["https://example.com"]},
        {"text": "hello", "unexpected": "field"},
        {"text": "   "},
    ],
)
def test_json_type_and_field_abuse_returns_safe_422(payload: object) -> None:
    response = client.post("/api/v1/analyze", json=payload)

    assert response.status_code == 422
    assert "Traceback" not in response.text
    assert str(REPOSITORY_ROOT) not in response.text


def test_extremely_nested_json_is_rejected_without_details_leak() -> None:
    nested: object = "value"
    for _ in range(100):
        nested = {"nested": nested}
    response = client.post("/api/v1/analyze", json={"text": nested})

    assert response.status_code == 422
    assert "Traceback" not in response.text


@pytest.mark.parametrize(
    ("content", "content_type"),
    [
        (b'{"text":', "application/json"),
        (b"not json", "application/json"),
        (b'{"text":"hello"}', "text/plain"),
        (b"not json", None),
    ],
)
def test_malformed_or_mislabeled_bodies_fail_safely(
    content: bytes, content_type: str | None
) -> None:
    headers = {"content-type": content_type} if content_type else {}
    response = client.post("/api/v1/analyze", content=content, headers=headers)

    assert 400 <= response.status_code < 500
    assert "Traceback" not in response.text
    assert "ANTHROPIC_API_KEY" not in response.text


def test_valid_json_without_content_type_is_rejected() -> None:
    response = client.post(
        "/api/v1/analyze",
        content=b'{"text":"ordinary meeting reminder"}',
    )

    assert response.status_code == 415
    assert response.json() == {"detail": "Content-Type must be application/json."}


def test_correct_json_content_type_still_works() -> None:
    response = client.post(
        "/api/v1/analyze",
        content=b'{"text":"ordinary meeting reminder"}',
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 200


def test_oversized_text_is_rejected_before_detection() -> None:
    response = client.post(
        "/api/v1/analyze",
        json={"text": "A" * (MAX_TEXT_CHARS + 1)},
    )

    assert response.status_code == 422
    assert "Traceback" not in response.text


def test_maximum_text_size_remains_bounded_without_optional_models() -> None:
    started = time.perf_counter()
    result = DetectionEngine(  # type: ignore[arg-type]
        UnavailableClassifier(), UnavailableLLM()
    ).analyze(DetectionRequest(text="routine " * 12_000))
    elapsed = time.perf_counter() - started

    assert 0 <= result.risk_score <= 100
    assert elapsed < 5


def test_one_character_input_is_valid_and_bounded() -> None:
    result = DetectionEngine(  # type: ignore[arg-type]
        UnavailableClassifier(), UnavailableLLM()
    ).analyze(DetectionRequest(text="x"))

    assert result.risk_score == 0


def test_extremely_long_url_is_rejected() -> None:
    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com/" + "a" * 5_000},
    )

    assert response.status_code == 422


def test_many_query_parameters_are_bounded_and_flagged() -> None:
    query = "&".join(f"p{i}=x" for i in range(100))
    result = DetectionEngine(  # type: ignore[arg-type]
        UnavailableClassifier(), UnavailableLLM()
    ).analyze(DetectionRequest(url=f"https://example.com/login?{query}"))

    assert "suspicious_url_structure" in {item.type for item in result.indicators}
    assert 0 <= result.risk_score <= 100


def test_corrupted_model_artifact_disables_ml(tmp_path: Path) -> None:
    artifact = tmp_path / "corrupted.joblib"
    artifact.write_bytes(b"not a trusted joblib artifact")
    classifier = PhishingClassifier(artifact)

    assert classifier.load() is False
    assert classifier.available is False


def test_incompatible_model_artifact_disables_ml(tmp_path: Path) -> None:
    artifact = tmp_path / "incompatible.joblib"
    joblib.dump({"not": "a classifier"}, artifact)
    classifier = PhishingClassifier(artifact)

    assert classifier.load() is False


def test_model_load_exception_disables_ml(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fail_load(path: object) -> object:
        raise RuntimeError("simulated loader failure")

    monkeypatch.setattr("app.ml.classifier.joblib.load", fail_load)
    classifier = PhishingClassifier(tmp_path / "model.joblib")

    assert classifier.load() is False


@pytest.mark.parametrize("error", [TypeError("vectorizer failed"), RuntimeError("predict failed")])
def test_prediction_failures_preserve_heuristics_and_truthful_metadata(
    error: Exception,
) -> None:
    class FailingClassifier:
        available = True

        def predict(self, text: str) -> MLPrediction:
            raise error

    result = DetectionEngine(  # type: ignore[arg-type]
        FailingClassifier(), UnavailableLLM()
    ).analyze(DetectionRequest(text="Urgent: verify your password immediately."))

    assert result.analysis.ml_used is False
    assert "credential_harvesting" in {item.type for item in result.indicators}


class FixedClassifier:
    available = True

    def predict(self, text: str) -> MLPrediction:
        return MLPrediction(predicted_class=1, phishing_probability=0.95)


class FixedLLM:
    available = True

    def analyze(self, text: str) -> object:
        from app.llm.schemas import LLMAnalysisResult

        return LLMAnalysisResult.model_validate(
            {
                "risk_signal": "HIGH",
                "probability": 0.95,
                "indicators": [
                    {
                        "type": "social_engineering",
                        "severity": "HIGH",
                        "explanation": "The message pressures the recipient to disclose credentials.",
                    }
                ],
                "summary": "Social-engineering intent was detected.",
            }
        )


def test_indicator_and_source_invariants_across_all_layers() -> None:
    result = DetectionEngine(FixedClassifier(), FixedLLM()).analyze(  # type: ignore[arg-type]
        DetectionRequest(text="Urgent: verify your password immediately.")
    )

    assert {item.source for item in result.indicators} == {
        IndicatorSource.HEURISTIC,
        IndicatorSource.ML,
        IndicatorSource.LLM,
    }
    for indicator in result.indicators:
        assert indicator.type.strip()
        assert indicator.severity in IndicatorSeverity
        assert math.isfinite(indicator.score) and indicator.score >= 0
        assert indicator.source in IndicatorSource
        assert indicator.explanation.strip()


def test_metadata_reports_successful_layers_truthfully() -> None:
    result = DetectionEngine(FixedClassifier(), FixedLLM()).analyze(  # type: ignore[arg-type]
        DetectionRequest(text="ordinary content")
    )

    assert result.analysis.heuristics_used is True
    assert result.analysis.ml_used is True
    assert result.analysis.llm_used is True


def test_fusion_score_invariants_for_random_valid_inputs() -> None:
    generator = random.Random(42)
    for _ in range(500):
        heuristic = generator.uniform(0, 100)
        ml = generator.random()
        llm = generator.random()
        result = fuse_risk(
            heuristic_score=heuristic,
            heuristic_indicators=[],
            ml_probability=ml,
            ml_available=True,
            text_analyzed=True,
            url_analyzed=False,
            llm_signal=llm,
            llm_available=True,
        )
        assert math.isfinite(result.final_score)
        assert 0 <= result.final_score <= 100


@pytest.mark.parametrize("heuristic", [0, 20, 49, 50, 75, 100])
def test_fusion_is_monotonic_for_ml_and_llm(heuristic: float) -> None:
    previous = -1.0
    for ml in (0.0, 0.49, 0.50, 0.69, 0.70, 0.89, 0.90, 1.0):
        previous_llm = -1.0
        for llm in (0.0, 0.50, 0.70, 0.90, 1.0):
            result = fuse_risk(
                heuristic_score=heuristic,
                heuristic_indicators=[],
                ml_probability=ml,
                ml_available=True,
                text_analyzed=True,
                url_analyzed=False,
                llm_signal=llm,
                llm_available=True,
            )
            assert result.final_score >= previous_llm
            previous_llm = result.final_score
        ml_only = fuse_risk(
            heuristic_score=heuristic,
            heuristic_indicators=[],
            ml_probability=ml,
            ml_available=True,
            text_analyzed=True,
            url_analyzed=False,
        ).final_score
        assert ml_only >= previous
        previous = ml_only


def test_strong_heuristics_are_not_erased_by_weak_models() -> None:
    result = fuse_risk(
        heuristic_score=70,
        heuristic_indicators=[],
        ml_probability=0.1,
        ml_available=True,
        text_analyzed=True,
        url_analyzed=False,
        llm_signal=0.1,
        llm_available=True,
    )

    assert result.final_score == 70
    assert result.risk_level is RiskLevel.HIGH


def test_optional_models_cannot_create_critical_without_strong_heuristics() -> None:
    result = fuse_risk(
        heuristic_score=49,
        heuristic_indicators=[],
        ml_probability=1.0,
        ml_available=True,
        text_analyzed=True,
        url_analyzed=False,
        llm_signal=1.0,
        llm_available=True,
    )

    assert result.final_score == 74
    assert result.risk_level is RiskLevel.HIGH


def test_provider_error_details_do_not_reach_result() -> None:
    class FailingTransport:
        def complete(self, text: str) -> str:
            raise RuntimeError("provider secret token and internal host details")

    settings = LLMSettings(
        enabled=True,
        api_key="dummy-test-value",
        model="test-model",
        timeout_seconds=1,
        max_chars=100,
    )
    analyzer = LLMAnalyzer(settings, FailingTransport())
    result = DetectionEngine(UnavailableClassifier(), analyzer).analyze(  # type: ignore[arg-type]
        DetectionRequest(text="ordinary content")
    )

    serialized = result.model_dump_json()
    assert result.analysis.llm_used is False
    assert "provider secret" not in serialized
    assert "internal host" not in serialized


def test_production_source_contains_no_obvious_embedded_secret_patterns() -> None:
    production_files = list((REPOSITORY_ROOT / "backend" / "app").rglob("*.py"))
    content = "\n".join(path.read_text(encoding="utf-8") for path in production_files)

    assert re.search("sk-" + r"ant-[A-Za-z0-9_-]{16,}", content) is None
    assert re.search("AKIA" + r"[A-Z0-9]{16}", content) is None
    assert "BEGIN " + "PRIVATE KEY" not in content


def test_model_artifact_is_fixed_trusted_application_asset() -> None:
    import hashlib

    assert DEFAULT_MODEL_PATH.is_file()
    assert DEFAULT_MODEL_PATH.resolve().is_relative_to(
        (REPOSITORY_ROOT / "backend" / "app" / "ml" / "artifacts").resolve()
    )
    digest = hashlib.sha256(DEFAULT_MODEL_PATH.read_bytes()).hexdigest()
    assert digest == EXPECTED_MODEL_SHA256

    response = client.post(
        "/api/v1/analyze",
        json={"text": "hello", "model_path": "/tmp/untrusted.joblib"},
    )
    assert response.status_code == 422
