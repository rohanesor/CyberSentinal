import csv
import json
import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.detection.engine import DetectionEngine, detection_engine
from app.ml.classifier import MLPrediction, PhishingClassifier
from app.ml.config import TrainingConfig
from app.ml.preprocessing import DatasetValidationError, load_dataset
from app.ml.trainer import split_dataset, train_model
from app.main import app
from app.models import DetectionRequest

FIXTURE = Path(__file__).parent / "fixtures" / "ml_messages.csv"


@pytest.fixture(scope="module")
def trained_artifacts(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    output = tmp_path_factory.mktemp("ml-artifacts")
    model_path = output / "model.joblib"
    metadata_path = output / "metadata.json"
    train_model(
        FIXTURE,
        model_path=model_path,
        metadata_path=metadata_path,
        dataset_name="Synthetic unit-test fixture",
        dataset_source="backend/tests/fixtures/ml_messages.csv",
        config=TrainingConfig(
            min_document_frequency=1,
            word_max_features=1_000,
            character_max_features=1_000,
        ),
    )
    return model_path, metadata_path


def _write_csv(path: Path, rows: list[tuple[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["text", "label"])
        writer.writerows(rows)


def test_dataset_loader_accepts_valid_samples() -> None:
    dataset = load_dataset(FIXTURE)

    assert len(dataset.texts) == 20
    assert dataset.benign_count == 10
    assert dataset.phishing_count == 10


def test_dataset_loader_removes_empty_text(tmp_path: Path) -> None:
    path = tmp_path / "empty.csv"
    _write_csv(
        path,
        [
            ("", "phishing"),
            ("ordinary project update", "benign"),
            ("verify your password", "phishing"),
        ],
    )

    dataset = load_dataset(path)
    assert dataset.empty_rows_removed == 1
    assert len(dataset.texts) == 2


def test_dataset_loader_rejects_unknown_label(tmp_path: Path) -> None:
    path = tmp_path / "unknown.csv"
    _write_csv(path, [("some text", "maybe")])

    with pytest.raises(DatasetValidationError, match="Unknown label"):
        load_dataset(path)


def test_dataset_loader_removes_exact_normalized_duplicates(tmp_path: Path) -> None:
    path = tmp_path / "duplicates.csv"
    _write_csv(
        path,
        [
            ("Verify your password", "phishing"),
            ("  VERIFY   YOUR PASSWORD  ", "phishing"),
            ("Team meeting tomorrow", "benign"),
        ],
    )

    dataset = load_dataset(path)
    assert dataset.duplicate_rows_removed == 1
    assert len(dataset.texts) == 2


def test_stratified_split_preserves_both_classes() -> None:
    dataset = load_dataset(FIXTURE)
    _, _, train_labels, test_labels = split_dataset(
        dataset,
        TrainingConfig(min_document_frequency=1),
    )

    assert set(train_labels) == {0, 1}
    assert set(test_labels) == {0, 1}


def test_training_produces_model_and_metadata(
    trained_artifacts: tuple[Path, Path],
) -> None:
    model_path, metadata_path = trained_artifacts

    assert model_path.is_file()
    assert model_path.stat().st_size > 0
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    assert metadata["training_samples"] == 16
    assert metadata["test_samples"] == 4
    for metric in ("accuracy", "precision", "recall", "f1"):
        assert 0 <= metadata[metric] <= 1


def test_model_reloads_and_probabilities_are_valid(
    trained_artifacts: tuple[Path, Path],
) -> None:
    classifier = PhishingClassifier(trained_artifacts[0])
    assert classifier.load() is True

    phishing = classifier.predict("Urgent verify your password immediately")
    benign = classifier.predict("The project meeting is tomorrow afternoon")
    assert 0 <= phishing.phishing_probability <= 1
    assert 0 <= benign.phishing_probability <= 1


def test_prediction_is_deterministic(trained_artifacts: tuple[Path, Path]) -> None:
    classifier = PhishingClassifier(trained_artifacts[0])
    classifier.load()
    text = "Confirm your account credentials now"

    assert classifier.predict(text) == classifier.predict(text)


def test_ml_indicator_and_metadata_appear_when_model_runs() -> None:
    class CertainPhishingClassifier:
        available = True

        def predict(self, text: str) -> MLPrediction:
            return MLPrediction(predicted_class=1, phishing_probability=0.95)

    result = DetectionEngine(CertainPhishingClassifier()).analyze(  # type: ignore[arg-type]
        DetectionRequest(text="A statistically suspicious message")
    )
    ml_indicators = [item for item in result.indicators if item.source.value == "ML"]

    assert result.analysis.ml_used is True
    assert len(ml_indicators) == 1
    assert ml_indicators[0].type == "ml_phishing_probability"
    assert result.risk_level.value != "CRITICAL"


def test_missing_model_skips_ml_and_keeps_heuristics(tmp_path: Path) -> None:
    classifier = PhishingClassifier(tmp_path / "missing.joblib")
    assert classifier.load() is False

    result = DetectionEngine(classifier).analyze(
        DetectionRequest(text="Urgent: verify your password immediately")
    )

    assert result.analysis.ml_used is False
    assert "credential_harvesting" in {item.type for item in result.indicators}


def test_api_continues_when_model_artifact_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = PhishingClassifier(tmp_path / "missing-api-model.joblib")
    missing.load()
    monkeypatch.setattr(detection_engine, "classifier", missing)

    response = TestClient(app).post(
        "/api/v1/analyze",
        json={"text": "Urgent: verify your password immediately"},
    )

    assert response.status_code == 200
    assert response.json()["analysis"]["ml_used"] is False


def test_url_only_request_does_not_invoke_text_classifier() -> None:
    class RecordingClassifier:
        available = True
        calls = 0

        def predict(self, text: str) -> MLPrediction:
            self.calls += 1
            return MLPrediction(predicted_class=1, phishing_probability=0.99)

    classifier = RecordingClassifier()
    result = DetectionEngine(classifier).analyze(  # type: ignore[arg-type]
        DetectionRequest(url="http://192.168.1.2/login")
    )

    assert classifier.calls == 0
    assert result.analysis.ml_used is False
    assert result.analysis.url_analyzed is True


def test_inference_does_not_open_network_connections(
    trained_artifacts: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    def reject_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("ML inference attempted an outbound connection")

    monkeypatch.setattr(socket, "create_connection", reject_network)
    classifier = PhishingClassifier(trained_artifacts[0])
    classifier.load()

    prediction = classifier.predict("Please review this untrusted http://example.test text")
    assert 0 <= prediction.phishing_probability <= 1
