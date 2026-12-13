"""Central, reproducible configuration for text-model training and inference."""

from dataclasses import dataclass
from pathlib import Path

from app.models import IndicatorSeverity

ML_PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_MODEL_PATH = ML_PACKAGE_DIR / "artifacts" / "phishing_text_model.joblib"
DEFAULT_METADATA_PATH = ML_PACKAGE_DIR / "artifacts" / "phishing_text_model.metadata.json"


@dataclass(frozen=True)
class TrainingConfig:
    random_state: int = 42
    test_size: float = 0.2
    word_ngram_range: tuple[int, int] = (1, 2)
    character_ngram_range: tuple[int, int] = (3, 5)
    min_document_frequency: int = 2
    word_max_features: int = 30_000
    character_max_features: int = 40_000
    max_iterations: int = 1_000
    imbalance_ratio_threshold: float = 2.0


@dataclass(frozen=True)
class MLEvidenceBand:
    minimum_probability: float
    score: float
    severity: IndicatorSeverity


# Probability is kept separate from the conservative risk contribution below.
ML_EVIDENCE_BANDS: tuple[MLEvidenceBand, ...] = (
    MLEvidenceBand(0.90, 25, IndicatorSeverity.CRITICAL),
    MLEvidenceBand(0.70, 15, IndicatorSeverity.HIGH),
    MLEvidenceBand(0.50, 5, IndicatorSeverity.MEDIUM),
)

DEFAULT_TRAINING_CONFIG = TrainingConfig()
