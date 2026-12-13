"""Reproducible offline training entry point for the phishing text model."""

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

from app.ml.config import (
    DEFAULT_METADATA_PATH,
    DEFAULT_MODEL_PATH,
    DEFAULT_TRAINING_CONFIG,
    TrainingConfig,
)
from app.ml.preprocessing import Dataset, load_dataset, preprocess_text

DEFAULT_DATASET_PATH = Path(__file__).resolve().parents[2] / "data" / "Phishing_Email.csv"


@dataclass(frozen=True)
class TrainingResult:
    metadata: dict[str, Any]
    model_path: Path
    metadata_path: Path


def split_dataset(
    dataset: Dataset, config: TrainingConfig
) -> tuple[list[str], list[str], list[int], list[int]]:
    """Create a fixed, stratified holdout split after deduplication."""
    return train_test_split(
        dataset.texts,
        dataset.labels,
        test_size=config.test_size,
        random_state=config.random_state,
        stratify=dataset.labels,
    )


def build_pipeline(config: TrainingConfig, *, class_weight: str | None) -> Pipeline:
    """Build bounded word/character TF-IDF features and logistic regression."""
    features = FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    preprocessor=preprocess_text,
                    lowercase=False,
                    ngram_range=config.word_ngram_range,
                    min_df=config.min_document_frequency,
                    max_features=config.word_max_features,
                    sublinear_tf=True,
                ),
            ),
            (
                "character",
                TfidfVectorizer(
                    preprocessor=preprocess_text,
                    lowercase=False,
                    analyzer="char_wb",
                    ngram_range=config.character_ngram_range,
                    min_df=config.min_document_frequency,
                    max_features=config.character_max_features,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    classifier = LogisticRegression(
        solver="liblinear",
        max_iter=config.max_iterations,
        random_state=config.random_state,
        class_weight=class_weight,
    )
    return Pipeline([("features", features), ("classifier", classifier)])


def train_model(
    dataset_path: str | Path,
    *,
    model_path: str | Path = DEFAULT_MODEL_PATH,
    metadata_path: str | Path = DEFAULT_METADATA_PATH,
    dataset_name: str,
    dataset_source: str,
    text_column: str = "text",
    label_column: str = "label",
    config: TrainingConfig = DEFAULT_TRAINING_CONFIG,
) -> TrainingResult:
    """Train, evaluate on held-out data, and persist trusted local artifacts."""
    dataset = load_dataset(
        dataset_path,
        text_column=text_column,
        label_column=label_column,
    )
    majority = max(dataset.benign_count, dataset.phishing_count)
    minority = min(dataset.benign_count, dataset.phishing_count)
    class_ratio = majority / minority
    class_weight = (
        "balanced" if class_ratio >= config.imbalance_ratio_threshold else None
    )

    train_texts, test_texts, train_labels, test_labels = split_dataset(dataset, config)
    pipeline = build_pipeline(config, class_weight=class_weight)
    pipeline.fit(train_texts, train_labels)
    predictions = pipeline.predict(test_texts)

    precision, recall, f1, _ = precision_recall_fscore_support(
        test_labels,
        predictions,
        average="binary",
        pos_label=1,
        zero_division=0,
    )
    matrix = confusion_matrix(test_labels, predictions, labels=[0, 1]).tolist()
    metadata: dict[str, Any] = {
        "model_type": "Combined word/character TF-IDF + Logistic Regression",
        "dataset": dataset_name,
        "dataset_source": dataset_source,
        "random_state": config.random_state,
        "test_split": config.test_size,
        "total_samples": len(dataset.texts),
        "source_rows": dataset.source_rows,
        "empty_rows_removed": dataset.empty_rows_removed,
        "duplicate_rows_removed": dataset.duplicate_rows_removed,
        "conflicting_text_groups_removed": dataset.conflicting_text_groups_removed,
        "benign_samples": dataset.benign_count,
        "phishing_samples": dataset.phishing_count,
        "class_ratio_majority_to_minority": class_ratio,
        "class_weight": class_weight,
        "training_samples": len(train_texts),
        "test_samples": len(test_texts),
        "accuracy": float(accuracy_score(test_labels, predictions)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "confusion_matrix": {
            "labels": ["benign", "phishing"],
            "values": matrix,
        },
        "configuration": asdict(config),
    }

    output_model = Path(model_path)
    output_metadata = Path(metadata_path)
    output_model.parent.mkdir(parents=True, exist_ok=True)
    output_metadata.parent.mkdir(parents=True, exist_ok=True)
    # joblib artifacts are executable serialization and must only come from a
    # trusted training process; inference never accepts user-selected artifacts.
    joblib.dump(pipeline, output_model, compress=3)
    output_metadata.write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return TrainingResult(metadata, output_model, output_metadata)


def important_features(model_path: str | Path, limit: int = 20) -> dict[str, list[tuple[str, float]]]:
    """Return strongest linear features for trusted developer inspection."""
    pipeline: Pipeline = joblib.load(model_path)
    feature_names = pipeline.named_steps["features"].get_feature_names_out()
    coefficients = pipeline.named_steps["classifier"].coef_[0]
    ranked = coefficients.argsort()
    negative = [(str(feature_names[i]), float(coefficients[i])) for i in ranked[:limit]]
    positive = [(str(feature_names[i]), float(coefficients[i])) for i in ranked[-limit:][::-1]]
    return {"phishing": positive, "benign": negative}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Train the CyberSentinel text classifier")
    parser.add_argument("dataset", nargs="?", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--model-path", type=Path, default=DEFAULT_MODEL_PATH)
    parser.add_argument("--metadata-path", type=Path, default=DEFAULT_METADATA_PATH)
    parser.add_argument("--dataset-name", default="Kaggle Phishing Email Detection")
    parser.add_argument(
        "--dataset-source",
        default="https://www.kaggle.com/datasets/subhajournal/phishingemails",
    )
    parser.add_argument("--text-column", default="Email Text")
    parser.add_argument("--label-column", default="Email Type")
    parser.add_argument("--show-features", action="store_true")
    return parser


def main() -> int:
    args = _parser().parse_args()
    result = train_model(
        args.dataset,
        model_path=args.model_path,
        metadata_path=args.metadata_path,
        dataset_name=args.dataset_name,
        dataset_source=args.dataset_source,
        text_column=args.text_column,
        label_column=args.label_column,
    )
    print(json.dumps(result.metadata, indent=2, sort_keys=True))
    if args.show_features:
        print(json.dumps(important_features(result.model_path), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
