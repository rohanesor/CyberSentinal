"""Safe text preprocessing and dataset ingestion for the ML pipeline."""

import csv
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from app.detection.normalizer import normalize_text

LABEL_ALIASES: Final[dict[str, int]] = {
    "0": 0,
    "benign": 0,
    "legitimate": 0,
    "safe": 0,
    "safe email": 0,
    "1": 1,
    "phishing": 1,
    "phishing email": 1,
}


class DatasetValidationError(ValueError):
    """Raised when dataset content cannot be safely normalized."""


@dataclass(frozen=True)
class Dataset:
    texts: list[str]
    labels: list[int]
    source_rows: int
    empty_rows_removed: int
    duplicate_rows_removed: int
    conflicting_text_groups_removed: int

    @property
    def benign_count(self) -> int:
        return self.labels.count(0)

    @property
    def phishing_count(self) -> int:
        return self.labels.count(1)


def preprocess_text(text: str) -> str:
    """Normalize untrusted text for TF-IDF without interpreting or executing it."""
    return normalize_text(unicodedata.normalize("NFKC", text))


def _normalize_label(raw_label: str | None, row_number: int) -> int:
    if raw_label is None or not raw_label.strip():
        raise DatasetValidationError(f"Missing label at CSV row {row_number}.")
    normalized = raw_label.strip().casefold()
    try:
        return LABEL_ALIASES[normalized]
    except KeyError as exc:
        raise DatasetValidationError(
            f"Unknown label {raw_label!r} at CSV row {row_number}."
        ) from exc


def load_dataset(
    path: str | Path,
    *,
    text_column: str = "text",
    label_column: str = "label",
) -> Dataset:
    """Load, validate, clean, and exact-deduplicate a labeled CSV dataset.

    Blank text records are removed. Missing and unknown labels are rejected.
    Same-label duplicates retain their first record; ambiguously labeled duplicate
    groups are removed entirely before splitting to prevent leakage.
    """
    csv.field_size_limit(sys.maxsize)
    seen: dict[str, tuple[str, int] | None] = {}
    source_rows = empty_rows = duplicate_rows = conflicting_groups = 0

    with Path(path).open(encoding="utf-8", errors="replace", newline="") as stream:
        reader = csv.DictReader(stream)
        fields = set(reader.fieldnames or [])
        required = {text_column, label_column}
        if not required <= fields:
            missing = ", ".join(sorted(required - fields))
            raise DatasetValidationError(f"Dataset is missing required columns: {missing}.")

        for row_number, row in enumerate(reader, start=2):
            source_rows += 1
            label = _normalize_label(row.get(label_column), row_number)
            raw_text = row.get(text_column)
            if raw_text is None or not raw_text.strip():
                empty_rows += 1
                continue

            cleaned_text = raw_text.strip()
            deduplication_key = preprocess_text(cleaned_text)
            if deduplication_key not in seen:
                seen[deduplication_key] = (cleaned_text, label)
                continue

            existing = seen[deduplication_key]
            if existing is None:
                duplicate_rows += 1
            elif existing[1] == label:
                duplicate_rows += 1
            else:
                # Remove both the retained record and the conflicting record.
                seen[deduplication_key] = None
                duplicate_rows += 2
                conflicting_groups += 1

    retained = [record for record in seen.values() if record is not None]
    texts = [record[0] for record in retained]
    labels = [record[1] for record in retained]
    if not texts:
        raise DatasetValidationError("Dataset contains no usable text records.")
    if set(labels) != {0, 1}:
        raise DatasetValidationError("Dataset must contain both benign and phishing samples.")

    return Dataset(
        texts=texts,
        labels=labels,
        source_rows=source_rows,
        empty_rows_removed=empty_rows,
        duplicate_rows_removed=duplicate_rows,
        conflicting_text_groups_removed=conflicting_groups,
    )
