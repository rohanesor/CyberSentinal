"""Normalization utilities for deterministic text matching."""

import re
import unicodedata

_WHITESPACE = re.compile(r"\s+")
_PUNCTUATION_TRANSLATION = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2013": "-",
        "\u2014": "-",
    }
)


def normalize_text(text: str) -> str:
    """Return a matching form while leaving the caller's original text untouched."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = normalized.translate(_PUNCTUATION_TRANSLATION).casefold()
    return _WHITESPACE.sub(" ", normalized).strip()
