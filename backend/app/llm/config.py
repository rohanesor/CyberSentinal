"""Environment-based configuration and bounded evidence bands for semantic analysis."""

from dataclasses import dataclass
from os import getenv

from app.models import IndicatorSeverity

DEFAULT_MODEL = "claude-haiku-4-5"
DEFAULT_TIMEOUT_SECONDS = 8.0
DEFAULT_MAX_CHARS = 6_000
DEFAULT_MAX_TOKENS = 700


@dataclass(frozen=True)
class LLMEvidenceBand:
    minimum_signal: float
    contribution: float
    severity: IndicatorSeverity


LLM_EVIDENCE_BANDS: tuple[LLMEvidenceBand, ...] = (
    LLMEvidenceBand(0.90, 15, IndicatorSeverity.HIGH),
    LLMEvidenceBand(0.70, 10, IndicatorSeverity.HIGH),
    LLMEvidenceBand(0.50, 5, IndicatorSeverity.MEDIUM),
)


def _boolean(name: str, default: bool) -> bool:
    raw = getenv(name)
    if raw is None:
        return default
    return raw.strip().casefold() in {"1", "true", "yes", "on"}


def _positive_float(name: str, default: float) -> float:
    try:
        value = float(getenv(name, str(default)))
    except ValueError:
        return default
    return value if 0 < value <= 60 else default


def _positive_int(name: str, default: int) -> int:
    try:
        value = int(getenv(name, str(default)))
    except ValueError:
        return default
    return value if 0 < value <= 100_000 else default


def _key_from_ssm(parameter_name: str) -> str | None:
    """Read the Anthropic key from an SSM SecureString at cold start.

    Used on AWS so the key never sits in a plain Lambda environment variable.
    Any failure simply leaves the optional LLM layer disabled.
    """
    try:
        import boto3  # Provided by the AWS Lambda Python runtime.

        response = boto3.client("ssm").get_parameter(Name=parameter_name, WithDecryption=True)
        value = (response.get("Parameter", {}).get("Value") or "").strip()
        return value or None
    except Exception:
        return None


@dataclass(frozen=True)
class LLMSettings:
    enabled: bool
    api_key: str | None
    model: str
    timeout_seconds: float
    max_chars: int
    max_tokens: int = DEFAULT_MAX_TOKENS

    @classmethod
    def from_environment(cls) -> "LLMSettings":
        key = (getenv("ANTHROPIC_API_KEY") or "").strip() or None
        parameter_name = (getenv("CYBERSENTINEL_ANTHROPIC_KEY_PARAM") or "").strip()
        if key is None and parameter_name and _boolean("CYBERSENTINEL_LLM_ENABLED", False):
            key = _key_from_ssm(parameter_name)
        model = (getenv("CYBERSENTINEL_LLM_MODEL") or DEFAULT_MODEL).strip()
        return cls(
            enabled=_boolean("CYBERSENTINEL_LLM_ENABLED", False),
            api_key=key,
            model=model or DEFAULT_MODEL,
            timeout_seconds=_positive_float(
                "CYBERSENTINEL_LLM_TIMEOUT", DEFAULT_TIMEOUT_SECONDS
            ),
            max_chars=_positive_int("CYBERSENTINEL_LLM_MAX_CHARS", DEFAULT_MAX_CHARS),
        )
