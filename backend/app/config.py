"""Environment-based application configuration.

Secrets must be supplied at runtime and must never be committed to source.
"""

from dataclasses import dataclass, field
from os import getenv

DEFAULT_CORS_ORIGINS = (
    "http://localhost:8080",
    "http://127.0.0.1:8080",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
)


def _cors_origins_from_environment() -> tuple[str, ...]:
    raw = getenv("CYBERSENTINEL_CORS_ORIGINS")
    if raw is None:
        return DEFAULT_CORS_ORIGINS
    origins = tuple(origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip())
    if "*" in origins:
        raise ValueError("CYBERSENTINEL_CORS_ORIGINS must list explicit origins.")
    return origins


@dataclass(frozen=True)
class Settings:
    environment: str = getenv("CYBERSENTINEL_ENV", "development")
    cors_allowed_origins: tuple[str, ...] = field(
        default_factory=_cors_origins_from_environment
    )


settings = Settings()
