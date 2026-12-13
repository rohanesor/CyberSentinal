"""HTTP-only client for the canonical CyberSentinel detection API."""

import json
import math
import socket
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

DEFAULT_API_URL = "http://localhost:8000"
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 2_000_000


class APIClientError(Exception):
    """A safe, user-facing API communication error."""


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request: Request, *args: object, **kwargs: object) -> None:
        return None


def normalize_api_url(value: str) -> str:
    candidate = value.strip().rstrip("/")
    parsed = urlsplit(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise APIClientError("CyberSentinel API URL must be a complete HTTP(S) URL.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise APIClientError("CyberSentinel API URL contains unsupported components.")
    return candidate


def _safe_validation_detail(body: bytes) -> str | None:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    detail = payload.get("detail") if isinstance(payload, dict) else None
    if isinstance(detail, str) and detail.strip():
        return detail.strip()
    if isinstance(detail, list) and detail and isinstance(detail[0], dict):
        message = detail[0].get("msg")
        if isinstance(message, str) and message.strip():
            return message.strip()
    return None


def validate_detection_response(payload: Any) -> dict[str, Any]:
    """Validate only the canonical fields required by this external client."""
    if not isinstance(payload, dict):
        raise APIClientError("Invalid response received from CyberSentinel API.")

    risk_level = payload.get("risk_level")
    verdict = payload.get("verdict")
    score = payload.get("risk_score")
    summary = payload.get("summary")
    indicators = payload.get("indicators")
    analysis = payload.get("analysis")
    if risk_level not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        raise APIClientError("Invalid response received from CyberSentinel API.")
    if verdict not in {"SAFE", "SUSPICIOUS", "PHISHING", "UNKNOWN"}:
        raise APIClientError("Invalid response received from CyberSentinel API.")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise APIClientError("Invalid response received from CyberSentinel API.")
    if not math.isfinite(float(score)) or not 0 <= float(score) <= 100:
        raise APIClientError("Invalid response received from CyberSentinel API.")
    if not isinstance(summary, str) or not summary.strip():
        raise APIClientError("Invalid response received from CyberSentinel API.")
    if not isinstance(indicators, list) or not isinstance(analysis, dict):
        raise APIClientError("Invalid response received from CyberSentinel API.")

    for indicator in indicators:
        if not isinstance(indicator, dict):
            raise APIClientError("Invalid response received from CyberSentinel API.")
        indicator_score = indicator.get("score")
        if (
            not isinstance(indicator.get("type"), str)
            or not indicator["type"].strip()
            or indicator.get("severity") not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
            or indicator.get("source") not in {"HEURISTIC", "ML", "LLM"}
            or isinstance(indicator_score, bool)
            or not isinstance(indicator_score, (int, float))
            or not math.isfinite(float(indicator_score))
            or float(indicator_score) < 0
            or not isinstance(indicator.get("explanation"), str)
            or not indicator["explanation"].strip()
        ):
            raise APIClientError("Invalid response received from CyberSentinel API.")

    for field in (
        "text_analyzed",
        "url_analyzed",
        "heuristics_used",
        "ml_used",
        "llm_used",
    ):
        if type(analysis.get(field)) is not bool:
            raise APIClientError("Invalid response received from CyberSentinel API.")
    return payload


@dataclass(frozen=True)
class APIClient:
    base_url: str = DEFAULT_API_URL
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        object.__setattr__(self, "base_url", normalize_api_url(self.base_url))
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise APIClientError("CyberSentinel API timeout must be positive.")

    def analyze(self, *, text: str | None = None, url: str | None = None) -> dict[str, Any]:
        payload: dict[str, str] = {}
        if text is not None and text.strip():
            payload["text"] = text
        if url is not None and url.strip():
            payload["url"] = url
        if not payload:
            raise APIClientError("At least one meaningful input is required.")

        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = Request(
            f"{self.base_url}/api/v1/analyze",
            data=body,
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            method="POST",
        )
        opener = build_opener(_NoRedirects)
        try:
            with opener.open(request, timeout=self.timeout_seconds) as response:
                raw_response = response.read(MAX_RESPONSE_BYTES + 1)
        except HTTPError as error:
            error_body = error.read(64_000)
            if error.code in {400, 415, 422}:
                detail = _safe_validation_detail(error_body)
                raise APIClientError(detail or "The submitted content could not be analyzed.") from None
            if error.code == 413:
                raise APIClientError("Input is too large.") from None
            if error.code == 429:
                raise APIClientError("CyberSentinel API rate limit reached.") from None
            if error.code >= 500:
                raise APIClientError("CyberSentinel API returned an internal error.") from None
            if 300 <= error.code < 400:
                raise APIClientError("CyberSentinel API redirect was refused.") from None
            raise APIClientError("CyberSentinel API rejected the request.") from None
        except (socket.timeout, TimeoutError):
            raise APIClientError("CyberSentinel API request timed out.") from None
        except URLError as error:
            if isinstance(error.reason, (socket.timeout, TimeoutError)):
                raise APIClientError("CyberSentinel API request timed out.") from None
            raise APIClientError("Unable to reach CyberSentinel API.") from None
        except OSError:
            raise APIClientError("Unable to reach CyberSentinel API.") from None

        if len(raw_response) > MAX_RESPONSE_BYTES:
            raise APIClientError("Invalid response received from CyberSentinel API.")
        try:
            parsed = json.loads(raw_response.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise APIClientError("Invalid response received from CyberSentinel API.") from None
        return validate_detection_response(parsed)
