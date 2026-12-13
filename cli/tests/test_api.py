import json
import socket
from io import BytesIO
from typing import Any
from urllib.error import HTTPError, URLError

import pytest

from cybersentinel.api import APIClient, APIClientError, validate_detection_response
from conftest import detection_response


class FakeResponse:
    def __init__(self, payload: object) -> None:
        self.body = json.dumps(payload).encode("utf-8")

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, limit: int = -1) -> bytes:
        return self.body if limit < 0 else self.body[:limit]


class FakeOpener:
    def __init__(self, outcome: object) -> None:
        self.outcome = outcome
        self.requests: list[tuple[object, float]] = []

    def open(self, request: object, timeout: float):
        self.requests.append((request, timeout))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return FakeResponse(self.outcome)


def install_opener(monkeypatch: pytest.MonkeyPatch, outcome: object) -> FakeOpener:
    opener = FakeOpener(outcome)
    monkeypatch.setattr("cybersentinel.api.build_opener", lambda *handlers: opener)
    return opener


def test_api_client_posts_once_only_to_configured_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    response = detection_response()
    opener = install_opener(monkeypatch, response)
    client = APIClient("https://api.example.test/base", timeout_seconds=12)
    target = "http://attacker.example/path?cmd=$(whoami)"

    result = client.analyze(url=target)

    assert result == response
    assert len(opener.requests) == 1
    request, timeout = opener.requests[0]
    assert request.full_url == "https://api.example.test/base/api/v1/analyze"
    assert timeout == 12
    assert json.loads(request.data) == {"url": target}
    assert "attacker.example" not in request.full_url


def test_api_client_posts_text_without_rewriting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opener = install_opener(monkeypatch, detection_response())
    text = "Unicode — 内容 <script>alert(1)</script>"

    APIClient().analyze(text=text)

    request, _ = opener.requests[0]
    assert json.loads(request.data.decode("utf-8")) == {"text": text}


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (400, "could not be analyzed"),
        (413, "too large"),
        (429, "rate limit"),
        (500, "internal error"),
    ],
)
def test_http_errors_are_safe(
    monkeypatch: pytest.MonkeyPatch, status: int, expected: str
) -> None:
    body = b'{"detail":"The submitted content could not be analyzed."}'
    error = HTTPError(
        "http://localhost:8000/api/v1/analyze",
        status,
        "provider internal detail",
        {},
        BytesIO(body),
    )
    install_opener(monkeypatch, error)

    with pytest.raises(APIClientError, match=expected):
        APIClient().analyze(text="content")


def test_connection_failure_is_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    install_opener(monkeypatch, URLError(ConnectionRefusedError("private host detail")))

    with pytest.raises(APIClientError, match="Unable to reach"):
        APIClient().analyze(text="content")


def test_timeout_is_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    install_opener(monkeypatch, URLError(socket.timeout("private timeout detail")))

    with pytest.raises(APIClientError, match="timed out"):
        APIClient().analyze(text="content")


def test_redirect_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    error = HTTPError(
        "http://localhost:8000/api/v1/analyze",
        302,
        "redirect",
        {"Location": "http://untrusted.example"},
        BytesIO(b""),
    )
    install_opener(monkeypatch, error)

    with pytest.raises(APIClientError, match="redirect was refused"):
        APIClient().analyze(text="content")


@pytest.mark.parametrize(
    "payload",
    [
        None,
        {},
        {"risk_level": "INVALID"},
        {**detection_response(), "risk_score": float("nan")},
        {**detection_response(), "indicators": "not-a-list"},
        {**detection_response(), "analysis": {}},
        {
            **detection_response(verdict="PHISHING", risk_level="HIGH", risk_score=50),
            "indicators": [{"type": "bad"}],
        },
    ],
)
def test_invalid_api_responses_are_rejected(payload: Any) -> None:
    with pytest.raises(APIClientError, match="Invalid response"):
        validate_detection_response(payload)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "not-a-url",
        "ftp://api.example.com",
        "https://user:password@api.example.com",
        "https://api.example.com?redirect=other",
    ],
)
def test_invalid_api_base_urls_are_rejected(url: str) -> None:
    with pytest.raises(APIClientError, match="API URL"):
        APIClient(url)
