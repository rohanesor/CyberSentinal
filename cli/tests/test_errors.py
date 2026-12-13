from io import StringIO
from typing import Any

import pytest

from cybersentinel.api import APIClientError
from cybersentinel.commands import build_parser, main
from cybersentinel.output import EXIT_ERROR


class FailingClient:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def analyze(self, **kwargs: object) -> dict[str, Any]:
        raise self.error


def test_api_error_returns_three_and_stderr_only() -> None:
    stdout = StringIO()
    stderr = StringIO()
    client = FailingClient(APIClientError("Unable to reach CyberSentinel API."))

    code = main(
        ["scan-url", "https://target.example", "--json"],
        stdin=StringIO(),
        stdout=stdout,
        stderr=stderr,
        client_factory=lambda **kwargs: client,
    )

    assert code == EXIT_ERROR
    assert stdout.getvalue() == ""
    assert stderr.getvalue() == "Error: Unable to reach CyberSentinel API.\n"


def test_error_control_sequences_are_sanitized() -> None:
    stdout = StringIO()
    stderr = StringIO()
    client = FailingClient(APIClientError("failure\x1b[2J\nforged"))

    code = main(
        ["scan-url", "https://target.example"],
        stdin=StringIO(),
        stdout=stdout,
        stderr=stderr,
        client_factory=lambda **kwargs: client,
    )

    assert code == EXIT_ERROR
    assert "\x1b" not in stderr.getvalue()
    assert "\nforged" not in stderr.getvalue()
    assert "\\x1b[2J\\x0aforged" in stderr.getvalue()


def test_environment_api_url_is_parser_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CYBERSENTINEL_API_URL", "https://configured.example")

    args = build_parser().parse_args(["scan-url", "https://target.example"])

    assert args.api_url == "https://configured.example"


class InteractiveInput(StringIO):
    def isatty(self) -> bool:
        return True


def test_interactive_stdin_prints_instruction_to_stderr(safe_response: dict[str, Any]) -> None:
    class Client:
        def analyze(self, **kwargs: object) -> dict[str, Any]:
            return safe_response

    stdout = StringIO()
    stderr = StringIO()
    code = main(
        ["scan-stdin"],
        stdin=InteractiveInput("message"),
        stdout=stdout,
        stderr=stderr,
        client_factory=lambda **kwargs: Client(),
    )

    assert code == 0
    assert "Press Ctrl+D" in stderr.getvalue()
