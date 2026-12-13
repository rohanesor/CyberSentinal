import json
from io import StringIO
from pathlib import Path
from typing import Any

import pytest

from cybersentinel.commands import MAX_TEXT_CHARACTERS, main
from cybersentinel.output import EXIT_ERROR, EXIT_PHISHING, EXIT_SAFE


class FakeClient:
    def __init__(self, response: dict[str, Any]) -> None:
        self.response = response
        self.calls: list[dict[str, str | None]] = []

    def analyze(self, *, text: str | None = None, url: str | None = None) -> dict[str, Any]:
        self.calls.append({"text": text, "url": url})
        return self.response


def factory_for(client: FakeClient, captured: dict[str, object] | None = None):
    def factory(**kwargs: object) -> FakeClient:
        if captured is not None:
            captured.update(kwargs)
        return client

    return factory


def run(
    argv: list[str],
    client: FakeClient,
    *,
    stdin: StringIO | None = None,
) -> tuple[int, str, str]:
    stdout = StringIO()
    stderr = StringIO()
    code = main(
        argv,
        stdin=stdin or StringIO(),
        stdout=stdout,
        stderr=stderr,
        client_factory=factory_for(client),
    )
    return code, stdout.getvalue(), stderr.getvalue()


def test_scan_url_sends_only_url(safe_response: dict[str, Any]) -> None:
    client = FakeClient(safe_response)
    target = "http://192.168.1.1/login?next=$(whoami)&x=;rm"

    code, _, stderr = run(["scan-url", target], client)

    assert code == EXIT_SAFE
    assert stderr == ""
    assert client.calls == [{"text": None, "url": target}]


def test_scan_file_reads_utf8_text(tmp_path: Path, safe_response: dict[str, Any]) -> None:
    path = tmp_path / "suspicious message.txt"
    content = "Vérifiez votre compte — 立即确认"
    path.write_text(content, encoding="utf-8")
    client = FakeClient(safe_response)

    code, _, _ = run(["scan-file", str(path)], client)

    assert code == EXIT_SAFE
    assert client.calls == [{"text": content, "url": None}]


def test_scan_stdin_supports_pipeline_json(safe_response: dict[str, Any]) -> None:
    client = FakeClient(safe_response)
    code, stdout, stderr = run(
        ["scan-stdin", "--json"],
        client,
        stdin=StringIO("URGENT verify your account immediately"),
    )

    assert code == EXIT_SAFE
    assert stderr == ""
    assert json.loads(stdout) == safe_response
    assert client.calls[0]["text"] == "URGENT verify your account immediately"


def test_json_mode_stdout_is_json_only(phishing_response: dict[str, Any]) -> None:
    client = FakeClient(phishing_response)

    code, stdout, stderr = run(["scan-url", "https://example.com", "--json"], client)

    assert code == EXIT_PHISHING
    assert stderr == ""
    assert json.loads(stdout) == phishing_response
    assert stdout.lstrip().startswith("{")
    assert "CyberSentinel Analysis" not in stdout


def test_api_url_and_timeout_are_configurable(safe_response: dict[str, Any]) -> None:
    client = FakeClient(safe_response)
    captured: dict[str, object] = {}
    stdout = StringIO()
    stderr = StringIO()

    code = main(
        [
            "--api-url",
            "https://api.example.test/base",
            "--timeout",
            "12.5",
            "scan-url",
            "https://target.example",
        ],
        stdin=StringIO(),
        stdout=stdout,
        stderr=stderr,
        client_factory=factory_for(client, captured),
    )

    assert code == EXIT_SAFE
    assert captured == {
        "base_url": "https://api.example.test/base",
        "timeout_seconds": 12.5,
    }


def test_empty_stdin_fails_without_api_call(safe_response: dict[str, Any]) -> None:
    client = FakeClient(safe_response)

    code, stdout, stderr = run(["scan-stdin"], client, stdin=StringIO("  \n"))

    assert code == EXIT_ERROR
    assert stdout == ""
    assert "no meaningful text" in stderr
    assert client.calls == []


def test_missing_file_is_safe_error(tmp_path: Path, safe_response: dict[str, Any]) -> None:
    client = FakeClient(safe_response)

    code, stdout, stderr = run(["scan-file", str(tmp_path / "missing.txt")], client)

    assert code == EXIT_ERROR
    assert stdout == ""
    assert "does not exist" in stderr


def test_directory_is_rejected(tmp_path: Path, safe_response: dict[str, Any]) -> None:
    client = FakeClient(safe_response)

    code, _, stderr = run(["scan-file", str(tmp_path)], client)

    assert code == EXIT_ERROR
    assert "not a regular file" in stderr


def test_invalid_utf8_file_is_rejected(tmp_path: Path, safe_response: dict[str, Any]) -> None:
    path = tmp_path / "invalid.txt"
    path.write_bytes(b"valid prefix\xff\xfe")
    client = FakeClient(safe_response)

    code, _, stderr = run(["scan-file", str(path)], client)

    assert code == EXIT_ERROR
    assert "UTF-8" in stderr
    assert client.calls == []


def test_oversized_file_is_rejected(tmp_path: Path, safe_response: dict[str, Any]) -> None:
    path = tmp_path / "oversized.txt"
    path.write_text("a" * (MAX_TEXT_CHARACTERS + 1), encoding="utf-8")
    client = FakeClient(safe_response)

    code, _, stderr = run(["scan-file", str(path)], client)

    assert code == EXIT_ERROR
    assert "maximum text size" in stderr
    assert client.calls == []


def test_oversized_stdin_is_rejected(safe_response: dict[str, Any]) -> None:
    client = FakeClient(safe_response)

    code, _, stderr = run(
        ["scan-stdin"],
        client,
        stdin=StringIO("a" * (MAX_TEXT_CHARACTERS + 1)),
    )

    assert code == EXIT_ERROR
    assert "maximum text size" in stderr
    assert client.calls == []


def test_permission_error_is_safe(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    safe_response: dict[str, Any],
) -> None:
    path = tmp_path / "protected.txt"
    path.write_text("content", encoding="utf-8")
    original_open = Path.open

    def denied(self: Path, *args: object, **kwargs: object):
        if self == path:
            raise PermissionError("private filesystem detail")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", denied)
    client = FakeClient(safe_response)

    code, _, stderr = run(["scan-file", str(path)], client)

    assert code == EXIT_ERROR
    assert stderr == "Error: Permission denied while reading input file.\n"
    assert "private filesystem" not in stderr


def test_invalid_cli_usage_returns_error_code(safe_response: dict[str, Any]) -> None:
    client = FakeClient(safe_response)

    code, stdout, stderr = run(["scan-file"], client)

    assert code == EXIT_ERROR
    assert stdout == ""
    assert "required" in stderr
