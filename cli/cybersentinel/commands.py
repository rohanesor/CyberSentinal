"""Argument parsing, bounded input handling, and CLI command dispatch."""

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, TextIO

from cybersentinel import __version__
from cybersentinel.api import APIClient, APIClientError, DEFAULT_API_URL
from cybersentinel.output import (
    EXIT_ERROR,
    exit_code_for_result,
    render_human,
    render_json,
    sanitize_terminal,
)

MAX_TEXT_CHARACTERS = 100_000
MAX_UTF8_BYTES = MAX_TEXT_CHARACTERS * 4


class CLIError(Exception):
    """A safe command/input error shown without a traceback."""


class CyberSentinelArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise CLIError(message)


def _add_output_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Write only the canonical API response as JSON.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = CyberSentinelArgumentParser(
        prog="cybersentinel",
        description="CyberSentinel - explainable phishing & social-engineering detection",
        epilog=(
            "Examples:\n"
            "  cybersentinel scan-url https://example.com/login\n"
            "  cybersentinel scan-file suspicious.txt --json\n"
            "  cat suspicious.txt | cybersentinel scan-stdin"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--api-url",
        default=os.getenv("CYBERSENTINEL_API_URL", DEFAULT_API_URL),
        help="CyberSentinel API base URL (env: CYBERSENTINEL_API_URL).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=os.getenv("CYBERSENTINEL_API_TIMEOUT", "30"),
        help="API timeout in seconds (default: 30).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True, title="commands")

    url_parser = subparsers.add_parser(
        "scan-url",
        help="Analyze a URL without visiting it.",
        description="Send a URL to CyberSentinel for structural analysis without visiting it.",
    )
    url_parser.add_argument("url", help="HTTP(S) URL to analyze.")
    _add_output_option(url_parser)

    file_parser = subparsers.add_parser(
        "scan-file",
        help="Analyze UTF-8 text from a local file.",
        description="Read a bounded UTF-8 text file and send its content to CyberSentinel.",
    )
    file_parser.add_argument("path", type=Path, help="Path to a UTF-8 text file.")
    _add_output_option(file_parser)

    stdin_parser = subparsers.add_parser(
        "scan-stdin",
        help="Analyze text read from standard input.",
        description="Read bounded UTF-8 text from stdin for shell pipeline analysis.",
    )
    _add_output_option(stdin_parser)
    return parser


def _validate_text(text: str, size_error: str) -> str:
    if len(text) > MAX_TEXT_CHARACTERS:
        raise CLIError(size_error)
    if not text.strip():
        raise CLIError("Input contains no meaningful text.")
    return text


def _decode_utf8(data: bytes, *, encoding_error: str, size_error: str) -> str:
    if len(data) > MAX_UTF8_BYTES:
        raise CLIError(size_error)
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise CLIError(encoding_error) from None
    return _validate_text(text, size_error)


def read_text_file(path: Path) -> str:
    try:
        if not path.exists():
            raise CLIError("Input file does not exist.")
        if not path.is_file():
            raise CLIError("Input path is not a regular file.")
        if path.stat().st_size > MAX_UTF8_BYTES:
            raise CLIError("Input file exceeds CyberSentinel's maximum text size.")
        with path.open("rb") as stream:
            data = stream.read(MAX_UTF8_BYTES + 1)
    except CLIError:
        raise
    except PermissionError:
        raise CLIError("Permission denied while reading input file.") from None
    except OSError:
        raise CLIError("Unable to read input file.") from None
    return _decode_utf8(
        data,
        encoding_error="Unable to read file as UTF-8.",
        size_error="Input file exceeds CyberSentinel's maximum text size.",
    )


def read_stdin(stdin: TextIO, stderr: TextIO) -> str:
    if hasattr(stdin, "isatty") and stdin.isatty():
        stderr.write("Reading from stdin. Press Ctrl+D (or Ctrl+Z on Windows) when finished.\n")
        stderr.flush()

    binary_stream = getattr(stdin, "buffer", None)
    if binary_stream is not None:
        data = binary_stream.read(MAX_UTF8_BYTES + 1)
        return _decode_utf8(
            data,
            encoding_error="Unable to read stdin as UTF-8.",
            size_error="Input exceeds CyberSentinel's maximum text size.",
        )

    text = stdin.read(MAX_TEXT_CHARACTERS + 1)
    return _validate_text(
        text,
        "Input exceeds CyberSentinel's maximum text size.",
    )


def run_command(
    args: argparse.Namespace,
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
    client_factory: Callable[..., Any] = APIClient,
) -> int:
    client = client_factory(base_url=args.api_url, timeout_seconds=args.timeout)
    if args.command == "scan-url":
        result = client.analyze(url=args.url)
    elif args.command == "scan-file":
        result = client.analyze(text=read_text_file(args.path))
    elif args.command == "scan-stdin":
        result = client.analyze(text=read_stdin(stdin, stderr))
    else:
        raise CLIError("Unsupported command.")

    if args.json_output:
        render_json(result, stdout)
    else:
        render_human(result, stdout)
    return exit_code_for_result(result)


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    client_factory: Callable[..., Any] = APIClient,
) -> int:
    input_stream = stdin or sys.stdin
    output_stream = stdout or sys.stdout
    error_stream = stderr or sys.stderr
    try:
        args = build_parser().parse_args(argv)
        return run_command(
            args,
            stdin=input_stream,
            stdout=output_stream,
            stderr=error_stream,
            client_factory=client_factory,
        )
    except (CLIError, APIClientError, ValueError) as error:
        error_stream.write(f"Error: {sanitize_terminal(error)}\n")
        return EXIT_ERROR
