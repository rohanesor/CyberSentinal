"""Backward-compatible import for the CyberSentinel CLI entry point."""

from cybersentinel.commands import build_parser, main

__all__ = ["build_parser", "main"]


if __name__ == "__main__":
    raise SystemExit(main())
