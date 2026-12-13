"""Installed CyberSentinel CLI entry point."""

from cybersentinel.commands import main

__all__ = ["main"]


if __name__ == "__main__":
    raise SystemExit(main())
