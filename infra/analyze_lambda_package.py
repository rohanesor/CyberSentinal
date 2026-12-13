#!/usr/bin/env python3
"""Report Lambda staging/package sizes without contacting AWS.

Usage:
    python infra/analyze_lambda_package.py /tmp/cybersentinel-lambda

The input directory must contain the contents that would be uploaded to Lambda.
This tool never builds, deploys, or loads the model.
"""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path


KNOWN_COMPONENTS = (
    "fastapi",
    "mangum",
    "pydantic",
    "pydantic_core",
    "numpy",
    "scipy",
    "sklearn",
    "joblib",
    "anthropic",
    "app/ml/artifacts/phishing_text_model.joblib",
    "app",
)


def size_bytes(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    return sum(item.stat().st_size for item in path.rglob("*") if item.is_file())


def report_directory(root: Path) -> None:
    entries = sorted(
        ((size_bytes(path), path.relative_to(root)) for path in root.iterdir()),
        reverse=True,
    )
    total = size_bytes(root)
    print(f"Package directory: {root}")
    print(f"Uncompressed: {total:,} bytes ({total / 1024 / 1024:.2f} MiB)")
    print("\nTop-level contributors:")
    for size, path in entries:
        print(f"{size / 1024 / 1024:8.2f} MiB  {path}")

    print("\nKnown components:")
    for component in KNOWN_COMPONENTS:
        path = root / component
        if path.exists():
            print(f"{size_bytes(path) / 1024 / 1024:8.2f} MiB  {component}")
        else:
            print(f"       n/a  {component}")


def report_zip(path: Path) -> None:
    with zipfile.ZipFile(path) as archive:
        total = sum(item.file_size for item in archive.infolist())
    print(f"ZIP: {path}")
    print(f"Compressed: {path.stat().st_size:,} bytes ({path.stat().st_size / 1024 / 1024:.2f} MiB)")
    print(f"ZIP contents uncompressed: {total:,} bytes ({total / 1024 / 1024:.2f} MiB)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--zip", type=Path)
    args = parser.parse_args()
    if not args.package.is_dir():
        parser.error(f"Package directory does not exist: {args.package}")
    report_directory(args.package)
    if args.zip:
        if not args.zip.is_file():
            parser.error(f"ZIP does not exist: {args.zip}")
        print()
        report_zip(args.zip)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
