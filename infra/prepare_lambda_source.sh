#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
STAGE_DIR="$ROOT_DIR/.lambda-source"

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"
cp -R "$ROOT_DIR/backend/app" "$STAGE_DIR/app"
cp "$ROOT_DIR/backend/requirements.txt" "$STAGE_DIR/requirements.txt"

# Offline training and ingestion code are not needed by the inference handler.
rm -f "$STAGE_DIR/app/ml/trainer.py"

printf 'Prepared Lambda source at %s\n' "$STAGE_DIR"
