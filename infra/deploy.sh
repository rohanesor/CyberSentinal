#!/usr/bin/env bash
set -euo pipefail

# Controlled deployment helper. It never deletes stacks/buckets and never prints
# secret parameter values. Credentials come from the standard AWS credential chain.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
TEMPLATE="$SCRIPT_DIR/template.yaml"
STACK_NAME="${CYBERSENTINEL_STACK_NAME:-cybersentinel}"
AWS_REGION_VALUE="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
# Optional extra browser origin (e.g. a custom domain). The CloudFront URL is always allowed.
WEB_ORIGIN="${CYBERSENTINEL_WEB_ORIGIN:-http://localhost:8080}"
WEB_BUCKET_NAME="${CYBERSENTINEL_WEB_BUCKET_NAME:-}"
LLM_ENABLED_VALUE="${CYBERSENTINEL_LLM_ENABLED:-false}"
LLM_MODEL_VALUE="${CYBERSENTINEL_LLM_MODEL:-claude-haiku-4-5}"
LLM_TIMEOUT_VALUE="${CYBERSENTINEL_LLM_TIMEOUT:-8}"
LLM_MAX_CHARS_VALUE="${CYBERSENTINEL_LLM_MAX_CHARS:-6000}"
# Name of an SSM SecureString holding the Anthropic key (only when the LLM layer is on).
ANTHROPIC_KEY_PARAM="${CYBERSENTINEL_ANTHROPIC_KEY_PARAM:-}"
# Windows Git Bash often has "python", Linux/WSL "python3".
PYTHON_BIN="${PYTHON:-$(command -v python3 || command -v python || true)}"
# Set SAM_USE_CONTAINER=1 to build inside Docker (no local Python 3.12 needed).
SAM_BUILD_FLAGS=(--cached)
if [[ "${SAM_USE_CONTAINER:-0}" == "1" ]]; then
  SAM_BUILD_FLAGS+=(--use-container)
fi

if ! command -v sam >/dev/null 2>&1; then
  echo "SAM CLI is required. Install it locally before deploying." >&2
  exit 3
fi
if ! command -v aws >/dev/null 2>&1; then
  echo "AWS CLI is required. Install it locally before deploying." >&2
  exit 3
fi
if [[ -z "$AWS_REGION_VALUE" ]]; then
  echo "Set AWS_REGION or AWS_DEFAULT_REGION before deploying." >&2
  exit 3
fi
if [[ -z "$PYTHON_BIN" ]]; then
  echo "Python 3 is required (set PYTHON=/path/to/python if it is not on PATH)." >&2
  exit 3
fi
if [[ "$WEB_ORIGIN" == *","* || "$WEB_ORIGIN" == *"*"* ]]; then
  echo "CYBERSENTINEL_WEB_ORIGIN must be one explicit origin, not a wildcard/list." >&2
  exit 3
fi

export AWS_DEFAULT_REGION="$AWS_REGION_VALUE"
cd "$ROOT_DIR"
bash ./infra/prepare_lambda_source.sh >/dev/null

echo "Validating SAM template..."
sam validate --template-file "$TEMPLATE" --region "$AWS_REGION_VALUE"
echo "Building Lambda package..."
sam build --template-file "$TEMPLATE" --region "$AWS_REGION_VALUE" "${SAM_BUILD_FLAGS[@]}"

# The core requirements intentionally omit the optional Anthropic SDK. Add it
# to the SAM staging directory only for an explicitly enabled LLM deployment;
# this is build-time packaging, never runtime installation.
if [[ "$LLM_ENABLED_VALUE" == "true" ]]; then
  if [[ -z "$ANTHROPIC_KEY_PARAM" ]]; then
    echo "CYBERSENTINEL_LLM_ENABLED=true requires CYBERSENTINEL_ANTHROPIC_KEY_PARAM (an SSM SecureString name)." >&2
    exit 3
  fi
  "$PYTHON_BIN" -m pip install --target "$ROOT_DIR/.aws-sam/build/CyberSentinelApiFunction" \
    --requirement "$ROOT_DIR/backend/requirements-llm.txt"
fi

echo "Deploying stack '$STACK_NAME' in region '$AWS_REGION_VALUE'..."
PARAM_OVERRIDES=(
  "WebOrigin=$WEB_ORIGIN"
  "LLMEnabled=$LLM_ENABLED_VALUE"
  "LLMModel=$LLM_MODEL_VALUE"
  "LLMTimeout=$LLM_TIMEOUT_VALUE"
  "LLMMaxChars=$LLM_MAX_CHARS_VALUE"
)
if [[ -n "$WEB_BUCKET_NAME" ]]; then
  PARAM_OVERRIDES+=("WebBucketName=$WEB_BUCKET_NAME")
fi
if [[ -n "$ANTHROPIC_KEY_PARAM" ]]; then
  PARAM_OVERRIDES+=("AnthropicKeyParameter=$ANTHROPIC_KEY_PARAM")
fi

sam deploy \
  --template-file "$ROOT_DIR/.aws-sam/build/template.yaml" \
  --stack-name "$STACK_NAME" \
  --region "$AWS_REGION_VALUE" \
  --capabilities CAPABILITY_IAM \
  --no-fail-on-empty-changeset \
  --resolve-s3 \
  --parameter-overrides "${PARAM_OVERRIDES[@]}"

API_URL="$(aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --region "$AWS_REGION_VALUE" \
  --query 'Stacks[0].Outputs[?OutputKey==`ApiUrl`].OutputValue' \
  --output text)"
WEB_BUCKET="$(aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --region "$AWS_REGION_VALUE" \
  --query 'Stacks[0].Outputs[?OutputKey==`WebBucket`].OutputValue' \
  --output text)"
WEB_URL="$(aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --region "$AWS_REGION_VALUE" \
  --query 'Stacks[0].Outputs[?OutputKey==`WebUrl`].OutputValue' \
  --output text)"
DISTRIBUTION_ID="$(aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --region "$AWS_REGION_VALUE" \
  --query 'Stacks[0].Outputs[?OutputKey==`WebDistributionId`].OutputValue' \
  --output text)"
if [[ -z "$API_URL" || -z "$WEB_BUCKET" ]]; then
  echo "Required deployment outputs were not returned." >&2
  exit 1
fi

# Keep source web/index.html environment-neutral. Inject only into a temporary
# staging copy so localhost can never be accidentally published.
STAGING_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGING_DIR"' EXIT
cp -R "$ROOT_DIR/web/." "$STAGING_DIR/"
"$PYTHON_BIN" - "$STAGING_DIR/index.html" "$API_URL" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
api_url = sys.argv[2].replace('&', '&amp;').replace('"', '&quot;')
content = path.read_text(encoding='utf-8')
needle = '<meta name="cybersentinel-api-base" content="">'
replacement = f'<meta name="cybersentinel-api-base" content="{api_url}">'
if needle not in content:
    raise SystemExit("Web API configuration marker was not found")
path.write_text(content.replace(needle, replacement, 1), encoding='utf-8')
PY

echo "Uploading static web files to bucket '$WEB_BUCKET'..."
aws s3 sync "$STAGING_DIR" "s3://$WEB_BUCKET" \
  --region "$AWS_REGION_VALUE" \
  --delete \
  --exclude '.DS_Store'

if [[ -n "$DISTRIBUTION_ID" && "$DISTRIBUTION_ID" != "None" ]]; then
  echo "Refreshing the CloudFront cache..."
  aws cloudfront create-invalidation --distribution-id "$DISTRIBUTION_ID" --paths '/*' >/dev/null
fi

echo "Deployment complete."
echo "API URL: $API_URL"
echo "Web URL: $WEB_URL"
echo "Health check:"
curl --fail --silent --show-error "$API_URL/health"
printf '\n'
