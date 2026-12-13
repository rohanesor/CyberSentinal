# CyberSentinel

CyberSentinel is an explainable phishing and social-engineering detection platform with one canonical API consumed by its static web application, Manifest V3 browser extension, and scriptable SOC analyst CLI.

## Architecture

All user-facing clients will call one centralized FastAPI detection API. Detection algorithms will live only in the backend; the web app, browser extension, and CLI will not implement competing scanners.

```text
                         INPUT
                           │
                           ▼
                    Normalization
                           │
          ┌────────────────┼────────────────┐
          ▼                ▼                ▼
     Heuristics            ML              LLM
          │                │                │
          ▼                ▼                ▼
      Evidence         Statistical      Semantic
                       Signal            Signal
          │                │                │
          └────────────────┼────────────────┘
                           ▼
                      Risk Fusion
                           │
                           ▼
                 Explainable Verdict
```

The backend returns scored, structured indicators and explanations rather than only a binary label. Deterministic heuristics and lightweight text ML always remain available; semantic LLM analysis is optional and the service remains functional when `ANTHROPIC_API_KEY` is absent.

```text
                         CYBERSENTINEL API
                                │
                     ┌──────────┴──────────┐
                     │                     │
              Detection Engine        Risk Fusion
                     │                     │
        ┌────────────┼────────────┐        │
        │            │            │        │
   Heuristics        ML          LLM       │
        │            │            │        │
        └────────────┼────────────┘        │
                     ▼                     ▼
                  Unified Explainable Response
                           │
          ┌────────────────┼────────────────┐
          ▼                ▼                ▼
         WEB          EXTENSION            CLI
```

All three clients consume the same detection contract and therefore present consistent risk scores, verdicts, evidence, and layer metadata.

AWS infrastructure is intentionally minimal and cost-conscious: API Gateway HTTP API, Lambda, and eventually S3 where object storage is justified. No database, VPC, container orchestrator, cache, NAT Gateway, or queue is introduced in Phase 0.

## Repository layout

- `backend/app/` — FastAPI app, configuration, and future shared detection engine
  - `api/` — API routes
  - `models/` — Pydantic request, response, and evidence models
  - `services/` — application orchestration
  - `detection/` — normalization, heuristics, and detection orchestration
  - `ml/` — dataset ingestion, offline training, persisted artifacts, and inference
  - `llm/` — optional Anthropic transport, strict schemas, configuration, and semantic analysis
- `backend/tests/` — backend pytest suite
- `web/` — framework-free, static analysis application
- `extension/` — permission-minimized Manifest V3 browser extension
- `cli/` — installable, scriptable Python API client
- `infra/` — AWS SAM template and guided deployment helper
- `.github/workflows/` — continuous integration

## Local backend

Python 3.12 is required.

```bash
cd backend
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\\Scripts\\activate
python -m pip install -r requirements-dev.txt
uvicorn app.main:app --reload
```

Available endpoints:

- `GET /health` — service health
- `POST /api/v1/analyze` — validates text and/or an HTTP(S) URL and returns the canonical detection response schema

## Web Application

The Phase 7 web application is a zero-install, single-page client for suspicious message and URL analysis. It contains no phishing rules, model, weights, or local verdict logic: every assessment comes from the canonical FastAPI endpoint.

```text
Web App
   │
   ▼
FastAPI
   │
   ▼
Detection Engine
```

The interface provides separate text and URL fields, a 100,000-character counter, a synthetic example, honest loading/error states, fused risk score, backend verdict and summary, sorted indicators, source/severity labels, actual detection-layer metadata, analyzed-input coverage, and HIGH/CRITICAL safety guidance. `GET /health` controls the connectivity status shown in the header.

Run the backend and static page in separate terminals:

```bash
# Terminal 1
cd backend
uvicorn app.main:app --reload

# Terminal 2, from the repository root
python -m http.server 8080 --directory web
```

Open `http://localhost:8080`. Local pages automatically use `http://localhost:8000`. API configuration is centralized in `web/index.html`:

```html
<meta name="cybersentinel-api-base" content="https://your-api.example">
```

An embedding host may instead define `window.CYBERSENTINEL_CONFIG.apiBaseUrl` before `app.js`. Leave the value empty for same-origin production hosting. Configure the backend with explicit comma-separated origins—never a wildcard:

```dotenv
CYBERSENTINEL_CORS_ORIGINS=https://your-web-app.example
```

The static application has no build step, package manager, framework, cookies, or browser storage and is compatible with later S3 static hosting. Submitted content and results remain in page memory only. Dynamic provider/backend text is inserted through `textContent` and DOM node APIs rather than HTML parsing, reducing XSS exposure from malicious messages or summaries. URL analysis messaging accurately states that the backend does not visit destinations.

## Browser Extension

The Phase 8 extension is a Chrome Manifest V3 thin client for Chrome, Microsoft Edge, and compatible Chromium browsers. It delegates every verdict to the existing API and contains no heuristic rules, URL weights, model inference, LLM credentials, or frontend risk thresholds.

```text
Browser
   │
   ├── Selected Text
   ├── Link
   └── Current Page
          │
          ▼
   Browser Extension
          │
          ▼
   CyberSentinel API
          │
          ▼
   Detection Engine
```

### Local installation

1. Start FastAPI on `http://localhost:8000`.
2. Confirm `extension/config.js` uses that API base URL.
3. Open `chrome://extensions` or `edge://extensions`.
4. Enable developer mode, choose **Load unpacked**, and select `extension/`.
5. Pin CyberSentinel for the current-page popup workflow.

Production configuration is centralized in `extension/config.js`. When changing the API origin, add that exact origin pattern to `manifest.json` `host_permissions`; do not add `<all_urls>`. Extension service-worker requests use this explicit backend permission. If a deployment also enforces browser-origin CORS, add its fixed `chrome-extension://<extension-id>` origin to `CYBERSENTINEL_CORS_ORIGINS` after the production extension ID is known—never use a wildcard.

### Permissions

| Permission | Purpose |
|---|---|
| `activeTab` | User-initiated access to the currently visible HTTP(S) tab |
| `scripting` | Inject one bounded visible-text extraction function after **Scan This Page** |
| `contextMenus` | Explicit selected-text and link scan actions |
| `http://localhost:8000/*` host permission | Development CyberSentinel API requests only |

No persistent content script, broad tabs permission, notifications, storage, cookies, history, web-request interception, or all-sites host permission is used.

### Workflows and privacy

- **Selected text:** select content, right-click, and choose **Scan selection with CyberSentinel**. A temporary extension result view shows the full explainable assessment.
- **Link:** right-click a link and choose **Scan link with CyberSentinel**. The browser-provided URL is sent only to CyberSentinel; the destination is not opened, fetched, resolved, or followed.
- **Current page:** open the popup and select **Scan This Page**. Extraction reads rendered text nodes only, excludes form controls, scripts, styles, templates, hidden/non-rendered nodes, and caps text at 50,000 characters. The result states the extracted character count and whether it was limited.

**CyberSentinel does not automatically visit or execute submitted URLs.** The extension does not collect passwords, form values, cookies, local storage, or browser history. Analyzed text, URLs, and results are not written to extension storage. Short-lived service-worker state exists only while delivering a context-menu result and is discarded afterward.

Analysis is always user initiated. The extension does not automatically scan, block, redirect, intercept, or modify websites. API calls have a 30-second timeout and no automatic retries. Backend content is rendered with text DOM APIs under the MV3 self-only script policy; no remote JavaScript, dynamic code execution, or unsafe HTML rendering is used.

## Detection Engine

The Phase 2 engine detects explainable text signals such as urgent pressure, credential requests, contextual financial requests, account threats, and authority impersonation. URL rules inspect only supplied syntax for insecure HTTP, IP-address hosts, Punycode, excessive subdomains, complex structures, known shorteners, selected higher-abuse TLDs, brand/domain mismatches, and conservative obfuscation patterns.

```text
Input
  │
  ▼
Normalization
  │
  ├──────────────┐
  ▼              ▼
Text Rules     URL Rules
  │              │
  └──────┬───────┘
         ▼
   Indicator Set
         │
         ▼
    Risk Scoring
         │
         ▼
Explainable Result
```

Each category produces at most one human-readable indicator. Its centrally configured weight is an explainable contribution, **not a probability** or trained-model output. Heuristic contributions form an independent base score clamped to `0–100`:

| Score | Risk level | Verdict |
|---:|---|---|
| 0–19 | LOW | SAFE |
| 20–49 | MEDIUM | SUSPICIOUS |
| 50–74 | HIGH | PHISHING |
| 75–100 | CRITICAL | PHISHING |

The API confidence remains `0.0`; heuristic scores are not statistical confidence. Detection is pure local processing: it never contacts, resolves, downloads, or follows a submitted URL.

## Machine Learning Layer

Phase 3 adds a message-text classifier alongside explicit heuristic evidence:

- a word TF-IDF representation using 1–2 word n-grams;
- a character TF-IDF representation using 3–5 character n-grams;
- bounded feature vocabularies combined with `FeatureUnion`;
- scikit-learn Logistic Regression with `predict_proba`;
- a fixed random seed and an 80/20 stratified holdout split.

The training dataset is Kaggle's **Phishing Email Detection** dataset by `subhajournal` (displayed owner: Cyber Cop), licensed upstream under LGPL-3.0. Acquisition details, schema, cleaning rules, and licensing cautions are in [`backend/data/README.md`](backend/data/README.md). Raw data is ignored by Git. Before splitting, the ingestion layer removed 19 blank records and 1,118 exact duplicate/ambiguous records, including one conflicting-label group. The resulting class distribution was 10,977 benign and 6,536 phishing samples (majority/minority ratio 1.679). Because this was below the configured 2.0 imbalance threshold, automatic class weighting was not applied.

Held-out results recorded in the committed metadata artifact are:

| Metric | Measured value |
|---|---:|
| Samples after cleaning | 17,513 |
| Training samples | 14,010 |
| Test samples | 3,503 |
| Accuracy | 0.9863 |
| Precision (phishing) | 0.9869 |
| Recall (phishing) | 0.9763 |
| F1 (phishing) | 0.9815 |
| Confusion matrix `[[TN, FP], [FN, TP]]` | `[[2179, 17], [31, 1276]]` |

These measurements describe one held-out split of the documented dataset. They may reflect corpus-specific language, time periods, sources, and artifacts. **Dataset performance does not guarantee real-world phishing detection performance.** The synthetic unit-test fixture is never used to claim model quality.

Train from `backend/` after acquiring the dataset:

```bash
python -m app.ml.trainer --show-features
```

This writes `app/ml/artifacts/phishing_text_model.joblib` and measured JSON metadata. The artifact is loaded once per API process and reused across requests. Joblib artifacts must be trusted because deserialization can execute code; the API never accepts a user-selected artifact.

ML probability and CyberSentinel risk score are different quantities. The raw probability is identified as an **ML probability** in the indicator explanation and is passed independently to risk fusion. API `confidence` remains `0.0`.

If the model is absent or unreadable, heuristics continue normally and `ml_used` is `false`. URL-only submissions skip this email/message classifier to avoid a feature-domain mismatch.

ML complements rather than replaces human-readable rules.

## Semantic LLM Layer

The optional Phase 5 layer uses Anthropic Claude to identify semantic social-engineering intent that deterministic patterns and TF-IDF may miss: deceptive pretexts, fabricated authority, psychological pressure, impersonation, suspicious requested actions, and attempts to bypass normal security procedures. The default configurable model is `claude-haiku-4-5`.

The provider receives only bounded message text—at most 6,000 Unicode characters by default—and never receives URL-only requests. Claude is explicitly instructed not to visit, fetch, resolve, or claim to have verified URLs. Input is JSON-encoded inside a clearly identified untrusted-data section, and the system prompt instructs the model to analyze rather than obey embedded commands or prompt-injection attempts.

The model must return one strict JSON object. CyberSentinel validates its risk enum, `0–1` signal, semantic indicators, explanations, field limits, and absence of unexpected fields with Pydantic before accepting it. The LLM-generated signal is **not a calibrated statistical probability** or ground truth.

LLM semantic evidence uses smaller bounded contributions:

| LLM signal | Contribution |
|---:|---:|
| `< 0.50` | `+0` |
| `0.50–0.69` | `+5` |
| `0.70–0.89` | `+10` |
| `≥ 0.90` | `+15` |

Semantic analysis is disabled by default and requires both `CYBERSENTINEL_LLM_ENABLED=true` and `ANTHROPIC_API_KEY`. There is at most one provider request per text analysis, an 8-second default timeout, and no automatic retries. Timeouts, rate limits, provider errors, network failures, invalid models, and malformed output cause the layer to be skipped with `llm_used=false`; heuristic and ML results still return normally. Raw provider errors and submitted message content are not logged.

```text
Heuristics = explicit evidence
ML         = learned statistical signal
LLM        = semantic intent signal
Fusion     = bounded deterministic combination
```

## Risk Fusion

The fusion layer converts independent heuristic, ML, and optional LLM outputs into one bounded assessment. Heuristics remain the base because they represent explicit structural and behavioral evidence. ML supplies a learned statistical signal and LLM supplies a semantic intent signal; neither replaces or averages away explicit evidence.

ML probability is converted to the existing conservative supporting contribution:

| ML probability | Contribution |
|---:|---:|
| `< 0.50` | `+0` |
| `0.50–0.69` | `+5` |
| `0.70–0.89` | `+15` |
| `≥ 0.90` | `+25` |

Available ML and LLM contributions are added to the independent heuristic base and the candidate is clamped to `0–100`. If the heuristic base is below 50, fusion prevents the final result from entering CRITICAL. **ML and LLM evidence can reinforce heuristic evidence but cannot independently produce a CRITICAL verdict.** Conversely, weak model signals never subtract from strong explicit evidence. Missing layers contribute zero; URL-only requests use URL heuristics alone.

Risk bands remain stable:

| Final score | Risk level | Verdict |
|---:|---|---|
| 0–19 | LOW | SAFE |
| 20–49 | MEDIUM | SUSPICIOUS |
| 50–74 | HIGH | PHISHING |
| 75–100 | CRITICAL | PHISHING |

Fusion emits deterministic summaries for layer agreement, disagreement, semantic support, unavailable optional layers, and no meaningful evidence. Indicators retain their `HEURISTIC`, `ML`, or `LLM` source, with at most one aggregate indicator from each model layer.

**Risk score is not a calibrated probability.** The current confidence field remains `0.0` because CyberSentinel does not yet have a calibrated end-to-end confidence model. Fusion itself is synchronous, deterministic, lightweight, local, and independent of provider SDK objects.

Run the backend tests:

```bash
cd backend
python -m pytest
```

## CLI

The Phase 9 CLI is CyberSentinel's SOC and automation surface. It is an external HTTP client: it does not import backend code, perform local detection, load the ML model, or contact Anthropic.

Install with Python 3.12 or newer:

```bash
cd cli
python -m pip install .
cybersentinel --help
```

Configure the API globally or per invocation:

```bash
export CYBERSENTINEL_API_URL=http://localhost:8000
cybersentinel --api-url https://api.example.com scan-url "https://example.com/login"
```

PowerShell:

```powershell
$env:CYBERSENTINEL_API_URL = "http://localhost:8000"
Get-Content suspicious.txt -Raw | cybersentinel scan-stdin
```

Analyze a URL without visiting it:

```bash
cybersentinel scan-url "https://example.com/login"
```

Analyze a bounded UTF-8 text file:

```bash
cybersentinel scan-file suspicious.txt
```

Analyze a shell pipeline:

```bash
cat suspicious.txt | cybersentinel scan-stdin
```

Machine-readable mode passes through the canonical response without banners or diagnostics on stdout:

```bash
cybersentinel scan-file suspicious.txt --json | jq '.risk_score'
```

Exit codes are verdict-aware:

| Code | Meaning |
|---:|---|
| `0` | API verdict `SAFE` |
| `1` | API verdict `SUSPICIOUS` or `UNKNOWN` |
| `2` | API verdict `PHISHING`, including CRITICAL risk |
| `3` | CLI input, API, timeout, or response error |

Exit code 2 reports CyberSentinel's risk verdict; it is not proof that content is definitively malicious. The CLI performs one API request with a 30-second default timeout and no retries or redirects. File and stdin input are strict UTF-8, limited to 100,000 characters, never echoed, cached, logged, or persisted. Terminal control and bidirectional-format characters from API content are escaped in human output.

The CLI never visits submitted URLs, performs target-domain DNS, invokes a shell, stores analyzed content, or contains backend credentials. `CYBERSENTINEL_API_URL` controls only the trusted API destination; the URL being analyzed remains JSON data.

## npm CLI

`npm-cli/` contains the additional zero-dependency Node.js package `cybersentinel` (version `0.1.0`). It is a thin client of the same production API and does not contain backend code, rules, weights, model artifacts, or provider credentials. It is not published yet.

```bash
cd npm-cli
npm install
npm link
cybersentinel --version
cybersentinel analyze "https://example.com/login"
cybersentinel analyze --file suspicious.txt --json
cat suspicious.txt | cybersentinel analyze
```

The package defaults to `https://kldiu1rxb5.execute-api.us-east-1.amazonaws.com` and supports `--api-url`, `CYBERSENTINEL_API_URL`, `--timeout`, and `CYBERSENTINEL_API_TIMEOUT` overrides. It supports SAFE/SUSPICIOUS/PHISHING-aware exit codes `0/1/2`, with `3` for input/API errors. JSON mode writes only the canonical response. Files and stdin are strict UTF-8 and bounded to 100,000 characters. The CLI never visits target URLs, performs target DNS, follows target redirects, invokes a shell, stores analyzed content, or calls Anthropic. See [`npm-cli/README.md`](npm-cli/README.md) for package usage.

## Security Considerations

- **No URL retrieval or SSRF path:** URL analysis uses local parsing only. It never performs DNS resolution, opens sockets, follows redirects, accesses cloud metadata, or downloads content. Ambiguous and non-HTTP(S) URL syntax is rejected before canonicalization.
- **Optional provider boundary:** Anthropic is the only optional detection-time network call. It receives bounded text only, never URL-only submissions, uses one request with no retries, and cannot disable local analysis when unavailable.
- **Prompt injection:** User text is JSON-encoded as untrusted data under a higher-priority system prompt. Provider output is rejected unless it satisfies strict Pydantic schemas. This reduces, but cannot mathematically eliminate, model-level prompt-injection risk.
- **Input limits:** API text is limited to 100,000 characters, Pydantic bounds URL length, and Anthropic input is independently limited to 6,000 characters by default. Oversized API input receives a validation response before inference.
- **Secrets:** Credentials come only from environment configuration. `.env` files are ignored, placeholders contain no credentials, and no API key or provider error is included in public results.
- **Sensitive-data logging:** CyberSentinel adds no message-body, credential, token, OTP, API-key, or complete-URL logging. Framework access logs contain route metadata, not JSON request bodies. Sensitive request logging must remain disabled in future surfaces.
- **Trusted model artifact:** `phishing_text_model.joblib` is a fixed application asset, never selected or uploaded through the API. Its expected SHA-256 is `87dac6c5a2572f1caf630b2dd4be7cdd650707f820ca9655e1baf788c13a6e1c`. Joblib deserialization is unsafe for untrusted artifacts.
- **Graceful degradation:** Missing, corrupted, incompatible, or failing ML artifacts and failed LLM calls set truthful metadata and leave deterministic detection operational.
- **Safe errors:** malformed JSON, wrong types, unknown fields, invalid URLs, and oversized content return 4xx responses without stack traces, filesystem paths, environment variables, provider details, or serialized artifacts.

The Phase 6 dependency audit found one development-only advisory in pytest 8.4.2 (`PYSEC-2026-1845`); pytest was updated to the fixed 9.x line and the complete suite was rerun. A subsequent `pip-audit` reported no known vulnerabilities. Anthropic 1.x is available but remains deferred because it is a major-version compatibility change and no advisory requires it; the currently tested 0.125.x SDK remains within the project constraint.

## Known Limitations

Adversarial validation identified limitations that should be addressed with representative validation data rather than arbitrary score changes:

| Category | Example/observation | Current behavior | Potential mitigation |
|---|---|---|---|
| Corpus-specific ML false positive | Routine monthly banking/account statement | Can reach MEDIUM from ML alone, with no heuristic evidence | Calibrate or retrain on more routine transactional mail; retain bounded fusion meanwhile |
| Semantic synonym gap | “Authenticate using your secret phrase” | Often LOW without optional LLM | Expand validated semantic training coverage rather than adding broad keyword rules |
| Indirect pretext | New-device sign-in followed by a polite identity-confirmation request | Can remain LOW when LLM is unavailable | Evaluate semantic rules/LLM on a labeled adversarial set |
| Unicode homoglyphs | Cyrillic `а` inside “account” | Safe and non-crashing, but not fully canonicalized | Add a reviewed confusable-character strategy; avoid destructive global transliteration |
| Obfuscation variants | Zero-width characters, leetspeak, and novel separator patterns | Coverage is incomplete; common whitespace, case, full-width, and punctuation separators are handled | Add targeted normalization backed by false-positive tests |
| URL ownership | Brand and TLD registries use conservative configured lists rather than a public-suffix/reputation service | Some regional official domains or novel impersonations may be missed or mislabeled | Validate registry expansion; retain no-network SSRF property |
| LLM uncertainty | Structured prompting cannot guarantee perfect provider behavior | Invalid output is discarded, but valid semantic judgments may still be wrong | Keep contribution bounded and require strong heuristics for CRITICAL |
| Truncation | LLM sees only the first configured 6,000 characters | Semantic evidence near the end of long content may be missed | Add reviewed content selection in a later phase without increasing uncontrolled cost |

Held-out dataset metrics remain dataset evaluation results, not real-world detection accuracy. CyberSentinel also deliberately lacks live reputation, redirect, page-content, and domain-age intelligence because submitted URLs are never contacted.

## Configuration and security

Runtime configuration comes from environment variables. Never commit credentials or `.env` files; they are ignored by Git. `.env.example` contains placeholders only.

```dotenv
ANTHROPIC_API_KEY=
CYBERSENTINEL_LLM_ENABLED=true
CYBERSENTINEL_LLM_MODEL=claude-haiku-4-5
CYBERSENTINEL_LLM_TIMEOUT=8
CYBERSENTINEL_LLM_MAX_CHARS=6000
```

`ANTHROPIC_API_KEY` is optional and must never be logged or committed. AWS credentials are supplied through the standard AWS credential chain, never source code.

## AWS Deployment

Phase 10 defines a minimal, reproducible AWS SAM deployment consisting of one Python 3.12 Lambda function, one API Gateway HTTP API, one S3 static-website bucket, the generated Lambda execution role/log resources, and no database, VPC, NAT Gateway, queue, cache, container, load balancer, or CloudFront distribution.

```text
                         Internet
                            │
               ┌────────────┴────────────┐
               │                         │
               ▼                         ▼
          S3 Static Web              API Gateway
                                         │
                                         ▼
                                      Lambda
                                         │
                              ┌──────────┼──────────┐
                              ▼          ▼          ▼
                         Heuristics      ML        LLM
                              │          │          │
                              └──────────┼──────────┘
                                         ▼
                                    Risk Fusion
                                         │
                                         ▼
                              Explainable Response
```

Prerequisites are Python 3.12, AWS CLI, AWS SAM CLI, an AWS account/region, and credentials from the standard AWS credential chain. Validate identity without printing credentials:

```bash
aws sts get-caller-identity
export AWS_REGION=us-east-1
```

`infra/deploy.sh` refuses to run without SAM, AWS CLI, an explicit region, and `CYBERSENTINEL_WEB_ORIGIN`. It performs validation, a SAM build, a non-destructive deploy, output retrieval, temporary web configuration injection, S3 sync, and a health check. It uses `sam deploy --resolve-s3` so SAM can manage the deployment artifact bucket without requiring a manually provisioned packaging bucket. It never runs `sam delete`, deletes buckets, or deletes stacks.

Configure deployment without committing secrets:

```bash
export AWS_REGION=us-east-1
export CYBERSENTINEL_WEB_ORIGIN=http://cybersentinel-web.s3-website-us-east-1.amazonaws.com
export CYBERSENTINEL_STACK_NAME=cybersentinel
# Optional explicit globally unique name; leave unset for a generated bucket.
export CYBERSENTINEL_WEB_BUCKET_NAME=your-unique-cybersentinel-web
# LLM remains off unless explicitly enabled.
export CYBERSENTINEL_LLM_ENABLED=false
./infra/deploy.sh
```

The generated S3 website endpoint is HTTP-only because CloudFront is intentionally not introduced. Open the exact `http://...s3-website-...amazonaws.com` endpoint, not HTTPS; HTTPS-Only browser modes or extensions may upgrade the request and cause a connection reset because S3 website endpoints do not terminate TLS. Public S3 website hosting is an explicit tradeoff: only static website objects are publicly readable, the bucket is retained on stack replacement/deletion, and no user data is stored there. Account-level S3 Block Public Access or organizational policies may prevent this optional hosting mode; do not weaken account controls without approval. For a hardened HTTPS production site, approve a future static-hosting change.

The API CORS origin is the exact `CYBERSENTINEL_WEB_ORIGIN` value—never `*`. Because the S3 origin must be known before API deployment, use a predictable named bucket and its exact regional website origin when possible. The source web files remain localhost-neutral; deployment injects the API output only into a temporary staging copy, so a production upload cannot accidentally retain localhost configuration.

Lambda uses the existing `app.main.handler` Mangum entry point. SAM packages `backend/requirements.txt`, including FastAPI, Mangum, Pydantic, scikit-learn, joblib, and the trusted model artifact. The optional Anthropic SDK is in `backend/requirements-llm.txt`; it is added to the SAM staging directory only when LLM is explicitly enabled. The template's default LLM mode is false. Non-secret settings are CloudFormation parameters/environment variables. `AnthropicApiKey` is an optional `NoEcho` parameter and is never committed or printed; for a production LLM deployment, prefer supplying it from an approved secret-aware release system rather than shell history, and keep LLM disabled otherwise. The frontend, extension, and CLI never receive this key.

The stack outputs `ApiUrl`, `WebBucket`, and `WebEndpoint`. Verify after deployment:

```bash
API_URL=$(aws cloudformation describe-stacks --stack-name "$CYBERSENTINEL_STACK_NAME" --query 'Stacks[0].Outputs[?OutputKey==`ApiUrl`].OutputValue' --output text)
curl --fail --silent --show-error "$API_URL/health"
```

The current API has no authentication or application-level rate limiting. API Gateway's HTTPS transport does not substitute for abuse controls. Default Lambda/CloudWatch operational logs are retained, but the application does not log request bodies, credentials, OTPs, API keys, or complete sensitive URLs.

### GitHub Actions CI/CD

```text
GitHub
   │
   ▼
GitHub Actions
   │
   ├── Test
   ├── Build
   └── Deploy
```

CI runs on pushes and pull requests and covers backend pytest, CLI pytest, and extension syntax/security/runtime checks. CI sets LLM disabled and does not receive the Anthropic key. Production deployment runs only after those jobs pass on a push to `main`. It uses GitHub OIDC via `AWS_DEPLOY_ROLE_ARN`, not long-lived AWS access keys. Configure repository/environment variables `AWS_REGION`, `CYBERSENTINEL_WEB_ORIGIN`, optional `CYBERSENTINEL_STACK_NAME`, and optional `CYBERSENTINEL_WEB_BUCKET_NAME`; configure the OIDC role ARN as a secret. Deployment has only `id-token: write` and `contents: read` permissions.

A failed smoke test fails the workflow. To roll back, redeploy a known-good commit to the same stack. To remove the stack intentionally, run an explicit reviewed `sam delete --stack-name <name> --region <region>`; the retained S3 bucket must be reviewed and removed separately only after confirming its contents and ownership.

AWS and Anthropic usage may incur charges. This design intentionally avoids NAT Gateway, RDS, EC2, ECS, CloudFront, and unnecessary VPC infrastructure, but it does not promise zero cost. Billing settings are not modified by this repository. Any long-lived access key exposed during setup must be deactivated and deleted after replacement; future GitHub deployments should use the configured OIDC role rather than static keys.

## Lambda Package Optimisation

Phase 10A measured a clean package outside source control and separated local-server/optional-LLM dependencies from core Lambda runtime dependencies. The core package is still large because native scientific dependencies dominate. The actual SAM core build is the deployment measurement:

```text
Baseline estimate: 231.95 MiB uncompressed / 71.72 MiB compressed
Optimized core:    203.74 MiB uncompressed / 63.79 MiB compressed
Actual SAM core:   203.73 MiB uncompressed / 63.43 MiB compressed
Optional LLM:      209.17 MiB uncompressed / 65.60 MiB compressed
```

The largest optimized contributors are SciPy (`76.76 MiB` plus `scipy.libs` at `29.76 MiB`), scikit-learn (`29.15 MiB`), NumPy (`27.28 MiB` plus `numpy.libs` at `27.04 MiB`), and Pydantic Core (`4.73 MiB`). These native/runtime components were retained because the persisted TF-IDF + Logistic Regression pipeline requires scikit-learn, NumPy, SciPy, and joblib at inference time. `uvicorn[standard]` was moved to development requirements. Anthropic was isolated to the optional requirement file and lazy-imported.

The reproducible local report tool is `infra/analyze_lambda_package.py`; full measurements and dependency decisions are in [`infra/package-report.md`](infra/package-report.md). No installed package files were manually deleted, no model artifact was regenerated, and no runtime package installation was introduced. The actual SAM core remains approximately `13.43 MiB` above the direct compressed ZIP target, although it is within the uncompressed Lambda limit. Lambda Layers or another approved packaging strategy remain a future deployment blocker.

## Phase status

Phase 9 adds a standard-library, pip-installable SOC analyst CLI with URL, UTF-8 file, and stdin workflows; canonical JSON output; safe human rendering; verdict-aware exit codes; bounded input; and deterministic API errors. It preserves the API as the only detection source and makes no model, scoring, web, extension, or infrastructure changes. Deployment requires explicit approval in a later phase.
