# CyberSentinel npm CLI

A zero-dependency Node.js client for the CyberSentinel production detection API. It performs no local detection; heuristics, ML, optional LLM analysis, fusion, and verdicts remain backend-owned.

## Installation

```bash
npm install -g cybersentinel
```

The package is not published yet. For local testing:

```bash
npm install
npm link
```

## Usage

```bash
cybersentinel analyze "https://example.com/login"
cybersentinel analyze "URGENT: Your account will be suspended unless you verify your password."
cybersentinel analyze --file suspicious.txt
cat suspicious.txt | cybersentinel analyze
cybersentinel analyze "https://example.com/login" --json
```

The default API is the verified production endpoint. Override it for development with `--api-url` or `CYBERSENTINEL_API_URL`. Timeout defaults to 30 seconds and can be overridden with `--timeout` or `CYBERSENTINEL_API_TIMEOUT`.

Exit codes:

```text
0 SAFE
1 SUSPICIOUS or UNKNOWN
2 PHISHING, including CRITICAL
3 CLI/input/API/network/timeout/response error
```

URLs are submitted as data for backend structural analysis. The CLI never visits them, resolves their DNS, follows redirects, or calls Anthropic. Input is bounded at 100,000 characters, files are strict UTF-8, and content is not stored, logged, or echoed. JSON mode writes only the canonical backend response to stdout; errors go to stderr.
