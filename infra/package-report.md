# Lambda package analysis — Phase 10A

This report was generated locally on 2026-08-28. No AWS, SAM deployment, or Lambda API call was performed. The reproducible inventory tool is `infra/analyze_lambda_package.py`.

## Iterations

| Iteration | Contents | Uncompressed | Compressed ZIP |
|---|---|---:|---:|
| Baseline | Existing runtime requirements, including `uvicorn[standard]` and Anthropic SDK, application source, artifact | 243,220,280 bytes / 231.95 MiB | 75,206,631 bytes / 71.72 MiB |
| Optimized core | Core runtime requirements, no `uvicorn`, no Anthropic SDK, application source, artifact, no tests/caches | 213,634,516 bytes / 203.74 MiB | 66,885,595 bytes / 63.79 MiB |
| Optional LLM | Core package plus `requirements-llm.txt` | 219,330,147 bytes / 209.17 MiB | 68,788,072 bytes / 65.60 MiB |
| Actual SAM core build | SAM-built `.aws-sam/build/CyberSentinelApiFunction` from deployment-only source staging | 213,621,294 bytes / 203.73 MiB | 66,512,768 bytes / 63.43 MiB |

The baseline was an estimate produced before the Phase 10A split. The optimized packages were assembled into `/tmp/cybersentinel-lambda-phase10a` from clean dependency targets. The actual SAM build was performed with SAM CLI 1.165.0 and Python 3.12.13 after creating the ignored `.lambda-source/` staging directory. The package report command is:

```bash
python infra/analyze_lambda_package.py \
  /tmp/cybersentinel-lambda-phase10a/core \
  --zip /tmp/cybersentinel-lambda-phase10a/core.zip
```

## Largest optimized contributors

| Contributor | Approximate uncompressed size |
|---|---:|
| `scipy` | 76.76 MiB |
| `scipy.libs` | 29.76 MiB |
| `sklearn` | 29.15 MiB |
| `numpy` | 27.28 MiB |
| `numpy.libs` | 27.04 MiB |
| `pydantic_core` | 4.73 MiB |
| application source and ML artifact | 1.30 MiB |
| `joblib` | 0.87 MiB |
| `fastapi` | 0.75 MiB |
| `mangum` | 0.04 MiB |

The apparent `scipy`/`numpy` library and `.libs` entries are separate native package directories, not duplicates. Their compiled numerical libraries are required by the installed scikit-learn runtime and were not manually deleted.

## Dependency review

| Package | Runtime use | Decision |
|---|---|---|
| FastAPI | `backend/app/main.py`, routes | Retained |
| Mangum | Lambda handler in `backend/app/main.py` | Retained |
| Pydantic | Public and internal schemas | Retained |
| Pydantic Core | Pydantic runtime | Retained transitively |
| scikit-learn | Deserializes and executes the persisted TF-IDF/Logistic Regression pipeline | Retained; core functionality |
| NumPy | scikit-learn numerical runtime | Retained transitively |
| SciPy | scikit-learn runtime dependency/native numerical support | Retained transitively |
| joblib | Trusted model artifact loading | Retained |
| Anthropic SDK | Only `backend/app/llm/client.py`, when LLM is enabled | Moved to optional `requirements-llm.txt`; lazy imported |
| `uvicorn[standard]` | Local development server only | Moved to `requirements-dev.txt`; not Lambda runtime |
| HTTPX | TestClient/tests only | Not in runtime requirements |
| pytest | Tests only | Not in runtime requirements |

`trainer.py` uses scikit-learn/joblib for offline training, but inference also requires scikit-learn/joblib because the persisted pipeline contains the vectorizers and Logistic Regression estimator. No pandas or dataset tooling is a runtime dependency.

## Optional LLM strategy

`backend/requirements.txt` now contains only core Lambda dependencies. `backend/requirements-llm.txt` contains the optional Anthropic SDK. `backend/requirements-dev.txt` installs both so local LLM tests continue to work.

`backend/app/llm/client.py` no longer imports Anthropic at module import time. It imports the SDK only when `AnthropicLLMClient` is constructed for an enabled, keyed configuration. The core package was imported successfully with Anthropic deliberately blocked. The LLM package was also imported successfully with the optional dependency installed.

`infra/deploy.sh` packages the core dependency set by default. If `CYBERSENTINEL_LLM_ENABLED=true`, it requires `ANTHROPIC_API_KEY` and installs `requirements-llm.txt` into the SAM staging directory at build time. This is not runtime package installation. LLM remains disabled by default.

## Deployment artifact exclusions

The clean package contains application code, runtime dependencies, and the trusted model artifact only. Tests, raw datasets, development caches, bytecode caches, local virtual environments, Git metadata, and CLI/web source are not copied into the Lambda package. `app/ml/preprocessing.py` is intentionally retained because the persisted TF-IDF pipeline references its `preprocess_text` callable when unpickling/loading the model; only offline `app/ml/trainer.py` is excluded. No installed package files were manually removed.

## Limit result

The actual SAM core build is smaller than the Phase 10A estimate because SAM packages deployment-only source staging without tests, offline training code, raw data, development manifests, or the optional Anthropic SDK. Required inference preprocessing remains included. It remains under the approximate 250 MiB uncompressed limit.

The optimized core package is smaller but still exceeds the direct Lambda ZIP compressed upload limit:

```text
Actual SAM core build: 63.43 MiB compressed
Direct Lambda ZIP target: approximately 50 MiB compressed
Remaining compressed excess: approximately 13.43 MiB
```

The actual SAM core is below the approximate 250 MiB uncompressed Lambda limit at 203.73 MiB, but the compressed direct-upload limit remains the blocker. The optional-LLM package is larger at 65.60 MiB compressed. Lambda Layers or another approved packaging strategy remain necessary before deployment; neither was introduced in Phase 10A or 10B.
