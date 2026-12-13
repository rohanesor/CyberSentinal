# CyberSentinel — deployment checklist (after the Dec 2026 refactor)

Everything below assumes all checks are green:

| Suite | Command | Status at handover |
|---|---|---|
| Backend unit + Indian scam pack | `cd backend && python -m pytest -q` | 253 passed |
| Extension static + smoke | `node extension/tests/static-security.test.mjs && node extension/tests/runtime-smoke.test.mjs` | passed |
| End-to-end (real API + web + unpacked extension in Chromium) | `cd e2e && npm install && npx playwright install chromium && npm test` | 17 passed |

CI runs all of these. The new `e2e` job must pass before `deploy` runs.

## 1. Tools and accounts to set up

| # | Tool / account | Why | What to configure |
|---|---|---|---|
| 1 | **Git + GitHub repo** | This folder has no `.git`, and CI/CD runs from GitHub Actions | `git init`, push to `github.com/rohanesor/<repo>`. Fix the `CyberSentinal` spelling in `npm-cli/package.json` if the repo is really `CyberSentinel`. |
| 2 | **AWS account** + **AWS CLI v2** | Hosts the API (Lambda + API Gateway) and the static web files | `aws configure sso` (or a profile) for the first manual deploy |
| 3 | **AWS SAM CLI** | Builds and deploys `infra/template.yaml` | `sam --version`, then run `infra/deploy.sh` once by hand |
| 4 | **GitHub → AWS OIDC** | Keyless deploys from Actions (already used in `ci.yml`) | IAM identity provider `token.actions.githubusercontent.com`, plus a deploy role trusted only for `repo:<owner>/<repo>:ref:refs/heads/main` with CloudFormation, Lambda, API Gateway, S3, Logs, IAM PassRole (and CloudFront if used) |
| 5 | **GitHub repo settings** | The deploy job reads these | Variables: `AWS_REGION`, `CYBERSENTINEL_STACK_NAME`, `CYBERSENTINEL_WEB_ORIGIN` (the exact HTTPS web origin), `CYBERSENTINEL_WEB_BUCKET_NAME`, optional `CYBERSENTINEL_LLM_*`. Secrets: `AWS_DEPLOY_ROLE_ARN`, optional `ANTHROPIC_API_KEY`. |
| 6 | **HTTPS for the web app** | The S3 website endpoint is HTTP only | Either CloudFront + Origin Access Control (+ ACM certificate in us-east-1 for a custom domain), or GitHub Pages / Cloudflare Pages for `web/` |
| 7 | **AWS Budgets + CloudWatch** | Cost and abuse safety | A monthly budget alert (for example $5), log retention of 14 days, alarms on 5xx and throttles |
| 8 | **SSM Parameter Store** (only if the LLM layer is on) | Keep the Anthropic key out of plain Lambda env vars | A SecureString such as `/cybersentinel/anthropic-api-key`, read at cold start |
| 9 | **Chrome Web Store developer account** (one-time fee) + **Microsoft Edge Add-ons** (free) | Publish the extension | Upload a zip of `extension/`. Add a privacy-policy URL (host it on the web app) and store screenshots (see `docs/design`). Keep `extension.pem` **outside** the repo. |
| 10 | **PyPI account** (Trusted Publishing) and **npm account** | Publish the two CLIs | Check that the package names are free. Add publish workflows later. |
| 11 | Optional: **domain + DNS** (Route 53 or Cloudflare) | A nice URL for web and API | Point it at CloudFront and an API Gateway custom domain |

## 2. Code/infra changes still to make before going public

These remain from `docs/AUDIT_2026-12-13.md`. They are good tasks for pi:

1. `infra/template.yaml`: HttpApi `DefaultRouteSettings` throttling, Lambda reserved concurrency, `AWS::Logs::LogGroup` with 14-day retention, the Anthropic key from SSM, and CloudFront + OAC for the web bucket.
2. `infra/deploy.sh`: after deploying, write the `ApiUrl` output into `web/index.html` (`cybersentinel-api-base`) before syncing to S3.
3. After the first deploy: put the new `ApiUrl` into `extension/config.js`, `extension/manifest.json` `host_permissions`, `npm-cli/src/api.js`, and the URL check in `extension/tests/static-security.test.mjs`.
4. Pin the full Lambda dependency set (`numpy`, `scipy`, `joblib`) next to `scikit-learn==1.9.0`, or build the Lambda with a lockfile.
5. Decide what `confidence` means when the LLM is off (it's always `0.0` today).

## 3. First deploy, in order

1. Push to GitHub. CI must be green, including the e2e job.
2. Set up OIDC, the deploy role and the repo variables/secrets (rows 4–5).
3. Run `infra/deploy.sh` by hand once and note the `ApiUrl` output.
4. Check: `curl $ApiUrl/health` returns `{"status":"ok"}`, and a `POST $ApiUrl/api/v1/analyze` call gives a verdict.
5. Update the API URL in the extension and npm CLI (section 2, step 3), then re-run the tests.
6. From then on, every push to `main` deploys automatically.
7. Zip `extension/` and submit it to the Chrome Web Store and Edge Add-ons.
