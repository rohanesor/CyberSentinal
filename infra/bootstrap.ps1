<#
CyberSentinel - one-time setup for automatic deployment.

After this runs once, every push to the `main` branch on GitHub:
  tests -> e2e tests -> deploys Lambda API + CloudFront web -> live e2e tests.
No AWS keys are ever stored in GitHub or in this repo (GitHub uses OIDC).

Run from PowerShell in the repo root:
  powershell -ExecutionPolicy Bypass -File .\infra\bootstrap.ps1 -GitHubOwner rohanesor

Needs: AWS CLI v2, git, GitHub CLI (gh) signed in with `gh auth login`.
#>
param(
  [Parameter(Mandatory = $true)][string]$GitHubOwner,
  [string]$GitHubRepo = "CyberSentinel",
  [string]$AwsProfile = "cybersentinel",
  [string]$Region = "ap-south-1",
  [string]$AppStackName = "cybersentinel",
  [switch]$Private
)
# Native tools write to stderr on normal "not found" checks; PowerShell 5.1 would
# turn that into a crash under "Stop". Every call below checks $LASTEXITCODE instead.
$ErrorActionPreference = "Continue"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Green }
function Need($cmd, $hint) {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "'$cmd' not found. $hint" }
}
function Invoke-Aws { & aws.exe @args --profile $AwsProfile --region $Region; if ($LASTEXITCODE -ne 0) { throw "aws $($args[0]) $($args[1]) failed" } }

Need aws "Install: winget install -e --id Amazon.AWSCLI"
Need git "Install: winget install -e --id Git.Git"
Need gh  "Install: winget install -e --id GitHub.cli   then run: gh auth login"

# 1. AWS sign-in (browser login, no access keys)
Step "Checking AWS sign-in (profile '$AwsProfile')"
& aws.exe sts get-caller-identity --profile $AwsProfile --region $Region *> $null
if ($LASTEXITCODE -ne 0) {
  & aws.exe login --profile $AwsProfile --region $Region
  if ($LASTEXITCODE -ne 0) { throw "aws login failed" }
}
$account = Invoke-Aws sts get-caller-identity --query Account --output text
Write-Host "AWS account: $account  region: $Region"

# 2. GitHub sign-in
Step "Checking GitHub sign-in"
& gh auth status *> $null
if ($LASTEXITCODE -ne 0) { & gh auth login; if ($LASTEXITCODE -ne 0) { throw "gh auth login failed" } }

# 3. IAM role that GitHub Actions assumes (OIDC, scoped to main branch of this repo)
Step "Creating the GitHub deploy role in AWS"
$roleStack = "$AppStackName-github-oidc"
$create = $null
$prev = & aws.exe cloudformation describe-stacks --stack-name $roleStack --profile $AwsProfile --region $Region `
  --query "Stacks[0].Parameters[?ParameterKey=='CreateOidcProvider'].ParameterValue" --output text 2>$null
if ($LASTEXITCODE -eq 0 -and $prev) {
  $create = $prev.Trim()   # keep whatever the stack already owns
} else {
  $existing = Invoke-Aws iam list-open-id-connect-providers `
    --query "OpenIDConnectProviderList[?contains(Arn,'token.actions.githubusercontent.com')].Arn" --output text
  $create = if ([string]::IsNullOrWhiteSpace($existing) -or $existing -eq "None") { "true" } else { "false" }
}
Invoke-Aws cloudformation deploy --template-file infra/github-oidc-role.yaml --stack-name $roleStack `
  --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset `
  --parameter-overrides "GitHubOwner=$GitHubOwner" "GitHubRepo=$GitHubRepo" "AppStackName=$AppStackName" "CreateOidcProvider=$create"
$roleArn = Invoke-Aws cloudformation describe-stacks --stack-name $roleStack `
  --query "Stacks[0].Outputs[?OutputKey=='DeployRoleArn'].OutputValue" --output text
Write-Host "Deploy role: $roleArn"

# 4. Workflow with e2e + deploy + live e2e
Step "Installing the CI/CD workflow"
New-Item -ItemType Directory -Force .github/workflows | Out-Null
Copy-Item docs/ci.yml.with-e2e .github/workflows/ci.yml -Force

# 5. Git repo + GitHub repo
Step "Preparing the git repository"
git config core.autocrlf false
if (-not (Test-Path .git)) { git init -b main | Out-Null }
$full = "$GitHubOwner/$GitHubRepo"
& gh repo view $full *> $null
$repoExists = ($LASTEXITCODE -eq 0)
if (-not $repoExists) {
  $vis = if ($Private) { "--private" } else { "--public" }
  $ok = Read-Host "GitHub repo $full does not exist. Create it ($vis)? [y/N]"
  if ($ok -ne "y") { throw "Stopped. If the repo has another name, run again with -GitHubRepo <name>." }
  & gh repo create $full $vis
  if ($LASTEXITCODE -ne 0) { throw "gh repo create failed" }
}
$url = "https://github.com/$full.git"
if (git remote | Select-String -Quiet "^origin$") { git remote set-url origin $url } else { git remote add origin $url }

# If GitHub already has history, put this folder's state on top of it (nothing on GitHub is lost).
$base = $null
if ($repoExists) {
  & git fetch origin
  if ($LASTEXITCODE -ne 0) { throw "git fetch failed" }
  $def = (& gh repo view $full --json defaultBranchRef -q .defaultBranchRef.name)
  foreach ($b in @("main", $def)) {
    if ($b) { & git rev-parse --verify --quiet "origin/$b" *> $null; if ($LASTEXITCODE -eq 0) { $base = "origin/$b"; break } }
  }
}
git checkout -B main 2>$null | Out-Null
if ($base) {
  & git merge-base --is-ancestor $base HEAD *> $null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Placing this folder on top of $base (GitHub history kept)."
    & git rev-parse --verify --quiet HEAD *> $null
    if ($LASTEXITCODE -eq 0) { git reset --soft $base | Out-Null } else { git reset $base | Out-Null }
  }
}
git add -A
git update-index --chmod=+x infra/deploy.sh infra/prepare_lambda_source.sh 2>$null
$tracked = git ls-files
foreach ($bad in @("extension.pem", ".env")) {
  if ($tracked -contains $bad) { throw "$bad would be committed - stop. Check .gitignore." }
}
& git diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
  git commit -q -m "CyberSentinel: Lambda + CloudFront deploy with GitHub OIDC"
  if ($LASTEXITCODE -ne 0) { throw "git commit failed (set git user.name / user.email?)" }
}

# 6. Secret + variables used by the deploy job
Step "Setting GitHub secret and variables"
& gh secret set AWS_DEPLOY_ROLE_ARN --repo $full --body $roleArn
& gh variable set AWS_REGION --repo $full --body $Region
& gh variable set CYBERSENTINEL_STACK_NAME --repo $full --body $AppStackName
if ($LASTEXITCODE -ne 0) { throw "Could not set GitHub secret/variables" }

# 7. Push = deploy
Step "Ready"
$go = Read-Host "Push to GitHub main now? This starts tests and the AWS deployment. [y/N]"
if ($go -eq "y") {
  git push -u origin main
  if ($LASTEXITCODE -ne 0) { throw "git push failed" }
  Write-Host "`nWatching the pipeline (Ctrl+C to stop watching; it keeps running)..."
  Start-Sleep -Seconds 8
  & gh run watch --repo $full --exit-status
  $api = & aws.exe cloudformation describe-stacks --stack-name $AppStackName --profile $AwsProfile --region $Region `
    --query "Stacks[0].Outputs[?OutputKey=='ApiUrl'].OutputValue" --output text 2>$null
  $web = & aws.exe cloudformation describe-stacks --stack-name $AppStackName --profile $AwsProfile --region $Region `
    --query "Stacks[0].Outputs[?OutputKey=='WebUrl'].OutputValue" --output text 2>$null
  Write-Host "`nAPI URL: $api`nWeb URL: $web" -ForegroundColor Cyan
} else {
  Write-Host "Later, just run: git push   (every push to main deploys)"
}
