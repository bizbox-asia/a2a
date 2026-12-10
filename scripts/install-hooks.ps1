# Enable the repo's shared git hooks (.githooks/).
# Usage: .\scripts\install-hooks.ps1
$ErrorActionPreference = "Stop"

$root = git rev-parse --show-toplevel
if (-not $root) { throw "not inside a git repository" }
Set-Location $root

if (-not (Test-Path ".githooks/pre-push") -or -not (Test-Path ".githooks/pre-commit")) {
    throw ".githooks/pre-commit or .githooks/pre-push is missing; restore them before enabling hooks"
}

git config core.hooksPath .githooks
if ($LASTEXITCODE -ne 0) { throw "git config core.hooksPath failed" }

Write-Host "hooks enabled: core.hooksPath=$((git config core.hooksPath))"
Write-Host "pre-commit blocks conflict markers, secret files, and generated artifacts."
Write-Host "pre-push runs scripts/gate.sh and blocks direct pushes to main."
Write-Host "Escape hatch for an already-gated SHA: `$env:A2A_SKIP_PUSH_GATE='1'"
