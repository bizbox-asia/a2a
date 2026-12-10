# Mandatory gate before opening an MR / merging. Stops at the first error.
# Usage: scripts/gate.ps1 [-Log gate.log] [-AllowDirty] [-StopRunning]
# -AllowDirty is for local checks only; a DIRTY log must not be used as evidence.
# -StopRunning stops any running a2a.exe locking this checkout's target release binary.
param(
    [string]$Log = '',
    [switch]$AllowDirty,
    [switch]$StopRunning
)
$ErrorActionPreference = 'Continue'
Push-Location (Join-Path $PSScriptRoot '..')
$transcript = $false
try {
    if ($Log) {
        Start-Transcript -Path $Log -Append | Out-Null
        $transcript = $true
    }

    # Git exports GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE/... to every hook. If they
    # reach `cargo test`, git-fixture tests act on the outer checkout instead of
    # their temp repo (T19 rewrote `.git/config` this way). The pre-push hook uses
    # scripts/lib/git-env.sh; clear the same set here so a Windows invocation
    # started from a hook is equally safe.
    $hookEnvVars = @(
        'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', 'GIT_PREFIX',
        'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_NAMESPACE'
    )
    $scrubbed = @($hookEnvVars | Where-Object { Test-Path "env:$_" })
    foreach ($name in $scrubbed) { Remove-Item "env:$name" -ErrorAction SilentlyContinue }
    if ($scrubbed) { Write-Host "==> scrubbed inherited git hook env: $($scrubbed -join ' ')" }

    $sha = (git rev-parse --short HEAD)
    $dirty = git status --porcelain
    if ($dirty -and -not $AllowDirty) {
        throw "worktree is dirty; commit/stash first (or pass -AllowDirty for a non-evidence run)"
    }
    if ($dirty) { Write-Host 'WARNING: DIRTY worktree — this log is NOT valid merge evidence' }
    Write-Host "HEAD $sha · $([System.Runtime.InteropServices.RuntimeInformation]::OSDescription) · $([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture)"

    Write-Host '==> git hook env guard'
    if ($env:GIT_DIR -or $env:GIT_WORK_TREE) {
        throw "GIT_DIR/GIT_WORK_TREE still set after the scrub; refusing to gate"
    }
    $top = (git rev-parse --show-toplevel 2>$null)
    if (-not $top) { throw "not inside a git work tree; refusing to gate" }
    if ((Resolve-Path $top).Path -ne (Resolve-Path '.').Path) {
        throw "git resolves to $top, not the current directory; refusing to gate a different checkout"
    }

    Write-Host '==> secret guard'
    $forbidden = git ls-files | Where-Object {
        $_ -match '(^|/)(agents\.local\.json|\.env|id_rsa|id_ed25519|.*\.(token|iroh\.key|pem|p12))$'
    }
    if ($forbidden) {
        Write-Host ($forbidden -join "`n")
        throw 'forbidden tracked secret files'
    }
    $staged = git diff --cached -U0
    if ($staged -match 'BEGIN (OPENSSH|RSA|EC|PGP) PRIVATE KEY|PRIVATE-TOKEN:') {
        throw 'secret material in staged diff'
    }

    function Run-Step([string]$Label, [scriptblock]$Block) {
        Write-Host "==> $Label"
        & $Block
        if ($LASTEXITCODE -ne 0) { throw "$Label failed (exit $LASTEXITCODE)" }
    }

    Write-Host '==> msrv guard'
    $hostLine = (rustc -vV | Where-Object { $_ -like 'host:*' } | Select-Object -First 1)
    if (-not $hostLine) { throw 'msrv guard: failed to detect rustc host triple' }
    $hostTriple = ($hostLine -replace '^host:\s*', '').Trim()
    $metaJson = (cargo metadata --format-version 1 --locked --filter-platform $hostTriple | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "msrv guard: cargo metadata failed (exit $LASTEXITCODE)" }
    $meta = $metaJson | ConvertFrom-Json
    $rootPkg = $meta.packages | Where-Object { $_.name -eq 'a2a' } | Select-Object -First 1
    if (-not $rootPkg -or -not $rootPkg.rust_version) {
        throw 'msrv guard: Cargo.toml is missing package.rust-version'
    }
    function Parse-RustVer([string]$raw) {
        $p = @($raw.Trim().Split('.') | ForEach-Object { [int]$_ })
        while ($p.Count -lt 3) { $p += 0 }
        return [version]::new($p[0], $p[1], $p[2])
    }
    $declaredStr = [string]$rootPkg.rust_version
    $declaredVer = Parse-RustVer $declaredStr
    $maxDepVer = [version]::new(0, 0, 0)
    $maxDepStr = '0.0.0'
    $msrvViolations = @()
    foreach ($pkg in $meta.packages) {
        if ($pkg.name -eq 'a2a' -or -not $pkg.rust_version) { continue }
        $depVer = Parse-RustVer ([string]$pkg.rust_version)
        if ($depVer -gt $maxDepVer) {
            $maxDepVer = $depVer
            $maxDepStr = [string]$pkg.rust_version
        }
        if ($depVer -gt $declaredVer) {
            $msrvViolations += "$($pkg.name) $($pkg.version) requires $($pkg.rust_version)"
        }
    }
    if ($msrvViolations.Count -gt 0) {
        Write-Host "msrv guard: declared rust-version=$declaredStr is below locked dependency MSRV ($maxDepStr):"
        $msrvViolations | Select-Object -First 10 | ForEach-Object { Write-Host "  - $_" }
        throw "msrv guard failed: rust-version $declaredStr < $maxDepStr"
    }
    Write-Host "MSRV OK declared=$declaredStr max_dep=$maxDepStr"

    Run-Step 'fmt'           { cargo fmt --all -- --check }
    Run-Step 'clippy'        { cargo clippy --all-targets --locked -- -D warnings }
    Run-Step 'test'          { cargo test --all-targets --locked }

    Write-Host '==> release binary lock check'
    $repoPath = (Resolve-Path '.').Path
    $gateBin = Join-Path $repoPath 'target\gate\release\a2a.exe'
    $lockingProcs = @(
        Get-Process -Name 'a2a' -ErrorAction SilentlyContinue | Where-Object {
            $_.Path -and ($_.Path -ieq $gateBin)
        }
    )
    if ($lockingProcs.Count -gt 0) {
        $summary = ($lockingProcs | ForEach-Object { "PID=$($_.Id) ($($_.Path))" }) -join ', '
        if ($StopRunning) {
            Write-Host "Stopping locking a2a process(es): $summary"
            $lockingProcs | ForEach-Object {
                Stop-Process -Id $_.Id -Force -ErrorAction Stop
                Wait-Process -Id $_.Id -Timeout 5 -ErrorAction SilentlyContinue
            }
        } else {
            throw "gate release binary is locked by running process(es): $summary. Stop them or re-run with -StopRunning."
        }
    }

    Run-Step 'build release' { cargo build --release --locked --target-dir target/gate }

    Write-Host "GATE OK sha=$sha"
}
finally {
    if ($transcript) { Stop-Transcript | Out-Null }
    Pop-Location
}
