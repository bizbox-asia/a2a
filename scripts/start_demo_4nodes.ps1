$ErrorActionPreference = "Stop"

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Bin = Join-Path $RootDir "target\release\a2a.exe"
if (-not (Test-Path $Bin)) {
    $Bin = Join-Path $RootDir "target\debug\a2a.exe"
}
if (-not (Test-Path $Bin)) {
    Write-Error "Binary not found. Run: cargo build --release"
    exit 1
}

Write-Host "Starting 4 A2A nodes in MOCK mode using $Bin"
Write-Host "Press Ctrl+C to stop all nodes."

$Nodes = @(
    @{ Name = "agy-1";      Port = 9101; Desc = "Antigravity Machine 1 (Frontend & Orchestrator)" },
    @{ Name = "agy-2";      Port = 9102; Desc = "Antigravity Machine 2 (Backend & CI)" },
    @{ Name = "opencode-1"; Port = 9103; Desc = "OpenCode Machine 1 (Code Review & Refactor)" },
    @{ Name = "opencode-2"; Port = 9104; Desc = "OpenCode Machine 2 (Test Runner & Build)" }
)

$Procs = @()

try {
    foreach ($n in $Nodes) {
        $args = @(
            "serve",
            "--name", $n.Name,
            "--mode", "mock",
            "--port", "$($n.Port)",
            "--description", "`"$($n.Desc)`""
        )
        $p = Start-Process -FilePath $Bin -ArgumentList $args -NoNewWindow -PassThru
        $Procs += $p
        Write-Host "  Started $($n.Name) on port $($n.Port) (PID $($p.Id))"
    }

    while ($true) {
        $alive = $Procs | Where-Object { -not $_.HasExited }
        if (-not $alive) {
            break
        }
        Start-Sleep -Milliseconds 500
    }
}
finally {
    Write-Host ""
    Write-Host "Stopping all 4 A2A nodes..."
    foreach ($p in $Procs) {
        if ($p -and -not $p.HasExited) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
