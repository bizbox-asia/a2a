$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Bin = Join-Path $RootDir "target\release\a2a.exe"
if (-not (Test-Path $Bin)) {
    $Bin = Join-Path $RootDir "target\debug\a2a.exe"
}
if (-not (Test-Path $Bin)) {
    Write-Error "Binary not found. Run: cargo build --release"
    exit 1
}

$Cfg = Join-Path $RootDir "agents.json"
$Nodes = @(
    @{ Name = "agy-1";      Port = 9101; Desc = "Antigravity Machine 1" },
    @{ Name = "agy-2";      Port = 9102; Desc = "Antigravity Machine 2" },
    @{ Name = "opencode-1"; Port = 9103; Desc = "OpenCode Machine 1" },
    @{ Name = "opencode-2"; Port = 9104; Desc = "OpenCode Machine 2" }
)

$Procs = @()

try {
    Write-Host "Starting 4 A2A mock nodes using $Bin ..."
    foreach ($n in $Nodes) {
        $args = @(
            "serve",
            "--name", $n.Name,
            "--mode", "mock",
            "--port", "$($n.Port)",
            "--description", "`"$($n.Desc)`""
        )
        $p = Start-Process -FilePath $Bin -ArgumentList $args -WindowStyle Hidden -PassThru
        $Procs += $p
    }

    # Wait until all 4 nodes respond to /health (up to 10 seconds)
    $deadline = (Get-Date).AddSeconds(10)
    foreach ($n in $Nodes) {
        $ready = $false
        while ((Get-Date) -lt $deadline) {
            try {
                $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$($n.Port)/health" -TimeoutSec 2
                if ($resp.status -eq "ok") {
                    $ready = $true
                    break
                }
            } catch {
                Start-Sleep -Milliseconds 150
            }
        }
        if (-not $ready) {
            throw "Node $($n.Name) on port $($n.Port) failed to start within timeout."
        }
    }

    Write-Host ""
    Write-Host "=== 1. CLI ping (discover 4 nodes) ==="
    $pingOut = (& $Bin ping --config $Cfg | Out-String).Trim()
    Write-Host $pingOut
    if ($LASTEXITCODE -ne 0) { throw "CLI ping exited with code $LASTEXITCODE" }

    $pingJson = $pingOut | ConvertFrom-Json
    $onlineCount = ($pingJson | Where-Object { $_.status -eq "online" }).Count
    if ($onlineCount -ne 4) {
        throw "Expected 4 online nodes from ping, got $onlineCount"
    }

    Write-Host ""
    Write-Host "=== 2. CLI send all (parallel broadcast) ==="
    $sendOut = (& $Bin send all "Smoke test from orchestrator" --config $Cfg | Out-String).Trim()
    Write-Host $sendOut
    if ($LASTEXITCODE -ne 0) { throw "CLI send all exited with code $LASTEXITCODE" }

    foreach ($n in $Nodes) {
        if ($sendOut -notmatch [regex]::Escape("[$($n.Name)]")) {
            throw "Broadcast output missing response from $($n.Name)"
        }
    }

    Write-Host ""
    Write-Host "=== 3. MCP stdio (initialize + tools/list + tools/call discover_agents) ==="
    $mcpInput = @(
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
        '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}',
        '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"discover_agents","arguments":{}}}'
    ) -join "`n"

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Bin
    $psi.Arguments = "mcp --config `"$Cfg`""
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $psi.StandardErrorEncoding = [System.Text.UTF8Encoding]::new($false)

    $mcpProc = [System.Diagnostics.Process]::Start($psi)
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($mcpInput + "`n")
    $mcpProc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $mcpProc.StandardInput.BaseStream.Flush()
    $mcpProc.StandardInput.BaseStream.Close()

    $mcpStdout = $mcpProc.StandardOutput.ReadToEnd().Trim()
    $mcpStderr = $mcpProc.StandardError.ReadToEnd().Trim()
    $mcpProc.WaitForExit(10000) | Out-Null

    Write-Host $mcpStdout
    if ($mcpProc.ExitCode -ne 0) {
        if ($mcpStderr) { Write-Host $mcpStderr }
        throw "MCP stdio process exited with code $($mcpProc.ExitCode)"
    }

    $lines = $mcpStdout -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 }
    if ($lines.Count -ne 3) {
        throw "Expected 3 JSON-RPC responses from MCP stdio, got $($lines.Count)"
    }

    $r1 = $lines[0] | ConvertFrom-Json
    $r2 = $lines[1] | ConvertFrom-Json
    $r3 = $lines[2] | ConvertFrom-Json

    if ($r1.result.serverInfo.name -ne "a2a") { throw "MCP initialize failed" }
    if ($r2.result.tools.Count -lt 5) { throw "MCP tools/list returned fewer than 5 tools" }
    if ($r3.result.isError -eq $true) { throw "MCP discover_agents returned isError=true" }

    $discovered = $r3.result.content[0].text | ConvertFrom-Json
    $mcpOnlineCount = ($discovered | Where-Object { $_.status -eq "online" }).Count
    if ($mcpOnlineCount -ne 4) {
        throw "Expected 4 online nodes from MCP discover_agents, got $mcpOnlineCount"
    }

    Write-Host ""
    Write-Host "ALL WINDOWS SMOKE TESTS PASSED (4/4 nodes online, ping, send all, MCP stdio)." -ForegroundColor Green
}
finally {
    foreach ($p in $Procs) {
        if ($p -and -not $p.HasExited) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
