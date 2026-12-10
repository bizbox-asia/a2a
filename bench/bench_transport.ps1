#requires -Version 5.1
<#
.SYNOPSIS
  Measure a2a CLI round-trip over HTTP and Iroh on one machine.

.DESCRIPTION
  Starts one mock node with both transports, builds one config per transport,
  runs warmups + N alternating samples, and writes CSV + summary JSON/MD.

  This measures user-visible CLI latency, including process startup. It is not
  a pure protocol microbenchmark. Use it as a reproducible baseline, not as a
  claim that Iroh is faster on a LAN.

.EXAMPLE
  .\bench_transport.ps1 -Iterations 30 -Warmup 5
#>
param(
  [int]$Iterations = 30,
  [int]$Warmup = 5,
  [int]$Port = 9210,
  [string]$Token = "bench-token",
  [string]$Bin = ""
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $Bin) {
  $Bin = Join-Path $Root "target\release\a2a.exe"
  if (-not (Test-Path $Bin)) { $Bin = Join-Path $Root "target\debug\a2a.exe" }
}
if (-not (Test-Path $Bin)) { throw "Binary not found. Run: cargo build --release" }

$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$RunDir = Join-Path ([System.IO.Path]::GetTempPath()) "a2a-bench-$Stamp"
New-Item -ItemType Directory -Force -Path $RunDir | Out-Null

$HttpCfg = Join-Path $RunDir "agents-http.json"
$IrohCfg = Join-Path $RunDir "agents-iroh.json"
$ErrLog = Join-Path $RunDir "node.err"
$OutLog = Join-Path $RunDir "node.out"
$Csv = Join-Path $RunDir "samples.csv"
$SummaryJson = Join-Path $RunDir "summary.json"
$SummaryMd = Join-Path $RunDir "summary.md"

function Write-Utf8NoBom([string]$Path, [string]$Text) {
  [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Wait-Health([int]$Port, [int]$TimeoutSec = 20) {
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  while ((Get-Date) -lt $deadline) {
    try {
      $r = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 2
      if ($r.status -eq "ok") { return $true }
    } catch {
      Start-Sleep -Milliseconds 200
    }
  }
  return $false
}

function Get-Stats([double[]]$Values) {
  if (-not $Values -or $Values.Count -eq 0) { return $null }
  $sorted = $Values | Sort-Object
  $n = $sorted.Count
  $sum = ($sorted | Measure-Object -Sum).Sum
  $mean = $sum / $n
  $variance = 0.0
  foreach ($v in $sorted) { $variance += [math]::Pow(($v - $mean), 2) }
  $variance = $variance / [math]::Max(1, $n - 1)
  [pscustomobject]@{
    n      = $n
    mean   = [math]::Round($mean, 2)
    p50    = [math]::Round($sorted[[int][math]::Floor($n * 0.50)], 2)
    p95    = [math]::Round($sorted[[math]::Min($n - 1, [int][math]::Floor($n * 0.95))], 2)
    min    = [math]::Round($sorted[0], 2)
    max    = [math]::Round($sorted[$n - 1], 2)
    stdev  = [math]::Round([math]::Sqrt($variance), 2)
  }
}

function Invoke-Sample([string]$Transport, [string]$Op, [int]$Iteration) {
  $cfg = if ($Transport -eq "http") { $HttpCfg } else { $IrohCfg }
  $cliArgs = if ($Op -eq "ping") {
    @("ping", "--config", $cfg)
  } else {
    @("send", "bench-$Transport", "benchmark task $Iteration", "--async-mode", "--config", $cfg)
  }

  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $output = & $Bin @cliArgs 2>$null
  $code = $LASTEXITCODE
  $sw.Stop()

  [pscustomobject]@{
    transport = $Transport
    op        = $Op
    iteration = $Iteration
    ms        = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
    ok        = ($code -eq 0)
    tail      = (($output | Out-String).Trim() -split "`n" | Select-Object -Last 1)
  }
}

$node = $null
try {
  Write-Host "a2a benchmark"
  Write-Host "  binary: $Bin"
  Write-Host "  run:    $RunDir"
  Write-Host "  n=$Iterations, warmup=$Warmup, port=$Port"

  $nodeArgs = @(
    "serve", "--name", "bench-node", "--mode", "mock",
    "--bind", "127.0.0.1", "--port", "$Port",
    "--iroh", "--token", $Token, "--print-token"
  )
  $node = Start-Process -FilePath $Bin -ArgumentList $nodeArgs `
    -WorkingDirectory $RunDir -RedirectStandardError $ErrLog -RedirectStandardOutput $OutLog `
    -PassThru -WindowStyle Hidden

  if (-not (Wait-Health -Port $Port -TimeoutSec 25)) {
    throw "Node did not become healthy. See $ErrLog"
  }

  $stderr = Get-Content -Raw $ErrLog
  $m = [regex]::Match($stderr, "EndpointId:\s*([0-9a-fA-F]{64})")
  if (-not $m.Success) { throw "Could not parse EndpointId from $ErrLog" }
  $endpointId = $m.Groups[1].Value

  Write-Utf8NoBom $HttpCfg ("{`n  `"agents`": [{`n    `"id`": `"bench-http`",`n    `"role`": `"`",`n    `"url`": `"http://127.0.0.1:$Port`",`n    `"token`": `"$Token`"`n  }]`n}`n")

  $joinSw = [System.Diagnostics.Stopwatch]::StartNew()
  & $Bin join "iroh://$endpointId" --id "bench-iroh" --token $Token --no-verify --config $IrohCfg | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "join failed" }
  $joinSw.Stop()

  if (-not (Test-Path $IrohCfg)) { throw "Iroh config was not created" }

  Write-Host ("  node healthy, endpoint {0}..., join {1:N0} ms" -f $endpointId.Substring(0, 12), $joinSw.Elapsed.TotalMilliseconds)

  foreach ($op in @("ping", "send")) {
    for ($i = 0; $i -lt $Warmup; $i++) {
      Invoke-Sample "http" $op (-1 * ($i + 1)) | Out-Null
      Invoke-Sample "iroh" $op (-1 * ($i + 1)) | Out-Null
    }
  }

  $samples = New-Object System.Collections.Generic.List[object]
  for ($i = 0; $i -lt $Iterations; $i++) {
    foreach ($op in @("ping", "send")) {
      # Alternate order each iteration to reduce drift bias.
      if ($i % 2 -eq 0) {
        $samples.Add((Invoke-Sample "http" $op $i))
        $samples.Add((Invoke-Sample "iroh" $op $i))
      } else {
        $samples.Add((Invoke-Sample "iroh" $op $i))
        $samples.Add((Invoke-Sample "http" $op $i))
      }
    }
  }

  $samples | Export-Csv -Path $Csv -NoTypeInformation -Encoding UTF8

  $summary = @()
  foreach ($op in @("ping", "send")) {
    foreach ($t in @("http", "iroh")) {
      $vals = @($samples | Where-Object { $_.op -eq $op -and $_.transport -eq $t -and $_.ok } | ForEach-Object { [double]$_.ms })
      $stats = Get-Stats $vals
      if ($stats) {
        $summary += [pscustomobject]@{
          op = $op; transport = $t; n = $stats.n;
          mean_ms = $stats.mean; p50_ms = $stats.p50; p95_ms = $stats.p95;
          min_ms = $stats.min; max_ms = $stats.max; stdev_ms = $stats.stdev
        }
      }
    }
  }

  $meta = [pscustomobject]@{
    generated_at = (Get-Date).ToString("o")
    iterations = $Iterations
    warmup = $Warmup
    port = $Port
    join_ms = [math]::Round($joinSw.Elapsed.TotalMilliseconds, 2)
    endpoint_id_prefix = $endpointId.Substring(0, 12)
    note = "CLI end-to-end latency on one machine, including process startup. Not a pure transport microbenchmark."
  }

  Write-Utf8NoBom $SummaryJson (($meta | ConvertTo-Json) + "`n" + (($summary | ConvertTo-Json -Depth 4)))
  $lines = @("# a2a transport benchmark", "", "Generated: $($meta.generated_at)", "", "Iterations: $Iterations, warmup: $Warmup, port: $Port", "Join time: $($meta.join_ms) ms", "", "| op | transport | n | mean ms | p50 ms | p95 ms | min ms | max ms | stdev |", "|---|---|---:|---:|---:|---:|---:|---:|---:|")
  foreach ($row in $summary) {
    $lines += ("| {0} | {1} | {2} | {3} | {4} | {5} | {6} | {7} | {8} |" -f $row.op, $row.transport, $row.n, $row.mean_ms, $row.p50_ms, $row.p95_ms, $row.min_ms, $row.max_ms, $row.stdev_ms)
  }
  $lines += ""
  $lines += "Note: $($meta.note)"
  Write-Utf8NoBom $SummaryMd (($lines -join "`n") + "`n")

  Write-Host ""
  Get-Content $SummaryMd
  Write-Host ""
  Write-Host "CSV:     $Csv"
  Write-Host "Summary: $SummaryMd"
  Write-Host "JSON:    $SummaryJson"
} finally {
  if ($node -and -not $node.HasExited) {
    Stop-Process -Id $node.Id -Force -ErrorAction SilentlyContinue
  }
}
