# Running `a2a.exe` in the background on Windows

This document covers 2 ways to run `a2a.exe serve` as a background process that starts automatically on Windows:
1. **Task Scheduler** (built into Windows, no extra software).
2. **NSSM (Non-Sucking Service Manager)** (runs as a real Windows Service, with log rotation).

> Replace `D:\workspace\a2a\target\release\a2a.exe`, `--name`, `--mode` (`antigravity` or `opencode`), `--port`, `--workspace`, and `CHANGE_ME_SECRET_TOKEN` to match your machine.

---

## Option 1: Windows Task Scheduler (PowerShell)

Open **PowerShell** (Run as Administrator if you want it to run at boot even before sign-in):

### Antigravity node (`agy-1`)

```powershell
$Binary    = "D:\workspace\a2a\target\release\a2a.exe"
$Workspace = "D:\workspace\your-repo"
$Token     = "CHANGE_ME_SECRET_TOKEN"

$Action = New-ScheduledTaskAction `
    -Execute $Binary `
    -Argument "serve --name agy-1 --mode antigravity --port 9101 --workspace `"$Workspace`" --token `"$Token`"" `
    -WorkingDirectory $Workspace

$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask `
    -TaskName "a2a-agy-1" `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Description "a2a A2A worker server (agy-1)" `
    -Force

Start-ScheduledTask -TaskName "a2a-agy-1"
```

### OpenCode node (`opencode-1`)

Make sure `opencode serve --port 4096` is running, then register a similar task:

```powershell
$Binary = "D:\workspace\a2a\target\release\a2a.exe"
$Token  = "CHANGE_ME_SECRET_TOKEN"

$Action = New-ScheduledTaskAction `
    -Execute $Binary `
    -Argument "serve --name opencode-1 --mode opencode --port 9103 --opencode-url http://127.0.0.1:4096 --token `"$Token`""

$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask `
    -TaskName "a2a-opencode-1" `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Description "a2a A2A worker server (opencode-1)" `
    -Force

Start-ScheduledTask -TaskName "a2a-opencode-1"
```

### Managing Task Scheduler

```powershell
# Check status
Get-ScheduledTask -TaskName "a2a-*" | Get-ScheduledTaskInfo

# Stop / delete a task
Stop-ScheduledTask -TaskName "a2a-agy-1"
Unregister-ScheduledTask -TaskName "a2a-agy-1" -Confirm:$false
```

---

## Option 2: NSSM (Windows Service)

Install NSSM via `winget`, `scoop`, or `choco`:

```powershell
winget install NSSM.NSSM
```

Open **PowerShell (Run as Administrator)** and install the service:

```powershell
$ServiceName = "a2a-agy-1"
$Binary      = "D:\workspace\a2a\target\release\a2a.exe"
$Workspace   = "D:\workspace\your-repo"
$LogDir      = "C:\ProgramData\a2a\logs"

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

nssm install $ServiceName $Binary
nssm set $ServiceName AppParameters "serve --name agy-1 --mode antigravity --port 9101 --workspace `"$Workspace`""
nssm set $ServiceName AppDirectory $Workspace
nssm set $ServiceName AppEnvironmentExtra "A2A_TOKEN=CHANGE_ME_SECRET_TOKEN" "RUST_LOG=info"
nssm set $ServiceName AppStdout "$LogDir\stdout.log"
nssm set $ServiceName AppStderr "$LogDir\stderr.log"
nssm set $ServiceName AppRotateFiles 1
nssm set $ServiceName AppRotateBytes 10485760
nssm set $ServiceName Start SERVICE_AUTO_START

nssm start $ServiceName
```

### Managing the NSSM service

```powershell
nssm status a2a-agy-1
nssm restart a2a-agy-1
nssm stop a2a-agy-1
nssm remove a2a-agy-1 confirm
```

---

## Firewall & networking

- **If you use an SSH Tunnel or Cloudflare Tunnel:** add `--bind 127.0.0.1` to the `serve` arguments (no Windows Firewall rule needed).
- **If you connect directly over LAN / Tailscale / WireGuard:** open the corresponding port (e.g. `9101`) in Windows Defender Firewall:

```powershell
New-NetFirewallRule -DisplayName "a2a (TCP 9101)" -Direction Inbound -Protocol TCP -LocalPort 9101 -Action Allow
```
