#!/usr/bin/env pwsh
# Start the ParaChat relay and expose it publicly with Tailscale Funnel.
#
# This is the autostart entry point for this PC. It is safe to run repeatedly:
# an already running relay is reused, and `tailscale funnel --bg` is idempotent.
#
# The public HTTPS URL is the node's DNS name:
#   https://<machine>.<tailnet>.ts.net/
#
# Logs: %LOCALAPPDATA%\ParaChatRelay\funnel.log

param(
    [string]$Config = (Join-Path $env:LOCALAPPDATA "ParaChatRelay\server.toml"),
    [string]$Tailscale = "C:\Program Files\Tailscale\tailscale.exe",
    [int]$Port = 8080
)

$ErrorActionPreference = "Stop"

$relayDir = Split-Path -Parent $Config
New-Item -ItemType Directory -Force -Path $relayDir | Out-Null
$logPath = Join-Path $relayDir "funnel.log"

function Write-Log([string]$Message) {
    $line = "$(Get-Date -Format o) $Message"
    Add-Content -Path $logPath -Value $line
}

function Test-Port([int]$p) {
    try {
        $client = [System.Net.Sockets.TcpClient]::new()
        $task = $client.ConnectAsync("127.0.0.1", $p)
        if ($task.Wait(600)) {
            $client.Close()
            return $true
        }
        $client.Close()
    } catch {
        return $false
    }
    return $false
}

Write-Log "relay-funnel start"

if (-not (Test-Path $Config)) {
    Write-Log "missing relay config: $Config"
    exit 1
}

if (-not (Test-Port $Port)) {
    $root = Split-Path -Parent $PSScriptRoot
    $candidates = @(
        (Join-Path $root "target\release\parachat-server.exe"),
        (Join-Path $root "target\debug\parachat-server.exe")
    )
    $binary = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $binary) {
        Write-Log "parachat-server.exe not found; build it with: cargo build -p parachat-server"
        exit 1
    }
    Write-Log "starting relay: $binary --config $Config"
    Start-Process -FilePath $binary `
        -ArgumentList @("--config", $Config) `
        -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $relayDir "relay.out.log") `
        -RedirectStandardError (Join-Path $relayDir "relay.err.log") | Out-Null

    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline -and -not (Test-Port $Port)) {
        Start-Sleep -Milliseconds 250
    }
    if (-not (Test-Port $Port)) {
        Write-Log "relay did not start listening on 127.0.0.1:$Port"
        exit 1
    }
} else {
    Write-Log "relay already listening on 127.0.0.1:$Port"
}

if (-not (Test-Path $Tailscale)) {
    Write-Log "tailscale not found at $Tailscale"
    exit 1
}

Write-Log "starting Tailscale Funnel for 127.0.0.1:$Port"
$funnel = & $Tailscale funnel --bg $Port 2>&1 | Out-String
Add-Content -Path $logPath -Value $funnel.Trim()
if ($LASTEXITCODE -ne 0) {
    Write-Log "tailscale funnel failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

$status = $null
try {
    $status = (& $Tailscale status --json 2>$null | ConvertFrom-Json).Self.DNSName
} catch {
    Write-Log "could not read tailscale DNS name"
}
if ($status) {
    Write-Log "public URL: https://$($status.TrimEnd('.'))/"
}
Write-Log "relay-funnel ready"
