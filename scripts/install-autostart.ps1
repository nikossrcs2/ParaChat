#!/usr/bin/env pwsh
# Register the ParaChat relay + Tailscale Funnel script at user logon.
#
# Preferred: a per-user Task Scheduler task. If the machine forbids task
# creation (common on managed school/work PCs), fall back to a Startup-folder
# shortcut, which needs no administrator rights.
#
# Remove with:
#   schtasks /delete /tn ParaChatRelayFunnel /f
#   Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\ParaChatRelayFunnel.cmd"

$ErrorActionPreference = "Stop"

$script = Join-Path $PSScriptRoot "relay-funnel.ps1"
if (-not (Test-Path $script)) {
    throw "missing $script"
}

$taskName = "ParaChatRelayFunnel"
$action = "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$script`""

$outLog = Join-Path $env:TEMP "parachat-schtasks.out"
$errLog = Join-Path $env:TEMP "parachat-schtasks.err"
$task = Start-Process -FilePath "schtasks.exe" `
    -ArgumentList @("/create", "/tn", "`"$taskName`"", "/tr", "`"$action`"", "/sc", "onlogon", "/rl", "limited", "/f") `
    -NoNewWindow -Wait -PassThru `
    -RedirectStandardOutput $outLog -RedirectStandardError $errLog
if ($task.ExitCode -eq 0) {
    Write-Host "Installed logon task '$taskName'."
    Write-Host "Start it now with: schtasks /run /tn $taskName"
    exit 0
}
Write-Host "Task Scheduler rejected the task; using the Startup folder instead."
Write-Host (Get-Content $errLog -Raw)
Remove-Item $outLog, $errLog -ErrorAction SilentlyContinue

$startup = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"
New-Item -ItemType Directory -Force -Path $startup | Out-Null
$cmdPath = Join-Path $startup "ParaChatRelayFunnel.cmd"
$lines = @(
    "@echo off",
    "rem Start the ParaChat relay and Tailscale Funnel at logon.",
    "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$script`""
)
Set-Content -Path $cmdPath -Value $lines -Encoding Ascii
Write-Host "Task Scheduler was unavailable; installed startup script:"
Write-Host "  $cmdPath"
Write-Host "Start it now with:"
Write-Host "  powershell -NoProfile -ExecutionPolicy Bypass -File `"$script`""
