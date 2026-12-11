#!/usr/bin/env pwsh
# Build and launch the ParaChat desktop GUI.
#
# By default the GUI connects to the ParaChat public relay. Pass -SelfHosted to
# start a local relay from this checkout instead.
#
# Local client profiles are kept in %LOCALAPPDATA%\ParaChat (override with
# PARACHAT_DATA_DIR). Server data for -SelfHosted is kept under .\data.

param(
    [switch]$SelfHosted
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$env:Path = "$env:USERPROFILE\.cargo\bin;$env:LOCALAPPDATA\winlibs\mingw64\bin;$env:Path"

cargo build -p parachat-server -p parachat-gui
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$gui = Join-Path $root "target\debug\parachat-gui.exe"
$guiArgs = @()
if ($SelfHosted) {
    $guiArgs += @(
        "--launch-server",
        "--server-config", (Join-Path $root "config\server.gui.toml"),
        "--server", "http://127.0.0.1:8080"
    )
}

if ($env:PARACHAT_DATA_DIR) {
    $guiArgs += @("--data-dir", $env:PARACHAT_DATA_DIR)
}

& $gui @guiArgs @args
exit $LASTEXITCODE
