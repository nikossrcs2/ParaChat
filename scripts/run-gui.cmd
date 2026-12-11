@echo off
rem Double-click launcher for the ParaChat desktop GUI on Windows.
rem The GUI connects to the ParaChat public relay by default.
rem Run "scripts\run-gui.cmd -SelfHosted" to start a local relay too.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-gui.ps1" %*
