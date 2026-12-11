@echo off
set DIRNAME=%~dp0
if "%DIRNAME%" == "" set DIRNAME=.
"%DIRNAME%\gradle-8.8\bin\gradle.bat" %*
