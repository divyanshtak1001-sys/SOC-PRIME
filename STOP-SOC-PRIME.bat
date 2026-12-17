@echo off
setlocal
pushd "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\stop-soc-prime.ps1"
set "RC=%errorlevel%"
popd
if not "%RC%"=="0" pause
exit /b %RC%
