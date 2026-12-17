@echo off
setlocal
pushd "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\stop-soc-prime.ps1" -SkipSensor
if errorlevel 1 (
    popd
    exit /b 1
)
call "%~dp0packaging\windows-sensor\UNINSTALL.bat"
set "RC=%errorlevel%"
if not "%RC%"=="0" (
    popd
    exit /b %RC%
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\remove-local-secrets.ps1"
if errorlevel 1 set "RC=%errorlevel%"
popd
exit /b %RC%
