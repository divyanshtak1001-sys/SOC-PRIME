@echo off
setlocal EnableExtensions
pushd "%~dp0"
set "PKG_ROOT=%~dp0"
if "%PKG_ROOT:~-1%"=="\" set "PKG_ROOT=%PKG_ROOT:~0,-1%"

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PKG_ROOT%\installer\start-sensor.ps1"
set "RC=%errorlevel%"
popd
if %RC% neq 0 (
    pause
    exit /b %RC%
)
timeout /t 4 >nul
exit /b 0
