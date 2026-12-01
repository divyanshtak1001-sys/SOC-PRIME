@echo off
setlocal EnableExtensions
pushd "%~dp0"
set "PKG_ROOT=%~dp0"
if "%PKG_ROOT:~-1%"=="\" set "PKG_ROOT=%PKG_ROOT:~0,-1%"
set "SOCP_ROOT=%PKG_ROOT%"

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting one-time Administrator approval to uninstall SOC Prime Windows Sensor...
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$r = $env:SOCP_ROOT; $s = Join-Path $r 'installer\uninstall-sensor.ps1'; $arg = '-NoProfile -ExecutionPolicy Bypass -File \"' + $s + '\"'; $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $arg -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    set "RC=%errorlevel%"
    goto :done
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PKG_ROOT%\installer\uninstall-sensor.ps1"
set "RC=%errorlevel%"

:done
popd
pause
exit /b %RC%
