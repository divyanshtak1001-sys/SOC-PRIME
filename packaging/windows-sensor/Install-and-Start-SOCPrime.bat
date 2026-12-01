@echo off
setlocal EnableExtensions
pushd "%~dp0"
set "PKG_ROOT=%~dp0"
if "%PKG_ROOT:~-1%"=="\" set "PKG_ROOT=%PKG_ROOT:~0,-1%"
set "SOCP_ROOT=%PKG_ROOT%"

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting one-time Administrator approval to configure SOC Prime Windows Sensor...
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$r = $env:SOCP_ROOT; $s = Join-Path $r 'installer\install-sensor.ps1'; $arg = '-NoProfile -ExecutionPolicy Bypass -File \"' + $s + '\" -PackageRoot \"' + $r + '\"'; $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $arg -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    set "RC=%errorlevel%"
    goto :finish
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PKG_ROOT%\installer\install-sensor.ps1" -PackageRoot "%PKG_ROOT%"
set "RC=%errorlevel%"

:finish
popd
if %RC% neq 0 (
    echo.
    echo [ERROR] Installation failed or stopped (exit code %RC%).
    echo Review the error details above before retrying.
    pause
    exit /b %RC%
)
echo.
echo Installation complete. Background sensor is active under NT AUTHORITY\LOCAL SERVICE.
echo Closing installer window in 8 seconds (press any key to close immediately)...
timeout /t 8 >nul
exit /b 0
