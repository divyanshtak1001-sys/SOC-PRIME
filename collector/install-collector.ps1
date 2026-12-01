<#
.SYNOPSIS
    SOC Prime Least-Privilege Collector Installer for Windows (PowerShell 5.1).

.DESCRIPTION
    Delegates directly to packaging/windows-sensor/installer/install.ps1 using
    NT AUTHORITY\LOCAL SERVICE, DPAPI token protection, strict NTFS ACLs, and
    pre-activation channel read verification. Never falls back to SYSTEM.
#>

[CmdletBinding()]
param()

$repoRoot = Split-Path -Parent $PSScriptRoot
$packagedInstaller = Join-Path $repoRoot "packaging\windows-sensor\installer\install.ps1"

if (Test-Path $packagedInstaller) {
    $pkgRoot = Join-Path $repoRoot "packaging\windows-sensor"
    Copy-Item -Path (Join-Path $PSScriptRoot "windows_collector.ps1") -Destination (Join-Path $pkgRoot "collector\windows_collector.ps1") -Force
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $packagedInstaller -PackageRoot $pkgRoot
    exit $LASTEXITCODE
}

Write-Host "ERROR: Packaged least-privilege installer not found at '$packagedInstaller'." -ForegroundColor Red
Write-Host "Use SOC-Prime-Windows-Sensor.zip -> INSTALL-AND-START.bat instead." -ForegroundColor Yellow
exit 1
