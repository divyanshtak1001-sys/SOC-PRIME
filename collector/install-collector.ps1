<#
.SYNOPSIS
    SOC Prime Least-Privilege Collector Installer for Windows (PowerShell 5.1).

.DESCRIPTION
    Replaces the legacy P2 SYSTEM installer with least-privilege execution under
    NT AUTHORITY\LOCAL SERVICE, DPAPI token protection, strict NTFS ACLs, and
    pre-activation read verification across all configured event channels.
    Never falls back silently to NT AUTHORITY\SYSTEM.

.NOTES
    For one-click ZIP deployment on Windows, use Install-and-Start-SOCPrime.bat
    inside SOC-Prime-Windows-Sensor.zip (backed by packaging/windows-sensor/installer).
#>

[CmdletBinding()]
param()

$repoRoot = Split-Path -Parent $PSScriptRoot
$packagedInstaller = Join-Path $repoRoot "packaging\windows-sensor\installer\install-sensor.ps1"

if (Test-Path $packagedInstaller) {
    $pkgRoot = Join-Path $repoRoot "packaging\windows-sensor"
    # Ensure collector script is passed from repo root
    Copy-Item -Path (Join-Path $PSScriptRoot "windows_collector.ps1") -Destination (Join-Path $pkgRoot "collector\windows_collector.ps1") -Force
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $packagedInstaller -PackageRoot $pkgRoot
    exit $LASTEXITCODE
}

Write-Host "ERROR: Packaged least-privilege installer not found at '$packagedInstaller'." -ForegroundColor Red
Write-Host "Use SOC-Prime-Windows-Sensor.zip -> Install-and-Start-SOCPrime.bat instead." -ForegroundColor Yellow
exit 1
