<#
.SYNOPSIS
    Repairs SOC Prime Windows Sensor ACLs, permissions, and restarts the task
    while preserving checkpoints, token, and logs.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

if (-not (Test-IsAdministrator)) {
    Write-Host "ERROR: Repair requires Administrator elevation." -ForegroundColor Red
    exit 1
}

Write-Host "=== Repairing SOC Prime Windows Sensor ===" -ForegroundColor Cyan
if (!(Test-Path $script:ConfigFile)) {
    Write-Host "ERROR: Existing configuration not found at $($script:ConfigFile). Run Install-and-Start-SOCPrime.bat." -ForegroundColor Red
    exit 1
}

try { Stop-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue } catch {}
Set-SocPrimeDirectoryAcls

$verifyScript = Join-Path $PSScriptRoot "verify-permissions.ps1"
& $verifyScript -ConfigPath $script:ConfigFile
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: Channel permission repair verification failed." -ForegroundColor Red
    exit 1
}

Start-ScheduledTask -TaskName $script:TaskName
Start-Sleep -Seconds 2
$t = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
Write-Host "Repair complete. Task '$($script:TaskName)' State: $($t.State)." -ForegroundColor Green
exit 0
