<#
.SYNOPSIS
    Cleanly uninstalls ONLY SOC Prime sensor components.
    Never uninstalls Sysmon, unrelated Windows services, or user documents.
#>

[CmdletBinding()]
param(
    [switch]$ForceYes
)

$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "common.ps1")

if (-not (Test-IsAdministrator)) {
    Write-Host "ERROR: Uninstall requires one-time Administrator approval." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "====================================================================" -ForegroundColor Yellow
Write-Host "              SOC PRIME WINDOWS SENSOR - UNINSTALLER                " -ForegroundColor Yellow
Write-Host "====================================================================" -ForegroundColor Yellow
Write-Host "This will remove ONLY SOC Prime sensor tasks, scripts, and protected token."
Write-Host "Sysmon, Windows Audit Policies, and user files will NOT be modified."
Write-Host ""

if (-not $ForceYes) {
    $confirm = Read-Host "Proceed with uninstalling SOC Prime Windows Sensor? [y/N]"
    if ($confirm -notmatch '^(?i)y(es)?$') {
        Write-Host "Uninstall cancelled." -ForegroundColor Gray
        exit 2
    }
}

Write-Host "[1/4] Stopping & removing SOC Prime scheduled tasks..." -ForegroundColor Cyan
foreach ($tName in @($script:TaskName, $script:ProbeTaskName, "SOCPrimeSensorAuthTest")) {
    try { Stop-ScheduledTask -TaskName $tName -ErrorAction SilentlyContinue } catch {}
    try { Unregister-ScheduledTask -TaskName $tName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
}

Write-Host "[2/4] Restoring original event channel SDDLs (if modified during install)..." -ForegroundColor Cyan
if (Test-Path $script:SddlBackupFile) {
    try {
        $backup = Get-Content -Path $script:SddlBackupFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($prop in $backup.PSObject.Properties) {
            if (-not [string]::IsNullOrWhiteSpace($prop.Value)) {
                & wevtutil sl $prop.Name "/ca:$($prop.Value)" 2>&1 | Out-Null
                Write-Host "  -> Restored channel SDDL for $($prop.Name)" -ForegroundColor Gray
            }
        }
    } catch {
        Write-Host "  -> Warning: Failed restoring some channel SDDLs: $_" -ForegroundColor Yellow
    }
}

Write-Host "[3/4] Removing collector scripts, DPAPI token, and config..." -ForegroundColor Cyan
Remove-FileSecurely -Path $script:TokenFile
if (Test-Path $script:CollectorDir) { Remove-Item -Path $script:CollectorDir -Recurse -Force -ErrorAction SilentlyContinue }
if (Test-Path $script:ConfigDir)    { Remove-Item -Path $script:ConfigDir -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host "[4/4] Handling checkpoints and logs..." -ForegroundColor Cyan
$deleteEvidence = $false
if (-not $ForceYes) {
    $ans = Read-Host "Also delete local checkpoints and collector operational logs? [y/N, default: N (preserve)]"
    $deleteEvidence = ($ans -match '^(?i)y(es)?$')
}

if ($deleteEvidence) {
    if (Test-Path $script:StateDir) { Remove-Item -Path $script:StateDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path $script:LogsDir)  { Remove-Item -Path $script:LogsDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ((Test-Path $script:InstallRoot) -and ((Get-ChildItem $script:InstallRoot -Force | Measure-Object).Count -eq 0)) {
        Remove-Item -Path $script:InstallRoot -Force -ErrorAction SilentlyContinue
    }
    Write-Host "  -> Logs and checkpoints removed." -ForegroundColor Gray
} else {
    Write-Host "  -> Preserved local checkpoints & logs under $($script:InstallRoot)." -ForegroundColor Green
}

Write-Host ""
Write-Host "SOC Prime Windows Sensor uninstalled cleanly." -ForegroundColor Green
exit 0
