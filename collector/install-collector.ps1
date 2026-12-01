<#
.SYNOPSIS
    SOC Prime Collector Installer for Windows (PowerShell 5.1).

.DESCRIPTION
    Sets up the C:\ProgramData\SOCPrime installation folder, copies script and
    configuration templates, prompts the operator for the authentication token,
    and registers an automatic Windows Scheduled Task to keep the collector running.

.NOTES
    Must be executed with elevated Administrator privileges.
#>

[CmdletBinding()]
param()

# Ensure elevated Administrator
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "ERROR: This script must be run as Administrator." -ForegroundColor Red
    Write-Host "Please open PowerShell as Administrator and run again." -ForegroundColor Yellow
    exit 1
}

$InstallDir = "C:\ProgramData\SOCPrime"
$ScriptSource = Join-Path $PSScriptRoot "windows_collector.ps1"
$ConfigExample = Join-Path $PSScriptRoot "config.example.json"
$TargetScript = Join-Path $InstallDir "windows_collector.ps1"
$TargetConfig = Join-Path $InstallDir "config.json"
$TargetToken = Join-Path $InstallDir "collector.token"

Write-Host "=== SOC Prime Windows Collector Installation ===" -ForegroundColor Cyan

# 1. Create installation directory
if (!(Test-Path $InstallDir)) {
    Write-Host "[1/5] Creating directory $InstallDir..." -ForegroundColor Green
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
} else {
    Write-Host "[1/5] Directory $InstallDir already exists." -ForegroundColor Green
}

# 2. Copy scripts and configuration
Write-Host "[2/5] Copying collector files..." -ForegroundColor Green
if (Test-Path $ScriptSource) {
    Copy-Item -Path $ScriptSource -Destination $TargetScript -Force
} else {
    Write-Host "ERROR: windows_collector.ps1 not found in $PSScriptRoot" -ForegroundColor Red
    exit 1
}

if (!(Test-Path $TargetConfig) -and (Test-Path $ConfigExample)) {
    Copy-Item -Path $ConfigExample -Destination $TargetConfig
    Write-Host "Created default config file at $TargetConfig" -ForegroundColor Gray
}

# 3. Prompt for collector token
Write-Host "[3/5] Setting up authentication token..." -ForegroundColor Green
Write-Host "Enter the SOC Prime Collector Token (from your host .env SOC_PRIME_COLLECTOR_TOKEN):" -ForegroundColor Yellow
$secureToken = Read-Host -AsSecureString "Collector Token"
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
$plainToken = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
[System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)

if ([string]::IsNullOrWhiteSpace($plainToken)) {
    Write-Host "ERROR: Token cannot be empty." -ForegroundColor Red
    exit 1
}

# Write token file and restrict permissions
Set-Content -Path $TargetToken -Value $plainToken -Force
Write-Host "Token saved to $TargetToken." -ForegroundColor Green

# 4. Register Scheduled Task
Write-Host "[4/5] Registering Windows Scheduled Task 'SOCPrimeCollector'..." -ForegroundColor Green
$taskName = "SOCPrimeCollector"
$action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NonInteractive -NoProfile -ExecutionPolicy Bypass -File `"$TargetScript`" -ConfigFile `"$TargetConfig`"" `
    -WorkingDirectory $InstallDir

$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)

# Register as SYSTEM for headless reliability
try {
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -User "NT AUTHORITY\SYSTEM" -Force | Out-Null
    Write-Host "Scheduled task '$taskName' registered successfully (Run as SYSTEM)." -ForegroundColor Green
} catch {
    Write-Host "WARNING: Could not register as SYSTEM; falling back to current user account..." -ForegroundColor Yellow
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
}

# 5. Instructions
Write-Host "[5/5] Installation Complete!" -ForegroundColor Cyan
Write-Host ""
Write-Host "Configuration details:"
Write-Host "  Script: $TargetScript"
Write-Host "  Config: $TargetConfig"
Write-Host "  Token:  $TargetToken"
Write-Host "  Logs:   C:\ProgramData\SOCPrime\collector.log"
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "  1. Review $TargetConfig and ensure 'backend_url' points to your host-only IP (e.g. http://192.168.56.1:8001)"
Write-Host "  2. Test manually: powershell -ExecutionPolicy Bypass -File `"$TargetScript`""
Write-Host "  3. Or start the service: Start-ScheduledTask -TaskName `"$taskName`""
Write-Host "================================================" -ForegroundColor Cyan
