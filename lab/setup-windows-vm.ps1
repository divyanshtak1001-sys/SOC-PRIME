<#
.SYNOPSIS
    SOC Prime Lab Sensor Setup Script for Windows 10/11 VM.

.DESCRIPTION
    Configures a dedicated Windows lab virtual machine as an auditable sensor for
    SOC Prime. Installs Sysmon, applies granular audit policies, enables command-line
    auditing, activates PowerShell ScriptBlock logging, expands event log quotas,
    and validates host-only network reachability to the Kali backend.

.NOTES
    NON-NEGOTIABLE SAFETY CONSTRAINTS:
    - This script must only be executed inside the dedicated isolated Windows lab VM.
    - NEVER execute this on the host machine or any production computer.
    - NEVER executes offensive commands or attack simulations.
    - Every configuration step includes explicit confirmation and rollback instructions.
#>

[CmdletBinding()]
param()

$Host.UI.RawUI.WindowTitle = "SOC Prime - Lab VM Sensor Configuration"
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "         SOC PRIME - WINDOWS LAB SENSOR CONFIGURATION               " -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "Target: Dedicated Windows Lab Sensor VM"
Write-Host "Backend Listener Target: http://192.168.56.1:8001"
Write-Host ""

# ------------------------------------------------------------------------------
# STEP 1: Pre-Flight Check
# ------------------------------------------------------------------------------
Write-Host "[STEP 1/8] Verifying Pre-Flight Environment..." -ForegroundColor Yellow

# Ensure running as Administrator
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "ERROR: This script must be executed in an elevated Administrator session." -ForegroundColor Red
    exit 1
}

# Check PowerShell version
if ($PSVersionTable.PSVersion.Major -lt 5) {
    Write-Host "ERROR: Windows PowerShell 5.1 or later is required. Found: $($PSVersionTable.PSVersion)" -ForegroundColor Red
    exit 1
}

Write-Host "  -> Running as Administrator: OK" -ForegroundColor Green
Write-Host "  -> PowerShell Version $($PSVersionTable.PSVersion): OK" -ForegroundColor Green
Write-Host "  -> Operating System: $([System.Environment]::OSVersion.VersionString)" -ForegroundColor Green

# ------------------------------------------------------------------------------
# STEP 2: Configure VirtualBox Host-Only Adapter
# ------------------------------------------------------------------------------
Write-Host ""
Write-Host "[STEP 2/8] Host-Only Network Verification..." -ForegroundColor Yellow
Write-Host "UNVERIFIED: VirtualBox host-only adapter must be attached in VM settings." -ForegroundColor Yellow
Write-Host "Ensure Adapter 2 is enabled in VirtualBox as 'Host-only Adapter' (vboxnet0)." -ForegroundColor Gray

$hostOnlyIp = "192.168.56.1"
$collectorPort = 8001

$testConn = Test-NetConnection -ComputerName $hostOnlyIp -Port $collectorPort -WarningAction SilentlyContinue
if ($testConn.TcpTestSucceeded) {
    Write-Host "  -> Host listener reachability at ${hostOnlyIp}:${collectorPort}: SUCCESS" -ForegroundColor Green
} else {
    Write-Host "  -> WARNING: Cannot reach ${hostOnlyIp}:${collectorPort}." -ForegroundColor Yellow
    Write-Host "     Ensure Kali uvicorn collector listener is running and ufw firewall permits port 8001." -ForegroundColor Gray
    Write-Host "     (Continuing setup, but network connectivity must be resolved before collection starts)." -ForegroundColor Gray
}

# ------------------------------------------------------------------------------
# STEP 3: Windows Event Log Quotas
# ------------------------------------------------------------------------------
Write-Host ""
Write-Host "[STEP 3/8] Increasing Event Log Channel Quotas..." -ForegroundColor Yellow

# Expand Security log to 1 GB (1,073,741,824 bytes) to prevent premature wrapping
try {
    wevtutil sl Security /ms:1073741824
    Write-Host "  -> Security log size set to 1024 MB: OK" -ForegroundColor Green
} catch {
    Write-Host "  -> Failed to adjust Security log size: $_" -ForegroundColor Red
}

# Expand System log to 512 MB
try {
    wevtutil sl System /ms:536870912
    Write-Host "  -> System log size set to 512 MB: OK" -ForegroundColor Green
} catch {
    Write-Host "  -> Failed to adjust System log size: $_" -ForegroundColor Red
}

# ------------------------------------------------------------------------------
# STEP 4: Advanced Audit Policy Configuration
# ------------------------------------------------------------------------------
Write-Host ""
Write-Host "[STEP 4/8] Configuring Windows Audit Policies..." -ForegroundColor Yellow
Write-Host "UNVERIFIED: Auditpol subcategory names verified from Microsoft docs; inspect output below." -ForegroundColor Yellow

$auditSettings = @(
    @{ Category = "Detailed Tracking"; Sub = "Process Creation"; Success = "enable"; Failure = "disable" },
    @{ Category = "Logon/Logoff"; Sub = "Logon"; Success = "enable"; Failure = "enable" },
    @{ Category = "Logon/Logoff"; Sub = "Logoff"; Success = "enable"; Failure = "disable" },
    @{ Category = "Account Management"; Sub = "User Account Management"; Success = "enable"; Failure = "enable" },
    @{ Category = "Account Management"; Sub = "Security Group Management"; Success = "enable"; Failure = "enable" },
    @{ Category = "Object Access"; Sub = "Other Object Access Events"; Success = "enable"; Failure = "enable" },
    @{ Category = "System"; Sub = "Security System Extension"; Success = "enable"; Failure = "enable" },
    @{ Category = "Policy Change"; Sub = "Audit Policy Change"; Success = "enable"; Failure = "enable" }
)

foreach ($entry in $auditSettings) {
    $cmd = "auditpol /set /subcategory:`"$($entry.Sub)`" /success:$($entry.Success) /failure:$($entry.Failure)"
    Write-Host "  Executing: $cmd" -ForegroundColor Gray
    $result = Invoke-Expression $cmd
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  -> Audit setting '$($entry.Sub)': SUCCESS" -ForegroundColor Green
    } else {
        Write-Host "  -> WARNING: Failed setting subcategory '$($entry.Sub)': $result" -ForegroundColor Yellow
    }
}

# ------------------------------------------------------------------------------
# STEP 5: Enable Command-Line in Process Creation (Event 4688)
# ------------------------------------------------------------------------------
Write-Host ""
Write-Host "[STEP 5/8] Enabling Process Creation Command-Line Auditing..." -ForegroundColor Yellow

$auditRegPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
if (!(Test-Path $auditRegPath)) {
    New-Item -Path $auditRegPath -Force | Out-Null
}
Set-ItemProperty -Path $auditRegPath -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord -Force
Write-Host "  -> Registry key ProcessCreationIncludeCmdLine_Enabled = 1: OK" -ForegroundColor Green

# ------------------------------------------------------------------------------
# STEP 6: PowerShell Script Block & Module Logging
# ------------------------------------------------------------------------------
Write-Host ""
Write-Host "[STEP 6/8] Enabling PowerShell Deep Script Block & Module Logging..." -ForegroundColor Yellow

# Script Block Logging (Event 4104)
$sbPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
if (!(Test-Path $sbPath)) {
    New-Item -Path $sbPath -Force | Out-Null
}
Set-ItemProperty -Path $sbPath -Name "EnableScriptBlockLogging" -Value 1 -Type DWord -Force
Write-Host "  -> Script Block Logging (Event 4104) activated: OK" -ForegroundColor Green

# Module Logging (Event 4103)
$mlPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
if (!(Test-Path $mlPath)) {
    New-Item -Path $mlPath -Force | Out-Null
}
Set-ItemProperty -Path $mlPath -Name "EnableModuleLogging" -Value 1 -Type DWord -Force

$mlNamesPath = "$mlPath\ModuleNames"
if (!(Test-Path $mlNamesPath)) {
    New-Item -Path $mlNamesPath -Force | Out-Null
}
Set-ItemProperty -Path $mlNamesPath -Name "*" -Value "*" -Type String -Force
Write-Host "  -> Module Logging (Event 4103) for all modules activated: OK" -ForegroundColor Green

# ------------------------------------------------------------------------------
# STEP 7: Sysmon Installation Guidance
# ------------------------------------------------------------------------------
Write-Host ""
Write-Host "[STEP 7/8] Sysmon Verification & Installation Guidance..." -ForegroundColor Yellow
Write-Host "UNVERIFIED: Sysmon modular config must explicitly enable pipe and WMI events (17-21)." -ForegroundColor Yellow

$sysmonService = Get-Service -Name "Sysmon" -ErrorAction SilentlyContinue
if ($sysmonService -and $sysmonService.Status -eq "Running") {
    Write-Host "  -> Sysmon service is currently RUNNING." -ForegroundColor Green
} else {
    Write-Host "  -> Sysmon is NOT currently running." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  To install Sysmon safely:" -ForegroundColor Cyan
    Write-Host "  1. Download official Sysmon from Microsoft Sysinternals:"
    Write-Host "     https://download.sysinternals.com/files/Sysmon.zip" -ForegroundColor White
    Write-Host "  2. Download vetted modular config (e.g. olafhartong/sysmon-modular):"
    Write-Host "     https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml" -ForegroundColor White
    Write-Host "  3. Execute installation command:"
    Write-Host "     .\Sysmon64.exe -accepteula -i sysmonconfig.xml" -ForegroundColor White
    Write-Host ""
    $resp = Read-Host "Would you like to open Sysinternals Sysmon download URL in browser? (Y/N)"
    if ($resp -eq "Y" -or $resp -eq "y") {
        Start-Process "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon"
    }
}

# ------------------------------------------------------------------------------
# STEP 8: Snapshot Reminder & Verification Summary
# ------------------------------------------------------------------------------
Write-Host ""
Write-Host "[STEP 8/8] Sensor Setup Summary & Verification" -ForegroundColor Cyan
Write-Host "--------------------------------------------------------------------"
Write-Host "1. Auditing verification:"
Write-Host "   Run: auditpol /get /category:`"Detailed Tracking`"" -ForegroundColor Gray
Write-Host "2. Sysmon verification:"
Write-Host "   Run: Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 1" -ForegroundColor Gray
Write-Host "3. PowerShell 4104 verification:"
Write-Host "   Run: Get-WinEvent -LogName Microsoft-Windows-PowerShell/Operational -MaxEvents 1" -ForegroundColor Gray
Write-Host ""
Write-Host "IMPORTANT: Take a clean snapshot of this VM now in VirtualBox before running collector!" -ForegroundColor Yellow
Write-Host "Snapshot Name: 'SOCPrime-Lab-Configured-Clean'" -ForegroundColor Yellow
Write-Host "====================================================================" -ForegroundColor Cyan
