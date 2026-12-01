<#
.SYNOPSIS
    Installs, validates, and starts the SOC Prime Windows Sensor under
    least privilege (NT AUTHORITY\LOCAL SERVICE).

.PARAMETER PackageRoot
    Root directory of extracted SOC-Prime-Windows-Sensor package.

.PARAMETER NonInteractiveConfig
    Optional path to pre-built config.json for scripted validation/repair.

.PARAMETER TokenPlaintextForAutomation
    Optional SecureString token (for scripted test runs only; never log).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PackageRoot,

    [Parameter(Mandatory = $false)]
    [string]$NonInteractiveConfig = "",

    [Parameter(Mandatory = $false)]
    [SecureString]$TokenPlaintextForAutomation = $null
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

if (-not (Test-IsAdministrator)) {
    Write-Host "ERROR: Installation requires Administrator privileges (one-time UAC elevation)." -ForegroundColor Red
    exit 1
}

$sourceCollector = Join-Path $PackageRoot "collector\windows_collector.ps1"
$sourceVersion   = Join-Path $PackageRoot "collector\version.json"

if (!(Test-Path $sourceCollector)) {
    Write-Host "ERROR: Collector script not found at '$sourceCollector'." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "[1/7] Preparing C:\ProgramData\SOCPrime directory structure & NTFS ACLs..." -ForegroundColor Cyan
Set-SocPrimeDirectoryAcls
Copy-Item -Path $sourceCollector -Destination (Join-Path $script:CollectorDir "windows_collector.ps1") -Force
if (Test-Path $sourceVersion) {
    Copy-Item -Path $sourceVersion -Destination (Join-Path $script:CollectorDir "version.json") -Force
}

Write-Host "[2/7] Running configuration wizard..." -ForegroundColor Cyan
$wizardScript = Join-Path $PSScriptRoot "setup-wizard.ps1"
if (-not [string]::IsNullOrWhiteSpace($NonInteractiveConfig)) {
    & $wizardScript -OutputConfigPath $script:ConfigFile -NonInteractiveJson $NonInteractiveConfig
} else {
    & $wizardScript -OutputConfigPath $script:ConfigFile
}
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne $null) {
    throw "Configuration wizard failed."
}

$cfg = Get-Content -Path $script:ConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json

# Store non-secret operational metadata readable by Status-SOCPrime.bat without UAC
$publicInfo = @{
    backend_url        = $cfg.backend_url
    tls_pinned_sha256  = $cfg.tls_pinned_sha256
    collector_id       = $cfg.collector_id
    channels           = $cfg.channels
    execution_identity = "NT AUTHORITY\LOCAL SERVICE"
    installed_at_utc   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
}
Write-AtomicUtf8Json -Path $script:PublicInfoFile -Object $publicInfo

Write-Host "[3/7] Verifying Linux SOC Prime server health ($($cfg.backend_url))..." -ForegroundColor Cyan
$health = Test-SocPrimeHealth -BackendUrl $cfg.backend_url -PinnedSha256 $cfg.tls_pinned_sha256
if (-not $health.Reachable) {
    Write-Host ""
    Write-Host "ERROR: Cannot reach SOC Prime Linux server at $($cfg.backend_url)/api/v1/health" -ForegroundColor Red
    Write-Host "Detail: $($health.Error)" -ForegroundColor Yellow
    Write-Host "Check:" -ForegroundColor Yellow
    Write-Host "  1. VirtualBox Host-Only Adapter (Adapter 2 -> vboxnet0) is attached to this VM." -ForegroundColor Gray
    Write-Host "  2. Kali host listener is running: uvicorn api.collector_app:collector_app --host <hostonly_ip> --port <port>" -ForegroundColor Gray
    Write-Host "  3. Kali firewall permits incoming TCP on port <port> from vboxnet0." -ForegroundColor Gray
    exit 1
}
Write-Host "  -> Server health OK (version=$($health.Data.version), wal_mode=$($health.Data.wal_mode))" -ForegroundColor Green

Write-Host "[4/7] Prompting for Collector Bearer Token (protected via DPAPI, never stored plaintext)..." -ForegroundColor Cyan
$secureToken = $TokenPlaintextForAutomation
if ($null -eq $secureToken) {
    $secureToken = Read-Host -AsSecureString "Enter SOC_PRIME_COLLECTOR_TOKEN from Kali .env"
}
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
$plainToken = $null
try {
    $plainToken = ([System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)).Trim()
} finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

if ([string]::IsNullOrWhiteSpace($plainToken)) {
    Write-Host "ERROR: Collector authentication token cannot be empty." -ForegroundColor Red
    exit 1
}

$stagingTokenPath = Join-Path $script:ConfigDir "token.staging"
try {
    # Stop existing collector task if reinstalling cleanly
    try { Stop-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue } catch {}

    # Lock staging file strictly to SYSTEM, Administrators, LOCAL SERVICE
    [System.IO.File]::WriteAllText($stagingTokenPath, $plainToken, [System.Text.Encoding]::UTF8)
    $plainToken = $null
    & icacls $stagingTokenPath /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(F)" "BUILTIN\Administrators:(F)" "NT AUTHORITY\LOCAL SERVICE:(R)" | Out-Null

    Write-Host "[5/7] Configuring least-privilege channel permissions (NT AUTHORITY\LOCAL SERVICE)..." -ForegroundColor Cyan

    # Add LOCAL SERVICE to built-in Event Log Readers group
    & net localgroup "Event Log Readers" "NT AUTHORITY\LOCAL SERVICE" /add 2>&1 | Out-Null

    # Back up existing channel SDDLs before adding read-only ACEs where needed
    $sddlBackup = @{}
    if (Test-Path $script:SddlBackupFile) {
        try {
            $existingJson = Get-Content -Path $script:SddlBackupFile -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($prop in $existingJson.PSObject.Properties) {
                $sddlBackup[$prop.Name] = $prop.Value
            }
        } catch {}
    }

    foreach ($ch in $cfg.channels) {
        $info = Get-ChannelSddl -Channel $ch
        if (-not $info.Exists) {
            Write-Host ""
            Write-Host "ERROR: Required Windows event channel '$ch' was NOT found on this VM." -ForegroundColor Red
            if ($ch -like "*Sysmon*") {
                Write-Host "Install Sysmon first (see lab\setup-windows-vm.ps1) before installing SOC Prime Sensor." -ForegroundColor Yellow
            }
            exit 1
        }

        if (-not $sddlBackup.ContainsKey($ch)) {
            $sddlBackup[$ch] = $info.ChannelAccess
        }

        # Apply explicit read-only (0x1) ACE for LOCAL SERVICE ONLY on channels with explicit DACL
        # (Wait: preserve default Security log SDDL unless verification fails below; Sysmon needs S-1-5-19/ER)
        if ($ch -ne "Security" -and -not [string]::IsNullOrWhiteSpace($info.ChannelAccess) -and ($info.ChannelAccess -match 'D:')) {
            $updated = Add-ReadOnlyLocalServiceAceToSddl -Sddl $info.ChannelAccess
            if ($updated.Modified) {
                Write-Host "  -> Granting read-only (0x1) access on '$ch' to LOCAL SERVICE..." -ForegroundColor Gray
                & wevtutil sl $ch "/ca:$($updated.NewSddl)" | Out-Null
            }
        }
    }
    Write-AtomicUtf8Json -Path $script:SddlBackupFile -Object $sddlBackup

    # Provision DPAPI token + verify every channel AS NT AUTHORITY\LOCAL SERVICE
    $verifyScript = Join-Path $PSScriptRoot "verify-permissions.ps1"
    & $verifyScript -ConfigPath $script:ConfigFile -TokenStagingPath $stagingTokenPath
    if ($LASTEXITCODE -ne 0) {
        # Check whether Security failed specifically due to fresh Event Log Readers membership not active yet
        $permData = if (Test-Path $script:PermCheckFile) { Get-Content $script:PermCheckFile -Raw | ConvertFrom-Json } else { $null }
        $secBlockedOnly = $false
        if ($permData -and $permData.token_ok) {
            $failedChannels = @($permData.channels | Where-Object { -not $_.readable })
            if ($failedChannels.Count -eq 1 -and $failedChannels[0].channel -eq "Security") {
                $secBlockedOnly = $true
            }
        }

        if ($secBlockedOnly) {
            Write-Host ""
            Write-Host "Security log read failed as LOCAL SERVICE (often happens right after joining Event Log Readers until reboot, OR if custom SDDL lacks S-1-5-19)." -ForegroundColor Yellow
            $grantSecRo = Read-Host "Grant strictly READ-ONLY (0x1) access on 'Security' to NT AUTHORITY\LOCAL SERVICE (S-1-5-19) via wevtutil? [y/N]"
            if ($grantSecRo -match '^(?i)y(es)?$') {
                $secInfo = Get-ChannelSddl -Channel "Security"
                if ($secInfo.Exists -and -not [string]::IsNullOrWhiteSpace($secInfo.ChannelAccess)) {
                    $secUpd = Add-ReadOnlyLocalServiceAceToSddl -Sddl $secInfo.ChannelAccess
                    if ($secUpd.Modified) {
                        & wevtutil sl "Security" "/ca:$($secUpd.NewSddl)" | Out-Null
                    }
                    & $verifyScript -ConfigPath $script:ConfigFile
                    if ($LASTEXITCODE -ne 0) {
                        Write-Host "ERROR: Security log still unreadable as LOCAL SERVICE after read-only ACE update." -ForegroundColor Red
                        exit 1
                    }
                } else {
                    exit 1
                }
            } else {
                Write-Host "Installation halted cleanly. Reboot Windows so 'Event Log Readers' group membership applies to LOCAL SERVICE, then re-run installer." -ForegroundColor Yellow
                exit 1
            }
        } else {
            exit 1
        }
    }
} finally {
    $plainToken = $null
    Remove-FileSecurely -Path $stagingTokenPath
}

Write-Host "[6/7] Initializing checkpoints & authenticating test heartbeat as LOCAL SERVICE..." -ForegroundColor Cyan
if (!(Test-Path $script:CheckpointFile)) {
    $initCp = @{}
    foreach ($ch in $cfg.channels) {
        if ($cfg.start_from_tail -eq $true) {
            try {
                $latest = Get-WinEvent -LogName $ch -MaxEvents 1 -ErrorAction SilentlyContinue
                $initCp[$ch] = if ($latest) { [int64]$latest.RecordId } else { [int64]0 }
            } catch {
                $initCp[$ch] = [int64]0
            }
        } else {
            $initCp[$ch] = [int64]0
        }
    }
    Write-AtomicUtf8Json -Path $script:CheckpointFile -Object $initCp
}
Set-SocPrimeDirectoryAcls

# Run one-shot authenticated heartbeat test AS NT AUTHORITY\LOCAL SERVICE
$collectorScript = Join-Path $script:CollectorDir "windows_collector.ps1"
$hbProbeTask = "SOCPrimeSensorAuthTest"
try { Unregister-ScheduledTask -TaskName $hbProbeTask -Confirm:$false -ErrorAction SilentlyContinue } catch {}

$hbArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$collectorScript`" -ConfigFile `"$($script:ConfigFile)`" -TestHeartbeatOnce"
Register-ScheduledTask -TaskName $hbProbeTask `
    -Action (New-ScheduledTaskAction -Execute "powershell.exe" -Argument $hbArgs -WorkingDirectory $script:CollectorDir) `
    -Principal (New-ScheduledTaskPrincipal -UserId $script:ServiceUser -LogonType ServiceAccount -RunLevel Limited) `
    -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) `
    -Force | Out-Null

Start-ScheduledTask -TaskName $hbProbeTask
$hbWait = (Get-Date).AddSeconds(20)
while ((Get-Date) -lt $hbWait) {
    Start-Sleep -Milliseconds 400
    $st = (Get-ScheduledTask -TaskName $hbProbeTask -ErrorAction SilentlyContinue).State
    if ($st -ne "Running") { break }
}
$hbExit = (Get-ScheduledTaskInfo -TaskName $hbProbeTask -ErrorAction SilentlyContinue).LastTaskResult
try { Unregister-ScheduledTask -TaskName $hbProbeTask -Confirm:$false -ErrorAction SilentlyContinue } catch {}

if ($hbExit -eq 2) {
    Write-Host "ERROR: Collector authentication rejected (HTTP 401/403)." -ForegroundColor Red
    Write-Host "Verify your token matches SOC_PRIME_COLLECTOR_TOKEN in Kali .env and re-run installation." -ForegroundColor Yellow
    exit 1
} elseif ($hbExit -ne 0) {
    Write-Host "ERROR: Heartbeat test failed under LOCAL SERVICE (task exit code: $hbExit)." -ForegroundColor Red
    Write-Host "Check logs at $($script:LogFile) for TLS/network details." -ForegroundColor Yellow
    exit 1
}
Write-Host "  -> Authenticated heartbeat verified under NT AUTHORITY\LOCAL SERVICE!" -ForegroundColor Green

Write-Host "[7/7] Registering background Windows Scheduled Task '$($script:TaskName)'..." -ForegroundColor Cyan
$mainArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$collectorScript`" -ConfigFile `"$($script:ConfigFile)`""
$mainAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $mainArgs -WorkingDirectory $script:CollectorDir
$mainPrincipal = New-ScheduledTaskPrincipal -UserId $script:ServiceUser -LogonType ServiceAccount -RunLevel Limited
$mainSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew `
    -RestartCount 5 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit (New-TimeSpan -Days 0) `
    -StartWhenAvailable

$triggers = @()
if ($cfg.auto_start -ne $false) {
    $triggers += New-ScheduledTaskTrigger -AtStartup
}

if ($triggers.Count -gt 0) {
    Register-ScheduledTask -TaskName $script:TaskName -Action $mainAction -Trigger $triggers -Principal $mainPrincipal -Settings $mainSettings -Description "SOC Prime Least-Privilege Windows Telemetry Sensor" -Force | Out-Null
} else {
    Register-ScheduledTask -TaskName $script:TaskName -Action $mainAction -Principal $mainPrincipal -Settings $mainSettings -Description "SOC Prime Least-Privilege Windows Telemetry Sensor (manual start)" -Force | Out-Null
}

# Attempt to apply scoped Task SDDL via Schedule.Service COM API so interactive user can Start/Stop without repeated UAC
try {
    $currentUserSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    $taskXml = Export-ScheduledTask -TaskName $script:TaskName
    $taskSddl = "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;$currentUserSid)"
    $sched = New-Object -ComObject "Schedule.Service"
    $sched.Connect()
    $rootFolder = $sched.GetFolder("\")
    # 6 = TASK_CREATE_OR_UPDATE, 5 = TASK_LOGON_SERVICE_ACCOUNT
    $rootFolder.RegisterTaskDefinition($script:TaskName, $taskXml, 6, $script:ServiceUser, $null, 5, $taskSddl) | Out-Null
    Write-Host "  -> Scoped task control SDDL applied for current user ($currentUserSid)." -ForegroundColor Gray
} catch {
    Write-Host "  -> Note: Task registered with default Task Scheduler ACL (Start/Stop may request UAC)." -ForegroundColor Gray
}

Start-ScheduledTask -TaskName $script:TaskName
Start-Sleep -Seconds 3
$runningTask = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "====================================================================" -ForegroundColor Green
Write-Host "       SOC PRIME WINDOWS SENSOR INSTALLED & RUNNING                 " -ForegroundColor Green
Write-Host "====================================================================" -ForegroundColor Green
Write-Host "  Execution Identity : NT AUTHORITY\LOCAL SERVICE (Least Privilege)"
Write-Host "  Task Name          : $($script:TaskName) (State: $($runningTask.State))"
Write-Host "  Backend Target     : $($cfg.backend_url)"
Write-Host "  DPAPI Token File   : $($script:TokenFile)"
Write-Host "  Status Snapshot    : $($script:StatusFile)"
Write-Host "  Operational Log    : $($script:LogFile)"
Write-Host ""
Write-Host "Collector runs quietly in the background (no terminal window)." -ForegroundColor Cyan
Write-Host "Use Status-SOCPrime.bat / Start-SOCPrime.bat / Stop-SOCPrime.bat to manage." -ForegroundColor Gray
Write-Host ""
exit 0
