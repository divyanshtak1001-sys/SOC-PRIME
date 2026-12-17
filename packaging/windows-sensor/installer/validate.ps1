<#
.SYNOPSIS
    Validates DPAPI token decryption, NT AUTHORITY\LOCAL SERVICE channel read access,
    Windows 10 Home Build 19045 telemetry readiness, and server connectivity.

.NOTES
    Never uses NT AUTHORITY\SYSTEM. Returns exit code 0 ONLY if token decrypts
    and EVERY enabled channel in config.json is readable by LOCAL SERVICE.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ConfigPath = "C:\ProgramData\SOCPrime\config\config.json",

    [Parameter(Mandatory = $false)]
    [string]$TokenStagingPath = ""
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

if (-not (Test-IsAdministrator)) {
    Write-Host "ERROR: validate.ps1 must run elevated." -ForegroundColor Red
    exit 1
}

$collectorScript = Join-Path $script:CollectorDir "windows_collector.ps1"
if (!(Test-Path $collectorScript)) {
    Write-Host "ERROR: Collector script missing at $collectorScript" -ForegroundColor Red
    exit 1
}

# Report Windows edition/build clearly (Windows 10 Home Build 19045 compatibility check)
$cv = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue
if ($cv) {
    Write-Host "  Host OS: $($cv.ProductName) (Edition=$($cv.EditionID), Build=$($cv.CurrentBuild))" -ForegroundColor Gray
}
if ($PSVersionTable.PSVersion.Major -lt 5) {
    Write-Host "ERROR: Windows PowerShell 5.1 or later is required." -ForegroundColor Red
    exit 1
}

if (Test-Path $script:PermCheckFile) {
    Remove-Item -Path $script:PermCheckFile -Force -ErrorAction SilentlyContinue
}
try {
    Unregister-ScheduledTask -TaskName $script:ProbeTaskName -Confirm:$false -ErrorAction SilentlyContinue
} catch {}

# Temporary helper executed AS NT AUTHORITY\LOCAL SERVICE
$bootstrapScript = Join-Path $script:CollectorDir "_ls_bootstrap.ps1"
$bootstrapLog = Join-Path $script:LogsDir "perm_check_bootstrap.log"
Remove-Item -Path $bootstrapLog -Force -ErrorAction SilentlyContinue

$bootstrapCode = @'
param(
    [string]$ConfigPath,
    [string]$CollectorScript,
    [string]$VerifyOutPath,
    [string]$TokenOutPath,
    [string]$StagingPath,
    [string]$DiagnosticPath
)
$ErrorActionPreference = "Stop"

try {
if (-not [string]::IsNullOrWhiteSpace($StagingPath) -and (Test-Path $StagingPath)) {
    Add-Type -AssemblyName System.Security
    $rawTok = (Get-Content -Path $StagingPath -Raw -Encoding UTF8).Trim()
    $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($rawTok)
    $entropy = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($entropy)
    $rng.Dispose()

    $scopeName = "CurrentUser"
    $cipherBytes = $null
    try {
        $cipherBytes = [System.Security.Cryptography.ProtectedData]::Protect(
            $plainBytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        )
    } catch {
        # Fallback ONLY to LocalMachine DPAPI (NTFS-locked to LOCAL SERVICE + Admins)
        $scopeName = "LocalMachine"
        $cipherBytes = [System.Security.Cryptography.ProtectedData]::Protect(
            $plainBytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine
        )
    } finally {
        [Array]::Clear($plainBytes, 0, $plainBytes.Length)
    }

    $envelope = @{
        format      = "dpapi-v1"
        scope       = $scopeName
        identity    = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        entropy_b64 = [Convert]::ToBase64String($entropy)
        cipher_b64  = [Convert]::ToBase64String($cipherBytes)
        created_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    } | ConvertTo-Json -Depth 3

    $tmp = "$TokenOutPath.tmp"
    [System.IO.File]::WriteAllText($tmp, $envelope, [System.Text.Encoding]::UTF8)
    Move-Item -Path $tmp -Destination $TokenOutPath -Force
}

& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $CollectorScript -ConfigFile $ConfigPath -VerifyChannelsOnly -VerifyOutputPath $VerifyOutPath
if ($LASTEXITCODE -ne 0) {
    throw "Collector channel verification exited with code $LASTEXITCODE."
}
} catch {
    try {
        $detail = "[{0}] {1}: {2}" -f (Get-Date).ToUniversalTime().ToString("o"), $_.Exception.GetType().Name, $_.Exception.Message
        [System.IO.File]::AppendAllText($DiagnosticPath, $detail + [Environment]::NewLine, [System.Text.Encoding]::UTF8)
    } catch {}
    exit 1
}
'@

[System.IO.File]::WriteAllText($bootstrapScript, $bootstrapCode, [System.Text.Encoding]::UTF8)

$probeStartError = $null
$probeLastTaskResult = $null
try {
    if (-not [string]::IsNullOrWhiteSpace($TokenStagingPath)) {
        & icacls $script:ConfigDir /grant "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)(M)" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Could not grant temporary access for LOCAL SERVICE to write the DPAPI token file."
        }
    }

    $argList = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$bootstrapScript`" -ConfigPath `"$ConfigPath`" -CollectorScript `"$collectorScript`" -VerifyOutPath `"$($script:PermCheckFile)`" -TokenOutPath `"$($script:TokenFile)`" -StagingPath `"$TokenStagingPath`" -DiagnosticPath `"$bootstrapLog`""

    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argList -WorkingDirectory $script:CollectorDir
    $principal = New-ScheduledTaskPrincipal -UserId $script:ServiceUser -LogonType ServiceAccount -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

    Register-ScheduledTask -TaskName $script:ProbeTaskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $script:ProbeTaskName

    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 400
        $t = Get-ScheduledTask -TaskName $script:ProbeTaskName -ErrorAction SilentlyContinue
        if (-not $t -or $t.State -ne "Running") {
            if (Test-Path $script:PermCheckFile) { break }
        }
    }
} catch {
    $probeStartError = $_.Exception.Message
} finally {
    try {
        $probeInfo = Get-ScheduledTaskInfo -TaskName $script:ProbeTaskName -ErrorAction Stop
        $probeLastTaskResult = [int]$probeInfo.LastTaskResult
    } catch {}
    try { Unregister-ScheduledTask -TaskName $script:ProbeTaskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
    Remove-Item -Path $bootstrapScript -Force -ErrorAction SilentlyContinue
    if (-not [string]::IsNullOrWhiteSpace($TokenStagingPath)) {
        Remove-FileSecurely -Path $TokenStagingPath
    }
    Set-SocPrimeDirectoryAcls
}

if (!(Test-Path $script:PermCheckFile)) {
    $diagnostics = @()
    if ($probeStartError) { $diagnostics += "task error: $probeStartError" }
    if ($null -ne $probeLastTaskResult) { $diagnostics += "last task result: $probeLastTaskResult" }
    if (Test-Path $bootstrapLog) {
        $diagnostics += (Get-Content -Path $bootstrapLog -Tail 5 -ErrorAction SilentlyContinue) -join " "
    }
    $detail = if ($diagnostics.Count -gt 0) { " ($($diagnostics -join '; '))" } else { "" }
    Write-Host "ERROR: Least-privilege verification task ($($script:ServiceUser)) failed to emit perm_check.json.$detail" -ForegroundColor Red
    exit 1
}

$check = Get-Content -Path $script:PermCheckFile -Raw -Encoding UTF8 | ConvertFrom-Json
Write-Host ""
Write-Host "Least-Privilege Channel Access Verification (Identity: $($check.identity)):" -ForegroundColor Cyan
Write-Host "  DPAPI Token Decrypt: $(if ($check.token_ok) { 'OK' } else { 'FAILED (' + $check.token_error + ')' })" -ForegroundColor $(if ($check.token_ok) { 'Green' } else { 'Red' })

foreach ($ch in $check.channels) {
    if ($ch.readable) {
        $tailInfo = if ($ch.has_events) { "latest RecordID=$($ch.latest_id)" } else { "empty channel (readable)" }
        Write-Host "  [PASS] $($ch.channel) ($tailInfo)" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] $($ch.channel) -> $($ch.error)" -ForegroundColor Red
    }
}

# Advisory telemetry readiness checks (read-only inspection)
$cmdAudit = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name "ProcessCreationIncludeCmdLine_Enabled" -ErrorAction SilentlyContinue
$sbAudit = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -ErrorAction SilentlyContinue
$cmdAuditVal = Get-SafeConfigProperty -Object $cmdAudit -Name "ProcessCreationIncludeCmdLine_Enabled" -Default 0
$sbAuditVal = Get-SafeConfigProperty -Object $sbAudit -Name "EnableScriptBlockLogging" -Default 0
if ($cmdAuditVal -ne 1) {
    Write-Host "  [NOTE] Event 4688 CommandLine auditing is not enabled yet (see lab\setup-windows-vm.ps1)." -ForegroundColor Yellow
}
if ($sbAuditVal -ne 1) {
    Write-Host "  [NOTE] PowerShell 4104 ScriptBlock logging is not enabled yet (see lab\setup-windows-vm.ps1)." -ForegroundColor Yellow
}

if (-not ($check.token_ok -and $check.all_readable)) {
    Write-Host ""
    Write-Host "ERROR: Least-privilege permission check FAILED." -ForegroundColor Red
    Write-Host "Policy forbids silently escalating to NT AUTHORITY\SYSTEM." -ForegroundColor Yellow
    Write-Host "Remediation guidance:" -ForegroundColor Yellow
    Write-Host "  1. If 'Access is denied' on Security/Sysmon, inspect the scoped read-only channel SDDL." -ForegroundColor Gray
    Write-Host "     Required access is limited to '(A;;0x1;;;S-1-5-19)' on configured channels." -ForegroundColor Gray
    Write-Host "  2. Verify channel exists with: wevtutil gl <ChannelName>" -ForegroundColor Gray
    exit 1
}

exit 0
