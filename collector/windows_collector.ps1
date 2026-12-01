<#
.SYNOPSIS
    SOC Prime Windows Telemetry Collector (PowerShell 5.1).

.DESCRIPTION
    Low-privilege, non-interactive Windows Event Log collector running as
    NT AUTHORITY\LOCAL SERVICE. Polls configured Windows event channels
    (Sysmon, Security, PowerShell, System), extracts unmodified raw XML via
    .ToXml(), and transmits bounded batches to the authenticated Kali Linux
    SOC Prime server.

    Features:
    - Single-instance mutex guard (no overlapping collector instances)
    - Windows DPAPI token decryption (CurrentUser / LocalMachine scope)
    - TLS 1.2 + optional SHA-256 certificate pinning
    - Atomic persisted EventRecordID checkpoints (advanced only on backend ACK)
    - Log-clear (1102/104) & EventRecordID regression detection
    - Bounded exponential backoff, offline/reconnect detection, 503 Retry-After
    - BelowNormal process priority & measured CPU/memory resource telemetry
    - Automatic log rotation & non-secret status.json for Status-SOCPrime.bat

.PARAMETER ConfigFile
    Path to collector config JSON. Defaults to C:\ProgramData\SOCPrime\config\config.json.

.PARAMETER VerifyChannelsOnly
    Verifies DPAPI token loading and read access for every configured channel,
    writes JSON output to -VerifyOutputPath, and exits without contacting server.

.PARAMETER VerifyOutputPath
    Output file for -VerifyChannelsOnly report.

.PARAMETER TestHeartbeatOnce
    Sends a single authenticated heartbeat with measured resource telemetry and exits.

.NOTES
    UNVERIFIED until run inside dedicated Windows 10/11 VM:
    - Get-WinEvent XPath EventRecordID filtering behavior on real channels
    - EventRecordID behavior after log clear or rotation
    - NT AUTHORITY\LOCAL SERVICE read access after SDDL / Event Log Readers setup
    - DPAPI CurrentUser profile persistence under LOCAL SERVICE scheduled task
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ConfigFile = "",

    [Parameter(Mandatory = $false)]
    [switch]$VerifyChannelsOnly,

    [Parameter(Mandatory = $false)]
    [string]$VerifyOutputPath = "C:\ProgramData\SOCPrime\logs\perm_check.json",

    [Parameter(Mandatory = $false)]
    [switch]$TestHeartbeatOnce
)

$ErrorActionPreference = "Continue"
$script:CollectorVersion = "1.1.0"
$script:ProcessStartUtc = [DateTime]::UtcNow
$script:EventsSentSession = [int64]0
$script:LastSuccessfulTxUtc = $null
$script:LastHeartbeatUtc = $null
$script:LastErrorText = $null
$script:ServerOnline = $null
$script:LogFilePath = $null
$script:StatusFilePath = $null
$script:MaxLogBytes = [int64]5242880

# ------------------------------------------------------------------------------
# 1. Config Path Resolution & Logging with Rotation
# ------------------------------------------------------------------------------

function Resolve-ConfigPath {
    param([string]$Requested)

    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        return $Requested
    }

    $primary = "C:\ProgramData\SOCPrime\config\config.json"
    if (Test-Path $primary) {
        return $primary
    }

    $legacy = "C:\ProgramData\SOCPrime\config.json"
    if (Test-Path $legacy) {
        return $legacy
    }

    return $primary
}

function Invoke-LogRotationIfNeeded {
    param([string]$Path, [int64]$MaxBytes)

    if (-not $Path -or !(Test-Path $Path)) { return }
    try {
        $info = Get-Item -Path $Path -ErrorAction Stop
        if ($info.Length -ge $MaxBytes) {
            $backup = "$Path.1"
            if (Test-Path $backup) {
                Remove-Item -Path $backup -Force -ErrorAction SilentlyContinue
            }
            Move-Item -Path $Path -Destination $backup -Force -ErrorAction SilentlyContinue
        }
    } catch {
        # Ignore rotation failure to avoid interrupting collection
    }
}

function Write-CollectorLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [Parameter(Mandatory = $false)][ValidateSet("INFO", "WARN", "ERROR")][string]$Level = "INFO"
    )

    $timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    # Defensive safeguard: never accidentally log Bearer tokens
    $safeMsg = $Message -replace '(?i)(Bearer\s+)[A-Za-z0-9\-_\.=]+', '$1[REDACTED]'
    $logLine = "[$timestamp] [$Level] $safeMsg"

    if ([Environment]::UserInteractive) {
        switch ($Level) {
            "ERROR" { Write-Host $logLine -ForegroundColor Red }
            "WARN"  { Write-Host $logLine -ForegroundColor Yellow }
            default { Write-Host $logLine -ForegroundColor Cyan }
        }
    }

    if ($script:LogFilePath) {
        try {
            $logDir = [System.IO.Path]::GetDirectoryName($script:LogFilePath)
            if ($logDir -and !(Test-Path $logDir)) {
                New-Item -ItemType Directory -Path $logDir -Force | Out-Null
            }
            Invoke-LogRotationIfNeeded -Path $script:LogFilePath -MaxBytes $script:MaxLogBytes
            Add-Content -Path $script:LogFilePath -Value $logLine -Encoding UTF8 -ErrorAction SilentlyContinue
        } catch {
            # Ignore file logging error
        }
    }
}

function Write-AtomicJsonFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)]$DataObject
    )

    $dir = [System.IO.Path]::GetDirectoryName($Path)
    if ($dir -and !(Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $tmpPath = "$Path.tmp"
    $json = $DataObject | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($tmpPath, $json, [System.Text.Encoding]::UTF8)
    Move-Item -Path $tmpPath -Destination $Path -Force -ErrorAction Stop
}

# ------------------------------------------------------------------------------
# 2. Configuration, DPAPI Token Loading & TLS Pinning
# ------------------------------------------------------------------------------

function Load-CollectorConfig {
    param([string]$Path)

    if (!(Test-Path $Path)) {
        throw "Configuration file not found at '$Path'"
    }

    $rawJson = Get-Content -Path $Path -Raw -Encoding UTF8 -ErrorAction Stop
    $cfg = $rawJson | ConvertFrom-Json -ErrorAction Stop

    $required = @("backend_url", "token_file", "collector_id", "checkpoint_file", "channels")
    foreach ($req in $required) {
        if (-not $cfg.$req) {
            throw "Missing required config property: '$req'"
        }
    }

    if (-not $cfg.batch_size -or [int]$cfg.batch_size -lt 1) { $cfg.batch_size = 50 }
    if ([int]$cfg.batch_size -gt 500) { $cfg.batch_size = 500 }
    if (-not $cfg.poll_interval_seconds -or [int]$cfg.poll_interval_seconds -lt 2) { $cfg.poll_interval_seconds = 5 }
    if (-not $cfg.heartbeat_interval_seconds -or [int]$cfg.heartbeat_interval_seconds -lt 5) { $cfg.heartbeat_interval_seconds = 30 }
    if (-not $cfg.status_file) {
        $logDir = if ($cfg.log_file) { [System.IO.Path]::GetDirectoryName($cfg.log_file) } else { "C:\ProgramData\SOCPrime\logs" }
        $cfg | Add-Member -NotePropertyName "status_file" -NotePropertyValue (Join-Path $logDir "status.json") -Force
    }
    if ($cfg.max_log_bytes -and [int64]$cfg.max_log_bytes -ge 65536) {
        $script:MaxLogBytes = [int64]$cfg.max_log_bytes
    }

    return $cfg
}

function Load-CollectorToken {
    param([string]$TokenFilePath)

    if (!(Test-Path $TokenFilePath)) {
        throw "Token file not found at '$TokenFilePath'. Please run Install-and-Start-SOCPrime.bat first."
    }

    $rawContent = (Get-Content -Path $TokenFilePath -Raw -Encoding UTF8 -ErrorAction Stop).Trim()
    if ([string]::IsNullOrWhiteSpace($rawContent)) {
        throw "Token file at '$TokenFilePath' is empty"
    }

    # Try DPAPI envelope first (format = "dpapi-v1")
    if ($rawContent.StartsWith("{")) {
        $envelope = $rawContent | ConvertFrom-Json -ErrorAction Stop
        if ($envelope.format -ne "dpapi-v1" -or -not $envelope.cipher_b64) {
            throw "Invalid DPAPI token envelope format in '$TokenFilePath'"
        }

        Add-Type -AssemblyName System.Security -ErrorAction Stop
        $cipherBytes = [Convert]::FromBase64String($envelope.cipher_b64)
        $entropyBytes = $null
        if (-not [string]::IsNullOrEmpty($envelope.entropy_b64)) {
            $entropyBytes = [Convert]::FromBase64String($envelope.entropy_b64)
        }

        $scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        if ($envelope.scope -eq "LocalMachine") {
            $scope = [System.Security.Cryptography.DataProtectionScope]::LocalMachine
        }

        $plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($cipherBytes, $entropyBytes, $scope)
        try {
            $plainToken = ([System.Text.Encoding]::UTF8.GetString($plainBytes)).Trim()
        } finally {
            [Array]::Clear($plainBytes, 0, $plainBytes.Length)
        }

        if ([string]::IsNullOrWhiteSpace($plainToken)) {
            throw "Decrypted DPAPI token is empty"
        }
        return $plainToken
    }

    # Refuse unencrypted plaintext if filename expects .dpapi
    if ($TokenFilePath.ToLowerInvariant().EndsWith(".dpapi")) {
        throw "Token file '$TokenFilePath' is marked .dpapi but does not contain valid DPAPI payload"
    }

    return $rawContent
}

function Configure-TlsSecurity {
    param(
        [string]$BackendUrl,
        [string]$PinnedSha256
    )

    # Enable TLS 1.2 explicitly (PowerShell 5.1 defaults to older TLS without this)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    if (-not $BackendUrl.ToLowerInvariant().StartsWith("https://")) {
        return
    }

    if ([string]::IsNullOrWhiteSpace($PinnedSha256)) {
        # Use standard OS CA validation
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
        return
    }

    $expectedPin = ($PinnedSha256 -replace '[:\s-]', '').ToUpperInvariant()
    if ($expectedPin.Length -ne 64) {
        throw "Configured tls_pinned_sha256 must be a 64-character SHA-256 hex digest"
    }

    $uriObj = [System.Uri]$BackendUrl
    $expectedHost = $uriObj.Host

    # Scope validation strictly to target backend host and exact SHA-256 certificate digest
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = {
        param($sender, $certificate, $chain, $sslPolicyErrors)
        if (-not $certificate) { return $false }

        if ($sender -is [System.Net.HttpWebRequest]) {
            if ($sender.Address.Host -ne $expectedHost) {
                return $false
            }
        }

        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hashBytes = $sha256.ComputeHash($certificate.GetRawCertData())
            $actualPin = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToUpperInvariant()
            return ($actualPin -eq $expectedPin)
        } finally {
            $sha256.Dispose()
        }
    }.GetNewClosure()
}

# ------------------------------------------------------------------------------
# 3. Checkpoint Management
# ------------------------------------------------------------------------------

function Load-Checkpoints {
    param([string]$Path, [string[]]$Channels)

    $checkpoints = @{}
    if (Test-Path $Path) {
        try {
            $content = Get-Content -Path $Path -Raw -Encoding UTF8 -ErrorAction Stop
            $json = $content | ConvertFrom-Json
            foreach ($prop in $json.PSObject.Properties) {
                $checkpoints[$prop.Name] = [int64]$prop.Value
            }
        } catch {
            Write-CollectorLog "Failed to parse checkpoint file '$Path'; defaulting missing channels to 0: $_" -Level "WARN"
        }
    }

    foreach ($ch in $Channels) {
        if (-not $checkpoints.ContainsKey($ch)) {
            $checkpoints[$ch] = [int64]0
        }
    }

    return $checkpoints
}

function Save-Checkpoints {
    param([string]$Path, [hashtable]$Checkpoints)

    try {
        Write-AtomicJsonFile -Path $Path -DataObject $Checkpoints
    } catch {
        Write-CollectorLog "Failed to save checkpoints to '$Path': $_" -Level "ERROR"
    }
}

# ------------------------------------------------------------------------------
# 4. Resource Usage & Operational Status Snapshot
# ------------------------------------------------------------------------------

function Get-MeasuredResourceUsage {
    $proc = [System.Diagnostics.Process]::GetCurrentProcess()
    $proc.Refresh()
    $uptime = ([DateTime]::UtcNow - $script:ProcessStartUtc).TotalSeconds

    return @{
        cpu_time_seconds       = [Math]::Round($proc.TotalProcessorTime.TotalSeconds, 3)
        working_set_mb         = [Math]::Round($proc.WorkingSet64 / 1MB, 2)
        private_memory_mb      = [Math]::Round($proc.PrivateMemorySize64 / 1MB, 2)
        uptime_seconds         = [Math]::Round($uptime, 1)
        events_sent_session    = [int64]$script:EventsSentSession
        last_successful_tx_utc = $script:LastSuccessfulTxUtc
        process_priority       = $proc.PriorityClass.ToString()
    }
}

function Update-StatusFile {
    param(
        [Parameter(Mandatory = $true)]$Config,
        [Parameter(Mandatory = $true)][string]$State,
        [Parameter(Mandatory = $true)][hashtable]$Checkpoints,
        [Parameter(Mandatory = $true)][hashtable]$LagMetrics
    )

    if (-not $script:StatusFilePath) { return }

    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        $usage = Get-MeasuredResourceUsage
        $statusDoc = @{
            collector_id           = $Config.collector_id
            host                   = $env:COMPUTERNAME.ToLowerInvariant()
            pid                    = $PID
            identity               = $identity
            collector_version      = $script:CollectorVersion
            state                  = $State
            server_reachable       = ($script:ServerOnline -eq $true)
            backend_url            = $Config.backend_url
            tls_pinned             = (-not [string]::IsNullOrWhiteSpace($Config.tls_pinned_sha256))
            updated_at_utc         = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
            last_heartbeat_utc     = $script:LastHeartbeatUtc
            last_successful_tx_utc = $script:LastSuccessfulTxUtc
            events_sent_session    = [int64]$script:EventsSentSession
            last_error             = $script:LastErrorText
            checkpoints            = $Checkpoints
            lag_metrics            = $LagMetrics
            resource_usage         = $usage
        }
        Write-AtomicJsonFile -Path $script:StatusFilePath -DataObject $statusDoc
    } catch {
        # Do not crash collector if status snapshot fails
    }
}

# ------------------------------------------------------------------------------
# 5. HTTP Communication with Bounded Exponential Backoff
# ------------------------------------------------------------------------------

function Send-HttpRequestWithRetry {
    param(
        [string]$Uri,
        [string]$Method = "POST",
        [string]$Body,
        [string]$Token,
        [int]$MaxRetries = 5
    )

    $headers = @{
        "Authorization" = "Bearer $Token"
        "Content-Type"  = "application/json; charset=utf-8"
    }

    $delay = 1
    $attempt = 0

    while ($attempt -lt $MaxRetries) {
        $attempt++
        try {
            $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
            $response = Invoke-RestMethod -Uri $Uri -Method $Method -Headers $headers -Body $bodyBytes -TimeoutSec 15 -ErrorAction Stop
            return @{ Success = $true; Data = $response; StatusCode = 200; AuthError = $false }
        } catch {
            $statusCode = 0
            $retryAfter = $null

            if ($_.Exception.Response) {
                $statusCode = [int]$_.Exception.Response.StatusCode
                $rawHeaders = $_.Exception.Response.Headers
                if ($rawHeaders -and $rawHeaders["Retry-After"]) {
                    [int]::TryParse($rawHeaders["Retry-After"], [ref]$retryAfter) | Out-Null
                }
            }

            $errMsg = $_.Exception.Message

            # Fail fast on non-transient client/authentication errors (400, 401, 403, 422)
            if ($statusCode -in @(400, 401, 403, 422)) {
                $isAuth = ($statusCode -eq 401 -or $statusCode -eq 403)
                Write-CollectorLog "HTTP $Method to $Uri rejected (status: $statusCode, non-retryable): $errMsg" -Level "ERROR"
                return @{ Success = $false; Error = $errMsg; StatusCode = $statusCode; AuthError = $isAuth }
            }

            Write-CollectorLog "HTTP $Method to $Uri failed (attempt $attempt/$MaxRetries, status: $statusCode): $errMsg" -Level "WARN"

            if ($attempt -ge $MaxRetries) {
                return @{ Success = $false; Error = $errMsg; StatusCode = $statusCode; AuthError = $false }
            }

            if ($statusCode -eq 503 -and $retryAfter -gt 0) {
                $cappedRetry = [Math]::Min($retryAfter, 60)
                Write-CollectorLog "Honoring 503 Retry-After header: sleeping ${cappedRetry}s" -Level "INFO"
                Start-Sleep -Seconds $cappedRetry
            } else {
                Start-Sleep -Seconds $delay
                $delay = [Math]::Min($delay * 2, 30)
            }
        }
    }

    return @{ Success = $false; Error = "Max retries exceeded"; StatusCode = 0; AuthError = $false }
}

# ------------------------------------------------------------------------------
# 6. Heartbeat & Checkpoint Reset Telemetry
# ------------------------------------------------------------------------------

function Send-CollectorHeartbeat {
    param(
        [string]$BackendUrl,
        [string]$Token,
        [string]$CollectorId,
        [hashtable]$Checkpoints,
        [hashtable]$LagMetrics,
        [string]$ReportedStatus = "healthy",
        [int]$MaxRetries = 2
    )

    $channelStatuses = @()
    foreach ($ch in $Checkpoints.Keys) {
        $lag = 0
        if ($LagMetrics.ContainsKey($ch)) {
            $lag = $LagMetrics[$ch]
        }
        $channelStatuses += @{
            channel        = $ch
            last_record_id = [int64]$Checkpoints[$ch]
            lag_events     = [int]$lag
        }
    }

    $usage = Get-MeasuredResourceUsage
    $payloadObj = @{
        collector_id      = $CollectorId
        host              = $env:COMPUTERNAME.ToLowerInvariant()
        collector_version = $script:CollectorVersion
        status            = $ReportedStatus
        channels          = $channelStatuses
        last_error        = $script:LastErrorText
        resource_usage    = $usage
    }

    $payload = $payloadObj | ConvertTo-Json -Depth 6
    $uri = "$($BackendUrl.TrimEnd('/'))/api/v1/collectors/heartbeat"
    $res = Send-HttpRequestWithRetry -Uri $uri -Method "POST" -Body $payload -Token $Token -MaxRetries $MaxRetries

    if ($res.Success) {
        $script:LastHeartbeatUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        if ($script:ServerOnline -eq $false) {
            Write-CollectorLog "Reconnected to SOC Prime Linux server ($BackendUrl)" -Level "INFO"
        }
        $script:ServerOnline = $true
        $script:LastErrorText = $null
        Write-CollectorLog "Heartbeat acknowledged (channels: $($channelStatuses.Count), working_set_mb: $($usage.working_set_mb))" -Level "INFO"
    } else {
        if ($script:ServerOnline -ne $false) {
            Write-CollectorLog "Heartbeat failed ($($res.Error)); server marked unreachable/retrying" -Level "WARN"
        }
        $script:ServerOnline = $false
        $script:LastErrorText = "Heartbeat failed (HTTP $($res.StatusCode)): $($res.Error)"
    }

    return $res
}

function Send-CheckpointResetNotice {
    param(
        [string]$BackendUrl,
        [string]$Token,
        [string]$CollectorId,
        [string]$Channel,
        [int64]$PreviousCheckpoint,
        [int64]$ObservedRecordId,
        [string]$Reason,
        [string]$Details = ""
    )

    $payload = @{
        collector_id        = $CollectorId
        host                = $env:COMPUTERNAME.ToLowerInvariant()
        channel             = $Channel
        previous_checkpoint = [int64]$PreviousCheckpoint
        observed_record_id  = [int64]$ObservedRecordId
        reason              = $Reason
        details             = $Details
    } | ConvertTo-Json -Depth 3

    $uri = "$($BackendUrl.TrimEnd('/'))/api/v1/collectors/checkpoint-reset"
    $res = Send-HttpRequestWithRetry -Uri $uri -Method "POST" -Body $payload -Token $Token -MaxRetries 3
    if ($res.Success) {
        Write-CollectorLog "Checkpoint-reset notice posted: channel=$Channel reason=$Reason" -Level "WARN"
    } else {
        Write-CollectorLog "Failed to post checkpoint-reset notice: channel=$Channel" -Level "ERROR"
    }
}

# ------------------------------------------------------------------------------
# 7. Channel Poll, Verification Probe & Event Extraction
# ------------------------------------------------------------------------------

function Test-ChannelReadAccess {
    param([string[]]$Channels)

    $results = @()
    $allOk = $true

    foreach ($ch in $Channels) {
        $entry = @{
            channel    = $ch
            readable   = $false
            has_events = $false
            latest_id  = $null
            error      = $null
        }
        try {
            $evt = Get-WinEvent -LogName $ch -MaxEvents 1 -ErrorAction Stop
            $entry.readable = $true
            if ($evt) {
                $entry.has_events = $true
                $entry.latest_id = [int64]$evt.RecordId
            }
        } catch {
            $msg = $_.Exception.Message
            $fqid = $_.FullyQualifiedErrorId
            if ($msg -match "No events were found" -or $fqid -match "NoMatchingEventsFound") {
                # Channel exists and caller has read permission, simply empty
                $entry.readable = $true
                $entry.has_events = $false
            } else {
                $entry.readable = $false
                $entry.error = $msg
                $allOk = $false
            }
        }
        $results += $entry
    }

    return @{
        AllReadable = $allOk
        Channels    = $results
    }
}

function Poll-ChannelEvents {
    param(
        [string]$Channel,
        [int64]$CurrentCheckpoint,
        [int]$BatchSize
    )

    # UNVERIFIED: Get-WinEvent XPath EventRecordID filtering behavior must be validated on live VM.
    $xpath = "*[System[EventRecordID > $CurrentCheckpoint]]"

    try {
        $events = @(Get-WinEvent -LogName $Channel -FilterXPath $xpath -MaxEvents $BatchSize -Oldest -ErrorAction Stop)
        return ,$events
    } catch {
        $msg = $_.Exception.Message
        if ($msg -match "No events were found" -or $_.FullyQualifiedErrorId -match "NoMatchingEventsFound") {
            return ,@()
        }
        Write-CollectorLog "Get-WinEvent failed for channel '$Channel': $msg" -Level "WARN"
        $script:LastErrorText = "Channel read error ($Channel): $msg"
        return ,@()
    }
}

function Get-ChannelLatestRecordId {
    param([string]$Channel)

    try {
        $latest = Get-WinEvent -LogName $Channel -MaxEvents 1 -ErrorAction Stop
        if ($latest) {
            return [int64]$latest.RecordId
        }
    } catch {
        # Channel empty or transient error
    }
    return [int64]0
}

# ------------------------------------------------------------------------------
# 8. Modes: Verification, Single Heartbeat Test, and Main Collection Loop
# ------------------------------------------------------------------------------

$resolvedConfigPath = Resolve-ConfigPath -Requested $ConfigFile

if ($VerifyChannelsOnly) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $report = @{
        checked_at_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        identity       = $identity
        token_ok       = $false
        token_error    = $null
        all_readable   = $false
        channels       = @()
    }

    try {
        $cfg = Load-CollectorConfig -Path $resolvedConfigPath
        try {
            $t = Load-CollectorToken -TokenFilePath $cfg.token_file
            $report.token_ok = (-not [string]::IsNullOrWhiteSpace($t))
            $t = $null
        } catch {
            $report.token_ok = $false
            $report.token_error = $_.Exception.Message
        }

        $chCheck = Test-ChannelReadAccess -Channels $cfg.channels
        $report.all_readable = $chCheck.AllReadable
        $report.channels = $chCheck.Channels

        Write-AtomicJsonFile -Path $VerifyOutputPath -DataObject $report
        if ($report.token_ok -and $report.all_readable) {
            exit 0
        }
        exit 1
    } catch {
        $report.token_error = $_.Exception.Message
        try { Write-AtomicJsonFile -Path $VerifyOutputPath -DataObject $report } catch {}
        exit 1
    }
}

if ($TestHeartbeatOnce) {
    try {
        $cfg = Load-CollectorConfig -Path $resolvedConfigPath
        $script:LogFilePath = $cfg.log_file
        $script:StatusFilePath = $cfg.status_file
        Configure-TlsSecurity -BackendUrl $cfg.backend_url -PinnedSha256 $cfg.tls_pinned_sha256
        $token = Load-CollectorToken -TokenFilePath $cfg.token_file
        $checkpoints = Load-Checkpoints -Path $cfg.checkpoint_file -Channels $cfg.channels

        $lagMetrics = @{}
        foreach ($ch in $cfg.channels) {
            $latestId = Get-ChannelLatestRecordId -Channel $ch
            $lagMetrics[$ch] = [Math]::Max(0, [int64]($latestId - $checkpoints[$ch]))
        }

        $res = Send-CollectorHeartbeat -BackendUrl $cfg.backend_url -Token $token `
            -CollectorId $cfg.collector_id -Checkpoints $checkpoints -LagMetrics $lagMetrics -MaxRetries 2
        $state = if ($res.Success) { "running" } elseif ($res.AuthError) { "auth_error" } else { "offline_retrying" }
        Update-StatusFile -Config $cfg -State $state -Checkpoints $checkpoints -LagMetrics $lagMetrics

        if ($res.Success) { exit 0 }
        if ($res.AuthError) { exit 2 }
        exit 3
    } catch {
        Write-CollectorLog "TestHeartbeatOnce failed: $_" -Level "ERROR"
        exit 3
    }
}

function Start-Collector {
    $config = Load-CollectorConfig -Path $resolvedConfigPath
    $script:LogFilePath = $config.log_file
    $script:StatusFilePath = $config.status_file

    # Lower process priority to avoid impacting normal VM workloads
    try {
        [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal
    } catch {
        # Best effort priority adjustment
    }

    # Single-instance mutex prevents overlapping collector runs
    $mutexName = "Local\SOCPrimeCollector_$($config.collector_id -replace '[^A-Za-z0-9_-]', '_')"
    $createdNew = $false
    $mutex = New-Object System.Threading.Mutex($true, $mutexName, [ref]$createdNew)
    if (-not $createdNew) {
        Write-CollectorLog "Another collector instance is already running for '$($config.collector_id)'. Exiting duplicate." -Level "WARN"
        $mutex.Dispose()
        return
    }

    try {
        Write-CollectorLog "Starting SOC Prime Windows Collector v$($script:CollectorVersion) as $([Security.Principal.WindowsIdentity]::GetCurrent().Name)" -Level "INFO"
        Write-CollectorLog "Config: $resolvedConfigPath | Backend: $($config.backend_url)" -Level "INFO"

        Configure-TlsSecurity -BackendUrl $config.backend_url -PinnedSha256 $config.tls_pinned_sha256
        $token = Load-CollectorToken -TokenFilePath $config.token_file
        $checkpoints = Load-Checkpoints -Path $config.checkpoint_file -Channels $config.channels

        $lagMetrics = @{}
        $lastHeartbeat = [DateTime]::MinValue
        $offlineStreak = 0

        Update-StatusFile -Config $config -State "starting" -Checkpoints $checkpoints -LagMetrics $lagMetrics

        while ($true) {
            $now = [DateTime]::UtcNow

            # Periodic Heartbeat (with measured resource telemetry)
            if (($now - $lastHeartbeat).TotalSeconds -ge $config.heartbeat_interval_seconds) {
                foreach ($ch in $config.channels) {
                    $latestId = Get-ChannelLatestRecordId -Channel $ch
                    $lagMetrics[$ch] = [Math]::Max(0, [int64]($latestId - $checkpoints[$ch]))
                }
                $repStatus = if ($script:LastErrorText) { "degraded" } else { "healthy" }
                $hbRes = Send-CollectorHeartbeat -BackendUrl $config.backend_url -Token $token `
                    -CollectorId $config.collector_id -Checkpoints $checkpoints -LagMetrics $lagMetrics `
                    -ReportedStatus $repStatus -MaxRetries 2
                $lastHeartbeat = $now

                if ($hbRes.AuthError) {
                    Update-StatusFile -Config $config -State "auth_error" -Checkpoints $checkpoints -LagMetrics $lagMetrics
                    Start-Sleep -Seconds 60
                    continue
                }
            }

            $anyCycleFailure = $false
            $authFailure = $false

            # Poll each channel in bounded batches
            foreach ($channel in $config.channels) {
                $curCheckpoint = $checkpoints[$channel]
                $events = @(Poll-ChannelEvents -Channel $channel -CurrentCheckpoint $curCheckpoint -BatchSize $config.batch_size)

                if ($events.Count -eq 0) {
                    continue
                }

                Write-CollectorLog "Channel '$channel': retrieved $($events.Count) events (checkpoint: $curCheckpoint)" -Level "INFO"

                $rawEventEnvelopes = @()
                $maxRecordIdInBatch = $curCheckpoint

                foreach ($evt in $events) {
                    $recId = [int64]$evt.RecordId
                    $evtId = $evt.Id

                    # Detect log clear events: 1102 (Security) or 104 (System)
                    if (($channel -eq "Security" -and $evtId -eq 1102) -or ($channel -eq "System" -and $evtId -eq 104)) {
                        Write-CollectorLog "LOG CLEAR DETECTED in channel '$channel' (EventID $evtId)" -Level "WARN"
                        Send-CheckpointResetNotice -BackendUrl $config.backend_url -Token $token `
                            -CollectorId $config.collector_id -Channel $channel `
                            -PreviousCheckpoint $curCheckpoint -ObservedRecordId $recId `
                            -Reason "log_clear" -Details "Detected log clearing event ID $evtId"
                    }

                    # Detect EventRecordID regression
                    if ($curCheckpoint -gt 100 -and $recId -lt ($curCheckpoint - 100)) {
                        Write-CollectorLog "RECORD ID REGRESSION in channel '$channel': record $recId < checkpoint $curCheckpoint" -Level "WARN"
                        Send-CheckpointResetNotice -BackendUrl $config.backend_url -Token $token `
                            -CollectorId $config.collector_id -Channel $channel `
                            -PreviousCheckpoint $curCheckpoint -ObservedRecordId $recId `
                            -Reason "record_id_regression" -Details "Observed record ID is lower than checkpoint"
                    }

                    # Extract verbatim XML unmodified
                    $rawXml = $evt.ToXml()
                    $rawEventEnvelopes += @{
                        channel   = $channel
                        record_id = [int64]$recId
                        raw_xml   = $rawXml
                    }

                    if ($recId -gt $maxRecordIdInBatch) {
                        $maxRecordIdInBatch = $recId
                    }
                }

                $batchId = [Guid]::NewGuid().ToString()
                $batchPayloadObj = @{
                    batch_id     = $batchId
                    collector_id = $config.collector_id
                    host         = $env:COMPUTERNAME.ToLowerInvariant()
                    events       = $rawEventEnvelopes
                }
                $batchPayload = $batchPayloadObj | ConvertTo-Json -Depth 5

                $ingestUri = "$($config.backend_url.TrimEnd('/'))/api/v1/ingest/raw-xml"
                $postResult = Send-HttpRequestWithRetry -Uri $ingestUri -Method "POST" -Body $batchPayload -Token $token -MaxRetries 5

                if ($postResult.Success -and $postResult.Data.acknowledged -eq $true) {
                    if ($script:ServerOnline -eq $false) {
                        Write-CollectorLog "Backend connection recovered ($($config.backend_url))" -Level "INFO"
                    }
                    $script:ServerOnline = $true
                    $script:LastErrorText = $null
                    $script:EventsSentSession += $rawEventEnvelopes.Count
                    $script:LastSuccessfulTxUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
                    $offlineStreak = 0

                    Write-CollectorLog "Batch '$batchId' acknowledged: accepted=$($postResult.Data.accepted) dup=$($postResult.Data.duplicates) quar=$($postResult.Data.quarantined)" -Level "INFO"

                    # Advance checkpoint ONLY after confirmed durable acknowledgment
                    $checkpoints[$channel] = $maxRecordIdInBatch
                    Save-Checkpoints -Path $config.checkpoint_file -Checkpoints $checkpoints
                    $lagMetrics[$channel] = 0
                } else {
                    $anyCycleFailure = $true
                    $script:ServerOnline = $false
                    $script:LastErrorText = "Ingest failed (HTTP $($postResult.StatusCode)): $($postResult.Error)"
                    if ($postResult.AuthError) {
                        $authFailure = $true
                    }
                    Write-CollectorLog "Batch '$batchId' NOT acknowledged; checkpoint for '$channel' retained at $curCheckpoint" -Level "ERROR"
                    # Backpressure: pause scanning remaining channels if backend cannot receive
                    break
                }
            }

            if ($authFailure) {
                Update-StatusFile -Config $config -State "auth_error" -Checkpoints $checkpoints -LagMetrics $lagMetrics
                Start-Sleep -Seconds 60
                continue
            }

            if ($anyCycleFailure) {
                $offlineStreak = [Math]::Min($offlineStreak + 1, 5)
                $sleepSec = [Math]::Min(60, [int]([Math]::Pow(2, $offlineStreak) * [int]$config.poll_interval_seconds))
                Update-StatusFile -Config $config -State "offline_retrying" -Checkpoints $checkpoints -LagMetrics $lagMetrics
                Start-Sleep -Seconds $sleepSec
            } else {
                $offlineStreak = 0
                $curState = if ($script:ServerOnline -eq $false) { "offline_retrying" } else { "running" }
                Update-StatusFile -Config $config -State $curState -Checkpoints $checkpoints -LagMetrics $lagMetrics
                Start-Sleep -Seconds $config.poll_interval_seconds
            }
        }
    } finally {
        try { $mutex.ReleaseMutex() } catch {}
        $mutex.Dispose()
    }
}

try {
    Start-Collector
} catch {
    Write-CollectorLog "FATAL collector failure: $_" -Level "ERROR"
    exit 1
}
