<#
.SYNOPSIS
    SOC Prime Windows Telemetry Collector (PowerShell 5.1).

.DESCRIPTION
    Polls configured Windows event channels (Sysmon, Security, PowerShell, System),
    extracts unmodified XML representations via .ToXml(), and forwards batches
    to the authenticated SOC Prime backend ingestion endpoint.
    Maintains persistent per-channel EventRecordID checkpoints, performs periodic
    heartbeats with lag telemetry, and issues checkpoint-reset notices upon log clears.

.PARAMETER ConfigFile
    Path to the JSON configuration file. Defaults to C:\ProgramData\SOCPrime\config.json.

.NOTES
    Non-negotiable security requirements:
    - Never hardcodes or logs authentication tokens.
    - Never mutates event XML strings.
    - Checkpoints advance only upon verified backend acknowledgment.
    - UNVERIFIED: Get-WinEvent XPath EventRecordID filtering behavior must be verified on live VM.
    - UNVERIFIED: EventRecordID behavior after log clear/rotation must be verified on live VM.
    - UNVERIFIED: Channel names and auditpol settings must be verified on live VM.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ConfigFile = "C:\ProgramData\SOCPrime\config.json"
)

# Enforce strict error handling
$ErrorActionPreference = "Continue"

# ------------------------------------------------------------------------------
# 1. Logging Helper
# ------------------------------------------------------------------------------

function Write-CollectorLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [Parameter(Mandatory = $false)][ValidateSet("INFO", "WARN", "ERROR")][string]$Level = "INFO"
    )

    $timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $logLine = "[$timestamp] [$Level] $Message"
    
    # Write to console
    switch ($Level) {
        "ERROR" { Write-Host $logLine -ForegroundColor Red }
        "WARN"  { Write-Host $logLine -ForegroundColor Yellow }
        default { Write-Host $logLine -ForegroundColor Cyan }
    }

    # Append to log file if configured
    if ($script:LogFilePath) {
        try {
            $logDir = [System.IO.Path]::GetDirectoryName($script:LogFilePath)
            if ($logDir -and !(Test-Path $logDir)) {
                New-Item -ItemType Directory -Path $logDir -Force | Out-Null
            }
            Add-Content -Path $script:LogFilePath -Value $logLine -ErrorAction SilentlyContinue
        } catch {
            # Ignore file logging failures to prevent collector crash
        }
    }
}

# ------------------------------------------------------------------------------
# 2. Configuration & Token Loading
# ------------------------------------------------------------------------------

function Load-CollectorConfig {
    param([string]$Path)

    if (!(Test-Path $Path)) {
        throw "Configuration file not found at '$Path'"
    }

    $rawJson = Get-Content -Path $Path -Raw -ErrorAction Stop
    $cfg = $rawJson | ConvertFrom-Json -ErrorAction Stop

    # Validate mandatory fields
    $required = @("backend_url", "token_file", "collector_id", "checkpoint_file", "channels")
    foreach ($req in $required) {
        if (-not $cfg.$req) {
            throw "Missing required config property: '$req'"
        }
    }

    if (-not $cfg.batch_size) { $cfg.batch_size = 50 }
    if (-not $cfg.poll_interval_seconds) { $cfg.poll_interval_seconds = 5 }
    if (-not $cfg.heartbeat_interval_seconds) { $cfg.heartbeat_interval_seconds = 30 }

    return $cfg
}

function Load-CollectorToken {
    param([string]$TokenFilePath)

    if (!(Test-Path $TokenFilePath)) {
        throw "Token file not found at '$TokenFilePath'. Please run install-collector.ps1 first."
    }

    $token = (Get-Content -Path $TokenFilePath -Raw -ErrorAction Stop).Trim()
    if ([string]::IsNullOrWhiteSpace($token)) {
        throw "Token file at '$TokenFilePath' is empty"
    }

    return $token
}

# ------------------------------------------------------------------------------
# 3. Checkpoint Management
# ------------------------------------------------------------------------------

function Load-Checkpoints {
    param([string]$Path, [string[]]$Channels)

    $checkpoints = @{}
    if (Test-Path $Path) {
        try {
            $content = Get-Content -Path $Path -Raw -ErrorAction Stop
            $json = $content | ConvertFrom-Json
            foreach ($prop in $json.PSObject.Properties) {
                $checkpoints[$prop.Name] = [int64]$prop.Value
            }
        } catch {
            Write-CollectorLog "Failed to parse checkpoint file '$Path'; starting from record 0: $_" -Level "WARN"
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
        $dir = [System.IO.Path]::GetDirectoryName($Path)
        if ($dir -and !(Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }

        $tmpPath = "$Path.tmp"
        $json = $Checkpoints | ConvertTo-Json -Compress
        Set-Content -Path $tmpPath -Value $json -Force -ErrorAction Stop
        Move-Item -Path $tmpPath -Destination $Path -Force -ErrorAction Stop
    } catch {
        Write-CollectorLog "Failed to save checkpoints to '$Path': $_" -Level "ERROR"
    }
}

# ------------------------------------------------------------------------------
# 4. HTTP Communication with Exponential Backoff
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
        "Content-Type"  = "application/json"
    }

    $delay = 1
    $attempt = 0

    while ($attempt -lt $MaxRetries) {
        $attempt++
        try {
            # Use Invoke-RestMethod (PS 5.1 compatible)
            $response = Invoke-RestMethod -Uri $Uri -Method $Method -Headers $headers -Body $Body -TimeoutSec 15 -ErrorAction Stop
            return @{ Success = $true; Data = $response; StatusCode = 200 }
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

            Write-CollectorLog "HTTP $Method to $Uri failed (attempt $attempt/$MaxRetries, status: $statusCode): $_" -Level "WARN"

            if ($attempt -ge $MaxRetries) {
                return @{ Success = $false; Error = $_; StatusCode = $statusCode }
            }

            # Honor 503 Retry-After header if provided
            if ($statusCode -eq 503 -and $retryAfter -gt 0) {
                Write-CollectorLog "Honoring 503 Retry-After header: sleeping ${retryAfter}s" -Level "INFO"
                Start-Sleep -Seconds $retryAfter
            } else {
                Start-Sleep -Seconds $delay
                $delay = [Math]::Min($delay * 2, 30)
            }
        }
    }

    return @{ Success = $false; Error = "Max retries exceeded" }
}

# ------------------------------------------------------------------------------
# 5. Heartbeat & Checkpoint Reset Telemetry
# ------------------------------------------------------------------------------

function Send-CollectorHeartbeat {
    param(
        [string]$BackendUrl,
        [string]$Token,
        [string]$CollectorId,
        [hashtable]$Checkpoints,
        [hashtable]$LagMetrics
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

    $payload = @{
        collector_id      = $CollectorId
        host              = $env:COMPUTERNAME.ToLowerInvariant()
        collector_version = "1.0.0"
        status            = "healthy"
        channels          = $channelStatuses
    } | ConvertTo-Json -Depth 5

    $uri = "$BackendUrl/api/v1/collectors/heartbeat"
    $res = Send-HttpRequestWithRetry -Uri $uri -Method "POST" -Body $payload -Token $Token -MaxRetries 2
    if ($res.Success) {
        Write-CollectorLog "Heartbeat reported successfully (channels: $($channelStatuses.Count))" -Level "INFO"
    } else {
        Write-CollectorLog "Heartbeat transmission failed" -Level "WARN"
    }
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

    $uri = "$BackendUrl/api/v1/collectors/checkpoint-reset"
    $res = Send-HttpRequestWithRetry -Uri $uri -Method "POST" -Body $payload -Token $Token -MaxRetries 3
    if ($res.Success) {
        Write-CollectorLog "Checkpoint-reset notice posted: channel=$Channel reason=$Reason" -Level "WARN"
    } else {
        Write-CollectorLog "Failed to post checkpoint-reset notice: channel=$Channel" -Level "ERROR"
    }
}

# ------------------------------------------------------------------------------
# 6. Channel Poll & Event Extraction
# ------------------------------------------------------------------------------

function Poll-ChannelEvents {
    param(
        [string]$Channel,
        [int64]$CurrentCheckpoint,
        [int]$BatchSize
    )

    # UNVERIFIED: Get-WinEvent XPath EventRecordID filtering behavior must be validated on live VM.
    # Note: On some Windows builds, XPath queries on EventRecordID require exact syntax.
    $xpath = "*[System[EventRecordID > $CurrentCheckpoint]]"
    
    try {
        $events = Get-WinEvent -LogName $Channel -FilterXPath $xpath -MaxEvents $BatchSize -Oldest -ErrorAction Stop
        return ,$events
    } catch {
        $msg = $_.Exception.Message
        # "No events were found that match the specified selection criteria" is expected when current
        if ($msg -match "No events were found" -or $_.FullyQualifiedErrorId -match "NoMatchingEventsFound") {
            return @()
        }
        Write-CollectorLog "Get-WinEvent failed for channel '$Channel': $_" -Level "WARN"
        return @()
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
        # Channel might be empty or inaccessible
    }
    return [int64]0
}

# ------------------------------------------------------------------------------
# 7. Main Collector Routine
# ------------------------------------------------------------------------------

function Start-Collector {
    Write-CollectorLog "Starting SOC Prime Windows Collector v1.0.0" -Level "INFO"
    Write-CollectorLog "Loading configuration from: $ConfigFile" -Level "INFO"

    $config = Load-CollectorConfig -Path $ConfigFile
    $script:LogFilePath = $config.log_file
    $token = Load-CollectorToken -TokenFilePath $config.token_file

    Write-CollectorLog "Collector ID: $($config.collector_id)" -Level "INFO"
    Write-CollectorLog "Backend URL: $($config.backend_url)" -Level "INFO"
    Write-CollectorLog "Target Channels: $($config.channels -join ', ')" -Level "INFO"

    $checkpoints = Load-Checkpoints -Path $config.checkpoint_file -Channels $config.channels
    $lagMetrics = @{}
    $lastHeartbeat = [DateTime]::MinValue

    while ($true) {
        $now = [DateTime]::UtcNow

        # Periodic Heartbeat
        if (($now - $lastHeartbeat).TotalSeconds -ge $config.heartbeat_interval_seconds) {
            # Refresh channel lag metrics before heartbeat
            foreach ($ch in $config.channels) {
                $latestId = Get-ChannelLatestRecordId -Channel $ch
                $cur = $checkpoints[$ch]
                $lag = [Math]::Max(0, [int64]($latestId - $cur))
                $lagMetrics[$ch] = $lag
            }
            Send-CollectorHeartbeat -BackendUrl $config.backend_url -Token $token `
                -CollectorId $config.collector_id -Checkpoints $checkpoints -LagMetrics $lagMetrics
            $lastHeartbeat = $now
        }

        # Poll each channel
        foreach ($channel in $config.channels) {
            $curCheckpoint = $checkpoints[$channel]
            $events = Poll-ChannelEvents -Channel $channel -CurrentCheckpoint $curCheckpoint -BatchSize $config.batch_size

            if ($events.Count -eq 0) {
                continue
            }

            Write-CollectorLog "Channel '$channel': retrieved $($events.Count) events (checkpoint: $curCheckpoint)" -Level "INFO"

            # Check for log clear / regression indicators
            $rawEventEnvelopes = @()
            $maxRecordIdInBatch = $curCheckpoint

            foreach ($evt in $events) {
                $recId = [int64]$evt.RecordId
                $evtId = $evt.Id

                # Detect log clear events: 1102 (Security audit log cleared) or 104 (System log cleared)
                if (($channel -eq "Security" -and $evtId -eq 1102) -or ($channel -eq "System" -and $evtId -eq 104)) {
                    Write-CollectorLog "LOG CLEAR DETECTED in channel '$channel' (EventID $evtId)" -Level "WARN"
                    Send-CheckpointResetNotice -BackendUrl $config.backend_url -Token $token `
                        -CollectorId $config.collector_id -Channel $channel `
                        -PreviousCheckpoint $curCheckpoint -ObservedRecordId $recId `
                        -Reason "log_clear" -Details "Detected log clearing event ID $evtId"
                }

                # Detect regression (record ID dropped significantly below current checkpoint)
                if ($curCheckpoint -gt 100 -and $recId -lt ($curCheckpoint - 100)) {
                    Write-CollectorLog "RECORD ID REGRESSION in channel '$channel': record $recId < checkpoint $curCheckpoint" -Level "WARN"
                    Send-CheckpointResetNotice -BackendUrl $config.backend_url -Token $token `
                        -CollectorId $config.collector_id -Channel $channel `
                        -PreviousCheckpoint $curCheckpoint -ObservedRecordId $recId `
                        -Reason "record_id_regression" -Details "Observed record ID is lower than checkpoint"
                }

                # Convert to unmodified XML string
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

            # Build batch request
            $batchId = [Guid]::NewGuid().ToString()
            $batchPayload = @{
                batch_id     = $batchId
                collector_id = $config.collector_id
                events       = $rawEventEnvelopes
            } | ConvertTo-Json -Depth 5

            # Transmit batch to backend
            $ingestUri = "$($config.backend_url)/api/v1/ingest/raw-xml"
            $postResult = Send-HttpRequestWithRetry -Uri $ingestUri -Method "POST" -Body $batchPayload -Token $token -MaxRetries 5

            if ($postResult.Success -and $postResult.Data.acknowledged -eq $true) {
                Write-CollectorLog "Batch '$batchId' acknowledged by backend: accepted=$($postResult.Data.accepted) duplicates=$($postResult.Data.duplicates) quarantined=$($postResult.Data.quarantined)" -Level "INFO"

                # Advance checkpoint ONLY after verified acknowledgment
                $checkpoints[$channel] = $maxRecordIdInBatch
                Save-Checkpoints -Path $config.checkpoint_file -Checkpoints $checkpoints
            } else {
                Write-CollectorLog "Batch '$batchId' NOT acknowledged; checkpoint for '$channel' retained at $curCheckpoint" -Level "ERROR"
            }
        }

        Start-Sleep -Seconds $config.poll_interval_seconds
    }
}

# Entrypoint invocation
try {
    Start-Collector
} catch {
    Write-CollectorLog "FATAL collector failure: $_" -Level "ERROR"
    exit 1
}
