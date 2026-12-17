<#
.SYNOPSIS
    Starts the SOCPrimeCollector background Scheduled Task safely.
    Validates installation, configuration, DPAPI token, TLS/server health,
    prevents duplicate instances, and verifies heartbeat startup.
#>

[CmdletBinding()]
param([switch]$ElevatedRetry)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

$collectorPath = Join-Path $script:CollectorDir "windows_collector.ps1"
if (!(Test-Path $collectorPath)) {
    Write-Host "ERROR: SOC Prime sensor is not installed ($collectorPath missing)." -ForegroundColor Red
    Write-Host "Run INSTALL-AND-START.bat as Administrator first." -ForegroundColor Yellow
    exit 1
}

if (!(Test-Path $script:ConfigFile)) {
    Write-Host "ERROR: Configuration file not found at $($script:ConfigFile)." -ForegroundColor Red
    Write-Host "Run INSTALL-AND-START.bat to configure the sensor." -ForegroundColor Yellow
    exit 1
}

try {
    $cfg = Get-Content -Path $script:ConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json
} catch {
    Write-Host "ERROR: Failed to parse $($script:ConfigFile): $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

$backendUrl = [string](Get-SafeConfigProperty -Object $cfg -Name "backend_url" -Default "")
$tlsPin = [string](Get-SafeConfigProperty -Object $cfg -Name "tls_pinned_sha256" -Default "")
$tokenPath = [string](Get-SafeConfigProperty -Object $cfg -Name "token_file" -Default $script:TokenFile)
$collectorId = [string](Get-SafeConfigProperty -Object $cfg -Name "collector_id" -Default "")
$channels = @(Get-SafeConfigProperty -Object $cfg -Name "channels" -Default @())

if ([string]::IsNullOrWhiteSpace($backendUrl) -or [string]::IsNullOrWhiteSpace($collectorId) -or $channels.Count -eq 0) {
    Write-Host "ERROR: Configuration missing required fields (backend_url, collector_id, channels)." -ForegroundColor Red
    exit 1
}

try { $backendUri = [System.Uri]$backendUrl } catch {
    Write-Host "ERROR: Invalid backend_url '$backendUrl'." -ForegroundColor Red
    exit 1
}
if ($backendUri.Host -in @("0.0.0.0", "::", "*")) {
    Write-Host "ERROR: Wildcard backend URLs are forbidden." -ForegroundColor Red
    exit 1
}

if (-not $backendUrl.ToLowerInvariant().StartsWith("https://")) {
    Write-Host "ERROR: Plain HTTP backend_url '$backendUrl' is forbidden. Re-run INSTALL-AND-START.bat with HTTPS + TLS pinning." -ForegroundColor Red
    exit 1
}

if (-not (Test-ValidTlsPin -Pin $tlsPin)) {
    Write-Host "ERROR: Missing or invalid 64-character tls_pinned_sha256 in config.json." -ForegroundColor Red
    exit 1
}

if (!(Test-Path $tokenPath)) {
    Write-Host "ERROR: Protected DPAPI token not found at '$tokenPath'." -ForegroundColor Red
    Write-Host "Re-run INSTALL-AND-START.bat to store the collector token." -ForegroundColor Yellow
    exit 1
}

Write-Host "Checking SOC Prime collector readiness at $backendUrl/api/v1/ready..." -ForegroundColor Cyan
$health = Test-SocPrimeReadiness -BackendUrl $backendUrl -PinnedSha256 $tlsPin
if (-not $health.Ready) {
    Write-Host "WARNING: SOC Prime readiness check failed ($($health.ErrorType): $($health.Error))." -ForegroundColor Yellow
    Write-Host "         Sensor will start and retry automatically with exponential backoff." -ForegroundColor Yellow
} else {
    Write-Host "  -> Collector ready (version=$($health.Data.version), wal_mode=$($health.Data.wal_mode), migration=$($health.Data.migration_version))" -ForegroundColor Green
}

# Prevent duplicate running collector processes
$existingProcs = @()
try {
    $existingProcs = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*windows_collector.ps1*" -and $_.CommandLine -notlike "*-VerifyChannelsOnly*" -and $_.CommandLine -notlike "*-TestHeartbeatOnce*" })
} catch {}

try {
    $task = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction Stop
    if ($task.State -eq "Running" -or $existingProcs.Count -gt 0) {
        Write-Host "SOC Prime Collector is already running in the background (no duplicate started)." -ForegroundColor Green
        exit 0
    }

    Start-ScheduledTask -TaskName $script:TaskName -ErrorAction Stop

    # Wait briefly for status.json to reflect live startup/heartbeat
    $deadline = (Get-Date).AddSeconds(10)
    $latestStatus = $null
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
        if (Test-Path $script:StatusFile) {
            try {
                $candidate = Get-Content -Path $script:StatusFile -Raw -Encoding UTF8 | ConvertFrom-Json
                $updated = [string](Get-SafeConfigProperty -Object $candidate -Name "updated_at_utc" -Default "")
                if ($updated) {
                    $latestStatus = $candidate
                    $st = [string](Get-SafeConfigProperty -Object $candidate -Name "state" -Default "")
                    $hb = [string](Get-SafeConfigProperty -Object $candidate -Name "last_heartbeat_utc" -Default "")
                    if ($st -eq "auth_error") {
                        Write-Host "ERROR: Collector authentication rejected (HTTP 401/403). Check token via INSTALL-AND-START.bat." -ForegroundColor Red
                        exit 2
                    }
                    if ($st -eq "running" -and -not [string]::IsNullOrWhiteSpace($hb)) {
                        break
                    }
                }
            } catch {}
        }
    }

    $after = Get-ScheduledTask -TaskName $script:TaskName
    if ($latestStatus) {
        $st = [string](Get-SafeConfigProperty -Object $latestStatus -Name "state" -Default "starting")
        $hb = [string](Get-SafeConfigProperty -Object $latestStatus -Name "last_heartbeat_utc" -Default "pending")
        Write-Host "SOC Prime Collector started (Task=$($after.State), State=$st, LastHeartbeat=$hb)." -ForegroundColor Green
    } else {
        Write-Host "SOC Prime Collector started (Task State: $($after.State)). Run MONITOR-STATUS.bat for live status." -ForegroundColor Green
    }
    exit 0
} catch {
    $msg = $_.Exception.Message
    if (-not $ElevatedRetry -and -not (Test-IsAdministrator) -and ($msg -match "Access is denied|denied|permission")) {
        Write-Host "Task Scheduler requires administrator approval to start '$($script:TaskName)'..." -ForegroundColor Yellow
        $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -ElevatedRetry"
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argStr -Verb RunAs -Wait -PassThru
        exit $p.ExitCode
    }
    Write-Host "ERROR starting SOC Prime Collector: $msg" -ForegroundColor Red
    exit 1
}
