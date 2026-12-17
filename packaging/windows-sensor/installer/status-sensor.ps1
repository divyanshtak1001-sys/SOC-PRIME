<#
.SYNOPSIS
    Displays live status, connection test, checkpoints, measured resource usage,
    recent operational logs, and interactive controls without requesting UAC.
#>

[CmdletBinding()]
param([switch]$NoMenu)

. (Join-Path $PSScriptRoot "common.ps1")

function Show-SensorStatus {
    Clear-Host
    Write-Host "====================================================================" -ForegroundColor Cyan
    Write-Host "               SOC PRIME WINDOWS SENSOR - STATUS                    " -ForegroundColor Cyan
    Write-Host "====================================================================" -ForegroundColor Cyan

    if (!(Test-Path $script:InstallRoot)) {
        Write-Host "Status: NOT INSTALLED (C:\ProgramData\SOCPrime not found)." -ForegroundColor Yellow
        return
    }

    # Process check (works without admin rights)
    $procRunning = $false
    try {
        $procs = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -like "*windows_collector.ps1*" -and $_.CommandLine -notlike "*-VerifyChannelsOnly*" -and $_.CommandLine -notlike "*-TestHeartbeatOnce*" })
        if ($procs.Count -gt 0) {
            $procRunning = $true
        }
    } catch {}

    $statusData = $null
    if (Test-Path $script:StatusFile) {
        try { $statusData = Get-Content -Path $script:StatusFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
    }

    $pubData = $null
    if (Test-Path $script:PublicInfoFile) {
        try { $pubData = Get-Content -Path $script:PublicInfoFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
    }

    $backendUrl = [string](Get-SafeConfigProperty -Object $statusData -Name "backend_url" -Default (Get-SafeConfigProperty -Object $pubData -Name "backend_url" -Default ""))
    $tlsPin = [string](Get-SafeConfigProperty -Object $pubData -Name "tls_pinned_sha256" -Default "")

    Write-Host "Process Running     : $(if ($procRunning) { 'YES (background Session 0)' } else { 'NO' })" -ForegroundColor $(if ($procRunning) { 'Green' } else { 'Yellow' })
    $unavail = @(Get-SafeConfigProperty -Object $pubData -Name "unavailable_channels" -Default @())
    if ($unavail.Count -gt 0) {
        Write-Host "Unavailable Channels: $($unavail -join ', ') (NOT installed/collected)" -ForegroundColor Yellow
    }
    if ($statusData) {
        $colId = Get-SafeConfigProperty -Object $statusData -Name "collector_id" -Default "unknown"
        $colPid = Get-SafeConfigProperty -Object $statusData -Name "pid" -Default "-"
        $ident = Get-SafeConfigProperty -Object $statusData -Name "identity" -Default "unknown"
        $st = Get-SafeConfigProperty -Object $statusData -Name "state" -Default "unknown"
        $hbUtc = Get-SafeConfigProperty -Object $statusData -Name "last_heartbeat_utc" -Default "None yet"
        $txUtc = Get-SafeConfigProperty -Object $statusData -Name "last_successful_tx_utc" -Default $null
        $sentCnt = Get-SafeConfigProperty -Object $statusData -Name "events_sent_session" -Default 0
        $lastErr = Get-SafeConfigProperty -Object $statusData -Name "last_error" -Default $null
        $resUsage = Get-SafeConfigProperty -Object $statusData -Name "resource_usage" -Default $null

        Write-Host "Collector ID        : $colId (PID: $colPid)"
        Write-Host "Identity            : $ident"
        Write-Host "Collector State     : $st"
        Write-Host "Last Heartbeat UTC  : $hbUtc"
        Write-Host "Last Event TX UTC   : $(if ($txUtc) { $txUtc } else { 'None sent yet' })"
        Write-Host "Events Sent Session : $sentCnt"
        if ($lastErr) {
            Write-Host "Last Error          : $lastErr" -ForegroundColor Red
        }
        if ($resUsage) {
            Write-Host ""
            Write-Host "Measured Resource Usage:" -ForegroundColor Cyan
            Write-Host ("  CPU Time          : {0} s  | Priority: {1}" -f $resUsage.cpu_time_seconds, $resUsage.process_priority)
            Write-Host ("  Memory (WS/Priv)  : {0} MB / {1} MB" -f $resUsage.working_set_mb, $resUsage.private_memory_mb)
            Write-Host ("  Uptime            : {0} s" -f $resUsage.uptime_seconds)
        }
    } else {
        Write-Host "Status Snapshot     : Pending initial cycle ($($script:StatusFile))" -ForegroundColor Yellow
    }

    # Live readiness check to the configured loopback or trusted collector listener.
    if ($backendUrl) {
        $health = Test-SocPrimeReadiness -BackendUrl $backendUrl -PinnedSha256 $tlsPin
        Write-Host ""
        if ($health.Ready) {
            Write-Host "SOC Prime Collector Ready: CONNECTED ($backendUrl/api/v1/ready -> version $($health.Data.version), migration $($health.Data.migration_version))" -ForegroundColor Green
        } else {
            Write-Host "SOC Prime Collector Ready: UNREACHABLE ($backendUrl -> $($health.ErrorType): $($health.Error))" -ForegroundColor Red
        }
    }

    # Per-channel checkpoints
    if (Test-Path $script:CheckpointFile) {
        Write-Host ""
        Write-Host "Per-Channel Checkpoints (EventRecordID):" -ForegroundColor Cyan
        try {
            $cps = Get-Content -Path $script:CheckpointFile -Raw -Encoding UTF8 | ConvertFrom-Json
            $lagMetrics = Get-SafeConfigProperty -Object $statusData -Name "lag_metrics" -Default $null
            foreach ($prop in $cps.PSObject.Properties) {
                $lagText = ""
                if ($lagMetrics -and $lagMetrics.PSObject.Properties[$prop.Name]) {
                    $lagText = " (lag: $($lagMetrics.($prop.Name)))"
                }
                Write-Host ("  - {0,-42} RecordID = {1}{2}" -f $prop.Name, $prop.Value, $lagText) -ForegroundColor Gray
            }
        } catch {
            Write-Host "  Unable to parse checkpoints.json" -ForegroundColor Yellow
        }
    }

    # Recent log lines
    if (Test-Path $script:LogFile) {
        Write-Host ""
        Write-Host "Recent Operational Logs ($($script:LogFile)):" -ForegroundColor Cyan
        Get-Content -Path $script:LogFile -Tail 8 -ErrorAction SilentlyContinue | ForEach-Object {
            Write-Host "  $_" -ForegroundColor Gray
        }
    }
    Write-Host "====================================================================" -ForegroundColor Cyan
}

Show-SensorStatus
if ($NoMenu) { exit 0 }

while ($true) {
    Write-Host ""
    Write-Host "Actions: [R] Refresh  [1] Start  [2] Stop  [3] Full Log  [4] Repair (Admin)  [Q] Quit" -ForegroundColor White
    $choice = Read-Host "Select action"
    switch ($choice.Trim().ToUpperInvariant()) {
        "R" { Show-SensorStatus }
        "1" { & (Join-Path $PSScriptRoot "start-sensor.ps1"); Start-Sleep -Seconds 2; Show-SensorStatus }
        "2" { & (Join-Path $PSScriptRoot "stop-sensor.ps1"); Start-Sleep -Seconds 2; Show-SensorStatus }
        "3" {
            if (Test-Path $script:LogFile) {
                Get-Content -Path $script:LogFile -Tail 40
            } else {
                Write-Host "No log file present yet." -ForegroundColor Yellow
            }
        }
        "4" {
            $repairPath = Join-Path $PSScriptRoot "repair-sensor.ps1"
            if (Test-IsAdministrator) {
                & $repairPath
            } else {
                $p = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$repairPath`"" -Verb RunAs -Wait -PassThru
                Write-Host "Repair exited with code $($p.ExitCode)." -ForegroundColor Gray
            }
            Show-SensorStatus
        }
        "Q" { exit 0 }
        default { Write-Host "Unknown option." -ForegroundColor Yellow }
    }
}
