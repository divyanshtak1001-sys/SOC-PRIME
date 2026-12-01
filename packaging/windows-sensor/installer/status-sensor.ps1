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
    Write-Host "               SOC PRIME WINDOWS SENSOR — STATUS                    " -ForegroundColor Cyan
    Write-Host "====================================================================" -ForegroundColor Cyan

    if (!(Test-Path $script:InstallRoot)) {
        Write-Host "Status: NOT INSTALLED (C:\ProgramData\SOCPrime not found)." -ForegroundColor Yellow
        return
    }

    # Process check (works without admin rights)
    $procRunning = $false
    try {
        $procs = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -like "*windows_collector.ps1*" -and $_.CommandLine -notlike "*-VerifyChannelsOnly*" })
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

    $backendUrl = if ($statusData -and $statusData.backend_url) { $statusData.backend_url } elseif ($pubData) { $pubData.backend_url } else { $null }
    $tlsPin = if ($pubData -and $pubData.tls_pinned_sha256) { $pubData.tls_pinned_sha256 } else { "" }

    Write-Host "Process Running     : $(if ($procRunning) { 'YES (background Session 0)' } else { 'NO' })" -ForegroundColor $(if ($procRunning) { 'Green' } else { 'Yellow' })
    if ($pubData -and $pubData.unavailable_channels -and @($pubData.unavailable_channels).Count -gt 0) {
        Write-Host "Unavailable Channels: $($pubData.unavailable_channels -join ', ') (NOT installed/collected)" -ForegroundColor Yellow
    }
    if ($statusData) {
        Write-Host "Collector ID        : $($statusData.collector_id) (PID: $($statusData.pid))"
        Write-Host "Identity            : $($statusData.identity)"
        Write-Host "Collector State     : $($statusData.state)"
        Write-Host "Last Heartbeat UTC  : $($statusData.last_heartbeat_utc)"
        Write-Host "Last Event TX UTC   : $(if ($statusData.last_successful_tx_utc) { $statusData.last_successful_tx_utc } else { 'None sent yet' })"
        Write-Host "Events Sent Session : $($statusData.events_sent_session)"
        if ($statusData.last_error) {
            Write-Host "Last Error          : $($statusData.last_error)" -ForegroundColor Red
        }
        if ($statusData.resource_usage) {
            Write-Host ""
            Write-Host "Measured Resource Usage:" -ForegroundColor Cyan
            Write-Host ("  CPU Time          : {0} s  | Priority: {1}" -f $statusData.resource_usage.cpu_time_seconds, $statusData.resource_usage.process_priority)
            Write-Host ("  Memory (WS/Priv)  : {0} MB / {1} MB" -f $statusData.resource_usage.working_set_mb, $statusData.resource_usage.private_memory_mb)
            Write-Host ("  Uptime            : {0} s" -f $statusData.resource_usage.uptime_seconds)
        }
    } else {
        Write-Host "Status Snapshot     : Pending initial cycle ($($script:StatusFile))" -ForegroundColor Yellow
    }

    # Live Health Check to Kali Linux server
    if ($backendUrl) {
        $health = Test-SocPrimeHealth -BackendUrl $backendUrl -PinnedSha256 $tlsPin
        Write-Host ""
        if ($health.Reachable) {
            Write-Host "Linux Server Health : CONNECTED ($backendUrl -> version $($health.Data.version))" -ForegroundColor Green
        } else {
            Write-Host "Linux Server Health : UNREACHABLE ($backendUrl -> $($health.Error))" -ForegroundColor Red
        }
    }

    # Per-channel checkpoints
    if (Test-Path $script:CheckpointFile) {
        Write-Host ""
        Write-Host "Per-Channel Checkpoints (EventRecordID):" -ForegroundColor Cyan
        try {
            $cps = Get-Content -Path $script:CheckpointFile -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($prop in $cps.PSObject.Properties) {
                $lagText = ""
                if ($statusData -and $statusData.lag_metrics -and $statusData.lag_metrics.PSObject.Properties[$prop.Name]) {
                    $lagText = " (lag: $($statusData.lag_metrics.($prop.Name)))"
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
