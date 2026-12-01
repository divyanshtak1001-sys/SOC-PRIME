<#
.SYNOPSIS
    Stops the SOCPrimeCollector background Scheduled Task cleanly without deleting
    collected evidence, checkpoints, or operational logs.
#>

[CmdletBinding()]
param([switch]$ElevatedRetry)

. (Join-Path $PSScriptRoot "common.ps1")

try {
    $task = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction Stop
    if ($task.State -ne "Running") {
        Write-Host "SOC Prime Collector is already stopped (State: $($task.State))." -ForegroundColor Yellow
        Write-Host "Checkpoints preserved at $($script:CheckpointFile)" -ForegroundColor Gray
        exit 0
    }
    Stop-ScheduledTask -TaskName $script:TaskName -ErrorAction Stop
    Start-Sleep -Seconds 2
    $after = Get-ScheduledTask -TaskName $script:TaskName
    Write-Host "SOC Prime Collector stopped cleanly (Task State: $($after.State))." -ForegroundColor Green
    Write-Host "Checkpoints preserved at $($script:CheckpointFile)" -ForegroundColor Gray
    exit 0
} catch {
    $msg = $_.Exception.Message
    if (-not $ElevatedRetry -and -not (Test-IsAdministrator) -and ($msg -match "Access is denied|denied|permission")) {
        Write-Host "Task Scheduler requires administrator approval to stop '$($script:TaskName)'..." -ForegroundColor Yellow
        $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -ElevatedRetry"
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argStr -Verb RunAs -Wait -PassThru
        exit $p.ExitCode
    }
    Write-Host "ERROR stopping SOC Prime Collector: $msg" -ForegroundColor Red
    exit 1
}
