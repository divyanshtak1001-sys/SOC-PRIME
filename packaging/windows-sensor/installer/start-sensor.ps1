<#
.SYNOPSIS
    Starts the SOCPrimeCollector background Scheduled Task.
    Tries non-elevated execution first; only prompts UAC if Windows returns Access Denied.
#>

[CmdletBinding()]
param([switch]$ElevatedRetry)

. (Join-Path $PSScriptRoot "common.ps1")

try {
    $task = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction Stop
    if ($task.State -eq "Running") {
        Write-Host "SOC Prime Collector is already running in the background." -ForegroundColor Green
        exit 0
    }
    Start-ScheduledTask -TaskName $script:TaskName -ErrorAction Stop
    Start-Sleep -Seconds 2
    $after = Get-ScheduledTask -TaskName $script:TaskName
    Write-Host "SOC Prime Collector started (Task State: $($after.State))." -ForegroundColor Green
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
