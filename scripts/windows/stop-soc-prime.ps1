[CmdletBinding()]
param([switch]$SkipSensor)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$statePath = Join-Path $root ".soc-prime\processes.json"

if (-not $SkipSensor) {
    $task = Get-ScheduledTask -TaskName "SOCPrimeCollector" -ErrorAction SilentlyContinue
    if ($task -and $task.State -eq "Running") {
        try { Stop-ScheduledTask -TaskName "SOCPrimeCollector" -ErrorAction Stop }
        catch {
            Write-Error "Could not stop the native collector task: $($_.Exception.Message)"
            exit 1
        }
    }
}

$stackTask = Get-ScheduledTask -TaskName "SOCPrimeLocalStack" -ErrorAction SilentlyContinue
if ($stackTask) {
    if ($stackTask.State -eq "Running") {
        Stop-ScheduledTask -TaskName "SOCPrimeLocalStack" -ErrorAction SilentlyContinue
    }
    Unregister-ScheduledTask -TaskName "SOCPrimeLocalStack" -Confirm:$false -ErrorAction SilentlyContinue
}

if (Test-Path $statePath) {
    $state = Get-Content -Path $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($entry in @($state.processes)) {
        $processId = [int]$entry.pid
        $process = Get-CimInstance Win32_Process -Filter "ProcessId = $processId" -ErrorAction SilentlyContinue
        if (-not $process) { continue }
        $command = [string]$process.CommandLine
        if ($command -notmatch [regex]::Escape($root) -and
            $command -notmatch [regex]::Escape((Join-Path $root ".venv"))) {
            Write-Warning "Leaving PID $processId alone because it no longer matches this SOC Prime project."
            continue
        }
        Stop-Process -Id $processId -ErrorAction Stop
    }
    Remove-Item -Path $statePath -Force
}

if ($SkipSensor) {
    Write-Host "SOC Prime dashboard and backend stopped."
} else {
    Write-Host "SOC Prime dashboard and backend stopped. Sensor installation remains in place."
}
