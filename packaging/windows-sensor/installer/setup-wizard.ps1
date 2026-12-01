<#
.SYNOPSIS
    Interactive configuration wizard for the SOC Prime Windows Sensor.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputConfigPath = "C:\ProgramData\SOCPrime\config\config.json",

    [Parameter(Mandatory = $false)]
    [string]$NonInteractiveJson = ""
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

if (-not [string]::IsNullOrWhiteSpace($NonInteractiveJson) -and (Test-Path $NonInteractiveJson)) {
    Copy-Item -Path $NonInteractiveJson -Destination $OutputConfigPath -Force
    exit 0
}

Write-Host ""
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "         SOC PRIME WINDOWS SENSOR — CONFIGURATION WIZARD            " -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "Linux Server = Central Backend | Windows = Lightweight Sensor Only" -ForegroundColor Gray
Write-Host ""
Write-Host "NOTE: Check your Kali Linux host-only adapter IP (e.g. 'ip addr show vboxnet0')." -ForegroundColor Yellow
Write-Host "      Example default in lab docs is 192.168.56.1 (verify yours first)." -ForegroundColor Yellow
Write-Host ""

# 1. Server IP / Hostname
$serverHost = ""
while ([string]::IsNullOrWhiteSpace($serverHost)) {
    $inputHost = Read-Host "SOC Prime Linux server host/IP [default: 192.168.56.1]"
    if ([string]::IsNullOrWhiteSpace($inputHost)) {
        $inputHost = "192.168.56.1"
    }
    $trimmed = $inputHost.Trim()
    if ($trimmed -in @("0.0.0.0", "::", "*")) {
        Write-Host "ERROR: Wildcard addresses are not valid target hosts." -ForegroundColor Red
        continue
    }
    $serverHost = $trimmed
}

# 2. Collector Port
$serverPort = 8001
while ($true) {
    $portInput = Read-Host "Collector listener port [default: 8001]"
    if ([string]::IsNullOrWhiteSpace($portInput)) {
        $serverPort = 8001
        break
    }
    $parsedPort = 0
    if ([int]::TryParse($portInput.Trim(), [ref]$parsedPort) -and $parsedPort -ge 1 -and $parsedPort -le 65535) {
        $serverPort = $parsedPort
        break
    }
    Write-Host "Invalid port. Enter a number between 1 and 65535." -ForegroundColor Red
}

# 3. Protocol (HTTPS vs HTTP) & TLS Pinning
$useHttpsInput = Read-Host "Use HTTPS with certificate pinning? (recommended if TLS enabled on Kali) [Y/n, default: Y]"
$useHttps = [string]::IsNullOrWhiteSpace($useHttpsInput) -or ($useHttpsInput.Trim() -match '^(?i)y(es)?$')
$scheme = if ($useHttps) { "https" } else { "http" }
$backendUrl = "${scheme}://${serverHost}:${serverPort}"

$tlsPin = ""
if ($useHttps) {
    Write-Host "Inspecting server TLS certificate on ${serverHost}:${serverPort}..." -ForegroundColor Gray
    $detectedPin = Get-ServerCertSha256 -HostName $serverHost -Port $serverPort
    if ($detectedPin) {
        Write-Host "  Detected Server Certificate SHA-256: $detectedPin" -ForegroundColor Yellow
        Write-Host "  Verify this SHA-256 matches your Kali .certs/collector.crt fingerprint!" -ForegroundColor Yellow
        $pinConfirm = Read-Host "Pin this exact SHA-256 fingerprint? [Y/n, or paste expected SHA-256]"
        if ([string]::IsNullOrWhiteSpace($pinConfirm) -or ($pinConfirm.Trim() -match '^(?i)y(es)?$')) {
            $tlsPin = $detectedPin
        } elseif ($pinConfirm.Trim() -notmatch '^(?i)n(o)?$') {
            $tlsPin = ($pinConfirm -replace '[:\s-]', '').ToUpperInvariant()
        }
    } else {
        Write-Host "  Could not read HTTPS certificate on ${serverHost}:${serverPort}." -ForegroundColor Yellow
        $fallbackHttp = Read-Host "Switch to plain HTTP over host-only network instead? [Y/n, default: Y]"
        if ([string]::IsNullOrWhiteSpace($fallbackHttp) -or ($fallbackHttp.Trim() -match '^(?i)y(es)?$')) {
            $scheme = "http"
            $backendUrl = "http://${serverHost}:${serverPort}"
            Write-Host "  Using HTTP over isolated VirtualBox host-only network." -ForegroundColor Yellow
        } else {
            $manualPin = Read-Host "Enter expected TLS SHA-256 fingerprint (64 hex chars, or leave blank for OS CA)"
            $tlsPin = ($manualPin -replace '[:\s-]', '').ToUpperInvariant()
        }
    }
} else {
    Write-Host "NOTE: Using HTTP — ensure traffic stays strictly inside VirtualBox host-only network." -ForegroundColor Yellow
}

# 4. Collector ID
$defaultColId = "$($env:COMPUTERNAME.ToLowerInvariant())-sensor"
$colIdInput = Read-Host "Collector identifier [default: $defaultColId]"
$collectorId = if ([string]::IsNullOrWhiteSpace($colIdInput)) { $defaultColId } else { $colIdInput.Trim() }

# 5. Channels selection
$defaultChannels = @(
    "Microsoft-Windows-Sysmon/Operational",
    "Security",
    "Microsoft-Windows-PowerShell/Operational",
    "System"
)
Write-Host ""
Write-Host "Default Windows Event Channels:" -ForegroundColor White
for ($i = 0; $i -lt $defaultChannels.Count; $i++) {
    Write-Host "  [$($i+1)] $($defaultChannels[$i])" -ForegroundColor Gray
}
$chChoice = Read-Host "Collect all 4 channels? [Y/n, default: Y]"
$selectedChannels = @()
if ([string]::IsNullOrWhiteSpace($chChoice) -or ($chChoice.Trim() -match '^(?i)y(es)?$')) {
    $selectedChannels = $defaultChannels
} else {
    foreach ($ch in $defaultChannels) {
        $ans = Read-Host "  Enable '$ch'? [Y/n, default: Y]"
        if ([string]::IsNullOrWhiteSpace($ans) -or ($ans.Trim() -match '^(?i)y(es)?$')) {
            $selectedChannels += $ch
        }
    }
}
if ($selectedChannels.Count -eq 0) {
    throw "At least one event channel must be enabled."
}

# 6. Polling interval & batch size
$pollSec = 5
$pollInput = Read-Host "Polling interval in seconds (2-300) [default: 5]"
if (-not [string]::IsNullOrWhiteSpace($pollInput)) {
    $p = 5
    if ([int]::TryParse($pollInput.Trim(), [ref]$p) -and $p -ge 2 -and $p -le 300) { $pollSec = $p }
}

$batchSize = 50
$batchInput = Read-Host "Batch size per poll (1-500) [default: 50]"
if (-not [string]::IsNullOrWhiteSpace($batchInput)) {
    $b = 50
    if ([int]::TryParse($batchInput.Trim(), [ref]$b) -and $b -ge 1 -and $b -le 500) { $batchSize = $b }
}

# 7. Auto-start preference
$autoStartInput = Read-Host "Start collector automatically when Windows boots? [Y/n, default: Y]"
$autoStart = [string]::IsNullOrWhiteSpace($autoStartInput) -or ($autoStartInput.Trim() -match '^(?i)y(es)?$')

# 8. Initial checkpoint position
Write-Host ""
Write-Host "Initial Event Checkpoint Position:" -ForegroundColor White
Write-Host "  [1] From NOW onward (recommended — avoids flooding old install logs)" -ForegroundColor Gray
Write-Host "  [2] From beginning (backfill all currently retained events)" -ForegroundColor Gray
$cpChoice = Read-Host "Choose [1/2, default: 1]"
$startFromTail = ($cpChoice.Trim() -ne "2")

$wizardResult = [PSCustomObject]@{
    backend_url                = $backendUrl
    tls_pinned_sha256          = $tlsPin
    token_file                 = $script:TokenFile
    collector_id               = $collectorId
    batch_size                 = $batchSize
    poll_interval_seconds      = $pollSec
    heartbeat_interval_seconds = 30
    checkpoint_file            = $script:CheckpointFile
    log_file                   = $script:LogFile
    status_file                = $script:StatusFile
    max_log_bytes              = 5242880
    channels                   = $selectedChannels
    auto_start                 = $autoStart
    start_from_tail            = $startFromTail
}

Write-AtomicUtf8Json -Path $OutputConfigPath -Object $wizardResult
Write-Host ""
Write-Host "Configuration saved to $OutputConfigPath" -ForegroundColor Green
