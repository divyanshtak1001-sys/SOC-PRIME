<#
.SYNOPSIS
    Interactive configuration wizard for the SOC Prime Windows Sensor.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputConfigPath = "C:\ProgramData\SOCPrime\config\config.json",

    [Parameter(Mandatory = $false)]
    [string]$NonInteractiveJson = "",

    [Parameter(Mandatory = $false)]
    [string]$ExpectedFingerprint = ""
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

if (-not [string]::IsNullOrWhiteSpace($NonInteractiveJson)) {
    if (!(Test-Path $NonInteractiveJson)) {
        throw "Non-interactive config file not found: $NonInteractiveJson"
    }
    $niCfg = Get-Content -Path $NonInteractiveJson -Raw -Encoding UTF8 | ConvertFrom-Json
    $niUrl = [string](Get-SafeConfigProperty -Object $niCfg -Name "backend_url" -Default "")
    $niPin = Normalize-Sha256Pin -Pin ([string](Get-SafeConfigProperty -Object $niCfg -Name "tls_pinned_sha256" -Default ""))
    $niId = [string](Get-SafeConfigProperty -Object $niCfg -Name "collector_id" -Default "")

    if (-not $niUrl.ToLowerInvariant().StartsWith("https://")) {
        throw "Plain HTTP backend_url '$niUrl' is forbidden. HTTPS with certificate pinning is required."
    }
    if (-not (Test-ValidTlsPin -Pin $niPin)) {
        throw "Non-interactive config must provide a valid 64-hex tls_pinned_sha256."
    }
    if (-not (Test-ValidCollectorId -CollectorId $niId)) {
        throw "Invalid collector_id '$niId' in non-interactive config."
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedFingerprint)) {
        $normExp = Normalize-Sha256Pin -Pin $ExpectedFingerprint
        if ($niPin -ne $normExp) {
            throw "Certificate pin mismatch in non-interactive config ($niPin != $normExp)."
        }
    }
    Copy-Item -Path $NonInteractiveJson -Destination $OutputConfigPath -Force
    exit 0
}

Write-Host ""
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "         SOC PRIME WINDOWS SENSOR - CONFIGURATION WIZARD            " -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "Backend and dashboard = local Windows services | Sensor = least-privilege task" -ForegroundColor Gray
Write-Host ""
Write-Host "The native installation uses the local loopback backend by default." -ForegroundColor Gray
Write-Host ""

# 1. Server IP / Hostname
$serverHost = ""
while ([string]::IsNullOrWhiteSpace($serverHost)) {
    $inputHost = Read-Host "SOC Prime backend host/IP [default: 127.0.0.1]"
    if ([string]::IsNullOrWhiteSpace($inputHost)) {
        $inputHost = "127.0.0.1"
    }
    $trimmed = $inputHost.Trim()
    if ($trimmed -in @("0.0.0.0", "::", "*")) {
        Write-Host "ERROR: Wildcard bind address '$trimmed' is not a valid backend target." -ForegroundColor Red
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

# 3. Mandatory HTTPS & TLS 1.2 SslStream Certificate Discovery + Explicit Pin Verification
$backendUrl = "https://${serverHost}:${serverPort}"
Write-Host ""
Write-Host "Probing TLS 1.2 server certificate on ${serverHost}:${serverPort}..." -ForegroundColor Cyan
$certProbe = Get-ServerCertSha256 -HostName $serverHost -Port $serverPort -TimeoutMs 6000

if (-not $certProbe.Success) {
    Write-Host ""
    Write-Host "ERROR: TLS certificate discovery failed on ${serverHost}:${serverPort}." -ForegroundColor Red
    Write-Host "  Failure Type : $($certProbe.ErrorType)" -ForegroundColor Yellow
    Write-Host "  Detail       : $($certProbe.Error)" -ForegroundColor Yellow
    Write-Host "  Plain HTTP fallback is DISABLED to protect your bearer token and telemetry." -ForegroundColor Red
    Write-Host "  Existing configuration (if any) was NOT modified." -ForegroundColor Gray
    Write-Host ""
    Write-Host "Recovery steps:" -ForegroundColor Cyan
    Write-Host "  1. Confirm the SOC Prime collector listener is running on port $serverPort with TLS." -ForegroundColor Gray
    Write-Host "  2. Check that the backend host/port and local certificate are correct." -ForegroundColor Gray
    Write-Host "  3. In Windows: Test-NetConnection $serverHost -Port $serverPort" -ForegroundColor Gray
    exit 1
}

$detectedPin = $certProbe.Sha256
Write-Host "  TLS Protocol   : $($certProbe.TlsProtocol)" -ForegroundColor Green
Write-Host "  Cert Subject   : $($certProbe.Subject)" -ForegroundColor Gray
Write-Host "  Server SHA-256 : $detectedPin" -ForegroundColor Yellow

if (-not [string]::IsNullOrWhiteSpace($ExpectedFingerprint)) {
    $normExpected = Normalize-Sha256Pin -Pin $ExpectedFingerprint
    if ($detectedPin -ne $normExpected) {
        Write-Host ""
        Write-Host "ERROR: Server certificate SHA-256 MISMATCH!" -ForegroundColor Red
        Write-Host "  Expected : $normExpected" -ForegroundColor Yellow
        Write-Host "  Received : $detectedPin" -ForegroundColor Yellow
        Write-Host "Existing configuration was NOT modified. Aborting." -ForegroundColor Red
        exit 1
    }
}

Write-Host "  Compare this fingerprint with the backend certificate owner before accepting it." -ForegroundColor Yellow
$pinConfirm = Read-Host "Enter 'Y' to explicitly accept this fingerprint, or paste expected 64-hex SHA-256 (or 'N' to abort)"
$trimmedPinInput = if ($null -eq $pinConfirm) { "" } else { $pinConfirm.Trim() }

$tlsPin = ""
if ($trimmedPinInput -match '^(?i)(y|yes|accept)$') {
    $tlsPin = $detectedPin
} elseif (Test-ValidTlsPin -Pin $trimmedPinInput) {
    $enteredPin = Normalize-Sha256Pin -Pin $trimmedPinInput
    if ($enteredPin -ne $detectedPin) {
        Write-Host ""
        Write-Host "ERROR: Fingerprint mismatch! Entered pin does not match server certificate." -ForegroundColor Red
        Write-Host "  Entered  : $enteredPin" -ForegroundColor Yellow
        Write-Host "  Observed : $detectedPin" -ForegroundColor Yellow
        Write-Host "Existing configuration was NOT modified. Aborting." -ForegroundColor Red
        exit 1
    }
    $tlsPin = $enteredPin
} else {
    Write-Host "ERROR: Certificate fingerprint was not explicitly accepted. Existing configuration preserved. Aborting." -ForegroundColor Red
    exit 1
}

Write-Host "  -> Pinned SHA-256: $tlsPin" -ForegroundColor Green
Write-Host "Verifying collector readiness endpoint (${backendUrl}/api/v1/ready)..." -ForegroundColor Gray
$readyCheck = Test-SocPrimeReadiness -BackendUrl $backendUrl -PinnedSha256 $tlsPin
if (-not $readyCheck.Ready) {
    Write-Host ""
    Write-Host "ERROR: Collector readiness check failed at ${backendUrl}/api/v1/ready." -ForegroundColor Red
    Write-Host "  Error Type : $($readyCheck.ErrorType)" -ForegroundColor Yellow
    Write-Host "  Detail     : $($readyCheck.Error)" -ForegroundColor Yellow
    Write-Host "Existing configuration was NOT modified. Aborting." -ForegroundColor Red
    exit 1
}
Write-Host "  -> Collector readiness OK (version=$($readyCheck.Data.version), wal_mode=$($readyCheck.Data.wal_mode))" -ForegroundColor Green

# 4. Collector ID (validated to reject accidental 'Y'/'N' answers)
$rawMachineName = if (-not [string]::IsNullOrWhiteSpace($env:COMPUTERNAME)) { $env:COMPUTERNAME } else { [System.Environment]::MachineName }
$defaultColId = "$($rawMachineName.ToLowerInvariant())-sensor"
if (-not (Test-ValidCollectorId -CollectorId $defaultColId)) {
    $defaultColId = "windows-host-sensor"
}
$collectorId = ""
while ([string]::IsNullOrWhiteSpace($collectorId)) {
    $colIdInput = Read-Host "Collector identifier [default: $defaultColId]"
    $candidateId = if ([string]::IsNullOrWhiteSpace($colIdInput)) { $defaultColId } else { $colIdInput.Trim() }
    if (-not (Test-ValidCollectorId -CollectorId $candidateId)) {
        Write-Host "ERROR: '$candidateId' is not a valid collector identifier. Use 3-64 alphanumeric/._- chars (e.g. $defaultColId)." -ForegroundColor Red
        continue
    }
    $collectorId = $candidateId
}

# 5. Channels selection
$defaultChannels = @(
    "Microsoft-Windows-Sysmon/Operational",
    "Security",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-DNS-Client/Operational",
    "System",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-Windows Defender/Operational"
)
Write-Host ""
Write-Host "Default Windows Event Channels:" -ForegroundColor White
for ($i = 0; $i -lt $defaultChannels.Count; $i++) {
    Write-Host "  [$($i+1)] $($defaultChannels[$i])" -ForegroundColor Gray
}
$chChoice = Read-Host "Collect all $($defaultChannels.Count) channels (missing optional channels are skipped)? [Y/n, default: Y]"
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
Write-Host "  [1] From NOW onward (recommended - avoids flooding old install logs)" -ForegroundColor Gray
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
