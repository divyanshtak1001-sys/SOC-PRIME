<#
.SYNOPSIS
    SOC Prime Windows Telemetry Collector (PowerShell 5.1).

.DESCRIPTION
    Low-privilege, non-interactive Windows Event Log collector running as
    NT AUTHORITY\LOCAL SERVICE. Polls configured Windows event channels
    (Sysmon, Security, PowerShell, System), extracts unmodified raw XML via
    .ToXml(), and transmits bounded batches to the authenticated local SOC Prime
    backend over pinned HTTPS.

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
    UNVERIFIED until run on physical Windows 10/11:
    - EventRecordID XPath filtering verified on System; other channels and resets remain unverified
    - EventRecordID behavior after log clear or rotation
    - NT AUTHORITY\LOCAL SERVICE read access limited to configured event channels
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
        throw "Token file not found at '$TokenFilePath'. Please run INSTALL-AND-START.bat first."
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

$script:PinnedTlsSha256 = ""
$script:PinnedTlsHost = ""

function Initialize-CollectorTlsHelper {
    if ("SocPrimeCollectorTls" -as [type]) { return }
    $pragma = if ($PSVersionTable.PSVersion.Major -ge 6) { "#pragma warning disable SYSLIB0014`n" } else { "" }
    $cs = $pragma + @'
using System;
using System.Collections;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

public sealed class SocPrimeCollectorHttpResult {
    public bool Success;
    public int StatusCode;
    public string Body;
    public string RetryAfter;
    public string ErrorType;
    public string ErrorMessage;
}

public static class SocPrimeCollectorTls {
    public static string ExpectedHost = null;
    public static string ExpectedPin = null;

    public static string ComputeCertSha256(X509Certificate cert) {
        if (cert == null) return null;
        using (var sha = SHA256.Create()) {
            byte[] hash = sha.ComputeHash(cert.GetRawCertData());
            return BitConverter.ToString(hash).Replace("-", "").ToUpperInvariant();
        }
    }

    public static bool ValidatePinnedCert(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs) {
        if (cert == null || string.IsNullOrEmpty(ExpectedPin)) return false;
        var req = sender as HttpWebRequest;
        if (req != null && !string.IsNullOrEmpty(ExpectedHost)) {
            if (!string.Equals(req.Address.Host, ExpectedHost, StringComparison.OrdinalIgnoreCase)) return false;
        }
        return string.Equals(ComputeCertSha256(cert), ExpectedPin, StringComparison.OrdinalIgnoreCase);
    }

    public static void ConfigurePin(string host, string pin) {
        ExpectedHost = host;
        ExpectedPin = pin;
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(ValidatePinnedCert);
    }

    public static SocPrimeCollectorHttpResult SendPinnedRequest(string url, string method, string body, IDictionary headers, string expectedHost, string expectedPin, int timeoutMs) {
        var outRes = new SocPrimeCollectorHttpResult();
        outRes.Success = false;
        outRes.StatusCode = 0;
        outRes.ErrorType = "unknown";
        try {
            var uri = new Uri(url);
            if (!string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)) {
                outRes.ErrorType = "insecure_scheme";
                outRes.ErrorMessage = "Refusing plain HTTP scheme; HTTPS with certificate pinning is mandatory.";
                return outRes;
            }
            if (string.IsNullOrEmpty(expectedPin) || expectedPin.Length != 64) {
                outRes.ErrorType = "invalid_pin";
                outRes.ErrorMessage = "Configured tls_pinned_sha256 must be 64 hex characters.";
                return outRes;
            }
            ConfigurePin(expectedHost, expectedPin);
            var req = (HttpWebRequest)WebRequest.Create(uri);
            req.Method = method;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.ServerCertificateValidationCallback = delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs) {
                if (cert == null) return false;
                if (!string.IsNullOrEmpty(expectedHost) && !string.Equals(uri.Host, expectedHost, StringComparison.OrdinalIgnoreCase)) return false;
                return string.Equals(ComputeCertSha256(cert), expectedPin, StringComparison.OrdinalIgnoreCase);
            };
            if (headers != null) {
                foreach (DictionaryEntry de in headers) {
                    string k = Convert.ToString(de.Key);
                    string v = Convert.ToString(de.Value);
                    if (string.Equals(k, "Content-Type", StringComparison.OrdinalIgnoreCase)) {
                        req.ContentType = v;
                    } else {
                        req.Headers[k] = v;
                    }
                }
            }
            if (!string.IsNullOrEmpty(body)) {
                if (string.IsNullOrEmpty(req.ContentType)) req.ContentType = "application/json; charset=utf-8";
                byte[] bytes = Encoding.UTF8.GetBytes(body);
                req.ContentLength = bytes.Length;
                using (Stream reqStream = req.GetRequestStream()) {
                    reqStream.Write(bytes, 0, bytes.Length);
                }
            }
            using (var resp = (HttpWebResponse)req.GetResponse()) {
                outRes.StatusCode = (int)resp.StatusCode;
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                    outRes.Body = sr.ReadToEnd();
                }
                outRes.Success = (outRes.StatusCode >= 200 && outRes.StatusCode < 300);
                outRes.ErrorType = "none";
                outRes.ErrorMessage = "";
                return outRes;
            }
        } catch (WebException wex) {
            if (wex.Response != null) {
                var hresp = (HttpWebResponse)wex.Response;
                outRes.StatusCode = (int)hresp.StatusCode;
                outRes.RetryAfter = hresp.Headers["Retry-After"];
                using (var sr = new StreamReader(hresp.GetResponseStream(), Encoding.UTF8)) {
                    outRes.Body = sr.ReadToEnd();
                }
                outRes.ErrorType = "http_status";
                outRes.ErrorMessage = "HTTP " + outRes.StatusCode + ": " + wex.Message;
            } else if (wex.Status == WebExceptionStatus.Timeout) {
                outRes.ErrorType = "timeout";
                outRes.ErrorMessage = wex.Message;
            } else if (wex.Status == WebExceptionStatus.TrustFailure || wex.Status == WebExceptionStatus.SecureChannelFailure || (wex.InnerException is AuthenticationException) || wex.Message.IndexOf("SSL", StringComparison.OrdinalIgnoreCase) >= 0) {
                outRes.ErrorType = "tls_validation_failed";
                outRes.ErrorMessage = wex.Message + (wex.InnerException != null ? " | " + wex.InnerException.Message : "");
            } else {
                outRes.ErrorType = "connection_failed";
                outRes.ErrorMessage = wex.Message;
            }
            return outRes;
        } catch (Exception ex) {
            outRes.ErrorType = "tls_or_connection_failed";
            outRes.ErrorMessage = ex.Message;
            return outRes;
        }
    }
}
'@
    Add-Type -TypeDefinition $cs
}

function Configure-TlsSecurity {
    param(
        [string]$BackendUrl,
        [string]$PinnedSha256
    )

    if (-not $BackendUrl.ToLowerInvariant().StartsWith("https://")) {
        throw "Plain HTTP backend_url '$BackendUrl' is forbidden. HTTPS with TLS certificate pinning is mandatory."
    }

    $expectedPin = ($PinnedSha256 -replace '[:\s-]', '').ToUpperInvariant()
    if ($expectedPin -notmatch '^[0-9A-F]{64}$') {
        throw "Configured tls_pinned_sha256 must be a 64-character SHA-256 hex digest"
    }

    Initialize-CollectorTlsHelper
    $uriObj = [System.Uri]$BackendUrl
    $script:PinnedTlsHost = $uriObj.Host
    $script:PinnedTlsSha256 = $expectedPin
    [SocPrimeCollectorTls]::ConfigurePin($script:PinnedTlsHost, $script:PinnedTlsSha256)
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
                $value = $prop.Value
                while ($value -is [array]) {
                    if ($value.Count -ne 1) {
                        throw "Checkpoint '$($prop.Name)' must contain one record ID, got $($value.Count) values"
                    }
                    $value = $value[0]
                }
                $checkpoints[$prop.Name] = [int64]$value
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
            host                   = [System.Environment]::MachineName.ToLowerInvariant()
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

    Initialize-CollectorTlsHelper
    $delay = 1
    $attempt = 0

    while ($attempt -lt $MaxRetries) {
        $attempt++
        $res = [SocPrimeCollectorTls]::SendPinnedRequest($Uri, $Method, $Body, $headers, $script:PinnedTlsHost, $script:PinnedTlsSha256, 15000)

        if ($res.Success) {
            $parsed = $null
            if (-not [string]::IsNullOrWhiteSpace($res.Body)) {
                try { $parsed = $res.Body | ConvertFrom-Json } catch {}
            }
            return @{ Success = $true; Data = $parsed; StatusCode = [int]$res.StatusCode; AuthError = $false }
        }

        $statusCode = [int]$res.StatusCode
        $retryAfter = $null
        if ($res.RetryAfter) {
            [int]::TryParse($res.RetryAfter, [ref]$retryAfter) | Out-Null
        }
        $errMsg = $res.ErrorMessage

        # Fail fast on non-transient client/authentication/TLS pin errors
        if ($statusCode -in @(400, 401, 403, 422) -or $res.ErrorType -in @("insecure_scheme", "invalid_pin")) {
            $isAuth = ($statusCode -eq 401 -or $statusCode -eq 403)
            Write-CollectorLog "HTTP $Method to $Uri rejected (status: $statusCode, type: $($res.ErrorType)): $errMsg" -Level "ERROR"
            return @{ Success = $false; Error = $errMsg; StatusCode = $statusCode; AuthError = $isAuth }
        }

        Write-CollectorLog "HTTP $Method to $Uri failed (attempt $attempt/$MaxRetries, status: $statusCode, type: $($res.ErrorType)): $errMsg" -Level "WARN"

        if ($attempt -ge $MaxRetries) {
            return @{ Success = $false; Error = $errMsg; StatusCode = $statusCode; AuthError = $false }
        }

        if ($statusCode -eq 503 -and $retryAfter -gt 0) {
            $cappedRetry = [Math]::Min($retryAfter, 60)
            Write-CollectorLog "Honoring 503 Retry-After header: sleeping ${cappedRetry}s" -Level "INFO"
            Start-Sleep -Seconds $cappedRetry
        } else {
            $jitterMs = Get-Random -Minimum 0 -Maximum 1000
            Start-Sleep -Milliseconds (($delay * 1000) + $jitterMs)
            $delay = [Math]::Min($delay * 2, 30)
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
        host              = [System.Environment]::MachineName.ToLowerInvariant()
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
            Write-CollectorLog "Reconnected to SOC Prime backend ($BackendUrl)" -Level "INFO"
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
        host                = [System.Environment]::MachineName.ToLowerInvariant()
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

    # EventRecordID filtering is tested against System on the current Windows host.
    $xpath = "*[System[EventRecordID > $CurrentCheckpoint]]"

    try {
        # Return the array as-is; PowerShell unrolls a returned array into the pipeline and
        # the caller re-wraps it with @(...). Do NOT use the unary comma here, which would
        # produce Object[] containing Object[] and break $evt.RecordId.
        $events = @(Get-WinEvent -LogName $Channel -FilterXPath $xpath -MaxEvents $BatchSize -Oldest -ErrorAction Stop)
        return $events
    } catch {
        $msg = $_.Exception.Message
        if ($msg -match "No events were found" -or $_.FullyQualifiedErrorId -match "NoMatchingEventsFound") {
            return @()
        }
        Write-CollectorLog "Get-WinEvent failed for channel '$Channel': $msg" -Level "WARN"
        $script:LastErrorText = "Channel read error ($Channel): $msg"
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
                while ($curCheckpoint -is [array]) {
                    if ($curCheckpoint.Count -ne 1) {
                        throw "Checkpoint '$channel' must contain one record ID, got $($curCheckpoint.Count) values"
                    }
                    $curCheckpoint = $curCheckpoint[0]
                }
                $curCheckpoint = [int64]$curCheckpoint
                $checkpoints[$channel] = $curCheckpoint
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
                    host         = [System.Environment]::MachineName.ToLowerInvariant()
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
                $baseSleep = [Math]::Min(60, [int]([Math]::Pow(2, $offlineStreak) * [int]$config.poll_interval_seconds))
                $jitterSec = Get-Random -Minimum 0 -Maximum 4
                Update-StatusFile -Config $config -State "offline_retrying" -Checkpoints $checkpoints -LagMetrics $lagMetrics
                Start-Sleep -Seconds ([Math]::Min(65, $baseSleep + $jitterSec))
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
