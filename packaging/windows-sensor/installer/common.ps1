<#
.SYNOPSIS
    Shared helper functions for SOC Prime Windows Sensor installation and control.
#>

Set-StrictMode -Version Latest

$script:InstallRoot    = "C:\ProgramData\SOCPrime"
$script:CollectorDir   = "C:\ProgramData\SOCPrime\collector"
$script:ConfigDir      = "C:\ProgramData\SOCPrime\config"
$script:StateDir       = "C:\ProgramData\SOCPrime\state"
$script:LogsDir        = "C:\ProgramData\SOCPrime\logs"
$script:ConfigFile     = "C:\ProgramData\SOCPrime\config\config.json"
$script:PublicInfoFile = "C:\ProgramData\SOCPrime\state\public_info.json"
$script:TokenFile      = "C:\ProgramData\SOCPrime\config\collector.token.dpapi"
$script:CheckpointFile = "C:\ProgramData\SOCPrime\state\checkpoints.json"
$script:StatusFile     = "C:\ProgramData\SOCPrime\logs\status.json"
$script:LogFile        = "C:\ProgramData\SOCPrime\logs\collector.log"
$script:PermCheckFile  = "C:\ProgramData\SOCPrime\logs\perm_check.json"
$script:SddlBackupFile = "C:\ProgramData\SOCPrime\config\original_channel_sddls.json"
$script:TaskName       = "SOCPrimeCollector"
$script:ProbeTaskName  = "SOCPrimeSensorBootstrap"
$script:ServiceUser    = "NT AUTHORITY\LOCALSERVICE"
$script:ServiceSid     = "S-1-5-19"

function Test-IsAdministrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-AtomicUtf8Json {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)]$Object
    )
    $dir = [System.IO.Path]::GetDirectoryName($Path)
    if ($dir -and !(Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $tmp = "$Path.tmp"
    $json = $Object | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($tmp, $json, [System.Text.Encoding]::UTF8)
    Move-Item -Path $tmp -Destination $Path -Force
}

function Initialize-SocPrimeTlsHelper {
    if ("SocPrimeTlsHelper" -as [type]) { return }

    $pragma = if ($PSVersionTable.PSVersion.Major -ge 6) { "#pragma warning disable SYSLIB0014`n" } else { "" }
    $cs = $pragma + @'
using System;
using System.Collections;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

public sealed class SocPrimeCertProbeResult {
    public bool Success;
    public string Sha256;
    public string Subject;
    public string Issuer;
    public string NotAfterUtc;
    public string TlsProtocol;
    public string ErrorType;
    public string ErrorMessage;
}

public sealed class SocPrimeHttpResult {
    public bool Success;
    public int StatusCode;
    public string Body;
    public string RetryAfter;
    public string ErrorType;
    public string ErrorMessage;
}

public static class SocPrimeTlsHelper {
    public static string ExpectedHost = null;
    public static string ExpectedPin = null;

    public static string ComputeCertSha256(X509Certificate cert) {
        if (cert == null) return null;
        using (var sha = SHA256.Create()) {
            byte[] hash = sha.ComputeHash(cert.GetRawCertData());
            return BitConverter.ToString(hash).Replace("-", "").ToUpperInvariant();
        }
    }

    public static SocPrimeCertProbeResult ProbeServerCert(string host, int port, int timeoutMs) {
        var res = new SocPrimeCertProbeResult();
        res.Success = false;
        res.ErrorType = "unknown";
        try {
            using (var client = new TcpClient()) {
                IAsyncResult ar = client.BeginConnect(host, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false)) {
                    res.ErrorType = "timeout";
                    res.ErrorMessage = "TCP connection timed out after " + timeoutMs + "ms";
                    return res;
                }
                client.EndConnect(ar);
                client.ReceiveTimeout = timeoutMs;
                client.SendTimeout = timeoutMs;

                string capturedSha = null;
                string subject = "";
                string issuer = "";
                string notAfter = "";

                using (var ssl = new SslStream(client.GetStream(), false, delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs) {
                    if (cert != null) {
                        capturedSha = ComputeCertSha256(cert);
                        subject = cert.Subject ?? "";
                        issuer = cert.Issuer ?? "";
                        notAfter = cert.GetExpirationDateString() ?? "";
                    }
                    return true;
                })) {
                    ssl.AuthenticateAsClient(host, null, SslProtocols.Tls12, false);
                    res.TlsProtocol = ssl.SslProtocol.ToString();
                    if (string.IsNullOrEmpty(capturedSha)) {
                        res.ErrorType = "missing_certificate";
                        res.ErrorMessage = "Server completed TLS without presenting an X.509 certificate";
                        return res;
                    }
                    res.Success = true;
                    res.Sha256 = capturedSha;
                    res.Subject = subject;
                    res.Issuer = issuer;
                    res.NotAfterUtc = notAfter;
                    res.ErrorType = "none";
                    res.ErrorMessage = "";
                    return res;
                }
            }
        } catch (SocketException sex) {
            res.ErrorType = (sex.SocketErrorCode == SocketError.TimedOut) ? "timeout" : "connection_failed";
            res.ErrorMessage = sex.Message;
            return res;
        } catch (AuthenticationException aex) {
            res.ErrorType = "tls_handshake_failed";
            res.ErrorMessage = aex.Message + (aex.InnerException != null ? " | " + aex.InnerException.Message : "");
            return res;
        } catch (IOException ioex) {
            res.ErrorType = "tls_handshake_failed";
            res.ErrorMessage = ioex.Message + (ioex.InnerException != null ? " | " + ioex.InnerException.Message : "");
            return res;
        } catch (Exception ex) {
            res.ErrorType = "tls_probe_error";
            res.ErrorMessage = ex.GetType().Name + ": " + ex.Message;
            return res;
        }
    }

    public static bool ValidatePinnedCert(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs) {
        if (cert == null || string.IsNullOrEmpty(ExpectedPin)) return false;
        var req = sender as HttpWebRequest;
        if (req != null && !string.IsNullOrEmpty(ExpectedHost)) {
            if (!string.Equals(req.Address.Host, ExpectedHost, StringComparison.OrdinalIgnoreCase)) return false;
        }
        string actual = ComputeCertSha256(cert);
        return string.Equals(actual, ExpectedPin, StringComparison.OrdinalIgnoreCase);
    }

    public static void ConfigureServicePointPin(string host, string pin) {
        ExpectedHost = host;
        ExpectedPin = string.IsNullOrEmpty(pin) ? null : pin.Replace(":", "").Replace("-", "").Replace(" ", "").ToUpperInvariant();
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(ValidatePinnedCert);
    }

    public static SocPrimeHttpResult SendPinnedRequest(string url, string method, string body, IDictionary headers, string expectedHost, string expectedPin, int timeoutMs) {
        var outRes = new SocPrimeHttpResult();
        outRes.Success = false;
        outRes.StatusCode = 0;
        outRes.ErrorType = "unknown";
        try {
            var uri = new Uri(url);
            if (!string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)) {
                outRes.ErrorType = "insecure_scheme";
                outRes.ErrorMessage = "Refusing plain HTTP scheme; HTTPS with certificate pinning is required.";
                return outRes;
            }
            string normPin = string.IsNullOrEmpty(expectedPin) ? "" : expectedPin.Replace(":", "").Replace("-", "").Replace(" ", "").ToUpperInvariant();
            if (normPin.Length != 64) {
                outRes.ErrorType = "invalid_pin";
                outRes.ErrorMessage = "Expected 64-character SHA-256 certificate pin.";
                return outRes;
            }
            ConfigureServicePointPin(expectedHost, normPin);
            var req = (HttpWebRequest)WebRequest.Create(uri);
            req.Method = method;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.ServerCertificateValidationCallback = delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs) {
                if (cert == null) return false;
                if (!string.IsNullOrEmpty(expectedHost) && !string.Equals(uri.Host, expectedHost, StringComparison.OrdinalIgnoreCase)) return false;
                string actual = ComputeCertSha256(cert);
                return string.Equals(actual, normPin, StringComparison.OrdinalIgnoreCase);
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

function Normalize-Sha256Pin {
    param([string]$Pin)
    if ([string]::IsNullOrWhiteSpace($Pin)) { return "" }
    return ($Pin -replace '[:\s-]', '').ToUpperInvariant()
}

function Test-ValidTlsPin {
    param([string]$Pin)
    $norm = Normalize-Sha256Pin -Pin $Pin
    return ($norm -match '^[0-9A-F]{64}$')
}

function Test-ValidCollectorId {
    param([string]$CollectorId)
    if ([string]::IsNullOrWhiteSpace($CollectorId)) { return $false }
    $trimmed = $CollectorId.Trim()
    if ($trimmed.ToLowerInvariant() -in @("y", "yes", "n", "no", "true", "false", "ok", "1", "2")) {
        return $false
    }
    return ($trimmed -match '^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$')
}

function Get-ServerCertSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$HostName,
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutMs = 5000
    )

    Initialize-SocPrimeTlsHelper
    $probe = [SocPrimeTlsHelper]::ProbeServerCert($HostName, $Port, $TimeoutMs)
    return @{
        Success     = [bool]$probe.Success
        Sha256      = $probe.Sha256
        Subject     = $probe.Subject
        Issuer      = $probe.Issuer
        NotAfterUtc = $probe.NotAfterUtc
        TlsProtocol = $probe.TlsProtocol
        ErrorType   = $probe.ErrorType
        Error       = $probe.ErrorMessage
    }
}

function Enable-TlsPinCallback {
    param(
        [Parameter(Mandatory = $true)][string]$BackendUrl,
        [Parameter(Mandatory = $true)][string]$PinnedSha256
    )

    if (-not $BackendUrl.ToLowerInvariant().StartsWith("https://")) {
        throw "Insecure backend URL '$BackendUrl'. HTTPS with certificate pinning is mandatory."
    }
    $expectedPin = Normalize-Sha256Pin -Pin $PinnedSha256
    if (-not (Test-ValidTlsPin -Pin $expectedPin)) {
        throw "Invalid or missing tls_pinned_sha256; expected 64 hexadecimal SHA-256 characters."
    }

    Initialize-SocPrimeTlsHelper
    $expectedHost = ([System.Uri]$BackendUrl).Host
    [SocPrimeTlsHelper]::ConfigureServicePointPin($expectedHost, $expectedPin)
}

function Test-SocPrimeReadiness {
    param(
        [Parameter(Mandatory = $true)][string]$BackendUrl,
        [Parameter(Mandatory = $false)][string]$PinnedSha256 = "",
        [int]$TimeoutMs = 8000
    )

    if (-not $BackendUrl.ToLowerInvariant().StartsWith("https://")) {
        return @{
            Reachable  = $false
            Ready      = $false
            StatusCode = 0
            Data       = $null
            ErrorType  = "insecure_scheme"
            Error      = "Plain HTTP is forbidden. Collector listener requires https:// with TLS certificate pinning."
        }
    }

    $normPin = Normalize-Sha256Pin -Pin $PinnedSha256
    if (-not (Test-ValidTlsPin -Pin $normPin)) {
        return @{
            Reachable  = $false
            Ready      = $false
            StatusCode = 0
            Data       = $null
            ErrorType  = "invalid_pin"
            Error      = "Missing or invalid 64-character SHA-256 certificate pin."
        }
    }

    Initialize-SocPrimeTlsHelper
    $uri = [System.Uri]$BackendUrl
    $readyUrl = "$($BackendUrl.TrimEnd('/'))/api/v1/ready"
    $res = [SocPrimeTlsHelper]::SendPinnedRequest($readyUrl, "GET", $null, $null, $uri.Host, $normPin, $TimeoutMs)

    if (-not $res.Success) {
        return @{
            Reachable  = $false
            Ready      = $false
            StatusCode = [int]$res.StatusCode
            Data       = $null
            ErrorType  = $res.ErrorType
            Error      = $res.ErrorMessage
        }
    }

    try {
        $data = $res.Body | ConvertFrom-Json
        $statusOk = ((Get-SafeConfigProperty -Object $data -Name "status" -Default "") -eq "ok")
        $readyOk = [bool](Get-SafeConfigProperty -Object $data -Name "ready" -Default $false)
        $isReady = $statusOk -and $readyOk
        return @{
            Reachable  = $isReady
            Ready      = $isReady
            StatusCode = [int]$res.StatusCode
            Data       = $data
            ErrorType  = if ($isReady) { "none" } else { "not_ready" }
            Error      = if ($isReady) { $null } else { "Server /api/v1/ready reported ready=$readyOk status=$(Get-SafeConfigProperty -Object $data -Name 'status' -Default 'unknown')" }
        }
    } catch {
        return @{
            Reachable  = $false
            Ready      = $false
            StatusCode = [int]$res.StatusCode
            Data       = $null
            ErrorType  = "invalid_response"
            Error      = "Failed to parse /api/v1/ready JSON: $($_.Exception.Message)"
        }
    }
}

function Test-SocPrimeHealth {
    param(
        [Parameter(Mandatory = $true)][string]$BackendUrl,
        [string]$PinnedSha256 = ""
    )
    return Test-SocPrimeReadiness -BackendUrl $BackendUrl -PinnedSha256 $PinnedSha256
}

function Set-SocPrimeDirectoryAcls {
    <#
    .SYNOPSIS
        Enforces least-privilege NTFS ACLs across C:\ProgramData\SOCPrime subdirectories.
    #>
    foreach ($dir in @($script:InstallRoot, $script:CollectorDir, $script:ConfigDir, $script:StateDir, $script:LogsDir)) {
        if (!(Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }

    # Root: Admin/SYSTEM Full, LOCAL SERVICE Read+Execute, Users Read+Execute (to inspect status/logs subdirs)
    & icacls $script:InstallRoot /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)(F)" "BUILTIN\Administrators:(OI)(CI)(F)" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)(RX)" "BUILTIN\Users:(RX)" | Out-Null

    # Collector scripts: LOCAL SERVICE Read+Execute only (cannot modify its own executable script)
    & icacls $script:CollectorDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)(F)" "BUILTIN\Administrators:(OI)(CI)(F)" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)(RX)" | Out-Null

    # Config & DPAPI Token: LOCAL SERVICE Read-Only, ZERO access for standard Users
    & icacls $script:ConfigDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)(F)" "BUILTIN\Administrators:(OI)(CI)(F)" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)(R)" | Out-Null

    # State (checkpoints.json & public_info.json): LOCAL SERVICE Modify, Users Read-Only
    & icacls $script:StateDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)(F)" "BUILTIN\Administrators:(OI)(CI)(F)" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)(M)" "BUILTIN\Users:(OI)(CI)(R)" | Out-Null

    # Logs (collector.log & status.json): LOCAL SERVICE Modify, Users Read-Only
    & icacls $script:LogsDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)(F)" "BUILTIN\Administrators:(OI)(CI)(F)" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)(M)" "BUILTIN\Users:(OI)(CI)(R)" | Out-Null
}

function Get-SafeConfigProperty {
    param(
        [Parameter(Mandatory = $false)]$Object,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $false)]$Default = $null
    )
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $Default }
    return $prop.Value
}

function Invoke-NativeCapture {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $escapedArgs = foreach ($arg in $Arguments) {
        if ($arg -match '[\s"]') {
            '"' + ($arg -replace '"', '\"') + '"'
        } else {
            $arg
        }
    }
    $psi.Arguments = ($escapedArgs -join ' ')
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()

    return @{
        ExitCode = $proc.ExitCode
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

function Get-ChannelSddl {
    param([Parameter(Mandatory = $true)][string]$Channel)

    $res = Invoke-NativeCapture -FilePath "wevtutil.exe" -Arguments @("gl", $Channel)
    $combinedErr = (($res.StdErr, $res.StdOut) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join " "

    if ($res.ExitCode -ne 0) {
        $isAccessDenied = ($res.ExitCode -eq 5) -or ($combinedErr -match '(?i)access is denied|unauthorized|privilege')
        $isNotFound = ($res.ExitCode -eq 15007) -or ($combinedErr -match '(?i)could not be found|cannot find the channel|channel was not found|does not exist')
        return @{
            Exists        = $isAccessDenied
            AccessDenied  = $isAccessDenied
            NotFound      = $isNotFound
            ExitCode      = $res.ExitCode
            ChannelAccess = $null
            Error         = $combinedErr.Trim()
        }
    }

    $sddl = $null
    foreach ($line in ($res.StdOut -split "`r?`n")) {
        if ($line -match '^\s*channelAccess:\s*(.+)$') {
            $sddl = $Matches[1].Trim()
            break
        }
    }
    return @{
        Exists        = $true
        AccessDenied  = $false
        NotFound      = $false
        ExitCode      = 0
        ChannelAccess = $sddl
        Error         = $null
    }
}

function Set-ChannelSddlSafely {
    param(
        [Parameter(Mandatory = $true)][string]$Channel,
        [Parameter(Mandatory = $true)][string]$Sddl
    )

    $res = Invoke-NativeCapture -FilePath "wevtutil.exe" -Arguments @("sl", $Channel, "/ca:$Sddl")
    if ($res.ExitCode -ne 0) {
        $detail = (($res.StdErr, $res.StdOut) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join " "
        throw "wevtutil sl '$Channel' failed (exit $($res.ExitCode)): $($detail.Trim())"
    }
}

function Add-ReadOnlyLocalServiceAceToSddl {
    param([Parameter(Mandatory = $true)][string]$Sddl)

    # Already grants read to LOCAL SERVICE (S-1-5-19 or LS)
    if ($Sddl -match '\(A;[^;]*;[^;]*;;;S-1-5-19\)' -or $Sddl -match '\(A;[^;]*;[^;]*;;;LS\)') {
        return @{ Modified = $false; NewSddl = $Sddl }
    }

    # Append strictly read-only (0x1) ACE for NT AUTHORITY\LOCAL SERVICE (S-1-5-19) into DACL section
    $readAce = "(A;;0x1;;;S-1-5-19)"
    if ($Sddl -match '^(.+?)(S:\(.*)$') {
        $daclPart = $Matches[1]
        $saclPart = $Matches[2]
        return @{ Modified = $true; NewSddl = ($daclPart + $readAce + $saclPart) }
    }

    return @{ Modified = $true; NewSddl = ($Sddl + $readAce) }
}

function Remove-FileSecurely {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (!(Test-Path $Path)) { return }
    try {
        $len = (Get-Item -Path $Path).Length
        if ($len -gt 0) {
            $zeros = New-Object byte[] $len
            [System.IO.File]::WriteAllBytes($Path, $zeros)
        }
    } catch {}
    Remove-Item -Path $Path -Force -ErrorAction SilentlyContinue
}
