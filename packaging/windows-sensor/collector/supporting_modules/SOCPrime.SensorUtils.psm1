<#
.SYNOPSIS
    SOC Prime Sensor Supporting Module for Windows PowerShell 5.1.
    Provides DPAPI token helpers, TLS 1.2 SHA-256 certificate pinning,
    and Windows 10/11 telemetry readiness helpers.
#>

function Unprotect-SocPrimeToken {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$TokenFilePath)

    if (!(Test-Path $TokenFilePath)) {
        throw "Token file not found at '$TokenFilePath'."
    }

    $rawContent = (Get-Content -Path $TokenFilePath -Raw -Encoding UTF8 -ErrorAction Stop).Trim()
    if ([string]::IsNullOrWhiteSpace($rawContent)) {
        throw "Token file at '$TokenFilePath' is empty."
    }

    if ($rawContent.StartsWith("{")) {
        $envelope = $rawContent | ConvertFrom-Json -ErrorAction Stop
        if ($envelope.format -ne "dpapi-v1" -or -not $envelope.cipher_b64) {
            throw "Invalid DPAPI token envelope format in '$TokenFilePath'."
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
            $plain = ([System.Text.Encoding]::UTF8.GetString($plainBytes)).Trim()
        } finally {
            [Array]::Clear($plainBytes, 0, $plainBytes.Length)
        }
        if ([string]::IsNullOrWhiteSpace($plain)) {
            throw "Decrypted DPAPI token is empty."
        }
        return $plain
    }

    if ($TokenFilePath.ToLowerInvariant().EndsWith(".dpapi")) {
        throw "Token file '$TokenFilePath' is marked .dpapi but lacks DPAPI JSON envelope."
    }
    return $rawContent
}

function Enable-SocPrimeTlsPinning {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BackendUrl,
        [Parameter(Mandatory = $true)][string]$PinnedSha256
    )

    if (-not $BackendUrl.ToLowerInvariant().StartsWith("https://")) {
        throw "Plain HTTP backend_url '$BackendUrl' is forbidden. HTTPS with certificate pinning is mandatory."
    }

    $expectedPin = ($PinnedSha256 -replace '[:\s-]', '').ToUpperInvariant()
    if ($expectedPin -notmatch '^[0-9A-F]{64}$') {
        throw "tls_pinned_sha256 must be a 64-character SHA-256 hex digest."
    }

    if (-not ("SocPrimeModuleTlsPin" -as [type])) {
        $pragma = if ($PSVersionTable.PSVersion.Major -ge 6) { "#pragma warning disable SYSLIB0014`n" } else { "" }
        $cs = $pragma + @'
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class SocPrimeModuleTlsPin {
    public static string ExpectedHost = null;
    public static string ExpectedPin = null;
    public static bool Validate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs) {
        if (cert == null || string.IsNullOrEmpty(ExpectedPin)) return false;
        var req = sender as HttpWebRequest;
        if (req != null && !string.IsNullOrEmpty(ExpectedHost)) {
            if (!string.Equals(req.Address.Host, ExpectedHost, StringComparison.OrdinalIgnoreCase)) return false;
        }
        using (var sha = SHA256.Create()) {
            byte[] hash = sha.ComputeHash(cert.GetRawCertData());
            string actual = BitConverter.ToString(hash).Replace("-", "").ToUpperInvariant();
            return string.Equals(actual, ExpectedPin, StringComparison.OrdinalIgnoreCase);
        }
    }
}
'@
        Add-Type -TypeDefinition $cs
    }

    $expectedHost = ([System.Uri]$BackendUrl).Host
    [SocPrimeModuleTlsPin]::ExpectedHost = $expectedHost
    [SocPrimeModuleTlsPin]::ExpectedPin = $expectedPin
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [System.Net.Security.RemoteCertificateValidationCallback]{
        param($s, $c, $ch, $e)
        return [SocPrimeModuleTlsPin]::Validate($s, $c, $ch, $e)
    }
}

function Get-SocPrimeWindowsEditionInfo {
    $cv = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue
    if (-not $cv) { return $null }
    return [PSCustomObject]@{
        ProductName  = $cv.ProductName
        EditionID    = $cv.EditionID
        CurrentBuild = $cv.CurrentBuild
        DisplayVersion = $cv.DisplayVersion
    }
}

Export-ModuleMember -Function Unprotect-SocPrimeToken, Enable-SocPrimeTlsPinning, Get-SocPrimeWindowsEditionInfo
