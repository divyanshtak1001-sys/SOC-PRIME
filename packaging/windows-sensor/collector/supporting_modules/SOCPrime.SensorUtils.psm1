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
        [Parameter(Mandatory = $false)][string]$PinnedSha256 = ""
    )

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (-not $BackendUrl.ToLowerInvariant().StartsWith("https://") -or [string]::IsNullOrWhiteSpace($PinnedSha256)) {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
        return
    }

    $expectedPin = ($PinnedSha256 -replace '[:\s-]', '').ToUpperInvariant()
    if ($expectedPin.Length -ne 64) {
        throw "tls_pinned_sha256 must be a 64-character SHA-256 hex digest."
    }

    $expectedHost = ([System.Uri]$BackendUrl).Host
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = {
        param($sender, $certificate, $chain, $sslPolicyErrors)
        if (-not $certificate) { return $false }
        if ($sender -is [System.Net.HttpWebRequest]) {
            if ($sender.Address.Host -ne $expectedHost) { return $false }
        }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hash = $sha.ComputeHash($certificate.GetRawCertData())
            $actual = ([System.BitConverter]::ToString($hash) -replace '-', '').ToUpperInvariant()
            return ($actual -eq $expectedPin)
        } finally {
            $sha.Dispose()
        }
    }.GetNewClosure()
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
