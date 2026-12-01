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

function Get-ServerCertSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$HostName,
        [Parameter(Mandatory = $true)][int]$Port
    )

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $capturedPin = $null
    $prevCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback

    try {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = {
            param($sender, $certificate, $chain, $sslPolicyErrors)
            if ($certificate) {
                $sha = [System.Security.Cryptography.SHA256]::Create()
                try {
                    $bytes = $sha.ComputeHash($certificate.GetRawCertData())
                    $capturedPin = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToUpperInvariant()
                } finally {
                    $sha.Dispose()
                }
            }
            return $true
        }.GetNewClosure()

        $req = [System.Net.HttpWebRequest]::Create("https://$HostName`:$Port/api/v1/health")
        $req.Timeout = 7000
        try {
            $resp = $req.GetResponse()
            $resp.Close()
        } catch {
            # Even if HTTP status fails, TLS handshake callback may have captured cert
        }
    } finally {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $prevCallback
    }

    return $capturedPin
}

function Enable-TlsPinCallback {
    param(
        [Parameter(Mandatory = $true)][string]$BackendUrl,
        [string]$PinnedSha256 = ""
    )

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (-not $BackendUrl.ToLowerInvariant().StartsWith("https://")) {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
        return
    }
    if ([string]::IsNullOrWhiteSpace($PinnedSha256)) {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
        return
    }

    $expectedPin = ($PinnedSha256 -replace '[:\s-]', '').ToUpperInvariant()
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

function Test-SocPrimeHealth {
    param(
        [Parameter(Mandatory = $true)][string]$BackendUrl,
        [string]$PinnedSha256 = ""
    )

    Enable-TlsPinCallback -BackendUrl $BackendUrl -PinnedSha256 $PinnedSha256
    $healthUrl = "$($BackendUrl.TrimEnd('/'))/api/v1/health"

    try {
        $resp = Invoke-RestMethod -Uri $healthUrl -Method "GET" -TimeoutSec 8 -ErrorAction Stop
        $ok = ($resp.status -eq "ok")
        return @{
            Reachable = $ok
            Data      = $resp
            Error     = if ($ok) { $null } else { "Unexpected health status: $($resp.status)" }
        }
    } catch {
        return @{
            Reachable = $false
            Data      = $null
            Error     = $_.Exception.Message
        }
    }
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

function Get-ChannelSddl {
    param([Parameter(Mandatory = $true)][string]$Channel)

    $output = & wevtutil gl $Channel 2>&1
    if ($LASTEXITCODE -ne 0) {
        return @{ Exists = $false; ChannelAccess = $null; Error = ($output -join " ") }
    }

    $sddl = $null
    foreach ($line in $output) {
        if ($line -match '^\s*channelAccess:\s*(.+)$') {
            $sddl = $Matches[1].Trim()
            break
        }
    }
    return @{ Exists = $true; ChannelAccess = $sddl; Error = $null }
}

function Add-ReadOnlyLocalServiceAceToSddl {
    param([Parameter(Mandatory = $true)][string]$Sddl)

    # Already grants read to LOCAL SERVICE (S-1-5-19 or LS) or Event Log Readers (S-1-5-32-573)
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
