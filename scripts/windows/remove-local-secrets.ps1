[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$runtimeRoot = Join-Path $root ".soc-prime"
$certificateRoot = Join-Path $root ".certs"

foreach ($path in @(
    (Join-Path $runtimeRoot "local.env"),
    (Join-Path $runtimeRoot "sensor-config.json")
)) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        Remove-Item -LiteralPath $path -Force
    }
}

$managedCertPath = Join-Path $runtimeRoot "managed-cert-thumbprint.txt"
if (Test-Path -LiteralPath $managedCertPath -PathType Leaf) {
    $thumbprint = (Get-Content -LiteralPath $managedCertPath -Raw -Encoding ASCII).Trim()
    if ($thumbprint -match '^[A-Fa-f0-9]{40,64}$') {
        $cert = Get-ChildItem Cert:\CurrentUser\My |
            Where-Object { $_.Thumbprint -eq $thumbprint } |
            Select-Object -First 1
        if ($cert) { Remove-Item -LiteralPath $cert.PSPath -Force }
    }
    Remove-Item -LiteralPath $managedCertPath -Force
    foreach ($name in @("collector.crt", "collector.key")) {
        $path = Join-Path $certificateRoot $name
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Remove-Item -LiteralPath $path -Force
        }
    }
    if ((Test-Path $certificateRoot) -and
        (Get-ChildItem -LiteralPath $certificateRoot -Force | Measure-Object).Count -eq 0) {
        Remove-Item -LiteralPath $certificateRoot -Force
    }
}

Write-Host "Local collector token/config and SOC Prime-managed TLS material removed. Database and logs preserved."
