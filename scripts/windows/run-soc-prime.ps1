[CmdletBinding()]
param([switch]$Background)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$uiRoot = Join-Path $root "ui"
$runtimeRoot = Join-Path $root ".soc-prime"
$logRoot = Join-Path $runtimeRoot "logs"
$statePath = Join-Path $runtimeRoot "processes.json"
$envPath = Join-Path $runtimeRoot "local.env"
$certRoot = Join-Path $root ".certs"
$pythonVenv = Join-Path $root ".venv\Scripts\python.exe"
$processes = @()
$localCertPin = ""
$script:StartedProcessIds = New-Object 'System.Collections.Generic.List[int]'

function New-RandomHex {
    param([int]$ByteCount)
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant()
}

function Protect-LocalFile {
    param([string]$Path)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls.exe $Path /inheritance:r /grant:r "*${sid}:(M)" "NT AUTHORITY\SYSTEM:(F)" "BUILTIN\Administrators:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to '$Path'." }
}

function Ensure-LocalEnvironment {
    if (-not (Test-Path $envPath)) {
        $secret = New-RandomHex -ByteCount 32
        $token = New-RandomHex -ByteCount 32
        $text = @"
SOC_PRIME_HOST=127.0.0.1
SOC_PRIME_PORT=8000
SOC_PRIME_COLLECTOR_HOST=127.0.0.1
SOC_PRIME_COLLECTOR_PORT=8001
SOC_PRIME_ENVIRONMENT=production
SOC_PRIME_LOG_LEVEL=INFO
SOC_PRIME_SECRET_KEY=$secret
SOC_PRIME_COLLECTOR_TOKEN=$token
SOC_PRIME_DATABASE_URL=sqlite:///./soc_prime.db
SOC_PRIME_CORS_ORIGINS='["http://127.0.0.1:5173"]'
SOC_PRIME_LLM_PROVIDER=ollama
SOC_PRIME_OLLAMA_URL=http://127.0.0.1:11434
SOC_PRIME_GEMINI_API_KEY=
SOC_PRIME_GEMINI_MODEL=gemini-3.5-flash-lite
"@
        [IO.File]::WriteAllText($envPath, $text + "`r`n", [Text.Encoding]::ASCII)
        Protect-LocalFile -Path $envPath
    }

    foreach ($line in Get-Content -Path $envPath -Encoding ASCII) {
        if ($line -match '^\s*(SOC_PRIME_[A-Z0-9_]+)\s*=\s*(.*?)\s*$') {
            [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2].Trim("'`""), "Process")
        }
    }
    if ($env:SOC_PRIME_COLLECTOR_TOKEN -notmatch '^[a-f0-9]{64}$') {
        throw "The private local runtime configuration has no valid collector token."
    }
    if ($env:SOC_PRIME_HOST -ne "127.0.0.1" -or $env:SOC_PRIME_COLLECTOR_HOST -ne "127.0.0.1") {
        throw "Both all-in-one backend listeners must bind to 127.0.0.1."
    }
}

function Ensure-LocalCertificate {
    if (-not (Test-Path $certRoot)) { New-Item -ItemType Directory -Path $certRoot -Force | Out-Null }
    $certPath = Join-Path $certRoot "collector.crt"
    $keyPath = Join-Path $certRoot "collector.key"

    if (-not ((Test-Path $certPath) -and (Test-Path $keyPath))) {
        $certificate = New-SelfSignedCertificate -DnsName "localhost" `
            -CertStoreLocation "Cert:\CurrentUser\My" -KeyAlgorithm RSA -KeyLength 2048 `
            -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(2)
        $managedCertPath = Join-Path $runtimeRoot "managed-cert-thumbprint.txt"
        Set-Content -Path $managedCertPath -Value $certificate.Thumbprint -Encoding ASCII
        $pfxPath = Join-Path $runtimeRoot "collector-temporary.pfx"
        $pfxPassword = New-RandomHex -ByteCount 24
        $securePassword = ConvertTo-SecureString -String $pfxPassword -AsPlainText -Force
        try {
            Export-PfxCertificate -Cert $certificate -FilePath $pfxPath -Password $securePassword | Out-Null
            $env:SOC_PRIME_PFX_PASSWORD = $pfxPassword
            & $pythonVenv (Join-Path $PSScriptRoot "export-local-cert.py") `
                --pfx $pfxPath --certificate $certPath --private-key $keyPath
            if ($LASTEXITCODE -ne 0) { throw "Could not export the local HTTPS certificate." }
        } finally {
            Remove-Item Env:\SOC_PRIME_PFX_PASSWORD -ErrorAction SilentlyContinue
            if (Test-Path $pfxPath) { Remove-Item $pfxPath -Force }
            $pfxPassword = $null
        }
        Protect-LocalFile -Path $keyPath
    }

    $x509 = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromCertFile($certPath)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $script:LocalCertPin = [BitConverter]::ToString($sha.ComputeHash($x509.GetRawCertData())).Replace("-", "").ToUpperInvariant() }
    finally {
        $sha.Dispose()
        $x509.Dispose()
    }
}

function Write-SensorConfig {
    $computer = $env:COMPUTERNAME.ToLowerInvariant() -replace '[^a-z0-9._-]', '-'
    $collectorId = "$computer-sensor"
    if ($collectorId.Length -gt 64) { $collectorId = $collectorId.Substring(0, 64) }
    $config = [ordered]@{
        backend_url = "https://127.0.0.1:8001"
        tls_pinned_sha256 = $script:LocalCertPin
        token_file = "C:\ProgramData\SOCPrime\config\collector.token.dpapi"
        collector_id = $collectorId
        batch_size = 50
        poll_interval_seconds = 5
        heartbeat_interval_seconds = 30
        checkpoint_file = "C:\ProgramData\SOCPrime\state\checkpoints.json"
        log_file = "C:\ProgramData\SOCPrime\logs\collector.log"
        status_file = "C:\ProgramData\SOCPrime\logs\status.json"
        max_log_bytes = 5242880
        channels = @(
            "Security",
            "System",
            "Application",
            "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
            "Microsoft-Windows-Sysmon/Operational",
            "Microsoft-Windows-DNS-Client/Operational",
            "Microsoft-Windows-TaskScheduler/Operational",
            "Microsoft-Windows-Windows Defender/Operational"
        )
        auto_start = $true
        start_from_tail = $true
    }
    $configPath = Join-Path $runtimeRoot "sensor-config.json"
    $configAlreadyExists = Test-Path $configPath
    [IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json -Depth 5), [Text.Encoding]::UTF8)
    if (-not $configAlreadyExists) {
        Protect-LocalFile -Path $configPath
    }
    return $configPath
}

function Test-HttpReady {
    param([string]$Url)
    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2
        $body = $response.Content | ConvertFrom-Json
        return ($response.StatusCode -eq 200 -and $body.status -eq "ok" -and $body.ready -eq $true)
    } catch { return $false }
}

function Wait-ForHttpReady {
    param([string]$Url, [int]$Seconds = 30)
    $until = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $until) {
        if (Test-HttpReady -Url $Url) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "Service did not become ready at $Url. See logs under '$logRoot'."
}

function Start-LocalService {
    param(
        [string]$Name,
        [string]$FilePath,
        [string]$ArgumentList,
        [string]$WorkingDirectory,
        [string]$StdoutPath,
        [string]$StderrPath
    )
    $process = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList `
        -WorkingDirectory $WorkingDirectory -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput $StdoutPath -RedirectStandardError $StderrPath
    $script:StartedProcessIds.Add([int]$process.Id)
    return [PSCustomObject]@{ name = $Name; pid = $process.Id }
}

function Get-ManagedProcess {
    param([string]$Name)
    if (-not (Test-Path $statePath)) { return $null }
    $prior = Get-Content -Path $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($prior.root -ne $root) { return $null }
    $entry = @($prior.processes | Where-Object { $_.name -eq $Name } | Select-Object -First 1)
    if ($entry.Count -eq 0) { return $null }
    $process = Get-CimInstance Win32_Process -Filter "ProcessId = $([int]$entry[0].pid)" -ErrorAction SilentlyContinue
    if (-not $process) { return $null }
    if (-not [string]::IsNullOrWhiteSpace($process.CommandLine)) {
        if ($process.CommandLine.IndexOf($root, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return $entry[0]
        }
        return $null
    }

    # Elevated native services can hide CommandLine from a standard user session.
    # Accept a recorded process only when its image type and expected port still match.
    $expected = switch ($Name) {
        "api" { @{ process = "python"; port = 8000 } }
        "collector-api" { @{ process = "python"; port = 8001 } }
        "dashboard" { @{ process = "node"; port = 5173 } }
        default { return $null }
    }
    $current = Get-Process -Id ([int]$entry[0].pid) -ErrorAction SilentlyContinue
    if (-not $current -or $current.ProcessName -ne $expected.process) { return $null }
    $client = New-Object Net.Sockets.TcpClient
    try {
        $client.Connect("127.0.0.1", [int]$expected.port)
        return $entry[0]
    } catch {
        return $null
    } finally {
        $client.Dispose()
    }
}

function Test-TcpPortAvailable {
    param([int]$Port)
    $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port)
    try {
        $listener.Start()
        return $true
    } catch {
        return $false
    } finally {
        $listener.Stop()
    }
}

function Wait-ForTcpListener {
    param([int]$Port, [int]$Seconds = 20)
    $until = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $until) {
        $client = New-Object Net.Sockets.TcpClient
        try {
            $client.Connect("127.0.0.1", $Port)
            return
        } catch {
            Start-Sleep -Milliseconds 250
        } finally {
            $client.Dispose()
        }
    }
    throw "Local listener did not start on 127.0.0.1:$Port."
}

try {
    if ($env:OS -ne "Windows_NT") { throw "SOC Prime's native monitor requires Windows 10 or later." }
    $pythonCandidates = @()
    if ($env:LOCALAPPDATA) {
        $localPythonRoot = Join-Path $env:LOCALAPPDATA "Programs\Python"
        if (Test-Path $localPythonRoot) {
            $pythonCandidates += @(Get-ChildItem -Path $localPythonRoot -Directory -Filter "Python3*" `
                -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {
                    Join-Path $_.FullName "python.exe"
                })
        }
    }
    if ($env:ProgramFiles) {
        $programPythonRoot = $env:ProgramFiles
        $pythonCandidates += @(Get-ChildItem -Path $programPythonRoot -Directory -Filter "Python3*" `
            -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {
                Join-Path $_.FullName "python.exe"
            })
    }
    $pythonCandidates = @($pythonCandidates | Where-Object { Test-Path $_ })
    $pythonLauncher = Get-Command "py.exe" -ErrorAction SilentlyContinue
    if ($pythonCandidates.Count -gt 0) {
        $pythonExecutable = $pythonCandidates[0]
        $pythonPrefixArguments = @()
    } elseif ($pythonLauncher) {
        $pythonExecutable = $pythonLauncher.Source
        $pythonPrefixArguments = @("-3")
    } else {
        throw "Python 3.11 or later is required. Install it from python.org and retry."
    }

    $node = Get-Command "node.exe" -ErrorAction SilentlyContinue
    if (-not $node -and $env:ProgramFiles) {
        $nodePath = Join-Path $env:ProgramFiles "nodejs\node.exe"
        if (Test-Path $nodePath) { $node = [PSCustomObject]@{ Source = $nodePath } }
    }
    $npm = Get-Command "npm.cmd" -ErrorAction SilentlyContinue
    if (-not $npm -and $env:ProgramFiles) {
        $npmPath = Join-Path $env:ProgramFiles "nodejs\npm.cmd"
        if (Test-Path $npmPath) { $npm = [PSCustomObject]@{ Source = $npmPath } }
    }
    if (-not $node -or -not $npm) {
        throw "Node.js 20 or later is required. Install it from nodejs.org and retry."
    }

    $pythonVersion = (& $pythonExecutable @pythonPrefixArguments -c "import sys; print('%d.%d' % sys.version_info[:2])").Trim()
    if ($LASTEXITCODE -ne 0 -or [version]$pythonVersion -lt [version]"3.11") {
        throw "Python 3.11 or later is required."
    }
    $nodeVersion = (& $node.Source --version).Trim().TrimStart("v")
    $parsedNodeVersion = [version]$nodeVersion
    $nodeSupported = ($parsedNodeVersion.Major -eq 20 -and $parsedNodeVersion -ge [version]"20.19") -or
        ($parsedNodeVersion.Major -ge 22 -and
            ($parsedNodeVersion.Major -gt 22 -or $parsedNodeVersion -ge [version]"22.12"))
    if (-not $nodeSupported) {
        throw "Vite requires Node.js 20.19 or later, or Node.js 22.12 or later."
    }

    New-Item -ItemType Directory -Path $runtimeRoot, $logRoot -Force | Out-Null
    Ensure-LocalEnvironment
    if (-not (Test-Path $pythonVenv)) {
        & $pythonExecutable @pythonPrefixArguments -m venv (Join-Path $root ".venv")
        if ($LASTEXITCODE -ne 0) { throw "Could not create a local Python virtual environment." }
    }
    & $pythonVenv -m pip install --disable-pip-version-check -r (Join-Path $root "requirements.txt")
    if ($LASTEXITCODE -ne 0) { throw "Python dependency installation failed; no system-wide packages were changed." }

    $lockHash = (Get-FileHash (Join-Path $uiRoot "package-lock.json") -Algorithm SHA256).Hash
    $lockStamp = Join-Path $runtimeRoot "npm-lock.sha256"
    if (-not (Test-Path (Join-Path $uiRoot "node_modules")) -or
        -not (Test-Path $lockStamp) -or (Get-Content $lockStamp -Raw).Trim() -ne $lockHash) {
        Push-Location $uiRoot
        try {
            & $npm.Source ci --no-audit --no-fund
            if ($LASTEXITCODE -ne 0) { throw "UI dependency installation failed." }
        } finally { Pop-Location }
        Set-Content -Path $lockStamp -Value $lockHash -Encoding ASCII
    }

    Ensure-LocalCertificate
    $sensorConfig = Write-SensorConfig

    $databasePath = Join-Path $root "soc_prime.db"
    $databaseAlreadyExists = Test-Path $databasePath
    Push-Location $root
    try {
        & $pythonVenv -m alembic upgrade head
        if ($LASTEXITCODE -ne 0) { throw "Database migration failed; the monitoring services were not started." }
    } finally { Pop-Location }
    if ((Test-Path $databasePath) -and -not $databaseAlreadyExists) {
        Protect-LocalFile -Path $databasePath
    }

    $managedApi = Get-ManagedProcess -Name "api"
    if ($managedApi) {
        $processes += $managedApi
        Wait-ForHttpReady -Url "http://127.0.0.1:8000/api/v1/ready"
    } elseif (-not (Test-HttpReady -Url "http://127.0.0.1:8000/api/v1/ready")) {
        if (-not (Test-TcpPortAvailable -Port 8000)) {
            throw "Port 8000 is occupied by a service that is not this SOC Prime instance."
        }
        $processes += Start-LocalService -Name "api" -FilePath $pythonVenv `
            -ArgumentList "-m uvicorn --app-dir `"$root`" api.main:app --host 127.0.0.1 --port 8000" `
            -WorkingDirectory $root -StdoutPath (Join-Path $logRoot "api.log") `
            -StderrPath (Join-Path $logRoot "api-error.log")
        Wait-ForHttpReady -Url "http://127.0.0.1:8000/api/v1/ready"
    }

    $managedCollector = Get-ManagedProcess -Name "collector-api"
    if ($managedCollector) {
        $processes += $managedCollector
        Wait-ForTcpListener -Port 8001
    } elseif (Test-TcpPortAvailable -Port 8001) {
        $processes += Start-LocalService -Name "collector-api" -FilePath $pythonVenv `
            -ArgumentList "-m uvicorn --app-dir `"$root`" api.collector_app:collector_app --host 127.0.0.1 --port 8001 --ssl-keyfile .certs/collector.key --ssl-certfile .certs/collector.crt" `
            -WorkingDirectory $root -StdoutPath (Join-Path $logRoot "collector-api.log") `
            -StderrPath (Join-Path $logRoot "collector-api-error.log")
        Wait-ForTcpListener -Port 8001
    } else {
        throw "Port 8001 is already in use; close the conflicting application and retry."
    }

    $viteEntrypoint = Join-Path $uiRoot "node_modules\vite\bin\vite.js"
    if (-not (Test-Path $viteEntrypoint)) { throw "Vite was not installed under ui\node_modules." }
    $managedDashboard = Get-ManagedProcess -Name "dashboard"
    if ($managedDashboard) {
        $processes += $managedDashboard
        Wait-ForTcpListener -Port 5173
    } elseif (Test-TcpPortAvailable -Port 5173) {
        $processes += Start-LocalService -Name "dashboard" -FilePath $node.Source `
            -ArgumentList "`"$viteEntrypoint`" --host 127.0.0.1 --port 5173 --strictPort" `
            -WorkingDirectory $uiRoot -StdoutPath (Join-Path $logRoot "ui.log") `
            -StderrPath (Join-Path $logRoot "ui-error.log")
        Wait-ForTcpListener -Port 5173
    } else {
        throw "Port 5173 is already in use; close the conflicting application and retry."
    }

    $task = Get-ScheduledTask -TaskName "SOCPrimeCollector" -ErrorAction SilentlyContinue
    $sensorConfigOnHost = "C:\ProgramData\SOCPrime\config\config.json"
    $sensorNeedsInstall = -not $task
    if ($task -and (Test-Path $sensorConfigOnHost)) {
        $installedConfig = Get-Content -Path $sensorConfigOnHost -Raw -Encoding UTF8 | ConvertFrom-Json
        $sensorNeedsInstall = ($installedConfig.backend_url -ne "https://127.0.0.1:8001" -or
            $installedConfig.tls_pinned_sha256 -ne $localCertPin)
    } elseif ($task) {
        $sensorNeedsInstall = $true
    }

    $sensorStatusConfirmsInstalled = $false
    if ($sensorNeedsInstall) {
        $sensorStatusPath = "C:\ProgramData\SOCPrime\logs\status.json"
        try {
            $sensorStatus = Get-Content -Path $sensorStatusPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
            $statusTime = [DateTime]::Parse($sensorStatus.updated_at_utc).ToUniversalTime()
            $statusAge = ([DateTime]::UtcNow - $statusTime).TotalSeconds
            if ($sensorStatus.collector_id -and $sensorStatus.identity -eq "NT AUTHORITY\LOCAL SERVICE" -and
                $sensorStatus.backend_url -eq "https://127.0.0.1:8001" -and $statusAge -ge 0 -and $statusAge -lt 120) {
                # Reuse a recently verified installed sensor if task metadata is access-restricted.
                $sensorNeedsInstall = $false
                $sensorStatusConfirmsInstalled = $true
            }
        } catch {
            # Missing or unreadable sensor status falls through to the explicit installer path.
        }
    }

    if ($Background -and $sensorNeedsInstall) {
        throw "The Windows sensor needs repair. Run RUN-SOC-PRIME.bat interactively to approve its one-time repair."
    }

    if (-not $sensorNeedsInstall) {
        if (-not $sensorStatusConfirmsInstalled) {
            try {
                Start-ScheduledTask -TaskName "SOCPrimeCollector" -ErrorAction Stop
            } catch {
                if ($Background) { throw "The installed collector task could not be started." }
                $sensorNeedsInstall = $true
            }
        }
    }

    if ($sensorNeedsInstall) {
        if ($Background) {
            throw "The Windows sensor needs repair. Run RUN-SOC-PRIME.bat interactively to approve its one-time repair."
        }
        $installer = Join-Path $root "packaging\windows-sensor\installer\install.ps1"
        $packageRoot = Join-Path $root "packaging\windows-sensor"
        $argLine = '-NoProfile -ExecutionPolicy Bypass -File "' + $installer +
            '" -PackageRoot "' + $packageRoot + '" -NonInteractiveConfig "' +
            $sensorConfig + '" -TokenEnvironmentFile "' + $envPath + '"'
        $elevated = Start-Process -FilePath "powershell.exe" -ArgumentList $argLine `
            -Verb RunAs -Wait -PassThru
        if ($elevated.ExitCode -ne 0) {
            throw "Sensor installation did not complete (exit code $($elevated.ExitCode))."
        }
    }

    [IO.File]::WriteAllText($statePath, (@{ root = $root; processes = $processes } | ConvertTo-Json -Depth 4), [Text.Encoding]::UTF8)
    if (-not $Background) {
        $stackTask = Get-ScheduledTask -TaskName "SOCPrimeLocalStack" -ErrorAction SilentlyContinue
        $taskStarted = $false
        if (-not $stackTask) {
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
            $actionArgs = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' +
                (Join-Path $PSScriptRoot "run-soc-prime.ps1") + '" -Background'
            $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $actionArgs `
                -WorkingDirectory $root
            $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity
            $principal = New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Limited
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
                -DontStopIfGoingOnBatteries -RestartCount 5 `
                -RestartInterval (New-TimeSpan -Minutes 1) `
                -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
            Register-ScheduledTask -TaskName "SOCPrimeLocalStack" -Action $action `
                -Trigger $trigger -Principal $principal -Settings $settings `
                -Description "SOC Prime local backend, dashboard, and recovery supervisor" -Force | Out-Null
            Start-ScheduledTask -TaskName "SOCPrimeLocalStack"
            $taskStarted = $true
        } elseif ($stackTask.State -ne "Running") {
            Start-ScheduledTask -TaskName "SOCPrimeLocalStack"
            $taskStarted = $true
        }
        if (-not $taskStarted) { Start-Process "http://127.0.0.1:5173/monitoring" }
        Write-Host "SOC Prime is running at http://127.0.0.1:5173/monitoring" -ForegroundColor Green
        Write-Host "The Windows event sensor runs as NT AUTHORITY\LOCAL SERVICE."
        Write-Host "The local stack starts again at this user's next sign-in."
        Write-Host "Stop with STOP-SOC-PRIME.bat. Logs are in '$logRoot'."
    } else {
        $services = @{
            api = @{
                port = 8000
                ready_url = "http://127.0.0.1:8000/api/v1/ready"
                file = $pythonVenv
                args = "-m uvicorn --app-dir `"$root`" api.main:app --host 127.0.0.1 --port 8000"
                cwd = $root
                out = (Join-Path $logRoot "api.log")
                err = (Join-Path $logRoot "api-error.log")
            }
            "collector-api" = @{
                port = 8001
                ready_url = ""
                file = $pythonVenv
                args = "-m uvicorn --app-dir `"$root`" api.collector_app:collector_app --host 127.0.0.1 --port 8001 --ssl-keyfile .certs/collector.key --ssl-certfile .certs/collector.crt"
                cwd = $root
                out = (Join-Path $logRoot "collector-api.log")
                err = (Join-Path $logRoot "collector-api-error.log")
            }
            dashboard = @{
                port = 5173
                ready_url = ""
                file = $node.Source
                args = "`"$viteEntrypoint`" --host 127.0.0.1 --port 5173 --strictPort"
                cwd = $uiRoot
                out = (Join-Path $logRoot "ui.log")
                err = (Join-Path $logRoot "ui-error.log")
            }
        }
        Start-Process "http://127.0.0.1:5173/monitoring"
        while ($true) {
            Start-Sleep -Seconds 15
            foreach ($entry in @($processes)) {
                $service = $services[[string]$entry.name]
                if (-not $service) { continue }
                $healthy = if ($service.ready_url) {
                    Test-HttpReady -Url $service.ready_url
                } else {
                    $probe = New-Object Net.Sockets.TcpClient
                    try { $probe.Connect("127.0.0.1", [int]$service.port); $true }
                    catch { $false }
                    finally { $probe.Dispose() }
                }
                $managed = Get-CimInstance Win32_Process -Filter "ProcessId = $([int]$entry.pid)" -ErrorAction SilentlyContinue
                if (-not $healthy -and $managed -and $managed.CommandLine.IndexOf($root, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    Stop-Process -Id ([int]$entry.pid) -ErrorAction SilentlyContinue
                }
                if (-not (Test-TcpPortAvailable -Port ([int]$service.port))) {
                    Add-Content -Path (Join-Path $logRoot "supervisor.log") `
                        -Value "[$(Get-Date -Format o)] $($entry.name) is responding on its expected port; retaining the listener."
                    continue
                }
                if ($healthy) {
                    Add-Content -Path (Join-Path $logRoot "supervisor.log") `
                        -Value "[$(Get-Date -Format o)] Restarting $($entry.name): health probe failed while its process was missing."
                }
                $replacement = Start-LocalService -Name $entry.name -FilePath $service.file `
                    -ArgumentList $service.args -WorkingDirectory $service.cwd `
                    -StdoutPath $service.out -StderrPath $service.err
                for ($i = 0; $i -lt $processes.Count; $i++) {
                    if ($processes[$i].name -eq $entry.name) { $processes[$i] = $replacement }
                }
                [IO.File]::WriteAllText($statePath, (@{ root = $root; processes = $processes } | ConvertTo-Json -Depth 4), [Text.Encoding]::UTF8)
            }
            $sensorTask = Get-ScheduledTask -TaskName "SOCPrimeCollector" -ErrorAction SilentlyContinue
            if ($sensorTask -and $sensorTask.State -ne "Running" -and
                (Test-HttpReady -Url "http://127.0.0.1:8000/api/v1/ready")) {
                Start-ScheduledTask -TaskName "SOCPrimeCollector" -ErrorAction SilentlyContinue
            }
        }
    }
} catch {
    foreach ($entry in @($processes | Where-Object { $script:StartedProcessIds.Contains([int]$_.pid) })) {
        Stop-Process -Id ([int]$entry.pid) -ErrorAction SilentlyContinue
    }
    Write-Error $_
    exit 1
}
