# Start Cloud Agent Radar using one emulator from seed through dashboard rescans.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendPy = Join-Path $Root "backend\.venv\Scripts\python.exe"
$Backend = Join-Path $Root "backend"
$Frontend = Join-Path $Root "frontend"

function Wait-Http($Url, $Process) {
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        if ($Process -and $Process.HasExited) {
            throw "A service exited while starting at $Url"
        }
        try {
            Invoke-WebRequest -Uri $Url -TimeoutSec 2 -UseBasicParsing | Out-Null
            return
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    throw "Service did not become ready at $Url"
}

Push-Location $Backend
try {
    $runtime = & $BackendPy -c "from app.config import get_settings; from urllib.parse import urlsplit; s=get_settings(); u=urlsplit(s.aws_endpoint_url or ''); print(str(u.port or 80) if s.is_local_emulator else ('invalid' if s.aws_endpoint_url else 'aws'))"
    if ($LASTEXITCODE -ne 0 -or $runtime -eq "invalid") { throw "Check AWS_ENDPOINT_URL in .env." }
} finally {
    Pop-Location
}

try {
    if ($runtime -ne "aws") {
        $motoUrl = "http://127.0.0.1:$runtime"
        if (-not (Test-NetConnection -ComputerName 127.0.0.1 -Port ([int]$runtime) -InformationLevel Quiet -WarningAction SilentlyContinue)) {
            $moto = Start-Process -FilePath $BackendPy -ArgumentList "-m moto.server -H 127.0.0.1 -p $runtime" -WorkingDirectory $Backend -WindowStyle Hidden -PassThru
        }
        Wait-Http $motoUrl $moto
    }

    & $BackendPy (Join-Path $Backend "scripts\run_live_demo.py")
    if ($LASTEXITCODE -ne 0) { throw "The initial scan failed." }

    $api = Start-Process -FilePath $BackendPy -ArgumentList "-m uvicorn app.main:app --host 127.0.0.1 --port 8000" -WorkingDirectory $Backend -WindowStyle Hidden -PassThru
    $ui = Start-Process -FilePath "node.exe" -ArgumentList "node_modules/next/dist/bin/next start --hostname 127.0.0.1 --port 3000" -WorkingDirectory $Frontend -WindowStyle Hidden -PassThru
    Wait-Http "http://127.0.0.1:8000/api/health" $api
    Wait-Http "http://127.0.0.1:3000" $ui
    Write-Host "Dashboard http://127.0.0.1:3000"
    Write-Host "API docs http://127.0.0.1:8000/docs"
    [void](Read-Host "Press Enter to stop the services started by this script")
} finally {
    foreach ($process in @($ui, $api, $moto)) {
        if ($process -and -not $process.HasExited) {
            Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
        }
    }
}

