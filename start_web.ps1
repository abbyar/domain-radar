# Start Domain Radar Web UI (for FlyEnv reverse proxy https://domain-radar.test)
Set-Location -Path $PSScriptRoot

$pythonExe = if (Test-Path ".\venv\Scripts\python.exe") { ".\venv\Scripts\python.exe" } else { "python" }

Write-Host "[*] Starting Domain Radar Web UI..." -ForegroundColor Cyan
& $pythonExe app.py
