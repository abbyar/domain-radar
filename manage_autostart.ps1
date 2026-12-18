param(
    [ValidateSet("install", "uninstall", "start", "stop", "restart", "status")]
    [string]$Action = "status"
)

$ErrorActionPreference = "Stop"

$AppDir = $PSScriptRoot
$TaskName = "DomainRadarWebUI"
$StartupDir = [Environment]::GetFolderPath("Startup")
$ShortcutPath = Join-Path $StartupDir "$TaskName.lnk"
$BgScript = Join-Path $AppDir "run_web_bg.py"
$PidFile = Join-Path $AppDir ".web.pid"
$Port = 5001

# Read configured port from config.yaml if available
$ConfigPath = Join-Path $AppDir "config.yaml"
if (Test-Path $ConfigPath) {
    $portMatch = Select-String -Path $ConfigPath -Pattern '^\s*port\s*:\s*(\d+)' | Select-Object -First 1
    if ($portMatch) {
        $Port = [int]$portMatch.Matches[0].Groups[1].Value
    }
}

function Get-PythonwPath {
    $venvPythonw = Join-Path $AppDir "venv\Scripts\pythonw.exe"
    if (Test-Path $venvPythonw) { return $venvPythonw }

    $cmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $pyCmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($pyCmd) {
        $candidate = Join-Path (Split-Path $pyCmd.Source -Parent) "pythonw.exe"
        if (Test-Path $candidate) { return $candidate }
    }
    throw "pythonw.exe tidak ditemukan. Pastikan Python terinstal di PATH."
}

function Get-RunningPid {
    if (Test-Path $PidFile) {
        $raw = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($raw -match '^\d+$') {
            $proc = Get-Process -Id ([int]$raw) -ErrorAction SilentlyContinue
            if ($proc) { return $proc.Id }
        }
    }
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($conn) { return $conn.OwningProcess }
    return $null
}

function Start-DomainRadar {
    $existing = Get-RunningPid
    if ($existing) {
        Write-Host "[OK] Domain Radar sudah berjalan di background (PID: $existing, port: $Port)." -ForegroundColor Green
        return
    }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Start-ScheduledTask -TaskName $TaskName
    } else {
        $pythonw = Get-PythonwPath
        Start-Process -FilePath $pythonw -ArgumentList "`"$BgScript`"" -WorkingDirectory $AppDir -WindowStyle Hidden
    }
    Start-Sleep -Seconds 2
    $running = Get-RunningPid
    if ($running) {
        Write-Host "[OK] Domain Radar berhasil dijalankan di background (PID: $running, port: $Port)." -ForegroundColor Green
    } else {
        Write-Host "[WARN] Proses belum terdeteksi di port $Port. Cek log: $AppDir\web.log" -ForegroundColor Yellow
    }
}

function Stop-DomainRadar {
    $running = Get-RunningPid
    if (-not $running) {
        Write-Host "[INFO] Domain Radar tidak sedang berjalan." -ForegroundColor Cyan
        if (Test-Path $PidFile) { Remove-Item $PidFile -Force -ErrorAction SilentlyContinue }
        return
    }
    Stop-Process -Id $running -Force -ErrorAction SilentlyContinue
    if (Test-Path $PidFile) { Remove-Item $PidFile -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    Write-Host "[OK] Domain Radar (PID: $running) telah dihentikan." -ForegroundColor Green
}

function Install-Autostart {
    $pythonw = Get-PythonwPath
    $installedVia = $null

    # Try Windows Task Scheduler first (supports clean management without admin if allowed)
    try {
        $taskAction = New-ScheduledTaskAction -Execute $pythonw -Argument "`"$BgScript`"" -WorkingDirectory $AppDir
        $taskTrigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
        $taskSettings = New-ScheduledTaskSettingsSet `
            -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries `
            -ExecutionTimeLimit ([TimeSpan]::Zero) `
            -RestartCount 3 `
            -RestartInterval (New-TimeSpan -Minutes 1)

        Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $taskAction `
            -Trigger $taskTrigger `
            -Settings $taskSettings `
            -Description "Auto-start Domain Radar Web UI in background for FlyEnv (https://domain-radar.test)" `
            -Force | Out-Null

        # Remove Startup shortcut if previously created to avoid duplicate triggers
        if (Test-Path $ShortcutPath) { Remove-Item $ShortcutPath -Force -ErrorAction SilentlyContinue }
        $installedVia = "Task Scheduler ($TaskName)"
    } catch {
        # Fallback to Windows Startup folder shortcut (works without UAC)
        $wsh = New-Object -ComObject WScript.Shell
        $shortcut = $wsh.CreateShortcut($ShortcutPath)
        $shortcut.TargetPath = $pythonw
        $shortcut.Arguments = "`"$BgScript`""
        $shortcut.WorkingDirectory = $AppDir
        $shortcut.WindowStyle = 7
        $shortcut.Description = "Domain Radar Web UI (Background)"
        $shortcut.Save()
        $installedVia = "Startup Folder ($ShortcutPath)"
    }

    Write-Host "[OK] Auto-start terpasang via: $installedVia" -ForegroundColor Green
    Start-DomainRadar
}

function Uninstall-Autostart {
    Stop-DomainRadar

    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "[OK] Scheduled Task '$TaskName' dihapus." -ForegroundColor Green
    }
    if (Test-Path $ShortcutPath) {
        Remove-Item $ShortcutPath -Force
        Write-Host "[OK] Startup shortcut '$ShortcutPath' dihapus." -ForegroundColor Green
    }
}

function Show-Status {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $hasShortcut = Test-Path $ShortcutPath
    $running = Get-RunningPid

    Write-Host "=== Domain Radar Background Status ===" -ForegroundColor Cyan
    if ($task) {
        Write-Host "Auto-start : Aktif (Task Scheduler: $TaskName, State: $($task.State))" -ForegroundColor Green
    } elseif ($hasShortcut) {
        Write-Host "Auto-start : Aktif (Startup Folder: $ShortcutPath)" -ForegroundColor Green
    } else {
        Write-Host "Auto-start : Belum terpasang" -ForegroundColor Yellow
    }

    if ($running) {
        Write-Host "Service    : Running (PID: $running, Port: $Port)" -ForegroundColor Green
    } else {
        Write-Host "Service    : Stopped (Port: $Port)" -ForegroundColor Yellow
    }
    Write-Host "Log file   : $(Join-Path $AppDir 'web.log')"
}

switch ($Action) {
    "install"   { Install-Autostart }
    "uninstall" { Uninstall-Autostart }
    "start"     { Start-DomainRadar }
    "stop"      { Stop-DomainRadar }
    "restart"   { Stop-DomainRadar; Start-DomainRadar }
    "status"    { Show-Status }
}
