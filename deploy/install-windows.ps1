<#──────────────────────────────────────────────────────────────────
 NetMap — Windows installer / service registration

 Usage (PowerShell, run as normal user or admin):
   .\install-windows.ps1                 # install deps + venv
   .\install-windows.ps1 -RegisterTask   # + register Task Scheduler job (every 5 min)
   .\install-windows.ps1 -Unregister     # remove the scheduled task
   .\install-windows.ps1 -WithGui        # + optional PyQt6 GUI dependencies

 What it does:
   1. Checks Python 3.10+ in PATH (or py launcher).
   2. Creates a virtual environment in %APPDATA%\netmap\venv
      (outside the project dir → survives project moves, no long paths).
   3. Installs requirements.txt; netifaces is best-effort (Win32 fallback exists).
   4. Optionally registers "NetMap Monitor" scheduled task with dynamic paths
      (no hardcoded C:\Users\... anywhere).
 ──────────────────────────────────────────────────────────────────#>

[CmdletBinding()]
param(
    [switch]$RegisterTask,
    [switch]$Unregister,
    [switch]$WithGui,
    [int]$IntervalMinutes = 5
)

$ErrorActionPreference = "Stop"

# ── Paths (all dynamic — never hardcode the user profile) ────────
$ScriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
$PythonDir  = Join-Path $ProjectDir "python"
$MonitorPs1 = Join-Path $ScriptDir "netmap-monitor.ps1"

$AppDir     = Join-Path $env:APPDATA "netmap"
$VenvDir    = Join-Path $AppDir "venv"
$VenvPy     = Join-Path $VenvDir "Scripts\python.exe"
$LogFile    = Join-Path $AppDir "install.log"

New-Item -ItemType Directory -Force -Path $AppDir | Out-Null

function Write-Log {
    param([string]$Message)
    $line = "[{0:yyyy-MM-dd HH:mm:ss}] {1}" -f (Get-Date), $Message
    Write-Host $line
    try { Add-Content -Path $LogFile -Value $line -Encoding UTF8 } catch {}
}

# ── Unregister mode ──────────────────────────────────────────────
if ($Unregister) {
    Unregister-ScheduledTask -TaskName "NetMap Monitor" -Confirm:$false -ErrorAction SilentlyContinue
    Write-Log "Scheduled task 'NetMap Monitor' removed."
    exit 0
}

# ── 1. Find Python 3.10+ ─────────────────────────────────────────
$PythonExe = $null
foreach ($candidate in @("python", "python3")) {
    $found = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($found) {
        $ver = & $found.Source -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
        if ($ver -and [version]$ver -ge [version]"3.10") { $PythonExe = $found.Source; break }
    }
}
if (-not $PythonExe -and (Get-Command py -ErrorAction SilentlyContinue)) {
    $ver = & py -3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
    if ($ver -and [version]$ver -ge [version]"3.10") { $PythonExe = "py -3" }
}
if (-not $PythonExe) {
    Write-Log "ERROR: Python 3.10+ not found. Install from https://www.python.org/downloads/ and tick 'Add to PATH'."
    exit 1
}
Write-Log "Using Python: $PythonExe"

# ── 2. Virtual environment ───────────────────────────────────────
if (-not (Test-Path $VenvPy)) {
    Write-Log "Creating venv in $VenvDir ..."
    Invoke-Expression "$PythonExe -m venv `"$VenvDir`""
    if (-not (Test-Path $VenvPy)) {
        Write-Log "ERROR: venv creation failed."
        exit 1
    }
} else {
    Write-Log "venv already exists: $VenvDir"
}

# ── 3. Dependencies ──────────────────────────────────────────────
Write-Log "Upgrading pip..."
& $VenvPy -m pip install --upgrade pip --quiet 2>$null

Write-Log "Installing core requirements..."
& $VenvPy -m pip install -r (Join-Path $PythonDir "requirements.txt") --quiet
if ($LASTEXITCODE -ne 0) {
    Write-Log "WARN: some requirements failed; retrying one-by-one..."
    foreach ($pkg in @("pysnmp", "paramiko", "fastapi", "uvicorn")) {
        & $VenvPy -m pip install $pkg --quiet
        if ($LASTEXITCODE -ne 0) { Write-Log "WARN: $pkg failed to install." }
    }
}

# netifaces — optional (needs compiler or wheel); Win32 API fallback exists
Write-Log "Installing optional netifaces (best effort)..."
& $VenvPy -m pip install --only-binary=:all: netifaces --quiet 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Log "INFO: netifaces skipped — built-in Win32 API / netsh / ipconfig fallback will be used."
}

if ($WithGui) {
    Write-Log "Installing optional PyQt6 GUI dependencies..."
    & $VenvPy -m pip install PyQt6 --quiet
    & $VenvPy -m pip install PyQt6-Frameless-Window qtawesome --quiet 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Log "INFO: PyQt6-Frameless-Window / qtawesome skipped (optional styling packages)."
    }
}

# ── 4. Smoke test ────────────────────────────────────────────────
Write-Log "Verifying imports..."
Push-Location $PythonDir
try {
    & $VenvPy -c "import netmap_scanner, netmap_monitor, netmap_alerts, netmap_config; print('core OK')"
    if ($LASTEXITCODE -ne 0) { throw "core import test failed" }
} finally {
    Pop-Location
}

# ── 5. Scheduled task (dynamic paths) ────────────────────────────
if ($RegisterTask) {
    Write-Log "Registering scheduled task 'NetMap Monitor' (every $IntervalMinutes min)..."

    $Action = New-ScheduledTaskAction `
        -Execute "powershell.exe" `
        -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$MonitorPs1`""

    $Trigger = New-ScheduledTaskTrigger `
        -Once `
        -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes) `
        -RepetitionDuration ([TimeSpan]::MaxValue)

    $Principal = New-ScheduledTaskPrincipal `
        -UserId "$env:USERDOMAIN\$env:USERNAME" `
        -LogonType Interactive `
        -RunLevel Limited

    $Settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew

    Register-ScheduledTask `
        -TaskName "NetMap Monitor" `
        -Action $Action `
        -Trigger $Trigger `
        -Principal $Principal `
        -Settings $Settings `
        -Description "NetMap network change monitor — every $IntervalMinutes minutes" `
        -Force | Out-Null

    Write-Log "Task registered. Manage: Get-ScheduledTask -TaskName 'NetMap Monitor'"
}

Write-Log ""
Write-Log "=== Installation complete ==="
Write-Log "  venv      : $VenvPy"
Write-Log "  app data  : $AppDir"
Write-Log "  config    : $(Join-Path $AppDir 'netmap_config.json') (created on first run)"
Write-Log ""
Write-Log "Quick start:"
Write-Log "  GUI       : $VenvPy $(Join-Path $PythonDir 'netmap_gui.py')"
Write-Log "  Web UI    : $VenvPy $(Join-Path $PythonDir 'netmap_web.py') --port 8080"
Write-Log "  CLI scan  : $VenvPy $(Join-Path $PythonDir 'netmap_scanner.py') --quick"
Write-Log "  EXE build : run python\build_exe.bat"
