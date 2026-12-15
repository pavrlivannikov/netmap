@echo off
chcp 65001 >nul
rem ── NetMap GUI launcher (Windows) ──────────────────────────────
rem Tries, in order:
rem   1. %APPDATA%\netmap\venv  (created by deploy\install-windows.ps1)
rem   2. python\dist\netmap-v*.exe (compiled portable build)
rem   3. system python

setlocal
set "SCRIPT_DIR=%~dp0"
set "PROJECT_DIR=%SCRIPT_DIR%.."
set "VENV_PY=%APPDATA%\netmap\venv\Scripts\pythonw.exe"

if exist "%VENV_PY%" (
    start "" "%VENV_PY%" "%PROJECT_DIR%\python\netmap_gui.py"
    exit /b 0
)

for %%f in ("%PROJECT_DIR%\python\dist\netmap-v*.exe") do (
    start "" "%%f"
    exit /b 0
)

where pythonw >nul 2>&1
if %errorlevel% equ 0 (
    start "" pythonw "%PROJECT_DIR%\python\netmap_gui.py"
    exit /b 0
)

where python >nul 2>&1
if %errorlevel% equ 0 (
    start "" python "%PROJECT_DIR%\python\netmap_gui.py"
    exit /b 0
)

echo [ERROR] Neither NetMap venv nor Python found.
echo         Run deploy\install-windows.ps1 first, or install Python 3.10+.
pause
