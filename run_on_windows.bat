@echo off
REM ==============================================================================
REM run_on_windows.bat - Windows Launcher for SSH & Telnet Security Monitor
REM ==============================================================================

set SCRIPT_DIR=%~dp0
cd /d "%SCRIPT_DIR%"

where bash >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    bash monitor.sh %*
    goto end
)

if exist "%USERPROFILE%\.gemini\antigravity\bin\bash.exe" (
    "%USERPROFILE%\.gemini\antigravity\bin\bash.exe" monitor.sh %*
    goto end
)

if exist "C:\Program Files\Git\bin\bash.exe" (
    "C:\Program Files\Git\bin\bash.exe" monitor.sh %*
    goto end
)

echo [ERROR] Bash environment not found on PATH.
echo Please ensure Git Bash, WSL, or BusyBox is available.
pause

:end
