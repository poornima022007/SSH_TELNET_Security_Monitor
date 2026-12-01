@echo off
setlocal enabledelayedexpansion

REM ==============================================================================
REM Linux-Based SSH and Telnet Security Monitoring System
REM Cybersecurity SOC Web Dashboard Launcher (Windows)
REM Author: Antigravity Autonomous Security Developer
REM Bennett University | CSET-213 Mini-Project
REM ==============================================================================

title DEFENSE-SOC Security Operations Center Dashboard - Port 5000
color 0B

set SCRIPT_DIR=%~dp0
cd /d "%SCRIPT_DIR%"

echo ================================================================================
echo   DEFENSE-SOC: CYBERSECURITY MONITORING WEB DASHBOARD
echo   Bennett University - CSET-213 Linux & Shell Programming Mini-Project
echo ================================================================================
echo.

REM 1. Locate working Python environment
set PYTHON_BIN=

if exist "%SCRIPT_DIR%python\python.exe" (
    set "PYTHON_BIN=%SCRIPT_DIR%python\python.exe"
    echo [*] Using portable project Python runtime: python\python.exe
    goto check_flask
)

where python >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    set "PYTHON_BIN=python"
    echo [*] Using system PATH Python runtime.
    goto check_flask
)

where py >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    set "PYTHON_BIN=py -3"
    echo [*] Using Windows Python Launcher (py -3).
    goto check_flask
)

echo [ERROR] No compatible Python 3 installation detected.
echo Please ensure Python 3.8+ is installed or portable runtime is present in python\
pause
exit /b 1

:check_flask
REM 2. Verify Flask availability
echo [*] Checking Flask dependency...
"%PYTHON_BIN%" -c "import flask" >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo [!] Flask not found. Attempting automatic installation from requirements.txt...
    "%PYTHON_BIN%" -m pip install -r "%SCRIPT_DIR%requirements.txt"
    if %ERRORLEVEL% NEQ 0 (
        echo [ERROR] Failed to install Flask. Please run: pip install -r requirements.txt
        pause
        exit /b 1
    )
)

echo [OK] Flask environment verified.
echo.
echo ================================================================================
echo   STARTING DEFENSE-SOC WEB SERVER
echo   Local Dashboard URL: http://127.0.0.1:5000
echo   Security Boundary   : Bound to Localhost Only (No Public Exposure)
echo   Press Ctrl+C in this terminal to stop the web server.
echo ================================================================================
echo.

REM Launch browser in background after 2 seconds
start "" cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:5000"

REM Launch Web Server
"%PYTHON_BIN%" "%SCRIPT_DIR%web_ui\app.py"

pause
