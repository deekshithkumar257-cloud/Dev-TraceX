@echo off
setlocal EnableDelayedExpansion

title TraceX Frontend Dev Server

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

set "PATH=%ProgramFiles%\nodejs;%LOCALAPPDATA%\Programs\nodejs;%PATH%"

set "FRONTEND_PORT=5173"
if not "%~1"=="" set "FRONTEND_PORT=%~1"

echo =========================================================================
echo  TraceX Frontend Dev Server (Port %FRONTEND_PORT%)
echo =========================================================================

set "NPM_CMD="
where npm >nul 2>nul
if %ERRORLEVEL% equ 0 (
    for /f "delims=" %%I in ('where npm.cmd 2^>nul') do (
        if not defined NPM_CMD set "NPM_CMD=%%I"
    )
    if not defined NPM_CMD set "NPM_CMD=npm"
) else if exist "%ProgramFiles%\nodejs\npm.cmd" (
    set "NPM_CMD=%ProgramFiles%\nodejs\npm.cmd"
) else if exist "%LOCALAPPDATA%\Programs\nodejs\npm.cmd" (
    set "NPM_CMD=%LOCALAPPDATA%\Programs\nodejs\npm.cmd"
)

if not defined NPM_CMD (
    echo [ERROR] Node.js / npm was not found. Please install Node.js 18+.
    pause
    exit /b 1
)

if not exist "%SCRIPT_DIR%\frontend\node_modules" (
    echo [WARN] node_modules not found in frontend. Installing packages...
    cd /d "%SCRIPT_DIR%\frontend"
    call "!NPM_CMD!" install
)

:: Check port conflict
for /f "tokens=5" %%P in ('netstat -ano 2^>nul ^| findstr /R /C:":%FRONTEND_PORT% .*LISTENING"') do (
    echo [WARN] Port %FRONTEND_PORT% is already bound by PID %%P.
    echo Run stop_servers.bat if you wish to terminate previous server instances.
)

echo Starting Vite dev server on http://localhost:%FRONTEND_PORT% ...
cd /d "%SCRIPT_DIR%\frontend"
call "!NPM_CMD!" run dev -- --host 127.0.0.1 --port %FRONTEND_PORT%
pause
