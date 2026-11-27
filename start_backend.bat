@echo off
setlocal EnableDelayedExpansion

title TraceX Backend Server

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

set "PATH=%LOCALAPPDATA%\Programs\Python\Python311;%LOCALAPPDATA%\Programs\Python\Python312;%ProgramFiles%\Python311;%ProgramFiles%\Python312;%PATH%"

set "BACKEND_PORT=8000"
if not "%~1"=="" set "BACKEND_PORT=%~1"

echo =========================================================================
echo  TraceX Backend Server Launcher (Port %BACKEND_PORT%)
echo =========================================================================

set "PYTHON_EXE="
where uv >nul 2>nul
if %ERRORLEVEL% equ 0 (
    set "USE_UV=1"
    set "PYTHON_EXE=uv run python"
) else (
    set "USE_UV=0"
    where python >nul 2>nul
    if %ERRORLEVEL% equ 0 (
        for /f "delims=" %%I in ('where python') do (
            if not defined PYTHON_EXE set "PYTHON_EXE=%%I"
        )
    ) else if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
        set "PYTHON_EXE=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    ) else (
        where py >nul 2>nul
        if %ERRORLEVEL% equ 0 set "PYTHON_EXE=py -3"
    )
)

if not defined PYTHON_EXE (
    echo [ERROR] Python was not found. Please install Python 3.11+.
    pause
    exit /b 1
)

:: Check port conflict
for /f "tokens=5" %%P in ('netstat -ano 2^>nul ^| findstr /R /C:":%BACKEND_PORT% .*LISTENING"') do (
    echo [WARN] Port %BACKEND_PORT% is already bound by PID %%P.
    echo Run stop_servers.bat if you wish to terminate previous server instances.
)

echo Starting FastAPI with Uvicorn on http://127.0.0.1:%BACKEND_PORT% ...
cd /d "%SCRIPT_DIR%\backend"
if "%USE_UV%"=="1" (
    uv run uvicorn main:app --host 127.0.0.1 --port %BACKEND_PORT% --reload
) else (
    "!PYTHON_EXE!" -m uvicorn main:app --host 127.0.0.1 --port %BACKEND_PORT% --reload
)
pause
