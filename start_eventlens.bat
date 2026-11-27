@echo off
setlocal EnableDelayedExpansion

title TraceX - Cybersecurity Incident Correlation System

echo =========================================================================
echo    TraceX - Cybersecurity Incident Correlation ^& Visualization System
echo    "Evidence First. Human Guided. Defensive by Design."
echo =========================================================================
echo.

:: 1. Resolve repository root directory
set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

:: Extend PATH with standard installation locations
set "PATH=%LOCALAPPDATA%\Programs\Python\Python311;%LOCALAPPDATA%\Programs\Python\Python312;%ProgramFiles%\Python311;%ProgramFiles%\Python312;%ProgramFiles%\nodejs;%LOCALAPPDATA%\Programs\nodejs;%PATH%"

set "BACKEND_PORT=8000"
set "FRONTEND_PORT=5173"

:: 2. Verify backend directory and entry point
if not exist "%SCRIPT_DIR%\backend\main.py" (
    echo [ERROR] Backend entry point not found at:
    echo         "%SCRIPT_DIR%\backend\main.py"
    echo Please run this script from the repository root.
    echo.
    exit /b 1
)

:: 3. Verify frontend directory and package manifest
if not exist "%SCRIPT_DIR%\frontend\package.json" (
    echo [ERROR] Frontend manifest not found at:
    echo         "%SCRIPT_DIR%\frontend\package.json"
    echo Please run this script from the repository root.
    echo.
    exit /b 1
)

:: 4. Detect virtual environment, uv, or Python interpreter
set "PYTHON_EXE="
set "USE_UV=0"
if exist "%SCRIPT_DIR%\backend\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%SCRIPT_DIR%\backend\.venv\Scripts\python.exe"
    echo [OK] Detected backend virtual environment
) else if exist "%SCRIPT_DIR%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%SCRIPT_DIR%\.venv\Scripts\python.exe"
    echo [OK] Detected repository virtual environment
) else (
    where uv >nul 2>nul
    if !ERRORLEVEL! equ 0 (
        set "USE_UV=1"
        set "PYTHON_EXE=uv run python"
        echo [OK] Detected tool: uv
    ) else (
        where python >nul 2>nul
        if !ERRORLEVEL! equ 0 (
            for /f "delims=" %%I in ('where python') do (
                if not defined PYTHON_EXE set "PYTHON_EXE=%%I"
            )
        ) else if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
            set "PYTHON_EXE=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
        ) else if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" (
            set "PYTHON_EXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
        ) else (
            where py >nul 2>nul
            if !ERRORLEVEL! equ 0 (
                set "PYTHON_EXE=py -3"
            )
        )
    )
)

if not defined PYTHON_EXE (
    echo [ERROR] Python 3.11+ is not found on PATH or in standard directories.
    echo Please install Python 3.11+ from https://www.python.org/downloads/
    echo and ensure "Add Python to PATH" is checked during installation.
    echo.
    exit /b 1
)
echo [OK] Using Python interpreter: !PYTHON_EXE!

if "%USE_UV%"=="0" (
    "!PYTHON_EXE!" -c "import uvicorn, fastapi" >nul 2>nul
    if !ERRORLEVEL! neq 0 (
        echo [ERROR] Selected Python interpreter lacks required backend packages (uvicorn/fastapi^).
        echo Please run install_dependencies.bat or activate the target virtual environment.
        echo.
        exit /b 1
    )
)

:: 5. Detect Node.js and npm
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
    echo [ERROR] Node.js / npm is not found on PATH or in standard directories.
    echo Please install Node.js 18+ from https://nodejs.org/
    echo.
    exit /b 1
)
echo [OK] Using npm executable: !NPM_CMD!

:: 6. Check node_modules
if not exist "%SCRIPT_DIR%\frontend\node_modules" (
    echo.
    echo [WARN] frontend/node_modules not found. Installing frontend dependencies...
    cd /d "%SCRIPT_DIR%\frontend"
    call "!NPM_CMD!" install
    if !ERRORLEVEL! neq 0 (
        echo [ERROR] Failed to install frontend dependencies.
        cd /d "%SCRIPT_DIR%"
        exit /b 1
    )
    cd /d "%SCRIPT_DIR%"
    echo [OK] Frontend dependencies installed.
)

:: 7. Prevent duplicate server processes on ports 8000 and 5173
set "BACKEND_PID="
set "FRONTEND_PID="
for /f "tokens=5" %%P in ('netstat -ano 2^>nul ^| findstr /R /C:":%BACKEND_PORT% .*LISTENING"') do (
    if not "%%P"=="0" if not defined BACKEND_PID set "BACKEND_PID=%%P"
)
for /f "tokens=5" %%P in ('netstat -ano 2^>nul ^| findstr /R /C:":%FRONTEND_PORT% .*LISTENING"') do (
    if not "%%P"=="0" if not defined FRONTEND_PID set "FRONTEND_PID=%%P"
)

if defined BACKEND_PID if defined FRONTEND_PID (
    echo [INFO] TraceX ports %BACKEND_PORT% ^(PID !BACKEND_PID!^) and %FRONTEND_PORT% ^(PID !FRONTEND_PID!^) are already listening.
    echo        Skipping duplicate server launch. Run stop_servers.bat to restart cleanly.
    if not defined TRACEX_NO_BROWSER explorer "http://localhost:%FRONTEND_PORT%/" 2>nul
    exit /b 0
)

if defined BACKEND_PID (
    echo [ERROR] Port %BACKEND_PORT% is already in use by PID !BACKEND_PID!, while port %FRONTEND_PORT% is free.
    echo         Run stop_servers.bat before starting TraceX to avoid duplicate or mismatched servers.
    exit /b 1
)

if defined FRONTEND_PID (
    echo [ERROR] Port %FRONTEND_PORT% is already in use by PID !FRONTEND_PID!, while port %BACKEND_PORT% is free.
    echo         Run stop_servers.bat before starting TraceX to avoid duplicate or mismatched servers.
    exit /b 1
)

echo.
echo =========================================================================
echo  Launching TraceX Application Services...
echo =========================================================================

:: 8. Launch Backend in separate console window
echo [1/2] Starting FastAPI Backend on http://127.0.0.1:%BACKEND_PORT% ...
if "%USE_UV%"=="1" (
    start "TraceX Backend (Port %BACKEND_PORT%)" /D "%SCRIPT_DIR%\backend" cmd /k "title TraceX Backend (Port %BACKEND_PORT%) && uv run uvicorn main:app --host 127.0.0.1 --port %BACKEND_PORT%"
) else (
    start "TraceX Backend (Port %BACKEND_PORT%)" /D "%SCRIPT_DIR%\backend" cmd /k "title TraceX Backend (Port %BACKEND_PORT%) && "!PYTHON_EXE!" -m uvicorn main:app --host 127.0.0.1 --port %BACKEND_PORT%"
)

:: Portable wait (never fails on redirected input)
ping 127.0.0.1 -n 4 >nul

:: 9. Launch Frontend in separate console window
echo [2/2] Starting React Vite Frontend on http://localhost:%FRONTEND_PORT% ...
start "TraceX Frontend (Port %FRONTEND_PORT%)" /D "%SCRIPT_DIR%\frontend" cmd /k "title TraceX Frontend (Port %FRONTEND_PORT%) && call "!NPM_CMD!" run dev -- --host 127.0.0.1 --port %FRONTEND_PORT%"

ping 127.0.0.1 -n 4 >nul

:: 10. Verify backend health
echo [VERIFICATION] Probing backend health endpoint at http://127.0.0.1:%BACKEND_PORT%/api/health ...
"!PYTHON_EXE!" -c "import urllib.request, json; res = urllib.request.urlopen('http://127.0.0.1:%BACKEND_PORT%/api/health', timeout=3); data = json.loads(res.read().decode()); print('  [PASS] Backend health verified: ' + data.get('status', 'OK'))" 2>nul
if %ERRORLEVEL% equ 0 (
    echo   [OK] Backend is responsive and ready.
) else (
    echo   [INFO] Backend is still initializing; it will be ready in a moment.
)

echo.
echo =========================================================================
echo  TraceX is running!
echo    - Frontend UI: http://localhost:%FRONTEND_PORT%/
echo    - Backend API: http://127.0.0.1:%BACKEND_PORT%/api/health
echo    - Swagger Docs: http://127.0.0.1:%BACKEND_PORT%/docs
echo.
echo  To safely stop servers, run: stop_servers.bat
echo =========================================================================
echo.

:: Open default browser unless suppressed for automated CLI tests
if not defined TRACEX_NO_BROWSER explorer "http://localhost:%FRONTEND_PORT%/" 2>nul
exit /b 0
