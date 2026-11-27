@echo off
setlocal EnableDelayedExpansion

title TraceX Dependency Installer

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

set "PATH=%LOCALAPPDATA%\Programs\Python\Python311;%LOCALAPPDATA%\Programs\Python\Python312;%ProgramFiles%\Python311;%ProgramFiles%\Python312;%ProgramFiles%\nodejs;%LOCALAPPDATA%\Programs\nodejs;%PATH%"

echo =========================================================================
echo  TraceX Dependency Verification ^& Installer
echo =========================================================================
echo.

:: Detect virtual environment or Python
set "PYTHON_EXE="
if exist "%SCRIPT_DIR%\backend\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%SCRIPT_DIR%\backend\.venv\Scripts\python.exe"
) else if exist "%SCRIPT_DIR%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%SCRIPT_DIR%\.venv\Scripts\python.exe"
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
    )
)

if not defined PYTHON_EXE (
    echo [ERROR] Python 3.11+ is required but not found.
    pause
    exit /b 1
)

:: Detect npm (.cmd on Windows so %~dp0 resolves Node's install directory)
set "NPM_CMD="
where npm.cmd >nul 2>nul
if %ERRORLEVEL% equ 0 (
    for /f "delims=" %%I in ('where npm.cmd 2^>nul') do (
        if not defined NPM_CMD set "NPM_CMD=%%I"
    )
) else if exist "%ProgramFiles%\nodejs\npm.cmd" (
    set "NPM_CMD=%ProgramFiles%\nodejs\npm.cmd"
) else if exist "%LOCALAPPDATA%\Programs\nodejs\npm.cmd" (
    set "NPM_CMD=%LOCALAPPDATA%\Programs\nodejs\npm.cmd"
)

if not defined NPM_CMD (
    echo [ERROR] Node.js / npm is required but not found.
    if not defined TRACEX_NO_PAUSE pause
    exit /b 1
)
echo [OK] Using Python: !PYTHON_EXE!
echo [OK] Using npm: !NPM_CMD!
echo.

set "INSTALL_ERR=0"
echo [1/2] Installing Backend Dependencies (pip install -r backend/requirements.txt)...
"!PYTHON_EXE!" -m pip install -r "%SCRIPT_DIR%\backend\requirements.txt"
if !ERRORLEVEL! neq 0 (
    echo [ERROR] Backend dependency installation failed.
    set "INSTALL_ERR=1"
) else (
    echo [OK] Backend dependencies installed successfully.
)

echo.
echo [2/2] Installing Frontend Dependencies (npm install in frontend/)...
cd /d "%SCRIPT_DIR%\frontend"
call "!NPM_CMD!" install
if !ERRORLEVEL! neq 0 (
    echo [ERROR] Frontend npm installation failed.
    set "INSTALL_ERR=1"
) else (
    echo [OK] Frontend dependencies installed successfully.
)

cd /d "%SCRIPT_DIR%"
echo.
if "!INSTALL_ERR!"=="1" (
    echo =========================================================================
    echo  Dependency installation failed. Please review errors above.
    echo =========================================================================
    if not defined TRACEX_NO_PAUSE pause
    exit /b 1
)
echo =========================================================================
echo  All dependencies have been verified.
echo  You can now start the application using: start_eventlens.bat
echo =========================================================================
if not defined TRACEX_NO_PAUSE pause
exit /b 0
