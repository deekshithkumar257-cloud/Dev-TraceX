@echo off
setlocal EnableDelayedExpansion

title TraceX Launcher

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

call "%SCRIPT_DIR%\start_eventlens.bat"
exit /b %ERRORLEVEL%
