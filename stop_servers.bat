@echo off
setlocal EnableDelayedExpansion

title Stop TraceX Servers

echo =========================================================================
echo  TraceX Server Shutdown Utility (Port-Targeted)
echo =========================================================================
echo.
echo Scanning for listening processes on ports 8000, 8001, 5173, 5174...

set "FOUND_PID=0"

for %%P in (8000 8001 5173 5174) do (
    for /f "tokens=5" %%I in ('netstat -ano 2^>nul ^| findstr /R /C:":%%P .*LISTENING"') do (
        set "PID=%%I"
        if defined PID (
            if not "!PID!"=="0" (
                echo [FOUND] Port %%P is occupied by process PID !PID!
                echo         Terminating PID !PID! ...
                taskkill /F /PID !PID! >nul 2>&1
                if !ERRORLEVEL! equ 0 (
                    echo         [OK] Process PID !PID! on port %%P stopped successfully.
                ) else (
                    echo         [INFO] Process PID !PID! already exited or access denied.
                )
                set "FOUND_PID=1"
            )
        )
    )
)

echo.
if "!FOUND_PID!"=="0" (
    echo [INFO] No active servers found listening on ports 8000, 8001, 5173, or 5174.
) else (
    echo [OK] All targeted server processes have been stopped.
)

echo =========================================================================
ping 127.0.0.1 -n 3 >nul
exit /b 0
