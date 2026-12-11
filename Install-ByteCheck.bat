@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

if exist "%SCRIPT_DIR%\bytecheck.exe" (
    "%SCRIPT_DIR%\bytecheck.exe" --install
) else (
    python "%SCRIPT_DIR%\scripts\bytecheck.py" --install
)
pause
