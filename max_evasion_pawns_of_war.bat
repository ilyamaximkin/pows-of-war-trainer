@echo off
chcp 65001 >nul
title Pawns of War - Max EVA
setlocal

set "SAVE=%USERPROFILE%\AppData\LocalLow\FLARE\Pawns OF WAR\save_file"
set "PY=C:\Users\Luna\AppData\Local\Programs\Python\Python312\python.exe"
set "SCRIPT=%~dp0powsave_patch.py"

if not exist "%SAVE%" (
    echo [ERROR] Save file not found:
    echo   %SAVE%
    pause
    exit /b 1
)

if not exist "%PY%" set "PY=python"

REM --- close the game if it is running (it would overwrite the save on exit) ---
tasklist /FI "IMAGENAME eq Pawns OF WAR.exe" 2>nul | find /I "Pawns OF WAR.exe" >nul
if %errorlevel%==0 (
    echo [*] Game is running - closing it...
    taskkill /IM "Pawns OF WAR.exe" /F >nul 2>&1
    timeout /t 3 /nobreak >nul
)

echo [*] Patching save: %SAVE%
"%PY%" "%SCRIPT%" "%SAVE%"
if errorlevel 1 (
    echo.
    echo [ERROR] Patch failed. Your save was NOT modified.
    pause
    exit /b 1
)

echo.
echo [OK] Done. Launch the game and check pawn stats - EVA should be 100%%.
echo     Backup of the old save was created next to save_file ^(save_file.bak_eva_*^).
pause
