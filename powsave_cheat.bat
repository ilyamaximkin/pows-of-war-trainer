@echo off
chcp 65001 >nul
title Pawns of War - Cheat (save + live)
setlocal

set "DIR=%~dp0"
set "SAVE=%USERPROFILE%\AppData\LocalLow\FLARE\Pawns OF WAR\save_file"
set "PY=C:\Users\Luna\AppData\Local\Programs\Python\Python312\python.exe"
set "SCRIPT=%DIR%powsave_cheat.py"
set "CFG=%DIR%cheat_config.json"

if not exist "%PY%" set "PY=python"
if not exist "%CFG%" (
    echo [ERROR] cheat_config.json not found next to this bat.
    pause
    exit /b 1
)

echo ============================================================
echo   Pawns of War - cheat menu
echo   Config: %CFG%
echo ============================================================
echo   [1] Save stats   - pawn EVA/stats, currency, weapon level
echo       (save_file edit, game will be CLOSED automatically)
echo   [2] Live weapons - damage / range / accuracy / fire rate
echo       (memory patch, game must be RUNNING)
echo   [3] Both         - save stats, launch game, then live patch
echo ============================================================
set /p MODE="Choose [1/2/3]: "

if /i "%MODE%"=="1" goto SAVE
if /i "%MODE%"=="2" goto LIVE
if /i "%MODE%"=="3" goto BOTH
goto END

:SAVE
echo.
echo [*] Closing game if running...
taskkill /IM "Pawns OF WAR.exe" /F >nul 2>&1
timeout /t 3 /nobreak >nul
echo [*] Patching save...
"%PY%" "%SCRIPT%" save "%SAVE%"
goto END

:LIVE
echo.
echo [*] Patching weapon stats in game memory...
"%PY%" "%SCRIPT%" live "%SAVE%"
goto END

:BOTH
echo.
echo [*] Step 1/3: closing game and patching save...
taskkill /IM "Pawns OF WAR.exe" /F >nul 2>&1
timeout /t 3 /nobreak >nul
"%PY%" "%SCRIPT%" save "%SAVE%"
if errorlevel 1 goto END
echo.
echo [*] Step 2/3: launching game via Steam...
start "" "steam://rungameid/3509740"
echo [*] Waiting 75 seconds for the game to load...
timeout /t 75 /nobreak >nul
echo.
echo [*] Step 3/3: patching weapon stats in memory...
"%PY%" "%SCRIPT%" live "%SAVE%"
goto END

:END
echo.
pause
