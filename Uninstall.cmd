@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
set "GW_TMP_SETUP=%TEMP%\gw-uninstall-setup.ps1"
copy /y "%~dp0setup.ps1" "%GW_TMP_SETUP%" >nul || (pause & exit /b 1)
cd /d "%TEMP%" || (del /f /q "%GW_TMP_SETUP%" >nul 2>nul & pause & exit /b 1)
(
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%GW_TMP_SETUP%" -Uninstall
    if errorlevel 1 (
        del /f /q "%GW_TMP_SETUP%" >nul 2>nul
        pause
        exit /b 1
    )
    del /f /q "%GW_TMP_SETUP%" >nul 2>nul
    exit /b 0
)
