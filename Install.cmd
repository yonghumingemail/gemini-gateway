@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
set "GW_SOURCE=%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "if ([IO.Path]::GetFullPath($env:GW_SOURCE).StartsWith([IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) { exit 42 }"
set "check_rc=%errorlevel%"
if "%check_rc%"=="42" (
    echo 请先将完整压缩包解压到临时目录以外，再双击 Install.cmd。
    pause
    exit /b 42
)
if not "%check_rc%"=="0" (
    echo PowerShell 启动检查失败（退出码 %check_rc%）。
    pause
    exit /b %check_rc%
)
pushd "%~dp0" || (pause & exit /b 1)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\setup.ps1" %*
set "rc=%errorlevel%"
popd
if not "%rc%"=="0" pause
exit /b %rc%
