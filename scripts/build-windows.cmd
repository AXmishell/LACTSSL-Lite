@echo off
chcp 65001 >nul
setlocal

where pwsh >nul 2>nul
if errorlevel 1 (
    echo 错误: 未找到 PowerShell 7 ^(pwsh^)，请先安装后再运行本脚本。
    exit /b 1
)

pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-windows.ps1" %*
exit /b %errorlevel%
