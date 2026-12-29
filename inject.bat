@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "INJECTOR=%~dp0target\release\air-hook-injector.exe"
if not exist "%INJECTOR%" (
    echo [!] 没找到 %INJECTOR%
    echo     请先在项目目录执行: cargo build --release
    pause
    exit /b 1
)

echo 正在查找 air 的游戏子进程 (air.exe --child)...
echo 如果 air 还没启动，现在启动它即可，最多等待 60 秒。
echo.

set "PID="
for /l %%i in (1,1,60) do (
    if not defined PID (
        for /f %%p in ('powershell -NoProfile -Command "(Get-CimInstance Win32_Process | Where-Object Name -eq air.exe | Where-Object CommandLine -Match --child | Select-Object -First 1).ProcessId"') do set "PID=%%p"
        if not defined PID ping -n 2 127.0.0.1 >nul
    )
)

if not defined PID (
    echo [!] 没有找到 air 的子进程，请确认 air 已经启动并进入登录界面后重试。
    pause
    exit /b 1
)

echo 找到子进程 pid=%PID%，正在注入...
"%INJECTOR%" %PID%
if errorlevel 1 (
    echo [!] 注入失败。如果 air 是以管理员身份运行的，请右键以管理员身份运行本脚本。
    pause
    exit /b 1
)

echo.
echo 注入成功，正在打开界面...
start "" http://127.0.0.1:17890/
ping -n 4 127.0.0.1 >nul
