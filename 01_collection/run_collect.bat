@echo off
setlocal

REM 01_collection is the only live-response entry point.
REM 不要在受限沙箱、容器或低权限上下文里运行：WMI、Security 日志、内存会静默失败，
REM 采出来的案件看起来完整，实际是残缺的。
net session >nul 2>&1
if not errorlevel 1 goto elevated_ok

echo [!] 需要管理员权限，正在请求提权...
set "RELAUNCH=%TEMP%\ir-elevate-%RANDOM%.cmd"
> "%RELAUNCH%" (
    echo @echo off
    if defined IR_NO_PAUSE echo set "IR_NO_PAUSE=1"
    echo call "%~f0" %*
)
if not exist "%RELAUNCH%" (
    echo [ERROR] 无法创建提权重启文件，未执行采集。
    if not defined IR_NO_PAUSE pause
    exit /b 1
)
powershell.exe -NoProfile -Command "try { $a = '/c ' + [char]34 + $env:RELAUNCH + [char]34; $p = Start-Process -FilePath $env:ComSpec -ArgumentList $a -Verb RunAs -PassThru -Wait -ErrorAction Stop; exit $p.ExitCode } catch { Write-Host ('[ERROR] 提权被拒绝或失败：' + $_.Exception.Message); exit 1 }"
set "RC=%errorlevel%"
if defined RELAUNCH del "%RELAUNCH%" 2>nul
if "%RC%"=="0" exit /b 0
echo [ERROR] 未执行采集，退出码 %RC%。请用管理员身份重新运行本脚本。
if not defined IR_NO_PAUSE pause
exit /b %RC%

:elevated_ok
set "SCRIPT=%~dp0collect.ps1"
if not exist "%SCRIPT%" (
    echo [ERROR] 找不到采集脚本：%SCRIPT%
    if not defined IR_NO_PAUSE pause
    exit /b 1
)

echo.
echo ============================================================
echo   01_collection - Windows Incident Response Collection
echo ============================================================
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
set "RC=%errorlevel%"
echo.
if "%RC%"=="0" echo [OK] 采集完成。请将完整案件目录复制到分析机。
if "%RC%"=="2" echo [WARN] 采集完成，但有采集项失败（退出码 2）。详见 00_meta\collection_summary.csv。
if not "%RC%"=="0" if not "%RC%"=="2" echo [ERROR] 采集中断或异常退出（退出码 %RC%）。请查看 00_meta\collection.log。
if not defined IR_NO_PAUSE pause
exit /b %RC%