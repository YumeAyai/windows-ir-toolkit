@echo off
setlocal

REM 02_analysis 的入口：验真 → 归一化 → Volatility。不带参数时只打印用法。
if "%~1"=="" (
    echo 用法: run_analysis.bat ^<案件目录^> [额外参数]
    echo   例: run_analysis.bat D:\Cases\IR-001
    echo.
    echo 额外参数会原样传给 run_analysis.ps1，常用：
    echo   -SkipVolatility                 只验真和归一化，不跑内存插件
    echo   -Offline                        符号缺失时快速失败，不尝试联网
    echo   -Plugins windows.info,windows.psscan
    echo   -VolatilityPath D:\tools\vol.exe
    if not defined IR_NO_PAUSE pause
    exit /b 1
)

REM 必须在 shift 之前取脚本目录；不能用 shift，否则 %~dp0 会指向被移走的参数。
set "HERE=%~dp0"
set "CASE=%~1"

if not exist "%CASE%\" (
    echo [ERROR] 案件目录不存在: %CASE%
    if not defined IR_NO_PAUSE pause
    exit /b 1
)
if not exist "%CASE%\00_meta\sha256_manifest.csv" (
    echo [WARN] 目录里没有 sha256_manifest.csv，这不是一个完整封存的案件。
    echo        分析继续，但结果不能作为已封存证据。
    if not defined IR_NO_PAUSE pause
)

echo.
echo ============================================================
echo   02_analysis - verify, normalize, memory triage
echo ============================================================
echo   参数: %*
echo.

REM 第一个参数是案件目录，按位置绑定到 -EvidenceDir；其余原样传给脚本。
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%HERE%run_analysis.ps1" %*
set "RC=%errorlevel%"

echo.
if "%RC%"=="0" echo [OK] 分析完成。结果在案件目录旁的 -analysis。
if "%RC%"=="1" echo [ERROR] 环境或输入有问题，没有产出结果（退出码 1）。
if "%RC%"=="2" echo [WARN] 分析完成，但有失败项（退出码 2）。详见 00_meta\analysis.log 和 volatility_summary.csv。
echo [提示] 还要生成报告？用根目录的 run_pipeline.bat，或 03_report\run_report.bat。
if not defined IR_NO_PAUSE pause
exit /b %RC%