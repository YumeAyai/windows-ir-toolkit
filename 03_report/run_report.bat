@echo off
setlocal

REM 03_report 的入口：把一个案件整理成可审阅的报告目录。
if "%~1"=="" (
    echo 用法: run_report.bat ^<案件目录^> [额外参数]
    echo   例: run_report.bat D:\Cases\IR-001
    echo.
    echo 额外参数会原样传给 build_report.ps1，例如：
    echo   -AnalysisDir D:\Cases\IR-001-analysis
    echo   -OutputDir D:\Cases\IR-001-report
    if not defined IR_NO_PAUSE pause
    exit /b 1
)

REM 取脚本目录要在参数展开之前，不能用 shift（shift 会让 %~dp0 指向被移走的参数）。
set "HERE=%~dp0"
set "CASE=%~1"

if not exist "%CASE%\" (
    echo [ERROR] 案件目录不存在: %CASE%
    if not defined IR_NO_PAUSE pause
    exit /b 1
)

echo.
echo ============================================================
echo   03_report - index, digest, coverage, candidates
echo ============================================================
echo   参数: %*
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%HERE%build_report.ps1" %*
set "RC=%errorlevel%"
echo.
if "%RC%"=="0" echo [OK] 报告完成。结果在案件目录旁的 -report。
if not "%RC%"=="0" echo [WARN] 报告阶段退出码 %RC%。
if not defined IR_NO_PAUSE pause
exit /b %RC%