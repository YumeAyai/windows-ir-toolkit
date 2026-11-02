@echo off
setlocal

REM 在分析机上跑完 02_analysis + 03_report。采集不在这里做。
if "%~1"=="" (
    echo 用法: run_pipeline.bat ^<案件目录^>
    echo   例: run_pipeline.bat D:\Cases\IR-001
    if not defined IR_NO_PAUSE pause
    exit /b 1
)

set "CASE=%~1"
if not exist "%CASE%\" (
    echo [ERROR] 案件目录不存在: %CASE%
    if not defined IR_NO_PAUSE pause
    exit /b 1
)
if not exist "%CASE%\00_meta\sha256_manifest.csv" (
    echo [WARN] 目录里没有 sha256_manifest.csv。这不像是完整封存的案件。
    echo        分析仍会继续，但结果不能作为已封存证据。
    if not defined IR_NO_PAUSE pause
)

echo.
echo ============================================================
echo   02_analysis - 验真与归一化
echo ============================================================
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp002_analysis\run_analysis.ps1" -EvidenceDir "%CASE%"
set "RC_ANA=%errorlevel%"
echo [02] 退出码 %RC_ANA%

echo.
echo ============================================================
echo   03_report - 证据整理与报告
echo ============================================================
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp003_report\build_report.ps1" -CaseDir "%CASE%"
set "RC_REP=%errorlevel%"
echo [03] 退出码 %RC_REP%

echo.
if "%RC_REP%"=="0" (
    echo [OK] 分析与报告完成，结果在案件目录旁的 -analysis 和 -report。
) else (
    echo [WARN] 报告阶段退出码 %RC_REP%，请查看 report 目录。
)
if not defined IR_NO_PAUSE pause

REM 分析阶段的失败优先级更高：它决定了报告里的证据是否可信。
if not "%RC_ANA%"=="0" exit /b %RC_ANA%
exit /b %RC_REP%