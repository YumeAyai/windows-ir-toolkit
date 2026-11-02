<#
.SYNOPSIS
    一键安装 windows-ir-toolkit 所需的取证工具

.DESCRIPTION
    Release 只发布一个整包 ir-toolkit.zip，里面已经按仓库结构放好：
    WinPmem、capa、Sysmon、便携 Python 与 Volatility 3。
    本脚本下载这个整包、解压覆盖到工具包目录，然后按 Release 里的 SHA256 逐项校验。

    需要手动下载的工具（官方要注册账号）只给提示：FTK Imager / Magnet RAM Capture / DumpIt。

.PARAMETER OutputDir
    解压目标目录，默认当前目录

.PARAMETER Repo
    仓库，默认 YumeAyai/windows-ir-toolkit

.EXAMPLE
    .\install_tools.ps1
    .\install_tools.ps1 -OutputDir D:\IR_Toolkit
#>

[CmdletBinding()]
param(
    [string]$OutputDir = ".",
    [string]$Repo = "YumeAyai/windows-ir-toolkit"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path
Write-Host "[*] 输出目录: $OutputDir" -ForegroundColor Cyan
Write-Host "[*] 仓库: $Repo" -ForegroundColor Cyan
Write-Host ""

# ---------------------------------------------------------------- 找最新 release

Write-Host "[+] 查询最新的 tools-* release..." -ForegroundColor Green
try {
    # Windows PowerShell 5.1 wraps the JSON array in an extra layer, so a bare
    # pipeline would filter on the array itself and never pick one release.
    # ConvertFrom-Json returns a real array of objects.
    $json = (Invoke-WebRequest -Uri "https://api.github.com/repos/$Repo/releases" -UseBasicParsing -TimeoutSec 60).Content
    $allReleases = ConvertFrom-Json $json
    $release = $allReleases |
        Where-Object { $_.tag_name -like 'tools-*' } |
        Sort-Object created_at -Descending |
        Select-Object -First 1
} catch {
    Write-Host "[!] GitHub API 查询失败: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "    可能需要配置代理，或检查网络" -ForegroundColor Yellow
    exit 1
}

if (-not $release) {
    Write-Host "[!] 还没有 tools-* release" -ForegroundColor Yellow
    Write-Host "    先去触发: https://github.com/$Repo/actions → Fetch Forensics Tools → Run workflow" -ForegroundColor Yellow
    exit 1
}

$asset = $release.assets | Where-Object { $_.name -like '*.zip' } | Select-Object -First 1
if (-not $asset) {
    Write-Host "[!] release $($release.tag_name) 里没有 zip 资产" -ForegroundColor Red
    exit 1
}

Write-Host ("    找到: {0}（{1}，{2} MB）" -f $release.tag_name, $asset.name, [math]::Round($asset.size / 1MB, 1)) -ForegroundColor Green
Write-Host ""

# ---------------------------------------------------------------- 下载并解压

$tempDir = Join-Path $env:TEMP ("ir-toolkit-" + (Get-Random))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
$zipPath = Join-Path $tempDir $asset.name

try {
    Write-Host "  [↓] $($asset.name)..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zipPath -UseBasicParsing -TimeoutSec 600
    Write-Host "      下载完成" -ForegroundColor Green

    Write-Host "[+] 解压到工具包目录..." -ForegroundColor Green
    Expand-Archive -LiteralPath $zipPath -DestinationPath $OutputDir -Force
    Write-Host "      解压完成" -ForegroundColor Green
} catch {
    Write-Host "[!] 下载或解压失败: $($_.Exception.Message)" -ForegroundColor Red
    Remove-Item -Recurse -Force $tempDir -ErrorAction SilentlyContinue
    exit 1
} finally {
    Remove-Item -Recurse -Force $tempDir -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------- 按 Release 的清单校验

Write-Host ""
Write-Host "[+] 校验 SHA256..." -ForegroundColor Green

$expected = @()
if ($release.body) {
    foreach ($line in ($release.body -split "`r?`n")) {
        if ($line -match '^([a-fA-F0-9]{64})\s+(\S.*)$') {
            $expected += [PSCustomObject]@{ Hash = $Matches[1].ToLower(); Path = $Matches[2].Trim() }
        }
    }
}

$okCount = 0
$badCount = 0
$missingCount = 0
foreach ($item in $expected) {
    $target = Join-Path $OutputDir ($item.Path -replace '/', '\')
    if (-not (Test-Path -LiteralPath $target)) {
        Write-Host "    - 缺少: $($item.Path)" -ForegroundColor Yellow
        $missingCount++
        continue
    }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLower()
    if ($actual -eq $item.Hash) { $okCount++ } else {
        Write-Host "    ✗ 哈希不匹配: $($item.Path)" -ForegroundColor Red
        $badCount++
    }
}
Write-Host ("    ✓ 匹配 {0} 项，不匹配 {1} 项，缺少 {2} 项" -f $okCount, $badCount, $missingCount) -ForegroundColor $(if ($badCount -or $missingCount) { 'Yellow' } else { 'Green' })

# ---------------------------------------------------------------- 关键工具自检

Write-Host ""
Write-Host "[+] 关键工具自检..." -ForegroundColor Green
$checks = @(
    @{ Name = 'WinPmem'; Path = '01_collection\tools\go-winpmem_amd64_1.0-rc2_signed.exe' },
    @{ Name = 'Sysmon'; Path = '01_collection\sysmon\Sysmon64.exe' },
    @{ Name = 'capa'; Path = '02_analysis\tools\capa.exe' },
    @{ Name = 'Python'; Path = '02_analysis\python\python.exe' },
    @{ Name = 'Volatility'; Path = '02_analysis\vol.py' }
)
foreach ($c in $checks) {
    $p = Join-Path $OutputDir $c.Path
    if (Test-Path -LiteralPath $p) { Write-Host ("    ✓ {0}" -f $c.Name) -ForegroundColor Green }
    else { Write-Host ("    ✗ {0} 缺失（{1}）" -f $c.Name, $c.Path) -ForegroundColor Red }
}

# ---------------------------------------------------------------- 收尾

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "完成。" -ForegroundColor Green
Write-Host ""
Write-Host "[!] 以下工具需手动下载（官方要求注册）：" -ForegroundColor Yellow
Write-Host "    - FTK Imager          https://www.exterro.com/ftk-imager"
Write-Host "    - Magnet RAM Capture  https://www.magnetforensics.com/"
Write-Host "    - DumpIt              https://www.comae.com/"
Write-Host ""
Write-Host "[*] 下一步：以管理员运行 01_collection\run_collect.bat" -ForegroundColor Cyan
