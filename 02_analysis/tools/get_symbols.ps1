<#
.SYNOPSIS
    根据内存镜像对应的内核版本，只拉这一套符号，收进 02_analysis\symbols。

.DESCRIPTION
    Volatility 3 在解析镜像时会自己从微软符号服务器取对应内核的 PDB，转成 ISF
    放在缓存目录的 symbols\windows\ 下。本脚本给它一个临时缓存目录，跑一次
    windows.info，把生成的符号收进 02_analysis\symbols，之后离线就能用。

    与传统"下载整包 windows.zip"相比，这里只拿手上这个镜像需要的那一套（几十 MB），
    也不会把符号写进 %APPDATA%。

.PARAMETER Image
    内存镜像路径（mem.raw）。符号是按这个镜像的内核 build 决定的。

.PARAMETER SymbolsDir
    符号收存目录，默认 02_analysis\symbols。

.PARAMETER Pack
    不解析镜像，直接下载 Volatility Foundation 的整包符号（GB 级）。仅在需要
    一次准备很多 build 时使用。

.EXAMPLE
    .\get_symbols.ps1 -Image D:\Cases\IR-001\01_memory\mem.raw

.EXAMPLE
    .\get_symbols.ps1 -Pack
#>
[CmdletBinding()]
param(
    [string]$Image,
    [string]$SymbolsDir,
    [string]$PythonPath,
    [string]$VolatilityPath,
    [switch]$Pack
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$analysisRoot = Split-Path -Parent $PSScriptRoot
if (-not $SymbolsDir) { $SymbolsDir = Join-Path $analysisRoot 'symbols' }

function Write-Step([string]$Message) { Write-Host "[*] $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host "[OK] $Message" -ForegroundColor Green }
function Write-Warn2([string]$Message) { Write-Host "[!] $Message" -ForegroundColor Yellow }

# ---------------------------------------------------------------- 整包模式

if ($Pack) {
    $url = 'https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip'
    $target = Join-Path $SymbolsDir 'windows'
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    $zip = Join-Path ([IO.Path]::GetTempPath()) ('volatility-symbols-' + [guid]::NewGuid().ToString('N') + '.zip')
    Write-Step "下载整包符号（体积较大）：$url"
    try {
        Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 900
        Expand-Archive -LiteralPath $zip -DestinationPath $target -Force
        $count = @(Get-ChildItem -LiteralPath $target -Recurse -File -Filter '*.json.xz').Count
        Write-Ok "整包符号已展开到 $target（$count 个 ISF 文件）"
    } finally {
        if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    }
    exit 0
}

# ---------------------------------------------------------------- 按镜像模式

if (-not $Image) {
    Write-Host '用法: get_symbols.ps1 -Image <mem.raw> [-SymbolsDir <目录>]' -ForegroundColor Yellow
    Write-Host '      get_symbols.ps1 -Pack' -ForegroundColor Yellow
    exit 1
}
if (-not (Test-Path -LiteralPath $Image)) {
    Write-Warn2 "镜像不存在: $Image"
    exit 1
}
$Image = (Resolve-Path -LiteralPath $Image).Path
# 先确认镜像真的能读：内核转储默认只有 SYSTEM 能读，Volatility 在不可读的文件上
# 会崩在内部缓存里，把真正的原因埋掉。
try {
    $probe = [IO.File]::Open($Image, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    $probe.Close()
} catch {
    Write-Warn2 "镜像不可读：$($_.Exception.Message)"
    Write-Host '    内核转储（C:\Windows\MEMORY.DMP）默认只有 SYSTEM 能读；请以管理员运行，或先复制一份再处理。' -ForegroundColor Yellow
    exit 1
}

if (-not $PythonPath) {
    $candidates = @(
        (Join-Path $analysisRoot 'python\python.exe'),
        (Join-Path $analysisRoot 'python\python3.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { $PythonPath = $candidate; break }
    }
    if (-not $PythonPath) {
        foreach ($name in @('python.exe', 'python3', 'py.exe')) {
            $cmd = Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd) { $PythonPath = $cmd.Source; break }
        }
    }
    if (-not $PythonPath) {
        foreach ($root in @("$env:LOCALAPPDATA\Programs\Python", 'C:\Python312', 'C:\Python311', 'C:\Python310')) {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            $found = @(Get-ChildItem -LiteralPath $root -Recurse -Depth 2 -File -Filter 'python.exe' -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($found.Count -gt 0) { $PythonPath = $found[0].FullName; break }
        }
    }
}
if (-not $PythonPath) {
    Write-Warn2 '找不到 Python 解释器。把便携 Python 放回 02_analysis\python，或用 -PythonPath 指定。'
    exit 1
}
if (-not $VolatilityPath) {
    foreach ($candidate in @((Join-Path $analysisRoot 'vol.py'), (Join-Path $analysisRoot 'tools\vol.py'))) {
        if (Test-Path -LiteralPath $candidate) { $VolatilityPath = $candidate; break }
    }
}
if (-not $VolatilityPath) {
    Write-Warn2 '找不到 vol.py。用 -VolatilityPath 指定。'
    exit 1
}

New-Item -ItemType Directory -Force -Path $SymbolsDir | Out-Null
$cacheDir = Join-Path ([IO.Path]::GetTempPath()) ('vol-symbols-' + [guid]::NewGuid().ToString('N'))
# Volatility 会在 cache 目录里开 cache.sqlite；目录必须先存在，否则直接报
# "unable to open database file"。
New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null

Write-Step "镜像: $Image"
Write-Step "临时缓存: $cacheDir"
Write-Step '解析内核版本并下载对应符号（首次会联网，可能几十秒）...'
$runStart = Get-Date

$infoLines = @()
# 脚本顶部是 Stop，原生命令的 stderr 会变成终止异常；这里临时放开，把输出
# 完整收集起来再按退出码判断，否则只能看到 traceback 的第一行。
$previousPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $global:LASTEXITCODE = 0
    # windows.info 会触发符号解析；--cache-path 让缓存落在临时目录。
    $infoLines = @(& $PythonPath $VolatilityPath --cache-path $cacheDir -f $Image windows.info 2>&1 |
        ForEach-Object { $_.ToString() })
    $rc = $LASTEXITCODE
} catch {
    $ErrorActionPreference = $previousPreference
    Write-Warn2 "运行 Volatility 失败: $($_.Exception.Message)"
    Remove-Item -Recurse -Force $cacheDir -ErrorAction SilentlyContinue
    exit 1
}
$ErrorActionPreference = $previousPreference

if ($rc -and $rc -ne 0) {
    Write-Warn2 "windows.info 退出码 $rc，符号没有拿到。输出末尾："
    $infoLines | Select-Object -Last 10 | ForEach-Object { Write-Host "    $_" }
    Write-Host '    常见原因：镜像不可读（内核转储默认只有 SYSTEM 能读）、镜像不完整、或该内核没有公开符号。' -ForegroundColor Yellow
    Remove-Item -Recurse -Force $cacheDir -ErrorAction SilentlyContinue
    exit 1
}

# 打印解析到的系统版本，方便确认拿的是哪一套
$infoLines | Where-Object { $_ -match 'NTBuildLab|NtMajorVersion|NtMinorVersion|Is64Bit|MachineType|PDB' } |
    Select-Object -First 10 | ForEach-Object { Write-Host "    $_" }

# Volatility 把 ISF 写到 symbols.__path__ 里第一个可写的位置：可能是我们给的
# 临时 cache，也可能是随包携带的 site-packages\volatility3\symbols。两处都找，
# 只收本次运行新生成的，避免把其它 build 的旧符号一起搬走。
$searchRoots = @(
    (Join-Path $cacheDir 'symbols'),
    (Join-Path $analysisRoot 'python\site-packages\volatility3\symbols')
)

$copied = 0
$builds = @()
foreach ($root in $searchRoots) {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    $fresh = @(Get-ChildItem -LiteralPath $root -Recurse -File -Include '*.json.xz', '*.json' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $runStart })
    foreach ($file in $fresh) {
        $relative = $file.FullName.Substring($root.Length).TrimStart('\')
        $dest = Join-Path $SymbolsDir $relative
        $destDir = Split-Path -Parent $dest
        if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Force -Path $destDir | Out-Null }
        Copy-Item -LiteralPath $file.FullName -Destination $dest -Force
        $copied++
        # 记录 ../windows/<pdb>/<guid>-<age>.json.xz 里的 build 标识
        $parts = $relative -split '[\\/]'
        if ($parts.Count -ge 2) { $builds += ($parts[-2] + ' ' + (Split-Path $parts[-1] -Leaf)) }
    }
}

if ($copied -eq 0) {
    Write-Warn2 '没有找到本次新生成的 ISF 文件。可能是镜像不可读、不完整，或该内核版本没有公开符号。'
    Write-Host '    已检查：' -ForegroundColor Yellow
    $searchRoots | ForEach-Object { Write-Host "      $_" }
    Remove-Item -Recurse -Force $cacheDir -ErrorAction SilentlyContinue
    exit 1
}

Remove-Item -Recurse -Force $cacheDir -ErrorAction SilentlyContinue
Write-Ok "已收进 $SymbolsDir（$copied 个符号文件）"
if ($builds.Count -gt 0) {
    Write-Host '    本次拉到的 build：' -ForegroundColor Gray
    $builds | Select-Object -Unique | ForEach-Object { Write-Host "      $_" -ForegroundColor Gray }
}
Write-Host '    之后 run_analysis.ps1 会自动把这个目录传给 Volatility（-s），离线也能跑内存插件。' -ForegroundColor Gray
exit 0
