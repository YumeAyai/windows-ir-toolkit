<#
.SYNOPSIS
    ANA: verify a collection case and run a small Volatility 3 triage set.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$EvidenceDir,
    [string]$OutputDir,
    [string]$VolatilityPath,
    [string]$PythonPath,
    [string]$CapaPath,
    [string]$SamplePath,
    [string[]]$Plugins,
    [switch]$SkipVolatility,
    [switch]$Offline
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$EvidenceDir = [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath $EvidenceDir -ErrorAction Stop))
if (-not $OutputDir) { $OutputDir = Join-Path (Split-Path $EvidenceDir -Parent) ((Split-Path $EvidenceDir -Leaf) + '-analysis') }
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir)
$metaDir = Join-Path $OutputDir '00_meta'
$volDir = Join-Path $OutputDir 'volatility'
New-Item -ItemType Directory -Force -Path $metaDir,$volDir | Out-Null
$logPath = Join-Path $metaDir 'analysis.log'
$script:VolStatus = New-Object 'System.Collections.Generic.List[object]'
$script:Failures = 0

function Log([string]$Message, [ConsoleColor]$Color = [ConsoleColor]::Gray) {
    $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ssK'), $Message
    Write-Host $line -ForegroundColor $Color
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

# Keep Volatility's own text and drop PowerShell's decoration of native stderr.
function ConvertTo-EvidenceLine {
    param($Item)
    if ($null -eq $Item) { return '' }
    $text = if ($Item -is [System.Management.Automation.ErrorRecord]) { $Item.Exception.Message } else { [string]$Item }
    if ($text -eq 'System.Management.Automation.RemoteException') { return '' }
    return $text.TrimEnd([char]13)
}

Log "ANA start; evidence=$EvidenceDir" Cyan
$manifestPath = Join-Path $EvidenceDir '00_meta\sha256_manifest.csv'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    Log 'Collection manifest not found; collection likely stopped before finalization. Check 00_meta\collection.log and rerun collection after preserving this case.' Red
    exit 1
}
Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $metaDir 'input_manifest.csv') -Force

$manifestRows = @(Import-Csv -LiteralPath $manifestPath)
Log "Verifying $($manifestRows.Count) collected files; the memory image takes the longest." Cyan
$verification = foreach ($row in $manifestRows) {
    $path = Join-Path $EvidenceDir $row.RelativePath
    $exists = Test-Path -LiteralPath $path
    $actual = if ($exists) { (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() } else { $null }
    [PSCustomObject]@{
        RelativePath = $row.RelativePath
        ExpectedSHA256 = $row.SHA256
        ActualSHA256 = $actual
        Status = if (-not $exists) { 'MISSING' } elseif ($actual -eq $row.SHA256) { 'MATCH' } else { 'MISMATCH' }
    }
}
$verification | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $metaDir 'hash_verification.csv')
$bad = @($verification | Where-Object Status -ne 'MATCH')
if ($bad.Count -gt 0) {
    $script:Failures++
    Log "Hash verification: $($bad.Count) problem(s); preserve the original and investigate transfer." Yellow
} else {
    Log 'Hash verification: all collection files match.' Green
}

# Normalize before any early exit: the behavior table only needs the case
# directory, not the memory image, and the report stage depends on it.
$normalizeScript = Join-Path $PSScriptRoot 'normalize.ps1'
if (Test-Path -LiteralPath $normalizeScript) {
    Log 'Normalizing collected artifacts into behavior events.' Cyan
    try {
        & $normalizeScript -CaseDir $EvidenceDir -OutputDir $OutputDir
    } catch {
        $script:Failures++
        Log "FAIL normalization: $($_.Exception.Message)" Yellow
    }
} else {
    Log 'normalize.ps1 not found; behavior events will be missing.' Yellow
}

$memoryPath = Join-Path $EvidenceDir '01_memory\mem.raw'
if (-not (Test-Path -LiteralPath $memoryPath)) {
    Log 'Memory image not found; filesystem triage results can still be reviewed.' Yellow
} else {
    Log "Memory image: $memoryPath ($((Get-Item -LiteralPath $memoryPath).Length) bytes)" Cyan
}

if ($SkipVolatility -or -not (Test-Path -LiteralPath $memoryPath)) {
    Log 'Volatility triage skipped.' Yellow
    exit 0
}

# Resolve the runtime without assuming a particular installation layout.
$volExe = $null
$volPy = $null
$python = $PythonPath
if ($VolatilityPath -and (Test-Path -LiteralPath $VolatilityPath)) {
    if ([IO.Path]::GetExtension($VolatilityPath) -ieq '.py') { $volPy = (Resolve-Path -LiteralPath $VolatilityPath).Path }
    else { $volExe = (Resolve-Path -LiteralPath $VolatilityPath).Path }
}
if (-not $volExe) {
    $bundledVol = Join-Path $PSScriptRoot 'tools\vol.exe'
    if (Test-Path -LiteralPath $bundledVol) { $volExe = $bundledVol }
}

if (-not $volExe -and -not $volPy) {
    foreach ($candidate in @((Join-Path $PSScriptRoot 'vol.py'), (Join-Path $PSScriptRoot 'tools\vol.py'))) {
        if (Test-Path -LiteralPath $candidate) { $volPy = $candidate; break }
    }
}

function Test-PythonRuntime([string]$Candidate) {
    if (-not $Candidate) { return $false }
    try {
        $probe = @(& $Candidate -c "import encodings; print('python-runtime-ok')" 2>&1)
        $rc = $LASTEXITCODE
        return ($rc -eq 0 -and (($probe -join "`n") -match 'python-runtime-ok'))
    } catch { return $false }
}

# The previous probe only imported the top-level package. Volatility 3 does most
# of its initialisation in volatility3.cli, so import that as well; otherwise a
# broken install passes the check and every plugin then fails with a traceback.
function Test-VolatilityImport([string]$Candidate) {
    if (-not $Candidate) { return $false }
    try {
        $probe = @(& $Candidate -c "import volatility3.cli; print('volatility-cli-ok')" 2>&1)
        $rc = $LASTEXITCODE
        return ($rc -eq 0 -and (($probe -join "`n") -match 'volatility-cli-ok'))
    } catch { return $false }
}

if ($python -and -not (Test-PythonRuntime $python)) {
    Log "PythonPath is not usable: $python" Yellow
    $python = $null
}
# 内存分析依赖 Python（Volatility 3 是 Python 项目）；验真、归一化、报告都是纯
# PowerShell，不需要它。所以找不到 Python 时只跳过内存部分，不推翻整个分析。
function Save-VolStatus {
    $script:VolStatus | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $metaDir 'volatility_summary.csv')
}

if (-not $python) {
    $pythonCandidates = New-Object 'System.Collections.Generic.List[string]'
    foreach ($candidate in @(
        (Join-Path $PSScriptRoot 'python\python.exe'),
        (Join-Path $PSScriptRoot 'python\python3.exe')
    )) {
        if (Test-Path -LiteralPath $candidate) { $pythonCandidates.Add($candidate) }
    }
    foreach ($name in @('python.exe', 'python3', 'py.exe')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmd) { $pythonCandidates.Add($cmd.Source) }
    }
    foreach ($root in @("$env:LOCALAPPDATA\Programs\Python", 'C:\Python312', 'C:\Python311', 'C:\Python310')) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($exe in @(Get-ChildItem -LiteralPath $root -Recurse -Depth 2 -File -Filter 'python.exe' -ErrorAction SilentlyContinue)) {
            $pythonCandidates.Add($exe.FullName)
        }
    }
    foreach ($candidate in $pythonCandidates) {
        if (Test-PythonRuntime $candidate) {
            $python = $candidate
            Log "Python runtime: $candidate" DarkGray
            break
        }
    }
}

if (-not $volExe -and -not $python) {
    Log '没有可用的 Python 运行时，内存分析跳过；验真与归一化结果仍然有效。' Yellow
    Log '恢复办法：运行 install_tools.ps1 取回便携 Python，或安装 Python 3.8+ 再重试。' Yellow
    $script:VolStatus.Add([PSCustomObject]@{ Plugin = '(memory)'; Status = 'SKIP'; ExitCode = $null; Bytes = 0; DurationMs = 0; Output = '' })
    Save-VolStatus
    exit 2
}
if (-not $volExe -and -not $volPy) {
    Log '没有 Volatility 入口点（vol.py 或 vol.exe），内存分析跳过。' Yellow
    $script:VolStatus.Add([PSCustomObject]@{ Plugin = '(memory)'; Status = 'SKIP'; ExitCode = $null; Bytes = 0; DurationMs = 0; Output = '' })
    Save-VolStatus
    exit 2
}
# Volatility creates and writes its cache during import, under %APPDATA%\volatility3.
# On read-only media or a locked-down analysis account that raises PermissionError
# before any plugin can run, and --cache-path cannot help because the failure happens
# at import time. Prepare a writable cache first and redirect APPDATA only when the
# default location is genuinely unusable.
$cacheDir = Join-Path $OutputDir 'volatility-cache'
New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null
$defaultCache = Join-Path $env:APPDATA 'volatility3'
$cacheWritable = $false
try {
    New-Item -ItemType Directory -Force -Path $defaultCache -ErrorAction Stop | Out-Null
    $probeFile = Join-Path $defaultCache 'write-probe.tmp'
    Set-Content -LiteralPath $probeFile -Value 'x' -ErrorAction Stop
    Remove-Item -LiteralPath $probeFile -Force -ErrorAction SilentlyContinue
    $cacheWritable = $true
} catch { $cacheWritable = $false }
if (-not $cacheWritable) {
    Log "WARN volatility cache $defaultCache is not writable; redirecting APPDATA to $cacheDir for this process" Yellow
    $env:APPDATA = $cacheDir
}

if (-not $volExe -and -not (Test-VolatilityImport $python)) {
    Log ("Python {0} 里没有可用的 volatility3，内存分析跳过；验真与归一化结果仍然有效。" -f $python) Yellow
    Log '恢复办法：用随包携带的 02_analysis\python，或在该 Python 里 pip install volatility3。' Yellow
    $script:VolStatus.Add([PSCustomObject]@{ Plugin = '(memory)'; Status = 'SKIP'; ExitCode = $null; Bytes = 0; DurationMs = 0; Output = '' })
    Save-VolStatus
    exit 2
}

# Volatility resolves Windows symbols from a symbol directory or, when online,
# by downloading PDB/ISF data. Point it at the bundled symbols when present.
$symbolDir = Join-Path $PSScriptRoot 'symbols'
$symbolArgs = @()
# A README in the folder does not make a symbol store; require real ISF files.
$symbolFiles = @(Get-ChildItem -LiteralPath $symbolDir -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like '*.json.xz' -or $_.Name -like '*.json' -or $_.Name -like '*.isf' })
if ($symbolFiles.Count -gt 0) {
    $symbolArgs += @('-s', $symbolDir)
    Log "Symbol directory: $symbolDir ($($symbolFiles.Count) symbol file(s))" Cyan
} else {
    Log 'NOTICE: 02_analysis\symbols is empty. Volatility will need network access to resolve symbols; on an isolated analysis host pass -Offline to fail fast instead of hanging.' Yellow
}

$commonArgs = @('--cache-path', $cacheDir) + $symbolArgs
if ($Offline) { $commonArgs += '--offline' }

function Invoke-Volatility([string]$Plugin, [string]$Destination) {
    $volArgs = @('-f', $memoryPath) + $commonArgs + @($Plugin)
    Log "Run: $Plugin" Cyan
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        if ($volExe) { & $volExe @volArgs 2>&1 | ForEach-Object { ConvertTo-EvidenceLine $_ } | Out-File -LiteralPath $Destination -Encoding UTF8 }
        else { & $python $volPy @volArgs 2>&1 | ForEach-Object { ConvertTo-EvidenceLine $_ } | Out-File -LiteralPath $Destination -Encoding UTF8 }
        $rc = $LASTEXITCODE
        $timer.Stop()
        $bytes = if (Test-Path -LiteralPath $Destination) { (Get-Item -LiteralPath $Destination).Length } else { 0 }
        if ($rc -and $rc -ne 0) {
            $script:Failures++
            Log "WARN $Plugin returned exit code $rc (see $(Split-Path $Destination -Leaf))" Yellow
            $script:VolStatus.Add([PSCustomObject]@{ Plugin=$Plugin; Status='FAIL'; ExitCode=$rc; Bytes=$bytes; DurationMs=$timer.ElapsedMilliseconds; Output=(Split-Path $Destination -Leaf) })
        } else {
            Log "OK  $Plugin; bytes=$bytes" Green
            $script:VolStatus.Add([PSCustomObject]@{ Plugin=$Plugin; Status='OK'; ExitCode=0; Bytes=$bytes; DurationMs=$timer.ElapsedMilliseconds; Output=(Split-Path $Destination -Leaf) })
        }
    } catch {
        $timer.Stop()
        $script:Failures++
        Log "FAIL $Plugin : $($_.Exception.Message)" Yellow
        $script:VolStatus.Add([PSCustomObject]@{ Plugin=$Plugin; Status='FAIL'; ExitCode=$null; Bytes=0; DurationMs=$timer.ElapsedMilliseconds; Output=(Split-Path $Destination -Leaf) })
    }
}

if (-not $Plugins -or $Plugins.Count -eq 0) {
    $Plugins = @('windows.info','windows.pslist','windows.psscan','windows.pstree','windows.netscan','windows.cmdline','windows.malfind')
}
foreach ($plugin in $Plugins) {
    $safe = $plugin.Replace('.','_')
    Invoke-Volatility $plugin (Join-Path $volDir "$safe.txt")
}
$script:VolStatus | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $metaDir 'volatility_summary.csv')

if (-not $CapaPath) { $CapaPath = Join-Path $PSScriptRoot 'tools\capa\capa.exe' }
if ($SamplePath -and (Test-Path -LiteralPath $CapaPath) -and (Test-Path -LiteralPath $SamplePath -PathType Leaf)) {
    $capaOutput = Join-Path $OutputDir 'capa.txt'
    Log "Run capa: $SamplePath" Cyan
    try {
        & $CapaPath $SamplePath 2>&1 | ForEach-Object { ConvertTo-EvidenceLine $_ } | Out-File -LiteralPath $capaOutput -Encoding UTF8
        $rc = $LASTEXITCODE
        if ($rc -and $rc -ne 0) { Log "WARN capa returned exit code $rc" Yellow } else { Log 'OK  capa' Green }
    } catch { Log "FAIL capa : $($_.Exception.Message)" Yellow }
} elseif ($SamplePath) {
    Log 'capa skipped: provide a valid executable with -CapaPath or place capa.exe in 02_analysis\tools\capa.' Yellow
}

Log "ANA finished; output=$OutputDir; failures=$script:Failures" Cyan
if ($script:Failures -gt 0) { exit 2 }
exit 0
