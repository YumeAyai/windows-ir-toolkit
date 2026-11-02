<#
.SYNOPSIS
    COL: collect volatile and triage evidence from a Windows host.

.DESCRIPTION
    The script creates one case directory, captures memory first, then collects
    supporting artifacts and writes a SHA256 manifest. It never deletes source
    files, never modifies host state, and continues when an individual collector
    fails.

    Every collector is validated: an artifact that is missing, empty, or a CSV
    with zero data rows is reported as FAIL, never OK. The full result table is
    written to 00_meta\collection_summary.csv so that both an analyst and an
    automated consumer can tell exactly which evidence exists.
#>
[CmdletBinding()]
param(
    [string]$CaseDir,
    [string]$EvidenceRoot = 'C:\IR_Evidence',
    [string]$CaseId,
    [switch]$SkipMemory,
    [int]$LookbackDays = 7,
    [int]$WatchSeconds = 0,
    # Skip the interactive prompt (scheduled tasks, CI, scripted runs).
    [switch]$Yes,
    # Skip the ETW kernel-process capture (it needs administrator rights).
    [switch]$NoEtw
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$script:Failures = New-Object 'System.Collections.Generic.List[string]'
$script:Results = New-Object 'System.Collections.Generic.List[object]'
$script:LogPath = $null
# Note: this must NOT be named $script:CaseDir. At script scope $script:CaseDir
# is the same variable as the -CaseDir parameter, and assigning it would erase
# the operator's value.
$script:CaseRoot = $null
$script:Seq = 0

function Write-Log {
    param([string]$Message, [ConsoleColor]$Color = [ConsoleColor]::Gray)
    $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ssK'), $Message
    Write-Host $line -ForegroundColor $Color
    if ($script:LogPath) { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 }
}

# Native stderr arrives as ErrorRecord objects. Writing them straight to a file
# embeds PowerShell's "At line:... CategoryInfo ..." decoration in the evidence,
# and empty stderr lines print as the type name. Keep only the tool's own text.
function ConvertTo-EvidenceLine {
    param($Item)
    if ($null -eq $Item) { return '' }
    $text = if ($Item -is [System.Management.Automation.ErrorRecord]) { $Item.Exception.Message } else { [string]$Item }
    if ($text -eq 'System.Management.Automation.RemoteException') { return '' }
    return $text.TrimEnd([char]13)
}

# Returns $null when the file does not exist, otherwise its size and, for small
# CSV files, the number of data rows. Rows stay $null for large or non-CSV
# artifacts where counting would cost more than the information is worth.
function Get-ArtifactStat {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return $null }
    if (-not (Test-Path -LiteralPath $Path -ErrorAction SilentlyContinue)) { return $null }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return $null }
    # A directory artifact (Prefetch, task XML) is measured by its file count.
    if ($item.PSIsContainer) {
        $inner = @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction SilentlyContinue)
        $sum = [int64]0
        foreach ($file in $inner) { $sum += $file.Length }
        return [PSCustomObject]@{ Bytes = $sum; Rows = $inner.Count; IsDirectory = $true }
    }
    $rows = $null
    if ($item.Extension -ieq '.csv' -and $item.Length -lt 50MB) {
        try { $rows = @(Import-Csv -LiteralPath $Path -ErrorAction Stop).Count } catch { $rows = $null }
    }
    [PSCustomObject]@{ Bytes = [int64]$item.Length; Rows = $rows; IsDirectory = $false }
}

function Get-RelativePath {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path) -or -not $script:CaseRoot) { return $Path }
    if ($Path.StartsWith($script:CaseRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $Path.Substring($script:CaseRoot.Length).TrimStart('\')
    }
    return $Path
}

function Add-Result {
    param(
        [string]$Name,
        [string]$Status,
        [string]$Path,
        [string]$DurationMs,
        [Nullable[int64]]$Bytes = $null,
        [Nullable[int]]$Rows = $null,
        [string]$ErrorText = ''
    )
    $rel = Get-RelativePath $Path
    # The area is the top-level folder of the artifact, e.g. 04_network.
    $area = if ($rel -and $rel.Contains('\')) { $rel.Split('\')[0] } else { 'general' }
    $script:Results.Add([PSCustomObject]@{
        Seq        = $script:Seq
        Area       = $area
        Name       = $Name
        Status     = $Status
        Bytes      = $Bytes
        Rows       = $Rows
        DurationMs = $DurationMs
        Path       = $rel
        Error      = $ErrorText
    })
}

<#
    Runs one collector and validates its output.

    - Native commands are judged by their exit code (a non-zero code is a
      failure even when bytes were written, and the partial output is kept).
    - Cmdlet collectors must pass -ErrorAction Stop inside the action so that a
      non-terminating error such as "Access denied" becomes a failure instead
      of a false OK. This is the bug the previous version had: Get-CimInstance
      failed, wrote nothing, and was logged as OK.
    - After the action the artifact is checked: it must exist and, unless
      -AllowEmpty is set, it must not be empty or a header-only CSV.
#>
function Invoke-Capture {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][scriptblock]$Action,
        [string]$OutFile,
        [string]$Expect,
        [switch]$AllowEmpty,
        [int]$SkipOnExitCode = 0,
        [string]$SkipReason = '',
        [switch]$SkipIfNoDenial
    )
    $script:Seq++
    $target = if ($Expect) { $Expect } else { $OutFile }
    Write-Log "START $Name" DarkGray
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        # Native commands use the process-wide LASTEXITCODE; reset it so a
        # previous command cannot make an unrelated collector fail.
        $global:LASTEXITCODE = 0
        if ($OutFile) {
            # Project to strings before writing: without this, a native command's
            # stderr arrives as an ErrorRecord and Out-File adds PowerShell's own
            # "At line:... CategoryInfo ..." decoration to the evidence file.
            & $Action 2>&1 | ForEach-Object { ConvertTo-EvidenceLine $_ } | Out-File -LiteralPath $OutFile -Encoding UTF8
        } else {
            & $Action
        }
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "exit code $LASTEXITCODE" }

        if ($target) {
            $stat = Get-ArtifactStat $target
            if (-not $stat) { throw "artifact was not created: $(Get-RelativePath $target)" }
            if (-not $AllowEmpty) {
                if ($stat.Bytes -lt 4) { throw "artifact is empty: $(Get-RelativePath $target)" }
                if ($null -ne $stat.Rows -and $stat.Rows -eq 0) { throw "artifact has no data rows: $(Get-RelativePath $target)" }
            }
            $timer.Stop()
            Add-Result $Name 'OK' $target $timer.ElapsedMilliseconds $stat.Bytes $stat.Rows
            Write-Log ("OK  {0}; bytes={1}; rows={2}" -f $Name, $stat.Bytes, $(if ($null -eq $stat.Rows) { '-' } else { $stat.Rows })) Green
        } else {
            $timer.Stop()
            Add-Result $Name 'OK' $null $timer.ElapsedMilliseconds
            Write-Log "OK  $Name" Green
        }
    } catch {
        $timer.Stop()
        $message = $_.Exception.Message
        # An uninstalled event channel or a policy-only registry key does not
        # exist on a default install. That is a normal finding, not a collection
        # failure, and must not inflate the failure count or the exit code.
        if ($SkipOnExitCode -and $message -match ('exit code ' + $SkipOnExitCode + '\b')) {
            $why = if ($SkipReason) { $SkipReason } else { '本机不存在该对象（' + $message + '）' }
            Add-Result $Name 'SKIP' $target $timer.ElapsedMilliseconds $null $null $why
            Write-Log "SKIP $Name —— $why" Yellow
            return
        }
        # "query user" exits 1 simply because nobody is logged on. Only treat the
        # failure as real when the output says access was denied.
        if ($SkipIfNoDenial -and $target -and (Test-Path -LiteralPath $target)) {
            $text = Get-Content -LiteralPath $target -Raw -ErrorAction SilentlyContinue
            if ($text -notmatch '拒绝访问|Access is denied|Access denied') {
                $why = if ($SkipReason) { $SkipReason } else { '本机不存在该对象' }
                Add-Result $Name 'SKIP' $target $timer.ElapsedMilliseconds $null $null $why
                Write-Log "SKIP $Name —— $why" Yellow
                return
            }
        }
        $reason = "FAIL $Name : $message"
        $script:Failures.Add($reason)
        Add-Result $Name 'FAIL' $target $timer.ElapsedMilliseconds $null $null $message
        Write-Log $reason Yellow
    }
}

function New-Directory([string]$Path) {
    # Older Windows PowerShell versions do not expose -LiteralPath on New-Item.
    # These paths are generated by the script and contain no wildcards.
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    # A directory that could not be created must fail loudly: a collector that
    # silently writes nothing is worse than one that reports an error.
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "unable to create directory: $Path"
    }
}

function Get-Sha256([string]$Path) {
    $fileHashCommand = Get-Command Get-FileHash -ErrorAction SilentlyContinue
    if ($fileHashCommand) {
        return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
    }

    # Get-FileHash is unavailable on older Windows PowerShell; certutil is
    # built into supported Windows versions and is sufficient for verification.
    $lines = @(certutil.exe -hashfile $Path SHA256 2>&1)
    $hashLine = $lines | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | Select-Object -First 1
    if (-not $hashLine) { throw "Unable to calculate SHA256 for $Path" }
    return $hashLine.ToString().ToLowerInvariant()
}

# Copy a single evidence file and record the result, so a locked browser
# database or a denied path is visible instead of silently missing.
function Copy-Evidence {
    param([string]$Label, [string]$Source, [string]$Destination)
    Invoke-Capture $Label { Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop } -Expect $Destination
}

# Resolve the exact case directory once. Do not nest a second CaseId beneath it.
if (-not $CaseId) { $CaseId = 'IR-' + (Get-Date -Format 'yyyyMMdd-HHmmss') }
if (-not $CaseDir) { $CaseDir = Join-Path $EvidenceRoot $CaseId }
# Operator-facing prompt with an estimate. Defaults stay compatible
# (C:\IR_Evidence), but a responder can point the case at another volume before
# hundreds of megabytes of hives and logs land on the system drive.
function Read-Answer([string]$Prompt, [string]$Default) {
    try {
        if ([Console]::IsInputRedirected) { return $Default }
        $answer = Read-Host $Prompt
        if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
        return $answer
    } catch {
        return $Default
    }
}

if (-not $Yes) {
    Write-Host ''
    Write-Host '=== 采集参数（回车使用默认值）===' -ForegroundColor Cyan
    $CaseDir = Read-Answer ("案件目录 [{0}]" -f $CaseDir) $CaseDir
    $lookbackAnswer = Read-Answer ("回溯天数，只影响安全事件明细 [{0}]" -f $LookbackDays) ([string]$LookbackDays)
    $parsedDays = 0
    if ([int]::TryParse($lookbackAnswer, [ref]$parsedDays) -and $parsedDays -gt 0) { $LookbackDays = $parsedDays }
    $memoryAnswer = Read-Answer '是否采集内存镜像 (y/n)' $(if ($SkipMemory) { 'n' } else { 'y' })
    $SkipMemory = ($memoryAnswer -match '^(n|no|N)')

    Write-Host ''
    Write-Host '=== 预计耗时 ===' -ForegroundColor Cyan
    $ramGb = $null
    try { $ramGb = [math]::Round((Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).TotalPhysicalMemory / 1GB, 0) } catch { }
    if ($SkipMemory) {
        Write-Host '  内存镜像：跳过'
    } elseif ($ramGb) {
        Write-Host ("  内存镜像：{0} GB，约 {1}–{2} 分钟" -f $ramGb, [math]::Ceiling($ramGb / 4), [math]::Ceiling($ramGb / 2))
    } else {
        Write-Host '  内存镜像：大小未知'
    }
    try {
        $securityLog = Get-WinEvent -ListLog Security -ErrorAction Stop
        if ($securityLog) { Write-Host ("  Security 日志：{0:N0} 条，明细 CSV 耗时与之相关" -f $securityLog.RecordCount) }
    } catch { }
    Write-Host '  注册表 hive 与 evtx：约 300 MB；最后还要对全部产物算 SHA256，约 30–60 秒'

    # 客户机常常只有一个盘，默认写 C: 是对的；风险是在同一个盘上写到一半把系统塞满。
    # 所以在这里就把剩余空间和预计占用摆出来，不够就要求二次确认。
    $freeGb = $null
    try {
        $driveInfo = New-Object System.IO.DriveInfo([System.IO.Path]::GetPathRoot($CaseDir))
        $freeGb = [math]::Round($driveInfo.AvailableFreeSpace / 1GB, 1)
    } catch { }
    $needGb = $null
    if ($freeGb -ne $null) {
        $needGb = 0.4
        if (-not $SkipMemory -and $ramGb) { $needGb = $needGb + $ramGb }
        Write-Host ("  目标卷剩余：{0} GB；本次预计写入：约 {1} GB" -f $freeGb, [math]::Round($needGb, 1))
    }
    Write-Host ''

    if ($freeGb -ne $null -and $needGb -ne $null -and $freeGb -lt $needGb) {
        Write-Host '  [!] 空间不足：写满系统盘会让主机状态进一步劣化，比采不到证据更糟。' -ForegroundColor Red
        Write-Host '      可以改案件目录到别的卷，或在下一问里跳过内存镜像。' -ForegroundColor Yellow
        $go = Read-Answer '仍要继续？(y/N)' 'n'
        if ($go -notmatch '^(y|yes|Y)') {
            Write-Host '已取消，未创建任何文件。' -ForegroundColor Yellow
            exit 0
        }
    }

    $confirm = Read-Answer '开始采集？(Y/n)' 'y'
    if ($confirm -match '^(n|no|N)') {
        Write-Host '已取消，未创建任何文件。' -ForegroundColor Yellow
        exit 0
    }
}

$CaseDir = [System.IO.Path]::GetFullPath($CaseDir)
$script:CaseRoot = $CaseDir
New-Directory $CaseDir
if ((Get-ChildItem -LiteralPath $CaseDir -Force -ErrorAction SilentlyContinue | Measure-Object).Count -gt 0) {
    throw "Case directory is not empty: $CaseDir"
}

foreach ($name in @('00_meta','01_memory','02_system','03_process','04_network','05_persistence','05_persistence\registry','05_persistence\hives','06_logs','07_files','07_files\prefetch','07_files\history')) {
    New-Directory (Join-Path $CaseDir $name)
}
$script:LogPath = Join-Path $CaseDir '00_meta\collection.log'

$start = Get-Date

# Elevation determines which artifacts are reachable; record it up front so a
# thin case can never be mistaken for a clean one.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Log "COL start; case=$CaseId; host=$env:COMPUTERNAME; user=$env:USERNAME" Cyan
Write-Log "Output: $CaseDir" Cyan
if ($isAdmin) {
    Write-Log 'Privilege: elevated (memory, Security log, hives and Prefetch are reachable)' Cyan
} else {
    Write-Log 'Privilege: NOT elevated. Memory, Security log, registry hives, Prefetch and service WMI queries will fail. Re-run as administrator for a usable case.' Yellow
}

# Best-effort OS facts used for the report header and the disk-space check.
$osInfo = $null
try { $osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { $osInfo = $null }

# Optional watch window: take a process/connection baseline before anything
# else, so the end of the run can name what appeared while we were collecting.
# A short-lived implant that exits before the sweep is invisible to a snapshot;
# this at least catches whatever ran during the acquisition.
$script:WatchBaselinePids = $null
$script:WatchBaselineEndpoints = $null
if ($WatchSeconds -gt 0) {
    try {
        $script:WatchBaselinePids = @(Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object { [int]$_.ProcessId })
        $script:WatchBaselineEndpoints = @(Get-NetTCPConnection -ErrorAction Stop | ForEach-Object { '{0}:{1}|{2}:{3}|{4}' -f $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort, $_.State })
        Write-Log "Watch baseline: $($script:WatchBaselinePids.Count) processes, $($script:WatchBaselineEndpoints.Count) endpoints; window ${WatchSeconds}s" Cyan
    } catch {
        $script:WatchBaselinePids = $null
        Write-Log "WARN watch baseline unavailable: $($_.Exception.Message)" Yellow
    }
}

# ETW capture. Microsoft-Windows-Kernel-Process is the closest thing Windows has
# to a unified kernel log, but it is off by default: without it, a process that
# starts and exits between two snapshots leaves no trace. Requires administrator;
# failure is recorded as SKIP and never blocks collection.
$script:EtwSession = 'IR-ETW-Collect'
$etwEtl = Join-Path $CaseDir '03_process\etw_process.etl'
$etwXml = Join-Path $CaseDir '03_process\etw_process.xml'
$script:EtwStarted = $false
if (-not $NoEtw) {
    $etwTimer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $global:LASTEXITCODE = 0
        logman.exe start $script:EtwSession -p 'Microsoft-Windows-Kernel-Process' 0x10 -o $etwEtl -ets *> (Join-Path $CaseDir '03_process\etw.log')
        if ($LASTEXITCODE -ne 0) { throw "logman start 退出码 $LASTEXITCODE" }
        $script:EtwStarted = $true
        $etwTimer.Stop()
        Write-Log 'ETW Kernel-Process 记录已开始' Cyan
    } catch {
        $etwTimer.Stop()
        $why = "无法启动 ETW 会话（通常需要管理员，或被组策略禁用）：$($_.Exception.Message)"
        Write-Log "SKIP etw kernel-process —— $why" Yellow
        Add-Result 'etw kernel-process' 'SKIP' $etwEtl $etwTimer.ElapsedMilliseconds $null $null $why
    }
}

# Memory is first because it is the most volatile evidence.
$memoryPath = Join-Path $CaseDir '01_memory\mem.raw'
$memoryLog = Join-Path $CaseDir '01_memory\memory.log'
$script:Seq++
if ($SkipMemory) {
    Write-Log 'SKIP memory capture requested by operator' Yellow
    Add-Result 'memory image' 'SKIP' $null 0 $null $null 'operator passed -SkipMemory'
} else {
    $winpmem = @(
        (Join-Path $PSScriptRoot 'tools\go-winpmem_amd64_1.0-rc2_signed.exe'),
        (Join-Path $PSScriptRoot 'tools\go-winpmem_amd64_signed.exe'),
        (Join-Path $PSScriptRoot 'tools\winpmem_mini_x64_rc2.exe'),
        (Join-Path $PSScriptRoot 'winpmem_mini_x64_rc2.exe')
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        if (-not $winpmem) { throw 'signed go-winpmem or compatible WinPmem not found under 01_collection\tools' }

        # A raw image is roughly the size of physical RAM. Warn before a long
        # acquisition rather than dying at 80% with a full disk.
        if ($osInfo -and $osInfo.TotalVisibleMemorySize) {
            $required = [int64]$osInfo.TotalVisibleMemorySize * 1024
            $root = [System.IO.Path]::GetPathRoot($CaseDir)
            $drive = New-Object System.IO.DriveInfo($root)
            $free = $drive.AvailableFreeSpace
            if ($free -lt $required) {
                Write-Log ("WARN free space {0:N0} bytes is smaller than physical memory {1:N0} bytes; use -CaseDir on a larger volume" -f $free, $required) Yellow
            }
        }

        $winpmemName = Split-Path -Leaf $winpmem
        $winpmemArgs = if ($winpmemName -like 'go-winpmem*') {
            @('acquire', '--progress', $memoryPath)
        } else {
            @($memoryPath)
        }
        Write-Log "Memory capture: $winpmem; args=$($winpmemArgs -join ' ')" Cyan
        & $winpmem @winpmemArgs *> $memoryLog
        $rc = $LASTEXITCODE
        if (-not (Test-Path -LiteralPath $memoryPath)) { throw "mem.raw was not created (exit code $rc)" }
        $memoryBytes = (Get-Item -LiteralPath $memoryPath).Length
        if ($memoryBytes -lt 64MB) { throw "mem.raw is too small ($memoryBytes bytes; exit code $rc); acquisition is invalid" }
        if ($rc -and $rc -ne 0) { throw "WinPmem returned exit code $rc after writing $memoryBytes bytes" }
        $timer.Stop()
        Add-Result 'memory image' 'OK' $memoryPath $timer.ElapsedMilliseconds $memoryBytes $null
        Write-Log "OK  memory capture; bytes=$memoryBytes; exit code 0" Green
    } catch {
        $timer.Stop()
        $reason = "FAIL memory capture: $($_.Exception.Message)"
        $script:Failures.Add($reason)
        Add-Result 'memory image' 'FAIL' $memoryPath $timer.ElapsedMilliseconds $null $null $_.Exception.Message
        Write-Log $reason Red
    }
}

$system = Join-Path $CaseDir '02_system'
Invoke-Capture 'systeminfo' { systeminfo } (Join-Path $system 'systeminfo.txt')
Invoke-Capture 'hostname' { hostname } (Join-Path $system 'hostname.txt')
Invoke-Capture 'whoami /all' { whoami /all } (Join-Path $system 'whoami.txt')
Invoke-Capture 'computerinfo' { Get-ComputerInfo -Property CsName,OsName,OsVersion,OsBuildNumber,WindowsProductName,WindowsVersion,OsArchitecture -ErrorAction Stop } (Join-Path $system 'computerinfo.txt')
Invoke-Capture 'hotfix' { Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn } (Join-Path $system 'hotfix.txt') -AllowEmpty
Invoke-Capture 'patches (CIM)' {
    Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop |
        Select-Object HotFixID,Description,InstalledOn,InstalledBy |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $system 'patches.csv')
} -Expect (Join-Path $system 'patches.csv')
$w32time = Get-Service -Name w32time -ErrorAction SilentlyContinue
if ($w32time -and $w32time.Status -ne 'Running') {
    $why = "W32Time 服务未运行（$($w32time.Status)），无法查询时间同步状态"
    Add-Result 'time status' 'SKIP' (Join-Path $system 'time_status.txt') 0 $null $null $why
    Write-Log "SKIP time status —— $why" Yellow
} else {
    Invoke-Capture 'time status' { w32tm /query /status } (Join-Path $system 'time_status.txt')
}
Invoke-Capture 'timezone' { Get-TimeZone -ErrorAction Stop | Format-List } (Join-Path $system 'timezone.txt')
Invoke-Capture 'asset identity' {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop
    [PSCustomObject]@{
        Hostname             = $cs.Name
        Manufacturer         = $cs.Manufacturer
        Model                = $cs.Model
        Domain               = $cs.Domain
        TotalPhysicalMemory  = $cs.TotalPhysicalMemory
        SerialNumber         = $bios.SerialNumber
        BiosVersion          = @($bios.SMBIOSBIOSVersion) -join '; '
        LastBootUpTime       = $osInfo.LastBootUpTime
        OsCaption            = $osInfo.Caption
        OsVersion            = $osInfo.Version
        InstallDate          = $osInfo.InstallDate
        LocalDateTimeUtc     = (Get-Date).ToUniversalTime().ToString('o')
    } | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $system 'asset_identity.csv')
} -Expect (Join-Path $system 'asset_identity.csv')
Invoke-Capture 'local users' {
    Get-LocalUser -ErrorAction Stop | Select-Object Name,Enabled,LastLogon,PasswordLastSet,PasswordRequired,Description |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $system 'local_users.csv')
} -Expect (Join-Path $system 'local_users.csv')
Invoke-Capture 'local administrators' {
    Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | Select-Object Name,ObjectClass,PrincipalSource,SID |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $system 'local_admins.csv')
} -Expect (Join-Path $system 'local_admins.csv')
Invoke-Capture 'net user' { net.exe user } (Join-Path $system 'net_user.txt')
Invoke-Capture 'net localgroup administrators' { net.exe localgroup administrators } (Join-Path $system 'net_localgroup_admins.txt')
Invoke-Capture 'defender status' {
    Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated,QuickScanStartTime,FullScanStartTime,IsTamperProtected |
        Format-List | Out-String
} (Join-Path $system 'defender_status.txt')
Invoke-Capture 'kernel drivers' {
    Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Select-Object Name,DisplayName,State,StartMode,PathName,ServiceType |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $system 'drivers.csv')
} -Expect (Join-Path $system 'drivers.csv')
Invoke-Capture 'network adapters' {
    Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction Stop |
        Select-Object Description,MACAddress,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,DHCPEnabled,DHCPServer,DomainDNSRegistrationEnabled |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $system 'network_adapters.csv')
} -Expect (Join-Path $system 'network_adapters.csv')

$process = Join-Path $CaseDir '03_process'
Invoke-Capture 'process list with command line' {
    @(Get-CimInstance Win32_Process -ErrorAction Stop) |
        Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate,
            # CreationDate is host-local. Convert on the host, where the offset is
            # known: a later analysis machine in another timezone cannot recover it.
            @{Name='CreationDateUtc';Expression={ if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { '' } }} |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $process 'processes.csv')
} -Expect (Join-Path $process 'processes.csv')
Invoke-Capture 'process list (Get-Process fallback)' {
    Get-Process -ErrorAction Stop |
        Select-Object Id,ProcessName,Path,Company,Product,Description,StartTime,CPU,WorkingSet64,
            @{Name='StartTimeUtc';Expression={ try { if ($_.StartTime) { $_.StartTime.ToUniversalTime().ToString('o') } else { '' } } catch { '' } }} |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $process 'processes_basic.csv')
} -Expect (Join-Path $process 'processes_basic.csv')
Invoke-Capture 'services' {
    @(Get-CimInstance Win32_Service -ErrorAction Stop) |
        Select-Object Name,DisplayName,State,StartMode,StartName,PathName,ProcessId,ServiceType |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $process 'services.csv')
} -Expect (Join-Path $process 'services.csv')
# Signature status of running binaries outside Windows/Program Files. Unsigned
# binaries started from a user directory are one of the cheapest incident
# signals, and the check must happen on the host: the analysis machine does not
# have these files.
Invoke-Capture 'process signatures' {
    $paths = @(Get-CimInstance Win32_Process -ErrorAction Stop |
        Where-Object { $_.ExecutablePath } |
        Select-Object -ExpandProperty ExecutablePath -Unique)
    $outside = @($paths | Where-Object { $_ -notlike 'C:\Windows\*' -and $_ -notlike 'C:\Program Files*' })
    if ($outside.Count -eq 0) { $outside = $paths }
    $rows = foreach ($path in $outside) {
        $status = 'Unknown'
        $signer = ''
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
            $status = [string]$sig.Status
            if ($sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
        } catch { }
        [PSCustomObject]@{ Path = $path; Status = $status; Signer = $signer }
    }
    $rows | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $process 'process_signatures.csv')
} -Expect (Join-Path $process 'process_signatures.csv')
Invoke-Capture 'task list' { tasklist /svc } (Join-Path $process 'tasklist_svc.txt')
Invoke-Capture 'scheduled task list' { schtasks /query /fo LIST /v } (Join-Path $process 'scheduled_tasks.txt')
Invoke-Capture 'logon sessions' { query user } (Join-Path $process 'logon_sessions.txt') -SkipIfNoDenial -SkipReason '本机当前没有交互式登录会话（query user 无输出）'

$network = Join-Path $CaseDir '04_network'
# netstat -ano works without elevation and is the reliable baseline; -b adds
# image names but needs administrator rights and can be very slow.
Invoke-Capture 'netstat -ano' { netstat -ano } (Join-Path $network 'netstat_ano.txt')
if ($isAdmin) {
    Invoke-Capture 'netstat with owners' { netstat -anob } (Join-Path $network 'netstat_anob.txt')
} else {
    Write-Log 'SKIP netstat -anob (requires elevation)' Yellow
}
Invoke-Capture 'TCP connections (CIM)' {
    @(Get-NetTCPConnection -ErrorAction Stop) |
        Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess,
            @{Name='ProcessName';Expression={ if ($_.OwningProcess -eq 0) { '' } else { try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { '' } } }} |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $network 'connections.csv')
} -Expect (Join-Path $network 'connections.csv')
Invoke-Capture 'UDP endpoints (CIM)' {
    @(Get-NetUDPEndpoint -ErrorAction Stop) |
        Select-Object LocalAddress,LocalPort,OwningProcess,
            @{Name='ProcessName';Expression={ if ($_.OwningProcess -eq 0) { '' } else { try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { '' } } }} |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $network 'udp_endpoints.csv')
} -Expect (Join-Path $network 'udp_endpoints.csv')
Invoke-Capture 'ipconfig /all' { ipconfig /all } (Join-Path $network 'ipconfig_all.txt')
Invoke-Capture 'DNS cache' { ipconfig /displaydns } (Join-Path $network 'dns_cache.txt')
Invoke-Capture 'ARP cache' { arp -a } (Join-Path $network 'arp.txt')
Invoke-Capture 'routes' { route print } (Join-Path $network 'routes.txt')
Invoke-Capture 'firewall profiles' { netsh advfirewall show allprofiles } (Join-Path $network 'firewall_profiles.txt')
Invoke-Capture 'RDP sessions' { query session } (Join-Path $network 'rdp_sessions.txt') -SkipIfNoDenial -SkipReason '本机当前没有 RDP/终端会话（query session 无输出）'
Invoke-Capture 'SMB connections' { Get-SmbConnection -ErrorAction Stop | Format-List | Out-String } (Join-Path $network 'smb_connections.txt')
Invoke-Capture 'SMB shares' {
    Get-SmbShare -ErrorAction Stop | Select-Object Name,Path,Description,Special,ScopeName |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $network 'smb_shares.csv')
} -Expect (Join-Path $network 'smb_shares.csv')
Invoke-Capture 'net share' { net.exe share } (Join-Path $network 'net_share.txt')
Invoke-Capture 'net use' { net.exe use } (Join-Path $network 'net_use.txt') -AllowEmpty

$persistence = Join-Path $CaseDir '05_persistence'
# Why an optional key can be missing. Stated in the log and in
# collection_summary.csv so a SKIP never looks like an unexplained hole.
$registrySkipReason = @{
    'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run' = '该键仅在域/组策略配置了 Run 项后创建，本机未配置策略'
}
$regDir = Join-Path $persistence 'registry'
foreach ($key in @(
    'HKLM\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKCU\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM\System\CurrentControlSet\Services',
    'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon',
    'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
    'HKLM\System\CurrentControlSet\Control\Session Manager',
    'HKLM\System\CurrentControlSet\Enum\USBSTOR',
    'HKLM\Software\Microsoft\Windows NT\CurrentVersion\NetworkList'
)) {
    $safe = $key -replace '[\\ ]', '_'
    $regFile = Join-Path $regDir "registry_$safe.reg"
    # A missing key is a normal finding: Policies\Explorer\Run only exists once
    # group policy created it. Check first so it is recorded as SKIP, not FAIL.
    $regPath = $key -replace '^HKLM\\', 'HKLM:\' -replace '^HKCU\\', 'HKCU:\'
    if (-not (Test-Path -LiteralPath $regPath)) {
        $why = if ($registrySkipReason.ContainsKey($key)) { $registrySkipReason[$key] } else { '该注册表键在本机不存在' }
        Add-Result "registry $key" 'SKIP' $regFile 0 $null $null $why
        Write-Log "SKIP registry $key —— $why" Yellow
        continue
    }
    Invoke-Capture "registry $key" { reg.exe export $key $regFile /y | Out-Null } -Expect $regFile
}

# Whole hives are the highest-value addition for offline analysis: they carry
# Amcache, ShimCache, UserAssist, BAM and USB history that no live query exposes.
$hiveDir = Join-Path $persistence 'hives'
foreach ($hive in @('SYSTEM','SOFTWARE','SAM','SECURITY')) {
    $hiveFile = Join-Path $hiveDir "$hive.hiv"
    Invoke-Capture "hive $hive" { reg.exe save "HKLM\$hive" $hiveFile /y } -Expect $hiveFile
}
# NTUSER hives of every currently loaded profile (RunMRU, TypedPaths, UserAssist).
try {
    $loadedSids = @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction Stop |
        Where-Object { $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$' } |
        Select-Object -ExpandProperty PSChildName)
    foreach ($sid in $loadedSids) {
        $ntUser = Join-Path $hiveDir "NTUSER_$sid.hiv"
        Invoke-Capture "hive NTUSER $sid" { reg.exe save "HKU\$sid" $ntUser /y } -Expect $ntUser
    }
} catch {
    Write-Log "WARN loaded user hives not enumerated: $($_.Exception.Message)" Yellow
}

Invoke-Capture 'WMI event consumers' {
    @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction Stop) |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $persistence 'wmi_consumers.csv')
} -Expect (Join-Path $persistence 'wmi_consumers.csv') -AllowEmpty
Invoke-Capture 'WMI event filters' {
    @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop) |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $persistence 'wmi_filters.csv')
} -Expect (Join-Path $persistence 'wmi_filters.csv') -AllowEmpty
# Without the binding a consumer/filter pair cannot be proven to be active.
Invoke-Capture 'WMI filter-to-consumer bindings' {
    @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop) |
        Select-Object Filter,Consumer,CreatorSID |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $persistence 'wmi_bindings.csv')
} -Expect (Join-Path $persistence 'wmi_bindings.csv') -AllowEmpty
Invoke-Capture 'startup commands' {
    @(Get-CimInstance Win32_StartupCommand -ErrorAction Stop) |
        Select-Object Name,Command,Location,User |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $persistence 'startup_commands.csv')
} -Expect (Join-Path $persistence 'startup_commands.csv') -AllowEmpty

# Task XML files are the authoritative scheduled-task definition; schtasks text
# output truncates arguments.
Invoke-Capture 'scheduled task definitions' {
    $tasksSource = Join-Path $env:SystemRoot 'System32\Tasks'
    $tasksTarget = Join-Path $persistence 'scheduled_tasks_xml'
    New-Directory $tasksTarget
    $files = @(Get-ChildItem -LiteralPath $tasksSource -File -Recurse -Force -ErrorAction Stop)
    if ($files.Count -eq 0) { throw "no task definitions under $tasksSource" }
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($tasksSource.Length).TrimStart('\')
        $dest = Join-Path $tasksTarget $relative
        $destDir = Split-Path -Parent $dest
        if (-not (Test-Path -LiteralPath $destDir)) { New-Directory $destDir }
        Copy-Item -LiteralPath $file.FullName -Destination $dest -Force -ErrorAction Stop
    }
    $copied = @(Get-ChildItem -LiteralPath $tasksTarget -File -Recurse -Force -ErrorAction Stop)
    if ($copied.Count -eq 0) { throw 'task definitions were not copied' }
    Write-Log "Task definitions copied; count=$($copied.Count)" Cyan
} -Expect (Join-Path $persistence 'scheduled_tasks_xml') -AllowEmpty

$logs = Join-Path $CaseDir '06_logs'
foreach ($log in @('Security','System','Application','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-TaskScheduler/Operational')) {
    $safe = $log -replace '[/\\:]', '_'
    $evtx = Join-Path $logs "$safe.evtx"
    $channelReason = if ($log -match 'Sysmon') { '未安装 Sysmon，该事件通道不存在' } else { '本机不存在该事件通道' }
    Invoke-Capture "event log $log" { wevtutil.exe epl $log $evtx } -Expect $evtx -SkipOnExitCode 15007 -SkipReason $channelReason
}
Write-Log "NOTICE: building the recent Security event CSV; on a busy host this can take several minutes. Do not close the window." Yellow
Invoke-Capture 'recent security events' {
    Get-WinEvent -FilterHashtable @{ LogName='Security'; StartTime=(Get-Date).AddDays(-$LookbackDays) } -ErrorAction Stop |
        Select-Object @{Name='TimeCreatedUtc';Expression={ $_.TimeCreated.ToUniversalTime().ToString('o') }},Id,ProviderName,RecordId,Message |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $logs "security_${LookbackDays}d.csv")
} -Expect (Join-Path $logs "security_${LookbackDays}d.csv") -AllowEmpty
# A compact, high-signal subset: logon, privilege use, process creation, account
# changes, service install and log clearing. Full Message is kept because the
# fields that matter (service name, image path, target account) live in it.
Invoke-Capture 'key security events' {
    $ids = @(4624,4625,4648,4672,4688,4720,4726,4732,4756,1102,104)
    Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=$ids; StartTime=(Get-Date).AddDays(-$LookbackDays) } -ErrorAction Stop |
        Select-Object @{Name='TimeCreatedUtc';Expression={ $_.TimeCreated.ToUniversalTime().ToString('o') }},Id,ProviderName,RecordId,Message |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $logs "security_key_events_${LookbackDays}d.csv")
} -Expect (Join-Path $logs "security_key_events_${LookbackDays}d.csv") -AllowEmpty
# 7045 carries the service name and image path in fixed property slots, which is
# locale-independent unlike parsing the localized message text.
Invoke-Capture 'service install events' {
    Get-WinEvent -FilterHashtable @{ LogName='System'; Id=@(7045,7040); StartTime=(Get-Date).AddDays(-$LookbackDays) } -ErrorAction Stop |
        Select-Object @{Name='TimeCreatedUtc';Expression={ $_.TimeCreated.ToUniversalTime().ToString('o') }},Id,ProviderName,RecordId,
            @{Name='ServiceName';Expression={ if ($_.Id -eq 7045) { $_.Properties[0].Value } else { '' } }},
            @{Name='ImagePath';Expression={ if ($_.Id -eq 7045) { $_.Properties[1].Value } else { '' } }},
            @{Name='ServiceType';Expression={ if ($_.Id -eq 7045) { $_.Properties[2].Value } else { '' } }},
            @{Name='StartType';Expression={ if ($_.Id -eq 7045) { $_.Properties[3].Value } else { '' } }},
            @{Name='AccountName';Expression={ if ($_.Id -eq 7045) { $_.Properties[4].Value } else { '' } }},
            Message |
        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $logs "system_service_events_${LookbackDays}d.csv")
} -Expect (Join-Path $logs "system_service_events_${LookbackDays}d.csv") -AllowEmpty

$files = Join-Path $CaseDir '07_files'
$prefetch = Join-Path $files 'prefetch'
Invoke-Capture 'Prefetch copy' {
    $prefetchSource = Join-Path $env:SystemRoot 'Prefetch'
    if (-not (Test-Path -LiteralPath $prefetchSource -PathType Container)) {
        throw "Prefetch directory does not exist: $prefetchSource"
    }

    # -LiteralPath does not expand *.pf. Enumerate first, then copy each exact
    # path so an empty or partial collection cannot be reported as successful.
    $prefetchFiles = @(Get-ChildItem -LiteralPath $prefetchSource -Filter '*.pf' -File -Force -ErrorAction Stop)
    if ($prefetchFiles.Count -eq 0) {
        throw "No Prefetch files found in $prefetchSource"
    }
    foreach ($prefetchFile in $prefetchFiles) {
        Copy-Item -LiteralPath $prefetchFile.FullName -Destination $prefetch -Force -ErrorAction Stop
    }

    $copiedPrefetch = @(Get-ChildItem -LiteralPath $prefetch -Filter '*.pf' -File -Force -ErrorAction Stop)
    if ($copiedPrefetch.Count -ne $prefetchFiles.Count) {
        throw "Prefetch copy incomplete: source=$($prefetchFiles.Count), copied=$($copiedPrefetch.Count)"
    }
    Write-Log "Prefetch files copied; count=$($copiedPrefetch.Count)" Cyan
} -Expect $prefetch -AllowEmpty

$history = Join-Path $files 'history'
$hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
if (Test-Path -LiteralPath $hostsFile) {
    Copy-Evidence 'hosts file' $hostsFile (Join-Path $files 'hosts.txt')
}

$userRoot = Join-Path $env:SystemDrive 'Users'
$users = @(Get-ChildItem -LiteralPath $userRoot -Directory -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notin @('Public','Default','Default User','All Users') })
foreach ($u in $users) {
    $historyFile = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path -LiteralPath $historyFile) {
        Copy-Evidence "powershell history $($u.Name)" $historyFile (Join-Path $history "powershell_history_$($u.Name).txt")
    }
    foreach ($rel in @('.ssh\known_hosts','.ssh\config','.gitconfig')) {
        $src = Join-Path $u.FullName $rel
        if (Test-Path -LiteralPath $src) {
            Copy-Evidence "user file $rel $($u.Name)" $src (Join-Path $history ("{0}_{1}" -f ($rel -replace '[\\]','_'), $u.Name))
        }
    }
    foreach ($browser in @(
        @{ Name='chrome'; Path='AppData\Local\Google\Chrome\User Data\Default\History' },
        @{ Name='edge'; Path='AppData\Local\Microsoft\Edge\User Data\Default\History' },
        @{ Name='firefox'; Path='AppData\Roaming\Mozilla\Firefox\Profiles' }
    )) {
        $source = Join-Path $u.FullName $browser.Path
        if (Test-Path -LiteralPath $source -PathType Leaf) {
            Copy-Evidence "$($browser.Name) history $($u.Name)" $source (Join-Path $history "$($browser.Name)_history_$($u.Name).db")
        }
    }
}

$cutoff = (Get-Date).AddDays(-$LookbackDays)
$recentRoots = @(
    (Join-Path $env:SystemRoot 'Temp'),
    (Join-Path $env:SystemDrive 'Temp')
)
foreach ($u in $users) {
    $recentRoots += (Join-Path $u.FullName 'AppData\Local\Temp')
    $recentRoots += (Join-Path $u.FullName 'Downloads')
}
foreach ($root in ($recentRoots | Select-Object -Unique)) {
    if (Test-Path -LiteralPath $root -PathType Container) {
        $safeRoot = $root -replace '[:\\]', '_'
        $recentCsv = Join-Path $files "recent_$safeRoot.csv"
        Invoke-Capture "recent files $root" {
            @(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction Stop |
                Where-Object LastWriteTime -ge $cutoff |
                Select-Object FullName,Length,CreationTime,LastWriteTime) |
                Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath $recentCsv
        } -Expect $recentCsv -AllowEmpty
    }
}

# End of the watch window: diff against the baseline.
if ($WatchSeconds -gt 0 -and $script:WatchBaselinePids) {
    Write-Log "Watching ${WatchSeconds}s for new processes and connections..." Cyan
    Start-Sleep -Seconds $WatchSeconds

    $newProcessFile = Join-Path $process 'new_processes.csv'
    Invoke-Capture 'watch: new processes' {
        $baseline = $script:WatchBaselinePids
        $rows = @(Get-CimInstance Win32_Process -ErrorAction Stop |
            Where-Object { $baseline -notcontains [int]$_.ProcessId } |
            Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine,
                @{Name='CreationDateUtc';Expression={ if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { '' } }})
        $rows | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath $newProcessFile
        Write-Log "New processes during watch: $($rows.Count)" Cyan
    } -Expect $newProcessFile -AllowEmpty

    $newConnFile = Join-Path $network 'new_connections.csv'
    Invoke-Capture 'watch: new connections' {
        $baseline = $script:WatchBaselineEndpoints
        @(Get-NetTCPConnection -ErrorAction Stop | Where-Object {
            ($baseline -notcontains ('{0}:{1}|{2}:{3}|{4}' -f $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort, $_.State))
        } | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess,
            @{Name='ProcessName';Expression={ if ($_.OwningProcess -eq 0) { '' } else { try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { '' } } }} |
            Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath $newConnFile)
        Write-Log "New connections during watch: count logged" Cyan
    } -Expect $newConnFile -AllowEmpty
}

# Stop the ETW session and convert the trace to XML. XML keeps element names in
# English, unlike the localized CSV that tracerpt writes.
if ($script:EtwStarted) {
    Invoke-Capture 'etw kernel-process' {
        logman.exe stop $script:EtwSession -ets *> $null
        if (-not (Test-Path -LiteralPath $etwEtl)) { throw 'ETL 未生成' }
        tracerpt.exe $etwEtl -o $etwXml -of XML -y *> $null
        if (-not (Test-Path -LiteralPath $etwXml)) { throw 'tracerpt 未生成 XML' }
    } -Expect $etwXml
}

$end = Get-Date

# Machine-readable summary: one row per artifact with status, size, row count.
$summaryPath = Join-Path $CaseDir '00_meta\collection_summary.csv'
$script:Results | Select-Object Seq,Area,Name,Status,Bytes,Rows,DurationMs,Path,Error |
    Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath $summaryPath
$okCount = @($script:Results | Where-Object Status -eq 'OK').Count
$failCount = @($script:Results | Where-Object Status -eq 'FAIL').Count
$skipCount = @($script:Results | Where-Object Status -eq 'SKIP').Count

# Record the collector and acquisition tools themselves, so the case states
# exactly which binaries produced the evidence.
try {
    $toolLines = @()
    $toolLines += "collector=$PSCommandPath"
    $toolLines += "collector_sha256=$(Get-Sha256 $PSCommandPath)"
    $toolLines += "powershell=$($PSVersionTable.PSVersion)"
    $toolLines += "os=$($osInfo.Caption) $($osInfo.Version)"
    foreach ($tool in @(
        (Join-Path $PSScriptRoot 'tools\go-winpmem_amd64_1.0-rc2_signed.exe'),
        (Join-Path $PSScriptRoot 'tools\go-winpmem_amd64_signed.exe'),
        (Join-Path $PSScriptRoot 'winpmem_mini_x64_rc2.exe')
    )) {
        if (Test-Path -LiteralPath $tool) {
            $toolLines += "winpmem=$([System.IO.Path]::GetFileName($tool)) sha256=$(Get-Sha256 $tool)"
        }
    }
    $toolLines | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $CaseDir '00_meta\tool_manifest.txt')
} catch {
    Write-Log "WARN tool manifest not written: $($_.Exception.Message)" Yellow
}

$lastBootUtc = $null
try {
    if ($osInfo -and $osInfo.LastBootUpTime) { $lastBootUtc = $osInfo.LastBootUpTime.ToUniversalTime().ToString('o') }
} catch { $lastBootUtc = $null }

$metadata = [ordered]@{
    CaseId            = $CaseId
    Hostname          = $env:COMPUTERNAME
    Operator          = "$env:USERDOMAIN\$env:USERNAME"
    Elevated          = $isAdmin
    StartedAt         = $start.ToUniversalTime().ToString('o')
    FinishedAt        = $end.ToUniversalTime().ToString('o')
    DurationSeconds   = [math]::Round(($end - $start).TotalSeconds, 1)
    LookbackDays      = $LookbackDays
    OsCaption         = if ($osInfo) { $osInfo.Caption } else { $null }
    OsVersion         = if ($osInfo) { $osInfo.Version } else { $null }
    LastBootUpTime    = $lastBootUtc
    MemoryPath        = if (Test-Path -LiteralPath $memoryPath) { '01_memory\mem.raw' } else { $null }
    MemoryBytes       = if (Test-Path -LiteralPath $memoryPath) { (Get-Item -LiteralPath $memoryPath).Length } else { $null }
    ArtifactCount     = $script:Results.Count
    OkCount           = $okCount
    FailureCount      = $failCount
    SkippedCount      = $skipCount
    Failures          = @($script:Failures)
}
$metadata | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $CaseDir '00_meta\collection.json')
$manifestPath = Join-Path $CaseDir '00_meta\sha256_manifest.csv'
Write-Log "COL finished; preparing hash manifest; ok=$okCount; failed=$failCount; skipped=$skipCount" Cyan

# The manifest is written last and therefore covers the summary and metadata.
$manifest = foreach ($file in Get-ChildItem -LiteralPath $CaseDir -Recurse -File | Where-Object FullName -ne $manifestPath) {
    $hash = Get-Sha256 $file.FullName
    [PSCustomObject]@{
        RelativePath = $file.FullName.Substring($CaseDir.Length).TrimStart('\')
        SizeBytes = $file.Length
        LastWriteTimeUtc = $file.LastWriteTimeUtc.ToString('o')
        SHA256 = $hash
    }
}
$manifest | Sort-Object RelativePath | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath $manifestPath
# Console only: writing to collection.log here would change a file that was
# just hashed and break verification in the analysis stage.
Write-Host "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ssK')] COL hash manifest created; files=$(@($manifest).Count)" -ForegroundColor Cyan

if ($failCount -gt 0) { exit 2 }
exit 0
