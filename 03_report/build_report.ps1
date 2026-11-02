[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$CaseDir,
    [string]$AnalysisDir,
    [string]$OutputDir
)

$ErrorActionPreference = 'Stop'
$CaseDir = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $CaseDir -ErrorAction Stop))
if (-not $AnalysisDir) { $AnalysisDir = Join-Path (Split-Path $CaseDir -Parent) ((Split-Path $CaseDir -Leaf) + '-analysis') }
if (-not $OutputDir) { $OutputDir = Join-Path (Split-Path $CaseDir -Parent) ((Split-Path $CaseDir -Leaf) + '-report') }
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$metadataPath = Join-Path $CaseDir '00_meta\collection.json'
$metadata = if (Test-Path -LiteralPath $metadataPath) { Get-Content -Raw -LiteralPath $metadataPath | ConvertFrom-Json } else { $null }
$manifestPath = Join-Path $CaseDir '00_meta\sha256_manifest.csv'
$manifestCount = if (Test-Path -LiteralPath $manifestPath) { @(Import-Csv -LiteralPath $manifestPath).Count } else { 0 }
$manifestHash = if (Test-Path -LiteralPath $manifestPath) { (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestPath).Hash.ToLowerInvariant() } else { $null }

# The collection summary is the authoritative list of what was and was not
# acquired; the report must show it rather than only the failure count.
$summaryPath = Join-Path $CaseDir '00_meta\collection_summary.csv'
$summary = if (Test-Path -LiteralPath $summaryPath) { @(Import-Csv -LiteralPath $summaryPath) } else { @() }
$summaryOk = @($summary | Where-Object Status -eq 'OK').Count
$summaryFail = @($summary | Where-Object Status -eq 'FAIL').Count
$summarySkip = @($summary | Where-Object Status -eq 'SKIP').Count
$memoryPresent = Test-Path -LiteralPath (Join-Path $CaseDir '01_memory\mem.raw')

$verificationPath = Join-Path $AnalysisDir '00_meta\hash_verification.csv'
$verification = if (Test-Path -LiteralPath $verificationPath) { @(Import-Csv -LiteralPath $verificationPath) } else { @() }
$volatilityCount = if (Test-Path -LiteralPath (Join-Path $AnalysisDir 'volatility')) { @(Get-ChildItem -LiteralPath (Join-Path $AnalysisDir 'volatility') -File).Count } else { 0 }

$caseId = if ($metadata.CaseId) { $metadata.CaseId } else { Split-Path $CaseDir -Leaf }
$failureText = if ($metadata.Failures) { '- ' + (($metadata.Failures) -join "`n- ") } else { '无' }
$verificationSummary = if ($verification.Count -eq 0) { '未找到 ANA 验真结果' } else { "MATCH=$(@($verification | Where-Object Status -eq 'MATCH').Count); PROBLEM=$(@($verification | Where-Object Status -ne 'MATCH').Count)" }
$elevationText = if ($metadata.Elevated -eq $true) { '是' } elseif ($metadata.Elevated -eq $false) { '否（内存、Security 日志、注册表 hive、Prefetch 等可能缺失）' } else { '未知' }
$memoryText = if ($memoryPresent) { '存在' } else { '缺失' }

# A collection that ran without elevation is not a complete case. Surface it at
# the top of the report instead of leaving it to a footnote.
$elevationWarning = if ($metadata.Elevated -eq $false) {
    "`n> **警告：本次采集未以管理员权限运行。** 内存镜像、Security 日志、注册表 hive、Prefetch 与部分 WMI 查询不可用，报告结论的覆盖面受限。详见 00_meta\collection_summary.csv。`n"
} else { '' }

$report = @"
# 事件响应报告：$caseId

> 状态：草稿。本文档由工具生成，必须由分析人员复核、补充并签字。
$elevationWarning
## 1. 案件信息

| 字段 | 内容 |
|---|---|
| 案件 ID | $caseId |
| 主机 | $($metadata.Hostname) |
| 操作者 | $($metadata.Operator) |
| 提权运行 | $elevationText |
| 采集开始 (UTC) | $($metadata.StartedAt) |
| 采集结束 (UTC) | $($metadata.FinishedAt) |
| 内存镜像 | $memoryText |
| collection 产物数 | $manifestCount |
| 采集项 OK / FAIL / SKIP | $summaryOk / $summaryFail / $summarySkip |
| ANA hash 验真 | $verificationSummary |
| Volatility 结果数 | $volatilityCount |

## 2. 执行摘要

### 已确认事实

- [填写：引用具体证据文件和 SHA256]

### 高置信度判断

- [填写：说明依据、时间范围和置信度]

### 待验证事项

- [填写：负责人、验证动作和截止时间]

## 3. 时间线

详见 `timeline.csv`。每一行应包含时间、主机/账户、事件、证据路径和置信度。

## 4. IOC 与处置

详见 `ioc.csv`。IOC 必须注明来源、类型、是否已验证、检测规则和处置状态。

## 5. 证据与完整性

- 原始 collection 清单：`$(Join-Path $CaseDir '00_meta\sha256_manifest.csv')`
- 清单自身 SHA256：`$manifestHash`
- ANA 验真结果：`$verificationPath`
- 采集项明细：`$summaryPath`
- 证据移交记录：`chain_of_custody.csv`

### collection 过程失败记录

```text
$failureText
```

## 6. 影响范围与处置建议

- [填写：受影响主机、账户、凭据、横向活动]
- [填写：隔离、阻断、凭据轮换、重建或恢复动作]
- [填写：复盘和检测改进]

## 7. 审核

| 角色 | 姓名 | 时间 | 签名 |
|---|---|---|---|
| 分析 |  |  |  |
| 复核 |  |  |  |
| 业务/系统负责人 |  |  |  |
"@
$report | Set-Content -LiteralPath (Join-Path $OutputDir 'report.md') -Encoding UTF8

# Timeline and custody files are seeded with objective collection facts and then
# left alone, so analyst edits are never overwritten by a later re-run.
$timelinePath = Join-Path $OutputDir 'timeline.csv'
if (-not (Test-Path -LiteralPath $timelinePath)) {
    $timeline = @()
    if ($metadata.StartedAt) {
        $timeline += [PSCustomObject]@{
            Timestamp = $metadata.StartedAt; Host = $metadata.Hostname; Account = $metadata.Operator
            Event = '采集开始'; EvidencePath = '00_meta\collection.log'; Confidence = '事实'; Analyst = $metadata.Operator; Notes = 'COL start'
        }
    }
    if ($metadata.FinishedAt) {
        $timeline += [PSCustomObject]@{
            Timestamp = $metadata.FinishedAt; Host = $metadata.Hostname; Account = $metadata.Operator
            Event = '采集结束'; EvidencePath = '00_meta\sha256_manifest.csv'; Confidence = '事实'; Analyst = $metadata.Operator; Notes = "files=$manifestCount"
        }
    }
    if ($timeline.Count -gt 0) {
        $timeline | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath $timelinePath
    } else {
        'Timestamp,Host,Account,Event,EvidencePath,Confidence,Analyst,Notes' | Set-Content -LiteralPath $timelinePath -Encoding UTF8
    }
}
if (-not (Test-Path -LiteralPath (Join-Path $OutputDir 'ioc.csv'))) {
    'Type,Value,SourceEvidence,FirstSeen,LastSeen,Confidence,Action,Status,Notes' |
        Set-Content -LiteralPath (Join-Path $OutputDir 'ioc.csv') -Encoding UTF8
}
$custodyPath = Join-Path $OutputDir 'chain_of_custody.csv'
if (-not (Test-Path -LiteralPath $custodyPath)) {
    if ($manifestHash) {
        [PSCustomObject]@{
            Timestamp = if ($metadata.FinishedAt) { $metadata.FinishedAt } else { (Get-Date).ToUniversalTime().ToString('o') }
            Operator = $metadata.Operator
            Action = '采集完成并生成清单'
            EvidenceID = $caseId
            Description = "collection artifacts=$manifestCount"
            SourcePath = $CaseDir
            SHA256 = $manifestHash
            DestinationPath = $OutputDir
            Receiver = ''
            Notes = 'report 生成时记录的客观事实，移交签字由人工补全'
        } | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath $custodyPath
    } else {
        'Timestamp,Operator,Action,EvidenceID,Description,SourcePath,SHA256,DestinationPath,Receiver,Notes' |
            Set-Content -LiteralPath $custodyPath -Encoding UTF8
    }
}

# ---------------------------------------------------------------- behavior

# The normalized table comes from 02_analysis\normalize.ps1. Everything below is
# derived from it; the report never invents facts that are not in an event.
$behaviorDir = Join-Path $AnalysisDir 'behavior'
$eventsPath = Join-Path $behaviorDir 'events.jsonl'
$events = New-Object 'System.Collections.Generic.List[object]'
$eventParseFailures = 0
if (Test-Path -LiteralPath $eventsPath) {
    # events.jsonl is UTF-8 without BOM by design. Without -Encoding UTF8,
    # Windows PowerShell 5.1 decodes it as ANSI and non-ASCII detail values
    # corrupt the line, which silently dropped events before this was fixed.
    foreach ($line in (Get-Content -LiteralPath $eventsPath -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $events.Add(($line | ConvertFrom-Json)) } catch { $eventParseFailures++ }
    }
}
$rollup = @()
$rollupPath = Join-Path $behaviorDir 'rollup.csv'
if (Test-Path -LiteralPath $rollupPath) { $rollup = @(Import-Csv -LiteralPath $rollupPath) }
$normStats = $null
$normStatsPath = Join-Path $behaviorDir 'normalize_stats.json'
if (Test-Path -LiteralPath $normStatsPath) { $normStats = Get-Content -Raw -LiteralPath $normStatsPath -Encoding UTF8 | ConvertFrom-Json }

# pid -> image, so a child can be attributed to its parent process.
$pidMap = @{}
foreach ($e in $events) {
    if ($e.category -eq 'process' -and $e.actor_pid) { $pidMap[[string]$e.actor_pid] = [string]$e.actor_image }
}

# A relative reference from the report directory to the analysis artifacts, so
# the pack stays self-describing wherever it is copied.
function Get-RelativeRef([string]$BaseDir, [string]$TargetPath) {
    try {
        $baseUri = New-Object System.Uri(($BaseDir.TrimEnd('\') + '\'))
        $targetUri = New-Object System.Uri($TargetPath)
        return [System.Uri]::UnescapeDataString($baseUri.MakeRelativeUri($targetUri).ToString()).Replace('/', '\')
    } catch {
        return $TargetPath
    }
}
$behaviorRel = Get-RelativeRef $OutputDir $behaviorDir

# Deterministic pattern hits. These are leads, not conclusions: each row points
# at one event and one rule, so an analyst can confirm or discard it.
$candidateList = New-Object 'System.Collections.Generic.List[object]'
function Add-Candidate([string]$Rule, [string]$Subject, $EventId, [string]$Evidence, [string]$Note) {
    $candidateList.Add([PSCustomObject]@{
        rule = $Rule; subject = $Subject; event_id = $EventId; evidence_path = $Evidence; note = $Note
    })
}

# ProgramData is deliberately excluded: Defender, NVIDIA and other legitimate
# vendors install there, which made the rule fire on half the service list.
$suspiciousPath = '(?i)\\(Temp|Users\\Public|AppData\\Local\\Temp|Downloads)\\'
$encodedShell = '(?i)(-enc(odedcommand)?\b|-w\s+hidden|frombase64string|downloadstring|\biex\b|mshta|regsvr32|rundll32)'
$shells = @('cmd.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe')
$userApps = @('winword.exe','excel.exe','powerpnt.exe','outlook.exe','chrome.exe','msedge.exe','firefox.exe','acrord32.exe')

# PIDs the process snapshot actually saw. An ETW process-create that is missing
# here started and exited between two snapshots: exactly the "ran and vanished"
# pattern that a single sweep cannot see.
$snapshotPids = New-Object 'System.Collections.Generic.HashSet[int]'
foreach ($snapshotEvent in $events) {
    if ($snapshotEvent.category -eq 'process' -and $snapshotEvent.source -ne 'etw' -and $snapshotEvent.actor_pid) {
        [void]$snapshotPids.Add([int]$snapshotEvent.actor_pid)
    }
}

foreach ($e in $events) {
    $cmdline = ''
    $pathValue = ''
    if ($e.detail) {
        if ($e.detail.cmdline) { $cmdline = [string]$e.detail.cmdline }
        if ($e.detail.path) { $pathValue = [string]$e.detail.path }
    }
    # Non-process events have no actor image; fall back to the object name so a
    # candidate row is never anonymous.
    $subject = '(unknown)'
    if ($e.actor_image) { $subject = [string]$e.actor_image }
    elseif ($e.detail) {
        foreach ($field in @('service_name', 'name', 'task')) {
            if ($e.detail.$field) { $subject = [string]$e.detail.$field; break }
        }
    }

    if ($cmdline -match $encodedShell) {
        Add-Candidate 'encoded-or-hidden-shell' $subject $e.event_id $e.evidence_path 'command line matches encoded/hidden execution pattern'
    }
    if ($pathValue -match $suspiciousPath) {
        Add-Candidate 'process-in-user-writable-path' $subject $e.event_id $e.evidence_path "image path: $pathValue"
    }
    if ($e.category -eq 'process' -and $e.parent_pid) {
        $parentImage = [string]$pidMap[[string]$e.parent_pid]
        if ($userApps -contains $parentImage.ToLowerInvariant() -and $shells -contains ([string]$e.actor_image).ToLowerInvariant()) {
            Add-Candidate 'user-app-spawns-shell' $subject $e.event_id $e.evidence_path "parent: $parentImage"
        }
    }
    if ($e.category -eq 'persistence' -and ([string]$e.target) -match $suspiciousPath) {
        Add-Candidate 'persistence-user-writable-path' $subject $e.event_id $e.evidence_path "target: $($e.target)"
    }
    if ($e.category -eq 'network' -and $e.action -eq 'connect') {
        $remoteIp = ([string]$e.target) -replace ':\d+$', ''
        $port = ([string]$e.target -split ':')[-1]
        $isPrivate = $remoteIp -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.0\.0\.0|::1?$|fe80|fc|fd)'
        $commonPorts = @('53','80','123','443','8080','8443')
        $hasRemote = $port -match '^\d+$' -and [int]$port -gt 0 -and $remoteIp -notin @('', '::', '0.0.0.0')
        if ($hasRemote -and -not $isPrivate -and $commonPorts -notcontains $port) {
            Add-Candidate 'egress-uncommon-port' $subject $e.event_id $e.evidence_path "remote: $($e.target)"
        }
    }
    # A process that ETW saw starting but the snapshot never saw is a strong lead:
    # it ran during acquisition and was gone before (or after) the sweep.
    if ($e.source -eq 'etw' -and $e.action -eq 'create' -and $e.actor_pid) {
        if (-not $snapshotPids.Contains([int]$e.actor_pid)) {
            $etwImage = [string]$e.actor_image
            # ETW reports NT device paths (\Device\HarddiskVolume3\Windows\...), so a
            # C:\Windows\* test would let every system binary through.
            $isWindowsImage = ($etwImage -like 'C:\Windows\*') -or ($etwImage -match '(?i)\\Windows\\')
            if ($etwImage -and -not $isWindowsImage) {
                Add-Candidate 'etw-process-not-in-snapshot' $subject $e.event_id $e.evidence_path ("pid={0} {1}" -f $e.actor_pid, $etwImage)
            }
        }
    }
    # Anything that started while we were collecting is a lead by definition: the
    # snapshot did not have it at baseline.
    # Flag only when the image path is readable and outside Windows: a non-elevated
    # run cannot read the path of other users' processes, and Windows binaries are
    # covered by the signature checks instead.
    if ($e.source -eq 'watch_delta' -and $pathValue -and $pathValue -notlike 'C:\Windows\*') {
        Add-Candidate 'appeared-in-watch-window' $subject $e.event_id $e.evidence_path ("{0} {1}" -f $e.action, $e.target)
    }
    # Unsigned binaries outside Windows/Program Files are the cheapest signal for
    # a tool dropped on purpose: the collector records the status on the host.
    $signedStatus = ''
    if ($e.detail -and $e.detail.signed) { $signedStatus = [string]$e.detail.signed }
    if ($signedStatus -eq 'NotSigned') {
        if ($e.category -eq 'process') {
            Add-Candidate 'unsigned-binary' $subject $e.event_id $e.evidence_path "path: $pathValue"
        } elseif ($e.category -eq 'network') {
            Add-Candidate 'unsigned-network-owner' $subject $e.event_id $e.evidence_path "target: $($e.target)"
        }
    }
}
if ($candidateList.Count -gt 0) {
    $candidateList | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $OutputDir 'candidates.csv')
} else {
    'rule,subject,event_id,evidence_path,note' | Set-Content -LiteralPath (Join-Path $OutputDir 'candidates.csv') -Encoding UTF8
}

# ---------------------------------------------------------------- coverage

$coverageLines = New-Object 'System.Collections.Generic.List[string]'
$coverageLines.Add('# 采集覆盖与缺口')
$coverageLines.Add('')
$coverageLines.Add('本文件说明**哪些证据没有采到**。读包时必须先看这里：')
$coverageLines.Add('未被采集的类型，不能推断为"不存在"。')
$coverageLines.Add('')
$coverageLines.Add('## 采集项状态')
$coverageLines.Add('')
$coverageLines.Add("OK=$summaryOk / FAIL=$summaryFail / SKIP=$summarySkip")
$coverageLines.Add('')
if ($summaryFail -gt 0) {
    $coverageLines.Add('### 失败项')
    $coverageLines.Add('')
    $coverageLines.Add('| 采集项 | 原因 |')
    $coverageLines.Add('|---|---|')
    foreach ($row in ($summary | Where-Object Status -eq 'FAIL')) {
        $reason = ([string]$row.Error).Replace('|', '\|')
        $coverageLines.Add(('| {0} | {1} |' -f $row.Name, $reason))
    }
    $coverageLines.Add('')
}
$skipped = @($summary | Where-Object Status -eq 'SKIP')
if ($skipped.Count -gt 0) {
    $coverageLines.Add('### 跳过项')
    $coverageLines.Add('')
    foreach ($row in $skipped) { $coverageLines.Add(('- {0}：{1}' -f $row.Name, $row.Error)) }
    $coverageLines.Add('')
}
$coverageLines.Add('## 产物的可读性')
$coverageLines.Add('')
$coverageLines.Add('| 产物 | 状态 |')
$coverageLines.Add('|---|---|')
$coverageLines.Add(('| 进程/服务/网络/持久化 | 已归一化为 `{0}\events.jsonl` |' -f $behaviorRel))
$coverageLines.Add('| 事件日志 (evtx) | 原始文件在证据目录，未逐条归一化 |')
$coverageLines.Add('| 注册表 hive (`*.hiv`) | **二进制，未解析**，需还原步骤处理 |')
$coverageLines.Add('| Prefetch (`*.pf`) | **二进制，未解析** |')
$coverageLines.Add('| 内存镜像 | ' + $(if ($memoryPresent) { '已采集，见 volatility 输出' } else { '**未采集**' }) + ' |')
$coverageLines.Add('')
if ($eventParseFailures -gt 0) {
    $coverageLines.Add('## 事件表解析失败')
    $coverageLines.Add('')
    $coverageLines.Add(('- {0} 行 `events.jsonl` 无法解析，已在统计中跳过。原始行仍在文件中。' -f $eventParseFailures))
    $coverageLines.Add('')
}
if ($normStats) {
    $coverageLines.Add('## 归一化统计')
    $coverageLines.Add('')
    $coverageLines.Add(('总事件：{0}' -f $normStats.total_events))
    $coverageLines.Add('')
    $coverageLines.Add('| 来源 | 事件数 | 备注 |')
    $coverageLines.Add('|---|---|---|')
    foreach ($name in $normStats.sources.PSObject.Properties.Name) {
        $entry = $normStats.sources.$name
        $coverageLines.Add(('| {0} | {1} | {2} |' -f $name, $entry.events, $entry.note))
    }
    $coverageLines.Add('')
    if (@($normStats.warnings).Count -gt 0) {
        $coverageLines.Add('### 归一化警告')
        $coverageLines.Add('')
        foreach ($warning in $normStats.warnings) { $coverageLines.Add("- $warning") }
        $coverageLines.Add('')
    }
}
$coverageText = ($coverageLines -join "`r`n")
$coverageText | Set-Content -LiteralPath (Join-Path $OutputDir 'coverage.md') -Encoding UTF8

# ------------------------------------------------------------------ digest

$digestLines = New-Object 'System.Collections.Generic.List[string]'
$digestLines.Add("# 摘要：$caseId")
$digestLines.Add('')
$digestLines.Add("主机：$($metadata.Hostname)　采集窗口（UTC）：$($metadata.StartedAt) → $($metadata.FinishedAt)")
$digestLines.Add("事件总数：$($events.Count)　归一化来源数：$(if ($normStats) { @($normStats.sources.PSObject.Properties).Count } else { 0 })")
$digestLines.Add('')
$timedEvents = @($events | Where-Object { $_.ts_utc })
if ($timedEvents.Count -gt 0) {
    $sortedTs = @($timedEvents | ForEach-Object { $_.ts_utc } | Sort-Object)
    $digestLines.Add("最早事件（UTC）：$($sortedTs[0])　最晚事件（UTC）：$($sortedTs[-1])")
    $digestLines.Add('')
}

$digestLines.Add('## 按类型')
$digestLines.Add('')
$digestLines.Add('| category | 事件数 |')
$digestLines.Add('|---|---|')
foreach ($group in ($events | Group-Object category | Sort-Object Count -Descending)) {
    $digestLines.Add(('| {0} | {1} |' -f $group.Name, $group.Count))
}
$digestLines.Add('')

$digestLines.Add('## 按来源')
$digestLines.Add('')
$digestLines.Add('| source | 事件数 |')
$digestLines.Add('|---|---|')
foreach ($group in ($events | Group-Object source | Sort-Object Count -Descending)) {
    $digestLines.Add(('| {0} | {1} |' -f $group.Name, $group.Count))
}
$digestLines.Add('')

$digestLines.Add('## 活跃进程（按事件数）')
$digestLines.Add('')
$digestLines.Add('| 进程 | 事件数 | 首次(UTC) | 网络目标 | 最高风险 |')
$digestLines.Add('|---|---|---|---|---|')
$unknownActor = 0
foreach ($row in ($rollup | Select-Object -First 12)) {
    if ($row.actor_image -eq '(unknown)') { $unknownActor = [int]$row.event_count; continue }
    $digestLines.Add(('| {0} | {1} | {2} | {3} | {4} |' -f $row.actor_image, $row.event_count, $row.first_seen_utc, $row.network_targets, $row.max_tamper_risk))
}
$digestLines.Add('')
if ($unknownActor -gt 0) {
    $digestLines.Add(('另有 {0} 条事件没有可归属的进程（服务登记、自启动、计划任务、服务安装等），不计入上表。' -f $unknownActor))
    $digestLines.Add('')
}

$egress = @($events | Where-Object { $_.category -eq 'network' -and $_.action -eq 'connect' } |
    Group-Object target | Sort-Object Count -Descending | Select-Object -First 10)
if ($egress.Count -gt 0) {
    $digestLines.Add('## 外联目标（按连接数）')
    $digestLines.Add('')
    $digestLines.Add('| 目标 | 连接数 |')
    $digestLines.Add('|---|---|')
    foreach ($group in $egress) { $digestLines.Add(('| {0} | {1} |' -f $group.Name, $group.Count)) }
    $digestLines.Add('')
}

$netEvents = @($events | Where-Object { $_.category -eq 'network' })
$unattributed = @($netEvents | Where-Object { -not $_.actor_image }).Count
if ($netEvents.Count -gt 0 -and $unattributed -gt 0) {
    $digestLines.Add(('> 注意：{0}/{1} 条网络事件未能关联到进程镜像（pid 不在进程列表中，通常因为权限不足或列表不完整）。不要把"未关联"当成"无进程"。' -f $unattributed, $netEvents.Count))
    $digestLines.Add('')
}

$digestLines.Add('## 候选线索')
$digestLines.Add('')
$digestLines.Add(('规则命中 {0} 条，详见 `candidates.csv`。这些是**待核实的线索**，不是结论。' -f $candidateList.Count))
$digestLines.Add('')
if ($candidateList.Count -gt 0) {
    # Group by rule and subject: one row per finding, not one per process instance.
    $groups = $candidateList | Group-Object { '{0}|{1}' -f $_.rule, $_.subject } | Sort-Object Count -Descending
    $digestLines.Add(('去重后 {0} 项：' -f $groups.Count))
    $digestLines.Add('')
    $digestLines.Add('| 规则 | 对象 | 命中数 | 示例 event_id |')
    $digestLines.Add('|---|---|---|---|')
    foreach ($group in ($groups | Select-Object -First 12)) {
        $first = $group.Group[0]
        $digestLines.Add(('| {0} | {1} | {2} | {3} |' -f $first.rule, $first.subject, $group.Count, $first.event_id))
    }
    $digestLines.Add('')
}
$digestText = ($digestLines -join "`r`n")
$digestText | Set-Content -LiteralPath (Join-Path $OutputDir 'digest.md') -Encoding UTF8

# ------------------------------------------------------------------- index

$indexLines = New-Object 'System.Collections.Generic.List[string]'
$indexLines.Add("# 分析入口：$caseId")
$indexLines.Add('')
$indexLines.Add('这是一份单主机事件响应的取证包。你的任务是**给出初步研判**，不是复述日志。')
$indexLines.Add('')
$indexLines.Add('## 先读什么')
$indexLines.Add('')
$indexLines.Add('| 文件 | 内容 | 用法 |')
$indexLines.Add('|---|---|---|')
$indexLines.Add('| `digest.md` | 事实摘要：数量、活跃进程、外联、候选线索 | 先读，建立全局印象 |')
$indexLines.Add('| `coverage.md` | 哪些证据没采到、为什么 | **必读**，决定结论的边界 |')
$indexLines.Add(('| `{0}\rollup.csv` | 按进程聚合（次数、外联、风险） | 找重点对象 |' -f $behaviorRel))
$indexLines.Add(('| `{0}\events.jsonl` | 全量行为事件，按时间排序 | 引用 `event_id`、按需检索 |' -f $behaviorRel))
$indexLines.Add('| `candidates.csv` | 规则命中的候选线索 | 起点，不是结论 |')
$indexLines.Add('')
$indexLines.Add('## 事实')
$indexLines.Add('')
$indexLines.Add("- 主机：$($metadata.Hostname)")
$indexLines.Add("- 采集窗口（UTC）：$($metadata.StartedAt) → $($metadata.FinishedAt)")
$indexLines.Add("- 是否提权采集：$elevationText")
$indexLines.Add("- 内存镜像：$memoryText")
$indexLines.Add("- 行为事件：$($events.Count) 条；候选线索：$($candidateList.Count) 条")
$indexLines.Add("- 原始产物验真：$verificationSummary")
$indexLines.Add('')
$indexLines.Add('## 规则')
$indexLines.Add('')
$indexLines.Add('1. **先判断，再依据。** 第一部分必须直接给结论和置信度，不要从罗列事件开始。')
$indexLines.Add('2. 每条判断引用 `event_id`；没有 `event_id` 的判断视为无效。')
$indexLines.Add('3. 每条链必须写**反证条件**：看到什么就说明这个判断是错的。')
$indexLines.Add('4. `coverage.md` 里标为未采集的类型，**不得**推断为"不存在"。')
$indexLines.Add('5. 置信度用 高/中/低，并补一句"为什么不是更高"。不要用"可能""或许"代替排序。')
$indexLines.Add('6. 建议动作必须具体到 PID、文件名或内存区段，不接受"建议进一步分析"。')
$indexLines.Add('')
$indexLines.Add('## 输出：`PRELIMINARY.md`')
$indexLines.Add('')
$indexLines.Add('```text')
$indexLines.Add('1. 一句话判断    最可能是什么（窃密/横向/勒索/挖矿/误报）+ 置信度')
$indexLines.Add('2. Top 3 可疑链  事件序列(event_id) → 为什么成链 → 置信度 → 反证条件')
$indexLines.Add('3. 可疑实体      进程/服务/任务/外联IP/账户，按可疑度排序，各附证据')
$indexLines.Add('4. 已排除        看过并判断正常的项，写明理由')
$indexLines.Add('5. 缺口与影响    没采到的证据可能掩盖什么结论')
$indexLines.Add('6. 下一步        立即处置项 + 需要还原的具体目标（PID/文件名/内存区段）')
$indexLines.Add('```')
$indexLines.Add('')
$indexLines.Add('结论要敢下并排序。"两边都说"的草稿没有价值。')
$indexText = ($indexLines -join "`r`n")
$indexText | Set-Content -LiteralPath (Join-Path $OutputDir 'INDEX.md') -Encoding UTF8

# Machine-readable companion so an automated consumer does not have to parse
# the Markdown report.
[ordered]@{
    CaseId            = $caseId
    Hostname          = $metadata.Hostname
    Operator          = $metadata.Operator
    Elevated          = $metadata.Elevated
    StartedAt         = $metadata.StartedAt
    FinishedAt        = $metadata.FinishedAt
    MemoryPresent     = $memoryPresent
    ManifestFiles     = $manifestCount
    ManifestSha256    = $manifestHash
    ArtifactsOk       = $summaryOk
    ArtifactsFailed   = $summaryFail
    ArtifactsSkipped  = $summarySkip
    HashVerification  = $verificationSummary
    VolatilityOutputs = $volatilityCount
    BehaviorEvents    = $events.Count
    CandidateLeads    = $candidateList.Count
    Failures          = @($metadata.Failures)
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $OutputDir 'report.json') -Encoding UTF8

Write-Host "REP output: $OutputDir" -ForegroundColor Green
