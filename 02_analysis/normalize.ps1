<#
.SYNOPSIS
    ANA-NORM: turn collected artifacts into one normalized behavior table.

.DESCRIPTION
    Reads the files 01_collection produced and emits:

      behavior/events.jsonl   one JSON object per behavior, sorted by time
      behavior/rollup.csv     events aggregated per process image
      behavior/normalize_stats.json  what was read, what was skipped

    The point is to compute the joins that are mechanically certain - pid to
    parent, pid to connection, service to image path - instead of spending model
    tokens on them. Nothing is inferred: every event points back to evidence_path.

    This script never writes into the case directory and never deletes anything.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$CaseDir,
    [string]$OutputDir
)

$ErrorActionPreference = 'Continue'
$CaseDir = [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath $CaseDir -ErrorAction Stop))
if (-not $OutputDir) { $OutputDir = Join-Path (Split-Path $CaseDir -Parent) ((Split-Path $CaseDir -Leaf) + '-analysis') }
$behaviorDir = Join-Path $OutputDir 'behavior'
New-Item -ItemType Directory -Force -Path $behaviorDir | Out-Null

$metaPath = Join-Path $CaseDir '00_meta\collection.json'
$meta = if (Test-Path -LiteralPath $metaPath) { Get-Content -Raw -LiteralPath $metaPath | ConvertFrom-Json } else { $null }
$caseId = if ($meta.CaseId) { $meta.CaseId } else { Split-Path $CaseDir -Leaf }
$hostName = if ($meta.Hostname) { $meta.Hostname } else { $env:COMPUTERNAME }
$observedUtc = if ($meta.FinishedAt) { $meta.FinishedAt } else { '' }

$script:Events = New-Object 'System.Collections.Generic.List[object]'
$script:Stats = [ordered]@{}
$script:Warnings = New-Object 'System.Collections.Generic.List[string]'

function Add-Stat([string]$Key, [int]$Count, [string]$Note = '') {
    $script:Stats[$Key] = [ordered]@{ events = $Count; note = $Note }
}

# Accepts the UTC ISO strings the collector writes and, as a fallback, the
# host-local strings older collections contain. Anything unparseable becomes '',
# which downstream code treats as "snapshot, no time".
function ConvertTo-UtcIso([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $text = $Value.Trim()
    foreach ($culture in @([Globalization.CultureInfo]::InvariantCulture, [Globalization.CultureInfo]::CurrentCulture)) {
        try {
            return ([DateTimeOffset]::Parse($text, $culture)).UtcDateTime.ToString('o')
        } catch { }
    }
    return ''
}

function Read-CsvSafe([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try {
        $rows = @(Import-Csv -LiteralPath $Path -ErrorAction Stop)
        return $rows
    } catch {
        $script:Warnings.Add("csv unreadable: $Path : $($_.Exception.Message)")
        return @()
    }
}

function Get-FilesSafe([string]$Pattern) {
    try { return @(Get-ChildItem -Path $Pattern -File -ErrorAction Stop) } catch { return @() }
}

function RelPath([string]$FullName) {
    if ($FullName.StartsWith($CaseDir, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $FullName.Substring($CaseDir.Length).TrimStart('\')
    }
    return $FullName
}

function Add-Event {
    param(
        [string]$Layer = 'snapshot',
        [string]$Source,
        [string]$Category,
        [string]$Action,
        [string]$TsUtc = '',
        [string]$TsObservedUtc = $observedUtc,
        $ActorPid = $null,
        [string]$ActorImage = '',
        [string]$ActorPath = '',
        $ParentPid = $null,
        [string]$Target = '',
        $Detail = @{},
        [string]$EvidencePath = '',
        [string]$RawRef = '',
        [string]$Confidence = 'fact',
        [string]$TamperRisk = 'medium',
        [string]$CrossView = ''
    )
    $script:Events.Add([ordered]@{
        event_id        = ''
        ts_utc          = $TsUtc
        ts_observed_utc = $TsObservedUtc
        host            = $hostName
        layer           = $Layer
        source          = $Source
        category        = $Category
        action          = $Action
        actor_pid       = $ActorPid
        actor_image     = $ActorImage
        actor_path      = $ActorPath
        parent_pid      = $ParentPid
        target          = $Target
        detail          = $Detail
        evidence_path   = $EvidencePath
        raw_ref         = $RawRef
        confidence      = $Confidence
        tamper_risk     = $TamperRisk
        crossview       = $CrossView
    })
}

# ---------------------------------------------------------------- processes

# pid -> image name, used to label connections and services that only carry a pid.
$pidToImage = @{}
$pidToPath = @{}
# Signature results are keyed by path; only binaries outside Windows/Program
# Files are checked by the collector.
$pathSignature = @{}
$signatureCsv = Join-Path $CaseDir '03_process\process_signatures.csv'
foreach ($row in (Read-CsvSafe $signatureCsv)) {
    if ($row.Path) { $pathSignature[([string]$row.Path).ToLowerInvariant()] = $row }
}

function Get-SignatureStatus($ProcessId) {
    if ($null -eq $ProcessId) { return '' }
    $pathValue = $pidToPath[[int]$ProcessId]
    if (-not $pathValue) { return '' }
    $sig = $pathSignature[([string]$pathValue).ToLowerInvariant()]
    if ($sig) { return [string]$sig.Status }
    return ''
}

$processEvents = 0
$processCsv = Join-Path $CaseDir '03_process\processes.csv'
foreach ($row in (Read-CsvSafe $processCsv)) {
    $pidValue = 0
    [void][int]::TryParse([string]$row.ProcessId, [ref]$pidValue)
    if ($pidValue -gt 0 -and $row.Name) { $pidToImage[$pidValue] = [string]$row.Name }
    if ($pidValue -gt 0 -and $row.ExecutablePath) { $pidToPath[$pidValue] = [string]$row.ExecutablePath }

    $signature = $pathSignature[(([string]$row.ExecutablePath).ToLowerInvariant())]
    $signed = if ($signature) { [string]$signature.Status } else { '' }
    $signer = if ($signature) { [string]$signature.Signer } else { '' }

    $ts = ConvertTo-UtcIso $row.CreationDateUtc
    $tsSource = 'utc'
    if (-not $ts) { $ts = ConvertTo-UtcIso $row.CreationDate; $tsSource = 'local-approx' }
    if (-not $ts) { $tsSource = 'none' }

    Add-Event -Source 'cim_process' -Category 'process' -Action 'create' -TsUtc $ts `
        -ActorPid $(if ($pidValue -gt 0) { $pidValue } else { $null }) `
        -ActorImage ([string]$row.Name) -ActorPath ([string]$row.ExecutablePath) `
        -ParentPid $(if ($row.ParentProcessId) { [int]$row.ParentProcessId } else { $null }) `
        -Target ([string]$row.CommandLine) `
        -Detail ([ordered]@{
            image      = [string]$row.Name
            cmdline    = [string]$row.CommandLine
            path       = [string]$row.ExecutablePath
            signed     = $signed
            signer     = $signer
            ts_source  = $tsSource
        }) `
        -EvidencePath (RelPath $processCsv) -RawRef "pid=$pidValue" `
        -TamperRisk 'medium' `
        -CrossView $(if ($tsSource -eq 'none') { 'creation time unavailable' } else { '' })
    $processEvents++
}
Add-Stat 'cim_process' $processEvents

# When CIM is blocked the collector still wrote a basic process list. Use it, so
# that connections and services can still be attributed to an image name.
if ($processEvents -eq 0) {
    $basicCsv = Join-Path $CaseDir '03_process\processes_basic.csv'
    $basicEvents = 0
    foreach ($row in (Read-CsvSafe $basicCsv)) {
        $pidValue = 0
        [void][int]::TryParse([string]$row.Id, [ref]$pidValue)
        if ($pidValue -gt 0 -and $row.ProcessName) { $pidToImage[$pidValue] = [string]$row.ProcessName }
        Add-Event -Source 'get_process' -Category 'process' -Action 'create' `
            -TsUtc (ConvertTo-UtcIso $row.StartTimeUtc) `
            -ActorPid $(if ($pidValue -gt 0) { $pidValue } else { $null }) `
            -ActorImage ([string]$row.ProcessName) -ActorPath ([string]$row.Path) `
            -Target ([string]$row.Path) `
            -Detail ([ordered]@{ image = [string]$row.ProcessName; path = [string]$row.Path; company = [string]$row.Company; product = [string]$row.Product }) `
            -EvidencePath (RelPath $basicCsv) -RawRef "pid=$pidValue" -TamperRisk 'medium'
        $basicEvents++
    }
    Add-Stat 'get_process' $basicEvents 'CIM unavailable, used Get-Process fallback'
}

# ---------------------------------------------------------------- network

# CIM table when available; netstat text otherwise. Both are user-mode views,
# so neither is independent of the other.
$networkEvents = 0
$connCsv = Join-Path $CaseDir '04_network\connections.csv'
if ((Read-CsvSafe $connCsv).Count -gt 0) {
    foreach ($row in (Read-CsvSafe $connCsv)) {
        $owningPid = 0
        if ($row.OwningProcess) { [void][int]::TryParse([string]$row.OwningProcess, [ref]$owningPid) }
        $image = ''
        if ($owningPid -gt 0) { $image = [string]$pidToImage[$owningPid] }
        if (-not $image) { $image = [string]$row.ProcessName }
        $stateText = [string]$row.State
        # Bound sockets (typical for IPv6 wildcard binds) have an empty remote
        # address; treating them as outbound connections invents egress.
        $isListen = ($stateText -match 'Listen')
        $isBound = ($stateText -match 'Bound')
        $action = if ($isListen) { 'listen' } elseif ($isBound) { 'bind' } else { 'connect' }
        $target = if ($isListen -or $isBound) { '{0}:{1}' -f $row.LocalAddress, $row.LocalPort } else { '{0}:{1}' -f $row.RemoteAddress, $row.RemotePort }
        Add-Event -Source 'cim_tcp' -Category 'network' -Action $action `
            -ActorPid $(if ($owningPid -gt 0) { $owningPid } else { $null }) -ActorImage $image `
            -Target $target `
            -Detail ([ordered]@{ local = ('{0}:{1}' -f $row.LocalAddress, $row.LocalPort); remote = ('{0}:{1}' -f $row.RemoteAddress, $row.RemotePort); state = $stateText; signed = (Get-SignatureStatus $(if ($owningPid -gt 0) { $owningPid } else { $null })) }) `
            -EvidencePath (RelPath $connCsv) -TamperRisk 'medium'
        $networkEvents++
    }
    Add-Stat 'cim_tcp' $networkEvents
} else {
    $netstatPath = Join-Path $CaseDir '04_network\netstat_ano.txt'
    $netstatEvents = 0
    if (Test-Path -LiteralPath $netstatPath) {
        foreach ($line in (Get-Content -LiteralPath $netstatPath -ErrorAction SilentlyContinue)) {
            $trimmed = $line.Trim()
            if (-not ($trimmed -match '^(TCP|UDP)\s')) { continue }
            $parts = $trimmed -split '\s+'
            $proto = $parts[0]
            $local = $parts[1]
            $foreign = $parts[2]
            $state = ''
            $pidText = ''
            if ($proto -eq 'TCP' -and $parts.Count -ge 5) {
                $state = $parts[3]; $pidText = $parts[4]
            } elseif ($proto -eq 'UDP' -and $parts.Count -ge 4) {
                $pidText = $parts[3]
            } else { continue }

            $owningPid = 0
            [void][int]::TryParse($pidText, [ref]$owningPid)
            # UDP has no state and a meaningless foreign address, so report the
            # local bind instead of "*:*".
            if ($proto -eq 'UDP') {
                $action = 'bind'
                $target = $local
            } else {
                $action = if ($state -eq 'LISTENING') { 'listen' } else { 'connect' }
                $target = if ($action -eq 'listen') { $local } else { $foreign }
            }
            Add-Event -Source 'netstat' -Category 'network' -Action $action `
                -ActorPid $(if ($owningPid -gt 0) { $owningPid } else { $null }) -ActorImage ([string]$pidToImage[$owningPid]) `
                -Target $target `
                -Detail ([ordered]@{ proto = $proto; local = $local; remote = $foreign; state = $state; signed = (Get-SignatureStatus $(if ($owningPid -gt 0) { $owningPid } else { $null })) }) `
                -EvidencePath (RelPath $netstatPath) -TamperRisk 'medium'
            $netstatEvents++
        }
    }
    Add-Stat 'netstat' $netstatEvents $(if ($netstatEvents -eq 0) { 'no parseable rows' } else { '' })
    $networkEvents = $netstatEvents
}

# UDP endpoints are only in the CIM table; netstat is the fallback above.
$udpCsv = Join-Path $CaseDir '04_network\udp_endpoints.csv'
foreach ($row in (Read-CsvSafe $udpCsv)) {
    $owningPid = 0
    if ($row.OwningProcess) { [void][int]::TryParse([string]$row.OwningProcess, [ref]$owningPid) }
    $image = ''
    if ($owningPid -gt 0) { $image = [string]$pidToImage[$owningPid] }
    if (-not $image) { $image = [string]$row.ProcessName }
    Add-Event -Source 'cim_udp' -Category 'network' -Action 'bind' `
        -ActorPid $(if ($owningPid -gt 0) { $owningPid } else { $null }) -ActorImage $image `
        -Target ('{0}:{1}' -f $row.LocalAddress, $row.LocalPort) `
        -Detail ([ordered]@{ local = ('{0}:{1}' -f $row.LocalAddress, $row.LocalPort); signed = (Get-SignatureStatus $(if ($owningPid -gt 0) { $owningPid } else { $null })) }) `
        -EvidencePath (RelPath $udpCsv) -TamperRisk 'medium'
    $networkEvents++
}
Add-Stat 'cim_udp' @(Read-CsvSafe $udpCsv).Count

# --------------------------------------------------------- watch window delta

# Only produced with -WatchSeconds: whatever started between the baseline and the
# end of acquisition. A short-lived implant that exits before the sweep shows up
# only here, so these events are worth flagging even though the snapshot missed it.
$watchEvents = 0
$newProcCsv = Join-Path $CaseDir '03_process\new_processes.csv'
foreach ($row in (Read-CsvSafe $newProcCsv)) {
    $pidValue = 0
    [void][int]::TryParse([string]$row.ProcessId, [ref]$pidValue)
    Add-Event -Layer 'event' -Source 'watch_delta' -Category 'process' -Action 'create' `
        -TsUtc (ConvertTo-UtcIso $row.CreationDateUtc) `
        -ActorPid $(if ($pidValue -gt 0) { $pidValue } else { $null }) `
        -ActorImage ([string]$row.Name) -ActorPath ([string]$row.ExecutablePath) `
        -ParentPid $(if ($row.ParentProcessId) { [int]$row.ParentProcessId } else { $null }) `
        -Target ([string]$row.CommandLine) `
        -Detail ([ordered]@{ image = [string]$row.Name; cmdline = [string]$row.CommandLine; path = [string]$row.ExecutablePath; note = 'appeared during the collection watch window' }) `
        -EvidencePath (RelPath $newProcCsv) -RawRef "pid=$pidValue" -TamperRisk 'medium'
    $watchEvents++
}
Add-Stat 'watch_delta' $watchEvents 'processes that appeared during the watch window'

$newConnCsv = Join-Path $CaseDir '04_network\new_connections.csv'
foreach ($row in (Read-CsvSafe $newConnCsv)) {
    $owningPid = 0
    if ($row.OwningProcess) { [void][int]::TryParse([string]$row.OwningProcess, [ref]$owningPid) }
    $image = [string]$row.ProcessName
    if (-not $image -and $owningPid -gt 0) { $image = [string]$pidToImage[$owningPid] }
    $stateText = [string]$row.State
    $action = if ($stateText -match 'Listen') { 'listen' } elseif ($stateText -match 'Bound') { 'bind' } else { 'connect' }
    # Ephemeral loopback churn dominates a short window; only a new listener or a
    # new outbound connection to a non-private address is a lead.
    # A plain bind says nothing; only a listener or an outbound connection is a lead.
    if ($action -eq 'bind') { continue }
    $remoteAddr = [string]$row.RemoteAddress
    $remoteIsPrivate = $remoteAddr -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.0\.0\.0|::1?$|fe80|fc|fd)'
    if ($action -eq 'connect' -and $remoteIsPrivate) { continue }
    $target = if ($action -eq 'listen') { '{0}:{1}' -f $row.LocalAddress, $row.LocalPort } else { '{0}:{1}' -f $row.RemoteAddress, $row.RemotePort }
    Add-Event -Layer 'event' -Source 'watch_delta_net' -Category 'network' -Action $action `
        -ActorPid $(if ($owningPid -gt 0) { $owningPid } else { $null }) -ActorImage $image `
        -Target $target `
        -Detail ([ordered]@{ state = $stateText; note = 'connection appeared during the watch window' }) `
        -EvidencePath (RelPath $newConnCsv) -TamperRisk 'medium'
    $watchEvents++
}

# --------------------------------------------------------------- ETW kernel

# Only present when the collector ran logman successfully. Covers the acquisition
# window, so it records processes that started and exited between our snapshots.
$etwEvents = 0
$etwXmlPath = Join-Path $CaseDir '03_process\etw_process.xml'
if (Test-Path -LiteralPath $etwXmlPath) {
    try {
        [xml]$etwDoc = Get-Content -LiteralPath $etwXmlPath -Raw -ErrorAction Stop
        foreach ($item in @($etwDoc.Events.Event)) {
            if (-not $item) { continue }
            $eventId = [string]$item.System.EventID
            $action = ''
            if ($eventId -eq '1') { $action = 'create' } elseif ($eventId -eq '2') { $action = 'exit' }
            if (-not $action) { continue }

            $fields = @{}
            foreach ($data in @($item.EventData.Data)) {
                # [string] on an XmlElement yields the type name, not the text; InnerText is what we want.
                if ($data -and $data.Name) { $fields[[string]$data.Name] = [string]$data.InnerText }
            }

            $pidValue = 0
            $parentValue = 0
            $imageName = ''
            foreach ($name in $fields.Keys) {
                if ($name -match '(?i)^ProcessID$') { [void][int]::TryParse($fields[$name], [ref]$pidValue) }
                elseif ($name -match '(?i)^ParentProcessID$') { [void][int]::TryParse($fields[$name], [ref]$parentValue) }
                elseif ($name -match '(?i)Image(FileName|Name)$') { $imageName = $fields[$name] }
            }

            # SystemTime from tracerpt carries a bogus offset (+07:59 in practice),
            # which skews every event by an hour. CreateTime is a true UTC stamp.
            $etwTime = ''
            foreach ($name in $fields.Keys) {
                if ($name -match '(?i)^CreateTime$') { $etwTime = [string]$fields[$name]; break }
            }
            if (-not $etwTime) { $etwTime = [string]$item.System.TimeCreated.SystemTime }

            Add-Event -Layer 'event' -Source 'etw' -Category 'process' -Action $action `
                -TsUtc (ConvertTo-UtcIso $etwTime) `
                -ActorPid $(if ($pidValue -gt 0) { $pidValue } else { $null }) `
                -ActorImage $imageName `
                -ParentPid $(if ($parentValue -gt 0) { $parentValue } else { $null }) `
                -Target $imageName `
                -Detail ([ordered]@{ image = $imageName; provider = 'Microsoft-Windows-Kernel-Process'; event_id = $eventId }) `
                -EvidencePath (RelPath $etwXmlPath) -RawRef "EventID=$eventId" -TamperRisk 'low'
            $etwEvents++
        }
    } catch {
        $script:Warnings.Add("etw xml 解析失败: $($_.Exception.Message)")
    }
}
Add-Stat 'etw' $etwEvents 'Microsoft-Windows-Kernel-Process，仅覆盖采集窗口'

# ---------------------------------------------------------------- services

$serviceEvents = 0
$serviceCsv = Join-Path $CaseDir '03_process\services.csv'
foreach ($row in (Read-CsvSafe $serviceCsv)) {
    # A service is not a process: keep the service name in detail so the rollup
    # stays a process table instead of filling up with 300 service names.
    Add-Event -Source 'scm_service' -Category 'persistence' -Action 'service_registered' `
        -ActorPid $(if ($row.ProcessId) { [int]$row.ProcessId } else { $null }) `
        -Target ([string]$row.PathName) `
        -Detail ([ordered]@{ name = [string]$row.Name; display = [string]$row.DisplayName; state = [string]$row.State; start_mode = [string]$row.StartMode; account = [string]$row.StartName }) `
        -EvidencePath (RelPath $serviceCsv) -TamperRisk 'medium'
    $serviceEvents++
}
Add-Stat 'scm_service' $serviceEvents

# ------------------------------------------------------------ service install

$installEvents = 0
foreach ($file in (Get-FilesSafe (Join-Path $CaseDir '06_logs\system_service_events_*.csv'))) {
    foreach ($row in (Read-CsvSafe $file.FullName)) {
        if ([string]$row.ImagePath -eq '') { continue }
        Add-Event -Layer 'event' -Source 'evtx_7045' -Category 'persistence' -Action 'service_install' `
            -TsUtc (ConvertTo-UtcIso $row.TimeCreatedUtc) `
            -Target ([string]$row.ImagePath) `
            -Detail ([ordered]@{ service_name = [string]$row.ServiceName; start_type = [string]$row.StartType; service_type = [string]$row.ServiceType; account = [string]$row.AccountName }) `
            -EvidencePath (RelPath $file.FullName) -RawRef ("RecordId={0}" -f $row.RecordId) `
            -TamperRisk 'low'
        $installEvents++
    }
}
Add-Stat 'evtx_7045' $installEvents

# ---------------------------------------------------------------- autoruns

$startupEvents = 0

$startupCsv = Join-Path $CaseDir '05_persistence\startup_commands.csv'
foreach ($row in (Read-CsvSafe $startupCsv)) {
    Add-Event -Source 'wmi_startup' -Category 'persistence' -Action 'autorun' `
        -Target ([string]$row.Command) `
        -Detail ([ordered]@{ name = [string]$row.Name; location = [string]$row.Location; user = [string]$row.User }) `
        -EvidencePath (RelPath $startupCsv) -TamperRisk 'low'
    $startupEvents++
}
Add-Stat 'wmi_startup' $startupEvents

# The Services export is megabytes and already covered by scm_service; only the
# small autorun-style exports are worth parsing. IFEO holds thousands of
# unrelated compatibility values, so only its Debugger values are persistence.
$regPattern = 'Run|RunOnce|Winlogon|Image_File_Execution_Options'
$winlogonKeys = @('Shell', 'Userinit', 'Taskman', 'AppSetup', 'GinaDLL', 'System', 'VmApplet')
$regEvents = 0
foreach ($file in (Get-FilesSafe (Join-Path $CaseDir '05_persistence\registry\*.reg'))) {
    if ($file.Name -notmatch $regPattern) { continue }
    $keyKind = if ($file.Name -match 'Image_File_Execution_Options') { 'ifeo' } elseif ($file.Name -match 'Winlogon') { 'winlogon' } else { 'run' }
    $section = ''
    $pending = ''
    $fileEvents = 0
    foreach ($rawLine in (Get-Content -LiteralPath $file.FullName -ErrorAction SilentlyContinue)) {
        $line = $pending + $rawLine
        if ($line.EndsWith('\')) { $pending = $line.TrimEnd('\'); continue }
        $pending = ''
        $line = $line.Trim()
        if ($line -match '^\[(.+)\]$') { $section = $Matches[1]; continue }
        if ($line -notmatch '^"([^"]+)"=(.+)$') { continue }
        $name = $Matches[1]
        $value = $Matches[2]

        if ($keyKind -eq 'ifeo' -and $name -ne 'Debugger') { continue }
        if ($keyKind -eq 'winlogon' -and ($winlogonKeys -notcontains $name)) { continue }

        if ($value -match '^"((?:[^"\\]|\\.)*)"$') {
            $value = $Matches[1] -replace '\\\\', '\' -replace '\\"', '"'
        } elseif ($value -match '^hex\(([12])\):(.+)$') {
            # REG_SZ / REG_EXPAND_SZ are stored as UTF-16LE byte sequences.
            $hex = $Matches[2] -replace ',', '' -replace ' ', ''
            if (($hex.Length % 2) -ne 0) { continue }
            try {
                $bytes = New-Object byte[] ($hex.Length / 2)
                for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
                $value = [Text.Encoding]::Unicode.GetString($bytes).TrimEnd([char]0)
            } catch { continue }
        } else { continue }
        if ([string]::IsNullOrWhiteSpace($value)) { continue }

        Add-Event -Source 'registry_export' -Category 'persistence' -Action 'autorun' `
            -Target $value `
            -Detail ([ordered]@{ name = $name; key = $section; kind = $keyKind }) `
            -EvidencePath (RelPath $file.FullName) -RawRef $name -TamperRisk 'low'
        $regEvents++
        $fileEvents++
        if ($fileEvents -ge 2000) { break }
    }
}
Add-Stat 'registry_export' $regEvents 'Run/RunOnce 全量；IFEO 仅 Debugger；Winlogon 仅关键值'

# ---------------------------------------------------------- scheduled tasks

$taskEvents = 0
$taskRoot = Join-Path $CaseDir '05_persistence\scheduled_tasks_xml'
if (Test-Path -LiteralPath $taskRoot) {
    $taskFiles = @(Get-ChildItem -LiteralPath $taskRoot -Recurse -File -Filter '*.xml' -ErrorAction SilentlyContinue)
    foreach ($file in $taskFiles) {
        try {
            [xml]$xml = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
            $task = $xml.Task
            if (-not $task) { continue }
            $command = ''
            $arguments = ''
            if ($task.Actions -and $task.Actions.Exec) {
                $command = [string]$task.Actions.Exec.Command
                $arguments = [string]$task.Actions.Exec.Arguments
            }
            if (-not $command) { continue }
            $userId = ''
            if ($task.Principals -and $task.Principals.Principal) { $userId = [string]$task.Principals.Principal.UserId }
            $taskName = $file.FullName.Substring($taskRoot.Length).TrimStart('\')
            Add-Event -Source 'task_xml' -Category 'persistence' -Action 'task_registered' `
                -Target ($command + $(if ($arguments) { ' ' + $arguments } else { '' })) `
                -Detail ([ordered]@{ task = $taskName; user = $userId; enabled = [string]$task.Settings.Enabled }) `
                -EvidencePath (RelPath $file.FullName) -TamperRisk 'low'
            $taskEvents++
        } catch { }
    }
}
Add-Stat 'task_xml' $taskEvents

# ------------------------------------------------------------------- output

# Stable order: events with a real time first (ISO strings sort lexicographically),
# snapshots without a time last.
$indexed = New-Object 'System.Collections.Generic.List[object]'
for ($i = 0; $i -lt $script:Events.Count; $i++) {
    $ts = $script:Events[$i]['ts_utc']
    if (-not $ts) { $ts = $script:Events[$i]['ts_observed_utc'] }
    if (-not $ts) { $ts = '9999-12-31T23:59:59Z' }
    $indexed.Add([PSCustomObject]@{ Index = $i; Key = ('{0}|{1:D7}' -f $ts, $i) })
}
$order = @($indexed | Sort-Object Key | ForEach-Object { $_.Index })

$eventsPath = Join-Path $behaviorDir 'events.jsonl'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$lines = New-Object 'System.Collections.Generic.List[string]'
$sequence = 0
foreach ($index in $order) {
    $event = $script:Events[$index]
    $sequence++
    $event['event_id'] = '{0}-{1:D6}' -f $caseId, $sequence
    $lines.Add(($event | ConvertTo-Json -Compress -Depth 5))
}
# JSONL must be UTF-8 without BOM: a BOM breaks the first line for most parsers.
[System.IO.File]::WriteAllLines($eventsPath, $lines, $utf8NoBom)

# Per-image rollup: the join a model would otherwise have to do by hand.
$rollup = @()
$groups = $script:Events | Group-Object { $_.actor_image }
foreach ($group in $groups) {
    $image = $group.Name
    if (-not $image) { $image = '(unknown)' }
    $items = @($group.Group)
    $times = @($items | ForEach-Object { $_.ts_utc } | Where-Object { $_ } | Sort-Object)
    $parents = @($items | ForEach-Object { $_.parent_pid } | Where-Object { $null -ne $_ } | Select-Object -Unique)
    $targets = @($items | Where-Object { $_.category -eq 'network' } | ForEach-Object { $_.target } | Select-Object -Unique)
    $categories = @($items | ForEach-Object { $_.category } | Select-Object -Unique)
    $risks = @($items | ForEach-Object { $_.tamper_risk })
    $maxRisk = if ($risks -contains 'high') { 'high' } elseif ($risks -contains 'medium') { 'medium' } else { 'low' }

    $rollup += [PSCustomObject]@{
        actor_image      = $image
        event_count      = $items.Count
        first_seen_utc   = if ($times.Count -gt 0) { $times[0] } else { '' }
        last_seen_utc    = if ($times.Count -gt 0) { $times[-1] } else { '' }
        parent_pids      = ($parents -join '; ')
        network_targets  = (@($targets | Select-Object -First 10) -join '; ')
        categories       = ($categories -join '; ')
        max_tamper_risk  = $maxRisk
        first_event_id   = $items[0]['event_id']
    }
}
$rollupPath = Join-Path $behaviorDir 'rollup.csv'
$rollup | Sort-Object -Property @{Expression='event_count';Descending=$true} |
    Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath $rollupPath

$statsPath = Join-Path $behaviorDir 'normalize_stats.json'
[ordered]@{
    case_id       = $caseId
    generated_utc = (Get-Date).ToUniversalTime().ToString('o')
    total_events  = $script:Events.Count
    sources       = $script:Stats
    warnings      = @($script:Warnings)
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $statsPath -Encoding UTF8

Write-Host ("NORM events={0}; images={1}; output={2}" -f $script:Events.Count, @($rollup).Count, $behaviorDir) -ForegroundColor Green
