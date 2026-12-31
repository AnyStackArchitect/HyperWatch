# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory = $true)]
    [string]$Cluster,
    [ValidateRange(1, 4000)]
    [int]$CauHistoryDays = 60
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
Import-Module FailoverClusters -ErrorAction Stop
Import-Module Hyper-V -ErrorAction Stop
try { Import-Module ClusterAwareUpdating -ErrorAction Stop } catch {}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Helpers.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.VmIdentity.psm1') -Force -ErrorAction Stop

function Get-CauStatus {
    param([string]$ClusterName, [object[]]$ClusterNodes, [object[]]$ClusterGroups, [int]$HistoryDays = 60)

    $errors = @()
    $status = [ordered]@{
        available = $false
        configured = $null
        mode = 'Unavailable'
        enabled = $null
        schedule = ''
        nextRunAt = $null
        collectionError = $null
        currentRun = [ordered]@{
            inProgress = $false
            startedAt = $null
            orchestrator = ''
            currentNode = ''
            status = 'Idle'
        }
        lastRun = [ordered]@{
            startedAt = $null
            endedAt = $null
            result = 'Unknown'
            successful = $false
            nodesSucceeded = 0
            nodesFailed = 0
            nodesTotal = 0
        }
        lastSuccessfulRunAt = $null
        lastPatchedAt = $null
        historyLookbackDays = [int]$HistoryDays
        reportHistoryKnown = $false
        nodeBuilds = @()
        buildMismatch = $false
        buildComparable = $false
    }

    if (-not (Get-Command Get-CauReport -ErrorAction SilentlyContinue)) {
        return [pscustomobject]$status
    }
    $status.available = $true
    $status.mode = 'Remote/manual'

    if (Test-HyperWatchCauRoleAbsent -ClusterGroups $ClusterGroups) {
        $status.configured = $false
    } else {
        try {
            $roleRows = @(Get-CauClusterRole -ClusterName $ClusterName -ErrorAction Stop)
            if ($roleRows.Count -gt 0) {
                $roleMap = Convert-HyperWatchCauParameterMap $roleRows
                $status.configured = $true
                $status.mode = 'Self-updating'

                $roleStatus = [string]$roleMap['Status']
                if ($roleStatus) {
                    $status.enabled = $roleStatus -match '^(Online|Enabled|Running)$'
                }

                $parts = @()
                if ($roleMap.ContainsKey('DaysOfWeek') -and $roleMap['DaysOfWeek']) { $parts += "Days: $($roleMap['DaysOfWeek'])" }
                if ($roleMap.ContainsKey('WeeksOfMonth') -and $roleMap['WeeksOfMonth']) { $parts += "Weeks: $($roleMap['WeeksOfMonth'])" }
                if ($roleMap.ContainsKey('StartDate') -and $roleMap['StartDate']) { $parts += "Starts: $($roleMap['StartDate'])" }
                $status.schedule = ($parts -join ' | ')

                foreach ($name in @('NextRunTime','NextScheduledRunTime')) {
                    if ($roleMap.ContainsKey($name) -and $roleMap[$name]) {
                        try { $status.nextRunAt = ([datetime]$roleMap[$name]).ToUniversalTime().ToString('o') } catch {}
                        break
                    }
                }
            } else {
                $status.configured = $false
            }
        } catch {
            $detail = (($_.Exception.Message -replace '[\r\n]+',' ').Trim())
            if ($detail -match '(?i)not configured.*Cluster-Aware Updating.*clustered role') {
                $status.configured = $false
            } else {
                $errors += "CAU role query failed: $detail"
            }
        }
    }

    try {
        $run = if ($status.configured -eq $false) {
            Get-CauRun -ClusterName $ClusterName -ErrorAction SilentlyContinue
        } else {
            Get-CauRun -ClusterName $ClusterName -ErrorAction Stop
        }
        if ($run) {
            $runStart = Get-HyperWatchPropertyValue $run @('RunStartTime','StartTime')
            $runId = Get-HyperWatchPropertyValue $run @('RunId')
            if ($runStart -or $runId) {
                $status.currentRun.inProgress = $true
                if ($runStart) { $status.currentRun.startedAt = ([datetime]$runStart).ToUniversalTime().ToString('o') }
                $status.currentRun.orchestrator = [string](Get-HyperWatchPropertyValue $run @('CurrentOrchestrator','Orchestrator'))
                $notifications = @(Get-HyperWatchPropertyValue $run @('NodeStatusNotifications'))
                if ($notifications.Count -gt 0) {
                    $latest = $notifications | Sort-Object Timestamp | Select-Object -Last 1
                    $status.currentRun.currentNode = [string](Get-HyperWatchPropertyValue $latest @('Node','NodeName'))
                    $status.currentRun.status = [string](Get-HyperWatchPropertyValue $latest @('Status','State'))
                } else {
                    $status.currentRun.status = 'Running'
                }
            }
        }
    } catch {
        if ($status.configured -ne $false) {
            $errors += "CAU current-run query failed: $($_.Exception.Message)"
        }
    }

    try {
        $reports = @()
        if ($status.configured -eq $false) {
            $manualReportErrors = @()
            $lastOnly = Get-CauReport -ClusterName $ClusterName -Last -Detailed -ErrorAction SilentlyContinue -ErrorVariable manualReportErrors
            if ($lastOnly) { $reports = @($lastOnly) }
            $status.reportHistoryKnown = $manualReportErrors.Count -eq 0
        } else {
            $historyStart = (Get-Date).AddDays(-[math]::Max(1, $HistoryDays))
            $reports = @(Get-CauReport -ClusterName $ClusterName -StartDate $historyStart -Detailed -ErrorAction Stop)
            if ($reports.Count -eq 0) {
                $lastOnly = Get-CauReport -ClusterName $ClusterName -Last -Detailed -ErrorAction SilentlyContinue
                if ($lastOnly) { $reports = @($lastOnly) }
            }
            $status.reportHistoryKnown = $true
        }

        $summaries = @()
        foreach ($report in $reports) {
            $summaries += Convert-HyperWatchCauReportSummary $report
        }

        $summaries = @($summaries | Sort-Object {
            if ($_.endedAt) { [datetime]$_.endedAt }
            elseif ($_.startedAt) { [datetime]$_.startedAt }
            else { [datetime]::MinValue }
        } -Descending)

        if ($summaries.Count -gt 0) {
            $status.lastRun = $summaries[0]
            $successful = $summaries | Where-Object { $_.successful -and $_.endedAt } | Select-Object -First 1
            if ($successful) {
                $status.lastSuccessfulRunAt = $successful.endedAt
            }

            $patched = $summaries | Where-Object {
                $_.successful -and $_.endedAt -and $_.updateCountsKnown -and $_.updatesSucceeded -gt 0
            } | Select-Object -First 1
            if ($patched) {
                $status.lastPatchedAt = $patched.endedAt
            }
        }
    } catch {
        if ($status.configured -ne $false) {
            $errors += "CAU report query failed: $($_.Exception.Message)"
        }
    }

    $builds = @()
    foreach ($node in $ClusterNodes) {
        $baseBuild = [string]$node.osBuild
        $ubr = $node.osUbr
        $complete = $baseBuild -and $null -ne $ubr
        $fullBuild = if ($complete) { "$baseBuild.$ubr" } elseif ($baseBuild) { $baseBuild } else { '' }
        $builds += [pscustomobject]@{
            node = [string]$node.name
            build = $fullBuild
            baseBuild = $baseBuild
            complete = [bool]$complete
            osVersion = [string]$node.osVersion
        }
    }
    $status.nodeBuilds = @($builds)

    $knownBaseBuilds = @($builds | Where-Object { $_.baseBuild } | Select-Object -ExpandProperty baseBuild -Unique)
    $allBaseKnown = $builds.Count -gt 0 -and @($builds | Where-Object { -not $_.baseBuild }).Count -eq 0
    $allComplete = $builds.Count -gt 0 -and @($builds | Where-Object { -not $_.complete }).Count -eq 0

    if ($allBaseKnown -and $knownBaseBuilds.Count -gt 1) {
        $status.buildComparable = $true
        $status.buildMismatch = $true
    } elseif ($allComplete) {
        $status.buildComparable = $true
        $distinctFullBuilds = @($builds | Select-Object -ExpandProperty build -Unique)
        $status.buildMismatch = $distinctFullBuilds.Count -gt 1
    }

    if ($errors.Count -gt 0) { $status.collectionError = (($errors | Select-Object -Unique) -join ' ') }
    return [pscustomobject]$status
}

function Get-PercentCpu {
    param($PSSession)
    try {
        if (-not $PSSession) { throw 'Kerberos PowerShell session is unavailable.' }
        $sample = [pscustomobject]@{ CounterSamples = @(Invoke-Command -Session $PSSession -ScriptBlock {
            # Remoting turns nested sample objects into text; return plain fields.
            (Get-Counter -Counter '\Processor(_Total)\% Processor Time' -MaxSamples 1 -ErrorAction Stop).CounterSamples | ForEach-Object {
                [pscustomobject]@{ Path = [string]$_.Path; InstanceName = [string]$_.InstanceName; CookedValue = $_.CookedValue; Status = $_.Status }
            }
        } -ErrorAction Stop) }
        if (-not $sample.CounterSamples -or $sample.CounterSamples.Count -lt 1) { throw 'CPU counter returned no samples.' }
        $rawValue = $sample.CounterSamples[0].CookedValue
        if ($null -eq $rawValue) { throw 'CPU counter returned an empty value.' }
        $value = [double]$rawValue
        if ([double]::IsNaN($value) -or [double]::IsInfinity($value) -or $value -lt 0 -or $value -gt 100) { throw 'CPU counter returned an invalid value.' }
        return [pscustomobject]@{ Success = $true; Value = [math]::Round($value, 1); Error = $null }
    } catch {
        return [pscustomobject]@{ Success = $false; Value = $null; Error = $_.Exception.Message }
    }
}

function Get-NetworkBytesPerSec {
    param($PSSession)
    try {
        if (-not $PSSession) { throw 'Kerberos PowerShell session is unavailable.' }
        $sample = [pscustomobject]@{ CounterSamples = @(Invoke-Command -Session $PSSession -ScriptBlock {
            # Remoting turns nested sample objects into text; return plain fields.
            (Get-Counter -Counter '\Network Interface(*)\Bytes Total/sec' -MaxSamples 1 -ErrorAction Stop).CounterSamples | ForEach-Object {
                [pscustomobject]@{ Path = [string]$_.Path; InstanceName = [string]$_.InstanceName; CookedValue = $_.CookedValue; Status = $_.Status }
            }
        } -ErrorAction Stop) }
        $networkSamples = @($sample.CounterSamples | Where-Object { $_.InstanceName -notmatch 'Loopback' })
        if ($networkSamples.Count -lt 1) { throw 'Network counters returned no non-loopback interface samples.' }
        $values = @()
        foreach ($networkSample in $networkSamples) {
            if ($null -eq $networkSample.CookedValue) { throw 'Network counter returned an empty value.' }
            $networkValue = [double]$networkSample.CookedValue
            if ([double]::IsNaN($networkValue) -or [double]::IsInfinity($networkValue) -or $networkValue -lt 0) { throw 'Network counters returned an invalid value.' }
            $values += $networkValue
        }
        $value = [double](($values | Measure-Object -Sum).Sum)
        return [pscustomobject]@{ Success = $true; Value = [math]::Round($value, 0); Error = $null }
    } catch {
        return [pscustomobject]@{ Success = $false; Value = $null; Error = $_.Exception.Message }
    }
}

function Convert-HyperWatchPositiveInt64 {
    param($Value)
    if ($null -eq $Value) { return $null }
    try {
        $number = [int64]$Value
        if ($number -gt 0) { return $number }
    } catch {}
    return $null
}

function Convert-HyperWatchNonNegativeInt64 {
    param($Value)
    if ($null -eq $Value) { return $null }
    try {
        $number = [int64]$Value
        if ($number -ge 0) { return $number }
    } catch {}
    return $null
}

function Get-HostMemory {
    param($CimSession, $PSSession)
    try {
        if (-not $CimSession) { throw 'Kerberos CIM session is unavailable.' }
        $os = Get-CimInstance -CimSession $CimSession -ClassName Win32_OperatingSystem -ErrorAction Stop
        $computerSystem = $null
        try { $computerSystem = Get-CimInstance -CimSession $CimSession -ClassName Win32_ComputerSystem -ErrorAction Stop } catch {}
        $logicalProcessors = if ($computerSystem) { Convert-HyperWatchPositiveInt64 $computerSystem.NumberOfLogicalProcessors } else { $null }
        $totalKb = Convert-HyperWatchPositiveInt64 $os.TotalVisibleMemorySize
        $freeKb = Convert-HyperWatchNonNegativeInt64 $os.FreePhysicalMemory
        if ($null -eq $totalKb -or $null -eq $freeKb) { throw 'Operating system memory counters returned empty or invalid values.' }
        $total = [int64]$totalKb * 1KB
        $free = [int64]$freeKb * 1KB
        if ($free -gt $total) { throw 'Operating system memory counters returned invalid values.' }
        $uptime = [math]::Max(0, ((Get-Date) - $os.LastBootUpTime).TotalSeconds)
        $pending = $null
        $ubr = $null
        $rebootKnown = $false
        try {
            if (-not $PSSession) { throw 'Kerberos PowerShell session is unavailable.' }
            $remoteState = Invoke-Command -Session $PSSession -ScriptBlock {
                $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
                [pscustomobject]@{
                    PendingReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                                    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
                    UBR = $cv.UBR
                }
            } -ErrorAction Stop
            if ($remoteState.PendingReboot -isnot [bool]) { throw 'The pending reboot state is unknown.' }
            $pending = $remoteState.PendingReboot
            $ubr = $remoteState.UBR
            $rebootKnown = $true
        } catch {}

        $build = [string]$os.BuildNumber
        $fullBuild = if ($null -ne $ubr) { "$build.$ubr" } else { $build }
        $version = "$($os.Caption) $($os.Version) build $fullBuild"
        return [pscustomobject]@{
            Success = $true
            Total = $total
            Free = $free
            Uptime = [int64]$uptime
            Version = $version
            Build = $build
            UBR = $ubr
            PendingReboot = $pending
            RebootKnown = $rebootKnown
            LogicalProcessors = $logicalProcessors
            Error = $null
        }
    } catch {
        return [pscustomobject]@{
            Success = $false
            Total = $null
            Free = $null
            Uptime = $null
            Version = 'Unknown'
            Build = ''
            UBR = $null
            PendingReboot = $null
            RebootKnown = $false
            LogicalProcessors = $null
            Error = $_.Exception.Message
        }
    }
}

$clusterObject = Get-Cluster -Name $Cluster -ErrorAction Stop
$clusterIdentity = ([guid]$clusterObject.Id).ToString('D').ToLowerInvariant()
$clusterCanonicalName = [string]$clusterObject.Name
if ([string]::IsNullOrWhiteSpace($clusterCanonicalName)) { throw 'Failover Cluster returned no canonical cluster name.' }
# Pin all subsequent Failover Cluster operations to the canonical name resolved
# with the cluster GUID so an endpoint/DNS change cannot mix two clusters in one snapshot.
$Cluster = $clusterCanonicalName
$clusterNodes = @(Get-ClusterNode -Cluster $Cluster)
if ($clusterNodes.Count -eq 0) {
    throw "Cluster '$Cluster' returned no nodes."
}
$approvedNodeIdentities = @(Resolve-HyperWatchClusterNodeIdentities -ClusterNodes $clusterNodes)
$approvedNodeIdentityByName = @{}
foreach ($identity in $approvedNodeIdentities) {
    $approvedNodeIdentityByName[[string]$identity.DiscoveredName] = $identity
}
$clusterGroups = @(Get-ClusterGroup -Cluster $Cluster)
$clusterResources = @(Get-ClusterResource -Cluster $Cluster)
$signals = @()

$unknownStates = @(@($clusterGroups) + @($clusterResources) | Where-Object { [string]$_.State -in @('', 'Unknown') } | ForEach-Object { [string]$_.Name })
if ($unknownStates.Count -gt 0) {
    $signals += [pscustomobject]@{
        severity = 'warning'; category = 'collection'; resource = $clusterCanonicalName
        title = 'Cluster state incomplete'; message = "The cluster did not report the state of $($unknownStates.Count) group(s) or resource(s), including $($unknownStates[0]). Unknown values are not treated as healthy."
    }
}

$groupState = @{}
foreach ($group in $clusterGroups) {
    $groupState[[string]$group.Name] = [string]$group.State
    if ([string]$group.State -eq 'Failed') {
        $signals += [pscustomobject]@{
            severity = 'critical'; category = 'cluster'; resource = [string]$group.Name
            title = 'Cluster group failed'; message = "$($group.Name) reports state Failed."
        }
    } elseif ([string]$group.State -in @('PartialOnline','PartiallyOnline')) {
        $signals += [pscustomobject]@{
            severity = 'warning'; category = 'cluster'; resource = [string]$group.Name
            title = 'Cluster group partially online'; message = "$($group.Name) is only partially online."
        }
    }
}

foreach ($resource in $clusterResources) {
    $state = [string]$resource.State
    $ownerGroupName = if ($resource.OwnerGroup) { [string]$resource.OwnerGroup.Name } else { '' }
    $ownerGroupState = if ($ownerGroupName -and $groupState.ContainsKey($ownerGroupName)) { $groupState[$ownerGroupName] } else { '' }

    if ($state -eq 'Failed') {
        $signals += [pscustomobject]@{
            severity = 'critical'; category = 'cluster'; resource = [string]$resource.Name
            title = 'Cluster resource failed'; message = "$($resource.Name) reports state Failed."
        }
    } elseif ($state -notin @('Online','OnlinePending') -and $ownerGroupState -in @('Online','PartialOnline','PartiallyOnline')) {
        $signals += [pscustomobject]@{
            severity = 'warning'; category = 'cluster'; resource = [string]$resource.Name
            title = 'Cluster resource not online'; message = "$($resource.Name) reports state $state while its owning group is $ownerGroupState."
        }
    }
}

$nodeConnections = @{}
foreach ($node in $clusterNodes) {
    if (-not (Test-HyperWatchReachableNodeState $node.State)) { continue }
    $identity = $approvedNodeIdentityByName[[string]$node.Name]
    if (-not $identity) { throw "Cluster node '$($node.Name)' has no approved AD identity." }

    $cimSession = $null
    $psSession = $null
    try { $cimSession = New-HyperWatchKerberosCimSession -Identity $identity } catch {}
    try { $psSession = New-HyperWatchKerberosPSSession -Identity $identity } catch {}
    $nodeConnections[[string]$node.Name] = [pscustomobject]@{
        Identity = $identity
        CimSession = $cimSession
        PSSession = $psSession
    }
}

$nodes = foreach ($node in $clusterNodes) {
    $reachable = Test-HyperWatchReachableNodeState $node.State
    $stableIdentity = $null
    if ($reachable) {
        $connection = $nodeConnections[[string]$node.Name]
        $m = Get-HostMemory -CimSession $connection.CimSession -PSSession $connection.PSSession
        $cpu = Get-PercentCpu -PSSession $connection.PSSession
        $network = Get-NetworkBytesPerSec -PSSession $connection.PSSession
        try {
            if (-not $connection.CimSession) { throw 'Kerberos CIM session is unavailable.' }
            $product = Get-CimInstance -CimSession $connection.CimSession -ClassName Win32_ComputerSystemProduct -ErrorAction Stop
            $uuid = ([string]$product.UUID).Trim()
            if ($uuid -match '^[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$' -and $uuid -notmatch '^0{8}-0{4}-0{4}-0{4}-0{12}$') {
                $stableIdentity = $uuid.ToLowerInvariant()
            }
        } catch {
            $stableIdentity = $null
        }
    } else {
        $m = [pscustomobject]@{ Success=$false; Total=$null; Free=$null; Uptime=$null; Version='Unknown'; Build=''; UBR=$null; PendingReboot=$null; RebootKnown=$false; LogicalProcessors=$null; Error='Node is not reachable for remote telemetry.' }
        $cpu = [pscustomobject]@{ Success=$false; Value=$null; Error='Node is not reachable for remote telemetry.' }
        $network = [pscustomobject]@{ Success=$false; Value=$null; Error='Node is not reachable for remote telemetry.' }
    }

    $missing = @()
    if ($reachable) {
        if (-not $m.Success) { $missing += 'memory/OS' }
        if (-not $cpu.Success) { $missing += 'CPU' }
        if ($m.Success -and $null -eq $m.LogicalProcessors) { $missing += 'CPU capacity' }
        if (-not $network.Success) { $missing += 'network' }
        if ($m.Success -and (-not $m.RebootKnown -or $null -eq $m.UBR)) { $missing += 'reboot/UBR' }
    }

    if ($missing.Count -gt 0) {
        $signals += [pscustomobject]@{
            severity = 'warning'
            category = 'collection'
            resource = [string]$node.Name
            title = 'Host telemetry incomplete'
            message = "HyperWatch could not collect $($missing -join ', ') telemetry from $($node.Name). Unknown values are not treated as healthy."
        }
    }

    $vmCount = @($clusterGroups | Where-Object { $_.GroupType -eq 'VirtualMachine' -and $_.OwnerNode.Name -eq $node.Name }).Count
    [pscustomobject]@{
        name = [string]$node.Name
        stableIdentity = $stableIdentity
        state = [string]$node.State
        cpuPercent = if ($cpu.Success) { $cpu.Value } else { $null }
        logicalProcessorCount = if ($m.Success) { $m.LogicalProcessors } else { $null }
        memoryTotalBytes = if ($m.Success) { $m.Total } else { $null }
        memoryFreeBytes = if ($m.Success) { $m.Free } else { $null }
        vmCount = $vmCount
        uptimeSeconds = if ($m.Success) { $m.Uptime } else { $null }
        pendingReboot = if ($m.RebootKnown) { $m.PendingReboot } else { $null }
        rebootStatusKnown = [bool]$m.RebootKnown
        osVersion = [string]$m.Version
        osBuild = [string]$m.Build
        osUbr = $m.UBR
        networkBytesPerSec = if ($network.Success) { $network.Value } else { $null }
    }
}

$clusterCsvs = @(Get-ClusterSharedVolume -Cluster $Cluster -ErrorAction Stop)
$csvStates = @()
$csvStateKnown = $true
try {
    $csvStates = @(Get-ClusterSharedVolumeState -Cluster $Cluster -ErrorAction Stop)
} catch {
    $csvStateKnown = $false
    $signals += [pscustomobject]@{
        severity = 'warning'; category = 'collection'; resource = $Cluster
        title = 'CSV state collection failed'; message = "HyperWatch could not query CSV redirected-I/O state: $($_.Exception.Message)"
    }
}

$csvPerf = @{}
$reachableNodes = @($clusterNodes | Where-Object { Test-HyperWatchReachableNodeState $_.State })
$csvPerfFailures = 0
$csvPerfIncompleteSamples = 0
if ($clusterCsvs.Count -gt 0) {
foreach ($node in $reachableNodes) {
    try {
        $connection = $nodeConnections[[string]$node.Name]
        if (-not $connection.PSSession) { throw 'Kerberos PowerShell session is unavailable.' }
        $counterSet = [pscustomobject]@{ CounterSamples = @(Invoke-Command -Session $connection.PSSession -ScriptBlock {
            # Remoting turns nested sample objects into text; return plain fields.
            (Get-Counter -Counter @(
                '\Cluster CSVFS(*)\Reads/sec',
                '\Cluster CSVFS(*)\Writes/sec',
                '\Cluster CSVFS(*)\Avg. sec/Read',
                '\Cluster CSVFS(*)\Avg. sec/Write'
            ) -MaxSamples 1 -ErrorAction Stop).CounterSamples | ForEach-Object {
                [pscustomobject]@{ Path = [string]$_.Path; InstanceName = [string]$_.InstanceName; CookedValue = $_.CookedValue; Status = $_.Status }
            }
        } -ErrorAction Stop) }

        $validGroups = 0
        foreach ($group in ($counterSet.CounterSamples | Group-Object InstanceName)) {
            $readSample = $group.Group | Where-Object { $_.Path.EndsWith('\Reads/sec', [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
            $writeSample = $group.Group | Where-Object { $_.Path.EndsWith('\Writes/sec', [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
            $readLatencySample = $group.Group | Where-Object { $_.Path.EndsWith('\Avg. sec/Read', [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
            $writeLatencySample = $group.Group | Where-Object { $_.Path.EndsWith('\Avg. sec/Write', [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
            if (-not $readSample -or -not $writeSample -or -not $readLatencySample -or -not $writeLatencySample) {
                $csvPerfIncompleteSamples++
                continue
            }
            if ($null -eq $readSample.CookedValue -or $null -eq $writeSample.CookedValue -or
                $null -eq $readLatencySample.CookedValue -or $null -eq $writeLatencySample.CookedValue) {
                $csvPerfIncompleteSamples++
                continue
            }
            $readIops = [double]$readSample.CookedValue
            $writeIops = [double]$writeSample.CookedValue
            $readLatencySec = [double]$readLatencySample.CookedValue
            $writeLatencySec = [double]$writeLatencySample.CookedValue
            $metricValues = @($readIops,$writeIops,$readLatencySec,$writeLatencySec)
            if (@($metricValues | Where-Object { [double]::IsNaN([double]$_) -or [double]::IsInfinity([double]$_) -or [double]$_ -lt 0 }).Count -gt 0) {
                $csvPerfIncompleteSamples++
                continue
            }
            $validGroups++
            if (-not $csvPerf.ContainsKey($group.Name)) {
                $csvPerf[$group.Name] = @{ ReadIops = 0.0; WriteIops = 0.0; LatencyWeight = 0.0; IoWeight = 0.0; SampledNodes = @() }
            }
            if ($csvPerf[$group.Name].SampledNodes -notcontains [string]$node.Name) {
                $csvPerf[$group.Name].SampledNodes += [string]$node.Name
            }
            $csvPerf[$group.Name].ReadIops += $readIops
            $csvPerf[$group.Name].WriteIops += $writeIops
            $csvPerf[$group.Name].LatencyWeight += (($readLatencySec * 1000.0) * $readIops) + (($writeLatencySec * 1000.0) * $writeIops)
            $csvPerf[$group.Name].IoWeight += ($readIops + $writeIops)
        }
        if ($validGroups -eq 0) { throw 'CSVFS counters returned no complete instance samples.' }
    } catch {
        $csvPerfFailures++
    }
}
}
if ($clusterCsvs.Count -gt 0 -and $reachableNodes.Count -gt 0 -and $csvPerfFailures -eq $reachableNodes.Count) {
    $signals += [pscustomobject]@{
        severity = 'warning'; category = 'collection'; resource = $Cluster
        title = 'CSV performance telemetry unavailable'; message = 'HyperWatch could not collect Cluster CSVFS performance counters from any reachable Up/Paused node.'
    }
}
if ($clusterCsvs.Count -gt 0 -and $csvPerfIncompleteSamples -gt 0) {
    $signals += [pscustomobject]@{
        severity = 'warning'; category = 'collection'; resource = $Cluster
        title = 'CSV performance telemetry incomplete'; message = "HyperWatch ignored $csvPerfIncompleteSamples incomplete Cluster CSVFS counter instance sample(s) instead of treating missing values as zero."
    }
}

$csvs = foreach ($csv in $clusterCsvs) {
    $info = $csv.SharedVolumeInfo | Select-Object -First 1
    $partition = if ($info -and $info.Partition) { $info.Partition | Select-Object -First 1 } else { $null }

    $size = if ($partition) { Convert-HyperWatchPositiveInt64 $partition.Size } else { $null }
    $free = if ($partition) { Convert-HyperWatchNonNegativeInt64 $partition.FreeSpace } else { $null }
    $usedPct = if ($null -ne $size -and $size -gt 0 -and $null -ne $free -and $free -ge 0 -and $free -le $size) { [math]::Round((($size - $free) / $size) * 100, 2) } else { $null }

    if ($null -eq $usedPct) {
        $signals += [pscustomobject]@{
            severity = 'warning'; category = 'collection'; resource = [string]$csv.Name
            title = 'CSV capacity unavailable'; message = "HyperWatch could not determine capacity for $($csv.Name)."
        }
    }

    $states = @($csvStates | Where-Object { $_.Name -eq $csv.Name })
    $stateEvidence = Get-HyperWatchCsvStateEvidence -StateRows $states
    $csvStateAvailable = $csvStateKnown -and $stateEvidence.known
    $redirected = if ($csvStateKnown) { $stateEvidence.redirected } else { $null }
    $reason = if ($csvStateKnown) { $stateEvidence.reason } else { '' }
    $friendly = if ($csvStateAvailable) { [string](($states | Select-Object -First 1).VolumeFriendlyName) } else { '' }

    if ($csvStateKnown -and -not $csvStateAvailable) {
        $signals += [pscustomobject]@{
            severity = 'warning'; category = 'collection'; resource = [string]$csv.Name
            title = 'CSV state unavailable'; message = "HyperWatch could not determine complete redirected-I/O state for $($csv.Name)."
        }
    }

    $mountPath = if ($info) { [string]$info.FriendlyVolumeName } else { '' }
    $mountLeaf = if ($mountPath) { Split-Path -Leaf $mountPath } else { '' }
    $perf = $null
    foreach ($key in @($friendly, $mountPath, $mountLeaf, [string]$csv.Name)) {
        if ($key -and $csvPerf.ContainsKey($key)) { $perf = $csvPerf[$key]; break }
    }

    $readIops = if ($perf) { [math]::Round([double]$perf.ReadIops, 1) } else { $null }
    $writeIops = if ($perf) { [math]::Round([double]$perf.WriteIops, 1) } else { $null }
    $latencyMs = if ($perf -and [double]$perf.IoWeight -gt 0) { [math]::Round(([double]$perf.LatencyWeight / [double]$perf.IoWeight), 2) } else { $null }
    $sampledNodes = if ($perf) { @($perf.SampledNodes | Sort-Object -Unique) } else { @() }
    $expectedPerfNodes = $reachableNodes.Count
    $perfCoverage = if ($expectedPerfNodes -gt 0) { [math]::Round(($sampledNodes.Count / $expectedPerfNodes) * 100, 1) } else { $null }

    [pscustomobject]@{
        name = [string]$csv.Name
        path = if ($info) { [string]$info.FriendlyVolumeName } else { '' }
        ownerNode = if ($csv.OwnerNode) { [string]$csv.OwnerNode.Name } else { '' }
        sizeBytes = $size
        freeBytes = $free
        usedPercent = $usedPct
        redirected = $redirected
        redirectedReason = if ($reason) { [string]$reason } else { '' }
        state = [string]$csv.State
        readIops = $readIops
        writeIops = $writeIops
        latencyMs = $latencyMs
        performanceAvailable = [bool]($null -ne $perf)
        performanceSampledNodes = $sampledNodes
        performanceSampledNodeCount = $sampledNodes.Count
        performanceExpectedNodeCount = $expectedPerfNodes
        performanceCoveragePercent = $perfCoverage
        performanceComplete = [bool]($null -ne $perf -and $expectedPerfNodes -gt 0 -and $sampledNodes.Count -eq $expectedPerfNodes)
        growthBytesPerDay = 0
        projectedFullDays = $null
    }
}

$missingCsvPerf = @($csvs | Where-Object { -not $_.performanceAvailable }).Count
if ($reachableNodes.Count -gt 0 -and $csvs.Count -gt 0 -and $missingCsvPerf -gt 0) {
    $signals += [pscustomobject]@{
        severity = 'warning'; category = 'collection'; resource = $Cluster
        title = 'CSV performance mapping incomplete'
        message = "HyperWatch could not map Cluster CSVFS performance counters to $missingCsvPerf of $($csvs.Count) CSV(s). Capacity/state remain available; IOPS and latency for those CSVs are Unknown."
    }
}

$partialCsvPerf = @($csvs | Where-Object { $_.performanceAvailable -and -not $_.performanceComplete }).Count
if ($reachableNodes.Count -gt 0 -and $partialCsvPerf -gt 0) {
    $signals += [pscustomobject]@{
        severity = 'warning'; category = 'collection'; resource = $Cluster
        title = 'CSV performance coverage partial'
        message = "Cluster CSVFS IOPS/latency aggregation used fewer than $($reachableNodes.Count) reachable node samples for $partialCsvPerf CSV(s). HyperWatch exposes sampled-node coverage and does not present the aggregate as complete."
    }
}

$csvMounts = @($csvs | Where-Object { $_.path } | ForEach-Object {
    [pscustomobject]@{
        Name = [string]$_.name
        Path = ([string]$_.path).TrimEnd('\')
    }
} | Sort-Object { $_.Path.Length } -Descending)

$expectedVmIdentity=Get-HyperWatchClusterVmIdentity -Resources $clusterResources -ExpectedGroupCount @($clusterGroups | Where-Object { $_.GroupType -eq 'VirtualMachine' }).Count
$duplicateVmObserved=$false

$seenVm = @{}
$vms = @()
$vmInventoryQueryFailed = $false
foreach ($node in $clusterNodes) {
    if (-not (Test-HyperWatchReachableNodeState $node.State)) { continue }

    $checkpointFailures = 0
    $storageFailures = 0
    $memoryConfigFailures = 0
    $guestNetworkFailures = 0
    try {
        $connection = $nodeConnections[[string]$node.Name]
        if (-not $connection.CimSession) { throw 'Kerberos CIM session is unavailable.' }
        $hostClusterVms = @(Get-VM -CimSession $connection.CimSession -ErrorAction Stop | Where-Object {
            $expectedVmIdentity.Ids.ContainsKey(([string]$_.Id).ToLowerInvariant())
        })

        $memoryByVm = @{}
        $memoryQueryFailed = $false
        if ($hostClusterVms.Count -gt 0) {
            try {
                foreach ($memoryRow in @(Get-VMMemory -VM $hostClusterVms -ErrorAction Stop)) {
                    $memoryId = [string](Get-HyperWatchPropertyValue $memoryRow @('VMId','Id'))
                    $memoryName = [string](Get-HyperWatchPropertyValue $memoryRow @('VMName','Name'))
                    if ($memoryId) { $memoryByVm["id:$($memoryId.ToLowerInvariant())"] = $memoryRow }
                    if ($memoryName) { $memoryByVm["name:$($memoryName.ToLowerInvariant())"] = $memoryRow }
                }
            } catch {
                $memoryQueryFailed = $true
                $memoryConfigFailures = @($hostClusterVms | Where-Object { [string]$_.State -eq 'Running' }).Count
            }
        }

        foreach ($vm in $hostClusterVms) {
            $id = [string]$vm.Id
            if ($seenVm.ContainsKey($id)) { $duplicateVmObserved=$true; continue }
            $seenVm[$id] = $true

            $memoryRow = $null
            $idKey = if ($id) { "id:$($id.ToLowerInvariant())" } else { '' }
            $nameKey = "name:$(([string]$vm.Name).ToLowerInvariant())"
            if ($idKey -and $memoryByVm.ContainsKey($idKey)) { $memoryRow = $memoryByVm[$idKey] }
            elseif ($memoryByVm.ContainsKey($nameKey)) { $memoryRow = $memoryByVm[$nameKey] }

            $memoryStartupBytes = $null
            $dynamicMemoryEnabled = $null
            $requiresFailoverMemory = [string]$vm.State -eq 'Running'
            if ($memoryRow) {
                $memoryStartupBytes = Convert-HyperWatchPositiveInt64 (Get-HyperWatchPropertyValue $memoryRow @('Startup','StartupBytes'))
                $dynamicRaw = Get-HyperWatchPropertyValue $memoryRow @('DynamicMemoryEnabled')
                if ($null -ne $dynamicRaw) { $dynamicMemoryEnabled = [bool]$dynamicRaw }
                if ($requiresFailoverMemory -and $null -eq $memoryStartupBytes) { $memoryConfigFailures++ }
            } elseif ($requiresFailoverMemory -and -not $memoryQueryFailed) {
                $memoryConfigFailures++
            }

            $checkpointKnown = $true
            $snapshots = @()
            try {
                $snapshots = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)
            } catch {
                $checkpointKnown = $false
                $checkpointFailures++
            }

            $oldest = $null
            if ($checkpointKnown -and $snapshots.Count -gt 0) {
                $oldestCreation = ($snapshots | Sort-Object CreationTime | Select-Object -First 1).CreationTime
                if ($oldestCreation) { $oldest = ((Get-Date) - $oldestCreation).TotalDays }
            }

            $vhdBytes = $null
            $csvName = ''
            $vhdComplete = $true
            try {
                $vhdTotal = [int64]0
                foreach ($disk in @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)) {
                    # An empty slot has no path.
                    if (-not $disk.Path -and $null -eq $disk.DiskNumber) { continue }
                    # Pass-through physical disks (DiskNumber set) have no VHD file to read.
                    if ($null -ne $disk.DiskNumber) { continue }
                    try {
                        $vhd = Get-HyperWatchVhd -CimSession $connection.CimSession -VM $vm -Path $disk.Path
                        $vhdTotal += [int64]$vhd.FileSize
                    } catch {
                        $storageFailures++
                        $vhdComplete = $false
                    }
                    if (-not $csvName -and $disk.Path) {
                        $diskPath = [string]$disk.Path
                        $mount = $csvMounts | Where-Object {
                            $diskPath.Equals($_.Path, [System.StringComparison]::OrdinalIgnoreCase) -or
                            $diskPath.StartsWith($_.Path + '\', [System.StringComparison]::OrdinalIgnoreCase)
                        } | Select-Object -First 1
                        if ($mount) { $csvName = [string]$mount.Name }
                    }
                }
                if ($vhdComplete) { $vhdBytes = $vhdTotal }
            } catch {
                $storageFailures++
                $vhdComplete = $false
                $vhdBytes = $null
            }

            $guestNetworkStatusKnown = $true
            $ipAddresses = @()
            try {
                $ipAddresses = @(
                    foreach ($adapter in @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)) {
                        foreach ($address in @($adapter.IPAddresses)) {
                            $value = [string]$address
                            if (-not [string]::IsNullOrWhiteSpace($value)) { $value.Trim() }
                        }
                    }
                ) | Select-Object -Unique
            } catch {
                $guestNetworkStatusKnown = $false
                $guestNetworkFailures++
                $ipAddresses = @()
            }

            $vms += [pscustomobject]@{
                id = $id
                name = [string]$vm.Name
                host = [string]$node.Name
                state = [string]$vm.State
                cpuPercent = if ($null -ne $vm.CPUUsage) { [double]$vm.CPUUsage } else { $null }
                memoryAssignedBytes = if ($null -ne $vm.MemoryAssigned) { [int64]$vm.MemoryAssigned } else { $null }
                memoryStartupBytes = $memoryStartupBytes
                dynamicMemoryEnabled = $dynamicMemoryEnabled
                memoryDemandBytes = if ($null -ne $vm.MemoryDemand) { [int64]$vm.MemoryDemand } else { $null }
                uptimeSeconds = if ($null -ne $vm.Uptime) { [int64]$vm.Uptime.TotalSeconds } else { $null }
                checkpointCount = if ($checkpointKnown) { $snapshots.Count } else { $null }
                checkpointStatusKnown = [bool]$checkpointKnown
                oldestCheckpointAgeDays = $oldest
                vhdBytes = $vhdBytes
                storageStatusKnown = [bool]($null -ne $vhdBytes)
                csv = $csvName
                ipAddresses = @($ipAddresses)
                guestNetworkStatusKnown = [bool]$guestNetworkStatusKnown
            }
        }

        if ($checkpointFailures -gt 0) {
            $signals += [pscustomobject]@{
                severity = 'warning'; category = 'collection'; resource = [string]$node.Name
                title = 'VM checkpoint telemetry incomplete'; message = "Checkpoint queries failed for $checkpointFailures clustered VM(s) on $($node.Name)."
            }
        }
        if ($storageFailures -gt 0) {
            $signals += [pscustomobject]@{
                severity = 'warning'; category = 'collection'; resource = [string]$node.Name
                title = 'VM storage telemetry incomplete'; message = "VHD queries failed for one or more clustered VM disks on $($node.Name)."
            }
        }
        if ($memoryConfigFailures -gt 0) {
            $signals += [pscustomobject]@{
                severity = 'warning'; category = 'collection'; resource = [string]$node.Name
                title = 'VM memory configuration telemetry incomplete'
                message = "Startup-memory configuration could not be collected for $memoryConfigFailures clustered VM(s) on $($node.Name). Failure-capacity modeling is withheld for affected running VMs."
            }
        }
        if ($guestNetworkFailures -gt 0) {
            $signals += [pscustomobject]@{
                severity = 'warning'; category = 'collection'; resource = [string]$node.Name
                title = 'VM guest network telemetry incomplete'
                message = "Guest IP address discovery failed for $guestNetworkFailures clustered VM(s) on $($node.Name). Browser RDP readiness remains Unknown for affected VMs."
            }
        }
    } catch {
        $vmInventoryQueryFailed = $true
        $signals += [pscustomobject]@{
            severity = 'warning'; category = 'collection'; resource = [string]$node.Name
            title = 'VM inventory collection failed'; message = "HyperWatch could not query Hyper-V VMs on $($node.Name): $($_.Exception.Message)"
        }
    }
}

$expectedVmCount=$expectedVmIdentity.ExpectedCount
$vmInventoryComplete=Test-HyperWatchVmIdSet -Expected $expectedVmIdentity -ObservedIds @($vms | ForEach-Object { $_.id }) -QueriesSucceeded (-not $vmInventoryQueryFailed) -DuplicateObserved $duplicateVmObserved
try {
    $finalGroups=@(Get-ClusterGroup -Cluster $Cluster -ErrorAction Stop | Where-Object { $_.GroupType -eq 'VirtualMachine' })
    $finalIdentity=Get-HyperWatchClusterVmIdentity -Resources @(Get-ClusterResource -Cluster $Cluster -ErrorAction Stop) -ExpectedGroupCount $finalGroups.Count
    if (-not $finalIdentity.Complete -or $finalIdentity.Ids.Count -ne $expectedVmIdentity.Ids.Count) { $vmInventoryComplete=$false }
    foreach ($id in $expectedVmIdentity.Ids.Keys) {
        if (-not $finalIdentity.Ids.ContainsKey($id) -or $finalIdentity.Owners[$id] -ne $expectedVmIdentity.Owners[$id]) { $vmInventoryComplete=$false }
    }
} catch { $vmInventoryComplete=$false }
if (-not $vmInventoryComplete) {
    $signals += [pscustomobject]@{
        severity = 'warning'; category = 'collection'; resource = $Cluster
        title = 'Clustered VM inventory incomplete'
        message = "HyperWatch collected detailed inventory for $($vms.Count) of $expectedVmCount clustered VM role(s). Failure-capacity modeling is withheld until VM inventory is complete."
    }
}

$cau = Get-CauStatus -ClusterName $Cluster -ClusterNodes @($nodes) -ClusterGroups $clusterGroups -HistoryDays $CauHistoryDays

$quorum = $null
try {
    $q = Get-ClusterQuorum -Cluster $Cluster
    $qName = if ($q.QuorumResource) { [string]$q.QuorumResource.Name } else { '' }
    $qHealthy = $true
    if ($q.QuorumResource -and [string]$q.QuorumResource.State -ne 'Online') { $qHealthy = $false }
    $quorum = [pscustomobject]@{ type = [string]$q.QuorumType; resource = $qName; healthy = $qHealthy }
} catch {
    $quorum = [pscustomobject]@{ type = 'Unknown'; resource = ''; healthy = $false }
    $signals += [pscustomobject]@{
        severity = 'critical'; category = 'resiliency'; resource = $Cluster
        title = 'Quorum query failed'; message = $_.Exception.Message
    }
}

# Re-prove the failover-cluster GUID immediately before returning the snapshot.
# All collection after initial discovery is pinned to the canonical cluster name; if
# that name is rebound or the cluster is replaced mid-run, do not stamp mixed telemetry
# with the GUID captured at the beginning of collection.
$clusterReproof = Get-Cluster -Name $clusterCanonicalName -ErrorAction Stop
$clusterIdentityReproof = ([guid]$clusterReproof.Id).ToString('D').ToLowerInvariant()
if ($clusterIdentityReproof -ne $clusterIdentity) {
    throw "Failover Cluster identity changed during snapshot collection. Initial=$clusterIdentity Final=$clusterIdentityReproof"
}

foreach ($connection in @($nodeConnections.Values)) {
    if ($connection.CimSession) { Remove-CimSession $connection.CimSession -ErrorAction SilentlyContinue }
    if ($connection.PSSession) { Remove-PSSession $connection.PSSession -ErrorAction SilentlyContinue }
}

[pscustomobject]@{
    clusterIdentity = $clusterIdentity
    clusterCanonicalName = $clusterCanonicalName
    nodeInventory = [pscustomobject]@{complete=$true}
    csvInventory = [pscustomobject]@{complete=$true}
    clusterStateEvidence = [pscustomobject]@{
        groups = @($clusterGroups | ForEach-Object { [pscustomobject]@{name=[string]$_.Name;state=[string]$_.State} })
        resources = @($clusterResources | ForEach-Object { [pscustomobject]@{name=[string]$_.Name;state=[string]$_.State} })
    }
    nodes = @($nodes)
    csvs = @($csvs)
    vms = @($vms)
    vmInventory = [pscustomobject]@{
        complete = [bool]$vmInventoryComplete
        identityVerified = [bool]$vmInventoryComplete
        expectedIds = @($expectedVmIdentity.Ids.Keys)
        observedIds = @($vms | ForEach-Object { $_.id })
        expectedCount = [int]$expectedVmCount
        collectedCount = [int]$vms.Count
    }
    quorum = $quorum
    cau = $cau
    signals = @($signals)
} | ConvertTo-Json -Depth 10 -Compress
