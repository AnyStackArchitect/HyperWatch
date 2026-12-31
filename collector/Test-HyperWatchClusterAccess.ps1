# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$')]
    [string]$Cluster
)
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

try { Import-Module FailoverClusters -ErrorAction Stop } catch {}
try { Import-Module Hyper-V -ErrorAction Stop } catch {}
try { Import-Module ClusterAwareUpdating -ErrorAction Stop } catch {}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Helpers.psm1') -Force -ErrorAction Stop

$checks = [System.Collections.Generic.List[object]]::new()
$nodes = @()
$clusterGroups = @()
$vmsByNode = @{}
$csvCount = 0
$clusterIdentity = ''
$clusterCanonicalName = ''
$approvedNodeIdentityByName = @{}
$nodeConnections = @{}

function Add-HyperWatchCheck {
    param([string]$Id,[string]$Label,[string]$Status,[string]$Detail)
    $checks.Add([pscustomobject]@{ id=$Id; label=$Label; status=$Status; detail=$Detail })
}

function Invoke-HyperWatchCheck {
    param([string]$Id,[string]$Label,[scriptblock]$Action)
    try {
        $detail = & $Action
        Add-HyperWatchCheck -Id $Id -Label $Label -Status 'ok' -Detail ([string]$detail)
        return $true
    } catch {
        Add-HyperWatchCheck -Id $Id -Label $Label -Status 'failed' -Detail (($_.Exception.Message -replace '[\r\n]+',' ').Trim())
        return $false
    }
}

$clusterOk = Invoke-HyperWatchCheck -Id 'cluster' -Label 'Failover Cluster state' -Action {
    $clusterObject = Get-Cluster -Name $Cluster -ErrorAction Stop
    $script:clusterIdentity = ([guid]$clusterObject.Id).ToString('D').ToLowerInvariant()
    $script:clusterCanonicalName = [string]$clusterObject.Name
    if ([string]::IsNullOrWhiteSpace($script:clusterCanonicalName)) { throw 'Failover Cluster returned no canonical cluster name.' }
    $script:nodes = @(Get-ClusterNode -Cluster $script:clusterCanonicalName -ErrorAction Stop)
    if ($script:nodes.Count -lt 1) { throw 'Cluster returned no nodes.' }
    $script:clusterGroups = @(Get-ClusterGroup -Cluster $script:clusterCanonicalName -ErrorAction Stop)
    $null = @(Get-ClusterResource -Cluster $script:clusterCanonicalName -ErrorAction Stop)
    $csvs = @(Get-ClusterSharedVolume -Cluster $script:clusterCanonicalName -ErrorAction Stop)
    $script:csvCount = $csvs.Count
    $csvStates = @(Get-ClusterSharedVolumeState -Cluster $script:clusterCanonicalName -ErrorAction Stop)
    if ($script:csvCount -gt 0 -and $csvStates.Count -lt 1) {
        throw 'Cluster returned CSV inventory but no CSV state rows.'
    }
    if ($script:csvCount -gt 0) {
        $stateNames = @($csvStates | ForEach-Object { [string]$_.Name } | Where-Object { $_ } | Select-Object -Unique)
        $missingState = @($csvs | Where-Object { $stateNames -notcontains [string]$_.Name } | ForEach-Object { [string]$_.Name })
        if ($missingState.Count -gt 0) {
            throw "CSV state rows are missing for: $($missingState -join ', ')"
        }
    }
    "Connected to $($clusterObject.Name); $($script:nodes.Count) node(s) and $($script:csvCount) CSV(s) visible."
}

if ($clusterOk -and $clusterCanonicalName) {
    # Continue every remaining diagnostic against the canonical cluster identity
    # resolved above, not the mutable alias supplied by the caller.
    $Cluster = $clusterCanonicalName
}
$reachableNodes = @($nodes | Where-Object { [string]$_.State -in @('Up','Paused') })

$nodeIdentityOk = Invoke-HyperWatchCheck -Id 'nodeIdentity' -Label 'Cluster node AD identities' -Action {
    if (-not $clusterOk) { throw 'Failover Cluster state must be readable first.' }
    $approvedNodeIdentities = @(Resolve-HyperWatchClusterNodeIdentities -ClusterNodes $nodes)
    $script:approvedNodeIdentityByName = @{}
    foreach ($identity in $approvedNodeIdentities) {
        $script:approvedNodeIdentityByName[[string]$identity.DiscoveredName] = $identity
    }
    "$($approvedNodeIdentities.Count) cluster node identity or identities approved by AD computer FQDN and SPN."
}

if ($nodeIdentityOk) {
    foreach ($node in $reachableNodes) {
        $identity = $approvedNodeIdentityByName[[string]$node.Name]
        if (-not $identity) { continue }
        $cimSession = $null
        $psSession = $null
        try { $cimSession = New-HyperWatchKerberosCimSession -Identity $identity } catch {}
        try { $psSession = New-HyperWatchKerberosPSSession -Identity $identity } catch {}
        $nodeConnections[[string]$node.Name] = [pscustomobject]@{
            CimSession = $cimSession
            PSSession = $psSession
        }
    }
}

Invoke-HyperWatchCheck -Id 'hyperv' -Label 'Hyper-V inventory' -Action {
    if (-not $nodeIdentityOk) { throw 'Cluster node AD identities must be approved first.' }
    if ($reachableNodes.Count -lt 1) { throw 'No reachable cluster nodes are available for Hyper-V inventory.' }
    $total = 0
    foreach ($node in $reachableNodes) {
        $connection = $nodeConnections[[string]$node.Name]
        if (-not $connection.CimSession) { throw "Kerberos CIM session unavailable for $($node.Name)." }
        $rows = @(Get-VM -CimSession $connection.CimSession -ErrorAction Stop)
        $script:vmsByNode[[string]$node.Name] = $rows
        $total += $rows.Count
    }
    "$total VM(s) visible across $($reachableNodes.Count) reachable node(s)."
} | Out-Null

Invoke-HyperWatchCheck -Id 'cim' -Label 'CIM host telemetry' -Action {
    if (-not $nodeIdentityOk) { throw 'Cluster node AD identities must be approved first.' }
    if ($reachableNodes.Count -lt 1) { throw 'No reachable cluster nodes are available for CIM validation.' }
    foreach ($node in $reachableNodes) {
        $connection = $nodeConnections[[string]$node.Name]
        if (-not $connection.CimSession) { throw "Kerberos CIM session unavailable for $($node.Name)." }
        $os = Get-CimInstance -CimSession $connection.CimSession -ClassName Win32_OperatingSystem -ErrorAction Stop
        $computerSystem = Get-CimInstance -CimSession $connection.CimSession -ClassName Win32_ComputerSystem -ErrorAction Stop
        if (-not $os) { throw "No Win32_OperatingSystem data returned by $($node.Name)." }
        if (-not $computerSystem) { throw "No Win32_ComputerSystem data returned by $($node.Name)." }
    }
    "CIM operating-system telemetry readable from $($reachableNodes.Count) node(s)."
} | Out-Null

Invoke-HyperWatchCheck -Id 'remoteHostState' -Label 'Remote host build / reboot state' -Action {
    if (-not $nodeIdentityOk) { throw 'Cluster node AD identities must be approved first.' }
    if ($reachableNodes.Count -lt 1) { throw 'No reachable cluster nodes are available for remote host-state validation.' }
    foreach ($node in $reachableNodes) {
        $connection = $nodeConnections[[string]$node.Name]
        if (-not $connection.PSSession) { throw "Kerberos PowerShell session unavailable for $($node.Name)." }
        $state = Invoke-Command -Session $connection.PSSession -ScriptBlock {
            $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
            [pscustomobject]@{
                UBR = $cv.UBR
                PendingReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                                (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
            }
        } -ErrorAction Stop
        if ($null -eq $state) { throw "Remote host-state query returned no data from $($node.Name)." }
    }
    "PowerShell remoting can read build/reboot state from $($reachableNodes.Count) node(s)."
} | Out-Null

Invoke-HyperWatchCheck -Id 'performance' -Label 'Performance counters' -Action {
    if (-not $nodeIdentityOk) { throw 'Cluster node AD identities must be approved first.' }
    if ($reachableNodes.Count -lt 1) { throw 'No reachable cluster nodes are available for performance-counter validation.' }
    foreach ($node in $reachableNodes) {
        $connection = $nodeConnections[[string]$node.Name]
        if (-not $connection.PSSession) { throw "Kerberos PowerShell session unavailable for $($node.Name)." }
        $sample = [pscustomobject]@{ CounterSamples = @(Invoke-Command -Session $connection.PSSession -ScriptBlock {
            # Remoting turns nested sample objects into text; return plain fields.
            (Get-Counter -Counter '\Processor(_Total)\% Processor Time' -MaxSamples 1 -ErrorAction Stop).CounterSamples | ForEach-Object {
                [pscustomobject]@{ Path = [string]$_.Path; InstanceName = [string]$_.InstanceName; CookedValue = $_.CookedValue; Status = $_.Status }
            }
        } -ErrorAction Stop) }
        if (-not $sample.CounterSamples -or $sample.CounterSamples.Count -lt 1) { throw "No CPU counter sample returned by $($node.Name)." }
        $network = [pscustomobject]@{ CounterSamples = @(Invoke-Command -Session $connection.PSSession -ScriptBlock {
            # Remoting turns nested sample objects into text; return plain fields.
            (Get-Counter -Counter '\Network Interface(*)\Bytes Total/sec' -MaxSamples 1 -ErrorAction Stop).CounterSamples | ForEach-Object {
                [pscustomobject]@{ Path = [string]$_.Path; InstanceName = [string]$_.InstanceName; CookedValue = $_.CookedValue; Status = $_.Status }
            }
        } -ErrorAction Stop) }
        if (-not $network.CounterSamples -or $network.CounterSamples.Count -lt 1) { throw "No network counter sample returned by $($node.Name)." }
        if ($script:csvCount -gt 0) {
            $csvfs = [pscustomobject]@{ CounterSamples = @(Invoke-Command -Session $connection.PSSession -ScriptBlock {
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
            if (-not $csvfs.CounterSamples -or $csvfs.CounterSamples.Count -lt 1) { throw "No CSVFS counter sample returned by $($node.Name)." }

            $validGroups=0
            foreach ($group in ($csvfs.CounterSamples | Group-Object InstanceName)) {
                $readSample=$group.Group | Where-Object { $_.Path.EndsWith('\Reads/sec') } | Select-Object -First 1
                $writeSample=$group.Group | Where-Object { $_.Path.EndsWith('\Writes/sec') } | Select-Object -First 1
                $readLatencySample=$group.Group | Where-Object { $_.Path.EndsWith('\Avg. sec/Read') } | Select-Object -First 1
                $writeLatencySample=$group.Group | Where-Object { $_.Path.EndsWith('\Avg. sec/Write') } | Select-Object -First 1
                if (-not $readSample -or -not $writeSample -or -not $readLatencySample -or -not $writeLatencySample) { continue }
                if ($null -eq $readSample.CookedValue -or $null -eq $writeSample.CookedValue -or
                    $null -eq $readLatencySample.CookedValue -or $null -eq $writeLatencySample.CookedValue) { continue }
                $metricValues=@(
                    [double]$readSample.CookedValue,
                    [double]$writeSample.CookedValue,
                    [double]$readLatencySample.CookedValue,
                    [double]$writeLatencySample.CookedValue
                )
                if (@($metricValues | Where-Object {
                    [double]::IsNaN([double]$_) -or [double]::IsInfinity([double]$_) -or [double]$_ -lt 0
                }).Count -gt 0) { continue }
                $validGroups++
            }
            if ($validGroups -lt 1) { throw "CSVFS counters returned no complete usable instance sample from $($node.Name)." }
        }
    }
    "CPU, network, and applicable CSVFS performance counters readable from $($reachableNodes.Count) node(s)."
} | Out-Null

$representativeVms = @()
foreach ($node in $reachableNodes) {
    $rows = @($vmsByNode[[string]$node.Name])
    if ($rows.Count -gt 0) {
        $representativeVms += [pscustomobject]@{
            node = [string]$node.Name
            vm = $rows[0]
            cimSession = $nodeConnections[[string]$node.Name].CimSession
        }
    }
}
if ($representativeVms.Count -eq 0) {
    Add-HyperWatchCheck -Id 'vmMetadata' -Label 'VM / checkpoint / VHD metadata' -Status 'notApplicable' -Detail 'No VM was available on a reachable node for a representative metadata check.'
    $checks[$checks.Count-1] | Add-Member -NotePropertyName notApplicableReason -NotePropertyValue 'no-vms'
} else {
    Invoke-HyperWatchCheck -Id 'vmMetadata' -Label 'VM / checkpoint / VHD metadata' -Action {
        foreach ($item in $representativeVms) {
            $memoryRows = @(Get-VMMemory -VM $item.vm -ErrorAction Stop)
            if ([string]$item.vm.State -eq 'Running' -and $memoryRows.Count -lt 1) {
                throw "Running VM $($item.vm.Name) returned no memory configuration row."
            }
            $null = @(Get-VMSnapshot -VM $item.vm -ErrorAction Stop)
            $null = @(Get-VMNetworkAdapter -VM $item.vm -ErrorAction Stop)
            foreach ($disk in @(Get-VMHardDiskDrive -VM $item.vm -ErrorAction Stop)) {
                if ($disk.Path -and $null -eq $disk.DiskNumber) { $null = Get-HyperWatchVhd -CimSession $item.cimSession -VM $item.vm -Path $disk.Path }
            }
        }
        "VM memory/checkpoint/network/VHD metadata readable for $($representativeVms.Count) representative VM(s)."
    } | Out-Null
}

Invoke-HyperWatchCheck -Id 'quorum' -Label 'Cluster quorum' -Action {
    $quorum = Get-ClusterQuorum -Cluster $Cluster -ErrorAction Stop
    "Quorum type: $([string]$quorum.QuorumType)."
} | Out-Null

if (-not (Get-Command Get-CauReport -ErrorAction SilentlyContinue)) {
    Add-HyperWatchCheck -Id 'cau' -Label 'Cluster-Aware Updating' -Status 'notApplicable' -Detail 'ClusterAwareUpdating cmdlets are not installed on this management host.'
    $checks[$checks.Count-1] | Add-Member -NotePropertyName notApplicableReason -NotePropertyValue 'cmdlets-unavailable'
} elseif ($clusterOk -and (Test-HyperWatchCauRoleAbsent -ClusterGroups $clusterGroups)) {
    Add-HyperWatchCheck -Id 'cau' -Label 'Cluster-Aware Updating' -Status 'notApplicable' -Detail 'The cluster group inventory confirms there is no self-updating CAU role.'
    $checks[$checks.Count-1] | Add-Member -NotePropertyName notApplicableReason -NotePropertyValue 'role-not-configured'
} else {
    $cauRoleConfigured = $false
    try {
        $null = Get-CauClusterRole -ClusterName $Cluster -ErrorAction Stop
        $cauRoleConfigured = $true
    } catch {
        $detail = (($_.Exception.Message -replace '[\r\n]+',' ').Trim())
        if ($detail -match '(?i)not configured.*Cluster-Aware Updating.*clustered role') {
            Add-HyperWatchCheck -Id 'cau' -Label 'Cluster-Aware Updating' -Status 'notApplicable' -Detail 'ClusterAwareUpdating cmdlets are installed, but this cluster does not have the CAU clustered role configured.'
            $checks[$checks.Count-1] | Add-Member -NotePropertyName notApplicableReason -NotePropertyValue 'role-not-configured'
        } else {
            Add-HyperWatchCheck -Id 'cau' -Label 'Cluster-Aware Updating' -Status 'failed' -Detail $detail
        }
    }
    if ($cauRoleConfigured) {
        Invoke-HyperWatchCheck -Id 'cau' -Label 'Cluster-Aware Updating' -Action {
            $null = Get-CauRun -ClusterName $Cluster -ErrorAction Stop
            $report = Get-CauReport -ClusterName $Cluster -Last -Detailed -ErrorAction Stop
            if ($null -eq $report) {
                'CAU role query is permitted; no CAU report history was returned.'
            } else {
                'CAU role and report queries are permitted.'
            }
        } | Out-Null
    }
}

if ($clusterOk -and $clusterIdentity -and $clusterCanonicalName) {
    Invoke-HyperWatchCheck -Id 'clusterIdentityContinuity' -Label 'Failover Cluster identity continuity' -Action {
        $clusterReproof = Get-Cluster -Name $clusterCanonicalName -ErrorAction Stop
        $clusterIdentityReproof = ([guid]$clusterReproof.Id).ToString('D').ToLowerInvariant()
        if ($clusterIdentityReproof -ne $clusterIdentity) {
            throw "Failover Cluster identity changed during diagnostics. Initial=$clusterIdentity Final=$clusterIdentityReproof"
        }
        "Cluster identity remained $clusterIdentity."
    } | Out-Null
}

foreach ($connection in @($nodeConnections.Values)) {
    if ($connection.CimSession) { Remove-CimSession $connection.CimSession -ErrorAction SilentlyContinue }
    if ($connection.PSSession) { Remove-PSSession $connection.PSSession -ErrorAction SilentlyContinue }
}

$failed = @($checks | Where-Object { $_.status -eq 'failed' })
[pscustomobject]@{
    ok = $failed.Count -eq 0
    cluster = $Cluster
    clusterIdentity = $clusterIdentity
    clusterCanonicalName = $clusterCanonicalName
    identity = $(try { [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { '' })
    checkedAt = (Get-Date).ToUniversalTime().ToString('o')
    checks = $checks.ToArray()
} | ConvertTo-Json -Depth 6 -Compress
