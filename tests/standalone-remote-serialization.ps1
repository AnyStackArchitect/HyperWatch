# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$global:HyperWatchSerializationFixtureFailCounters=$false
$global:HyperWatchSerializationFixtureWithVm=$false

# Execute the shipped remote scripts under Windows PowerShell 5.1. Only the
# host command boundary is replaced; report construction is real product code.
function Get-CimInstance {
    [CmdletBinding()]param([string]$ClassName)
    switch($ClassName){
        'Win32_ComputerSystem' { [pscustomobject]@{DNSHostName='fixture-host';Domain='example.test';PartOfDomain=$true;NumberOfLogicalProcessors=4} }
        'Win32_ComputerSystemProduct' { [pscustomobject]@{UUID='11111111-2222-3333-4444-555555555555'} }
        'Win32_OperatingSystem' { [pscustomobject]@{TotalVisibleMemorySize=1048576;FreePhysicalMemory=524288;LastBootUpTime=(Get-Date).AddMinutes(-60);BuildNumber='26100';Caption='Fixture Windows';Version='10.0'} }
        default {throw "Unexpected fixture CIM class: $ClassName"}
    }
}
function Get-VM {
    [CmdletBinding()]param()
    if($global:HyperWatchSerializationFixtureNames){
        # Hyper-V allows several VMs with one name, and square brackets in names and paths.
        foreach($row in @(@('11111111-0000-0000-0000-000000000001','twin'),@('11111111-0000-0000-0000-000000000002','twin'),@('11111111-0000-0000-0000-000000000003','[OLD] web'))){
            [pscustomobject]@{Id=$row[0];Name=$row[1];State='Running';CPUUsage=5;MemoryAssigned=512MB;MemoryDemand=256MB;Uptime=[TimeSpan]::FromMinutes(10)}
        }
    }elseif($global:HyperWatchSerializationFixtureWithVm){[pscustomobject]@{Id='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';Name='fixture-vm';State='Running';CPUUsage=5;MemoryAssigned=512MB;MemoryDemand=256MB;Uptime=[TimeSpan]::FromMinutes(10)}}
}
function Get-Counter {
    [CmdletBinding()]param([string[]]$Counter,[int]$MaxSamples)
    if($global:HyperWatchSerializationFixtureFailCounters){throw 'Fixture counter access denied.'}
    [pscustomobject]@{CounterSamples=@([pscustomobject]@{InstanceName='fixture-network';CookedValue=12.5})}
}
function Get-ItemProperty {
    [CmdletBinding()]param([string]$Path)
    [pscustomobject]@{CurrentBuild='26100';UBR=1}
}
function Test-Path {param([string]$Path) return $false}
function Get-VMMemory {
    [CmdletBinding()]param($VM)
    [pscustomobject]@{Startup=512MB;DynamicMemoryEnabled=$true}
}
# The scripts must name a VM by its object. These doubles have no -VMName.
function Get-VMSnapshot {
    [CmdletBinding()]param($VM)
    if($global:HyperWatchSerializationFixtureNames -and $VM.Id -like '*2'){[pscustomobject]@{CreationTime=(Get-Date).AddDays(-3)}}
}
function Get-VMHardDiskDrive {
    [CmdletBinding()]param($VM)
    if($global:HyperWatchSerializationFixtureNames){[pscustomobject]@{Path=$global:HyperWatchSerializationFixtureDisks[[string]$VM.Id];DiskNumber=$null;ControllerNumber=0}}
    # HW-16: a pass-through physical disk has a descriptive Path and a DiskNumber, but no VHD file.
    if($global:HyperWatchSerializationFixturePassThrough){[pscustomobject]@{Path='Disk 1 64.00 GB Bus 0 Lun 1 Target 0';DiskNumber=1;ControllerNumber=0}}
}
function Get-VHD {
    [CmdletBinding(DefaultParameterSetName='Path')]param([Parameter(ParameterSetName='Path')][string]$Path,[Parameter(ParameterSetName='VMId')][guid[]]$VMId)
    $disks=$global:HyperWatchSerializationFixtureDisks
    if($VMId){$Path=$disks[[string]$VMId[0]]}
    # As the real command: a path with square brackets is a pattern, and finds nothing.
    elseif($Path -match '[\[\]]' -or $Path -notin $disks.Values){throw "'$Path' is not an existing virtual hard disk file."}
    [pscustomobject]@{Path=$Path.ToLowerInvariant();FileSize=[int64]$Path.Length;Size=1GB;VhdType='Dynamic'}
}
function Get-VMNetworkAdapter {
    [CmdletBinding()]param($VM)
    [pscustomobject]@{IPAddresses=@('192.0.2.1'+$VM.Id[-1])}
}
$global:HyperWatchSerializationFixtureDisks=@{
    '11111111-0000-0000-0000-000000000001'='D:\VMs\one.vhdx'
    '11111111-0000-0000-0000-000000000002'='D:\VMs\second.vhdx'
    '11111111-0000-0000-0000-000000000003'='D:\VMs\[OLD] web\[OLD] web.vhdx'
}

foreach($scenario in @('empty-host','populated-host','denied-counters','passthrough-disk')){
    $global:HyperWatchSerializationFixtureWithVm=$scenario -ne 'empty-host'
    $global:HyperWatchSerializationFixturePassThrough=$scenario -eq 'passthrough-disk'
    $global:HyperWatchSerializationFixtureFailCounters=$scenario -eq 'denied-counters'
    $diagnostic=& (Join-Path $root 'collector/Test-HyperWatchStandaloneAccess.Remote.ps1')
    $snapshot=& (Join-Path $root 'collector/Get-HyperWatchStandaloneSnapshot.Remote.ps1')
    # Round-trip through JSON just as the real remoting wrapper does.
    $diagnostic=$diagnostic | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    $snapshot=$snapshot | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    if(@($diagnostic.checks).Count -ne 7){throw "$scenario lost diagnostic checks"}
    if($diagnostic.stableIdentity -ne '11111111-2222-3333-4444-555555555555' -or $snapshot.stableIdentity -ne $diagnostic.stableIdentity){throw "$scenario lost stable host identity"}
    $expectedVms=if($global:HyperWatchSerializationFixtureWithVm){1}else{0}
    if(@($snapshot.vms).Count -ne $expectedVms -or -not $snapshot.vmInventory.complete -or -not $snapshot.vmInventory.identityVerified){throw "$scenario lost VM inventory"}
    if(@($snapshot.nodes).Count -ne 1 -or -not $snapshot.nodes[0].PSObject.Properties['vmCount'] -or $snapshot.nodes[0].vmCount -ne $expectedVms){throw "$scenario lost the host's registered VM count"}
    $failed=@($diagnostic.checks | Where-Object status -eq 'failed')
    if($global:HyperWatchSerializationFixtureFailCounters){
        if($diagnostic.ok -ne $false -or $failed.Count -ne 1 -or $failed[0].id -ne 'performance'){throw 'Counter denial did not remain an explicit diagnostic failure'}
        if(@($snapshot.signals).Count -ne 2 -or $null -ne $snapshot.nodes[0].cpuPercent -or $null -ne $snapshot.nodes[0].networkBytesPerSec){throw 'Missing counters lost their Unknown values or collection signals'}
    }elseif($diagnostic.ok -ne $true -or $failed.Count -ne 0 -or @($snapshot.signals).Count -ne 0){throw "$scenario changed successful collection semantics"}
}
$global:HyperWatchSerializationFixtureFailCounters=$false;$global:HyperWatchSerializationFixturePassThrough=$false;$global:HyperWatchSerializationFixtureNames=$true
$diagnostic=& (Join-Path $root 'collector/Test-HyperWatchStandaloneAccess.Remote.ps1')
if(-not $diagnostic.ok){throw "same-name VMs: access check failed: $(@($diagnostic.checks | Where-Object status -eq 'failed').detail)"}
$snapshot=& (Join-Path $root 'collector/Get-HyperWatchStandaloneSnapshot.Remote.ps1')
if(@($snapshot.signals).Count){throw "same-name VMs: telemetry was reported missing: $(@($snapshot.signals).message)"}
foreach($vm in $snapshot.vms){
    $path=$global:HyperWatchSerializationFixtureDisks[$vm.id];$checkpoints=if($vm.id -like '*2'){1}else{0}
    if($vm.vhdBytes -ne $path.Length -or $vm.checkpointCount -ne $checkpoints -or (@($vm.ipAddresses) -join ',') -ne ('192.0.2.1'+$vm.id[-1])){throw "same-name VMs: $($vm.id) shows values of another VM"}
}
if(@($snapshot.vms).Count -ne 3 -or @($snapshot.storage).Count -ne 3 -or @($snapshot.storage | Where-Object {-not $_.capacityKnown}).Count){throw 'same-name VMs: a virtual hard disk is missing'}
Write-Output 'Standalone remote report serialization passed: empty host, populated host, denied counters, pass-through disk, same-name VMs.'
