# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'

function Add-HyperWatchSignal {
    param([System.Collections.Generic.List[object]]$List,[string]$Severity,[string]$ResourceKind,[string]$Resource,[string]$Title,[string]$Message)
    $List.Add([pscustomobject]@{severity=$Severity;category='collection';resourceKind=$ResourceKind;resource=$Resource;title=$Title;message=$Message})|Out-Null
}
function Convert-HwPositiveInt64($Value){if($null -eq $Value){return $null};try{$n=[int64]$Value;if($n -gt 0){return $n}}catch{};return $null}
function Convert-HwNonNegativeInt64($Value){if($null -eq $Value){return $null};try{$n=[int64]$Value;if($n -ge 0){return $n}}catch{};return $null}
# Get-VHD takes square brackets in a path as a wildcard: it searches the whole
# drive and then fails. A lookup by VM uses the path as it is.
function Get-HwVhd($VM,[string]$Path){
    if($Path -notmatch '[\[\]]'){return Get-VHD -Path $Path -ErrorAction Stop}
    $vhd=Get-VHD -VMId $VM.Id -ErrorAction SilentlyContinue|Where-Object{[string]$_.Path -eq $Path}|Select-Object -First 1
    if($null -eq $vhd){throw "Get-VHD returned no data for '$Path'."}
    return $vhd
}
function Get-HwCpu {
    try{
        $sample=Get-Counter -Counter '\Processor(_Total)\% Processor Time' -MaxSamples 1 -ErrorAction Stop
        if(-not $sample.CounterSamples){throw 'CPU counter returned no samples.'}
        $value=[double]$sample.CounterSamples[0].CookedValue
        if([double]::IsNaN($value)-or[double]::IsInfinity($value)-or$value-lt 0-or$value-gt 100){throw 'CPU counter returned an invalid value.'}
        [pscustomobject]@{Success=$true;Value=[math]::Round($value,1);Error=$null}
    }catch{[pscustomobject]@{Success=$false;Value=$null;Error=$_.Exception.Message}}
}
function Get-HwNetwork {
    try{
        $sample=Get-Counter -Counter '\Network Interface(*)\Bytes Total/sec' -MaxSamples 1 -ErrorAction Stop
        $rows=@($sample.CounterSamples|Where-Object{$_.InstanceName -notmatch 'Loopback'})
        if(-not $rows.Count){throw 'Network counters returned no non-loopback samples.'}
        $values=@();foreach($row in $rows){$v=[double]$row.CookedValue;if([double]::IsNaN($v)-or[double]::IsInfinity($v)-or$v-lt 0){throw 'Network counter returned an invalid value.'};$values+=$v}
        [pscustomobject]@{Success=$true;Value=[math]::Round([double](($values|Measure-Object -Sum).Sum),0);Error=$null}
    }catch{[pscustomobject]@{Success=$false;Value=$null;Error=$_.Exception.Message}}
}

$signals=New-Object 'System.Collections.Generic.List[object]'
$os=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
$cs=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
$hostName=if($cs.DNSHostName){[string]$cs.DNSHostName}else{[string]$env:COMPUTERNAME}
$product=$null
try{$product=Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop}catch{
    Add-HyperWatchSignal $signals 'warning' 'host' $hostName 'Host stable identity unavailable' 'Win32_ComputerSystemProduct UUID could not be collected; automatic standalone/cluster identity transition is disabled until stable identity is proven.'
}
$stableIdentity=$null
if($product -and $product.UUID){
    $uuid=([string]$product.UUID).Trim();$parsed=[guid]::Empty
    if([guid]::TryParseExact($uuid,'D',[ref]$parsed)-and$parsed-ne[guid]::Empty){$stableIdentity=$parsed.ToString('D').ToLowerInvariant()}
    else{Add-HyperWatchSignal $signals 'warning' 'host' $hostName 'Host stable identity invalid' 'Win32_ComputerSystemProduct UUID was empty, zero, or malformed.'}
}

$totalKb=Convert-HwPositiveInt64 $os.TotalVisibleMemorySize
$freeKb=Convert-HwNonNegativeInt64 $os.FreePhysicalMemory
$cpu=Get-HwCpu;$network=Get-HwNetwork
if(-not $cpu.Success){Add-HyperWatchSignal $signals 'warning' 'host' $hostName 'Host CPU telemetry unavailable' $cpu.Error}
if(-not $network.Success){Add-HyperWatchSignal $signals 'warning' 'host' $hostName 'Host network telemetry unavailable' $network.Error}
$cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$pendingReboot=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$ubr=$cv.UBR
$memoryTotal=if($null-ne$totalKb){[int64]$totalKb*1KB}else{$null};$memoryFree=if($null-ne$freeKb){[int64]$freeKb*1KB}else{$null}
if($null-eq$memoryTotal-or$null-eq$memoryFree-or$memoryFree-gt$memoryTotal){$memoryTotal=$null;$memoryFree=$null;Add-HyperWatchSignal $signals 'warning' 'host' $hostName 'Host memory telemetry unavailable' 'Operating system memory counters were empty or invalid.'}
$build=[string]$os.BuildNumber;$fullBuild=if($null-ne$ubr){"$build.$ubr"}else{$build}
$vmRows=@(Get-VM -ErrorAction Stop)
$node=[pscustomobject]@{
    name=if($cs.DNSHostName){[string]$cs.DNSHostName}else{[string]$env:COMPUTERNAME};state='Up';cpuPercent=$cpu.Value
    memoryTotalBytes=$memoryTotal;memoryFreeBytes=$memoryFree;logicalProcessorCount=Convert-HwPositiveInt64 $cs.NumberOfLogicalProcessors
    networkBytesPerSec=$network.Value;uptimeSeconds=[int64][math]::Max(0,((Get-Date)-$os.LastBootUpTime).TotalSeconds)
    windowsVersion="$($os.Caption) $($os.Version) build $fullBuild";build=$build;ubr=$ubr;pendingReboot=[bool]$pendingReboot
    domain=[string]$cs.Domain;partOfDomain=[bool]$cs.PartOfDomain;vmCount=$vmRows.Count
}

$expectedIds=@($vmRows|ForEach-Object{([string]$_.Id).ToLowerInvariant()})
$vms=@();$storage=@()
# Every query names the VM by its object. -VMName would take square brackets as a
# wildcard and add up all VMs that share a name.
foreach($vm in $vmRows){
    $vmId=[string]$vm.Id;$memoryStartupBytes=$null;$dynamicMemoryEnabled=$null
    try{$mem=Get-VMMemory -VM $vm -ErrorAction Stop;if($mem){$memoryStartupBytes=Convert-HwPositiveInt64 $mem.Startup;if($null-ne$mem.DynamicMemoryEnabled){$dynamicMemoryEnabled=[bool]$mem.DynamicMemoryEnabled}}}
    catch{Add-HyperWatchSignal $signals 'warning' 'vm' ([string]$vm.Name) 'VM memory configuration telemetry unavailable' $_.Exception.Message}
    $checkpointKnown=$true;$checkpoints=@()
    try{$checkpoints=@(Get-VMSnapshot -VM $vm -ErrorAction Stop)}catch{$checkpointKnown=$false;Add-HyperWatchSignal $signals 'warning' 'vm' ([string]$vm.Name) 'VM checkpoint telemetry unavailable' $_.Exception.Message}
    $oldest=$null;if($checkpointKnown-and$checkpoints.Count){$created=($checkpoints|Sort-Object CreationTime|Select-Object -First 1).CreationTime;if($created){$oldest=((Get-Date)-$created).TotalDays}}
    $vhdTotal=[int64]0;$storageKnown=$true
    try{
        foreach($disk in @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)){
            if(-not $disk.Path -or $null -ne $disk.DiskNumber){continue} # pass-through physical disks have no VHD file
            try{
                $vhd=Get-HwVhd $vm $disk.Path;$fileSize=Convert-HwNonNegativeInt64 $vhd.FileSize;$virtualSize=Convert-HwPositiveInt64 $vhd.Size
                if($null-eq$fileSize){$storageKnown=$false}else{$vhdTotal+=$fileSize}
                $storage+=[pscustomobject]@{vmId=$vmId;vmName=[string]$vm.Name;path=[string]$disk.Path;diskNumber=$disk.ControllerNumber;fileSizeBytes=$fileSize;sizeBytes=$virtualSize;vhdType=[string]$vhd.VhdType;capacityKnown=[bool]($null-ne$virtualSize);backingCapacityBytes=$null;backingFreeBytes=$null}
            }catch{$storageKnown=$false;$storage+=[pscustomobject]@{vmId=$vmId;vmName=[string]$vm.Name;path=[string]$disk.Path;diskNumber=$disk.ControllerNumber;fileSizeBytes=$null;sizeBytes=$null;vhdType='Unknown';capacityKnown=$false;backingCapacityBytes=$null;backingFreeBytes=$null};Add-HyperWatchSignal $signals 'warning' 'vm' ([string]$vm.Name) 'VM storage telemetry unavailable' $_.Exception.Message}
        }
    }catch{$storageKnown=$false;Add-HyperWatchSignal $signals 'warning' 'vm' ([string]$vm.Name) 'VM storage telemetry unavailable' $_.Exception.Message}
    $ips=@();$networkKnown=$true
    try{$ips=@(foreach($adapter in @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)){foreach($address in @($adapter.IPAddresses)){$value=[string]$address;if(-not[string]::IsNullOrWhiteSpace($value)){$value.Trim()}}})|Select-Object -Unique}
    catch{$networkKnown=$false;Add-HyperWatchSignal $signals 'warning' 'vm' ([string]$vm.Name) 'VM guest network telemetry unavailable' $_.Exception.Message}
    $vms+=[pscustomobject]@{
        id=$vmId;name=[string]$vm.Name;host=$node.name;state=[string]$vm.State;cpuPercent=if($null-ne$vm.CPUUsage){[double]$vm.CPUUsage}else{$null}
        memoryAssignedBytes=if($null-ne$vm.MemoryAssigned){[int64]$vm.MemoryAssigned}else{$null};memoryStartupBytes=$memoryStartupBytes;dynamicMemoryEnabled=$dynamicMemoryEnabled
        memoryDemandBytes=if($null-ne$vm.MemoryDemand){[int64]$vm.MemoryDemand}else{$null};uptimeSeconds=if($null-ne$vm.Uptime){[int64]$vm.Uptime.TotalSeconds}else{$null}
        checkpointCount=if($checkpointKnown){$checkpoints.Count}else{$null};checkpointStatusKnown=[bool]$checkpointKnown;oldestCheckpointAgeDays=$oldest
        vhdBytes=if($storageKnown){$vhdTotal}else{$null};storageStatusKnown=[bool]$storageKnown;csv='';ipAddresses=@($ips);guestNetworkStatusKnown=[bool]$networkKnown
    }
}
$observedIds=@($vms|ForEach-Object{([string]$_.id).ToLowerInvariant()})
$identityVerified=$expectedIds.Count-eq$observedIds.Count-and(@($expectedIds|Where-Object{$_-notin$observedIds}).Count-eq 0)-and(@($observedIds|Select-Object -Unique).Count-eq$observedIds.Count)
[pscustomobject]@{
    targetType='standalone';stableIdentity=$stableIdentity;nodes=@($node);vms=@($vms);storage=@($storage)
    vmInventory=[pscustomobject]@{complete=[bool]$identityVerified;expectedCount=$expectedIds.Count;collectedCount=$observedIds.Count;identityVerified=[bool]$identityVerified;expectedIds=@($expectedIds);observedIds=@($observedIds)}
    signals=$signals.ToArray()
}
