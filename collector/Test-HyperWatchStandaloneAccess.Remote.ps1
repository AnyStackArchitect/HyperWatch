# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$checks=New-Object 'System.Collections.Generic.List[object]'
function Add-Check([string]$Id,[string]$Label,[string]$Status,[string]$Detail){$checks.Add([pscustomobject]@{id=$Id;label=$Label;status=$Status;detail=$Detail})|Out-Null}
function Run-Check([string]$Id,[string]$Label,[scriptblock]$Action){
    try{& $Action;Add-Check $Id $Label 'ok' 'Access confirmed.';return $true}
    catch{Add-Check $Id $Label 'failed' $_.Exception.Message;return $false}
}
# Get-VHD takes square brackets in a path as a wildcard: it searches the whole
# drive and then fails. A lookup by VM uses the path as it is.
function Get-HwVhd($VM,[string]$Path){
    if($Path -notmatch '[\[\]]'){return Get-VHD -Path $Path -ErrorAction Stop}
    $vhd=Get-VHD -VMId $VM.Id -ErrorAction SilentlyContinue|Where-Object{[string]$_.Path -eq $Path}|Select-Object -First 1
    if($null -eq $vhd){throw "Get-VHD returned no data for '$Path'."}
    return $vhd
}
$stableIdentity=$null
$cs=$null
try{
    $cs=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $product=Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop
    $uuid=if($product.UUID){([string]$product.UUID).Trim()}else{''}
    $parsed=[guid]::Empty
    if(-not[guid]::TryParseExact($uuid,'D',[ref]$parsed)-or$parsed-eq[guid]::Empty){throw 'Stable host UUID is unavailable or malformed.'}
    $stableIdentity=$parsed.ToString('D').ToLowerInvariant()
    Add-Check 'identity' 'Host identity' 'ok' ("Computer="+$env:COMPUTERNAME+"; domain="+[string]$cs.Domain+"; partOfDomain="+[bool]$cs.PartOfDomain+"; stable UUID collected.")
}catch{Add-Check 'identity' 'Host identity' 'failed' $_.Exception.Message}
$null=Run-Check 'hyperv' 'Hyper-V inventory' {$null=@(Get-VM -ErrorAction Stop).Count}
$null=Run-Check 'cim' 'CIM host telemetry' {$null=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop}
$null=Run-Check 'remoteHostState' 'Host build / reboot state' {$null=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop|Select-Object -ExpandProperty CurrentBuild}
$null=Run-Check 'performance' 'Performance counters' {$sample=Get-Counter -Counter '\Processor(_Total)\% Processor Time' -MaxSamples 1 -ErrorAction Stop;if(-not$sample.CounterSamples){throw 'No CPU counter samples returned.'}}
$null=Run-Check 'vmMetadata' 'VM / checkpoint / VHD metadata' {
    foreach($vm in @(Get-VM -ErrorAction Stop)){
        $null=Get-VMMemory -VM $vm -ErrorAction Stop
        $null=@(Get-VMSnapshot -VM $vm -ErrorAction Stop)
        $null=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
        foreach($disk in @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)){if($disk.Path -and $null -eq $disk.DiskNumber){$null=Get-HwVhd $vm $disk.Path}}
    }
}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
Add-Check 'token' 'Remote token context' 'ok' ("Identity="+[Security.Principal.WindowsIdentity]::GetCurrent().Name+"; Administrators="+$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)+". Access-denied failures for workgroup local accounts can indicate Windows remote UAC token filtering; HyperWatch does not disable that protection automatically.")
$failed=@($checks|Where-Object{$_.status-eq'failed'})
[pscustomobject]@{
    ok=[bool]($failed.Count-eq 0);targetType='standalone';host=[string]$env:COMPUTERNAME;stableIdentity=$stableIdentity
    identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name;partOfDomain=if($cs){[bool]$cs.PartOfDomain}else{$null};domain=if($cs){[string]$cs.Domain}else{''}
    checkedAt=[DateTime]::UtcNow.ToString('o');checks=$checks.ToArray()
}
