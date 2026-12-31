# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop

function Get-HyperWatchFixedServiceSid([ValidateSet('HyperWatchCore','HyperWatchCollector')]$Name){
    # SHA-1 is the Windows service-SID derivation algorithm, not an integrity primitive.
    $hash=[Security.Cryptography.SHA1]::Create()
    try{$bytes=$hash.ComputeHash([Text.Encoding]::Unicode.GetBytes($Name.ToUpperInvariant()))}finally{$hash.Dispose()}
    return 'S-1-5-80-'+((0..4|ForEach-Object {[BitConverter]::ToUInt32($bytes,4*$_)}) -join '-')
}
function Assert-HyperWatchRetiredTree([string]$Path,[string]$ServiceSid){
    if(-not(Test-Path -LiteralPath $Path -PathType Container)){throw 'Retained state directory is missing.'}
    $root=[IO.Path]::GetFullPath($Path)
    Assert-HyperWatchStatePath $root
    $pending=[Collections.Generic.Stack[string]]::new();$pending.Push($root)
    while($pending.Count){
        $current=$pending.Pop()
        $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Retained state contains a reparse point.'}
        $acl=Get-Acl -LiteralPath $current -ErrorAction Stop
        $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $owners=@('S-1-5-18','S-1-5-32-544')
        if($current -ne $root){$owners+=@($ServiceSid,'S-1-5-19')}
        if($owner -notin $owners -or ($current -eq $root -and -not $acl.AreAccessRulesProtected)){throw 'Retained state ownership or ACL protection could not be proven.'}
        $ownerRights=$false
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow){throw 'Retained state contains an unexpected deny rule.'}
            if($rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544',$ServiceSid,'S-1-3-4')){throw 'Retained state admits an unowned principal.'}
            if($rule.IdentityReference.Value -eq $ServiceSid -and ($rule.FileSystemRights -band ([Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership))){throw 'Retained service SID has unexpected security-changing rights.'}
            # Windows adds Synchronize to Allow ACEs created with ReadPermissions.
            $ownerAllowed=[Security.AccessControl.FileSystemRights]::ReadPermissions -bor [Security.AccessControl.FileSystemRights]::Synchronize
            if($rule.IdentityReference.Value -eq 'S-1-3-4' -and (($rule.FileSystemRights -band $ownerAllowed) -ne $rule.FileSystemRights -or -not($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ReadPermissions))){throw 'Retained owner-rights entry grants more than ReadPermissions and Synchronize.'}
            if($rule.IdentityReference.Value -eq 'S-1-3-4'){$ownerRights=$true}
        }
        if($owner -notin @('S-1-5-18','S-1-5-32-544') -and -not $ownerRights){throw 'Retained runtime-owned state lacks the restrictive owner-rights rule.'}
        if($item.PSIsContainer){foreach($child in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){$pending.Push($child.FullName)}}
        else{
            $stream=[IO.File]::Open($current,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
            try{if([HyperWatch.StateFileLinks]::Count($stream.SafeFileHandle) -ne 1){throw 'Retained state contains a hard-linked file.'}}finally{$stream.Dispose()}
        }
    }
}
function Assert-HyperWatchRetiredRuntime($Lease){
    Assert-HyperWatchStateObject $Lease.StatePath
    if((Get-FileHash -LiteralPath $Lease.StatePath).Hash -ne $Lease.StateSha256){throw 'Retained ownership ledger changed.'}
    if(Test-Path -LiteralPath $Lease.InstallPath){throw 'Retained cleanup requires the application installation to be absent.'}
    $services=@(Get-CimInstance -ClassName Win32_Service -Filter "Name='HyperWatchCore' OR Name='HyperWatchCollector' OR Name='HyperWatchHostHelper'" -ErrorAction Stop)
    if($services.Count){throw 'Retained cleanup refuses registered or pending-deletion services.'}
    foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
        if(Test-Path -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$name) -ErrorAction Stop){throw 'Retained cleanup refuses registered or pending-deletion services.'}
    }
    $tasks=@(Get-ScheduledTask -ErrorAction Stop|Where-Object {$_.TaskPath -eq '\' -and $_.TaskName -in @('HyperWatch','HyperWatch Identity Helper')})
    if($tasks.Count){throw 'Retained cleanup refuses a registered managed task.'}
    if(@(Find-HyperWatchManagedProcess -InstallPath $Lease.InstallPath -Known @{}).Count){throw 'Retained cleanup found a surviving managed process.'}
}
function Enter-HyperWatchRetiredRuntime([string]$StatePath){
    Assert-HyperWatchStateObject $StatePath
    $state=Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8|ConvertFrom-Json
    if($state.packageVersion -ne '1.3.9' -or -not $state.collectorVault -or -not $state.installPath -or -not $state.dataPath){throw 'Retained cleanup requires complete same-version vault ownership.'}
    $install=[IO.Path]::GetFullPath([string]$state.installPath)
    $data=[IO.Path]::GetFullPath([string]$state.dataPath)
    foreach($path in @($install,$data)){
        if($path.TrimEnd('\') -eq [IO.Path]::GetPathRoot($path).TrimEnd('\') -or $path -eq [Environment]::GetFolderPath('Windows') -or $path.StartsWith([Environment]::GetFolderPath('Windows')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Retained ownership contains an unsafe path.'}
    }
    if($install -eq $data -or $install.StartsWith($data+'\',[StringComparison]::OrdinalIgnoreCase) -or $data.StartsWith($install+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Retained application and data paths overlap.'}
    if(([IO.Path]::GetFullPath($StatePath)).StartsWith($data+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Retained ownership must be outside application data.'}
    $collector=Get-HyperWatchFixedServiceSid HyperWatchCollector
    $vault=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-CollectorVault'
    if($state.collectorVault.vaultPath -ne $vault -or $state.collectorVault.collectorServiceSid -ne $collector){throw 'Retained Collector vault ownership does not match its fixed path and service SID.'}
    $lease=[pscustomobject]@{StatePath=$StatePath;StateSha256=(Get-FileHash -LiteralPath $StatePath).Hash;InstallPath=$install;DataPath=$data;VaultPath=$vault;CollectorSid=$collector;Gate=$null}
    try{
        Assert-HyperWatchRetiredRuntime $lease
        Assert-HyperWatchRetiredTree $data (Get-HyperWatchFixedServiceSid HyperWatchCore)
        if(Test-Path -LiteralPath $vault){Assert-HyperWatchRetiredTree $vault $collector}
        $lease.Gate=[IO.File]::Open((Join-Path $data '.runtime-lease'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        # A second fresh kernel/process observation is required under the held gate.
        Assert-HyperWatchRetiredRuntime $lease
        return $lease
    }catch{if($lease.Gate){$lease.Gate.Dispose()};throw}
}
Export-ModuleMember -Function Get-HyperWatchFixedServiceSid,Enter-HyperWatchRetiredRuntime,Assert-HyperWatchRetiredRuntime
