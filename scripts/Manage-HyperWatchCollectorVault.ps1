# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [ValidateSet('Ensure','Status','Remove')][string]$Mode='Status',
    [string]$VaultPath='',
    [string]$CollectorServiceName='HyperWatchCollector',
    [string]$RetiredSetupStatePath=''
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if(-not $VaultPath){$VaultPath=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-CollectorVault'}
$VaultPath=[IO.Path]::GetFullPath($VaultPath)
$KeyPath=Join-Path $VaultPath 'vault.key'
$SecretsPath=Join-Path $VaultPath 'secrets'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop

function Assert-HyperWatchSafePath([string]$Path){
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    if($full.TrimEnd('\','/').Equals($root.TrimEnd('\','/'),[StringComparison]::OrdinalIgnoreCase)){throw 'Collector vault cannot be a drive root.'}
    $windows=[IO.Path]::GetFullPath([Environment]::GetFolderPath('Windows'))
    if($full.StartsWith($windows.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Collector vault cannot be inside the Windows directory.'}
    $current=$full
    while($current -and -not $current.Equals($root,[StringComparison]::OrdinalIgnoreCase)){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "Collector vault cannot traverse a reparse point: $current"}
        }
        $next=Split-Path -Parent $current
        if(-not $next -or $next -eq $current){break}
        $current=$next
    }
}

function Get-HyperWatchCollectorServiceSid {
    $service=Get-Service -Name $CollectorServiceName -ErrorAction Stop
    try{return ([System.Security.Principal.NTAccount]::new("NT SERVICE\$CollectorServiceName")).Translate([System.Security.Principal.SecurityIdentifier])}
    catch{throw "Collector service SID could not be resolved: $($_.Exception.Message)"}
}

function Set-HyperWatchVaultDirectoryAcl([string]$Path,[System.Security.Principal.SecurityIdentifier]$CollectorSid,[switch]$Secrets){
    $system=[System.Security.Principal.SecurityIdentifier]'S-1-5-18'
    $admins=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){[void]$acl.RemoveAccessRuleSpecific($rule)}
    $acl.SetOwner($admins)
    $inherit=if($Secrets){[System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit}else{[System.Security.AccessControl.InheritanceFlags]::None}
    foreach($entry in @(
        [pscustomobject]@{Sid=$system;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$admins;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$CollectorSid;Rights=$(if($Secrets){[System.Security.AccessControl.FileSystemRights]::Modify}else{[System.Security.AccessControl.FileSystemRights]::ReadAndExecute})}
    )){
        [void]$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,$inherit,[System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow
        ))
    }
    if($Secrets){
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            [System.Security.Principal.SecurityIdentifier]'S-1-3-4',[System.Security.AccessControl.FileSystemRights]::ReadPermissions,
            $inherit,[System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}

function Set-HyperWatchVaultKeyAcl([string]$Path,[System.Security.Principal.SecurityIdentifier]$CollectorSid){
    $system=[System.Security.Principal.SecurityIdentifier]'S-1-5-18'
    $admins=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){[void]$acl.RemoveAccessRuleSpecific($rule)}
    $acl.SetOwner($admins)
    foreach($entry in @(
        [pscustomobject]@{Sid=$system;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$admins;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$CollectorSid;Rights=[System.Security.AccessControl.FileSystemRights]::Read}
    )){
        [void]$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,[System.Security.AccessControl.InheritanceFlags]::None,[System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow
        ))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}

function Assert-HyperWatchVaultShape([switch]$Removal){
    Assert-HyperWatchSafePath $VaultPath
    if(-not(Test-Path -LiteralPath $VaultPath -PathType Container)){throw 'Collector vault root is missing.'}
    $rootItem=Get-Item -LiteralPath $VaultPath -Force -ErrorAction Stop
    if(($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Collector vault root must not be a reparse point.'}
    # A removal that stopped may have deleted the secrets, or also the key.
    if(-not $Removal -or (Test-Path -LiteralPath $SecretsPath)){
        if(-not(Test-Path -LiteralPath $SecretsPath -PathType Container)){throw 'Collector vault secrets directory is missing.'}
        $secretsItem=Get-Item -LiteralPath $SecretsPath -Force -ErrorAction Stop
        if(($secretsItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Collector vault secrets directory must not be a reparse point.'}
    }
    if(-not $Removal -or (Test-Path -LiteralPath $KeyPath)){
        if(-not(Test-Path -LiteralPath $KeyPath -PathType Leaf)){throw 'Collector vault key is missing.'}
        $keyItem=Get-Item -LiteralPath $KeyPath -Force -ErrorAction Stop
        if(($keyItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Collector vault key must not be a reparse point.'}
        if($keyItem.Length -ne 32){throw 'Collector vault key length is invalid.'}
    }
    foreach($entry in @(Get-ChildItem -LiteralPath $VaultPath -Force -ErrorAction Stop)){
        if($entry.Name -notin @('vault.key','secrets')){throw "Collector vault contains unexpected root entry: $($entry.Name)"}
    }
}

$retiredLease=$null
if($RetiredSetupStatePath){
    if($Mode -ne 'Remove' -or $CollectorServiceName -ne 'HyperWatchCollector'){throw 'Retired ownership is valid only for removal of the fixed Collector vault.'}
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.RetiredRuntime.psm1') -Force -ErrorAction Stop
    $retiredLease=Enter-HyperWatchRetiredRuntime -StatePath $RetiredSetupStatePath
    if($VaultPath -ne $retiredLease.VaultPath){$retiredLease.Gate.Dispose();throw 'Retired vault removal path mismatch.'}
    $collectorSid=[Security.Principal.SecurityIdentifier]$retiredLease.CollectorSid
}else{$collectorSid=Get-HyperWatchCollectorServiceSid}
try {
if($Mode -eq 'Ensure'){
    if((Get-Service -Name $CollectorServiceName -ErrorAction Stop).Status -ne 'Stopped'){
        throw 'Collector vault ownership maintenance requires the Collector service to be stopped.'
    }
    $created=$false
    # Verify existing provenance before changing ownership or ACLs. Check child
    # redirects before any ACL mutation, including a preplanted key hard link.
    Assert-HyperWatchSafePath $VaultPath
    Assert-HyperWatchSafePath $SecretsPath
    Assert-HyperWatchSafePath $KeyPath
    if(Test-Path -LiteralPath $VaultPath){Assert-HyperWatchStateObject $VaultPath @([string]$collectorSid.Value)}
    if(Test-Path -LiteralPath $KeyPath){Assert-HyperWatchStateObject $KeyPath @([string]$collectorSid.Value)}
    if(-not(Test-Path -LiteralPath $VaultPath)){
        Assert-HyperWatchSafePath $VaultPath
        Initialize-HyperWatchStateDirectory $VaultPath @([string]$collectorSid.Value)
        $created=$true
    }
    Assert-HyperWatchSafePath $VaultPath
    Set-HyperWatchVaultDirectoryAcl -Path $VaultPath -CollectorSid $collectorSid
    if(-not(Test-Path -LiteralPath $SecretsPath)){Initialize-HyperWatchStateDirectory $SecretsPath}
    Set-HyperWatchVaultDirectoryAcl -Path $SecretsPath -CollectorSid $collectorSid -Secrets
    if(-not(Test-Path -LiteralPath $KeyPath)){
        $key=New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($key)
        try{
            $stream=[IO.File]::Open($KeyPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$stream.Write($key,0,$key.Length);$stream.Flush($true)}finally{$stream.Dispose()}
        }finally{[Array]::Clear($key,0,$key.Length)}
    }
    Set-HyperWatchVaultKeyAcl -Path $KeyPath -CollectorSid $collectorSid
    Assert-HyperWatchStateObject $KeyPath @([string]$collectorSid.Value)
    foreach($record in @(Get-ChildItem -LiteralPath $SecretsPath -Force -ErrorAction Stop)){
        Assert-HyperWatchSafePath $record.FullName
        if($record.PSIsContainer){throw 'Collector vault records must be regular files.'}
        $stream=[IO.File]::Open($record.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{if([HyperWatch.StateFileLinks]::Count($stream.SafeFileHandle) -ne 1){throw 'Collector vault records must be single-link files.'}}finally{$stream.Dispose()}
        $existing=Get-Acl -LiteralPath $record.FullName
        $mutable=[System.Security.AccessControl.FileSystemRights]::Write -bor [System.Security.AccessControl.FileSystemRights]::Delete -bor
            [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership
        foreach($rule in $existing.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){
            if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){throw 'Collector vault record has an unexpected deny rule.'}
            if($rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544',[string]$collectorSid.Value) -and ($rule.FileSystemRights -band $mutable)){
                throw 'Collector vault record has an untrusted writer.'
            }
        }
        $security=[System.Security.AccessControl.FileSecurity]::new();$security.SetAccessRuleProtection($true,$false)
        $security.SetOwner([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544')
        foreach($sid in @('S-1-5-18','S-1-5-32-544',[string]$collectorSid.Value)){
            $rights=if($sid -eq [string]$collectorSid.Value){[System.Security.AccessControl.FileSystemRights]::Modify}else{[System.Security.AccessControl.FileSystemRights]::FullControl}
            $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]$sid,$rights,[System.Security.AccessControl.AccessControlType]::Allow))
        }
        $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]'S-1-3-4',[System.Security.AccessControl.FileSystemRights]::ReadPermissions,[System.Security.AccessControl.AccessControlType]::Allow))
        Set-Acl -LiteralPath $record.FullName -AclObject $security -ErrorAction Stop
    }
    Assert-HyperWatchVaultShape
    [pscustomobject]@{ok=$true;mode=$Mode;created=$created;vaultPath=$VaultPath;keyPath=$KeyPath;secretsPath=$SecretsPath;collectorServiceSid=[string]$collectorSid.Value}|ConvertTo-Json -Compress
    exit 0
}
if($Mode -eq 'Status'){
    Assert-HyperWatchVaultShape
    [pscustomobject]@{ok=$true;mode=$Mode;vaultPath=$VaultPath;keyPath=$KeyPath;secretsPath=$SecretsPath;collectorServiceSid=[string]$collectorSid.Value}|ConvertTo-Json -Compress
    exit 0
}
Assert-HyperWatchVaultShape -Removal
$pending=New-Object 'System.Collections.Generic.Stack[string]'
$pending.Push($VaultPath)
while($pending.Count){
    $current=$pending.Pop()
    foreach($item in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "Collector vault contains a reparse point; refusing removal: $($item.FullName)"}
        if($item.PSIsContainer){$pending.Push([string]$item.FullName)}
    }
}
if($retiredLease){Assert-HyperWatchRetiredRuntime $retiredLease}
Remove-Item -LiteralPath $VaultPath -Recurse -Force -ErrorAction Stop
if(Test-Path -LiteralPath $VaultPath){throw 'Collector vault remained after removal.'}
[pscustomobject]@{ok=$true;mode=$Mode;removed=$true;vaultPath=$VaultPath}|ConvertTo-Json -Compress
}finally{if($retiredLease -and $retiredLease.Gate){$retiredLease.Gate.Dispose()}}
