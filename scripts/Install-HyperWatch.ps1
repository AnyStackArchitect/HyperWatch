# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [string]$SourcePath = '',
    [string]$InstallPath = 'C:\Program Files\HyperWatch',
    [string]$ServiceUser = '',
    [ValidateSet('gmsa','service-account')][string]$IdentityType = 'gmsa',
    [string]$ServicePasswordFile = '',
    [string]$DataPath = '',
    [string]$LogPath = '',
    [string]$AdminGroup = '',
    [ValidateSet('ad','bridge-role')][string]$AuthorizationMode = 'bridge-role',
    [string]$AdminGroupSid = '',
    [string]$OperatorGroupSid = '',
    [string]$ReaderGroupSid = '',
    [ValidateSet('Standalone','Cluster','Both')][string]$MonitoringProfile = 'Cluster',
    [string]$OperatorGroup = '',
    [string]$ReaderGroup = '',
    [string]$IisSitePath = '',
    [string]$IisAppPoolIdentity = '',
    [string]$PublicOrigin = '',
    [string]$ExternalGatewayUrl = '',
    [switch]$Repair,
    [switch]$PreserveVerifiedManagedGateway,
    [switch]$TestLocalSystem,
    [switch]$TestNativeService
)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Publication.psm1') -Force -ErrorAction Stop
if($PublicOrigin){$PublicOrigin=ConvertTo-HyperWatchPublicationOrigin $PublicOrigin}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetup.psm1') -Force -ErrorAction Stop
if($ExternalGatewayUrl){$ExternalGatewayUrl=ConvertTo-HyperWatchExternalGatewayUrl $ExternalGatewayUrl}
$PowerShellExe=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$IcaclsExe=Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe'
$FsutilExe=Join-Path ([Environment]::GetFolderPath('System')) 'fsutil.exe'
if(-not(Test-Path -LiteralPath $PowerShellExe -PathType Leaf)){throw 'Windows PowerShell was not found in System32.'}
if(-not(Test-Path -LiteralPath $IcaclsExe -PathType Leaf)){throw 'icacls.exe was not found in System32.'}
if(-not(Test-Path -LiteralPath $FsutilExe -PathType Leaf)){throw 'fsutil.exe was not found in System32.'}
$TaskPath='\'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Lifecycle.psm1') -ErrorAction Stop
$HyperWatchLifecycleLease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath -Action $(if($Repair){'Repair'}else{'Install'})
try {
if($PreserveVerifiedManagedGateway){
    if(-not $Repair -or $ExternalGatewayUrl){throw 'HW_LIFECYCLE_REPAIR_DELEGATION_REQUIRED'}
    [HyperWatch.Lifecycle.NativeLease]::AssertRepairBorrow($HyperWatchLifecycleLease)
}else{
    Assert-HyperWatchNoGatewayResidue
}
function Protect-HyperWatchRepairSnapshot([string]$Path,[string[]]$Readers){
    $pending=New-Object 'System.Collections.Generic.Stack[string]';$pending.Push($Path)
    while($pending.Count){
        $current=$pending.Pop();Assert-HyperWatchStateObject $current $Readers
        Protect-HyperWatchStateObject $current
        if((Get-Item -LiteralPath $current -Force).PSIsContainer){
            foreach($child in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){$pending.Push([string]$child.FullName)}
        }
    }
}
function Remove-HyperWatchRepairSnapshot([string]$Path){
    $root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Repair'
    $full=[IO.Path]::GetFullPath($Path)
    if((Split-Path -Parent $full) -ne $root -or (Split-Path -Leaf $full) -notmatch '^repair-package-[0-9a-f]{32}$'){
        throw 'Repair snapshot cleanup path is outside protected recovery storage.'
    }
    if(Test-Path -LiteralPath $full){
        Protect-HyperWatchRepairSnapshot $full @($ServiceSid,$coreServiceSid,$collectorServiceSid | Where-Object {$_} | Select-Object -Unique)
        Assert-HyperWatchStateTree $full
        Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction Stop
    }
}

function ConvertTo-HyperWatchPsLiteral([string]$Value) {
    return "'" + ($Value -replace "'", "''") + "'"
}

function New-HyperWatchSecret([int]$Bytes = 32) {
    $buffer = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buffer) } finally { $rng.Dispose() }
    return ($buffer | ForEach-Object { $_.ToString('x2') }) -join ''
}

function Test-PathWithin([string]$Candidate,[string]$Parent) {
    $candidatePath=[IO.Path]::GetFullPath($Candidate).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    $parentPath=[IO.Path]::GetFullPath($Parent).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    return $candidatePath.Equals($parentPath,[StringComparison]::OrdinalIgnoreCase) -or
        $candidatePath.StartsWith($parentPath+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
}

function Assert-HyperWatchDedicatedManagedRoot([string]$Path,[string]$Label) {
    $full=[IO.Path]::GetFullPath($Path).TrimEnd('\','/')
    $protectedRoots=@(
        [Environment]::GetFolderPath('CommonApplicationData'),
        [Environment]::GetFolderPath('ProgramFiles'),
        [Environment]::GetFolderPath('ProgramFilesX86'),
        [Environment]::GetFolderPath('UserProfile')
    )
    $profileRoot=[Environment]::GetFolderPath('UserProfile')
    if($profileRoot){$protectedRoots += (Split-Path -Parent $profileRoot)}
    foreach($candidate in @($protectedRoots | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique)){
        $known=[IO.Path]::GetFullPath([string]$candidate).TrimEnd('\','/')
        if($full.Equals($known,[StringComparison]::OrdinalIgnoreCase)){
            throw "$Label must be a dedicated HyperWatch subdirectory, not a shared Windows known-folder root."
        }
    }
}

function Assert-SafeManagedPath([string]$Path,[string]$Label) {
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    if($full.TrimEnd('\','/').Equals($root.TrimEnd('\','/'),[StringComparison]::OrdinalIgnoreCase)) {
        throw "$Label cannot be a drive root."
    }
    $windowsRoot=[IO.Path]::GetFullPath([Environment]::GetFolderPath('Windows'))
    if(Test-PathWithin $full $windowsRoot) { throw "$Label cannot be inside the Windows directory." }
}

function Assert-NoManagedReparsePoint([string]$Path,[string]$Label) {
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    $current=$full
    while($current -and -not $current.Equals($root,[StringComparison]::OrdinalIgnoreCase)) {
        if(Test-Path -LiteralPath $current) {
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "$Label cannot traverse an existing reparse point or junction: $current"
            }
        }
        $parent=Split-Path -Parent $current
        if(-not $parent -or $parent.Equals($current,[StringComparison]::OrdinalIgnoreCase)) { break }
        $current=$parent
    }
}

function Assert-NoManagedReparseDescendants([string]$Path,[string]$Label) {
    if(-not(Test-Path -LiteralPath $Path -PathType Container)){return}
    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([IO.Path]::GetFullPath($Path))
    while($pending.Count -gt 0){
        $current=$pending.Pop()
        foreach($item in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "$Label contains a reparse point or junction; refusing recursive rollback deletion: $($item.FullName)"
            }
            if($item.PSIsContainer){$pending.Push([string]$item.FullName)}
        }
    }
}

function Assert-HyperWatchSingleLinkRegularFile([string]$Path,[string]$Label) {
    Assert-SafeManagedPath $Path $Label
    Assert-NoManagedReparsePoint $Path $Label
    if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){throw "$Label is missing: $Path"}
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "$Label must not be a reparse point: $Path"}
    $links=@(& $FsutilExe hardlink list $Path 2>$null | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if($LASTEXITCODE -ne 0){throw "$Label hard-link identity could not be proven: $Path"}
    if($links.Count -ne 1){throw "$Label must be a single-link regular file: $Path"}
}

function Test-HyperWatchDirectoryEmpty([string]$Path) {
    if (-not (Test-Path $Path -PathType Container)) { return $true }
    return @(Get-ChildItem $Path -Force -ErrorAction Stop).Count -eq 0
}

function Remove-HyperWatchRollbackPath([string]$Description,$Claim){
    try{Restore-HyperWatchFreshClaim $Claim}
    catch{return "Clean-install rollback could not restore $Description. $($_.Exception.Message)"}
}

function Copy-HyperWatchFreshApplication($Claim,[string]$Source){
    $names=@('collector','docs','gateway-bundle','iis','public','runtime','scripts','src','config',
             'package.json','PACKAGE-MANIFEST.json','README.md','CHANGELOG.md','SECURITY.md','CONTRIBUTING.md','LICENSE','NOTICE.md')
    $pending=[Collections.Generic.Stack[string]]::new()
    foreach($name in $names){
        $path=Join-Path $Source $name
        if(Test-Path -LiteralPath $path -ErrorAction Stop){$pending.Push($path)}
    }
    $prefix=[IO.Path]::GetFullPath($Source).TrimEnd('\')+'\'
    while($pending.Count){
        $item=Get-Item -LiteralPath $pending.Pop() -Force -ErrorAction Stop
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
           -not $item.FullName.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){
            throw 'Unexpected object in the verified source package.'
        }
        $destination=Join-Path $Claim.path $item.FullName.Substring($prefix.Length)
        if($item.PSIsContainer){
            [HyperWatch.StateFileLinks]::CreateNewChild($destination)
            Add-HyperWatchFreshEntry $Claim $destination $true
            foreach($child in @(Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop)){$pending.Push($child.FullName)}
        }else{
            [IO.File]::Copy($item.FullName,$destination,$false)
            Add-HyperWatchFreshEntry $Claim $destination $false
        }
    }
}

function Set-HyperWatchExactManagedAcl {
    param(
        [string]$Path,
        [string]$ServiceSid,
        [ValidateSet('Application','Config','MutableDirectory')][string]$Kind
    )
    [void][System.Security.Principal.SecurityIdentifier]::new($ServiceSid)
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($Kind -eq 'Config' -and $item.PSIsContainer){throw 'Config ACL target must be a file.'}
    if($Kind -ne 'Config' -and -not $item.PSIsContainer){throw "$Kind ACL target must be a directory."}

    $systemSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-18'
    $adminsSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $serviceSecuritySid=[System.Security.Principal.SecurityIdentifier]$ServiceSid
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }
    $acl.SetOwner($adminsSid)

    $inheritance=$(if($Kind -eq 'Config'){
        [System.Security.AccessControl.InheritanceFlags]::None
    }else{
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    })
    foreach($entry in @(
        [pscustomobject]@{Sid=$systemSid;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$adminsSid;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl}
    )){
        $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,$inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    if($ServiceSid -notin @('S-1-5-18','S-1-5-32-544')){
        $serviceRights=$(if($Kind -eq 'Application'){
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
        }elseif($Kind -eq 'Config'){
            [System.Security.AccessControl.FileSystemRights]::Read
        }else{
            [System.Security.AccessControl.FileSystemRights]::Modify
        })
        $serviceRule=[System.Security.AccessControl.FileSystemAccessRule]::new(
            $serviceSecuritySid,$serviceRights,$inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($serviceRule)
    }
    if($Kind -eq 'MutableDirectory'){
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            [System.Security.Principal.SecurityIdentifier]'S-1-3-4',[System.Security.AccessControl.FileSystemRights]::ReadPermissions,
            $inheritance,[System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop

    $verify=Get-Acl -LiteralPath $Path -ErrorAction Stop
    if(-not $verify.AreAccessRulesProtected){throw "Managed ACL still inherits permissions: $Path"}
    try {
        $verifyOwner=([System.Security.Principal.NTAccount]::new([string]$verify.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        try { $verifyOwner=([System.Security.Principal.SecurityIdentifier]::new([string]$verify.Owner)).Value }
        catch { throw "Managed ACL owner SID could not be resolved: $Path" }
    }
    if($verifyOwner -ne 'S-1-5-32-544'){throw "Managed ACL owner is not local Administrators: $Path"}
    $allowed=@('S-1-5-18','S-1-5-32-544',$ServiceSid) | Select-Object -Unique
    if($Kind -eq 'MutableDirectory'){$allowed+= 'S-1-3-4'}
    $expectedInheritance=$inheritance
    $seen=@{}
    $mutableRights=[System.Security.AccessControl.FileSystemRights]::Write -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach($rule in @($verify.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        $sid=[string]$rule.IdentityReference.Value
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or $sid -notin $allowed){
            throw "Managed ACL contains an unexpected ACE for SID $sid on $Path"
        }
        if($seen.ContainsKey($sid)){throw "Managed ACL contains duplicate ACEs for SID $sid on $Path"}
        if($rule.InheritanceFlags -ne $expectedInheritance -or
           $rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None){
            throw "Managed ACL contains unexpected inheritance or propagation flags for SID $sid on $Path"
        }
        if($sid -eq 'S-1-3-4'){
            $ownerAllowed=[System.Security.AccessControl.FileSystemRights]::ReadPermissions -bor [System.Security.AccessControl.FileSystemRights]::Synchronize
            if(($rule.FileSystemRights -band $ownerAllowed) -ne $rule.FileSystemRights -or
               -not ($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ReadPermissions)){
                throw 'Mutable data grants implicit owners unexpected access.'
            }
        }elseif($sid -in @('S-1-5-18','S-1-5-32-544')){
            if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl){
                throw "Managed ACL does not grant FullControl to trusted SID $sid on $Path"
            }
        }else{
            $requiredServiceRights=$(if($Kind -eq 'Config'){
                [System.Security.AccessControl.FileSystemRights]::Read
            }elseif($Kind -eq 'Application'){
                [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
            }else{
                [System.Security.AccessControl.FileSystemRights]::Modify
            })
            if(($rule.FileSystemRights -band $requiredServiceRights) -ne $requiredServiceRights){
                throw "Managed ACL does not grant required $Kind rights to collection SID $sid on $Path"
            }
            if($Kind -ne 'MutableDirectory' -and ($rule.FileSystemRights -band $mutableRights) -ne 0){
                throw "Managed ACL grants mutable rights to collection SID $sid on $Path"
            }
            if($Kind -eq 'MutableDirectory' -and (
                ($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ChangePermissions) -ne 0 -or
                ($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::TakeOwnership) -ne 0
            )){
                throw "Managed ACL grants ownership or ACL-control rights to collection SID $sid on $Path"
            }
        }
        $seen[$sid]=$true
    }
    foreach($requiredSid in @('S-1-5-18','S-1-5-32-544')){
        if(-not $seen.ContainsKey($requiredSid)){throw "Managed ACL is missing trusted SID $requiredSid on $Path"}
    }
    if($ServiceSid -notin @('S-1-5-18','S-1-5-32-544') -and -not $seen.ContainsKey($ServiceSid)){
        throw "Managed ACL is missing collection SID $ServiceSid on $Path"
    }
}

function Protect-HyperWatchExistingRuntimeOwners([string]$Path,[string]$LegacyAccountSid){
    foreach($item in @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction Stop)){
        # The first check of this tree ran while Core could still write to it.
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "HyperWatch data contains a reparse point or junction; Repair changes no access outside it: $($item.FullName)"}
        $acl=Get-Acl -LiteralPath $item.FullName -ErrorAction Stop
        foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
            if($rule.IdentityReference.Value -eq 'S-1-3-4'){$acl.RemoveAccessRuleSpecific($rule)}
        }
        $inherit=if($item.PSIsContainer){[System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'}else{[System.Security.AccessControl.InheritanceFlags]::None}
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            [System.Security.Principal.SecurityIdentifier]'S-1-3-4',[System.Security.AccessControl.FileSystemRights]::ReadPermissions,
            $inherit,[System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow))
        if($LegacyAccountSid -and $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -eq $LegacyAccountSid){
            $acl.SetOwner([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544')
        }
        Set-Acl -LiteralPath $item.FullName -AclObject $acl -ErrorAction Stop
    }
}

function Assert-HyperWatchRepairDataTrust {
    param([string]$Path,[string]$Label,[string]$ServiceSid,[string]$RuntimeOwnerSid='')
    if(-not(Test-Path -LiteralPath $Path -PathType Container)){throw "$Label is missing."}
    [void][System.Security.Principal.SecurityIdentifier]::new($ServiceSid)
    if($RuntimeOwnerSid){[void][System.Security.Principal.SecurityIdentifier]::new($RuntimeOwnerSid)}
    $systemSid='S-1-5-18'
    $adminsSid='S-1-5-32-544'
    $allowed=@($systemSid,$adminsSid,$ServiceSid) | Select-Object -Unique
    $currentIdentity=[System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentPrincipal=[System.Security.Principal.WindowsPrincipal]::new($currentIdentity)
    $currentSid=[string]$currentIdentity.User.Value
    $currentIsAdmin=$currentPrincipal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    $dangerous=[System.Security.AccessControl.FileSystemRights]::Write -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership

    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $managedRoot=[IO.Path]::GetFullPath($Path)
    $pending.Push($managedRoot)
    while($pending.Count -gt 0){
        $current=$pending.Pop()
        $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
            throw "$Label contains a reparse point or junction; repair cannot establish data integrity: $current"
        }
        $acl=Get-Acl -LiteralPath $current -ErrorAction Stop
        try {
            $ownerSid=([System.Security.Principal.NTAccount]::new([string]$acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            try { $ownerSid=([System.Security.Principal.SecurityIdentifier]::new([string]$acl.Owner)).Value }
            catch { throw "$Label owner SID could not be resolved for '$current'." }
        }
        # Core's validated logon account owns files it creates; its service SID
        # grants write access. Accept that owner only below the installer-owned
        # root, without adding the shared account to the allowed writer ACEs.
        $runtimeOwnedDescendant=$RuntimeOwnerSid -and $ownerSid -eq $RuntimeOwnerSid -and
            -not $current.Equals($managedRoot,[StringComparison]::OrdinalIgnoreCase)
        if($ownerSid -notin $allowed -and -not($currentIsAdmin -and $ownerSid -eq $currentSid) -and -not $runtimeOwnedDescendant){
            throw "$Label has an untrusted owner SID $ownerSid at '$current'; repair cannot establish data integrity."
        }

        foreach($rule in @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))){
            if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){continue}
            $sid=[string]$rule.IdentityReference.Value
            if($sid -in $allowed){continue}
            if(($rule.FileSystemRights -band $dangerous) -ne 0){
                throw "$Label was mutable by unexpected SID $sid at '$current'; repair refuses potentially tampered data."
            }
        }
        if($item.PSIsContainer){
            foreach($child in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){
                $pending.Push([string]$child.FullName)
            }
        }
    }
}

function Protect-HyperWatchApplicationPath([string]$Path,[string]$ServiceSid) {
    Set-HyperWatchExactManagedAcl -Path $Path -ServiceSid $ServiceSid -Kind Application
}

function Grant-HyperWatchGatewayConfigurationImageRead {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$InstallPath)
    # This one executable is a self-contained, asInvoker, actor-checked program.
    # Its ordinary account does not carry Core/Collector service SIDs. Grant no
    # directory, sibling DLL, configuration, credential or mutable-data access.
    $root=[IO.Path]::GetFullPath($InstallPath)
    Assert-HyperWatchInstalledExecutionTrust $root
    $path=Join-Path $root 'runtime/service/HyperWatch.GatewayConfigurationHelper.exe'
    $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Gateway configuration image must be a regular file.'}
    Initialize-HyperWatchStateFileLinks
    $held=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{
        if([HyperWatch.StateFileLinks]::Count($held.SafeFileHandle) -ne 1){throw 'Gateway configuration image must have a single link.'}
        $beforeHash=[Convert]::ToBase64String($sha.ComputeHash($held));$held.Position=0
        $acl=Get-Acl -LiteralPath $path -ErrorAction Stop
        $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $users='S-1-5-32-545';$rx=[Security.AccessControl.FileSystemRights]::ReadAndExecute
        $allowed=$rx -bor [Security.AccessControl.FileSystemRights]::Synchronize
        $others=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.IdentityReference.Value -ne $users}|ForEach-Object {$_.IdentityReference.Value+'|'+$_.AccessControlType+'|'+[int]$_.FileSystemRights+'|'+$_.InheritanceFlags+'|'+$_.PropagationFlags+'|'+$_.IsInherited}|Sort-Object)
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow){throw 'Gateway configuration image contains an unsupported deny ACL.'}
            if($rule.IdentityReference.Value -eq $users -and ([int]$rule.FileSystemRights -band (-bnot [int]$allowed))){throw 'Gateway configuration image has excessive Users access.'}
        }
        $protected=$acl.AreAccessRulesProtected
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]$users,$rx,[Security.AccessControl.AccessControlType]::Allow))
        Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
        $actual=Get-Acl -LiteralPath $path -ErrorAction Stop
        if($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $owner -or $actual.AreAccessRulesProtected -ne $protected){throw 'Gateway configuration image security ownership changed.'}
        $otherActual=@($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.IdentityReference.Value -ne $users}|ForEach-Object {$_.IdentityReference.Value+'|'+$_.AccessControlType+'|'+[int]$_.FileSystemRights+'|'+$_.InheritanceFlags+'|'+$_.PropagationFlags+'|'+$_.IsInherited}|Sort-Object)
        if(($others -join "`n") -cne ($otherActual -join "`n")){throw 'Gateway configuration image changed an unrelated ACL.'}
        $seen=$false
        foreach($rule in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.IdentityReference.Value -ne $users){continue}
            if($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or $rule.InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]::None -or $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None -or ([int]$rule.FileSystemRights -band (-bnot [int]$allowed))){throw 'Gateway configuration image read access differs.'}
            if(($rule.FileSystemRights -band $rx) -eq $rx){$seen=$true}
        }
        if(-not $seen){throw 'Gateway configuration image read access was not granted.'}
        if([HyperWatch.StateFileLinks]::Count($held.SafeFileHandle) -ne 1 -or [Convert]::ToBase64String($sha.ComputeHash($held)) -cne $beforeHash){throw 'Gateway configuration image content or links changed.'}
        Assert-HyperWatchInstalledExecutionTrust $root
    }finally{$sha.Dispose();$held.Dispose()}
}

function Set-HyperWatchApplicationServiceAcl {
    param([string]$Path,[string[]]$ExecutionSids=@())
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(-not $item.PSIsContainer){throw 'Application ACL target must be a directory.'}
    $systemSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-18'
    $adminsSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $normalized=New-Object System.Collections.Generic.List[string]
    foreach($raw in @($ExecutionSids)){
        if([string]::IsNullOrWhiteSpace([string]$raw)){continue}
        $sid=[string]([System.Security.Principal.SecurityIdentifier]::new(([string]$raw).Trim())).Value
        if($sid -notin @('S-1-5-18','S-1-5-32-544') -and -not $normalized.Contains($sid)){[void]$normalized.Add($sid)}
    }

    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }
    $acl.SetOwner($adminsSid)
    $inherit=[System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($entry in @(
        [pscustomobject]@{Sid=$systemSid;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$adminsSid;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl}
    )){
        [void]$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,$inherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        ))
    }
    foreach($sidText in @($normalized)){
        $sid=[System.Security.Principal.SecurityIdentifier]$sidText
        [void]$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid,[System.Security.AccessControl.FileSystemRights]::ReadAndExecute,$inherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        ))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop

    $verify=Get-Acl -LiteralPath $Path -ErrorAction Stop
    if(-not $verify.AreAccessRulesProtected){throw 'HyperWatch application ACL still inherits permissions.'}
    $allowed=@('S-1-5-18','S-1-5-32-544')+@($normalized)
    $seen=@{}
    foreach($rule in @($verify.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        $sid=[string]$rule.IdentityReference.Value
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or $sid -notin $allowed){
            throw "HyperWatch application ACL contains an unexpected ACE for SID $sid."
        }
        if($seen.ContainsKey($sid)){throw "HyperWatch application ACL contains duplicate ACEs for SID $sid."}
        if($sid -in @('S-1-5-18','S-1-5-32-544')){
            if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl){
                throw "HyperWatch application ACL does not grant FullControl to trusted SID $sid."
            }
        }else{
            if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ReadAndExecute) -ne [System.Security.AccessControl.FileSystemRights]::ReadAndExecute){
                throw "HyperWatch application ACL does not grant ReadAndExecute to service SID $sid."
            }
            $danger=[System.Security.AccessControl.FileSystemRights]::Write -bor
                [System.Security.AccessControl.FileSystemRights]::Delete -bor
                [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
                [System.Security.AccessControl.FileSystemRights]::TakeOwnership
            if(($rule.FileSystemRights -band $danger) -ne 0){throw "HyperWatch application ACL grants mutable rights to service SID $sid."}
        }
        $seen[$sid]=$true
    }
    foreach($required in $allowed){if(-not $seen.ContainsKey([string]$required)){throw "HyperWatch application ACL is missing required SID $required."}}
}

function Assert-HyperWatchSourceExecutionTrust {
    param([string]$Path,[string]$Label)

    $currentIdentity=[System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentPrincipal=[System.Security.Principal.WindowsPrincipal]::new($currentIdentity)
    if(-not $currentPrincipal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)){
        throw "$Label validation requires an elevated administrator token."
    }

    $systemSid='S-1-5-18'
    $adminsSid='S-1-5-32-544'
    $trustedInstallerSid='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $currentSid=[string]$currentIdentity.User.Value
    $trusted=@($systemSid,$adminsSid,$trustedInstallerSid,$currentSid) | Select-Object -Unique
    $objectDangerous=[System.Security.AccessControl.FileSystemRights]::Write -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    $ancestorDangerous=[System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership

    function Assert-TrustedObjectAcl([string]$ObjectPath,[bool]$AncestorOnly){
        $acl=Get-Acl -LiteralPath $ObjectPath -ErrorAction Stop
        try {
            $ownerSid=([System.Security.Principal.NTAccount]::new([string]$acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            try { $ownerSid=([System.Security.Principal.SecurityIdentifier]::new([string]$acl.Owner)).Value }
            catch { throw "$Label owner SID could not be resolved for '$ObjectPath'." }
        }
        if($ownerSid -notin $trusted){
            throw "$Label owner is outside the trusted administrator boundary at '$ObjectPath': $ownerSid"
        }

        $dangerous=$(if($AncestorOnly){$ancestorDangerous}else{$objectDangerous})
        foreach($rule in @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))){
            if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){ continue }
            if(($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0){ continue }
            $sid=[string]$rule.IdentityReference.Value
            if($sid -in $trusted){ continue }
            if(($rule.FileSystemRights -band $dangerous) -ne 0){
                throw "$Label is mutable by untrusted SID $sid at '$ObjectPath'."
            }
        }
    }

    $full=[IO.Path]::GetFullPath($Path)
    $item=Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
        throw "$Label must not be a reparse point or junction: $full"
    }

    # Every package object must itself be immutable to untrusted identities.
    Assert-TrustedObjectAcl -ObjectPath $full -AncestorOnly:$false
    if($item.PSIsContainer){
        $pending=New-Object 'System.Collections.Generic.Stack[string]'
        $pending.Push($full)
        while($pending.Count -gt 0){
            $current=$pending.Pop()
            foreach($child in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){
                if(($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                    throw "$Label contains a reparse point or junction: $($child.FullName)"
                }
                Assert-TrustedObjectAcl -ObjectPath ([string]$child.FullName) -AncestorOnly:$false
                if($child.PSIsContainer){$pending.Push([string]$child.FullName)}
            }
        }
    }

    # Ancestors can legitimately grant ordinary create/write rights that do not
    # mutate this existing package tree. Reject only rights that can delete the
    # path or rewrite its security boundary.
    $root=[IO.Path]::GetPathRoot($full)
    $ancestor=Split-Path -Parent $full
    while($ancestor){
        Assert-TrustedObjectAcl -ObjectPath $ancestor -AncestorOnly:$true
        if($ancestor.Equals($root,[StringComparison]::OrdinalIgnoreCase)){break}
        $parent=Split-Path -Parent $ancestor
        if(-not $parent -or $parent.Equals($ancestor,[StringComparison]::OrdinalIgnoreCase)){break}
        $ancestor=$parent
    }
}

function Assert-HyperWatchExecutionAcl {
    param(
        [string]$Path,
        [string]$ServiceSid,
        [ValidateSet('Application','Config')][string]$Kind,
        [string]$Label
    )
    [void][System.Security.Principal.SecurityIdentifier]::new($ServiceSid)
    $systemSid='S-1-5-18'
    $adminsSid='S-1-5-32-544'
    $allowed=@($systemSid,$adminsSid,$ServiceSid) | Select-Object -Unique
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    try {
        $ownerSid=([System.Security.Principal.NTAccount]::new([string]$acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        try { $ownerSid=([System.Security.Principal.SecurityIdentifier]::new([string]$acl.Owner)).Value }
        catch { throw "$Label owner SID could not be resolved." }
    }
    $currentIdentity=[System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentPrincipal=[System.Security.Principal.WindowsPrincipal]::new($currentIdentity)
    $currentSid=[string]$currentIdentity.User.Value
    $currentIsAdmin=$currentPrincipal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if($ownerSid -notin @($systemSid,$adminsSid) -and -not($currentIsAdmin -and $ownerSid -eq $currentSid)){
        throw "$Label owner is outside the trusted administrator boundary: $ownerSid"
    }

    $dangerous=[System.Security.AccessControl.FileSystemRights]::Write -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    $requiredService=$(if($Kind -eq 'Application'){
        [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
    }else{
        [System.Security.AccessControl.FileSystemRights]::Read
    })
    $seen=@{}
    foreach($rule in @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))){
        $sid=[string]$rule.IdentityReference.Value
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){
            throw "$Label contains an unexpected deny ACE for SID $sid."
        }
        if($sid -notin $allowed){
            throw "$Label grants access to an unexpected SID $sid."
        }
        if($sid -in @($systemSid,$adminsSid)){
            if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl){
                throw "$Label does not grant full control to trusted SID $sid."
            }
        } else {
            if(($rule.FileSystemRights -band $dangerous) -ne 0){
                throw "$Label grants mutable access to collection SID $sid."
            }
            if(($rule.FileSystemRights -band $requiredService) -ne $requiredService){
                throw "$Label does not grant required read/execute access to collection SID $sid."
            }
        }
        $seen[$sid]=$true
    }
    foreach($requiredSid in @($systemSid,$adminsSid)){
        if(-not $seen.ContainsKey($requiredSid)){throw "$Label is missing trusted SID $requiredSid."}
    }
    if($ServiceSid -notin @($systemSid,$adminsSid) -and -not $seen.ContainsKey($ServiceSid)){
        throw "$Label is missing collection SID $ServiceSid."
    }
}


if (-not $SourcePath) { $SourcePath = Split-Path -Parent $PSScriptRoot }
$SourcePath=(Resolve-Path $SourcePath).Path
Assert-NoManagedReparsePoint $SourcePath 'SourcePath'
Assert-NoManagedReparseDescendants $SourcePath 'HyperWatch package source'
Assert-HyperWatchSourceExecutionTrust -Path $SourcePath -Label 'HyperWatch package source'
$SourcePackagePath=Join-Path $SourcePath 'package.json'
if (-not (Test-Path $SourcePackagePath -PathType Leaf)) { throw 'HyperWatch package.json was not found in SourcePath.' }
$sourcePackage=Get-Content $SourcePackagePath -Raw | ConvertFrom-Json

$PackageManifestPath=Join-Path $SourcePath 'PACKAGE-MANIFEST.json'
$PackageValidator=Join-Path $SourcePath 'scripts\Test-HyperWatchPackage.ps1'
if (-not (Test-Path $PackageManifestPath -PathType Leaf) -or -not (Test-Path $PackageValidator -PathType Leaf)) {
    throw 'HyperWatch installation requires a validated packaged source containing PACKAGE-MANIFEST.json and Test-HyperWatchPackage.ps1.'
}
Assert-HyperWatchSingleLinkRegularFile $PackageValidator 'HyperWatch package validator'
Assert-HyperWatchSourceExecutionTrust -Path $PackageValidator -Label 'HyperWatch package validator'
& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PackageValidator -PackagePath $SourcePath -ExpectedVersion ([string]$sourcePackage.version)
if ($LASTEXITCODE -ne 0) { throw 'HyperWatch package integrity validation failed before installation.' }

$HyperWatchConfigModule=Join-Path $SourcePath 'scripts\HyperWatch.Config.psm1'
Assert-HyperWatchSingleLinkRegularFile $HyperWatchConfigModule 'HyperWatch literal config loader'
Assert-HyperWatchSourceExecutionTrust -Path $HyperWatchConfigModule -Label 'HyperWatch literal config loader'
Import-Module $HyperWatchConfigModule -Force -ErrorAction Stop

$node=Join-Path $SourcePath 'runtime\node\node.exe'
if(-not (Test-Path $node -PathType Leaf)){throw 'Validated HyperWatch package is missing its private Node runtime.'}
$nodeVersionText=(& $node --version).Trim().TrimStart('v')
try { $nodeVersion=[version]$nodeVersionText } catch { throw "Unable to parse Node.js version: $nodeVersionText" }
$nodeSupported = ($nodeVersion.Major -eq 22 -and $nodeVersion -ge [version]'22.23.5' -and $nodeVersion -lt [version]'23.0.0') -or
    ($nodeVersion.Major -eq 24 -and $nodeVersion -ge [version]'24.24.0' -and $nodeVersion -lt [version]'25.0.0')
if (-not $nodeSupported) { throw "HyperWatch requires Node.js 22.23.5+ within 22.x or 24.24.0+ within 24.x. Found $nodeVersionText." }

if ($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -ne 'true') {
    throw 'TestLocalSystem is a CI-only surrogate and requires HYPERWATCH_INSTALL_TEST_MODE=true.'
}
if($TestNativeService -and (-not $TestLocalSystem -or $env:HYPERWATCH_INSTALL_TEST_MODE -ne 'true' -or $env:NODE_ENV -ne 'test')){
    throw 'TestNativeService requires the isolated TestLocalSystem CI harness.'
}
if($TestNativeService -and $AuthorizationMode -ne 'bridge-role'){
    throw 'Native service qualification requires production bridge-role authorization.'
}
if($AuthorizationMode -eq 'ad' -and (-not $TestLocalSystem -or $env:NODE_ENV -ne 'test')){
    throw 'Legacy AD authorization is available only to the isolated TestLocalSystem harness. Production HyperWatch 1.3 requires bridge-role authorization.'
}
if($AuthorizationMode -eq 'ad'){
    if (-not $AdminGroup -or $AdminGroup.Length -gt 256 -or $AdminGroup -match '[\r\n\0]') {
        throw 'A valid AdminGroup is required for legacy AD authorization.'
    }
}else{
    $sidValues=@([string]$AdminGroupSid,[string]$OperatorGroupSid,[string]$ReaderGroupSid)
    if(@($sidValues | Where-Object {-not [string]::IsNullOrWhiteSpace($_)}).Count -ne 3){
        throw 'Bridge-role authorization requires Admin, Operator, and Reader local group SIDs.'
    }
    $normalizedRoleSids=@()
    foreach($value in $sidValues){
        try{$normalizedRoleSids += [string]([System.Security.Principal.SecurityIdentifier]::new($value.Trim())).Value}
        catch{throw "Bridge-role authorization SID is invalid: $value"}
    }
    if(@($normalizedRoleSids | Select-Object -Unique).Count -ne 3){throw 'Bridge-role authorization SIDs must be distinct.'}
    $AdminGroupSid=$normalizedRoleSids[0]
    $OperatorGroupSid=$normalizedRoleSids[1]
    $ReaderGroupSid=$normalizedRoleSids[2]
}
if ($IisSitePath -and ([string]::IsNullOrWhiteSpace($IisAppPoolIdentity) -or $IisAppPoolIdentity.Length -gt 256 -or $IisAppPoolIdentity -match '[\r\n\0]')) {
    throw 'IisAppPoolIdentity is required when IisSitePath is supplied so the populated proxy-secret config can be ACL-hardened.'
}
foreach ($entry in @(@('OperatorGroup',$OperatorGroup),@('ReaderGroup',$ReaderGroup))) {
    if ($entry[1].Length -gt 256 -or $entry[1] -match '[\r\n\0]') { throw "$($entry[0]) is invalid." }
}

$serviceRuntimeNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
$presentServiceRuntime=@($serviceRuntimeNames | Where-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue})
if($Repair -and (-not $TestLocalSystem -or $TestNativeService) -and $presentServiceRuntime.Count -ne $serviceRuntimeNames.Count){
    throw 'Production Repair requires the complete HyperWatch Core, Collector, and Host Helper service runtime; prerelease scheduled-task repair is not supported.'
}
if((-not $TestLocalSystem -or $TestNativeService) -and $presentServiceRuntime.Count -gt 0 -and $presentServiceRuntime.Count -ne $serviceRuntimeNames.Count){
    throw 'HyperWatch found a partially registered Windows service runtime; refusing mixed ownership.'
}
$UseServiceRuntime=(-not $TestLocalSystem -or $TestNativeService)
$ServiceSid='S-1-5-18'
if(-not $UseServiceRuntime){
    if ([string]::IsNullOrWhiteSpace($ServiceUser) -or $ServiceUser.Length -gt 256 -or $ServiceUser -match '[\r\n\0]') {
        throw 'Legacy HyperWatch runtime identity is invalid.'
    }
    try {
        $ServiceSid=if($ServiceUser -in @('SYSTEM','NT AUTHORITY\SYSTEM')){
            'S-1-5-18'
        } else {
            ([System.Security.Principal.NTAccount]::new($ServiceUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        }
    } catch {
        throw "Legacy HyperWatch runtime identity could not be resolved to a SID: $($_.Exception.Message)"
    }
}
$ServiceAclPrincipal='*'+$ServiceSid
$ConfigAclGrant=('{0}:(R)' -f $ServiceAclPrincipal)
$MutableDirectoryAclGrant=('{0}:(OI)(CI)(M)' -f $ServiceAclPrincipal)

$InstallPath=[IO.Path]::GetFullPath($InstallPath)
$existingPackage=Join-Path $InstallPath 'package.json'
$existingConfig=Join-Path $InstallPath 'config\hyperwatch.env.ps1'
$repairRollback=$null
$publicationConfigOriginalBytes=$null
$repairBackupComplete=$false
$repairMutationStarted=$false
$repairRunningBefore=@{}
$offlineLease=$null
$originalRuntimeState=$null
Import-Module (Join-Path $SourcePath 'scripts\HyperWatch.Offline.psm1') -Force -ErrorAction Stop
$iisMutationStarted=$false
$iisPublishingStatePath=$null
$servicesRegisteredThisRun=$false
$coreServiceSid=''
$coreRuntimeOwnerSid=''
$collectorServiceSid=''
$collectorVaultCreatedThisRun=$false
$CollectorVaultPath=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-CollectorVault'

if ($Repair) {
    Assert-HyperWatchInstalledExecutionTrust -Path $InstallPath
    if (-not (Test-Path $existingPackage -PathType Leaf)) { throw 'Repair requires an existing HyperWatch installation.' }
    if (-not (Test-Path $existingConfig -PathType Leaf)) { throw 'Repair requires the existing HyperWatch host configuration.' }

    $installedPackage=Get-Content $existingPackage -Raw | ConvertFrom-Json
    if ($installedPackage.version -ne $sourcePackage.version) {
        throw "Repair requires the same application version. Installed=$($installedPackage.version), package=$($sourcePackage.version). Use a future supported HyperWatch upgrade package for version changes; Pre-1.3.0 upgrades are not supported; cross-version upgrades into 1.3.9 are not yet qualified."
    }

    if($UseServiceRuntime){
        $serviceStatusRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchServices.ps1') -Mode Status -InstallPath $InstallPath -StartupType Automatic
        if($LASTEXITCODE -ne 0){throw 'Repair could not prove ownership of the installed HyperWatch Windows services.'}
        try{$serviceStatus=$serviceStatusRaw | Select-Object -Last 1 | ConvertFrom-Json -ErrorAction Stop}
        catch{throw "Repair service ownership state is unreadable: $($_.Exception.Message)"}
        if(-not $serviceStatus.ok -or @($serviceStatus.services).Count -ne 3){throw 'Repair service ownership state is incomplete.'}
        $coreStatus=@($serviceStatus.services | Where-Object {$_.Name -eq 'HyperWatchCore'})[0]
        $collectorStatus=@($serviceStatus.services | Where-Object {$_.Name -eq 'HyperWatchCollector'})[0]
        if(-not $coreStatus -or -not $collectorStatus){throw 'Repair could not resolve Core and Collector service identities.'}
        $coreServiceSid=[string]$coreStatus.ServiceSid
        $coreRuntimeOwnerSid=([System.Security.Principal.NTAccount]::new([string]$coreStatus.Account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        $collectorServiceSid=[string]$collectorStatus.ServiceSid
        [void][System.Security.Principal.SecurityIdentifier]::new($coreServiceSid)
        [void][System.Security.Principal.SecurityIdentifier]::new($collectorServiceSid)
        $ServiceSid=$coreServiceSid
    }else{
        $existingServiceTask=Get-ScheduledTask -TaskName 'HyperWatch' -TaskPath $TaskPath -ErrorAction Stop
        $null=Get-ScheduledTask -TaskName 'HyperWatch Identity Helper' -TaskPath $TaskPath -ErrorAction Stop
        $existingServiceUser=[string]$existingServiceTask.Principal.UserId
        try {
            $existingServiceSid=([System.Security.Principal.NTAccount]::new($existingServiceUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            throw "Repair cannot resolve the installed collection identity SID: $($_.Exception.Message)"
        }
        if ($existingServiceSid -ne $ServiceSid) {
            throw 'Repair cannot change the collection identity. Use the supported collection-identity workflow instead.'
        }
        if (-not $TestLocalSystem) {
            $existingIdentityType=if ($existingServiceUser.EndsWith('$')) { 'gmsa' } else { 'service-account' }
            if ($IdentityType -ne $existingIdentityType) { throw 'Repair identity type does not match the installed collection identity.' }
        }
    }

    Assert-HyperWatchExecutionAcl -Path $existingConfig -ServiceSid $ServiceSid -Kind Config -Label 'Existing HyperWatch config'
    Import-HyperWatchLiteralEnvConfig -Path $existingConfig | Out-Null
    $repairCapabilities=@(([string]$env:HYPERWATCH_MONITORING_CAPABILITIES -split ',') | ForEach-Object {$_.Trim().ToLowerInvariant()} | Where-Object {$_} | Sort-Object -Unique)
    if(-not $repairCapabilities.Count){$repairCapabilities=@('cluster')}
    if($repairCapabilities.Count -eq 1 -and $repairCapabilities[0] -eq 'cluster'){
        $MonitoringProfile='Cluster'
    }elseif($repairCapabilities.Count -eq 1 -and $repairCapabilities[0] -eq 'standalone'){
        $MonitoringProfile='Standalone'
    }elseif($repairCapabilities.Count -eq 2 -and $repairCapabilities -contains 'cluster' -and $repairCapabilities -contains 'standalone'){
        $MonitoringProfile='Both'
    }else{
        throw ('Repair found unsupported installed monitoring capabilities: '+($repairCapabilities -join ', '))
    }
    $configuredData=if ($env:HYPERWATCH_DATA_DIR) { [IO.Path]::GetFullPath([string]$env:HYPERWATCH_DATA_DIR) } else { Join-Path $InstallPath 'data' }
    $configuredLog=if ($env:HYPERWATCH_LOG_DIR) { [IO.Path]::GetFullPath([string]$env:HYPERWATCH_LOG_DIR) } else { Join-Path $configuredData 'logs' }
    if ($DataPath -and [IO.Path]::GetFullPath($DataPath) -ne $configuredData) { throw 'Repair cannot change the data path.' }
    if ($LogPath -and [IO.Path]::GetFullPath($LogPath) -ne $configuredLog) { throw 'Repair cannot change the log path.' }
    $DataPath=$configuredData
    $LogPath=$configuredLog
}
else {
    if (-not $DataPath) { $DataPath='C:\ProgramData\HyperWatch' }
    $DataPath=[IO.Path]::GetFullPath($DataPath)
    if (-not $LogPath) { $LogPath=Join-Path $DataPath 'logs' }
    $LogPath=[IO.Path]::GetFullPath($LogPath)
}

if (-not $TestLocalSystem -and -not $UseServiceRuntime) {
    $requiredCommands=@('Get-VM','Get-VHD','Get-VMMemory','Get-CimInstance','Get-Counter')
    if($MonitoringProfile -in @('Cluster','Both')){
        $requiredCommands += @('Get-Cluster','Get-ClusterNode','Get-ClusterSharedVolume','Get-ClusterQuorum','Get-CauClusterRole','Get-CauReport')
    }
    $missingCommands=@($requiredCommands | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
    if ($missingCommands.Count -gt 0) {
        $prerequisiteGuidance=if($MonitoringProfile -eq 'Standalone'){
            'Install the Hyper-V PowerShell management components before installation.'
        }else{
            'Install the Failover Clustering, Hyper-V, and Cluster-Aware Updating PowerShell management components before installation.'
        }
        throw ('HyperWatch production prerequisites are missing: ' + ($missingCommands -join ', ') + '. ' + $prerequisiteGuidance)
    }
}
Assert-HyperWatchDedicatedManagedRoot $InstallPath 'InstallPath'
Assert-SafeManagedPath $InstallPath 'InstallPath'
Assert-NoManagedReparsePoint $InstallPath 'InstallPath'
Assert-HyperWatchDedicatedManagedRoot $DataPath 'DataPath'
Assert-SafeManagedPath $DataPath 'DataPath'
Assert-NoManagedReparsePoint $DataPath 'DataPath'
if((Test-PathWithin $InstallPath $DataPath) -or (Test-PathWithin $DataPath $InstallPath)) {
    throw 'InstallPath and DataPath must be separate, non-overlapping directories.'
}
Assert-HyperWatchDedicatedManagedRoot $LogPath 'LogPath'
$logOutsideData=-not (Test-PathWithin $LogPath $DataPath)
if($logOutsideData) {
    Assert-SafeManagedPath $LogPath 'LogPath'
    Assert-NoManagedReparsePoint $LogPath 'LogPath'
    if((Test-PathWithin $LogPath $InstallPath) -or (Test-PathWithin $InstallPath $LogPath)) {
        throw 'External LogPath must not overlap InstallPath.'
    }
}
if($Repair){
    Assert-HyperWatchRepairDataTrust -Path $DataPath -Label 'HyperWatch DataPath' -ServiceSid $ServiceSid -RuntimeOwnerSid $coreRuntimeOwnerSid
    if($logOutsideData){
        Assert-HyperWatchRepairDataTrust -Path $LogPath -Label 'HyperWatch LogPath' -ServiceSid $ServiceSid -RuntimeOwnerSid $coreRuntimeOwnerSid
    }
}
if(-not $Repair) {
    if((Test-PathWithin $InstallPath $SourcePath) -or (Test-PathWithin $SourcePath $InstallPath)) {
        throw 'Clean installation requires InstallPath and SourcePath to be separate, non-overlapping directories.'
    }
    if((Test-PathWithin $DataPath $SourcePath) -or (Test-PathWithin $SourcePath $DataPath)) {
        throw 'Clean installation requires DataPath and SourcePath to be separate, non-overlapping directories.'
    }
    if($logOutsideData -and ((Test-PathWithin $LogPath $SourcePath) -or (Test-PathWithin $SourcePath $LogPath))) {
        throw 'Clean installation requires external LogPath and SourcePath to be separate, non-overlapping directories.'
    }
}

$installExisted=Test-Path $InstallPath -PathType Container
$dataExisted=Test-Path $DataPath -PathType Container
$logExisted=Test-Path $LogPath -PathType Container
$installAclBefore=if ($installExisted) { Get-Acl -LiteralPath $InstallPath } else { $null }
$dataAclBefore=if ($dataExisted) { Get-Acl -LiteralPath $DataPath } else { $null }
$logAclBefore=if ($logExisted) { Get-Acl -LiteralPath $LogPath } else { $null }
$configAclBefore=if ($Repair) { Get-Acl -LiteralPath $existingConfig } else { $null }

$installClaim=$null;$dataClaim=$null;$logClaim=$null
$freshTransaction=Get-Variable -Name HyperWatchFreshInstallTransaction -Scope Global -ValueOnly -ErrorAction SilentlyContinue
if($null -ne $freshTransaction -and ($Repair -or $HyperWatchLifecycleLease.GetType().FullName -cne 'HyperWatch.Lifecycle.NativeLease+Borrow')){
    throw 'Fresh destination custody requires a delegated clean Install.'
}
$freshCreated=if($null -ne $freshTransaction){$freshTransaction.created}else{@{}}
if (-not $Repair) {
    if($UseServiceRuntime){
        foreach($serviceName in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
            if((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -or
               (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName")){
                throw "Managed service already exists: $serviceName. Use the supported repair/upgrade workflow rather than overwriting it."
            }
        }
    }
    if ($InstallPath.Equals($SourcePath,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Clean installation requires InstallPath to be separate from the extracted package source.'
    }
    foreach ($taskName in @('HyperWatch','HyperWatch Identity Helper')) {
        if (Get-ScheduledTask -TaskName $taskName -TaskPath $TaskPath -ErrorAction SilentlyContinue) {
            throw "Managed runtime task already exists: $taskName. Use the supported repair/upgrade workflow rather than overwriting an unrelated installation."
        }
    }
    if ($installExisted -and -not (Test-HyperWatchDirectoryEmpty $InstallPath)) {
        throw 'Clean installation requires an absent or empty InstallPath.'
    }
    if ($dataExisted -and -not (Test-HyperWatchDirectoryEmpty $DataPath)) {
        throw 'Clean installation requires an absent or empty DataPath. Use restore or repair for existing HyperWatch data.'
    }
    $logOutsideData=-not $LogPath.Equals($DataPath,[StringComparison]::OrdinalIgnoreCase) -and
        -not $LogPath.StartsWith($DataPath + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
    if ($logOutsideData -and $logExisted -and -not (Test-HyperWatchDirectoryEmpty $LogPath)) {
        throw 'Clean installation requires an absent or empty external LogPath.'
    }
    $installOriginal=Get-HyperWatchFreshRootCustody $InstallPath -Application
    $dataOriginal=Get-HyperWatchFreshRootCustody $DataPath
    $logOriginal=if($logOutsideData){Get-HyperWatchFreshRootCustody $LogPath}
    $rootPaths=@($InstallPath,$DataPath)
    if($logOutsideData){$rootPaths+=$LogPath}
    $initiallyAbsent=@(Get-HyperWatchInitiallyAbsentDirectories $rootPaths)
    if($null -ne $freshTransaction){
        foreach($record in @(@('application',$installOriginal),@('data',$dataOriginal))){
            $before=$freshTransaction.original[$record[0]];$now=$record[1]
            if(($null -eq $before) -ne ($null -eq $now) -or
               ($before -and ($before.identity -cne $now.identity -or $before.security -cne $now.security))){
                throw 'Fresh destination changed after Setup admitted it.'
            }
        }
    }

}

if ($IisSitePath) {
    $IisSitePath=[IO.Path]::GetFullPath($IisSitePath)
    if (-not (Test-Path $IisSitePath -PathType Container)) { throw "IIS site path not found: $IisSitePath" }
}

try {
    if ((Test-Path $existingPackage -PathType Leaf) -and -not $Repair -and
        -not $InstallPath.Equals($SourcePath,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'HyperWatch is already present at InstallPath. Use -Repair for the same version; Pre-1.3.0 upgrades are not supported; cross-version upgrades into 1.3.9 are not yet qualified.'
    }

    if ($Repair) {
        $offlineLease=Enter-HyperWatchOffline -InstallPath $InstallPath -DataPath $DataPath
        $originalRuntimeState=$offlineLease.States
        foreach ($before in $originalRuntimeState) { $repairRunningBefore[$before.Name]=$before.Running }
        $repairRollbackRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Repair'
        foreach($managed in @($InstallPath,$DataPath,$LogPath)){
            if((Test-PathWithin $managed $repairRollbackRoot) -or (Test-PathWithin $repairRollbackRoot $managed)){
                throw 'Repair recovery storage must be isolated from application, data and log paths.'
            }
        }
        Initialize-HyperWatchStateDirectory $repairRollbackRoot
        $repairRollback=Join-Path $repairRollbackRoot ("repair-package-" + [guid]::NewGuid().ToString('N'))
        Initialize-HyperWatchStateDirectory $repairRollback

        foreach ($dir in @('collector','config','docs','gateway-bundle','iis','public','runtime','scripts','src')) {
            $source=Join-Path $InstallPath $dir
            if (Test-Path $source -PathType Container) { Copy-Item $source -Destination $repairRollback -Recurse -Force }
            # Ignored outside the gated Windows test path, so a stray variable cannot fail a real install.
            if ($env:HYPERWATCH_TEST_FAIL_REPAIR_DURING_SNAPSHOT -eq 'true' -and $TestLocalSystem -and $env:NODE_ENV -ceq 'test') {
                throw 'Injected repair snapshot failure before any installation replacement.'
            }
        }
        foreach ($file in @('package.json','PACKAGE-MANIFEST.json','README.md','CHANGELOG.md','SECURITY.md','CONTRIBUTING.md','LICENSE','NOTICE.md')) {
            $source=Join-Path $InstallPath $file
            if (Test-Path $source -PathType Leaf) { Copy-Item $source (Join-Path $repairRollback $file) -Force }
        }

        Assert-HyperWatchOffline -Lease $offlineLease
        Protect-HyperWatchRepairSnapshot $repairRollback @($ServiceSid,$coreServiceSid,$collectorServiceSid | Where-Object {$_} | Select-Object -Unique)
        Assert-HyperWatchStateTree $repairRollback
        $repairBackupComplete=$true
        $repairMutationStarted=$true
    }

    if(-not $Repair){
        # Empty destinations can still have attacker-held security handles.
        # Prove provenance before adoption, and apply security at creation.
        $installClaim=Initialize-HyperWatchFreshRoot $InstallPath $installOriginal -Created $freshCreated -Application
        if($null -ne $freshTransaction){$freshTransaction.application=$installClaim}
        $dataClaim=Initialize-HyperWatchFreshRoot $DataPath $dataOriginal -Created $freshCreated
        if($null -ne $freshTransaction){$freshTransaction.data=$dataClaim}
        if($logOutsideData){
            $logClaim=Initialize-HyperWatchFreshRoot $LogPath $logOriginal -Created $freshCreated
        }elseif($LogPath -ine $DataPath){
            $relative=$LogPath.Substring($dataClaim.path.TrimEnd('\').Length+1)
            $parent=$dataClaim.path
            foreach($segment in $relative.Split('\')){
                $parent=Join-Path $parent $segment
                [HyperWatch.StateFileLinks]::CreateNewChild($parent)
                Add-HyperWatchFreshEntry $dataClaim $parent $true
            }
        }
    }

    # Before SCM service SIDs exist, stage the package under SYSTEM/local-Admins
    # only. No package-owned runtime is started until final service-SID ACLs exist.
    if($UseServiceRuntime){
        if($Repair){
            Set-HyperWatchApplicationServiceAcl -Path $InstallPath -ExecutionSids @($coreServiceSid,$collectorServiceSid)
        }else{
            Set-HyperWatchApplicationServiceAcl -Path $InstallPath -ExecutionSids @()
        }
    }else{
        Protect-HyperWatchApplicationPath -Path $InstallPath -ServiceSid $ServiceSid
        Assert-HyperWatchExecutionAcl -Path $InstallPath -ServiceSid $ServiceSid -Kind Application -Label 'HyperWatch application directory'
    }

    if(-not $Repair){
        Copy-HyperWatchFreshApplication $installClaim $SourcePath
    }elseif (-not $InstallPath.Equals($SourcePath,[StringComparison]::OrdinalIgnoreCase)) {
        foreach ($dir in @('collector','docs','gateway-bundle','iis','public','runtime','scripts','src')) {
            $source=Join-Path $SourcePath $dir
            $destination=Join-Path $InstallPath $dir
            if (Test-Path $destination) { Remove-Item $destination -Recurse -Force }
            if (Test-Path $source -PathType Container) { Copy-Item $source -Destination $InstallPath -Recurse -Force }
        }

        $sourceConfig=Join-Path $SourcePath 'config'
        $destinationConfig=Join-Path $InstallPath 'config'
        New-Item -ItemType Directory -Path $destinationConfig -Force | Out-Null
        Get-ChildItem $destinationConfig -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne 'hyperwatch.env.ps1' } |
            Remove-Item -Recurse -Force
        if (Test-Path $sourceConfig -PathType Container) {
            Copy-Item (Join-Path $sourceConfig '*') -Destination $destinationConfig -Recurse -Force
        }

        foreach ($file in @('package.json','PACKAGE-MANIFEST.json','README.md','CHANGELOG.md','SECURITY.md','CONTRIBUTING.md','LICENSE','NOTICE.md')) {
            $source=Join-Path $SourcePath $file
            if (Test-Path $source -PathType Leaf) { Copy-Item $source (Join-Path $InstallPath $file) -Force }
        }
    }

    if($UseServiceRuntime -and $Repair){
        # HW-41: Repair keeps the existing services, so refresh Core's recovery
        # actions here too; a fresh Install sets them during registration.
        $scExe=Join-Path $env:SystemRoot 'System32\sc.exe'
        foreach($recoverable in @('HyperWatchCore','HyperWatchCollector')){
            $null=& $scExe failure $recoverable reset= 3600 actions= restart/10000/restart/30000/restart/120000
            if($LASTEXITCODE -ne 0){throw "$recoverable recovery actions could not be configured."}
        }
    }
    if($UseServiceRuntime -and -not $Repair){
        $serviceRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchServices.ps1') -Mode Install -InstallPath $InstallPath -StartupType Automatic
        if($LASTEXITCODE -ne 0){throw 'HyperWatch Windows service registration failed.'}
        try{$serviceResult=$serviceRaw | Select-Object -Last 1 | ConvertFrom-Json -ErrorAction Stop}
        catch{throw "HyperWatch Windows service registration returned invalid state: $($_.Exception.Message)"}
        if(-not $serviceResult.ok -or @($serviceResult.services).Count -ne 3){throw 'HyperWatch Windows service registration returned incomplete state.'}
        $servicesRegisteredThisRun=$true
        $coreStatus=@($serviceResult.services | Where-Object {$_.Name -eq 'HyperWatchCore'})[0]
        $collectorStatus=@($serviceResult.services | Where-Object {$_.Name -eq 'HyperWatchCollector'})[0]
        if(-not $coreStatus -or -not $collectorStatus){throw 'HyperWatch service registration did not return Core and Collector identities.'}
        $coreServiceSid=[string]$coreStatus.ServiceSid
        $collectorServiceSid=[string]$collectorStatus.ServiceSid
        [void][System.Security.Principal.SecurityIdentifier]::new($coreServiceSid)
        [void][System.Security.Principal.SecurityIdentifier]::new($collectorServiceSid)
        $ServiceSid=$coreServiceSid
        Set-HyperWatchApplicationServiceAcl -Path $InstallPath -ExecutionSids @($coreServiceSid,$collectorServiceSid)
        $vaultRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchCollectorVault.ps1') -Mode Ensure -VaultPath $CollectorVaultPath
        if($LASTEXITCODE -ne 0){throw 'Collector vault initialization failed.'}
        try{$vaultState=$vaultRaw | Select-Object -Last 1 | ConvertFrom-Json -ErrorAction Stop}
        catch{throw "Collector vault initialization returned invalid state: $($_.Exception.Message)"}
        if(-not $vaultState.ok){throw 'Collector vault initialization did not return ok=true.'}
        $collectorVaultCreatedThisRun=[bool]$vaultState.created
    }

    # Before Core pins the execution tree, allow the ordinary gateway account
    # to load only its fixed self-contained configuration image. No runtime
    # configuration or other package image becomes readable through this grant.
    $gatewayConfigurationImage=Join-Path $InstallPath 'runtime/service/HyperWatch.GatewayConfigurationHelper.exe'
    if(Test-Path -LiteralPath $gatewayConfigurationImage -PathType Leaf){
        Grant-HyperWatchGatewayConfigurationImageRead -InstallPath $InstallPath
    }

    $ConfigDir=Join-Path $InstallPath 'config'
    New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
    $ConfigPath=Join-Path $ConfigDir 'hyperwatch.env.ps1'
    $installedNode=Join-Path $InstallPath 'runtime\node\node.exe'
    if(-not (Test-Path $installedNode -PathType Leaf)){throw 'Private Node runtime was not copied into the installed application.'}
    if (-not (Test-Path $ConfigPath -PathType Leaf)) {
        $proxySecret=New-HyperWatchSecret 32
        if ($TestLocalSystem -and -not $TestNativeService) {
            $lines=@(
                '$env:HYPERWATCH_COLLECTOR_MODE = ''mock''',
                '$env:HYPERWATCH_BIND = ''127.0.0.1''',
                '$env:PORT = ''8787''',
                '$env:HYPERWATCH_SEED_DEMO = ''false''',
                '$env:NODE_ENV = ''test''',
                '$env:HYPERWATCH_AUTH_MODE = ''disabled''',
                '$env:HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK = ''true''',
                ('$env:HYPERWATCH_PROXY_SECRET = ' + (ConvertTo-HyperWatchPsLiteral $proxySecret)),
                ('$env:HYPERWATCH_AD_READER_GROUPS = ' + (ConvertTo-HyperWatchPsLiteral $ReaderGroup)),
                ('$env:HYPERWATCH_AD_OPERATOR_GROUPS = ' + (ConvertTo-HyperWatchPsLiteral $OperatorGroup)),
                ('$env:HYPERWATCH_AD_ADMIN_GROUPS = ' + (ConvertTo-HyperWatchPsLiteral $AdminGroup)),
                '$env:HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE = ''true'''
            )
        }
        else {
            $lines=@(
                '$env:HYPERWATCH_COLLECTOR_MODE = ''powershell''',
                '$env:HYPERWATCH_BIND = ''127.0.0.1''',
                '$env:PORT = ''8787''',
                '$env:HYPERWATCH_SEED_DEMO = ''false''',
                '$env:HYPERWATCH_AUTH_MODE = ''windows-proxy''',
                ('$env:HYPERWATCH_GROUP_SOURCE = ' + (ConvertTo-HyperWatchPsLiteral $AuthorizationMode)),
                ('$env:HYPERWATCH_PROXY_SECRET = ' + (ConvertTo-HyperWatchPsLiteral $proxySecret))
            )
            if($AuthorizationMode -eq 'ad'){
                $lines += @(
                    ('$env:HYPERWATCH_AD_READER_GROUPS = ' + (ConvertTo-HyperWatchPsLiteral $ReaderGroup)),
                    ('$env:HYPERWATCH_AD_OPERATOR_GROUPS = ' + (ConvertTo-HyperWatchPsLiteral $OperatorGroup)),
                    ('$env:HYPERWATCH_AD_ADMIN_GROUPS = ' + (ConvertTo-HyperWatchPsLiteral $AdminGroup))
                )
            }
        }
        $lines += @(
            ('$env:HYPERWATCH_DATA_DIR = ' + (ConvertTo-HyperWatchPsLiteral $DataPath)),
            ('$env:HYPERWATCH_LOG_DIR = ' + (ConvertTo-HyperWatchPsLiteral $LogPath)),
            ('$env:HYPERWATCH_NODE_EXE = ' + (ConvertTo-HyperWatchPsLiteral $installedNode)),
            ('$env:HYPERWATCH_MONITORING_CAPABILITIES = ' + (ConvertTo-HyperWatchPsLiteral ($(if($MonitoringProfile -eq 'Standalone'){'standalone'}elseif($MonitoringProfile -eq 'Cluster'){'cluster'}else{'cluster,standalone'}))))
        )
        if($Repair){
            Set-Content -Path $ConfigPath -Value $lines -Encoding UTF8
        }else{
            $stream=[IO.File]::Open($ConfigPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            try{
                $writer=[IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($true))
                try{foreach($line in $lines){$writer.WriteLine($line)}}finally{$writer.Dispose()}
            }finally{$stream.Dispose()}
            Add-HyperWatchFreshEntry $installClaim $ConfigPath $false
        }
    }
    elseif (-not $Repair) {
        throw 'HyperWatch configuration already exists unexpectedly. Use -Repair to preserve and reuse it.'
    }

    if($UseServiceRuntime){
        Set-HyperWatchExactManagedAcl -Path $ConfigPath -ServiceSid $ServiceSid -Kind Config
        Set-HyperWatchExactManagedAcl -Path $DataPath -ServiceSid $ServiceSid -Kind MutableDirectory
        if ($LogPath -ne $DataPath) {
            Set-HyperWatchExactManagedAcl -Path $LogPath -ServiceSid $ServiceSid -Kind MutableDirectory
        }
    }
    Assert-HyperWatchExecutionAcl -Path $ConfigPath -ServiceSid $ServiceSid -Kind Config -Label 'HyperWatch config'
    if($PublicOrigin){
        # Retain original bytes BEFORE writing, including partial write failure.
        # Repair already owns the offline lease and protected rollback snapshot.
        $originalPublicationBytes=[IO.File]::ReadAllBytes($ConfigPath)
        $updatedPublicationBytes=Set-HyperWatchPublicationOriginBytes -Bytes $originalPublicationBytes -Origin $PublicOrigin
        if(-not (Test-HyperWatchPublicationBytesEqual $originalPublicationBytes $updatedPublicationBytes)){
            if(-not (Test-HyperWatchPublicationBytesEqual ([IO.File]::ReadAllBytes($ConfigPath)) $originalPublicationBytes)){throw 'HyperWatch publication config changed before update.'}
            if($null -eq $publicationConfigOriginalBytes){$publicationConfigOriginalBytes=$originalPublicationBytes}
            [IO.File]::WriteAllBytes($ConfigPath,$updatedPublicationBytes)
            Assert-HyperWatchExecutionAcl -Path $ConfigPath -ServiceSid $ServiceSid -Kind Config -Label 'HyperWatch config'
            if(-not (Test-HyperWatchPublicationBytesEqual ([IO.File]::ReadAllBytes($ConfigPath)) $updatedPublicationBytes)){throw 'HyperWatch publication config write could not be verified.'}
        }
    }
    if($ExternalGatewayUrl){
        # Explicit Install/Modify intent is retained independently of DB policy.
        # A fresh revision requires Admin review and never enables remote access.
        $beforeSelection=[IO.File]::ReadAllBytes($ConfigPath)
        $afterSelection=Set-HyperWatchExternalGatewaySelectionBytes -Bytes $beforeSelection -Endpoint $ExternalGatewayUrl -Selection ([Guid]::NewGuid().ToString('N'))
        if(-not (Test-HyperWatchPublicationBytesEqual ([IO.File]::ReadAllBytes($ConfigPath)) $beforeSelection)){throw 'HyperWatch external selection config changed before update.'}
        if($null -eq $publicationConfigOriginalBytes){$publicationConfigOriginalBytes=$beforeSelection}
        [IO.File]::WriteAllBytes($ConfigPath,$afterSelection)
        Assert-HyperWatchExecutionAcl -Path $ConfigPath -ServiceSid $ServiceSid -Kind Config -Label 'HyperWatch config'
        if(-not (Test-HyperWatchPublicationBytesEqual ([IO.File]::ReadAllBytes($ConfigPath)) $afterSelection)){throw 'HyperWatch external selection config write could not be verified.'}
    }
    Import-HyperWatchLiteralEnvConfig -Path $ConfigPath | Out-Null
    $env:HYPERWATCH_CONFIG_PATH=$ConfigPath

    if ($Repair) {
        Set-HyperWatchExactManagedAcl -Path $ConfigPath -ServiceSid $ServiceSid -Kind Config
        Set-HyperWatchExactManagedAcl -Path $DataPath -ServiceSid $ServiceSid -Kind MutableDirectory
        if ($LogPath -ne $DataPath) {
            Set-HyperWatchExactManagedAcl -Path $LogPath -ServiceSid $ServiceSid -Kind MutableDirectory
        }
        if($UseServiceRuntime){
            Assert-HyperWatchOffline -Lease $offlineLease
            Protect-HyperWatchExistingRuntimeOwners $DataPath $coreRuntimeOwnerSid
            if($logOutsideData){Protect-HyperWatchExistingRuntimeOwners $LogPath $coreRuntimeOwnerSid}
        }
    }

    $prepareFiles=@('hyperwatch.db','lifecycle-state.json')
    if(-not $Repair){
        foreach($name in $prepareFiles){
            if(Test-Path -LiteralPath (Join-Path $DataPath $name)){throw 'A database or lifecycle file appeared before fresh database initialization.'}
        }
    }
    if(-not $Repair){
        $runtimeFiles=@(
            @{path=(Join-Path $DataPath 'hyperwatch.db');claim=$dataClaim}
            @{path=(Join-Path $DataPath '.runtime-lease');claim=$dataClaim}
            @{path=(Join-Path $DataPath '.runtime-process-lock.db');claim=$dataClaim}
            @{path=(Join-Path $LogPath 'hyperwatch.log');claim=$(if($logOutsideData){$logClaim}else{$dataClaim})}
        )
        if(-not $UseServiceRuntime){$runtimeFiles+=@{path=(Join-Path $LogPath 'hyperwatch-bootstrap.log');claim=$(if($logOutsideData){$logClaim}else{$dataClaim})}}
        foreach($file in $runtimeFiles){
            $created=[IO.File]::Open($file.path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            $created.Dispose()
            Add-HyperWatchFreshEntry $file.claim $file.path $false
        }
    }
    $prepareOutput=& $node (Join-Path $InstallPath 'scripts\hyperwatch-lifecycle.mjs') prepare
    if ($LASTEXITCODE -ne 0) { throw 'HyperWatch database lifecycle preparation failed.' }
    $prepare=$prepareOutput | ConvertFrom-Json
    if ($prepare.schema.current -ne 9) { throw "HyperWatch schema preparation returned unexpected version $($prepare.schema.current)." }
    if(-not $Repair){
        if(-not $prepare.cleanInstall){throw 'The lifecycle producer did not initialize a fresh database.'}
        foreach($name in $prepareFiles){Add-HyperWatchFreshEntry $dataClaim (Join-Path $DataPath $name) $false}
    }

    if(-not $UseServiceRuntime){
        $taskArgs=@('-NoProfile')
        if($IdentityType -ne 'service-account' -or $ServicePasswordFile){$taskArgs+='-NonInteractive'}
        $taskArgs+=@(
            '-ExecutionPolicy','Bypass',
            '-File',(Join-Path $InstallPath 'scripts\Install-HyperWatchTask.ps1'),
            '-InstallPath',$InstallPath,
            '-ServiceUser',$ServiceUser,
            '-IdentityType',$IdentityType,
            '-DataPath',$DataPath
        )
        if($ServicePasswordFile){$taskArgs+=@('-ServicePasswordFile',$ServicePasswordFile)}
        if ($TestLocalSystem) { $taskArgs += '-TestLocalSystem' }

        if (-not $Repair) {
            & $PowerShellExe @taskArgs
            if ($LASTEXITCODE -ne 0) { throw 'HyperWatch scheduled-task installation failed.' }
        }


    }

    # Ignored outside the gated Windows test path, so a stray variable cannot fail a real install.
    if ($Repair -and $env:HYPERWATCH_TEST_FAIL_REPAIR_AFTER_FILES -eq 'true' -and $TestLocalSystem -and $env:NODE_ENV -ceq 'test') {
        throw 'Injected repair failure after package replacement.'
    }

    # Ignored outside the gated Windows test path, so a stray variable cannot fail a real install.
    if (-not $Repair -and $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS -eq 'true' -and $TestLocalSystem -and $env:NODE_ENV -ceq 'test') {
        throw 'Injected clean-install failure after task registration.'
    }

    if ($IisSitePath) {
        $iisMutationStarted=$true
        $publicationStateRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Publication'
        Initialize-HyperWatchStateDirectory $publicationStateRoot
        $iisPublishingStatePath=Join-Path $publicationStateRoot ("HyperWatchIisRollback." + [guid]::NewGuid().ToString('N'))
        $configuredProxySecret=[string]$env:HYPERWATCH_PROXY_SECRET
        if (-not $configuredProxySecret) { throw 'IIS publishing requires HYPERWATCH_PROXY_SECRET in the host configuration.' }
        $iisArgs=@(
            '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
            '-File',(Join-Path $InstallPath 'scripts\Install-HyperWatchIisPublishing.ps1'),
            '-SitePath',$IisSitePath,
            '-IisAppPoolIdentity',$IisAppPoolIdentity,
            '-StatePath',$iisPublishingStatePath
        )
        if($AuthorizationMode -eq 'bridge-role'){
            $iisArgs += @('-AdminGroupSid',$AdminGroupSid,'-OperatorGroupSid',$OperatorGroupSid,'-ReaderGroupSid',$ReaderGroupSid)
        }
        if ($TestLocalSystem) { $iisArgs += '-TestMode' }
        & $PowerShellExe @iisArgs
        if ($LASTEXITCODE -ne 0) { throw 'IIS public/protected publication migration failed.' }

        # Ignored outside the gated Windows test path, so a stray variable cannot fail a real install.
        if ($env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_IIS -eq 'true' -and $TestLocalSystem -and $env:NODE_ENV -ceq 'test') {
            throw 'Injected installer failure after IIS publishing changes.'
        }
    }

    if($UseServiceRuntime -and -not $Repair){
        foreach($serviceName in @('HyperWatchHostHelper','HyperWatchCollector','HyperWatchCore')){
            $service=Get-Service -Name $serviceName -ErrorAction Stop
            if($service.Status -ne 'Running'){
                Start-Service -Name $serviceName -ErrorAction Stop
                $service=Get-Service -Name $serviceName -ErrorAction Stop
                $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(30))
            }
        }
    }

    if ($Repair) {
        if($UseServiceRuntime){
            Import-Module (Join-Path $InstallPath 'scripts\HyperWatch.ServiceIpc.psm1') -Force -ErrorAction Stop
            Initialize-HyperWatchIpcTrust
            & $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchCollectorVault.ps1') -Mode Ensure -VaultPath $CollectorVaultPath | Out-Null
            if($LASTEXITCODE -ne 0){throw 'Offline Collector vault ownership maintenance failed.'}
        }
        Assert-HyperWatchOffline -Lease $offlineLease
        Exit-HyperWatchOffline -Lease $offlineLease -RestoreStates $originalRuntimeState
        $offlineLease=$null
    }
    $testArgs=@(
        '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
        '-File',(Join-Path $InstallPath 'scripts\Test-HyperWatchInstallation.ps1'),
        '-InstallPath',$InstallPath,
        '-ExpectedVersion',((Get-Content (Join-Path $InstallPath 'package.json') -Raw | ConvertFrom-Json).version)
    )
    if($UseServiceRuntime){
        $testArgs += '-ServiceRuntime'
        if($Repair -and -not $repairRunningBefore['HyperWatchCore']){$testArgs += '-RuntimeStopped'}
        if($Repair -and -not $repairRunningBefore['HyperWatchCollector']){$testArgs += '-CollectorStopped'}
        if($Repair -and -not $repairRunningBefore['HyperWatchHostHelper']){$testArgs += '-HostHelperStopped'}
    }else{
        if($Repair -and -not $repairRunningBefore['HyperWatch']){ $testArgs += '-RuntimeStopped' }
        if($Repair -and -not $repairRunningBefore['HyperWatch Identity Helper']){ $testArgs += '-HelperStopped' }
    }
    & $PowerShellExe @testArgs
    if ($LASTEXITCODE -ne 0) { throw 'HyperWatch installation validation failed.' }
    if($Repair){
        $runtimeWasStopped=if($UseServiceRuntime){-not $repairRunningBefore['HyperWatchCore']}else{-not $repairRunningBefore['HyperWatch']}
        if($runtimeWasStopped){Write-Host 'Repair preserved the intentionally stopped Core/runtime; online acceptance remains outstanding.'}
    }

    Write-Host "HyperWatch installation verified: $InstallPath"
    Write-Host "Data: $DataPath"
    Write-Host "Logs: $LogPath"
    if (-not $IisSitePath -and -not $TestLocalSystem) {
        Write-Warning 'The application is installed but not published. Configure same-host IIS HTTPS/Windows Authentication before production browser access.'
    }

    if ($repairRollback) { Remove-HyperWatchRepairSnapshot $repairRollback }
    if ($iisPublishingStatePath) {
        Remove-Item $iisPublishingStatePath -Recurse -Force -ErrorAction SilentlyContinue
        $iisPublishingStatePath=$null
    }
}
catch {
    $failure=$_.Exception
    if ($Repair -and -not $repairMutationStarted) {
        # A failed snapshot is not a rollback source. Nothing in the installation
        # has changed yet; restore task state without copying incomplete files back.
        if ($offlineLease -and -not $offlineLease.Closed) {
            Exit-HyperWatchOffline -Lease $offlineLease -RestoreStates $originalRuntimeState
            $offlineLease=$null
        }
        if ($repairRollback) { Remove-HyperWatchRepairSnapshot $repairRollback }
        throw $failure
    }
    if ($Repair -and $repairMutationStarted) {
        if (-not $repairBackupComplete -or -not (Test-Path $repairRollback -PathType Container)) {
            throw "Repair changed files without an available complete rollback source. Managed HyperWatch runtime remains stopped. Original: $($failure.Message)"
        }
        if (-not $offlineLease -or $offlineLease.Closed) {
            $offlineLease=Enter-HyperWatchOffline -InstallPath $InstallPath -DataPath $DataPath
        }
        Assert-HyperWatchOffline -Lease $offlineLease
    }

    $cleanInstallRollbackFailures=@()
    if(-not $Repair -and $UseServiceRuntime -and $collectorVaultCreatedThisRun -and (Test-Path -LiteralPath $CollectorVaultPath)){
        try{
            & $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchCollectorVault.ps1') -Mode Remove -VaultPath $CollectorVaultPath | Out-Null
            if($LASTEXITCODE -ne 0){throw 'vault removal helper returned a failure'}
            $collectorVaultCreatedThisRun=$false
        }catch{
            $cleanInstallRollbackFailures += "Collector vault rollback could not be proven: $($_.Exception.Message)"
        }
    }
    if(-not $Repair -and $UseServiceRuntime -and $servicesRegisteredThisRun){
        try{
            & $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchServices.ps1') -Mode Remove -InstallPath $InstallPath -StartupType Automatic | Out-Null
            if($LASTEXITCODE -ne 0){throw 'service removal helper returned a failure'}
            $servicesRegisteredThisRun=$false
        }catch{
            $cleanInstallRollbackFailures += "HyperWatch Windows service rollback could not be proven: $($_.Exception.Message)"
        }
    }
    if (-not $Repair -and -not $UseServiceRuntime) {
        # Quiesce and unregister legacy managed tasks before any external IIS rollback.
        # If IIS restoration itself fails, no managed runtime may continue to
        # execute against the unproven partial installation.
        foreach ($taskName in @('HyperWatch','HyperWatch Identity Helper')) {
            $task=Get-ScheduledTask -TaskName $taskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
            if (-not $task) { continue }

            $allowedScript=if($taskName -eq 'HyperWatch'){'scripts\Start-HyperWatch.ps1'}else{'scripts\Manage-HyperWatchCollectionIdentity.ps1'}
            try {
                Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath -AllowedRelativeScripts @($allowedScript)
            } catch {
                $cleanInstallRollbackFailures += "Refusing to mutate unproven task during clean-install rollback: $taskName ($($_.Exception.Message))"
                continue
            }

            Stop-ScheduledTask -TaskName $taskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
            for ($attempt=0; $attempt -lt 50; $attempt++) {
                $current=Get-ScheduledTask -TaskName $taskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
                if (-not $current -or $current.State -notin @('Running','Queued')) { break }
                Start-Sleep -Milliseconds 100
            }
            $current=Get-ScheduledTask -TaskName $taskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
            if ($current -and $current.State -in @('Running','Queued')) {
                $cleanInstallRollbackFailures += "Managed runtime task did not stop during clean-install rollback: $taskName"
                continue
            }

            # Re-prove ownership immediately before unregistering so a same-named task
            # replaced during rollback cannot be deleted.
            $current=Get-ScheduledTask -TaskName $taskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
            if($current){
                try {
                    Assert-HyperWatchTaskOwner -Task $current -InstallPath $InstallPath -AllowedRelativeScripts @($allowedScript)
                } catch {
                    $cleanInstallRollbackFailures += "Refusing to unregister unproven task during clean-install rollback: $taskName ($($_.Exception.Message))"
                    continue
                }
                Unregister-ScheduledTask -TaskName $taskName -TaskPath $TaskPath -Confirm:$false -ErrorAction Stop
            }
            if (Get-ScheduledTask -TaskName $taskName -TaskPath $TaskPath -ErrorAction SilentlyContinue) {
                $cleanInstallRollbackFailures += "Managed runtime task remained registered after clean-install rollback: $taskName"
            }
        }
    }

    if ($iisMutationStarted -and $IisSitePath -and $iisPublishingStatePath -and (Test-Path $iisPublishingStatePath -PathType Container)) {
        try {
            $iisRestoreArgs=@(
                '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
                '-File',(Join-Path $InstallPath 'scripts\Install-HyperWatchIisPublishing.ps1'),
                '-Restore',
                '-StatePath',$iisPublishingStatePath
            )
            if ($TestLocalSystem) { $iisRestoreArgs += '-TestMode' }
            & $PowerShellExe @iisRestoreArgs
            if ($LASTEXITCODE -ne 0) { throw 'IIS publication rollback helper returned a failure.' }
            Remove-Item $iisPublishingStatePath -Recurse -Force -ErrorAction SilentlyContinue
            $iisPublishingStatePath=$null
        }
        catch {
            if ($Repair) {
                throw "IIS publication rollback could not be proven. Managed HyperWatch runtime remains stopped. Original: $($failure.Message) Rollback: $($_.Exception.Message)"
            }
            $cleanInstallRollbackFailures += "IIS publication rollback could not be proven: $($_.Exception.Message)"
        }
    }

    if ($Repair -and $repairMutationStarted -and $repairBackupComplete) {
        Assert-HyperWatchOffline -Lease $offlineLease
        Assert-HyperWatchStateTree $repairRollback

        foreach ($dir in @('collector','docs','gateway-bundle','iis','public','runtime','scripts','src')) {
            $current=Join-Path $InstallPath $dir
            if (Test-Path $current) { Remove-Item $current -Recurse -Force }
            $old=Join-Path $repairRollback $dir
            if (Test-Path $old -PathType Container) { Copy-Item $old -Destination $InstallPath -Recurse -Force }
        }

        $rollbackConfig=Join-Path $repairRollback 'config'
        $currentConfig=Join-Path $InstallPath 'config'
        New-Item -ItemType Directory -Path $currentConfig -Force | Out-Null
        Get-ChildItem $currentConfig -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne 'hyperwatch.env.ps1' } |
            Remove-Item -Recurse -Force
        if (Test-Path $rollbackConfig -PathType Container) {
            Get-ChildItem $rollbackConfig -Force |
                Where-Object { $_.Name -ne 'hyperwatch.env.ps1' } |
                Copy-Item -Destination $currentConfig -Recurse -Force
        }

        foreach ($file in @('package.json','PACKAGE-MANIFEST.json','README.md','CHANGELOG.md','SECURITY.md','CONTRIBUTING.md','LICENSE','NOTICE.md')) {
            $old=Join-Path $repairRollback $file
            if (Test-Path $old -PathType Leaf) { Copy-Item $old (Join-Path $InstallPath $file) -Force }
            elseif($file -ceq 'PACKAGE-MANIFEST.json'){
                $currentManifest=Join-Path $InstallPath $file
                if(Test-Path -LiteralPath $currentManifest){Remove-Item -LiteralPath $currentManifest -Force -ErrorAction Stop}
            }
        }

        if($null -ne $publicationConfigOriginalBytes){
            Restore-HyperWatchPublicationConfigBytes -Path $existingConfig -Original $publicationConfigOriginalBytes `
                -ProveOffline {Assert-HyperWatchOffline -Lease $offlineLease} `
                -ProveConfig {Assert-HyperWatchExecutionAcl -Path $existingConfig -ServiceSid $ServiceSid -Kind Config -Label 'HyperWatch rollback config'}
        }

        $repairAclRestoreFailures=@()
        foreach($restore in @(
            [pscustomobject]@{path=$InstallPath;acl=$installAclBefore;label='install path'},
            [pscustomobject]@{path=$existingConfig;acl=$configAclBefore;label='config file'},
            [pscustomobject]@{path=$DataPath;acl=$dataAclBefore;label='data path'}
        )){
            if($restore.acl -and (Test-Path -LiteralPath $restore.path)){
                try { Set-Acl -LiteralPath $restore.path -AclObject $restore.acl -ErrorAction Stop }
                catch { $repairAclRestoreFailures += "Failed to restore pre-repair $($restore.label) ACL: $($_.Exception.Message)" }
            }
        }
        $repairLogOutsideData=-not $LogPath.Equals($DataPath,[StringComparison]::OrdinalIgnoreCase) -and
            -not $LogPath.StartsWith($DataPath + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
        if($LogPath -ne $DataPath -and $logAclBefore -and (Test-Path -LiteralPath $LogPath)){
            try { Set-Acl -LiteralPath $LogPath -AclObject $logAclBefore -ErrorAction Stop }
            catch { $repairAclRestoreFailures += "Failed to restore pre-repair log ACL: $($_.Exception.Message)" }
        }
        if($repairAclRestoreFailures.Count){
            throw ("Repair rollback ACL restoration failed; managed HyperWatch runtime remains stopped. Original: " +
                $failure.Message + " Rollback: " + ($repairAclRestoreFailures -join ' | '))
        }

        $rolledPackage=Get-Content (Join-Path $InstallPath 'package.json') -Raw | ConvertFrom-Json
        $rollbackStatusRaw=& $node (Join-Path $InstallPath 'scripts\hyperwatch-lifecycle.mjs') status
        if ($LASTEXITCODE -ne 0) { throw 'Repair rollback database status could not be verified. Managed HyperWatch runtime remains stopped.' }
        $rollbackStatus=$rollbackStatusRaw | ConvertFrom-Json
        if ($rolledPackage.version -ne $installedPackage.version -or -not $rollbackStatus.database.ok -or
            $rollbackStatus.schema.current -ne 9 -or $rollbackStatus.schema.migrationRequired) {
            throw 'Repair rollback version/schema/database health was not proven. Managed HyperWatch runtime remains stopped.'
        }
        Assert-HyperWatchOffline -Lease $offlineLease
        Exit-HyperWatchOffline -Lease $offlineLease -RestoreStates $originalRuntimeState
        $offlineLease=$null

        Remove-HyperWatchRepairSnapshot $repairRollback
    }
    elseif (-not $Repair) {
        $rollbackFailures=@($cleanInstallRollbackFailures)

        $cleanupError=Remove-HyperWatchRollbackPath 'application path' $installClaim
        if($cleanupError){$rollbackFailures+=$cleanupError}
        $cleanupError=Remove-HyperWatchRollbackPath 'data path' $dataClaim
        if($cleanupError){$rollbackFailures+=$cleanupError}
        if($logOutsideData){
            $cleanupError=Remove-HyperWatchRollbackPath 'external log path' $logClaim
            if($cleanupError){$rollbackFailures+=$cleanupError}
        }
        try{
            Complete-HyperWatchFreshRootRollback $rootPaths $freshCreated $initiallyAbsent
            Assert-HyperWatchFreshRootRestored $InstallPath $installOriginal
            Assert-HyperWatchFreshRootRestored $DataPath $dataOriginal
            if($logOutsideData){Assert-HyperWatchFreshRootRestored $LogPath $logOriginal}
        }catch{$rollbackFailures+=$_.Exception.Message}
        if ($rollbackFailures.Count -gt 0) {
            throw ("Clean-install rollback was incomplete after installation failure. Original: " +
                $failure.Message + " Rollback: " + ($rollbackFailures -join ' | '))
        }
    }

    throw $failure
}

finally {
    if ($offlineLease -and -not $offlineLease.Closed) {
        Exit-HyperWatchOffline -Lease $offlineLease -KeepStopped
    }
}

} finally { $HyperWatchLifecycleLease.Dispose() }
