# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [string]$InstallPath = 'C:\Program Files\HyperWatch',
    [string]$Reason = 'operator-cli',
    [switch]$Online,
    [string]$SetupStateRoot = ''
)
$ErrorActionPreference='Stop'
if($Online -and [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){
    throw 'Online recovery capture is restricted to the LocalSystem HostHelper.'
}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Lifecycle.psm1') -ErrorAction Stop
$HyperWatchLifecycleLease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath -Action 'Backup' -IntentOnly
$completedBackupResult=$null
$outerFailure=$null
try {
$HyperWatchConfigModule=Join-Path $PSScriptRoot 'HyperWatch.Config.psm1'
if(-not(Test-Path -LiteralPath $HyperWatchConfigModule -PathType Leaf)){throw 'HyperWatch literal config loader is missing.'}
Import-Module $HyperWatchConfigModule -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
$FsutilExe=Join-Path ([Environment]::GetFolderPath('System')) 'fsutil.exe'
if(-not(Test-Path -LiteralPath $FsutilExe -PathType Leaf)){throw 'fsutil.exe was not found in System32.'}
function Get-HyperWatchComparableExistingPath([string]$Path,[string]$Label) {
    $full=[IO.Path]::GetFullPath($Path)
    if(-not(Test-Path -LiteralPath $full)){
        throw "$Label does not exist: $full"
    }
    # Reject redirected parents before resolving the filesystem spelling. Checking
    # only the leaf is insufficient because a normal directory can sit beneath a
    # junction that redirects it onto a protected trust boundary.
    Assert-HyperWatchPathNoReparse $full $Label
    $item=Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
        throw "$Label cannot be a reparse point or junction: $full"
    }
    $resolved=[IO.Path]::GetFullPath([string]$item.FullName)
    Assert-HyperWatchPathNoReparse $resolved $Label
    return $resolved
}

function Test-HyperWatchPathWithin([string]$Candidate,[string]$Parent) {
    $candidatePath=[IO.Path]::GetFullPath($Candidate).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    $parentPath=[IO.Path]::GetFullPath($Parent).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    return $candidatePath.Equals($parentPath,[StringComparison]::OrdinalIgnoreCase) -or
        $candidatePath.StartsWith($parentPath+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
}

function Assert-HyperWatchPathNoReparse([string]$Path,[string]$Label) {
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    $current=$full
    while($current -and -not $current.Equals($root,[StringComparison]::OrdinalIgnoreCase)){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "$Label cannot traverse a reparse point or junction: $current"
            }
        }
        $parent=Split-Path -Parent $current
        if(-not $parent -or $parent.Equals($current,[StringComparison]::OrdinalIgnoreCase)){break}
        $current=$parent
    }
}

function Assert-HyperWatchNoReparseDescendants([string]$Path,[string]$Label) {
    $root=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
        throw "$Label must be a regular directory."
    }
    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([string]$root.FullName)
    while($pending.Count -gt 0){
        $current=$pending.Pop()
        foreach($item in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "$Label contains a reparse point or junction: $($item.FullName)"
            }
            if($item.PSIsContainer){$pending.Push([string]$item.FullName)}
        }
    }
}


function Test-HyperWatchTrustedBackupAcl([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    if(-not $acl.AreAccessRulesProtected){ return $false }
    try{
        $ownerSid=([System.Security.Principal.NTAccount]::new([string]$acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    }catch{
        try{$ownerSid=([System.Security.Principal.SecurityIdentifier]::new([string]$acl.Owner)).Value}
        catch{return $false}
    }
    if($ownerSid -notin @('S-1-5-18','S-1-5-32-544')){ return $false }

    $requiredInheritance=$(if($item.PSIsContainer){
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    }else{
        [System.Security.AccessControl.InheritanceFlags]::None
    })
    $seen=@{}
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){ return $false }
        $sid=[string]$rule.IdentityReference.Value
        if($sid -notin @('S-1-5-18','S-1-5-32-544')){ return $false }
        if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl){ return $false }
        if(($rule.InheritanceFlags -band $requiredInheritance) -ne $requiredInheritance){ return $false }
        if($rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None){ return $false }
        $seen[$sid]=$true
    }
    return $seen.ContainsKey('S-1-5-18') -and $seen.ContainsKey('S-1-5-32-544')
}

function Assert-HyperWatchConfigExecutionTrust {
    param([string]$Path,[string]$ServiceSid)
    [void][System.Security.Principal.SecurityIdentifier]::new($ServiceSid)
    $systemSid='S-1-5-18'
    $adminsSid='S-1-5-32-544'
    $allowed=@($systemSid,$adminsSid,$ServiceSid) | Select-Object -Unique
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    try {
        $ownerSid=([System.Security.Principal.NTAccount]::new([string]$acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        try { $ownerSid=([System.Security.Principal.SecurityIdentifier]::new([string]$acl.Owner)).Value }
        catch { throw 'HyperWatch config owner SID could not be resolved.' }
    }
    $currentIdentity=[System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentPrincipal=[System.Security.Principal.WindowsPrincipal]::new($currentIdentity)
    $currentSid=[string]$currentIdentity.User.Value
    $currentIsAdmin=$currentPrincipal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if($ownerSid -notin @($systemSid,$adminsSid) -and -not($currentIsAdmin -and $ownerSid -eq $currentSid)){
        throw "HyperWatch config owner is outside the trusted administrator boundary: $ownerSid"
    }
    $dangerous=[System.Security.AccessControl.FileSystemRights]::Write -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    $seen=@{}
    foreach($rule in @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))){
        $sid=[string]$rule.IdentityReference.Value
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){
            throw "HyperWatch config contains an unexpected deny ACE for SID $sid."
        }
        if($sid -notin $allowed){ throw "HyperWatch config grants access to an unexpected SID $sid." }
        if($sid -in @($systemSid,$adminsSid)){
            if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl){
                throw "HyperWatch config does not grant full control to trusted SID $sid."
            }
        } else {
            if(($rule.FileSystemRights -band $dangerous) -ne 0){ throw "HyperWatch config grants mutable access to collection SID $sid." }
            if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Read) -ne [System.Security.AccessControl.FileSystemRights]::Read){
                throw "HyperWatch config does not grant required read access to collection SID $sid."
            }
        }
        $seen[$sid]=$true
    }
    foreach($requiredSid in @($systemSid,$adminsSid)){
        if(-not $seen.ContainsKey($requiredSid)){throw "HyperWatch config is missing trusted SID $requiredSid."}
    }
    if($ServiceSid -notin @($systemSid,$adminsSid) -and -not $seen.ContainsKey($ServiceSid)){
        throw "HyperWatch config is missing collection SID $ServiceSid."
    }
}

function Assert-HyperWatchSingleLinkRegularFile([string]$Path,[string]$Label) {
    Assert-HyperWatchPathNoReparse $Path $Label
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(-not $item.PSIsContainer -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0){
        $links=@(& $FsutilExe hardlink list $Path 2>$null | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        if($LASTEXITCODE -ne 0){throw "$Label hard-link identity could not be proven: $Path"}
        if($links.Count -ne 1){throw "$Label must be a single-link regular file: $Path"}
        return
    }
    throw "$Label must be a single-link regular file: $Path"
}

function Set-HyperWatchProtectedBackupAcl([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
        throw "Protected backup ACL target cannot be a reparse point: $Path"
    }
    if(-not $item.PSIsContainer){
        $links=@(& $FsutilExe hardlink list $Path 2>$null | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        if($LASTEXITCODE -ne 0){throw "Protected backup file hard-link identity could not be proven: $Path"}
        if($links.Count -ne 1){throw "Protected backup file must be a single-link regular file before ACL mutation: $Path"}
    }

    $systemSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-18'
    $adminsSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $inheritance=$(if($item.PSIsContainer){
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    }else{
        [System.Security.AccessControl.InheritanceFlags]::None
    })
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.Access)){[void]$acl.RemoveAccessRuleSpecific($rule)}
    foreach($sid in @($systemSid,$adminsSid)){
        $access=[System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($access)
    }
    $acl.SetOwner($adminsSid)
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop

    $verify=Get-Acl -LiteralPath $Path -ErrorAction Stop
    if(-not $verify.AreAccessRulesProtected){throw "Protected backup ACL still inherits permissions: $Path"}
    try{
        $ownerSid=([System.Security.Principal.NTAccount]::new([string]$verify.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    }catch{
        try{$ownerSid=([System.Security.Principal.SecurityIdentifier]::new([string]$verify.Owner)).Value}
        catch{throw "Protected backup ACL owner could not be verified: $Path"}
    }
    if($ownerSid -notin @('S-1-5-18','S-1-5-32-544')){throw "Protected backup ACL owner is not trusted: $Path"}

    $seen=@{}
    foreach($rule in @($verify.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        $sid=[string]$rule.IdentityReference.Value
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){
            throw "Protected backup ACL contains an unexpected deny ACE for SID $sid on $Path"
        }
        if($sid -notin @('S-1-5-18','S-1-5-32-544')){throw "Protected backup ACL contains an unexpected allow SID $sid on $Path"}
        if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl){
            throw "Protected backup ACL does not grant full control to trusted SID $sid on $Path"
        }
        if(($rule.InheritanceFlags -band $inheritance) -ne $inheritance -or
           $rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None){
            throw "Protected backup ACL has unexpected inheritance or propagation flags for trusted SID $sid on $Path"
        }
        $seen[$sid]=$true
    }
    foreach($requiredSid in @('S-1-5-18','S-1-5-32-544')){
        if(-not $seen.ContainsKey($requiredSid)){throw "Protected backup ACL is missing trusted SID $requiredSid on $Path"}
    }
}

function Protect-HyperWatchBackupTree([string]$Path,[string]$Label) {
    Set-HyperWatchProtectedBackupAcl $Path
    Assert-HyperWatchNoReparseDescendants $Path $Label
    foreach($item in @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction Stop)){
        Set-HyperWatchProtectedBackupAcl ([string]$item.FullName)
    }
    Assert-HyperWatchNoReparseDescendants $Path $Label
}

$InstallPath=[IO.Path]::GetFullPath($InstallPath)
Assert-HyperWatchPathNoReparse $InstallPath 'InstallPath'
if(-not(Test-Path -LiteralPath $InstallPath -PathType Container)){throw "HyperWatch install directory is missing: $InstallPath"}
$InstallPath=[IO.Path]::GetFullPath([string](Get-Item -LiteralPath $InstallPath -Force -ErrorAction Stop).FullName)
Assert-HyperWatchPathNoReparse $InstallPath 'InstallPath'
$ConfigPath=Join-Path $InstallPath 'config\hyperwatch.env.ps1'
if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw "HyperWatch config is missing: $ConfigPath" }
# hyperwatch.env.ps1 is executable PowerShell. Prove it is an ordinary file
# owned by this install path before dot-sourcing any content from it.
Assert-HyperWatchSingleLinkRegularFile $ConfigPath 'HyperWatch config'
$offlineModule=Join-Path $InstallPath 'scripts\HyperWatch.Offline.psm1'
Assert-HyperWatchSingleLinkRegularFile $offlineModule 'HyperWatch offline lifecycle module'
Import-Module $offlineModule -Force -ErrorAction Stop
$serviceNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
$presentServices=@($serviceNames | Where-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue})
if($presentServices.Count -gt 0 -and $presentServices.Count -ne $serviceNames.Count){
    throw 'HyperWatch backup refuses a partially registered Windows-service runtime.'
}
if($presentServices.Count -eq $serviceNames.Count){
    $definitions=@(Get-HyperWatchServiceDefinitions -InstallPath $InstallPath)
    $coreDefinition=@($definitions | Where-Object {$_.Name -eq 'HyperWatchCore'})
    if($coreDefinition.Count -ne 1){throw 'HyperWatch Core service ownership definition is missing or ambiguous.'}
    $coreState=Get-HyperWatchOwnedServiceState -Definition $coreDefinition[0] -InstallPath $InstallPath
    $serviceSid=[string]$coreState.ServiceSid
}else{
    $runtimeTask=Get-ScheduledTask -TaskName 'HyperWatch' -TaskPath '\' -ErrorAction Stop
    Assert-HyperWatchTaskOwner -Task $runtimeTask -InstallPath $InstallPath -AllowedRelativeScripts @('scripts\Start-HyperWatch.ps1')
    $serviceSid=Get-HyperWatchTaskPrincipalSid -Task $runtimeTask
}
Assert-HyperWatchConfigExecutionTrust -Path $ConfigPath -ServiceSid $serviceSid
Import-HyperWatchLiteralEnvConfig -Path $ConfigPath | Out-Null
$env:HYPERWATCH_CONFIG_PATH=$ConfigPath
$DataPath=if($env:HYPERWATCH_DATA_DIR){[IO.Path]::GetFullPath([string]$env:HYPERWATCH_DATA_DIR)}else{Join-Path $InstallPath 'data'}
if(-not(Test-Path -LiteralPath $DataPath -PathType Container)){throw "HyperWatch data directory is missing: $DataPath"}
$ProgramData=[IO.Path]::GetFullPath([Environment]::GetFolderPath('CommonApplicationData'))
if([string]::IsNullOrWhiteSpace($ProgramData) -or -not(Test-Path -LiteralPath $ProgramData -PathType Container)){
    throw 'Windows ProgramData is unavailable for protected HyperWatch backup storage.'
}
$ComparableProgramData=Get-HyperWatchComparableExistingPath $ProgramData 'Windows ProgramData'
$ExpectedBackupRoot=[IO.Path]::GetFullPath((Join-Path $ComparableProgramData 'HyperWatch-Backups'))
$ComparableInstallPath=Get-HyperWatchComparableExistingPath $InstallPath 'InstallPath'
$ComparableDataPath=Get-HyperWatchComparableExistingPath $DataPath 'DataPath'
foreach($protectedPath in @(
    [pscustomobject]@{Path=$ComparableInstallPath;Label='InstallPath'},
    [pscustomobject]@{Path=$ComparableDataPath;Label='DataPath'}
)){
    if((Test-HyperWatchPathWithin $ExpectedBackupRoot ([string]$protectedPath.Path)) -or
       (Test-HyperWatchPathWithin ([string]$protectedPath.Path) $ExpectedBackupRoot)){
        throw "Protected HyperWatch backup root must not overlap $($protectedPath.Label)."
    }
}
if(-not $env:HYPERWATCH_NODE_EXE){throw 'HyperWatch backup requires the installed private Node runtime.'}
$node=[IO.Path]::GetFullPath([string]$env:HYPERWATCH_NODE_EXE)
$expectedNode=[IO.Path]::GetFullPath((Join-Path $InstallPath 'runtime\node\node.exe'))
if(-not $node.Equals($expectedNode,[StringComparison]::OrdinalIgnoreCase)){
    throw 'HyperWatch backup refuses a Node runtime outside the private installation.'
}
if(-not(Test-Path -LiteralPath $node -PathType Leaf)){throw 'Installed private Node runtime is missing.'}
Assert-HyperWatchSingleLinkRegularFile $node 'Installed private Node runtime'
$lifecycle=Join-Path $InstallPath 'scripts\hyperwatch-lifecycle.mjs'
if(-not(Test-Path -LiteralPath $lifecycle -PathType Leaf)){throw 'HyperWatch lifecycle script is missing.'}
Assert-HyperWatchSingleLinkRegularFile $lifecycle 'HyperWatch lifecycle script'

# Operator backups are recovery inputs, so their parent must never be writable by
# the collection runtime. Keep them in a protected ProgramData sibling instead of
# DataPath\backups, where parent DeleteChild rights could defeat child ACL hardening.
Assert-HyperWatchPathNoReparse $ProgramData 'Windows ProgramData'
Assert-HyperWatchPathNoReparse $ExpectedBackupRoot 'HyperWatch operator backup root'
$accessGroupRecoveryPath=Get-HyperWatchAccessGroupRecoveryPath -SetupStateRoot $SetupStateRoot -GroupSource ([string]$env:HYPERWATCH_GROUP_SOURCE)
Initialize-HyperWatchStateDirectory $ExpectedBackupRoot
Assert-HyperWatchPathNoReparse $ExpectedBackupRoot 'HyperWatch operator backup root'
$backupRootItem=Get-Item -LiteralPath $ExpectedBackupRoot -Force -ErrorAction Stop
if(-not $backupRootItem.PSIsContainer -or ($backupRootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
    throw 'HyperWatch operator backup root must be a regular directory.'
}
Assert-HyperWatchStateTree $ExpectedBackupRoot
Protect-HyperWatchBackupTree $ExpectedBackupRoot 'HyperWatch operator backup root'

$offlineLease=$null
$coreBefore=$null
$runtimeCaptured=$false
$runtimeReleased=$false
$backupFailure=$null
$previousAccessGroupState=$env:HYPERWATCH_ACCESS_GROUP_STATE_PATH
if($accessGroupRecoveryPath){
    $env:HYPERWATCH_ACCESS_GROUP_STATE_PATH=$accessGroupRecoveryPath
}
try {
    if(-not $Online){
        if($presentServices.Count -eq $serviceNames.Count){
            $null=Suspend-HyperWatchCoreForLifecycle -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -BeforeState ([ref]$coreBefore)
        }else{$HyperWatchLifecycleLease.CaptureRuntime()}
        $runtimeCaptured=$true
        $null=Enter-HyperWatchOffline -InstallPath $InstallPath -DataPath $DataPath -LeaseState ([ref]$offlineLease)
        Assert-HyperWatchOffline -Lease $offlineLease
    }
    $InstalledVersion=[string]((Get-Content (Join-Path $InstallPath 'package.json') -Raw | ConvertFrom-Json).version)
    $output=& $node $lifecycle backup $Reason $InstalledVersion $ExpectedBackupRoot
    if ($LASTEXITCODE -ne 0) { throw 'HyperWatch backup failed.' }
    $result=$output | ConvertFrom-Json
    if (-not $result.validation.ok) { throw 'HyperWatch backup validation failed.' }
    
    $BackupPath=[IO.Path]::GetFullPath([string]$result.backupDir)
    if([string]::IsNullOrWhiteSpace([string]$result.backupDir) -or
       -not(Test-HyperWatchPathWithin $BackupPath $ExpectedBackupRoot) -or
       $BackupPath.TrimEnd('\','/').Equals($ExpectedBackupRoot.TrimEnd('\','/'),[StringComparison]::OrdinalIgnoreCase)){
        throw 'HyperWatch backup returned a path outside the managed backup root.'
    }
    if(-not(Test-Path -LiteralPath $BackupPath -PathType Container)){throw 'HyperWatch backup directory is missing after creation.'}
    
    # Re-prove the completed backup beneath the pre-protected operator root before
    # returning it. The runtime never receives parent or child write/delete access.
    Protect-HyperWatchBackupTree $BackupPath 'HyperWatch backup'
    
    $protectedRaw=& $node $lifecycle validate-backup $BackupPath
    if($LASTEXITCODE -ne 0){throw 'Protected HyperWatch backup failed revalidation.'}
    $protected=$protectedRaw | ConvertFrom-Json
    if(-not $protected.ok){throw 'Protected HyperWatch backup validation did not pass.'}
    
    $originalManifestJson=$result.manifest | ConvertTo-Json -Depth 12 -Compress
    $protectedManifestJson=$protected.manifest | ConvertTo-Json -Depth 12 -Compress
    if($protectedManifestJson -ne $originalManifestJson){
        throw 'Protected HyperWatch backup manifest changed after initial validation.'
    }
    $result.validation=$protected
    $completedBackupResult=$result
    
} catch {
    $backupFailure=$_
    throw
} finally {
    $cleanupErrors=[Collections.Generic.List[Exception]]::new()
    try {
        # The original gateway owner must be able to reacquire the kernel
        # runtime lease when Core resumes. Setup intent remains held throughout.
        if($runtimeCaptured){
            try{
                $HyperWatchLifecycleLease.ReleaseForActivation()
                $runtimeCaptured=$false
                $runtimeReleased=$true
            }catch{$cleanupErrors.Add($_.Exception)}
        }
        if($offlineLease -and -not $offlineLease.Closed){
            try{Exit-HyperWatchOffline -Lease $offlineLease -KeepStopped:($runtimeCaptured)}
            catch{$cleanupErrors.Add($_.Exception)}
        }
        if($coreBefore -and $coreBefore.Running){
            $offlineClosed=($null -eq $offlineLease) -or
                ($offlineLease.ExitSucceeded -and
                 (-not $offlineLease.RuntimeTouched -or $offlineLease.RestorationCompleted))
            if($runtimeReleased -and $offlineClosed){
                try{Resume-HyperWatchCoreAfterLifecycle -Before $coreBefore -InstallPath $InstallPath}
                catch{$cleanupErrors.Add($_.Exception)}
            }else{
                # Do not activate against an unresolved native owner or failed
                # offline close. Keep the actual before-state with the error.
                $recovery=[InvalidOperationException]::new('HW_BACKUP_CORE_RECOVERY_REQUIRED')
                $recovery.Data['HyperWatch.CoreBeforeLifecycle']=$coreBefore
                $recovery.Data['HyperWatch.RuntimeReleased']=$runtimeReleased
                $recovery.Data['HyperWatch.OfflineClosed']=$offlineClosed
                $cleanupErrors.Add($recovery)
            }
        }
    }finally{
        try{
            if($null -eq $previousAccessGroupState){Remove-Item Env:\HYPERWATCH_ACCESS_GROUP_STATE_PATH -ErrorAction SilentlyContinue}
            else{$env:HYPERWATCH_ACCESS_GROUP_STATE_PATH=$previousAccessGroupState}
        }catch{$cleanupErrors.Add($_.Exception)}
    }
    if($cleanupErrors.Count){
        $failures=[Collections.Generic.List[Exception]]::new()
        if($backupFailure){$failures.Add($backupFailure.Exception)}
        foreach($failure in $cleanupErrors){$failures.Add($failure)}
        throw [AggregateException]::new('HW_BACKUP_CLEANUP_UNCONFIRMED',$failures.ToArray())
    }
}
} catch {
    $outerFailure=$_
    throw
} finally {
    try{$HyperWatchLifecycleLease.Dispose()}
    catch{
        if($outerFailure){
            throw [AggregateException]::new('HW_BACKUP_LIFECYCLE_CLOSE_FAILED',
                [Exception[]]@($outerFailure.Exception,$_.Exception))
        }
        throw
    }
}
# A backup is emitted only after runtime/offline/service and Setup custody close.
if($null -ne $completedBackupResult){$completedBackupResult | ConvertTo-Json -Depth 12 -Compress}
