# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)][string]$InstallPath,
    [Parameter(Mandatory=$true)][string]$ServiceUser,
    [ValidateSet('gmsa','service-account')]
    [string]$IdentityType = 'service-account',
    [string]$DataPath = '',
    [string]$ServicePasswordFile = '',
    [switch]$TestLocalSystem
)
$ErrorActionPreference='Stop'
$PowerShellExe=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$IcaclsExe=Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe'
$FsutilExe=Join-Path ([Environment]::GetFolderPath('System')) 'fsutil.exe'
if(-not(Test-Path -LiteralPath $PowerShellExe -PathType Leaf)){throw 'Windows PowerShell was not found in System32.'}
if(-not(Test-Path -LiteralPath $IcaclsExe -PathType Leaf)){throw 'icacls.exe was not found in System32.'}
if(-not(Test-Path -LiteralPath $FsutilExe -PathType Leaf)){throw 'fsutil.exe was not found in System32.'}

function Test-HyperWatchPathWithin([string]$Candidate,[string]$Parent) {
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

function Assert-HyperWatchSafeManagedPath([string]$Path,[string]$Label) {
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    if($full.TrimEnd('\','/').Equals($root.TrimEnd('\','/'),[StringComparison]::OrdinalIgnoreCase)){throw "$Label cannot be a drive root."}
    $windowsRoot=[IO.Path]::GetFullPath([Environment]::GetFolderPath('Windows'))
    if(Test-HyperWatchPathWithin $full $windowsRoot){throw "$Label cannot be inside the Windows directory."}
    $current=$full
    while($current -and -not $current.Equals($root,[StringComparison]::OrdinalIgnoreCase)){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "$Label cannot traverse an existing reparse point or junction: $current"}
        }
        $parent=Split-Path -Parent $current
        if(-not $parent -or $parent.Equals($current,[StringComparison]::OrdinalIgnoreCase)){break}
        $current=$parent
    }
}

function Assert-HyperWatchSingleLinkRegularFile([string]$Path,[string]$Label) {
    Assert-HyperWatchSafeManagedPath $Path $Label
    if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){throw "$Label is missing: $Path"}
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "$Label must not be a reparse point: $Path"}
    $links=@(& $FsutilExe hardlink list $Path 2>$null | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if($LASTEXITCODE -ne 0){throw "$Label hard-link identity could not be proven: $Path"}
    if($links.Count -ne 1){throw "$Label must be a single-link regular file: $Path"}
}

function Remove-HyperWatchCreatedDirectory([string]$Path,[string]$Label) {
    if([string]::IsNullOrWhiteSpace($Path) -or -not(Test-Path -LiteralPath $Path)){ return }
    Assert-HyperWatchSafeManagedPath $Path $Label
    $root=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
        throw "$Label is no longer a regular directory; refusing recursive rollback deletion."
    }
    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([string]$root.FullName)
    while($pending.Count -gt 0){
        $current=$pending.Pop()
        foreach($item in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "$Label contains a reparse point or junction; refusing recursive rollback deletion: $($item.FullName)"
            }
            if($item.PSIsContainer){ $pending.Push([string]$item.FullName) }
        }
    }
    Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
    if(Test-Path -LiteralPath $Path){ throw "$Label remained present after rollback deletion." }
}

function Assert-HyperWatchConfigExecutionTrust {
    param(
        [string]$Path,
        [string]$ServiceSid,
        [ValidateSet('Config','Application')][string]$Kind='Config',
        [string]$Label='HyperWatch config'
    )
    [void][System.Security.Principal.SecurityIdentifier]::new($ServiceSid)
    $systemSid='S-1-5-18'
    $adminsSid='S-1-5-32-544'
    $allowed=@($systemSid,$adminsSid,$ServiceSid | Select-Object -Unique)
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

    $seen=@{}
    $dangerous=[System.Security.AccessControl.FileSystemRights]::Write -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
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
        } elseif(($rule.FileSystemRights -band $dangerous) -ne 0) {
            throw "$Label grants mutable access to collection SID $sid."
        } else {
            $required=$(if($Kind -eq 'Application'){
                [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
            }else{
                [System.Security.AccessControl.FileSystemRights]::Read
            })
            if(($rule.FileSystemRights -band $required) -ne $required) {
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

function Set-HyperWatchExactRuntimeAcl {
    param(
        [string]$Path,
        [string]$ServiceSid,
        [ValidateSet('Config','MutableDirectory')][string]$Kind
    )
    [void][System.Security.Principal.SecurityIdentifier]::new($ServiceSid)
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($Kind -eq 'Config' -and $item.PSIsContainer){throw 'Config ACL target must be a file.'}
    if($Kind -eq 'MutableDirectory' -and -not $item.PSIsContainer){throw 'Mutable runtime ACL target must be a directory.'}

    $systemSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-18'
    $adminsSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $serviceSecuritySid=[System.Security.Principal.SecurityIdentifier]$ServiceSid
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }
    $acl.SetOwner($adminsSid)

    $inheritance=$(if($Kind -eq 'MutableDirectory'){
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    }else{
        [System.Security.AccessControl.InheritanceFlags]::None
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
        $serviceRights=$(if($Kind -eq 'Config'){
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
        if($sid -in @('S-1-5-18','S-1-5-32-544')){
            if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl){
                throw "Managed ACL does not grant FullControl to trusted SID $sid on $Path"
            }
        }else{
            $requiredServiceRights=$(if($Kind -eq 'Config'){
                [System.Security.AccessControl.FileSystemRights]::Read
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

function Get-HyperWatchProtectedCredential {
    param([string]$Path,[string]$UserName)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }

    $full=[IO.Path]::GetFullPath($Path)
    $expectedRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
    $actualRoot=[IO.Path]::GetFullPath((Split-Path -Parent $full)).TrimEnd('\','/')
    $leaf=Split-Path -Leaf $full
    if (
        -not $actualRoot.Equals($expectedRoot,[StringComparison]::OrdinalIgnoreCase) -or
        $leaf -notmatch '^HyperWatch\.Setup\.[0-9a-fA-F]{32}\.cred$'

    ) {
        throw 'Protected service-account credential file is outside the installer-owned temporary handoff boundary.'
    }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw 'Protected service-account credential file was not found.'
    }
    $item=Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Protected service-account credential file must not be a reparse point.'
    }
    if ($item.Length -le 0 -or $item.Length -gt 16384) {
        throw 'Protected service-account credential file has an invalid size.'
    }

    $protectedBytes=[IO.File]::ReadAllBytes($full)
    try {
        Remove-Item -LiteralPath $full -Force -ErrorAction Stop
        if(Test-Path -LiteralPath $full -PathType Leaf){
            throw 'Protected service-account credential file could not be consumed securely.'
        }
    } catch {
        if($protectedBytes){[Array]::Clear($protectedBytes,0,$protectedBytes.Length)}
        throw "Protected service-account credential file could not be consumed securely: $($_.Exception.Message)"
    }

    $plainBytes=$null
    $plainText=$null
    try {
        $entropy=[Text.Encoding]::UTF8.GetBytes('HyperWatch.Setup.1.2')
        $plainBytes=[System.Security.Cryptography.ProtectedData]::Unprotect(
            $protectedBytes,
            $entropy,
            [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        )
        if (-not $plainBytes -or $plainBytes.Length -gt 8192) {
            throw 'Protected service-account credential payload is invalid.'
        }
        $plainText=[Text.Encoding]::UTF8.GetString($plainBytes)
        if ([string]::IsNullOrEmpty($plainText) -or $plainText.Length -gt 1024 -or $plainText.Contains([char]0)) {
            throw 'Protected service-account password is invalid.'
        }
        $secure=ConvertTo-SecureString -String $plainText -AsPlainText -Force
        return [System.Management.Automation.PSCredential]::new($UserName,$secure)
    } catch {
        throw "Protected service-account credential could not be decrypted for the current setup user: $($_.Exception.Message)"
    } finally {
        if($plainBytes){[Array]::Clear($plainBytes,0,$plainBytes.Length)}
        if($protectedBytes){[Array]::Clear($protectedBytes,0,$protectedBytes.Length)}
        $plainText=$null
    }
}

$InstallPath=[IO.Path]::GetFullPath($InstallPath)
Assert-HyperWatchDedicatedManagedRoot $InstallPath 'InstallPath'
Assert-HyperWatchSafeManagedPath $InstallPath 'InstallPath'
if(-not(Test-Path -LiteralPath $InstallPath -PathType Container)){throw "HyperWatch install directory is missing: $InstallPath"}
$InstallPath=[IO.Path]::GetFullPath([string](Get-Item -LiteralPath $InstallPath -Force -ErrorAction Stop).FullName)
Assert-HyperWatchDedicatedManagedRoot $InstallPath 'InstallPath'
Assert-HyperWatchSafeManagedPath $InstallPath 'InstallPath'
$ExpectedSelf = Join-Path $InstallPath 'scripts\Install-HyperWatchTask.ps1'
$StartScript = Join-Path $InstallPath 'scripts\Start-HyperWatch.ps1'
$IdentityHelperScript = Join-Path $InstallPath 'scripts\Manage-HyperWatchCollectionIdentity.ps1'
$HyperWatchConfigModule = Join-Path $InstallPath 'scripts\HyperWatch.Config.psm1'
$ConfigPath = Join-Path $InstallPath 'config\hyperwatch.env.ps1'
if(-not [IO.Path]::GetFullPath([string]$PSCommandPath).Equals([IO.Path]::GetFullPath($ExpectedSelf),[StringComparison]::OrdinalIgnoreCase)){
    throw 'Install-HyperWatchTask.ps1 must run from the declared HyperWatch installation tree.'
}
$TaskName = 'HyperWatch'
$IdentityHelperTaskName = 'HyperWatch Identity Helper'
$TaskPath = '\'

Assert-HyperWatchSingleLinkRegularFile $ExpectedSelf 'HyperWatch task installer'
Assert-HyperWatchSingleLinkRegularFile $StartScript 'HyperWatch start script'
Assert-HyperWatchSingleLinkRegularFile $IdentityHelperScript 'HyperWatch identity helper script'
Assert-HyperWatchSingleLinkRegularFile $HyperWatchConfigModule 'HyperWatch literal config loader'
Assert-HyperWatchSingleLinkRegularFile $ConfigPath 'HyperWatch config'

if ([string]::IsNullOrWhiteSpace($ServiceUser) -or $ServiceUser.Length -gt 256 -or $ServiceUser -match '[\r\n\0]') {
    throw 'HyperWatch service identity is invalid.'
}
try {
    $ServiceSid = if ($ServiceUser -in @('SYSTEM','NT AUTHORITY\SYSTEM')) {
        'S-1-5-18'
    } else {
        ([System.Security.Principal.NTAccount]::new($ServiceUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
} catch {
    throw "HyperWatch service identity could not be resolved to a SID: $($_.Exception.Message)"
}
$ServiceAclPrincipal='*'+$ServiceSid
$ConfigAclGrant=('{0}:(R)' -f $ServiceAclPrincipal)
$MutableDirectoryAclGrant=('{0}:(OI)(CI)(M)' -f $ServiceAclPrincipal)
Assert-HyperWatchConfigExecutionTrust -Path $InstallPath -ServiceSid $ServiceSid -Kind Application -Label 'HyperWatch application directory'
foreach($executable in @(
    @($ExpectedSelf,'HyperWatch task installer'),
    @($StartScript,'HyperWatch start script'),
    @($IdentityHelperScript,'HyperWatch identity helper script'),
    @($HyperWatchConfigModule,'HyperWatch literal config loader')
)){
    Assert-HyperWatchConfigExecutionTrust -Path ([string]$executable[0]) -ServiceSid $ServiceSid -Kind Application -Label ([string]$executable[1])
}
Assert-HyperWatchConfigExecutionTrust -Path $ConfigPath -ServiceSid $ServiceSid -Kind Config -Label 'HyperWatch config'
Import-Module $HyperWatchConfigModule -Force -ErrorAction Stop

Import-HyperWatchLiteralEnvConfig -Path $ConfigPath | Out-Null
if(-not $env:HYPERWATCH_DATA_DIR){throw 'Production config must identify the HyperWatch data directory.'}
$ConfiguredDataPath=[IO.Path]::GetFullPath([string]$env:HYPERWATCH_DATA_DIR)
if($DataPath){
    $RequestedDataPath=[IO.Path]::GetFullPath($DataPath)
    if(-not $RequestedDataPath.Equals($ConfiguredDataPath,[StringComparison]::OrdinalIgnoreCase)){
        throw 'DataPath does not match HYPERWATCH_DATA_DIR in the installed production config.'
    }
}
$DataPath=$ConfiguredDataPath
$ConfiguredLogPath=if($env:HYPERWATCH_LOG_DIR){
    [IO.Path]::GetFullPath([string]$env:HYPERWATCH_LOG_DIR)
}else{
    Join-Path $ConfiguredDataPath 'logs'
}
if(-not $env:HYPERWATCH_NODE_EXE){throw 'Production config must identify the private HyperWatch Node runtime.'}
$NodeExe=[IO.Path]::GetFullPath([string]$env:HYPERWATCH_NODE_EXE)
$ExpectedNode=[IO.Path]::GetFullPath((Join-Path $InstallPath 'runtime\node\node.exe'))
if(-not $NodeExe.Equals($ExpectedNode,[StringComparison]::OrdinalIgnoreCase)){throw 'Production task refuses a Node runtime outside the private HyperWatch installation.'}
Assert-HyperWatchSingleLinkRegularFile $NodeExe 'Private Node.js executable'
Assert-HyperWatchConfigExecutionTrust -Path $NodeExe -ServiceSid $ServiceSid -Kind Application -Label 'Private Node.js executable'
$OfflineModule=Join-Path $InstallPath 'scripts\HyperWatch.Offline.psm1'
Assert-HyperWatchSingleLinkRegularFile $OfflineModule 'HyperWatch offline lifecycle module'
Assert-HyperWatchConfigExecutionTrust -Path $OfflineModule -ServiceSid $ServiceSid -Kind Application -Label 'HyperWatch offline lifecycle module'
Import-Module $OfflineModule -Force -ErrorAction Stop

$IdentityPipeName = if ($env:HYPERWATCH_IDENTITY_PIPE_NAME) { [string]$env:HYPERWATCH_IDENTITY_PIPE_NAME } else { 'HyperWatchCollectionIdentity' }
if ($IdentityPipeName -notmatch '^[A-Za-z0-9._-]{1,120}$') { throw 'HYPERWATCH_IDENTITY_PIPE_NAME is invalid.' }

# Resolve and validate the task identity before creating directories or changing ACLs.
# Credential/principal failures must leave the filesystem untouched.
$TaskPrincipal=$null
$TaskCredential=$null
if ($TestLocalSystem) {
    if ($env:HYPERWATCH_INSTALL_TEST_MODE -ne 'true') {
        throw 'TestLocalSystem is available only when HYPERWATCH_INSTALL_TEST_MODE=true.'
    }
    if ($ServiceUser -notin @('SYSTEM','NT AUTHORITY\SYSTEM')) {
        throw 'TestLocalSystem requires ServiceUser SYSTEM or NT AUTHORITY\SYSTEM.'
    }
    $TaskPrincipal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
}
elseif ($IdentityType -eq 'gmsa') {
    if (-not $ServiceUser.EndsWith('$')) { throw 'A gMSA service identity must end with $.' }
    $testAdServiceAccount=Get-Command Test-ADServiceAccount -ErrorAction SilentlyContinue
    if ($testAdServiceAccount) {
        $leaf=($ServiceUser -split '\\')[-1].TrimEnd('$')
        if (-not (Test-ADServiceAccount -Identity $leaf -ErrorAction Stop)) {
            throw "This host cannot retrieve the managed password for gMSA $ServiceUser."
        }
    }
    $TaskPrincipal=New-ScheduledTaskPrincipal -UserId $ServiceUser -LogonType Password -RunLevel Highest
}
else {
    if ($ServiceUser.EndsWith('$')) { throw 'Use -IdentityType gmsa for an account name ending with $.' }
    $TaskCredential=if($ServicePasswordFile){
        Get-HyperWatchProtectedCredential -Path $ServicePasswordFile -UserName $ServiceUser
    }else{
        Get-Credential -UserName $ServiceUser -Message 'Credential used to run HyperWatch'
    }
    try {
        $credentialSid=([System.Security.Principal.NTAccount]::new([string]$TaskCredential.UserName)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($credentialSid -ne $ServiceSid) {
            throw 'The supplied credential resolves to a different SID than the selected HyperWatch service identity.'
        }
    } catch {
        if($TaskCredential){
            try { $TaskCredential.Password.Dispose() } catch {}
        }
        $TaskCredential=$null
        throw
    }
}

# Never overwrite an existing root task. The parent installer also preflights
# these names, but this subordinate script must remain safe if called directly and
# must close the race between parent preflight and task registration.
foreach($managedTaskName in @($TaskName,$IdentityHelperTaskName)){
    if(Get-ScheduledTask -TaskName $managedTaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue){
        if($TaskCredential){
            try { $TaskCredential.Password.Dispose() } catch {}
            $TaskCredential=$null
        }
        throw "Managed runtime task already exists: $managedTaskName. Refusing to overwrite it."
    }
}

$DataPathExisted=$false
$LogPathExisted=$false
$DataPathCreated=$false
$LogPathCreated=$false
$DataAclBefore=$null
$LogAclBefore=$null
$ConfigAclBefore=$null
$runtimeTaskCreated=$false
$helperTaskCreated=$false
$knownProcesses=@{}

try {
$DataPath=[IO.Path]::GetFullPath($DataPath)
Assert-HyperWatchDedicatedManagedRoot $DataPath 'DataPath'
Assert-HyperWatchSafeManagedPath $DataPath 'DataPath'
if((Test-HyperWatchPathWithin $DataPath $InstallPath) -or (Test-HyperWatchPathWithin $InstallPath $DataPath)){
    throw 'InstallPath and DataPath must be separate, non-overlapping directories.'
}
if((Test-Path -LiteralPath $DataPath) -and -not(Test-Path -LiteralPath $DataPath -PathType Container)){
    throw 'DataPath exists but is not a directory.'
}
$DataPathExisted=Test-Path -LiteralPath $DataPath -PathType Container
$DataAclBefore=if($DataPathExisted){Get-Acl -LiteralPath $DataPath -ErrorAction Stop}else{$null}
if (-not $DataPathExisted) {
    New-Item -ItemType Directory -Path $DataPath -ErrorAction Stop | Out-Null
    $DataPathCreated=$true
}
Assert-HyperWatchSafeManagedPath $DataPath 'DataPath'
$DataPath=[IO.Path]::GetFullPath([string](Get-Item -LiteralPath $DataPath -Force -ErrorAction Stop).FullName)
Assert-HyperWatchDedicatedManagedRoot $DataPath 'DataPath'
Assert-HyperWatchSafeManagedPath $DataPath 'DataPath'
if((Test-HyperWatchPathWithin $DataPath $InstallPath) -or (Test-HyperWatchPathWithin $InstallPath $DataPath)){
    throw 'Resolved InstallPath and DataPath must remain separate, non-overlapping directories.'
}

$LogPath=[IO.Path]::GetFullPath($ConfiguredLogPath)
Assert-HyperWatchDedicatedManagedRoot $LogPath 'LogPath'
Assert-HyperWatchSafeManagedPath $LogPath 'LogPath'
if((Test-HyperWatchPathWithin $LogPath $InstallPath) -or (Test-HyperWatchPathWithin $InstallPath $LogPath)){
    throw 'InstallPath and LogPath must be separate, non-overlapping paths.'
}
if((Test-HyperWatchPathWithin $DataPath $LogPath) -and -not $LogPath.Equals($DataPath,[StringComparison]::OrdinalIgnoreCase)){
    throw 'LogPath must not contain DataPath; refusing to harden a broader parent directory.'
}
if((Test-Path -LiteralPath $LogPath) -and -not(Test-Path -LiteralPath $LogPath -PathType Container)){
    throw 'LogPath exists but is not a directory.'
}
$LogPathExisted=Test-Path -LiteralPath $LogPath -PathType Container
$LogAclBefore=if($LogPathExisted -and -not $LogPath.Equals($DataPath,[StringComparison]::OrdinalIgnoreCase)){Get-Acl -LiteralPath $LogPath -ErrorAction Stop}else{$null}
if (-not $LogPathExisted) {
    New-Item -ItemType Directory -Path $LogPath -ErrorAction Stop | Out-Null
    $LogPathCreated=$true
}
Assert-HyperWatchSafeManagedPath $LogPath 'LogPath'
$LogPath=[IO.Path]::GetFullPath([string](Get-Item -LiteralPath $LogPath -Force -ErrorAction Stop).FullName)
Assert-HyperWatchDedicatedManagedRoot $LogPath 'LogPath'
Assert-HyperWatchSafeManagedPath $LogPath 'LogPath'
if((Test-HyperWatchPathWithin $LogPath $InstallPath) -or (Test-HyperWatchPathWithin $InstallPath $LogPath)){
    throw 'Resolved InstallPath and LogPath must remain separate, non-overlapping paths.'
}
if((Test-HyperWatchPathWithin $DataPath $LogPath) -and -not $LogPath.Equals($DataPath,[StringComparison]::OrdinalIgnoreCase)){
    throw 'Resolved LogPath must not contain DataPath; refusing to harden a broader parent directory.'
}

$ConfigAclBefore=Get-Acl -LiteralPath $ConfigPath -ErrorAction Stop
$preexistingManaged=@(Find-HyperWatchManagedProcess -InstallPath $InstallPath -Known $knownProcesses)
if($preexistingManaged.Count){
    throw 'A HyperWatch managed process is already running without the managed task boundary; direct task installation is refused.'
}

Set-HyperWatchExactRuntimeAcl -Path $ConfigPath -ServiceSid $ServiceSid -Kind Config
Set-HyperWatchExactRuntimeAcl -Path $DataPath -ServiceSid $ServiceSid -Kind MutableDirectory

if ($LogPath -ne $DataPath -and -not $LogPath.StartsWith($DataPath + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
    Set-HyperWatchExactRuntimeAcl -Path $LogPath -ServiceSid $ServiceSid -Kind MutableDirectory
}

$ActionArguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $StartScript
$action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $ActionArguments
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew

if ($TaskPrincipal) {
    Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Action $action -Trigger $trigger -Settings $settings -Principal $TaskPrincipal | Out-Null
}
else {
    try {
        $credentialPassword=$TaskCredential.GetNetworkCredential().Password
        Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Action $action -Trigger $trigger -Settings $settings -User $TaskCredential.UserName -Password $credentialPassword -RunLevel Highest | Out-Null
    } finally {
        $credentialPassword=$null
        if($TaskCredential){
            try { $TaskCredential.Password.Dispose() } catch {}
        }
        $TaskCredential=$null
    }
}
$runtimeTaskCreated=$true

$HelperArguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Mode Server -TaskName "{1}" -PipeName "{2}" -ConfigPath "{3}" -DataPath "{4}" -LogPath "{5}"' -f $IdentityHelperScript,$TaskName,$IdentityPipeName,$ConfigPath,$DataPath,$LogPath
$helperAction = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $HelperArguments
$helperPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$helperSettings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $IdentityHelperTaskName -TaskPath $TaskPath -Action $helperAction -Trigger $trigger -Settings $helperSettings -Principal $helperPrincipal | Out-Null
$helperTaskCreated=$true

Start-ScheduledTask -TaskName $IdentityHelperTaskName -TaskPath $TaskPath
Start-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath
Start-Sleep -Milliseconds 250
$null=@(Find-HyperWatchManagedProcess -InstallPath $InstallPath -Known $knownProcesses)
Start-Sleep -Milliseconds 1750

$task = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop
$taskInfo = Get-ScheduledTaskInfo -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop
try {
    $registeredSid=([System.Security.Principal.NTAccount]::new([string]$task.Principal.UserId)).Translate([System.Security.Principal.SecurityIdentifier]).Value
} catch {
    throw "HyperWatch scheduled task principal could not be resolved after registration: $($_.Exception.Message)"
}
if($registeredSid -ne $ServiceSid){
    throw "HyperWatch scheduled task principal SID does not match the selected service identity. Expected=$ServiceSid Actual=$registeredSid"
}
if ($task.State -eq 'Disabled') { throw 'HyperWatch scheduled task is disabled after installation.' }
if ($task.State -ne 'Running') {
    throw "HyperWatch scheduled task did not remain running after startup. State: $($task.State). LastTaskResult: $($taskInfo.LastTaskResult). Check the HyperWatch bootstrap log."
}

$helperTask = Get-ScheduledTask -TaskName $IdentityHelperTaskName -TaskPath $TaskPath -ErrorAction Stop
$helperInfo = Get-ScheduledTaskInfo -TaskName $IdentityHelperTaskName -TaskPath $TaskPath -ErrorAction Stop
try {
    $helperSid=([System.Security.Principal.NTAccount]::new([string]$helperTask.Principal.UserId)).Translate([System.Security.Principal.SecurityIdentifier]).Value
} catch {
    throw "HyperWatch Identity Helper principal could not be resolved after registration: $($_.Exception.Message)"
}
if($helperSid -ne 'S-1-5-18'){ throw 'HyperWatch Identity Helper is not registered as LocalSystem.' }
if ($helperTask.State -eq 'Disabled') { throw 'HyperWatch Identity Helper scheduled task is disabled after installation.' }
if ($helperTask.State -ne 'Running') {
    throw "HyperWatch Identity Helper did not remain running after startup. State: $($helperTask.State). LastTaskResult: $($helperInfo.LastTaskResult)."
}
}
catch {
    $failure=$_.Exception
    $rollbackFailures=@()

    # Stop only installation-owned tasks/processes created by this invocation.
    foreach($entry in @(
        [pscustomobject]@{Name=$IdentityHelperTaskName;Created=$helperTaskCreated;ExpectedSid='S-1-5-18';Allowed=@('scripts\Manage-HyperWatchCollectionIdentity.ps1')},
        [pscustomobject]@{Name=$TaskName;Created=$runtimeTaskCreated;ExpectedSid=$ServiceSid;Allowed=@('scripts\Start-HyperWatch.ps1')}
    )){
        if(-not $entry.Created){continue}
        try {
            $owned=Get-ScheduledTask -TaskName $entry.Name -TaskPath $TaskPath -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $owned -InstallPath $InstallPath -AllowedRelativeScripts $entry.Allowed
            $ownedSid=Get-HyperWatchTaskPrincipalSid -Task $owned
            if($ownedSid -ne [string]$entry.ExpectedSid){throw "Task principal changed before rollback."}
            if($owned.State -in @('Running','Queued')){Stop-ScheduledTask -TaskName $entry.Name -TaskPath $TaskPath -ErrorAction Stop}
        } catch {
            $rollbackFailures += "Failed to stop owned task $($entry.Name): $($_.Exception.Message)"
        }
    }

    try { Stop-HyperWatchManagedProcess -InstallPath $InstallPath -Known $knownProcesses }
    catch { $rollbackFailures += "Failed to stop managed child processes: $($_.Exception.Message)" }

    foreach($entry in @(
        [pscustomobject]@{Name=$IdentityHelperTaskName;Created=$helperTaskCreated;ExpectedSid='S-1-5-18';Allowed=@('scripts\Manage-HyperWatchCollectionIdentity.ps1')},
        [pscustomobject]@{Name=$TaskName;Created=$runtimeTaskCreated;ExpectedSid=$ServiceSid;Allowed=@('scripts\Start-HyperWatch.ps1')}
    )){
        if(-not $entry.Created){continue}
        try {
            $owned=Get-ScheduledTask -TaskName $entry.Name -TaskPath $TaskPath -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $owned -InstallPath $InstallPath -AllowedRelativeScripts $entry.Allowed
            $ownedSid=Get-HyperWatchTaskPrincipalSid -Task $owned
            if($ownedSid -ne [string]$entry.ExpectedSid){throw "Task principal changed before rollback."}
            Unregister-ScheduledTask -TaskName $entry.Name -TaskPath $TaskPath -Confirm:$false -ErrorAction Stop
            if(Get-ScheduledTask -TaskName $entry.Name -TaskPath $TaskPath -ErrorAction SilentlyContinue){throw 'task remained registered'}
        } catch {
            $rollbackFailures += "Failed to unregister owned task $($entry.Name): $($_.Exception.Message)"
        }
    }

    if($ConfigAclBefore){
        try { Set-Acl -LiteralPath $ConfigPath -AclObject $ConfigAclBefore -ErrorAction Stop }
        catch { $rollbackFailures += "Failed to restore config ACL: $($_.Exception.Message)" }
    }

    if($DataPathExisted -and $DataPath){
        try { Set-Acl -LiteralPath $DataPath -AclObject $DataAclBefore -ErrorAction Stop }
        catch { $rollbackFailures += "Failed to restore data-directory ACL: $($_.Exception.Message)" }
    }
    if($LogPathExisted -and $LogPath -and $LogAclBefore){
        try { Set-Acl -LiteralPath $LogPath -AclObject $LogAclBefore -ErrorAction Stop }
        catch { $rollbackFailures += "Failed to restore log-directory ACL: $($_.Exception.Message)" }
    }

    $logInsideData=$false
    if($LogPath -and $DataPath){
        $logInsideData=$LogPath.Equals($DataPath,[StringComparison]::OrdinalIgnoreCase) -or
            $LogPath.StartsWith($DataPath+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
    }
    if($LogPathCreated -and (-not $logInsideData -or -not $DataPathCreated)){
        # Remove only a log directory whose creation this transaction actually
        # completed. A raced foreign path is never inferred to be ours.
        try { Remove-HyperWatchCreatedDirectory -Path $LogPath -Label 'Direct task installer rollback log directory' }
        catch { $rollbackFailures += "Failed to remove newly created log directory: $($_.Exception.Message)" }
    }
    if($DataPathCreated){
        try { Remove-HyperWatchCreatedDirectory -Path $DataPath -Label 'Direct task installer rollback data directory' }
        catch { $rollbackFailures += "Failed to remove newly created data directory: $($_.Exception.Message)" }
    }

    if($TaskCredential){
        try { $TaskCredential.Password.Dispose() } catch {}
        $TaskCredential=$null
    }
    if($rollbackFailures.Count){
        throw ("HyperWatch task installation failed and direct-call rollback was incomplete: " + ($rollbackFailures -join ' | ') + ". Original: " + $failure.Message)
    }
    throw $failure
}

Write-Host 'HyperWatch scheduled tasks installed and verified running.'
Write-Host "Collection identity: $ServiceUser ($IdentityType$(if ($TestLocalSystem) { ', CI test LocalSystem surrogate' } else { '' }))"
Write-Host "Identity helper: LocalSystem / \\.\pipe\$IdentityPipeName"
Write-Host "Node: $NodeExe"
Write-Host "Data: $DataPath"
Write-Host "Logs: $LogPath"
Write-Host 'Config, data, and log ACLs were restricted to the collection identity, SYSTEM, and local Administrators.'
