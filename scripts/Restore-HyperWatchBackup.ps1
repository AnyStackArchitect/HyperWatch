# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)][string]$BackupPath,
    [string]$InstallPath = 'C:\Program Files\HyperWatch',
    [string]$SetupStateRoot = '',
    [switch]$ExternalBootstrapReady
)
$ErrorActionPreference='Stop'
$HyperWatchConfigModule=Join-Path $PSScriptRoot 'HyperWatch.Config.psm1'
if(-not(Test-Path -LiteralPath $HyperWatchConfigModule -PathType Leaf)){throw 'HyperWatch literal config loader is missing.'}
Import-Module $HyperWatchConfigModule -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Lifecycle.psm1') -ErrorAction Stop
$HyperWatchLifecycleLease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath -Action 'Restore' -IntentOnly
$RestoreStagingRoot=$null
$RestoreStagingPath=$null
try {
$PowerShellExe=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$IcaclsExe=Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe'
$FsutilExe=Join-Path ([Environment]::GetFolderPath('System')) 'fsutil.exe'
if(-not(Test-Path -LiteralPath $PowerShellExe -PathType Leaf)){throw 'Windows PowerShell was not found in System32.'}
if(-not(Test-Path -LiteralPath $IcaclsExe -PathType Leaf)){throw 'icacls.exe was not found in System32.'}
if(-not(Test-Path -LiteralPath $FsutilExe -PathType Leaf)){throw 'fsutil.exe was not found in System32.'}

function Set-HyperWatchExactRestoredConfigAcl([string]$Path,[string]$CoreServiceSid) {
    # Restore replaces a file through a temporary copy. On Windows this can
    # inherit the config directory ACL, which also grants Collector execution.
    # Re-establish the original Core-only file boundary while the offline
    # service lease is held; never relax the initial pre-restore trust check.
    Assert-HyperWatchSingleLinkRegularFile $Path 'HyperWatch restored configuration'
    $coreSid=[System.Security.Principal.SecurityIdentifier]::new($CoreServiceSid)
    $systemSid=[System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $adminsSid=[System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }
    $acl.SetOwner($adminsSid)
    $entries=@(
        [pscustomobject]@{Sid=$systemSid;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$adminsSid;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl}
    )
    if($CoreServiceSid -notin @('S-1-5-18','S-1-5-32-544')){
        $entries+= [pscustomobject]@{Sid=$coreSid;Rights=[System.Security.AccessControl.FileSystemRights]::Read}
    }
    foreach($entry in $entries){
        $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    Assert-HyperWatchConfigExecutionTrust -Path $Path -ServiceSid $CoreServiceSid
    $verified=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $allowed=@('S-1-5-18','S-1-5-32-544',$CoreServiceSid) | Select-Object -Unique
    $actual=@($verified.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))
    if(-not $verified.AreAccessRulesProtected -or $actual.Count -ne $allowed.Count){
        throw 'Restored config ACL does not contain exactly the hardened Core-only principals.'
    }
    foreach($rule in $actual){
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or
           $rule.IdentityReference.Value -notin $allowed -or
           $rule.IsInherited -or
           $rule.InheritanceFlags -ne [System.Security.AccessControl.InheritanceFlags]::None){
            throw 'Restored config ACL contains unexpected or inherited access.'
        }
    }
}

function Test-HyperWatchPathWithin([string]$Candidate,[string]$Parent) {
    $candidatePath=[IO.Path]::GetFullPath($Candidate).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    $parentPath=[IO.Path]::GetFullPath($Parent).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    return $candidatePath.Equals($parentPath,[StringComparison]::OrdinalIgnoreCase) -or
        $candidatePath.StartsWith($parentPath+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
}
function Assert-HyperWatchSafeManagedPath([string]$Path,[string]$Label) {
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    if($full.TrimEnd('\','/').Equals($root.TrimEnd('\','/'),[StringComparison]::OrdinalIgnoreCase)) { throw "$Label cannot be a drive root." }
    $windowsRoot=[IO.Path]::GetFullPath([Environment]::GetFolderPath('Windows'))
    if(Test-HyperWatchPathWithin $full $windowsRoot) { throw "$Label cannot be inside the Windows directory." }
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
    Assert-HyperWatchSafeManagedPath $Path $Label
    if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){throw "$Label is missing: $Path"}
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "$Label must not be a reparse point: $Path"}
    $links=@(& $FsutilExe hardlink list $Path 2>$null | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if($LASTEXITCODE -ne 0){throw "$Label hard-link identity could not be proven: $Path"}
    if($links.Count -ne 1){throw "$Label must be a single-link regular file: $Path"}
}

function Copy-HyperWatchBoundedRestoreFile {
    param(
        [string]$Source,
        [string]$Destination,
        [string]$Label,
        [int64]$MaximumBytes,
        [ref]$FileCount,
        [ref]$AggregateBytes
    )
    if($MaximumBytes -lt 1){throw "$Label has an invalid copy budget."}
    if(([int64]$FileCount.Value + 1) -gt 10000){throw 'Backup exceeds the 10000-file restore limit.'}
    Assert-HyperWatchSingleLinkRegularFile $Source $Label
    if(Test-Path -LiteralPath $Destination){throw "$Label staging destination already exists."}
    $sourceStream=[IO.File]::Open($Source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if($sourceStream.Length -gt $MaximumBytes){throw "$Label exceeds its $MaximumBytes-byte restore limit."}
        if(([int64]$AggregateBytes.Value + $sourceStream.Length) -gt 1116691496960){
            throw 'Backup exceeds the 1116691496960-byte aggregate restore limit.'
        }
        # The protected copy lives on the ProgramData volume. Keep 512 MB free
        # there so a large backup cannot fill the system drive.
        $stagingDrive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Destination)))
        if(-not $stagingDrive.IsReady -or $stagingDrive.AvailableFreeSpace -lt ($sourceStream.Length + 536870912)){
            throw "Not enough free space on $($stagingDrive.Name) to stage $Label for restore. Free at least $([math]::Ceiling(($sourceStream.Length + 536870912)/1MB)) MB and try again."
        }
        $destinationStream=[IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            $buffer=[byte[]]::new(262144)
            [int64]$copied=0
            while(($read=$sourceStream.Read($buffer,0,$buffer.Length)) -gt 0){
                $copied+=$read
                if($copied -gt $MaximumBytes -or ([int64]$AggregateBytes.Value + $copied) -gt 1116691496960){
                    throw "$Label changed beyond its bounded restore budget while being copied."
                }
                $destinationStream.Write($buffer,0,$read)
            }
            $destinationStream.Flush($true)
        } finally { $destinationStream.Dispose() }
    } catch {
        if(Test-Path -LiteralPath $Destination){Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue}
        throw
    } finally { $sourceStream.Dispose() }
    $adminsSid=[System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $acl=[System.Security.AccessControl.FileSecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($adminsSid)
    foreach($sidValue in @('S-1-5-18','S-1-5-32-544')){
        $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
            [System.Security.Principal.SecurityIdentifier]::new($sidValue),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Destination -AclObject $acl -ErrorAction Stop
    Assert-HyperWatchStateObject $Destination
    $FileCount.Value=[int64]$FileCount.Value+1
    $AggregateBytes.Value=[int64]$AggregateBytes.Value+(Get-Item -LiteralPath $Destination -Force -ErrorAction Stop).Length
}

function New-HyperWatchProtectedRestoreSnapshot {
    param([string]$Source,[string]$Destination)
    Initialize-HyperWatchStateDirectory $Destination
    [int64]$fileCount=0
    [int64]$aggregateBytes=0
    $manifestSource=Join-Path $Source 'manifest.json'
    $manifestDestination=Join-Path $Destination 'manifest.json'
    Copy-HyperWatchBoundedRestoreFile $manifestSource $manifestDestination 'Backup manifest' 1048576 ([ref]$fileCount) ([ref]$aggregateBytes)
    try {$manifest=[IO.File]::ReadAllText($manifestDestination,[Text.Encoding]::UTF8)|ConvertFrom-Json -ErrorAction Stop}
    catch {throw 'Backup manifest is invalid JSON and cannot be staged.'}
    $databaseProperty=if($null -ne $manifest.files){$manifest.files.PSObject.Properties['database']}else{$null}
    if($null -eq $databaseProperty -or $null -eq $databaseProperty.Value){
        throw 'Backup manifest does not declare the required database payload.'
    }
    $specs=@([pscustomobject]@{Name='hyperwatch.db';Label='Backup database';MaximumBytes=[int64]1099511627776})
    $secretKeyProperty=$manifest.files.PSObject.Properties['secretKey']
    if($null -ne $secretKeyProperty -and $null -ne $secretKeyProperty.Value){
        $specs+= [pscustomobject]@{Name='.secret-key';Label='Backup secret key';MaximumBytes=[int64]65536}
    }
    $configProperty=$manifest.files.PSObject.Properties['config']
    if($null -ne $configProperty -and $null -ne $configProperty.Value){
        $specs+= [pscustomobject]@{Name='hyperwatch.env.ps1';Label='Backup config';MaximumBytes=[int64]1048576}
    }
    $authorizationProperty=$manifest.PSObject.Properties['authorizationRecovery']
    if($null -ne $authorizationProperty -and $null -ne $authorizationProperty.Value){
        $specs+= [pscustomobject]@{Name='authorization-recovery.json';Label='Backup authorization recovery metadata';MaximumBytes=[int64]1048576}
    }
    foreach($spec in $specs){
        Copy-HyperWatchBoundedRestoreFile (Join-Path $Source $spec.Name) (Join-Path $Destination $spec.Name) $spec.Label $spec.MaximumBytes ([ref]$fileCount) ([ref]$aggregateBytes)
    }
    $collectorVaultProperty=$manifest.PSObject.Properties['collectorVault']
    if($null -ne $collectorVaultProperty -and $null -ne $collectorVaultProperty.Value){
        $vaultSource=Join-Path $Source 'collector-vault'
        $vaultDestination=Join-Path $Destination 'collector-vault'
        $secretsSource=Join-Path $vaultSource 'secrets'
        $secretsDestination=Join-Path $vaultDestination 'secrets'
        Initialize-HyperWatchStateDirectory $vaultDestination
        Initialize-HyperWatchStateDirectory $secretsDestination
        Copy-HyperWatchBoundedRestoreFile (Join-Path $vaultSource 'vault.key') (Join-Path $vaultDestination 'vault.key') 'Backup Collector vault key' 32 ([ref]$fileCount) ([ref]$aggregateBytes)
        foreach($entry in @($manifest.collectorVault.secrets)){
            $name=[string]$entry.name
            if($name -notmatch '^[0-9a-fA-F-]{36}[.]json$'){
                throw 'Backup Collector vault secret declaration contains an unsafe file name.'
            }
            Copy-HyperWatchBoundedRestoreFile (Join-Path $secretsSource $name) (Join-Path $secretsDestination $name) 'Backup Collector vault secret' 1048576 ([ref]$fileCount) ([ref]$aggregateBytes)
        }
    }
    Assert-HyperWatchStateTree $Destination
}


function ConvertTo-HyperWatchPsLiteral([string]$Value) {
    return "'" + ($Value -replace "'", "''") + "'"
}

function Set-HyperWatchEnvAssignment([string]$Path,[string]$Name,[string]$Value,[bool]$Present) {
    $pattern='^\s*\$env:' + [regex]::Escape($Name) + '\s*='
    $replacement='$env:' + $Name + ' = ' + (ConvertTo-HyperWatchPsLiteral $Value)
    $found=$false
    $output=@()
    foreach ($line in @(Get-Content $Path -Encoding UTF8)) {
        if ($line -match $pattern) {
            if ($Present -and -not $found) {
                $output += $replacement
                $found=$true
            }
            continue
        }
        $output += $line
    }
    if ($Present -and -not $found) { $output += $replacement }
    Set-Content -Path $Path -Value $output -Encoding UTF8
}

function Set-HyperWatchCoreOnlyConfig([string]$Path) {
    # Core does not start while it looks for a gateway that this server no longer has.
    Set-HyperWatchEnvAssignment -Path $Path -Name HYPERWATCH_GATEWAY_MODE -Value CoreOnly -Present $true
    foreach($name in @('HYPERWATCH_GATEWAY_BUNDLE_SHA256','HYPERWATCH_GATEWAY_STARTUP')){Set-HyperWatchEnvAssignment -Path $Path -Name $name -Value '' -Present $false}
}

function Write-HyperWatchRestoredGatewayOwnership([string]$Path,[string]$ExpectedHash,$Ledger,$View,[string]$Phase) {
    # Repair and Uninstall accept a gateway only with this entry of the Setup ledger.
    Assert-HyperWatchStateObject $Path
    if((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -cne $ExpectedHash){throw 'GW_RESTORE_SETUP_OWNERSHIP_CHANGED'}
    $gateway=[pscustomobject]@{mode='LocalManagedWsl';phase=$Phase;sourceCommit=$View.sourceCommit;
        sourceTree=$View.sourceTree;bundleManifestSha256=$View.bundleManifestSha256;gatewayReady=$false;nativeQualified=$false}
    $Ledger | Add-Member -NotePropertyName gateway -NotePropertyValue $gateway -Force
    $Ledger | Add-Member -NotePropertyName updatedAt -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
    Write-HyperWatchStateJson $Path $Ledger
    return [pscustomobject]@{gateway=$gateway;hash=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash}
}

function Test-HyperWatchHostConfigName([string]$Name) {
    if ($Name -eq 'HYPERWATCH_SECRET_KEY') { return $false }
    return $Name -match '^HYPERWATCH_[A-Z0-9_]+$' -or $Name -in @('PORT','NODE_ENV')
}

function Get-HyperWatchHostConfigNames([string]$Text) {
    $names=@()
    foreach ($match in [regex]::Matches($Text,'(?m)^\s*\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=')) {
        $name=[string]$match.Groups[1].Value
        if (Test-HyperWatchHostConfigName $name) { $names += $name.ToUpperInvariant() }
    }
    return @($names | Sort-Object -Unique)
}

$InstallPath=[IO.Path]::GetFullPath($InstallPath)
Assert-HyperWatchSafeManagedPath $InstallPath 'InstallPath'
if(-not(Test-Path -LiteralPath $InstallPath -PathType Container)){throw "HyperWatch install directory is missing: $InstallPath"}
$InstallPath=[IO.Path]::GetFullPath([string](Get-Item -LiteralPath $InstallPath -Force -ErrorAction Stop).FullName)
Assert-HyperWatchSafeManagedPath $InstallPath 'InstallPath'

$BackupPath=[IO.Path]::GetFullPath($BackupPath)
Assert-HyperWatchSafeManagedPath $BackupPath 'BackupPath'
if(-not(Test-Path -LiteralPath $BackupPath -PathType Container)){throw "HyperWatch backup directory is missing: $BackupPath"}
$BackupPath=[IO.Path]::GetFullPath([string](Get-Item -LiteralPath $BackupPath -Force -ErrorAction Stop).FullName)
Assert-HyperWatchSafeManagedPath $BackupPath 'BackupPath'
$RequestedBackupPath=$BackupPath

$ConfigPath=Join-Path $InstallPath 'config\hyperwatch.env.ps1'
Assert-HyperWatchSingleLinkRegularFile $ConfigPath 'HyperWatch config'
$offlineModule=Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1'
Assert-HyperWatchSingleLinkRegularFile $offlineModule 'HyperWatch offline lifecycle module'
Import-Module $offlineModule -Force -ErrorAction Stop
$serviceNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
$presentServices=@($serviceNames | Where-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue})
if($presentServices.Count -gt 0 -and $presentServices.Count -ne $serviceNames.Count){
    throw 'HyperWatch restore refuses a partially registered Windows-service runtime.'
}
$serviceRuntime=$presentServices.Count -eq $serviceNames.Count
if($serviceRuntime){
    $definitions=@(Get-HyperWatchServiceDefinitions -InstallPath $InstallPath)
    $coreDefinition=@($definitions | Where-Object {$_.Name -eq 'HyperWatchCore'})
    if($coreDefinition.Count -ne 1){throw 'HyperWatch Core service ownership definition is missing or ambiguous.'}
    $coreState=Get-HyperWatchOwnedServiceState -Definition $coreDefinition[0] -InstallPath $InstallPath
    $installedServiceSid=[string]$coreState.ServiceSid
}else{
    $runtimeTask=Get-ScheduledTask -TaskName 'HyperWatch' -TaskPath '\' -ErrorAction Stop
    Assert-HyperWatchTaskOwner -Task $runtimeTask -InstallPath $InstallPath -AllowedRelativeScripts @('scripts\Start-HyperWatch.ps1')
    $installedServiceSid=Get-HyperWatchTaskPrincipalSid -Task $runtimeTask
}
Assert-HyperWatchConfigExecutionTrust -Path $ConfigPath -ServiceSid $installedServiceSid
$preRestoreConfigHash=(Get-FileHash -LiteralPath $ConfigPath -Algorithm SHA256 -ErrorAction Stop).Hash

$hostConfigText=Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
Import-HyperWatchLiteralEnvConfig -Path $ConfigPath | Out-Null
$env:HYPERWATCH_CONFIG_PATH=$ConfigPath
if(-not $env:HYPERWATCH_NODE_EXE){throw 'HyperWatch restore requires the installed private Node runtime.'}
$node=[IO.Path]::GetFullPath([string]$env:HYPERWATCH_NODE_EXE)
$expectedNode=[IO.Path]::GetFullPath((Join-Path $InstallPath 'runtime\node\node.exe'))
if(-not $node.Equals($expectedNode,[StringComparison]::OrdinalIgnoreCase)){
    throw 'HyperWatch restore refuses a Node runtime outside the private installation.'
}
Assert-HyperWatchSingleLinkRegularFile $node 'Installed private Node runtime'
$lifecycle=Join-Path $InstallPath 'scripts\hyperwatch-lifecycle.mjs'
Assert-HyperWatchSingleLinkRegularFile $lifecycle 'HyperWatch lifecycle script'
$selfTest=Join-Path $InstallPath 'scripts\Test-HyperWatchInstallation.ps1'
Assert-HyperWatchSingleLinkRegularFile $selfTest 'HyperWatch installation self-test'
$DataPath=if ($env:HYPERWATCH_DATA_DIR) { [IO.Path]::GetFullPath([string]$env:HYPERWATCH_DATA_DIR) } else { Join-Path $InstallPath 'data' }
Assert-HyperWatchSafeManagedPath $DataPath 'DataPath'
$restoreProofModule=Join-Path $PSScriptRoot 'HyperWatch.RestoreProof.psm1'
Assert-HyperWatchSingleLinkRegularFile $restoreProofModule 'HyperWatch restore proof module'
Import-Module $restoreProofModule -Force -ErrorAction Stop

# Every HyperWatch environment assignment in the rebuilt host config is host
# bootstrap state except HYPERWATCH_SECRET_KEY, which protects restored
# application data. Capture names dynamically so new host settings cannot be
# silently imported from an older/source host merely because this script's
# allowlist was not updated.
$hostBootstrap=@{}
$targetHostNames=Get-HyperWatchHostConfigNames $hostConfigText
foreach ($name in $targetHostNames) {
    $envItem=Get-Item ("Env:" + $name) -ErrorAction SilentlyContinue
    $value=if ($name -eq 'HYPERWATCH_NODE_EXE') { $node } elseif ($envItem) { [string]$envItem.Value } else { '' }
    $hostBootstrap[$name]=[pscustomobject]@{Name=$name;Present=$true;Value=$value}
}

$serviceUser=''
$originalRuntimeState=$null
$runtimeWasRunning=$false
$collectorWasRunning=$false
$helperWasRunning=$false

$RestoreStagingParent=[Environment]::GetFolderPath('CommonApplicationData')
if([string]::IsNullOrWhiteSpace($RestoreStagingParent)){throw 'Windows ProgramData is unavailable for protected restore staging.'}
$RestoreStagingRoot=[IO.Path]::GetFullPath((Join-Path $RestoreStagingParent 'HyperWatch-Restore-Staging'))
Assert-HyperWatchSafeManagedPath $RestoreStagingRoot 'Restore staging root'
foreach($protectedPath in @(
    [pscustomobject]@{Path=$InstallPath;Label='InstallPath'},
    [pscustomobject]@{Path=$DataPath;Label='DataPath'},
    [pscustomobject]@{Path=$BackupPath;Label='BackupPath'}
)){
    if((Test-HyperWatchPathWithin $RestoreStagingRoot ([string]$protectedPath.Path)) -or
       (Test-HyperWatchPathWithin ([string]$protectedPath.Path) $RestoreStagingRoot)){
        throw "Protected restore staging root must not overlap $($protectedPath.Label)."
    }
}
Initialize-HyperWatchStateDirectory $RestoreStagingRoot
$RestoreStagingPath=Join-Path $RestoreStagingRoot ([guid]::NewGuid().ToString('N'))
New-HyperWatchProtectedRestoreSnapshot -Source $BackupPath -Destination $RestoreStagingPath

$validationRaw=& $node $lifecycle validate-backup $RestoreStagingPath
if ($LASTEXITCODE -ne 0) { throw 'Backup validation failed; restore was not started.' }
$validation=$validationRaw | ConvertFrom-Json
if (-not $validation.ok) { throw 'Backup validation did not pass.' }
if (-not $validation.sameHostRollbackReady) {
    $required=($validation.requiredExternalMaterial -join '; ')
    throw "Backup is missing application configuration/secret material required for restore. Required material: $required"
}
if (-not $validation.completeForRestore -and -not $ExternalBootstrapReady) {
    $required=($validation.requiredExternalMaterial -join '; ')
    throw "Backup does not contain host-specific bootstrap material. Rebuild the managed runtime identity and IIS/TLS boundary, then rerun with -ExternalBootstrapReady. Required external material: $required"
}
$BackupPath=$RestoreStagingPath

if(-not $SetupStateRoot){$SetupStateRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup'}
$accessGroupRecoveryPath=Get-HyperWatchAccessGroupRecoveryPath -SetupStateRoot $SetupStateRoot -GroupSource ([string]$env:HYPERWATCH_GROUP_SOURCE)
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
$freshGatewaySelection=$null;$freshGatewayView=$null;$gatewayPublication=$null
if($validation.gatewayRecovery){
    if(-not $serviceRuntime){throw 'GW_RESTORE_NATIVE_SERVICE_REQUIRED'}
    # Verify current target package bytes and publication before removing an
    # existing gateway. Backup metadata cannot restore a Windows owner or key.
    $freshGatewaySelection=Get-HyperWatchPackagedGatewaySelection -PackageRoot $InstallPath -PublicOrigin ([string]$env:HYPERWATCH_PUBLIC_ORIGIN)
    $freshGatewayView=Get-HyperWatchGatewaySelectionView $freshGatewaySelection
    # Restore retains the Setup intent lease through activation and readback.
    # Prove the destination ledger before replacing any owned gateway state.
    $setupLedgerPath=Join-Path $SetupStateRoot 'setup-state.json'
    Assert-HyperWatchStateObject $setupLedgerPath
    $setupLedgerHash=(Get-FileHash -LiteralPath $setupLedgerPath -Algorithm SHA256).Hash
    $setupLedger=Get-Content -LiteralPath $setupLedgerPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if($setupLedger -isnot [pscustomobject] -or $setupLedger.packageVersion -cne '1.3.9' -or
       $setupLedger.pendingAction -or -not $setupLedger.installPath -or -not $setupLedger.dataPath -or
       -not $InstallPath.Equals([IO.Path]::GetFullPath([string]$setupLedger.installPath),[StringComparison]::OrdinalIgnoreCase) -or
       -not $DataPath.Equals([IO.Path]::GetFullPath([string]$setupLedger.dataPath),[StringComparison]::OrdinalIgnoreCase)){
        throw 'GW_RESTORE_SETUP_OWNERSHIP_UNPROVEN'
    }
    Assert-HyperWatchGatewayDiskReserve -Receipt $freshGatewaySelection
}
# Restore repeats this check once HyperWatch is offline. Here it can still refuse
# before a gateway is removed or a service is stopped.
$readyRaw=& $node $lifecycle status
$ready=if($LASTEXITCODE -eq 0){$readyRaw | ConvertFrom-Json}
if(-not $ready -or -not $ready.database.ok -or $ready.schema.migrationRequired){
    $reason=if(-not $ready){'its status could not be read'}elseif(-not $ready.database.ok){[string]$ready.database.result}else{'it needs a schema update'}
    throw "Restore needs a healthy current database, so that a failed restore can be undone. The check reported: $reason. Nothing was changed."
}
$replacesFailedRestore=$serviceRuntime -and (Test-HyperWatchServicesDisabledByRestore -InstallPath $InstallPath -DataPath $DataPath)
# A Setup or a restore that was cut off can have removed the gateway that is still
# selected. At most the copied package of the next one is there.
$gatewayMissing=[string]$env:HYPERWATCH_GATEWAY_MODE -ceq 'LocalManagedWsl' -and (-not (Test-HyperWatchGatewayResidue) -or (Get-HyperWatchStagedGatewayInbox))
# That package needs no service to go: either none was running, or none uses it.
# A gateway that was built needs Core and the Host Helper for its removal.
if($serviceRuntime -and (Remove-HyperWatchStagedGatewayPackage -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath)){
    $gatewayMaintenance=[pscustomobject]@{gatewayRemoved=$gatewayMissing;coreBefore=[pscustomobject]@{Running=$false}}
}else{
    if($serviceRuntime -and (Test-HyperWatchGatewayResidue)){
        $null=Resolve-HyperWatchDisabledServices -InstallPath $InstallPath -DataPath $DataPath -Action Restore
        $null=Start-HyperWatchFailedHostHelper $InstallPath
        $helperDefinition=@($definitions | Where-Object {$_.Name -eq 'HyperWatchHostHelper'})
        if($helperDefinition.Count -ne 1 -or -not (Get-HyperWatchOwnedServiceState -Definition $helperDefinition[0] -InstallPath $InstallPath).Running){
            throw 'HyperWatch Host Helper is not running, so the local gateway cannot be replaced. Nothing was changed. Start it in Windows Services, then run the restore again.'
        }
    }
    $gatewayMaintenance=Invoke-HyperWatchGatewayRemoval -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot
}
Assert-HyperWatchNoGatewayResidue
if($gatewayMaintenance.gatewayRemoved){
    # The removal can rewrite its own lines of this file.
    Assert-HyperWatchConfigExecutionTrust -Path $ConfigPath -ServiceSid $installedServiceSid
    $preRestoreConfigHash=(Get-FileHash -LiteralPath $ConfigPath -Algorithm SHA256 -ErrorAction Stop).Hash
}
$gatewayGone=$gatewayMaintenance.gatewayRemoved -or $gatewayMissing
$gatewayGoneNote=' The local gateway had already been removed, so browser RDP is off. Restore a backup with a gateway, or add it again with Modify in Setup.'
$offlineLease=$null
$resumeRuntime=$false
$restoreFailure=$null

$previous=$env:HYPERWATCH_ALLOW_OFFLINE_RESTORE
$previousBootstrap=$env:HYPERWATCH_EXTERNAL_BOOTSTRAP_READY
$previousAccessGroupState=$env:HYPERWATCH_ACCESS_GROUP_STATE_PATH
$env:HYPERWATCH_ALLOW_OFFLINE_RESTORE='true'
if ($ExternalBootstrapReady) { $env:HYPERWATCH_EXTERNAL_BOOTSTRAP_READY='true' }
try {
    # The pre-restore rollback snapshot needs the current target host's role
    # ownership evidence. Source-host authorization metadata stays evidence-only.
    if($accessGroupRecoveryPath){
        $env:HYPERWATCH_ACCESS_GROUP_STATE_PATH=$accessGroupRecoveryPath
    }
    $offlineLease=Enter-HyperWatchOffline -InstallPath $InstallPath -DataPath $DataPath
    Assert-HyperWatchOffline -Lease $offlineLease
    $originalRuntimeState=$offlineLease.States
    if($gatewayMaintenance.gatewayRemoved){
        foreach($before in $originalRuntimeState){if($before.Name -ceq 'HyperWatchCore'){$before.Running=[bool]$gatewayMaintenance.coreBefore.Running}}
    }
    # A Setup that was cut off after the removal had stopped Core itself.
    if($gatewayMissing -and @($originalRuntimeState|Where-Object {$_.Name -ceq 'HyperWatchHostHelper' -and $_.Running}).Count){
        foreach($before in $originalRuntimeState){if($before.Name -ceq 'HyperWatchCore'){$before.Running=$true}}
    }
    if([string]$offlineLease.Mode -eq 'services'){
        $runtimeState=@($originalRuntimeState | Where-Object { $_.Name -eq 'HyperWatchCore' })
        $helperState=@($originalRuntimeState | Where-Object { $_.Name -eq 'HyperWatchHostHelper' })
        $collectorState=@($originalRuntimeState | Where-Object { $_.Name -eq 'HyperWatchCollector' })
        if($runtimeState.Count -ne 1 -or $helperState.Count -ne 1 -or $collectorState.Count -ne 1){ throw 'Managed service runtime state snapshot is incomplete.' }
        $serviceSid=[string]$runtimeState[0].ServiceSid
    }else{
        $runtimeState=@($originalRuntimeState | Where-Object { $_.Name -eq 'HyperWatch' })
        $helperState=@($originalRuntimeState | Where-Object { $_.Name -eq 'HyperWatch Identity Helper' })
        if($runtimeState.Count -ne 1 -or $helperState.Count -ne 1){ throw 'Managed task runtime state snapshot is incomplete.' }
        $serviceSid=[string]$runtimeState[0].PrincipalSid
    }
    $runtimeWasRunning=[bool]$runtimeState[0].Running
    if($serviceRuntime){$collectorWasRunning=[bool]$collectorState[0].Running}
    $helperWasRunning=[bool]$helperState[0].Running
    if([string]::IsNullOrWhiteSpace($serviceSid)){
        throw 'Restore offline lease did not capture the installed HyperWatch Core identity SID; managed runtime remains stopped.'
    }
    $serviceAclPrincipal='*'+$serviceSid

    # Capture the exact pre-restore lifecycle baseline while the offline lease is held.
    # A failed restore is safe to resume only if rollback returns to this same schema.
    $preRestoreStatusRaw=& $node $lifecycle status
    if($LASTEXITCODE -ne 0){ throw 'Unable to capture pre-restore HyperWatch lifecycle status; managed runtime remains stopped.' }
    $preRestoreStatus=$preRestoreStatusRaw | ConvertFrom-Json
    if(-not $preRestoreStatus.database.ok -or $preRestoreStatus.schema.migrationRequired){
        throw 'Pre-restore HyperWatch lifecycle state is not healthy enough to establish a rollback baseline.'
    }
    $preRestoreSchema=[int]$preRestoreStatus.schema.current

    $restoreStartedAt=[DateTimeOffset]::UtcNow
    $output=& $node $lifecycle restore $BackupPath $RequestedBackupPath
    $restoreExit=$LASTEXITCODE
    if ($restoreExit -ne 0) {
        $statusRaw=& $node $lifecycle status
        if ($LASTEXITCODE -eq 0) {
            $status=$statusRaw | ConvertFrom-Json
            $lastRestore=$status.lifecycle.lastRestore
            $rollbackAt=[DateTimeOffset]::MinValue
            $rollbackTimeKnown=[DateTimeOffset]::TryParse([string]$lastRestore.at,[ref]$rollbackAt)
            $sameSource=Test-HyperWatchBackupSource -RecordedPath $lastRestore.source -RequestedPath $RequestedBackupPath
            $sameSnapshot=Test-HyperWatchBackupSource -RecordedPath $lastRestore.snapshotSource -RequestedPath $BackupPath
            $preApplyRejected=$lastRestore.status -eq 'failed-pre-apply'
            $rollbackProven=$lastRestore.status -eq 'failed-rolled-back'
            $resumeRuntime=$status.database.ok -and [int]$status.schema.current -eq $preRestoreSchema -and -not $status.schema.migrationRequired -and
                ($preApplyRejected -or $rollbackProven) -and $rollbackTimeKnown -and $rollbackAt -ge $restoreStartedAt -and $sameSource -and $sameSnapshot
        }
        if (-not $resumeRuntime) { throw 'Restore failed without proven rollback. Managed tasks remain disabled for recovery.' }
        try {
            # Only a verified rollback of the original bytes may be re-hardened.
            # On any mismatch or ACL failure, keep all managed services disabled.
            Assert-HyperWatchSingleLinkRegularFile $ConfigPath 'Rolled-back HyperWatch config'
            if((Get-FileHash -LiteralPath $ConfigPath -Algorithm SHA256 -ErrorAction Stop).Hash -ne $preRestoreConfigHash){
                throw 'Rolled-back configuration differs from its pre-restore content.'
            }
            Set-HyperWatchExactRestoredConfigAcl -Path $ConfigPath -CoreServiceSid $serviceSid
        } catch {
            $resumeRuntime=$false
            throw ('Restore rollback could not re-establish trusted config ACLs; managed runtime remains stopped. '+$_.Exception.Message)
        }
        $outcome=if($preApplyRejected){'Restore was rejected before application; original state and config ACLs were verified'}else{'Restore failed; application rollback and original config ACLs were verified'}
        if($gatewayGone){
            try{Set-HyperWatchCoreOnlyConfig $ConfigPath}
            catch{
                $resumeRuntime=$false
                throw ($outcome+'. The removed local gateway is still selected in the configuration; managed runtime remains stopped. '+$_.Exception.Message)
            }
        }
        throw ($outcome+'; prior runtime state will be restored.'+$(if($gatewayGone){$gatewayGoneNote}))
    }
    $result=$output | ConvertFrom-Json
    $restoreAttemptId=[string]$result.restoreId
    if([string]::IsNullOrWhiteSpace($restoreAttemptId)){ throw 'Restore completed without an immutable restore attempt ID.' }
    Assert-HyperWatchOffline -Lease $offlineLease

    try {
        # Remove source-only host assignments and restore target-host assignments.
        # This is deliberately name-driven rather than a fixed variable allowlist.
        $restoredHostNames=Get-HyperWatchHostConfigNames (Get-Content $ConfigPath -Raw -Encoding UTF8)
        $allHostNames=@(@($hostBootstrap.Keys) + @($restoredHostNames) | Sort-Object -Unique)
        foreach ($name in $allHostNames) {
            $item=$hostBootstrap[$name]
            if ($item) {
                Set-HyperWatchEnvAssignment -Path $ConfigPath -Name $name -Value ([string]$item.Value) -Present $true
            } else {
                Set-HyperWatchEnvAssignment -Path $ConfigPath -Name $name -Value '' -Present $false
            }
        }

        # Ignored outside the isolated lifecycle test path, so a stray variable cannot fail a real restore.
        if ($env:HYPERWATCH_TEST_FAIL_RESTORE_HOST_RECONCILIATION -eq 'true' -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true' -and $env:NODE_ENV -ceq 'test') {
            throw 'Injected restore host-reconciliation failure after host configuration rebuild.'
        }

        Set-HyperWatchExactRestoredConfigAcl -Path $ConfigPath -CoreServiceSid $serviceSid
        if($freshGatewaySelection){
            $gatewayPublication=Publish-HyperWatchGatewaySelection -Receipt $freshGatewaySelection -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -FreshProvisioning
            # Without this entry, Repair would refuse the gateway if the restored application then fails its checks.
            $setupLedgerHash=(Write-HyperWatchRestoredGatewayOwnership $setupLedgerPath $setupLedgerHash $setupLedger $freshGatewayView 'native-starting').hash
        }elseif($gatewayGone){Set-HyperWatchCoreOnlyConfig $ConfigPath}
        if($replacesFailedRestore){
            # The failed restore disabled these services. This backup replaces it.
            foreach($before in $originalRuntimeState){$before.StartMode='Auto';$before.Running=$true}
            $runtimeWasRunning=$true;$collectorWasRunning=$true;$helperWasRunning=$true
        }
        $resumeRuntime=$true
    }
    catch {
        $hostReconciliationFailure=$_.Exception.Message
        $statusFailure=$null
        try {
            $statusOutput=& $node $lifecycle mark-restore-validation-failed $BackupPath $restoreAttemptId ("Host reconciliation failed before runtime restart: " + $hostReconciliationFailure)
            if ($LASTEXITCODE -ne 0) { throw 'Lifecycle command rejected the host-reconciliation failure update.' }
            $statusRecord=$statusOutput | ConvertFrom-Json
            if ([string]$statusRecord.status -ne 'failed-post-restore-validation') {
                throw 'Lifecycle command did not persist failed-post-restore-validation state for host reconciliation.'
            }
        }
        catch {
            $statusFailure=$_.Exception.Message
        }
        if ($statusFailure) {
            throw "Restore host reconciliation failed and managed runtime remains disabled and stopped, but lifecycle failure state could not be recorded: $statusFailure. Original failure: $hostReconciliationFailure"
        }
        throw "Restore host reconciliation failed; lifecycle truth was marked failed-post-restore-validation and managed runtime remains disabled and stopped. Original failure: $hostReconciliationFailure"
    }
}
catch {
    $restoreFailure=$_.Exception
    if($offlineLease -or -not $gatewayMaintenance.gatewayRemoved){throw}
    $restoreFailure=[InvalidOperationException]::new('HyperWatch could not be taken offline, so nothing was restored. '+$restoreFailure.Message+$gatewayGoneNote,$restoreFailure)
    throw $restoreFailure
}
finally {
    $activationFailure=$null
    try {
        $gatewayBaseline=if($gatewayPublication -and $resumeRuntime){@(Get-WinEvent -LogName Application -MaxEvents 1 -ErrorAction Stop)[0].RecordId}else{0}
        # Without an offline lease the services are as they were, except for the
        # Core that was stopped to remove the gateway.
        $startCoreAgain=-not $offlineLease -and $gatewayMaintenance.gatewayRemoved
        if($startCoreAgain){Set-HyperWatchCoreOnlyConfig $ConfigPath}
        $HyperWatchLifecycleLease.ReleaseForActivation()
        if($startCoreAgain -and $gatewayMaintenance.coreBefore.Running){
            Resume-HyperWatchCoreAfterLifecycle -Before $gatewayMaintenance.coreBefore -InstallPath $InstallPath
        }
        if ($offlineLease -and -not $offlineLease.Closed) {
            Exit-HyperWatchOffline -Lease $offlineLease -KeepStopped:(-not $resumeRuntime)
        }
    } catch {
        if($restoreFailure){
            # The first failure alone would claim that HyperWatch runs again.
            throw [AggregateException]::new(($restoreFailure.Message+' HyperWatch was not left as it was before: '+$_.Exception.Message),[Exception[]]@($restoreFailure,$_.Exception))
        }
        # The lifecycle record already says the restore succeeded. A service that
        # does not start must take the failed-validation path below.
        if(-not $resumeRuntime){throw}
        $activationFailure=$_.Exception.Message
    } finally {
        if ($null -eq $previous) { Remove-Item Env:\HYPERWATCH_ALLOW_OFFLINE_RESTORE -ErrorAction SilentlyContinue }
        else { $env:HYPERWATCH_ALLOW_OFFLINE_RESTORE=$previous }
        if ($null -eq $previousBootstrap) { Remove-Item Env:\HYPERWATCH_EXTERNAL_BOOTSTRAP_READY -ErrorAction SilentlyContinue }
        else { $env:HYPERWATCH_EXTERNAL_BOOTSTRAP_READY=$previousBootstrap }
        if ($null -eq $previousAccessGroupState) { Remove-Item Env:\HYPERWATCH_ACCESS_GROUP_STATE_PATH -ErrorAction SilentlyContinue }
        else { $env:HYPERWATCH_ACCESS_GROUP_STATE_PATH=$previousAccessGroupState }
    }
}

try {
    if($activationFailure){throw ('Restored runtime could not be started: '+$activationFailure)}
    if($freshGatewaySelection -and $runtimeWasRunning){
        $null=Wait-HyperWatchGatewayActivation -InstallPath $InstallPath -SelectionView $freshGatewayView -AfterRecordId $gatewayBaseline -SetupStateRoot (Split-Path -Parent $gatewayPublication.journal)
    }
    # Ignored outside the isolated lifecycle test path, so a stray variable cannot fail a real restore.
    if ($runtimeWasRunning -and $env:HYPERWATCH_TEST_FAIL_RESTORE_POST_START -eq 'true' -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true' -and $env:NODE_ENV -ceq 'test') {
        throw 'Injected post-restore validation failure after runtime restart.'
    }
    $testArgs=@(
        '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
        '-File',$selfTest,
        '-InstallPath',$InstallPath,
        '-ExpectedVersion',((Get-Content (Join-Path $InstallPath 'package.json') -Raw | ConvertFrom-Json).version)
    )
    if($serviceRuntime){
        $testArgs += '-ServiceRuntime'
        if(-not $runtimeWasRunning){$testArgs += '-RuntimeStopped'}
        if(-not $collectorWasRunning){$testArgs += '-CollectorStopped'}
        if(-not $helperWasRunning){$testArgs += '-HostHelperStopped'}
    }else{
        if(-not $runtimeWasRunning){$testArgs += '-RuntimeStopped'}
        if(-not $helperWasRunning){$testArgs += '-HelperStopped'}
    }
    & $PowerShellExe @testArgs
    if ($LASTEXITCODE -ne 0) { throw 'Restored HyperWatch installation failed post-restore validation.' }
    if($freshGatewaySelection){
        $phase=if($runtimeWasRunning){'runtime-started-acceptance-required'}else{'runtime-stopped-preserved-acceptance-required'}
        $gateway=(Write-HyperWatchRestoredGatewayOwnership $setupLedgerPath $setupLedgerHash $setupLedger $freshGatewayView $phase).gateway
        $selection=Get-HyperWatchManagedMaintenanceSelection -Lease $HyperWatchLifecycleLease -PackageRoot $InstallPath -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -InstalledOnly
        $selected=Get-HyperWatchGatewaySelectionView $selection
        if($selected.bundleManifestSha256 -cne $gateway.bundleManifestSha256 -or
           $selected.sourceCommit -cne $gateway.sourceCommit -or $selected.sourceTree -cne $gateway.sourceTree){
            throw 'GW_RESTORE_SETUP_OWNERSHIP_READBACK'
        }
        $result | Add-Member -NotePropertyName managedGatewayPhase -NotePropertyValue $phase -Force
    }
} catch {
    $validationFailure=$_.Exception.Message
    $stopLease=$null
    $stopFailure=$null
    $statusFailure=$null
    $statusRecorded=$false
    try {
        # A restore that cannot pass guarded post-restore validation must not
        # leave the newly restored runtime active. Record lifecycle truth while
        # the same ownership, process-quiescence, and database-exclusivity guard
        # is still held so another lifecycle action cannot race this update.
        if($serviceRuntime){$null=Suspend-HyperWatchCoreForLifecycle -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -Reacquire}
        else{$HyperWatchLifecycleLease.ReacquireAfterMaintenance()}
        $stopLease=Enter-HyperWatchOffline -InstallPath $InstallPath -DataPath $DataPath
        Assert-HyperWatchOffline -Lease $stopLease
        try {
            $statusOutput=& $node $lifecycle mark-restore-validation-failed $BackupPath $restoreAttemptId $validationFailure
            if ($LASTEXITCODE -ne 0) { throw 'Lifecycle command rejected the restore validation failure update.' }
            $statusRecord=$statusOutput | ConvertFrom-Json
            if ([string]$statusRecord.status -ne 'failed-post-restore-validation') {
                throw 'Lifecycle command did not persist failed-post-restore-validation state.'
            }
            $statusRecorded=$true
        } catch {
            $statusFailure=$_.Exception.Message
        }
        Exit-HyperWatchOffline -Lease $stopLease -KeepStopped
        $stopLease=$null
    } catch {
        $stopFailure=$_.Exception.Message
    } finally {
        if ($stopLease -and -not $stopLease.Closed) {
            try { Exit-HyperWatchOffline -Lease $stopLease -KeepStopped }
            catch { if (-not $stopFailure) { $stopFailure=$_.Exception.Message } }
        }
    }
    if ($stopFailure -and -not $statusRecorded -and -not $statusFailure) {
        # Without the guard this is still the only durable sign of the failure.
        $null=& $node $lifecycle mark-restore-validation-failed $BackupPath $restoreAttemptId ($validationFailure+' Shutdown: '+$stopFailure)
        if ($LASTEXITCODE -ne 0) { $stopFailure+=' The lifecycle failure state could not be recorded.' }
    }
    if ($stopFailure) {
        throw "Restored HyperWatch failed post-restore validation and the managed runtime could not be proven stopped: $stopFailure. Original validation failure: $validationFailure"
    }
    if ($statusFailure) {
        throw "Restored HyperWatch failed post-restore validation and managed runtime remains disabled and stopped, but lifecycle failure state could not be recorded: $statusFailure. Original validation failure: $validationFailure"
    }
    throw "Restored HyperWatch failed post-restore validation; managed runtime remains disabled and stopped. Original validation failure: $validationFailure"
}
if(-not $runtimeWasRunning){ Write-Host 'Restore preserved the intentionally stopped runtime; online acceptance remains outstanding.' }

$result | Add-Member -NotePropertyName liveCollectionReadiness -NotePropertyValue ([pscustomobject]@{
    status='target-refresh-required';winRmRecoveryTargets=@($validation.winRmRecoveryTargets | Where-Object {$_})
}) -Force
$result | ConvertTo-Json -Depth 8 -Compress

} finally {
    try {
        if($RestoreStagingPath -and (Test-Path -LiteralPath $RestoreStagingPath)){
            if(-not(Test-HyperWatchPathWithin $RestoreStagingPath $RestoreStagingRoot) -or
               $RestoreStagingPath.TrimEnd('\','/').Equals($RestoreStagingRoot.TrimEnd('\','/'),[StringComparison]::OrdinalIgnoreCase)){
                throw 'Restore staging cleanup target escaped its protected root.'
            }
            Assert-HyperWatchStateObject $RestoreStagingRoot
            $stagingItem=Get-Item -LiteralPath $RestoreStagingPath -Force -ErrorAction Stop
            if(-not $stagingItem.PSIsContainer -or ($stagingItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){
                throw 'Restore staging cleanup target is not a regular protected directory.'
            }
            Remove-Item -LiteralPath $RestoreStagingPath -Recurse -Force -ErrorAction Stop
        }
    } finally { $HyperWatchLifecycleLease.Dispose() }
}
