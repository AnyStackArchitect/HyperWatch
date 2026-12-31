# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [ValidateSet('Install','Upgrade','Modify','Repair','Uninstall')][string]$Action='Install',
    [string]$SourcePath='',
    [string]$InstallPath='C:\Program Files\HyperWatch',
    [string]$DataPath='C:\ProgramData\HyperWatch',
    [ValidateSet('Standalone','Cluster','Both')][string]$MonitoringProfile='Cluster',
    [ValidateSet('Preserve','CoreOnly','External','LocalManagedWsl')][string]$GatewayMode='Preserve',
    [string]$ExternalGatewayUrl='',
    [string]$ServiceUser='',
    [ValidateSet('gmsa','service-account')][string]$IdentityType='gmsa',
    [string]$ServicePasswordFile='',
    [string]$AdminGroup='',
    [string]$OperatorGroup='',
    [string]$ReaderGroup='',
    [string]$BootstrapAdministrator='',
    [string]$SiteName='HyperWatch',
    [string]$HostName='',
    [string]$CertificateThumbprint='',
    [switch]$AllowUntrustedSelfSignedCertificate,
    [string]$IisAppPoolName='HyperWatch',
    [string]$IisSitePath='',
    [string]$SetupStateRoot='',
    [switch]$RemoveData,
    [switch]$RecoverRetainedData,
    [switch]$CleanupFailedInstall,
    [switch]$RemoveOwnedPrerequisites,
    [switch]$ConfirmPrerequisiteChanges,
    [switch]$AllowMicrosoftPrerequisiteUi,
    [string]$AdministratorPrerequisiteDirectory='',
    [string]$RunId='',
    [switch]$TestLocalSystem,
    [switch]$TestNativeService
)
if($AdministratorPrerequisiteDirectory -and -not $AllowMicrosoftPrerequisiteUi){throw 'Offline Microsoft inputs require explicit permission to open the vendor installers.'}
if($RecoverRetainedData -and ($Action -ne 'Uninstall' -or -not $RemoveData)){throw 'Retained recovery requires Uninstall with explicit application data removal.'}
if($CleanupFailedInstall -and ($Action -cne 'Uninstall' -or $RemoveData -or $RemoveOwnedPrerequisites -or $RecoverRetainedData)){
    throw 'Failed-Install cleanup requires Uninstall without application data or prerequisite removal options.'
}
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Publication.psm1') -Force -ErrorAction Stop
if($TestNativeService -and (-not $TestLocalSystem -or $env:HYPERWATCH_INSTALL_TEST_MODE -ne 'true' -or $env:NODE_ENV -ne 'test')){
    throw 'TestNativeService requires the isolated TestLocalSystem CI harness.'
}
$PowerShellExe=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$IcaclsExe=Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe'
$MsiExecExe=Join-Path ([Environment]::GetFolderPath('System')) 'msiexec.exe'
if(-not(Test-Path -LiteralPath $PowerShellExe -PathType Leaf)){throw 'Windows PowerShell was not found in System32.'}
if(-not(Test-Path -LiteralPath $IcaclsExe -PathType Leaf)){throw 'icacls.exe was not found in System32.'}
if(-not(Test-Path -LiteralPath $MsiExecExe -PathType Leaf)){throw 'msiexec.exe was not found in System32.'}
Set-StrictMode -Version Latest
if($Action -eq 'Upgrade'){
    throw 'HyperWatch 1.3.0/schema 9 is the first forward-upgrade source baseline, but an in-place upgrade into 1.3.9 has not been qualified. Use a clean install; do not overwrite an existing 1.3.0 installation.'
}

function Assert-HyperWatchIisObjectName([string]$Value,[string]$Label){
    if([string]::IsNullOrWhiteSpace($Value) -or $Value.Length -gt 128 -or $Value -match '[\r\n\0\\/:*?\[\]]'){
        throw "$Label is invalid. IIS object names cannot contain path separators, provider wildcards, or control characters."
    }
    if($Value -ne $Value.Trim()){throw "$Label must not have leading or trailing whitespace."}
    if($Value -in @('.','..')){throw "$Label cannot be an IIS provider navigation segment."}
}
function Assert-HyperWatchDnsHostName([string]$Value){
    if([string]::IsNullOrWhiteSpace($Value) -or $Value.Length -gt 253 -or $Value.EndsWith('.')){
        throw 'HostName must be a DNS hostname without a trailing dot.'
    }
    $labels=@($Value -split '\.')
    if($labels.Count -lt 1){throw 'HostName must be a valid DNS hostname.'}
    foreach($label in $labels){
        if($label.Length -lt 1 -or $label.Length -gt 63 -or
           $label -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$'){
            throw 'HostName must be a valid DNS hostname.'
        }
    }
}
function Normalize-HyperWatchCertificateThumbprint([string]$Value){
    $normalized=([string]$Value).Replace(' ','').ToUpperInvariant()
    if($normalized -notmatch '^[0-9A-F]{40}$'){
        throw 'CertificateThumbprint must be a 40-character hexadecimal SHA-1 certificate thumbprint.'
    }
    return $normalized
}

function Test-PathWithin([string]$Candidate,[string]$Parent){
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

function Assert-NoManagedReparsePoint([string]$Path,[string]$Label){
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    $current=$full
    while($current -and -not $current.Equals($root,[StringComparison]::OrdinalIgnoreCase)){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "$Label cannot traverse an existing reparse point or junction: $current"
            }
        }
        $parent=Split-Path -Parent $current
        if(-not $parent -or $parent.Equals($current,[StringComparison]::OrdinalIgnoreCase)){break}
        $current=$parent
    }
}

# Microsoft Defender can take a program file for malware and remove it. Repair
# and Uninstall prove the installation with some of these files, so without this
# step neither could go on. Only the exact file that was installed is put back.
function Restore-HyperWatchMissingFiles([string]$Source,[string]$Install){
    # Without a readable list, the later checks decide as before.
    try{$files=@((Get-Content -LiteralPath (Join-Path $Install 'PACKAGE-MANIFEST.json') -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop).files)}catch{return}
    $trusted=$false
    foreach($file in $files){
        # The folders that Repair replaces. Other files of a package are not installed.
        if([string]$file.path -cnotmatch '^(?:collector|docs|gateway-bundle|iis|public|runtime|scripts|src)/'){continue}
        $target=[IO.Path]::GetFullPath((Join-Path $Install $file.path));$original=Join-Path $Source $file.path
        if((Test-Path -LiteralPath $target) -or -not(Test-PathWithin $target $Install) -or -not(Test-Path -LiteralPath $original -PathType Leaf)){continue}
        if(-not $trusted){Assert-HyperWatchInstalledExecutionTrust -Path $Install;$trusted=$true}
        # Nothing can replace the file between the check and the copy.
        $held=[IO.File]::Open($original,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{
            if((Get-FileHash -InputStream $held -Algorithm SHA256 -ErrorAction Stop).Hash -ine $file.sha256){continue}
            $null=[IO.Directory]::CreateDirectory((Split-Path -Parent $target))
            [IO.File]::Copy($original,$target,$false)
        }finally{$held.Dispose()}
        $target
    }
}

if(-not $SourcePath){$SourcePath=Split-Path -Parent $PSScriptRoot}
$SourcePath=(Resolve-Path $SourcePath).Path
$SourcePackagePath=Join-Path $SourcePath 'package.json'
if(-not(Test-Path $SourcePackagePath -PathType Leaf)){throw 'HyperWatch package.json was not found in SourcePath.'}
try{$SourcePackage=Get-Content -LiteralPath $SourcePackagePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop}
catch{throw "HyperWatch source package identity is unreadable: $($_.Exception.Message)"}
if([string]$SourcePackage.name -ne 'hyperwatch' -or [string]::IsNullOrWhiteSpace([string]$SourcePackage.version)){
    throw 'HyperWatch source package identity is invalid.'
}
$SourcePackageVersion=[string]$SourcePackage.version
$InstallPath=[IO.Path]::GetFullPath($InstallPath)
$DataPath=[IO.Path]::GetFullPath($DataPath)
Assert-HyperWatchIisObjectName $SiteName 'SiteName'
Assert-HyperWatchIisObjectName $IisAppPoolName 'IisAppPoolName'
if($HostName){Assert-HyperWatchDnsHostName $HostName}
if($CertificateThumbprint){$script:CertificateThumbprint=Normalize-HyperWatchCertificateThumbprint $CertificateThumbprint}
# Every lifecycle action executes privileged scripts from SourcePath. Reject
# redirected package ancestry before any action-specific script can be invoked.
Assert-NoManagedReparsePoint $SourcePath 'SourcePath'
foreach($managedPath in @(@($InstallPath,'InstallPath'),@($DataPath,'DataPath'))){
    Assert-HyperWatchDedicatedManagedRoot ([string]$managedPath[0]) ([string]$managedPath[1])
    Assert-NoManagedReparsePoint ([string]$managedPath[0]) ([string]$managedPath[1])
    $managedRoot=[IO.Path]::GetPathRoot([string]$managedPath[0])
    if(([string]$managedPath[0]).TrimEnd('\','/').Equals($managedRoot.TrimEnd('\','/'),[StringComparison]::OrdinalIgnoreCase)){
        throw "$($managedPath[1]) cannot be a drive root."
    }
    $windowsRoot=[IO.Path]::GetFullPath([Environment]::GetFolderPath('Windows'))
    if(Test-PathWithin ([string]$managedPath[0]) $windowsRoot){throw "$($managedPath[1]) cannot be inside the Windows directory."}
}
if($Action -eq 'Install' -and ((Test-PathWithin $InstallPath $SourcePath) -or (Test-PathWithin $SourcePath $InstallPath) -or
    (Test-PathWithin $DataPath $SourcePath) -or (Test-PathWithin $SourcePath $DataPath))){
    throw 'Clean installation requires SourcePath, InstallPath, and DataPath to be separate, non-overlapping directories.'
}
if((Test-PathWithin $InstallPath $DataPath) -or (Test-PathWithin $DataPath $InstallPath)){
    throw 'InstallPath and DataPath must be separate, non-overlapping directories so uninstall can preserve data safely.'
}
if(-not $SetupStateRoot){$SetupStateRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup'}
$SetupStateRoot=[IO.Path]::GetFullPath($SetupStateRoot)
Assert-HyperWatchDedicatedManagedRoot $SetupStateRoot 'SetupStateRoot'
Assert-NoManagedReparsePoint $SetupStateRoot 'SetupStateRoot'
$setupDriveRoot=[IO.Path]::GetPathRoot($SetupStateRoot)
if($SetupStateRoot.TrimEnd('\').Equals($setupDriveRoot.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)){
    throw 'SetupStateRoot must be a dedicated subdirectory, not a drive root.'
}
$windowsRoot=[IO.Path]::GetFullPath([Environment]::GetFolderPath('Windows'))
if(Test-PathWithin $SetupStateRoot $windowsRoot){throw 'SetupStateRoot cannot be inside the Windows directory.'}
foreach($protectedPath in @($InstallPath,$DataPath)){
    if((Test-PathWithin $SetupStateRoot $protectedPath) -or (Test-PathWithin $protectedPath $SetupStateRoot)){
        throw 'SetupStateRoot must be isolated from HyperWatch InstallPath and DataPath.'
    }
}
if($Action -eq 'Install'){
    # PowerShell reads these characters in a path as part of a search pattern.
    foreach($chosen in @($InstallPath,$DataPath,$SetupStateRoot,$IisSitePath)){
        if($chosen -match '[\[\]`]'){throw "HyperWatch cannot be installed in a folder with square brackets or a backtick in its path: $chosen"}
    }
}
$StatePath=Join-Path $SetupStateRoot 'setup-state.json'
$AccessGroupStatePath=Join-Path $SetupStateRoot 'access-groups.json'
if(-not $RunId){$RunId=[guid]::NewGuid().ToString('N')}
if($RunId -notmatch '^[0-9a-fA-F]{32}$'){throw 'Setup RunId must be a 32-character GUID value.'}
$PackageManifestPath=Join-Path $SourcePath 'PACKAGE-MANIFEST.json'
$SourceCommit=''
if(Test-Path -LiteralPath $PackageManifestPath -PathType Leaf){
    try{$SourceCommit=[string]((Get-Content -LiteralPath $PackageManifestPath -Raw -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop).sourceCommit)}
    catch{throw "HyperWatch package manifest is unreadable: $($_.Exception.Message)"}
}
if($SourceCommit -notmatch '^[0-9a-fA-F]{40}$'){
    if($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true' -and $env:NODE_ENV -eq 'test'){
        $SourceCommit='0000000000000000000000000000000000000000'
    }else{
        throw 'HyperWatch package source commit is unavailable or invalid.'
    }
}
$script:AccessGroupsCreatedThisRun=$false
if((Test-Path $SetupStateRoot -PathType Container) -and -not(Test-Path $StatePath -PathType Leaf)){
    if($Action -eq 'Install'){
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupPrerequisites.psm1') -ErrorAction Stop
        Assert-HyperWatchCleanSetupState $SetupStateRoot
    }
    $unexpected=@(Get-ChildItem $SetupStateRoot -Force -ErrorAction Stop | Where-Object {$_.Name -notin @('logs','progress','setup.lock','certificates')})
    if($unexpected.Count){throw 'SetupStateRoot contains unmanaged content but no HyperWatch ownership ledger; refusing to harden or reuse it.'}
}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
# Reject unsupported gateway intent before state hardening, locks, logs,
# certificates, prerequisites or the clean-install rollback transaction.
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetup.psm1') -Force -ErrorAction Stop
$GatewaySelection=$null
try{
    if($GatewayMode -ceq 'LocalManagedWsl'){
        # Validate the same action/endpoint grammar before resolving any source.
        $null=Get-HyperWatchGatewaySetupPlan -Action $Action -GatewayMode $GatewayMode -ExternalGatewayUrl $ExternalGatewayUrl
        try{
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
            $GatewaySelection=Get-HyperWatchPackagedGatewaySelection -PackageRoot $SourcePath -PublicOrigin (New-HyperWatchPublicationOrigin -HostName $HostName)
            $GatewayPlan=Get-HyperWatchVerifiedGatewaySetupPlan -Receipt $GatewaySelection -Action $Action
        }catch{
            $blockedSelection=[InvalidOperationException]::new('LOCAL_GATEWAY_UNQUALIFIED: A verified gateway bundle matching this package and a canonical HTTPS publication origin are required before installation changes.',$_.Exception)
            $blockedSelection.Data['HyperWatchGatewayMode']='LocalManagedWsl';throw $blockedSelection
        }
    }else{
        $GatewayPlan=Assert-HyperWatchGatewaySetupAdmission -Action $Action -GatewayMode $GatewayMode -ExternalGatewayUrl $ExternalGatewayUrl
        if($GatewayMode -ceq 'External'){$ExternalGatewayUrl=$GatewayPlan.externalGatewayUrl}
    }
}
catch{
    $blocked=Get-HyperWatchGatewayBlockedResult $_.Exception
    if($null -ne $blocked){$blocked|ConvertTo-Json -Depth 8 -Compress}
    throw
}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Lifecycle.psm1') -ErrorAction Stop
$managedMaintenance=$Action-in@('Modify','Repair')-and(Test-HyperWatchGatewayResidue)
$managedInstalledSelection=$null;$preservedGateway=$null
$managedResumeContext=$null;$managedRestoreRuntime=$null
$managedInterruptedRepair=$false;$freshPublication=$false
$failedRestoreServices=$null;$putBack=@()
$ordinaryMaintenanceRuntimeBefore=@()
$managedCoreBefore=$null;$managedRuntimeBefore=$null;$managedCaptured=$false;$managedRemovalAttempted=$false;$managedRemoval=$null;$managedFreshProvisioning=$false;$managedActivationReleased=$false;$managedActivated=$false;$managedFailure=$null
$HyperWatchLifecycleLease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath -Action ('Setup'+$Action) -IntentOnly:($Action-eq'Uninstall'-or$managedMaintenance)
try {
# First, so that a refused server keeps no trace of this run.
if($Action -ne 'Uninstall' -and -not($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true')){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupPrerequisites.psm1') -ErrorAction Stop
    Assert-HyperWatchDedicatedServer
}
if($Action -in @('Modify','Repair')){
    # An Uninstall that stopped has removed parts that Repair does not restore.
    if(Test-Path -LiteralPath $StatePath -PathType Leaf){
        Assert-HyperWatchStateObject $StatePath
        $recordedState=Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8 | ConvertFrom-Json
        if($recordedState -is [pscustomobject] -and $recordedState.PSObject.Properties['uninstall'] -and $recordedState.uninstall){
            throw "An earlier Uninstall stopped before it finished, so $Action is no longer possible. Choose Uninstall to finish it."
        }
    }
    # Check the trusted installed version under Setup exclusion, before even
    # selecting a managed owner or allowing a gateway maintenance handoff.
    Assert-HyperWatchInstalledExecutionTrust -Path $InstallPath
    $installedPackage=Get-Content -LiteralPath (Join-Path $InstallPath 'package.json') -Raw | ConvertFrom-Json
    if($installedPackage -isnot [pscustomobject] -or $installedPackage.name -cne 'hyperwatch' -or
       $installedPackage.version -isnot [string] -or
       $installedPackage.version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\z'){
        throw 'Setup cannot prove the installed HyperWatch package identity.'
    }
    if($installedPackage.version -ne $SourcePackageVersion){
        Assert-HyperWatchStateObject $StatePath
        $installedState=Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8 | ConvertFrom-Json
        if($installedState -isnot [pscustomobject] -or $installedState.packageVersion -cne $installedPackage.version -or
           -not ([IO.Path]::GetFullPath([string]$installedState.installPath)).Equals($InstallPath,[StringComparison]::OrdinalIgnoreCase) -or
           -not ([IO.Path]::GetFullPath([string]$installedState.dataPath)).Equals($DataPath,[StringComparison]::OrdinalIgnoreCase)){
            throw 'Setup ownership state does not identify the installed HyperWatch package and paths.'
        }
        $failure=[InvalidOperationException]::new('SETUP_UNSUPPORTED_INSTALLED_VERSION: Repair and Modify require the same HyperWatch version as the installed application.')
        $failure.Data['HyperWatchSetupUnsupportedInstalledVersion']=$true
        throw $failure
    }
    if($Action -ceq 'Repair'){$putBack=@(Restore-HyperWatchMissingFiles $SourcePath $InstallPath)}
}
if($managedMaintenance){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    # A Setup that was cut off while it copied the package of a first gateway
    # leaves only that copy. There is no gateway to maintain yet.
    if((Get-HyperWatchStagedGatewayInbox)-and-not(Test-HyperWatchLocalGatewaySelected -InstallPath $InstallPath)){
        $null=Remove-HyperWatchStagedGatewayPackage -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath
        $managedMaintenance=$false
    }elseif($GatewayMode-cnotin@('Preserve','LocalManagedWsl')){throw 'GW_MAINTENANCE_SELECTION_CHANGE_NOT_ADMITTED'}
}
if($Action -eq 'Uninstall' -and -not $CleanupFailedInstall){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    # Removing a local gateway starts HyperWatch for a moment. Without a gateway
    # the uninstaller does not need the services, disabled or not.
    try{
        # The application goes after all three services. While one is left, the
        # uninstaller needs it complete.
        if(@(Get-Service -Name HyperWatchCore,HyperWatchCollector,HyperWatchHostHelper -ErrorAction SilentlyContinue).Count){
            $putBack=@(Restore-HyperWatchMissingFiles $SourcePath $InstallPath)
        }
        if(-not (Remove-HyperWatchStagedGatewayPackage -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath)){
            if(Test-HyperWatchGatewayResidue){$failedRestoreServices=Resolve-HyperWatchDisabledServices -InstallPath $InstallPath -DataPath $DataPath -Action Uninstall}
            $null=Invoke-HyperWatchGatewayRemoval -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -ForUninstall
        }
    }catch{
        $removalFailure=$_.Exception
        # Setup opens its log further on. Keep the reason in the log folder the
        # installation already has. A failure to write it must not hide the cause.
        try{
            $earlyLogs=Join-Path $SetupStateRoot 'logs'
            Assert-HyperWatchStateObject $SetupStateRoot
            Assert-HyperWatchStatePath $earlyLogs
            [IO.File]::WriteAllText((Join-Path $earlyLogs ('setup-'+(Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')+'-'+$RunId+'.log')),
                ('HyperWatch Setup Action=Uninstall RunId='+$RunId+"`r`nUninstall stopped before it removed HyperWatch, while it checked the installed files or removed the local browser RDP gateway.`r`n"+$removalFailure.ToString()+"`r`n"),[Text.UTF8Encoding]::new($false))
        }catch{Write-Warning ('The Uninstall failure could not be logged: '+$_.Exception.Message)}
        if($failedRestoreServices){
            try{Undo-HyperWatchServiceRecovery -States $failedRestoreServices -InstallPath $InstallPath -StoppedOnly}
            catch{throw [AggregateException]::new('Gateway removal failed, and the services of the failed restore could not be disabled again.',[Exception[]]@($removalFailure,$_.Exception))}
        }
        throw
    }
}
if(-not$managedMaintenance){Assert-HyperWatchNoGatewayResidue}
Initialize-HyperWatchStateDirectory $SetupStateRoot
if($Action -in @('Modify','Repair')){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
}
$SetupLockPath=Join-Path $SetupStateRoot 'setup.lock'
$script:SetupLock=$null
try{
    $script:SetupLock=[IO.File]::Open($SetupLockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
}catch{
    throw 'Another HyperWatch Setup instance is already active for this SetupStateRoot.'
}
$LogRoot=Join-Path $SetupStateRoot 'logs'
$ProgressRoot=Join-Path $SetupStateRoot 'progress'
if($Action -eq 'Uninstall' -and ($RemoveData -or $CleanupFailedInstall)){
    # Keep the live progress channel and recovery evidence outside the storage
    # being removed, so the wizard can still prove its terminal result.
    $evidenceBase=Join-Path ([IO.Path]::GetPathRoot([Environment]::GetFolderPath('CommonApplicationData'))) 'HyperWatch-Uninstall-Evidence'
    Initialize-HyperWatchStateDirectory $evidenceBase
    $UninstallEvidenceRoot=Join-Path $evidenceBase $RunId
    Initialize-HyperWatchStateDirectory $UninstallEvidenceRoot
    $LogRoot=$UninstallEvidenceRoot
    $ProgressRoot=$UninstallEvidenceRoot
}
New-Item -ItemType Directory -Path $LogRoot -Force | Out-Null
New-Item -ItemType Directory -Path $ProgressRoot -Force | Out-Null
$LogPath=Join-Path $LogRoot ('setup-'+(Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')+'-'+$RunId+'.log')
$ProgressPath=Join-Path $ProgressRoot ($RunId+'.jsonl')
$script:ProgressSequence=0
$script:RollbackEvidenceToArchive=''
$script:CurrentSetupStage='package-validation'
$script:RollbackState='not-required'
# An attempted duplicate/partial Install must never authorize rollback of a
# pre-existing installation merely because its ledger matches package version.
$script:CleanInstallRollbackEligible=$false
$script:CreatedSniReservationPendingLedger=$false
function Write-SetupProgress([string]$Stage,[string]$State,[string]$Message){
    if($Stage -notmatch '^[a-z0-9-]{1,64}$'){throw 'Setup progress stage is invalid.'}
    if($State -notin @('running','success','failure','restart-required')){throw 'Setup progress state is invalid.'}
    if($State -eq 'running'){$script:CurrentSetupStage=$Stage}
    $script:ProgressSequence++
    $safe=([string]$Message -replace '[\r\n\0]+',' ').Trim()
    if($safe.Length -gt 500){$safe=$safe.Substring(0,500)}
    $record=[ordered]@{
        runId=$RunId
        action=$Action
        packageVersion=$SourcePackageVersion
        sourceCommit=$SourceCommit.ToLowerInvariant()
        gatewayMode=$GatewayPlan.effectiveMode
        gatewayStatus=$GatewayPlan.status
        gatewayReady=$false
        sequence=$script:ProgressSequence
        timestamp=(Get-Date).ToUniversalTime().ToString('o')
        stage=$Stage
        state=$State
        message=$safe
        rollbackState=$script:RollbackState
        logPath=$LogPath
    }
    $line=$record|ConvertTo-Json -Compress
    [IO.File]::AppendAllText($ProgressPath,$line+[Environment]::NewLine,(New-Object Text.UTF8Encoding($false)))
}
$protectedRunIds=@($RunId)
if(Test-Path -LiteralPath $StatePath -PathType Leaf){
    try{
        $pruneState=Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if([string]$pruneState.pendingAction -and [string]$pruneState.pendingRunId -match '^[0-9a-fA-F]{32}$'){
            $protectedRunIds += [string]$pruneState.pendingRunId
        }
    }catch{}
}
$cutoff=(Get-Date).ToUniversalTime().AddDays(-30)
Get-ChildItem -LiteralPath $LogRoot -File -Filter 'setup-*.log' -ErrorAction SilentlyContinue |
    Where-Object {
        if($_.LastWriteTimeUtc -ge $cutoff){return $false}
        foreach($protectedRunId in @($protectedRunIds | Select-Object -Unique)){
            if($_.Name -like ('*-'+$protectedRunId+'.log')){return $false}
        }
        return $true
    } |
    Sort-Object LastWriteTimeUtc |
    Select-Object -First 100 |
    Remove-Item -Force -ErrorAction SilentlyContinue
Start-Transcript -Path $LogPath -Force | Out-Null
foreach($file in $putBack){Write-Host "Setup put back a missing program file: $file"}
Write-SetupProgress 'package-validation' 'running' 'Validated package identity and started the Setup transaction.'
$script:PrerequisiteRestartRequired=$false
$script:WslPrerequisiteHelperActive=$false
$script:IisCertificateChangedThisRun=$false
$script:PreviousIisCertificateThumbprint=''
$script:IisOriginalReservationRemoved=$false
$script:IisReplacementReservationCreated=$false
$SetupPrerequisiteModule=Join-Path $SourcePath 'scripts\HyperWatch.SetupPrerequisites.psm1'
if(-not(Test-Path -LiteralPath $SetupPrerequisiteModule -PathType Leaf)){throw 'HyperWatch Setup prerequisite module is missing from the package.'}
Import-Module $SetupPrerequisiteModule -Force -ErrorAction Stop
Import-Module (Join-Path $SourcePath 'scripts\HyperWatch.IisPrerequisiteDownloads.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $SourcePath 'scripts\HyperWatch.MsiIdentity.psm1') -ErrorAction Stop
$script:PrerequisiteDownloadDirectory=''

function Assert-SafeIisSitePath([string]$Path){
    $full=[IO.Path]::GetFullPath($Path)
    Assert-NoManagedReparsePoint $full 'IisSitePath'
    $root=[IO.Path]::GetPathRoot($full)
    if($full.TrimEnd('\','/').Equals($root.TrimEnd('\','/'),[StringComparison]::OrdinalIgnoreCase)){
        throw 'IisSitePath cannot be a drive root.'
    }
    $windowsRoot=[IO.Path]::GetFullPath([Environment]::GetFolderPath('Windows'))
    if(Test-PathWithin $full $windowsRoot){throw 'IisSitePath cannot be inside the Windows directory.'}
    foreach($protected in @($InstallPath,$DataPath,$SourcePath,$SetupStateRoot)){
        if((Test-PathWithin $full $protected) -or (Test-PathWithin $protected $full)){
            throw 'IisSitePath must be a dedicated directory that does not overlap package, application, data, or Setup state.'
        }
    }
}

function Read-HyperWatchLiteralEnvConfigValues([string]$Path){
    if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){throw "HyperWatch configuration file not found: $Path"}
    $parsed=@{}
    $lineNumber=0
    foreach($rawLine in @(Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop)){
        $lineNumber++
        $line=[string]$rawLine
        if($lineNumber -eq 1){$line=$line.TrimStart([char]0xFEFF)}
        $trimmed=$line.Trim()
        if([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith('#')){continue}
        $match=[regex]::Match(
            $line,
            '^\s*\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*''((?:''''|[^''])*)''\s*(?:#.*)?$'
        )
        if(-not $match.Success){
            throw "HyperWatch config line $lineNumber is not a safe literal environment assignment."
        }
        $name=[string]$match.Groups[1].Value
        $canonical=$name.ToUpperInvariant()
        if($canonical -ne 'PORT' -and $canonical -ne 'NODE_ENV' -and $canonical -notmatch '^HYPERWATCH_[A-Z0-9_]+$'){
            throw "HyperWatch config line $lineNumber uses unsupported environment variable $name."
        }
        if($parsed.ContainsKey($canonical)){
            throw "HyperWatch config contains duplicate active assignment for $canonical."
        }
        $parsed[$canonical]=([string]$match.Groups[2].Value).Replace("''","'")
    }
    return $parsed
}

function Set-StateProperty($Object,[string]$Name,$Value){
    if($Object -is [hashtable]){$Object[$Name]=$Value;return}
    if($Object.PSObject.Properties.Name -contains $Name){$Object.$Name=$Value;return}
    $Object | Add-Member -NotePropertyName $Name -NotePropertyValue $Value
}
function Test-StateProperty($Object,[string]$Name){
    if($null -eq $Object){return $false}
    if($Object -is [hashtable]){return $Object.ContainsKey($Name)}
    return $Object.PSObject.Properties.Name -contains $Name
}
function Save-State($State){
    New-Item -ItemType Directory -Path $SetupStateRoot -Force | Out-Null
    Set-StateProperty $State 'updatedAt' ((Get-Date).ToUniversalTime().ToString('o'))
    $temp=Join-Path $SetupStateRoot ('setup-state.'+[guid]::NewGuid().ToString('N')+'.tmp')
    $backup=Join-Path $SetupStateRoot ('setup-state.'+[guid]::NewGuid().ToString('N')+'.bak')
    try{
        $json=$State | ConvertTo-Json -Depth 8
        [IO.File]::WriteAllText($temp,$json,(New-Object Text.UTF8Encoding($false)))
        if(Test-Path $StatePath -PathType Leaf){
            # Windows PowerShell/.NET Framework rejects a null backup path for this overload.
            # Use a same-directory disposable backup so the state replacement remains atomic.
            [IO.File]::Replace($temp,$StatePath,$backup,$true)
        }else{
            Move-Item -LiteralPath $temp -Destination $StatePath -ErrorAction Stop
        }
    }finally{
        Remove-Item $temp -Force -ErrorAction SilentlyContinue
        Remove-Item $backup -Force -ErrorAction SilentlyContinue
    }
}
function Load-State {
    if(-not(Test-Path $StatePath -PathType Leaf)){return $null}
    Assert-HyperWatchStateObject $StatePath
    return Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8 | ConvertFrom-Json
}
function Profile-Capabilities([string]$Profile){
    if($Profile -eq 'Standalone'){return @('standalone')}
    if($Profile -eq 'Cluster'){return @('cluster')}
    return @('cluster','standalone')
}
function Capabilities-Profile([string[]]$Capabilities){
    $normalized=@($Capabilities | ForEach-Object {$_.Trim().ToLowerInvariant()} | Where-Object {$_} | Sort-Object -Unique)
    if($normalized.Count -eq 1 -and $normalized[0] -eq 'cluster'){return 'Cluster'}
    if($normalized.Count -eq 1 -and $normalized[0] -eq 'standalone'){return 'Standalone'}
    if($normalized.Count -eq 2 -and $normalized -contains 'cluster' -and $normalized -contains 'standalone'){return 'Both'}
    throw ('Installed HyperWatch monitoring capabilities are invalid: '+($normalized -join ', '))
}
function Read-InstalledCapabilities {
    $config=Join-Path $InstallPath 'config\hyperwatch.env.ps1'
    if(-not(Test-Path -LiteralPath $config -PathType Leaf)){throw 'Installed HyperWatch config is missing.'}
    $script:InstalledConfigValues=Read-HyperWatchLiteralEnvConfigValues -Path $config
    $capabilityText=if($script:InstalledConfigValues.ContainsKey('HYPERWATCH_MONITORING_CAPABILITIES')){
        [string]$script:InstalledConfigValues['HYPERWATCH_MONITORING_CAPABILITIES']
    }else{'cluster'}
    $current=@(($capabilityText -split ',') | ForEach-Object {$_.Trim().ToLowerInvariant()} | Where-Object {$_} | Sort-Object -Unique)
    if(-not $current.Count){$current=@('cluster')}
    $invalid=@($current | Where-Object {$_ -notin @('cluster','standalone')})
    if($invalid.Count){throw ('Installed HyperWatch monitoring capabilities are unsupported: '+($invalid -join ', '))}
    return $current
}
function Test-Admin {
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Get-HyperWatchCheckpointManagedRuntime([object[]]$Recorded,[object[]]$Current){
    if($Recorded.Count -ne 3 -or $Current.Count -ne 3){throw 'GW_MAINTENANCE_PREREQUISITE_SERVICES_UNPROVEN'}
    foreach($now in $Current){
        $same=@($Recorded | Where-Object Name -ceq $now.Name)
        if($same.Count -ne 1){throw 'GW_MAINTENANCE_PREREQUISITE_SERVICES_UNPROVEN'}
        $before=$same[0]
        if($before.State -cnotin @('Running','Stopped') -or $before.Running -isnot [bool] -or
           $before.Running -ne ($before.State -ceq 'Running') -or $before.StartMode -cne $now.StartMode -or
           $before.StartName -ine $now.StartName -or $before.ServiceSid -cne $now.ServiceSid -or
           $before.ImagePath -cne $now.ImagePath -or $before.Role -cne $now.Role){
            throw 'GW_MAINTENANCE_PREREQUISITE_SERVICES_UNPROVEN'
        }
    }
    $core=@($Recorded | Where-Object Name -ceq 'HyperWatchCore')[0]
    $helper=@($Recorded | Where-Object Name -ceq 'HyperWatchHostHelper')[0]
    if($core.Running -and -not $helper.Running){throw 'GW_MAINTENANCE_PREREQUISITE_SERVICES_UNPROVEN'}
    return $Recorded
}
# HyperWatch stopped these services itself, so they have to run again: a failed
# restore stops all three, and a run that removed the gateway stopped Core.
function Get-HyperWatchRuntimeToRestore([object[]]$Runtime,[switch]$AfterRestore){
    $helperRuns=@($Runtime|Where-Object {$_.Name -ceq 'HyperWatchHostHelper' -and $_.Running}).Count -eq 1
    foreach($service in $Runtime){
        $copy=$service.PSObject.Copy()
        if($AfterRestore -or ($helperRuns -and $service.Name -ceq 'HyperWatchCore')){$copy.State='Running';$copy.Running=$true}
        $copy
    }
}
# Repair and Modify leave a service stopped that was stopped before, even one
# that had crashed. The last page would otherwise only report a success.
function Get-HyperWatchStoppedServicesNote{
    if($Action -cnotin @('Modify','Repair')){return}
    $stopped=@(Get-HyperWatchServiceDefinitions -InstallPath $InstallPath | Sort-Object StartOrder |
        Where-Object {(Get-Service -Name $_.Name -ErrorAction Stop).Status -cne 'Running'} | ForEach-Object {[string]$_.DisplayName})
    if($stopped.Count){
        ' Stopped before and still stopped: '+($stopped -join ', ')+'. '+$(if($stopped.Count -gt 1){'Start them in this order'}else{'Start it'})+' in the Windows Services window to use HyperWatch.'
    }
}
function Resolve-HyperWatchSetupBootstrapSid([string]$Principal){
    if(-not $Principal){
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        if(-not $identity.User -or $identity.User.Value -eq 'S-1-5-18'){
            throw 'BootstrapAdministrator is required when Setup is not running under an interactive Windows principal.'
        }
        return $identity.User.Value
    }
    if($Principal -match '^S-\d-'){
        $sid=[Security.Principal.SecurityIdentifier]::new($Principal)
        $null=$sid.Translate([Security.Principal.NTAccount])
    }else{
        $sid=[Security.Principal.NTAccount]::new($Principal.Trim()).Translate([Security.Principal.SecurityIdentifier])
    }
    return $sid.Value
}
function Save-HyperWatchPrerequisiteRestart($State){
    if($Action -cnotin @('Install','Modify')){throw 'Only Install and Modify may start a prerequisite restart. Complete prerequisite maintenance before running Repair.'}
    # Preserve the restart proof before running any other prerequisite and
    # before a later failure can enter clean-install rollback.
    $script:CleanInstallRollbackEligible=$false
    $script:PrerequisiteRestartRequired=$true
    Set-StateProperty $State.prerequisites 'rebootRequired' $true
    Set-StateProperty $State 'pendingAction' $Action
    Set-StateProperty $State 'pendingRunId' $RunId
    $boot=Get-HyperWatchSetupBootRecord
    Set-StateProperty $State.prerequisites 'restartBootUtc' ($boot.Utc.ToString('o'))
    Set-StateProperty $State.prerequisites 'restartBootRecordId' $boot.RecordId
    Set-StateProperty $State.prerequisites 'restartPackageManifestSha256' ((Get-FileHash -LiteralPath $PackageManifestPath).Hash.ToLowerInvariant())
    Set-StateProperty $State.prerequisites 'restartGatewayMode' $GatewayMode
    Set-StateProperty $State.prerequisites 'restartExternalGatewayUrl' $ExternalGatewayUrl
    Set-StateProperty $State.prerequisites 'restartMonitoringProfile' $MonitoringProfile
    Set-StateProperty $State.prerequisites 'restartIisSitePath' $IisSitePath
    Set-StateProperty $State.prerequisites 'restartHttpsThumbprint' $CertificateThumbprint
    Set-StateProperty $State.prerequisites 'restartBootstrapAdministrator' $bootstrapSid
    if($managedMaintenance){
        Set-StateProperty $State.prerequisites 'restartManagedServices' @($managedRestoreRuntime)
    }
    Save-State $State
}
function Stop-HyperWatchForPrerequisiteRestart($State){
    Save-HyperWatchPrerequisiteRestart $State
    Write-SetupProgress 'prerequisites' 'restart-required' 'Windows prerequisite installation requires a restart before HyperWatch application mutation can continue.'
    throw 'REBOOT_REQUIRED: Windows prerequisite installation requires a restart. HyperWatch application and IIS publication were not mutated. Restart the management VM, then run Setup again with the same action.'
}
function Get-HyperWatchIisDefaultContent {
    $root=[Environment]::ExpandEnvironmentVariables('%SystemDrive%\inetpub\wwwroot')
    $files=@()
    if(Test-Path -LiteralPath $root -PathType Container){
        $files=@(Get-ChildItem -LiteralPath $root -File -Force -Recurse -ErrorAction Stop | Sort-Object FullName | ForEach-Object {
            [pscustomobject]@{path=$_.FullName.Substring($root.Length).TrimStart('\');sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash}
        })
    }
    return ,$files
}
function Ensure-WindowsFeatures([string[]]$Names,[System.Collections.Generic.List[string]]$Owned,$State){
    if($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true'){return}
    $recordDefaultSite=$false
    Import-Module ServerManager -ErrorAction Stop
    foreach($name in $Names | Select-Object -Unique){
        $feature=Get-WindowsFeature -Name $name -ErrorAction Stop
        if(-not $feature){throw "Required Windows management feature is not available on this server: $name"}
        if(-not $feature.Installed){
            if($Action -notin @('Install','Modify')){throw "$Action requires Windows feature $name to already be installed; non-install lifecycle actions do not mutate prerequisite ownership before the application transaction."}
            if(-not $ConfirmPrerequisiteChanges){throw "Setup must install Windows feature $name. Re-run with -ConfirmPrerequisiteChanges after reviewing prerequisite changes."}
            # HW-46: feature installation takes minutes; show it instead of the last acquisition step.
            Write-SetupProgress 'prerequisites' 'running' ("Installing Windows feature "+$name)
            if($name -ceq 'Web-Server'){$recordDefaultSite=-not(Get-HyperWatchIisDefaultContent).Count}
            $result=Install-WindowsFeature -Name $name -ErrorAction Stop
            if(-not $result.Success){throw "Windows feature installation failed: $name"}
            $Owned.Add($name)
            # Record the start page IIS just created. Uninstall may treat the
            # default site as untouched only while these exact files are there.
            if($recordDefaultSite -and $name -clike 'Web-*'){Set-StateProperty $State.prerequisites 'iisDefaultContent' (Get-HyperWatchIisDefaultContent)}
            $State.prerequisites.addedFeatures=@($Owned | Select-Object -Unique)
            if($result.RestartNeeded -eq 'Yes'){
                Save-HyperWatchPrerequisiteRestart $State
            }else{
                Save-State $State
            }
        }
    }
}
function Ensure-ManagementPrerequisites([string]$Profile,[System.Collections.Generic.List[string]]$Owned,$State){
    $features=@(Get-HyperWatchSetupRequiredWindowsFeatures -MonitoringProfile $Profile)
    Ensure-WindowsFeatures $features $Owned $State
    if($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true'){
        if($env:HYPERWATCH_TEST_PREREQUISITE_REBOOT -eq 'true'){
            if($env:NODE_ENV -ne 'test'){throw 'Prerequisite reboot injection is allowed only when NODE_ENV=test.'}
            $script:PrerequisiteRestartRequired=$true
        }
        return
    }
    if($script:PrerequisiteRestartRequired){return}
    $required=@(Get-HyperWatchSetupRequiredCommands -MonitoringProfile $Profile)
    $missing=@($required | Where-Object {-not(Get-Command $_ -ErrorAction SilentlyContinue)})
    if($missing.Count){throw ('Required remote-management cmdlets remain unavailable after prerequisite installation: '+($missing-join ', '))}
}
function Test-HyperWatchIisRewritePresent {
    try {
        $spec=Get-HyperWatchIisMsiSpec 'iis-url-rewrite.msi'
        if(-not(Test-HyperWatchInstalledMsiIdentity $spec.productCode $spec.productVersion)){return $false}
        if(-not(Get-Module -ListAvailable WebAdministration)){return $false}
        Import-Module WebAdministration -ErrorAction Stop
        return @((Get-WebGlobalModule -ErrorAction Stop | Select-Object -ExpandProperty Name)) -contains 'RewriteModule'
    }catch{return $false}
}
function Get-HyperWatchIisProxyEnabled {
    # A missing ARR section returns $null without throwing on Windows Server 2025.
    # The IIS provider may return either a native boolean or an attribute wrapper.
    $setting=Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/proxy' -Name enabled -ErrorAction Stop
    if($null -eq $setting){throw 'IIS ARR proxy setting is unavailable. Install Microsoft Application Request Routing first.'}
    if($setting -is [bool]){return [bool]$setting}
    if($setting.PSObject.Properties.Name -contains 'Value'){
        $raw=$setting.Value
        if($raw -is [bool]){return [bool]$raw}
        if($null -ne $raw -and [string]$raw -in @('True','False')){
            return [bool]::Parse([string]$raw)
        }
    }
    throw 'IIS ARR proxy setting has an unsupported representation.'
}
function Test-HyperWatchIisArrPresent {
    try {
        $spec=Get-HyperWatchIisMsiSpec 'iis-arr.msi'
        if(-not(Test-HyperWatchInstalledMsiIdentity $spec.productCode $spec.productVersion)){return $false}
        if(-not(Get-Module -ListAvailable WebAdministration)){return $false}
        Import-Module WebAdministration -ErrorAction Stop
        $null=Get-HyperWatchIisProxyEnabled
        return $true
    }catch{return $false}
}
function Request-HyperWatchDownloadRetry([string]$Component,[string]$Failure){
    Add-Type -AssemblyName System.Windows.Forms
    $source=if($Component -ceq 'WSL'){'github.com'}else{'download.microsoft.com'}
    $owner=New-Object Windows.Forms.Form
    try{
        $owner.TopMost=$true;$owner.ShowInTaskbar=$false;$owner.StartPosition='CenterScreen';$owner.Size=[Drawing.Size]::new(1,1);$owner.Opacity=0
        $owner.Show();$owner.Activate()
        $text="Setup could not download the Microsoft $Component prerequisite from $source after several attempts."+[Environment]::NewLine+[Environment]::NewLine+
            "Reason: $Failure"+[Environment]::NewLine+[Environment]::NewLine+
            "Check that this server can reach $source, then choose Retry. Choose Cancel to stop Setup and roll back this install."
        $answer=[Windows.Forms.MessageBox]::Show($owner,$text,'HyperWatch Setup - download failed',[Windows.Forms.MessageBoxButtons]::RetryCancel,[Windows.Forms.MessageBoxIcon]::Warning)
        return $answer -eq [Windows.Forms.DialogResult]::Retry
    }finally{$owner.Dispose()}
}
function Invoke-AdministratorPrerequisiteStep([string]$Mode,[string]$Component,$State){
    if(-not $AllowMicrosoftPrerequisiteUi -or -not $ConfirmPrerequisiteChanges){
        throw 'MICROSOFT_PREREQUISITE_AUTHORIZATION_REQUIRED: In Setup, review and approve Microsoft acquisition and use the vendor installers. Unattended Setup requires preinstalled Microsoft prerequisites.'
    }
    Assert-HyperWatchInteractivePrerequisiteSession
    if(-not $script:PrerequisiteDownloadDirectory){
        $base=Join-Path $env:ProgramData 'HyperWatchAdministratorPrerequisites'
        $root=Join-Path $base ('setup-'+$RunId)
        if(Test-Path -LiteralPath $root){throw 'Microsoft prerequisite staging already exists.'}
        $script:PrerequisiteDownloadDirectory=$root
    }
    $helperArguments=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $PSScriptRoot 'Prepare-HyperWatchPrerequisites.ps1'),
        '-Action',$Mode,'-Component',$Component,'-AcquisitionDirectory',$script:PrerequisiteDownloadDirectory)
    if($Mode -ceq 'Acquire' -and $AdministratorPrerequisiteDirectory){
        $offline=[IO.Path]::GetFullPath($AdministratorPrerequisiteDirectory)
        if($offline.StartsWith($InstallPath.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or
            $offline.TrimEnd('\') -ieq $InstallPath.TrimEnd('\')){
            throw 'Use an administrator-owned offline directory outside the HyperWatch installation.'
        }
        $helperArguments+=@('-OfflineDirectory',$AdministratorPrerequisiteDirectory)
    }
    if($Mode -ceq 'Acquire' -and -not $AdministratorPrerequisiteDirectory){
        # The wizard polls this display-only file for the download bar.
        $helperArguments+=@('-DownloadStatusPath',(Join-Path $ProgressRoot ($RunId+'.download.json')))
        $sources=if($Component -ceq 'WSL'){'github.com'}else{'download.microsoft.com'}
        Write-SetupProgress 'prerequisites' 'running' ("Downloading Microsoft prerequisites for $Component from $sources. This needs internet access and can take several minutes on a slow connection.")
    }else{
        Write-SetupProgress 'prerequisites' 'running' ("Microsoft prerequisites: "+$Mode+" "+$Component)
    }
    while($true){
        $output=& $PowerShellExe @helperArguments
        $exitCode=$LASTEXITCODE
        if($exitCode -eq 3010){Save-HyperWatchPrerequisiteRestart $State}
        $result=($output -join [Environment]::NewLine)|ConvertFrom-Json -ErrorAction Stop
        # The helper already retried network failures. Before failing the whole
        # install, let the administrator fix the connection and download again.
        if($Mode -cne 'Acquire' -or $AdministratorPrerequisiteDirectory -or $exitCode -eq 0 -or
           -not(Test-HyperWatchRetryableDownloadFailure ([string]$result.failure))){break}
        Write-SetupProgress 'prerequisites' 'running' ("The $Component download failed: "+[string]$result.failure+". Waiting for the administrator to retry or cancel.")
        if(-not(Request-HyperWatchDownloadRetry $Component ([string]$result.failure))){break}
        Write-SetupProgress 'prerequisites' 'running' ("Retrying the $Component download.")
    }
    if($Mode -ceq 'Install' -and $result.restartRequired -eq $true){
        if($exitCode -eq 3010 -and $result.status -ceq 'MICROSOFT_PREREQUISITE_RESTART_REQUIRED'){
            if(@($result.components | Where-Object {$_.vendorExitCode -eq 1641}).Count){
                Stop-HyperWatchForPrerequisiteRestart $State
            }
            return
        }
        Save-HyperWatchPrerequisiteRestart $State
    }
    if($Mode -ceq 'Install' -and $exitCode -eq 2 -and $result.status -ceq 'SAFE_PREREQUISITE_STOP'){
        if($result.failure -ceq 'WINDOWS_RESTART_REQUIRED_BEFORE_MICROSOFT_INSTALLATION'){
            # Windows servicing can request a restart by itself while Setup runs.
            # Continue after that restart instead of rolling the install back.
            if(-not $script:PrerequisiteRestartRequired){Save-HyperWatchPrerequisiteRestart $State}
            return
        }
        if($script:PrerequisiteRestartRequired -and $result.failure -clike 'IIS_ROLE_REQUIRED:*'){return}
    }
    if($result.status -ceq 'DECLINED_WSL_PREREQUISITE_INSTALLATION'){
        throw 'MICROSOFT_PREREQUISITE_CANCELLED: The administrator declined the selected WSL installation after the licensing-material review. No WSL installer was started.'
    }
    if($result.status -ceq 'DECLINED_OR_CANCELLED_IN_MICROSOFT_INSTALLER'){
        throw 'MICROSOFT_PREREQUISITE_CANCELLED: The administrator cancelled or declined the vendor installer.'
    }
    $expected=if($Mode -ceq 'Acquire'){'ADMINISTRATOR_INPUTS_ACQUIRED_AND_VERIFIED'}else{'ADMINISTRATOR_PREREQUISITES_DETECTED'}
    if($exitCode -ne 0 -or $result.status -cne $expected){
        throw ('MICROSOFT_PREREQUISITE_FAILED: '+[string]$result.failure)
    }
}
function Remove-HyperWatchPrerequisiteDownloadStaging {
    if(-not $script:PrerequisiteDownloadDirectory){return}
    $path=$script:PrerequisiteDownloadDirectory
    if(-not(Test-Path -LiteralPath $path)){$script:PrerequisiteDownloadDirectory='';return}
    Assert-NoManagedReparsePoint $path 'Prerequisite staging'
    Assert-HyperWatchStateObject $path
    $failure=$null
    for($i=0;$i -lt 4;$i++){
        try{
            if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop}
            $failure=$null
            break
        }catch{ $failure=$_.Exception.Message; [GC]::Collect();[GC]::WaitForPendingFinalizers(); Start-Sleep -Milliseconds 400 }
    }
    if($failure){throw "Setup could not securely remove the temporary verified Microsoft MSI downloads: $failure"}
    $script:PrerequisiteDownloadDirectory=''
    }
function Ensure-IisProxyModules([System.Collections.Generic.List[object]]$OwnedPackages,$State){
    if($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true'){return}
    if($script:PrerequisiteRestartRequired){return}
    if(-not(Test-HyperWatchIisRewritePresent) -or -not(Test-HyperWatchIisArrPresent)){
        throw 'IIS_ADMINISTRATOR_PREREQUISITES_REQUIRED: Microsoft prerequisites must already be installed and validated. HyperWatch does not install or own administrator-acquired IIS MSIs.'
    }
}
function Ensure-IisProxyConfiguration($State){
    if($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true'){return}
    Import-Module WebAdministration -ErrorAction Stop

    if(-not(Test-StateProperty $State.iis 'proxyEnabledBySetup')){Set-StateProperty $State.iis 'proxyEnabledBySetup' $false}
    if(-not(Test-StateProperty $State.iis 'allowedServerVariablesAdded')){Set-StateProperty $State.iis 'allowedServerVariablesAdded' @()}

    $proxyEnabled=Get-HyperWatchIisProxyEnabled
    if(-not $proxyEnabled){
        if($Action -notin @('Install','Modify')){throw "$Action requires ARR proxying to already be enabled; non-install lifecycle actions validate existing IIS topology instead of mutating it."}
        Set-StateProperty $State.iis 'proxyEnabledBySetup' $true
        Save-State $State
        Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/proxy' -Name enabled -Value $true
    }

    $filter='system.webServer/rewrite/allowedServerVariables'
    $required=@('HTTP_X_HYPERWATCH_USER','HTTP_X_HYPERWATCH_USER_SID','HTTP_X_HYPERWATCH_ROLE','HTTP_X_HYPERWATCH_PROXY_SECRET','HTTP_X_HYPERWATCH_PROXY_REQUEST')
    $config=Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $filter -ErrorAction Stop
    $existing=@($config.Collection | ForEach-Object {[string]$_.name})
    $added=@($State.iis.allowedServerVariablesAdded | ForEach-Object {[string]$_})
    foreach($name in $required){
        if($existing -contains $name){continue}
        if($Action -notin @('Install','Modify')){throw "$Action requires rewrite server variable $name to already be allowlisted; non-install lifecycle actions validate existing IIS topology instead of mutating it."}
        if($added -notcontains $name){
            $added += $name
            Set-StateProperty $State.iis 'allowedServerVariablesAdded' @($added)
            Save-State $State
        }
        Add-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $filter -Name '.' -Value @{name=$name}
        $existing += $name
    }

    $proxyVerify=Get-HyperWatchIisProxyEnabled
    if(-not $proxyVerify){throw 'ARR proxying could not be enabled for HyperWatch loopback publishing.'}
    $verify=Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $filter -ErrorAction Stop
    $names=@($verify.Collection | ForEach-Object {[string]$_.name})
    foreach($name in $required){
        if($names -notcontains $name){throw "Required HyperWatch rewrite server variable was not allowlisted: $name"}
    }
}
function Get-IisBindingThumbprint($Binding){
    # Host-specific SNI can return a blank Get-WebBinding.certificateHash.
    # Confirm the exact HTTP.SYS entry in the IIS SSL provider instead.
    $entries=@(Get-HyperWatchIisSniReservations $Binding)
    if($entries.Count -ne 1){
        throw 'Expected exactly one SSL mapping for the selected HTTPS hostname and port 443.'
    }
    return Get-HyperWatchIisSniThumbprint $entries[0]
}
function Get-HyperWatchIisSniReservations($Binding){
    $info=[string]$Binding.bindingInformation
    if(-not $info.EndsWith((':443:'+$HostName),[StringComparison]::OrdinalIgnoreCase)){
        throw 'Unexpected IIS HTTPS hostname; refusing unrelated mapping.'
    }
    if(([int]$Binding.sslFlags -band 1) -ne 1){
        throw 'HyperWatch IIS binding does not have SNI enabled.'
    }
    Get-ChildItem -Path 'IIS:\SslBindings' -ErrorAction Stop | Where-Object {
        ([string]$_.Host).Equals($HostName,[StringComparison]::OrdinalIgnoreCase) -and
        [int]$_.Port -eq 443
    }
}
function Get-HyperWatchIisSniThumbprint($Reservation){
    if([string]$Reservation.PSChildName -ine ('!443!'+$HostName) -or [string]$Reservation.Store -ine 'My'){
        throw 'Unexpected IIS SSL provider child name or certificate store.'
    }
    $thumb=([string]$Reservation.Thumbprint).Replace(' ','').Replace('-','').ToUpperInvariant()
    if($thumb -notmatch '^[0-9A-F]{40}$'){throw 'IIS SSL mapping has invalid thumbprint.'}
    return $thumb
}
function Get-HyperWatchIisCertificateSiteBinding {
    $bindings=@(Get-WebBinding -Name $SiteName -Protocol https -ErrorAction Stop | Where-Object {
        $_.bindingInformation -match ":443:$([regex]::Escape($HostName))$"
    })
    if($bindings.Count -ne 1){throw 'Expected exactly one IIS site binding for certificate maintenance.'}
    return $bindings[0]
}
function Assert-HyperWatchIisCertificateHostExclusive {
    # An SNI reservation is shared by host and port across IIS sites.
    foreach($otherSite in @(Get-Website -ErrorAction Stop)){
        if([string]$otherSite.Name -ieq $SiteName){continue}
        foreach($binding in @(Get-WebBinding -Name ([string]$otherSite.Name) -Protocol https -ErrorAction Stop)){
            if(([string]$binding.bindingInformation).EndsWith((':443:'+$HostName),[StringComparison]::OrdinalIgnoreCase)){
                throw 'Another IIS site references the selected HTTPS hostname; refusing certificate changes.'
            }
        }
    }
}
function Remove-HyperWatchIisSniReservation($Reservation){
    # Creation uses a wildcard IPv4 address. IIS enumerates the live SNI
    # reservation without that address, as in the owned Uninstall path.
    $null=Get-HyperWatchIisSniThumbprint $Reservation
    Remove-Item -Path ('IIS:\SslBindings\'+$Reservation.PSChildName) -Force -ErrorAction Stop
}
function New-HyperWatchIisRenewalReservation($Binding,$Certificate){
    if(@(Get-HyperWatchIisSniReservations $Binding).Count){
        throw 'An HTTPS SNI reservation remains; refusing to overwrite it.'
    }
    Push-Location IIS:\SslBindings
    try{
        New-Item ("0.0.0.0!443!$HostName") -Value $Certificate -SSLFlags 1 -ErrorAction Stop | Out-Null
    }finally{Pop-Location}
}
function Assert-NoExistingIisSniReservation([string]$DnsName){
    # An orphaned HTTP.SYS SSL reservation may outlive its IIS website.
    # Clean Setup has no ownership claim over that mapping, even when IIS has
    # no conflicting site binding. Preserve it and require owner-led recovery.
    $reservation=@(Get-ChildItem -Path 'IIS:\SslBindings' -ErrorAction Stop | Where-Object {
        ([string]$_.Host).Equals($DnsName,[StringComparison]::OrdinalIgnoreCase) -and
        [int]$_.Port -eq 443
    })
    if($reservation.Count){
        throw "A pre-existing HTTPS 443 SNI certificate reservation for $DnsName is not owned by this clean Setup transaction. Resolve its ownership before installation; Setup will not remove or replace it."
    }
}
function Save-HyperWatchCreatedSniReservation($State){
    # If durable ownership fails after IIS mutation, preserve all recovery
    # state. The rollback child cannot safely infer this in-memory creation.
    $script:CreatedSniReservationPendingLedger=$true
    Set-StateProperty $State.iis 'sniReservationCreated' $true
    Save-State $State
    $script:CreatedSniReservationPendingLedger=$false
}
function Assert-HyperWatchRollbackLedgerComplete {
    if($script:CreatedSniReservationPendingLedger){
        throw 'The HTTPS SNI reservation was created but its ownership could not be persisted. Preserve the IIS reservation and protected Setup ledger for ownership recovery; destructive rollback is not authorized.'
    }
}
function Assert-HyperWatchSetupHttpsCertificate($State){
    if($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true'){return}
    $certificateCheck=Get-HyperWatchSetupCertificateCheck -Action $Action -HostName $HostName -CertificateThumbprint $CertificateThumbprint -AllowUntrustedSelfSignedCertificate:$AllowUntrustedSelfSignedCertificate -OwnedState $State
    if($certificateCheck.state -notin @('ready','external-review')){
        throw ('HTTPS certificate validation failed: '+$certificateCheck.current+'. '+$certificateCheck.remediation)
    }
}
function Ensure-IisSite($State){
    if($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true'){
        if(-not $IisSitePath){$script:IisSitePath=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Web'}
        $script:IisSitePath=[IO.Path]::GetFullPath($script:IisSitePath)
        Assert-SafeIisSitePath $script:IisSitePath
        New-Item -ItemType Directory -Path $script:IisSitePath -Force | Out-Null
        return
    }
    if(-not $HostName){throw 'HostName is required for the production HTTPS site.'}
    if(-not $CertificateThumbprint){throw 'CertificateThumbprint is required for the production HTTPS site.'}
    # Revalidate the same hostname/chain policy used by System Check immediately
    # before publication, including invocation through the production EXE.
    Assert-HyperWatchSetupHttpsCertificate $State
    Import-Module WebAdministration -ErrorAction Stop

    $thumbprint=$CertificateThumbprint.Replace(' ','').ToUpperInvariant()
    $cert=Get-Item ("Cert:\LocalMachine\My\"+$thumbprint) -ErrorAction Stop
    if(-not $cert.HasPrivateKey){throw 'Selected HTTPS certificate has no private key.'}
    $now=[DateTime]::UtcNow
    if($cert.NotBefore.ToUniversalTime() -gt $now -or $cert.NotAfter.ToUniversalTime() -le $now){throw 'Selected HTTPS certificate is not currently valid.'}
    $eku=@($cert.EnhancedKeyUsageList | ForEach-Object {[string]$_.ObjectId})
    if($eku -notcontains '1.3.6.1.5.5.7.3.1'){throw 'Selected HTTPS certificate is not valid for Server Authentication.'}

    $site=Get-Website -Name $SiteName -ErrorAction SilentlyContinue
    if($site){
        if($Action -eq 'Install'){
            throw "Clean Install will not adopt a pre-existing IIS site. Use a new dedicated HyperWatch site name/path, or use Modify/Repair only for an existing recognized same-version HyperWatch installation."
        }
        if(-not $IisSitePath){$script:IisSitePath=[IO.Path]::GetFullPath([string]$site.PhysicalPath)}
        $script:IisSitePath=[IO.Path]::GetFullPath($script:IisSitePath)
        Assert-SafeIisSitePath $script:IisSitePath
        $expectedPath=[IO.Path]::GetFullPath($script:IisSitePath)
        $actualPath=[IO.Path]::GetFullPath([string]$site.PhysicalPath)
        if(-not $actualPath.Equals($expectedPath,[StringComparison]::OrdinalIgnoreCase)){
            throw "Existing IIS site $SiteName uses a different physical path. Setup will not retarget a pre-existing site."
        }
        if(-not ([string]$site.ApplicationPool).Equals($IisAppPoolName,[StringComparison]::OrdinalIgnoreCase)){
            throw "Existing IIS site $SiteName uses application pool '$($site.ApplicationPool)', not '$IisAppPoolName'. Setup will not retarget a pre-existing site."
        }
        if(-not(Test-Path "IIS:\AppPools\$IisAppPoolName")){
            throw "Existing IIS site $SiteName references missing application pool $IisAppPoolName."
        }
        $pool=Get-Item "IIS:\AppPools\$IisAppPoolName" -ErrorAction Stop
        if([string]$pool.managedRuntimeVersion -ne 'v4.0' -or [string]$pool.managedPipelineMode -ne 'Integrated'){
            throw "Existing IIS application pool $IisAppPoolName must already use .NET CLR v4.0 and Integrated pipeline. Setup will not rewrite pre-existing pool settings."
        }

        $bindings=@(Get-WebBinding -Name $SiteName)
        if(@($bindings|Where-Object{[string]$_.protocol -ne 'https'}).Count){
            throw "Existing IIS site $SiteName contains a non-HTTPS binding. Setup will not rewrite pre-existing site bindings."
        }
        $hostBinding=@($bindings|Where-Object{
            [string]$_.protocol -eq 'https' -and
            [string]$_.bindingInformation -match ":443:$([regex]::Escape($HostName))$"
        })
        if($hostBinding.Count -ne 1){
            throw "Existing IIS site $SiteName must already have exactly one HTTPS 443 binding for $HostName."
        }
        $boundThumbprint=Get-IisBindingThumbprint $hostBinding[0]
        $recordedThumbprint=([string]$State.iis.certificateThumbprint).Replace(' ','').ToUpperInvariant()
        if($recordedThumbprint -notmatch '^[0-9A-F]{40}$'){
            throw 'HyperWatch Setup ownership state does not contain a valid current IIS certificate thumbprint.'
        }
        if(-not $boundThumbprint.Equals($recordedThumbprint,[StringComparison]::OrdinalIgnoreCase)){
            throw 'Existing HyperWatch IIS binding certificate does not match Setup ownership state. Setup will not adopt or overwrite an unproven binding.'
        }

        $existingApp=Get-WebApplication -Site $SiteName -Name 'app' -ErrorAction SilentlyContinue
        $expectedAppPath=[IO.Path]::GetFullPath((Join-Path $expectedPath 'app'))
        if(-not $existingApp){
            throw "Existing IIS site $SiteName is not a recognized HyperWatch site because the protected /app application is missing."
        }
        $actualAppPath=[IO.Path]::GetFullPath([string]$existingApp.PhysicalPath)
        if(-not $actualAppPath.Equals($expectedAppPath,[StringComparison]::OrdinalIgnoreCase)){
            throw "Existing IIS site $SiteName has a protected /app application at an unmanaged path. Setup will not retarget it."
        }
        $existingAppConfig=Join-Path $expectedAppPath 'web.config'
        if(-not(Test-Path $existingAppConfig -PathType Leaf) -or
           -not(Select-String -LiteralPath $existingAppConfig -Pattern 'HyperWatchWindowsAuthBridge' -Quiet)){
            throw "Existing IIS site $SiteName is not a recognized HyperWatch protected application."
        }

        if(-not $thumbprint.Equals($recordedThumbprint,[StringComparison]::OrdinalIgnoreCase)){
            if($Action -ne 'Modify'){
                throw 'HTTPS certificate changes are supported only through Modify. Repair preserves the recorded certificate.'
            }

            if($State.iis.siteCreated -ne $true -or
               ((Test-StateProperty $State.iis 'sniReservationCreated') -and $State.iis.sniReservationCreated -ne $true)){
                throw 'Certificate replacement requires a Setup-owned IIS site and SNI reservation.'
            }
            Assert-HyperWatchIisCertificateHostExclusive
            $renewalBinding=Get-HyperWatchIisCertificateSiteBinding
            $current=@(Get-HyperWatchIisSniReservations $renewalBinding)
            if($current.Count -ne 1 -or (Get-HyperWatchIisSniThumbprint $current[0]) -cne $recordedThumbprint){
                throw 'The recorded HTTPS reservation changed before replacement; refusing to mutate it.'
            }
            $script:PreviousIisCertificateThumbprint=$recordedThumbprint
            $script:IisCertificateChangedThisRun=$true
            try{
                Remove-HyperWatchIisSniReservation $current[0]
                $script:IisOriginalReservationRemoved=$true
                New-HyperWatchIisRenewalReservation $renewalBinding $cert
                $script:IisReplacementReservationCreated=$true

                $verify=Get-HyperWatchIisCertificateSiteBinding
                if(-not (Get-IisBindingThumbprint $verify).Equals($thumbprint,[StringComparison]::OrdinalIgnoreCase)){
                    throw 'HyperWatch certificate renewal could not prove the new IIS binding.'
                }

                Set-StateProperty $State.iis 'certificateThumbprint' $thumbprint
                Save-State $State
            }catch{
                $renewalFailure=$_.Exception
                try{
                    Restore-HyperWatchIisCertificateIfChanged $State
                    $script:RollbackState='proven'
                }
                catch{
                    $script:RollbackState='unproven'
                    throw "HyperWatch certificate renewal failed and rollback could not be proven: $($_.Exception.Message). Original: $($renewalFailure.Message)"
                }
                throw $renewalFailure
            }
        }

        Set-StateProperty $State.iis 'sitePath' $script:IisSitePath
        # These flags record lifetime ownership, not creation in this run.
        # Repair/Modify must retain the original clean Install's ownership so
        # later Uninstall/rollback can remove its site, pool, path and SNI.
        # Pre-existing unowned objects keep their original false flags.
        Save-State $State
        return
    }

    if($Action -ne 'Install'){throw "$Action requires an existing HyperWatch IIS site. Only clean Install creates IIS site/application-pool/binding infrastructure."}
    # A clean install must not adopt another site's pool or orphaned SNI/HTTP.SYS state.
    if(Test-Path "IIS:\AppPools\$IisAppPoolName"){
        throw "Clean Install will not adopt the pre-existing IIS application pool $IisAppPoolName."
    }
    Assert-NoExistingIisSniReservation $HostName
    if(-not $IisSitePath){$script:IisSitePath=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Web'}
    $script:IisSitePath=[IO.Path]::GetFullPath($script:IisSitePath)
    Assert-SafeIisSitePath $script:IisSitePath
    $sitePathExisted=Test-Path $script:IisSitePath -PathType Container
    Initialize-HyperWatchStateDirectory $script:IisSitePath @('S-1-5-32-545','S-1-5-32-568','S-1-5-17')
    if(-not $sitePathExisted){
        Set-StateProperty $State.iis 'sitePathCreated' $true
        Set-StateProperty $State.iis 'sitePath' $script:IisSitePath
        Save-State $State
    }

    $poolExisted=Test-Path "IIS:\AppPools\$IisAppPoolName"
    if(-not $poolExisted){
        New-WebAppPool -Name $IisAppPoolName | Out-Null
        Set-StateProperty $State.iis 'appPoolCreated' $true
        Save-State $State
        Set-ItemProperty "IIS:\AppPools\$IisAppPoolName" -Name managedRuntimeVersion -Value 'v4.0'
        Set-ItemProperty "IIS:\AppPools\$IisAppPoolName" -Name managedPipelineMode -Value 'Integrated'
    } else {
        $pool=Get-Item "IIS:\AppPools\$IisAppPoolName" -ErrorAction Stop
        if([string]$pool.managedRuntimeVersion -ne 'v4.0' -or [string]$pool.managedPipelineMode -ne 'Integrated'){
            throw "Existing IIS application pool $IisAppPoolName must already use .NET CLR v4.0 and Integrated pipeline. Setup will not rewrite pre-existing pool settings."
        }
    }

    New-Website -Name $SiteName -PhysicalPath $script:IisSitePath -ApplicationPool $IisAppPoolName -Port 443 -HostHeader $HostName -Ssl | Out-Null
    Set-StateProperty $State.iis 'siteCreated' $true
    Set-StateProperty $State.iis 'sitePath' $script:IisSitePath
    Save-State $State
    # New-Website defaults to sslFlags=0. Enable host-specific SNI after
    # recording site ownership, so failure still permits safe rollback.
    Set-WebBinding -Name $SiteName -BindingInformation "*:443:$HostName" -PropertyName sslFlags -Value 1 -ErrorAction Stop
    $sniBinding=Get-WebBinding -Name $SiteName -Protocol https | Where-Object {
        $_.bindingInformation -match ":443:$([regex]::Escape($HostName))$"
    } | Select-Object -First 1
    if(-not $sniBinding -or ([int]$sniBinding.sslFlags -band 1) -ne 1){
        throw 'Setup-created IIS HTTPS binding could not enable SNI.'
    }


    $binding=Get-WebBinding -Name $SiteName -Protocol https | Where-Object {$_.bindingInformation -match ":443:$([regex]::Escape($HostName))$"} | Select-Object -First 1
    if(-not $binding){throw 'Setup-created IIS site did not expose the expected HTTPS binding.'}

    # Recheck immediately before binding the certificate. A concurrently added
    # reservation belongs to another transaction; never replace it.
    Assert-NoExistingIisSniReservation $HostName
    Push-Location IIS:\SslBindings
    try{
        $sslPath="0.0.0.0!443!$HostName"
        if(Test-Path $sslPath){
            throw "Clean Install found an existing HTTPS 443 SNI reservation for $HostName; refusing to replace it."
        }
        New-Item $sslPath -Value $cert -SSLFlags 1 | Out-Null
        Save-HyperWatchCreatedSniReservation $State
    } finally {Pop-Location}

    $verifyBinding=Get-WebBinding -Name $SiteName -Protocol https | Where-Object {$_.bindingInformation -match ":443:$([regex]::Escape($HostName))$"} | Select-Object -First 1
    if(-not $verifyBinding -or -not (Get-IisBindingThumbprint $verifyBinding).Equals($thumbprint,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Setup-created IIS HTTPS binding did not retain the selected certificate.'
    }
}
function Restore-HyperWatchIisCertificateIfChanged($State){
    if(-not $script:IisCertificateChangedThisRun){return}
    Import-Module WebAdministration -ErrorAction Stop
    $binding=Get-HyperWatchIisCertificateSiteBinding
    $current=@(Get-HyperWatchIisSniReservations $binding)
    if($current.Count -gt 1){throw 'Certificate rollback found ambiguous HTTPS reservations.'}
    $liveThumbprint=if($current.Count){Get-HyperWatchIisSniThumbprint $current[0]}else{''}
    if($liveThumbprint -cne $script:PreviousIisCertificateThumbprint){
        if(-not $script:IisOriginalReservationRemoved -or ($current.Count -and
           (-not $script:IisReplacementReservationCreated -or $liveThumbprint -cne $CertificateThumbprint))){
            throw 'Certificate rollback cannot prove the reservation belongs to this transaction.'
        }
        Assert-HyperWatchIisCertificateHostExclusive
        $previous=Get-Item -LiteralPath ("Cert:\LocalMachine\My\"+$script:PreviousIisCertificateThumbprint) -ErrorAction Stop
        if($current.Count){
            Remove-HyperWatchIisSniReservation $current[0]
            $script:IisReplacementReservationCreated=$false
        }
        New-HyperWatchIisRenewalReservation $binding $previous
    }
    if((Get-IisBindingThumbprint (Get-HyperWatchIisCertificateSiteBinding)) -cne $script:PreviousIisCertificateThumbprint){
        throw 'HyperWatch certificate rollback could not restore the previous IIS binding.'
    }
    Set-StateProperty $State.iis 'certificateThumbprint' $script:PreviousIisCertificateThumbprint
    Save-State $State
    $script:IisCertificateChangedThisRun=$false
    $script:IisOriginalReservationRemoved=$false
    $script:IisReplacementReservationCreated=$false
}

function Install-HyperWatchDesktopShortcut($State){
    if($TestLocalSystem){return}
    if($Action -ne 'Install'){return}
    $desktop=[Environment]::GetFolderPath('CommonDesktopDirectory')
    if([string]::IsNullOrWhiteSpace($desktop) -or -not(Test-Path -LiteralPath $desktop -PathType Container)){
        throw 'Windows Common Desktop is unavailable; Setup will not write a shortcut into an unknown location.'
    }
    $path=Join-Path ([IO.Path]::GetFullPath($desktop)) 'HyperWatch.url'
    Assert-NoManagedReparsePoint $path 'HyperWatch desktop shortcut'
    $iconPath=Join-Path $InstallPath 'public\assets\hyperwatch-mark.ico'
    if(-not(Test-Path -LiteralPath $iconPath -PathType Leaf)){
        throw 'The installed HyperWatch desktop icon is missing from the verified package.'
    }
    if([string]::IsNullOrWhiteSpace($HostName)){throw 'HyperWatch desktop shortcut requires its HTTPS hostname.'}
    $url='https://'+$HostName+'/'
    $content="[InternetShortcut]`r`nURL=$url`r`nIconFile=$iconPath`r`nIconIndex=0`r`n"
    [byte[]]$bytes=(New-Object System.Text.UTF8Encoding($false)).GetBytes($content)
    $hasher=[Security.Cryptography.SHA256]::Create()
    try{$hash=[BitConverter]::ToString($hasher.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}
    finally{$hasher.Dispose()}
    $recorded=$null
    if(Test-StateProperty $State 'desktopShortcut'){$recorded=$State.desktopShortcut}
    if($recorded){
        if($recorded.createdBySetup -ne $true -or
           -not [string]::Equals([string]$recorded.path,$path,[StringComparison]::OrdinalIgnoreCase) -or
           -not [string]::Equals([string]$recorded.url,$url,[StringComparison]::Ordinal) -or
           -not [string]::Equals([string]$recorded.sha256,$hash,[StringComparison]::OrdinalIgnoreCase)){
            throw 'Desktop shortcut ownership state differs from the configured HyperWatch URL; refusing adoption.'
        }
        if(Test-Path -LiteralPath $path){
            $live=(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
            if(-not [string]::Equals($live,$hash,[StringComparison]::OrdinalIgnoreCase)){
                throw 'The existing HyperWatch desktop shortcut is modified; refusing to overwrite it.'
            }
            return
        }
    }else{
        if(Test-Path -LiteralPath $path){
            throw 'An unrelated HyperWatch desktop shortcut exists. Rename it before installing; Setup will not overwrite it.'
        }
        # Own the expected exact bytes before creation so failed Install
        # can roll back this file without adopting unrelated desktop items.
        Set-StateProperty $State 'desktopShortcut' ([pscustomobject]@{
            createdBySetup=$true
            path=$path
            url=$url
            sha256=$hash
        })
        Save-State $State
    }
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{
        $stream.Write($bytes,0,$bytes.Length)
        $stream.Flush($true)
    }finally{$stream.Dispose()}
    $actual=(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
    if(-not [string]::Equals($actual,$hash,[StringComparison]::OrdinalIgnoreCase)){
        throw 'HyperWatch desktop shortcut was not verified after creation.'
    }
    Write-SetupProgress 'validation' 'running' 'Created the all-users HyperWatch desktop shortcut for the configured HTTPS site.'
}

function Assert-HyperWatchPostActionState($State,[switch]$AllServicesStopped,[object[]]$ServicesBefore=@()){
    if($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true'){return}
    $validator=Join-Path $InstallPath 'scripts\Test-HyperWatchInstallation.ps1'
    if(-not(Test-Path -LiteralPath $validator -PathType Leaf)){throw 'Installed HyperWatch validation script is missing.'}
    $validationArgs=@('-InstallPath',$InstallPath,'-ExpectedVersion',$SourcePackageVersion,'-ServiceRuntime')
    if($ServicesBefore.Count){
        if($AllServicesStopped -or $ServicesBefore.Count -ne 3){throw 'Maintenance validation requires one complete service disposition.'}
        foreach($definition in @(Get-HyperWatchServiceDefinitions -InstallPath $InstallPath)){
            $before=@($ServicesBefore | Where-Object {$_.Name -ceq $definition.Name})
            if($before.Count -ne 1 -or $before[0].State -cnotin @('Running','Stopped')){throw 'Maintenance service disposition is missing, duplicated or unsettled.'}
            $previous=$before[0]
            $observed=Assert-HyperWatchServiceLeaseIdentity -State $previous -InstallPath $InstallPath
            if($observed.StartMode -cne $previous.StartMode -or $observed.State -cne $previous.State){throw ('Maintenance did not restore the captured service disposition: '+$previous.Name)}
            if(-not $previous.Running){
                switch -CaseSensitive ($previous.Name){
                    'HyperWatchCore' {$validationArgs+='-RuntimeStopped'}
                    'HyperWatchCollector' {$validationArgs+='-CollectorStopped'}
                    'HyperWatchHostHelper' {$validationArgs+='-HostHelperStopped'}
                }
            }
        }
    }elseif($AllServicesStopped){$validationArgs+=@('-RuntimeStopped','-CollectorStopped','-HostHelperStopped')}
    & $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $validator @validationArgs
    if($LASTEXITCODE -ne 0){throw 'Installed HyperWatch runtime validation failed.'}

    $accessRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode Status -StatePath $AccessGroupStatePath
    if($LASTEXITCODE -ne 0){throw 'Installed HyperWatch access-group validation failed.'}
    $access=$accessRaw|Select-Object -Last 1|ConvertFrom-Json
    if(-not $access.ok -or @($access.groups).Count -ne 3){throw 'Installed HyperWatch access-group state is incomplete.'}

    Import-Module WebAdministration -ErrorAction Stop
    $site=Get-Website -Name $SiteName -ErrorAction Stop
    if(-not $site){throw 'Installed HyperWatch IIS site is missing.'}
    $binding=@(Get-WebBinding -Name $SiteName -Protocol https | Where-Object {$_.bindingInformation -match ":443:$([regex]::Escape($HostName))$"})
    if($binding.Count -ne 1){throw 'Installed HyperWatch HTTPS binding is missing or ambiguous.'}
    $expected=([string]$State.iis.certificateThumbprint).Replace(' ','').ToUpperInvariant()
    if(-not (Get-IisBindingThumbprint $binding[0]).Equals($expected,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Installed HyperWatch HTTPS binding certificate does not match Setup ownership state.'
    }
    $windowsAuth=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location ($SiteName+'/app') -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled -ErrorAction Stop).Value
    $anonymousAuth=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location ($SiteName+'/app') -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -ErrorAction Stop).Value
    if(-not $windowsAuth -or $anonymousAuth){throw 'Installed HyperWatch IIS authentication boundary is not Windows-Authentication-only.'}
}

function Set-Capabilities([string[]]$Capabilities){
    $config=Join-Path $InstallPath 'config\hyperwatch.env.ps1'
    if(-not(Test-Path $config -PathType Leaf)){throw 'Installed HyperWatch config is missing for Modify.'}
    $text=Get-Content $config -Raw -Encoding UTF8
    $value=($Capabilities | Sort-Object -Unique)-join ','
    $literal="'"+($value -replace "'","''")+"'"
    if($text -match '(?m)^\$env:HYPERWATCH_MONITORING_CAPABILITIES\s*=.*$'){
        $text=[regex]::Replace($text,'(?m)^\$env:HYPERWATCH_MONITORING_CAPABILITIES\s*=.*$',('$env:HYPERWATCH_MONITORING_CAPABILITIES = '+$literal))
    }else{$text += [Environment]::NewLine+'$env:HYPERWATCH_MONITORING_CAPABILITIES = '+$literal+[Environment]::NewLine}
    Set-Content $config $text -Encoding UTF8
}

try{
    if(-not(Test-Admin)){throw 'HyperWatch Setup must run elevated as Administrator.'}
    if($Action -eq 'Install'){
        # Wizard action discovery is not a substitute for a production script gate.
        # A direct or stale clean Install against a healthy existing system must
        # never fall through the failure handler into RemoveData rollback.
        $start=Get-HyperWatchSetupActionState -SetupStateRoot $SetupStateRoot -InstallPath $InstallPath -ExpectedVersion $SourcePackageVersion
        $fresh=[string]$start.state -eq 'clean'
        $resume=[string]$start.state -eq 'resume' -and [string]$start.pendingAction -eq 'Install'
        if(-not($fresh -or $resume)){
            $refusal=[InvalidOperationException]::new('CLEAN_INSTALL_REFUSED: Existing, ambiguous, or partial HyperWatch ownership prevents a new clean Install. '+[string]$start.message)
            $refusal.Data['HyperWatchCleanInstallRefused']=$true
            throw $refusal
        }
        if($fresh -or $resume){
            # Install-HyperWatch.ps1 already refuses non-empty paths, but
            # detecting them only after Setup created a rollback ledger would
            # let RemoveData erase pre-existing user content on failure.
            Assert-HyperWatchCleanInstallRoots @($InstallPath,$DataPath)
        }
        $freshRoots=@{
            application=Get-HyperWatchFreshRootCustody $InstallPath -Application
            data=Get-HyperWatchFreshRootCustody $DataPath
            initiallyAbsent=@(Get-HyperWatchInitiallyAbsentDirectories @($InstallPath,$DataPath))
        }
        $freshTransaction=@{original=$freshRoots;application=$null;data=$null;created=@{};committed=$false;iisPublicationStarted=$false}
        if($resume){
            # The only permitted replay is a prior pre-application prerequisite
            # restart, not an incomplete application/IIS transaction.
            $resumeState=Load-State
            if(-not $resumeState -or [string]$resumeState.pendingRunId -notmatch '^[0-9a-fA-F]{32}$' -or
               $resumeState.prerequisites.rebootRequired -ne $true -or
               $resumeState.iis.siteCreated -eq $true -or
               $resumeState.iis.appPoolCreated -eq $true -or
               $resumeState.iis.sitePathCreated -eq $true -or
               $resumeState.iis.proxyEnabledBySetup -eq $true -or $resumeState.iis.sniReservationCreated -eq $true -or
               @($resumeState.iis.allowedServerVariablesAdded).Count -gt 0 -or
               (Test-Path -LiteralPath $AccessGroupStatePath)){
                throw 'CLEAN_INSTALL_REFUSED: Resume requires an intact prereq-only restart ledger and no application or IIS transaction residue.'
            }
            $existingServices=@(@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper') | Where-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue})
            if($existingServices.Count){
                throw 'CLEAN_INSTALL_REFUSED: Resume found an existing application service; preserve the current installation for ownership review.'
            }
        }
        # Only a verified fresh transaction (or prereq-only resume) owns data it
        # is allowed to reverse after a later failed installation stage.
        $script:CleanInstallRollbackEligible=$fresh
    }
    if($CleanupFailedInstall){
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupCleanup.psm1') -ErrorAction Stop
        Write-SetupProgress 'uninstall' 'running' 'Verifying and removing failed-Install Setup leftovers.'
        $retainedCleanup=$false
        try{$null=Get-HyperWatchFailedInstallCleanupState $SetupStateRoot $InstallPath $SourcePackageVersion}
        catch{
            $strictReason=$_.Exception.Message
            try{$retainedState=Get-HyperWatchRetainedFailedInstallState $SetupStateRoot $InstallPath $SourcePackageVersion}
            catch{throw "$strictReason $($_.Exception.Message)"}
            if($retainedState.dataPath -ine $DataPath){throw 'The requested data path does not match the failed Install.'}
            $retainedCleanup=$true
        }
        if($retainedCleanup){
            # HW-09: the proven Uninstall removes ledger-owned IIS, certificate,
            # groups and auxiliary storage; the data folder is preserved intact.
            Write-SetupProgress 'uninstall' 'running' 'Preserving the failed Install data as evidence and removing only Setup-owned leftovers.'
            [IO.File]::Copy((Join-Path $SetupStateRoot 'setup-state.json'),(Join-Path $UninstallEvidenceRoot 'failed-install-state.json'),$false)
            # No service or gateway residue was proven above, so the runtime
            # exclusion is taken directly, as for Uninstall without a gateway.
            $HyperWatchLifecycleLease.CaptureRuntime()
            Invoke-HyperWatchLifecycleChild -Lease $HyperWatchLifecycleLease -Arguments @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
                '-File',(Join-Path $SourcePath 'scripts\Uninstall-HyperWatch.ps1'),'-InstallPath',$InstallPath,'-DataPath',$DataPath,
                '-SetupStateRoot',$SetupStateRoot,'-RemoveData','-RecoverRetainedData','-RetainedEvidenceRoot',$UninstallEvidenceRoot)
            if($LASTEXITCODE -ne 0){throw 'Failed-Install cleanup could not remove the Setup-owned leftovers.'}
            if(Test-Path -LiteralPath $DataPath){throw 'Failed-Install data was not preserved as evidence.'}
            $statePathAfter=Join-Path $SetupStateRoot 'setup-state.json'
            if(Test-Path -LiteralPath $statePathAfter){Remove-Item -LiteralPath $statePathAfter -Force -ErrorAction Stop}
        }else{
            Remove-HyperWatchFailedInstallArtifacts $SetupStateRoot $InstallPath $DataPath $SourcePackageVersion $UninstallEvidenceRoot $script:SetupLock
        }
        $script:SetupLock.Dispose();$script:SetupLock=$null
        Remove-Item -LiteralPath $SetupLockPath -Force -ErrorAction Stop
        Complete-HyperWatchSetupStorageRemoval $SetupStateRoot $UninstallEvidenceRoot
        Write-SetupProgress 'complete' 'success' 'Failed-Install cleanup completed and the original Setup evidence was archived. Reopen Setup to install.'
        return
    }
    if($Action -eq 'Uninstall'){
        $uninstallArgs=@(
            '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
            '-File',(Join-Path $SourcePath 'scripts\Uninstall-HyperWatch.ps1'),
            '-InstallPath',$InstallPath,
            '-DataPath',$DataPath,
            '-SetupStateRoot',$SetupStateRoot
        )
        if($RemoveData){$uninstallArgs+='-RemoveData'}
        if($RecoverRetainedData){$uninstallArgs+='-RecoverRetainedData'}
        if($RemoveOwnedPrerequisites){$uninstallArgs+='-RemoveOwnedPrerequisites'}
        Write-SetupProgress 'uninstall' 'running' 'Removing the proven HyperWatch installation according to the reviewed options.'
        Invoke-HyperWatchLifecycleChild -Lease $HyperWatchLifecycleLease -Arguments $uninstallArgs
        if($LASTEXITCODE -ne 0){throw 'HyperWatch uninstall failed.'}
        if($RemoveData){
            # Release the Setup lock before verifying/copying its diagnostics.
            $script:SetupLock.Dispose();$script:SetupLock=$null
            Remove-Item -LiteralPath $SetupLockPath -Force -ErrorAction Stop
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupCleanup.psm1') -Force
            Complete-HyperWatchSetupStorageRemoval $SetupStateRoot $UninstallEvidenceRoot
        }
        Write-SetupProgress 'complete' 'success' 'HyperWatch uninstall completed successfully.'
        Write-Host "HyperWatch Setup completed. Action=Uninstall Log=$LogPath Progress=$ProgressPath RunId=$RunId"
        return
    }

    Write-SetupProgress 'prerequisites' 'running' 'Checking and applying reviewed Windows and IIS prerequisites.'
    if($Action -eq 'Install' -and $IisSitePath){
        $normalizedSite=[IO.Path]::GetFullPath($IisSitePath)
        if($normalizedSite.Equals($DataPath,[StringComparison]::OrdinalIgnoreCase) -or
           $normalizedSite.StartsWith($DataPath+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){
            throw 'IIS site content must be outside HyperWatch DataPath so clean installation and data lifecycle remain isolated.'
        }
    }
    $state=Load-State
    if(-not $state){
        $state=@{
            formatVersion=2
            installPath=$InstallPath
            dataPath=$DataPath
            monitoringProfile=''
            packageVersion=$(if($Action -eq 'Install'){$SourcePackageVersion}else{''})
            pendingAction=''
            pendingRunId=''
            prerequisites=@{addedFeatures=@();addedPackages=@();rebootRequired=$false}
            iis=@{siteName=$SiteName;appPoolName=$IisAppPoolName;siteCreated=$false;appPoolCreated=$false;sitePathCreated=$false;sniReservationCreated=$false;sitePath='';hostName=$HostName;certificateThumbprint=$CertificateThumbprint;allowUntrustedSelfSignedCertificate=$false;localSelfSignedThumbprint='';proxyEnabledBySetup=$false;allowedServerVariablesAdded=@()}
        }
    } else {
        if(-not ([IO.Path]::GetFullPath([string]$state.installPath)).Equals($InstallPath,[StringComparison]::OrdinalIgnoreCase) -or
           -not ([IO.Path]::GetFullPath([string]$state.dataPath)).Equals($DataPath,[StringComparison]::OrdinalIgnoreCase)){
            throw 'SetupStateRoot belongs to a different HyperWatch installation. Use the matching InstallPath/DataPath or a different SetupStateRoot.'
        }
        if($state.iis){
            if(-not $IisSitePath -and $state.iis.sitePath){$script:IisSitePath=[string]$state.iis.sitePath}
            if(-not $HostName -and $state.iis.hostName){$script:HostName=[string]$state.iis.hostName}
            if(-not $CertificateThumbprint -and $state.iis.certificateThumbprint){$script:CertificateThumbprint=[string]$state.iis.certificateThumbprint}
            if($IisAppPoolName -eq 'HyperWatch' -and $state.iis.appPoolName){$script:IisAppPoolName=[string]$state.iis.appPoolName}
            if($SiteName -eq 'HyperWatch' -and $state.iis.siteName){$script:SiteName=[string]$state.iis.siteName}
        }
    }
    if($Action -ceq 'Install'){
        if($resume){
            if(-not (Test-StateProperty $state 'freshRootCustody')){throw 'PREREQUISITE_RESUME_CONTEXT_CHANGED: Original fresh destination custody is missing.'}
            if(-not (Test-HyperWatchFreshCustodyCheckpoint $state.freshRootCustody $freshRoots)){
                throw 'PREREQUISITE_RESUME_CONTEXT_CHANGED: The original destination, its access policy, or its recorded ancestry differs.'
            }
        }else{
            Set-StateProperty $state 'freshRootCustody' $freshRoots
        }
    }
    if(-not $IisSitePath -and $Action -eq 'Install'){
        $script:IisSitePath=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Web'
    }
    if($IisSitePath){$script:IisSitePath=[IO.Path]::GetFullPath($IisSitePath)}
    $bootstrapSid=''
    if($Action -ceq 'Install' -and (-not $TestLocalSystem -or $TestNativeService)){
        $bootstrapSid=Resolve-HyperWatchSetupBootstrapSid $BootstrapAdministrator
    }
    if($state.pendingAction){
        if($state.packageVersion -cne $SourcePackageVersion){throw 'PREREQUISITE_RESUME_CONTEXT_CHANGED: The checkpoint belongs to another package version.'}
        if($state.pendingAction -cin @('Modify','Repair')){
            # A restore without a gateway leaves the entry of the old one here.
            $recordedManaged=$state.PSObject.Properties['gateway'] -and $state.gateway.mode -ceq 'LocalManagedWsl' -and (Test-HyperWatchLocalGatewaySelected -InstallPath $InstallPath)
            if([bool]$recordedManaged -ne $managedMaintenance -or ($Action -ceq 'Repair' -and -not $managedMaintenance)){
                throw 'GW_MAINTENANCE_INSTALLED_SELECTION_UNPROVEN'
            }
        }
        if(($Action -cin @('Install','Repair') -and ($state.iis.hostName -ine $HostName -or
            $state.iis.siteName -ine $SiteName -or $state.iis.appPoolName -ine $IisAppPoolName)) -or
           ($Action -ceq 'Install' -and [bool]$AllowUntrustedSelfSignedCertificate -ne [bool]$state.iis.allowUntrustedSelfSignedCertificate)){
            throw 'PREREQUISITE_RESUME_CONTEXT_CHANGED: Use the original IIS publication and trust choices.'
        }
        $boot=Get-HyperWatchSetupBootRecord
        $resumeContext=@{Action=$Action;GatewayMode=$GatewayMode;MonitoringProfile=$MonitoringProfile;ExternalGatewayUrl=$ExternalGatewayUrl;
            IisSitePath=$IisSitePath;CertificateThumbprint=$CertificateThumbprint;BootstrapAdministrator=$bootstrapSid}
        Assert-HyperWatchPrerequisiteResume -State $state -PackageManifestSha256 ((Get-FileHash -LiteralPath $PackageManifestPath).Hash.ToLowerInvariant()) -BootUtc $boot.Utc -BootRecordId $boot.RecordId @resumeContext
        if($managedMaintenance){$managedResumeContext=$resumeContext}
    }
    if($Action -eq 'Install'){
        $ledgerVersion=[string]$state.packageVersion
        if($ledgerVersion -and $ledgerVersion -ne $SourcePackageVersion){
            throw "Setup ownership state expects HyperWatch package version $ledgerVersion but the selected source package is $SourcePackageVersion."
        }
        # Persist the validated source identity before any application mutation so a
        # failure after the child installer commits can still be rolled back safely.
        Set-StateProperty $state 'packageVersion' $SourcePackageVersion
    }

    # Revalidate effective IIS values after persisted Setup state is applied.
    Assert-HyperWatchIisObjectName $SiteName 'SiteName'
    Assert-HyperWatchIisObjectName $IisAppPoolName 'IisAppPoolName'
    if($HostName){Assert-HyperWatchDnsHostName $HostName}
    if($CertificateThumbprint){$script:CertificateThumbprint=Normalize-HyperWatchCertificateThumbprint $CertificateThumbprint}
    # GUI, direct lifecycle and unattended EXE must share certificate admission
    # before prerequisite installation or application/IIS mutations begin.
    Assert-HyperWatchSetupHttpsCertificate $state
    if($AllowUntrustedSelfSignedCertificate){
        if($Action -ne 'Install'){throw 'New untrusted self-signed certificate opt-in is supported only for a clean Install.'}
        if(-not $CertificateThumbprint){throw 'Local self-signed evaluation opt-in requires a selected HTTPS certificate.'}
        $evaluationCert=Get-Item -LiteralPath ('Cert:\LocalMachine\My\'+$CertificateThumbprint) -ErrorAction Stop
        if(-not $evaluationCert.Subject.Equals($evaluationCert.Issuer,[StringComparison]::OrdinalIgnoreCase)){
            throw 'Local self-signed evaluation opt-in requires a self-signed certificate, not a CA-issued certificate.'
        }
        # Preflight separately verifies the private key, EKU, DNS identity and
        # that chain failure is ONLY unknown trust (not expiration/revocation).
        Set-StateProperty $state.iis 'allowUntrustedSelfSignedCertificate' $true
        Set-StateProperty $state.iis 'localSelfSignedThumbprint' $CertificateThumbprint
    }

    if($IisSitePath){
        $script:IisSitePath=[IO.Path]::GetFullPath($IisSitePath)
        Assert-SafeIisSitePath $script:IisSitePath
    }

    if(-not $state.prerequisites){Set-StateProperty $state 'prerequisites' ([pscustomobject]@{addedFeatures=@();addedPackages=@();rebootRequired=$false})}
    if(-not(Test-StateProperty $state.prerequisites 'addedPackages')){Set-StateProperty $state.prerequisites 'addedPackages' @()}
    if(-not(Test-StateProperty $state.iis 'sitePathCreated')){Set-StateProperty $state.iis 'sitePathCreated' $false}
    if(-not(Test-StateProperty $state.iis 'proxyEnabledBySetup')){Set-StateProperty $state.iis 'proxyEnabledBySetup' $false}
    if(-not(Test-StateProperty $state.iis 'allowedServerVariablesAdded')){Set-StateProperty $state.iis 'allowedServerVariablesAdded' @()}
    $effectiveMonitoringProfile=$MonitoringProfile
    $currentCapabilities=$null
    if($Action -in @('Modify','Repair')){
        $currentCapabilities=Read-InstalledCapabilities
        if($Action -eq 'Repair'){
            $effectiveMonitoringProfile=Capabilities-Profile $currentCapabilities
            if($state.pendingAction -and $effectiveMonitoringProfile -cne $MonitoringProfile){throw 'PREREQUISITE_RESUME_CONTEXT_CHANGED: The installed Repair profile changed.'}
        }
        Set-StateProperty $state 'monitoringProfile' (Capabilities-Profile $currentCapabilities)
    }elseif($Action -eq 'Upgrade'){
        $installedVersion=[string](Get-Content -LiteralPath (Join-Path $InstallPath 'package.json') -Raw | ConvertFrom-Json).version
        if($installedVersion -notin @('1.1.0','1.2.0')){throw "Unsupported Setup upgrade source: $installedVersion"}
        $currentCapabilities=if($installedVersion -eq '1.1.0'){@('cluster')}else{Read-InstalledCapabilities}
        $requestedUpgrade=if($installedVersion -eq '1.2.0' -and -not $PSBoundParameters.ContainsKey('MonitoringProfile')){$currentCapabilities}else{Profile-Capabilities $MonitoringProfile}
        if($installedVersion -eq '1.1.0' -and $requestedUpgrade -notcontains 'cluster'){
            throw 'Upgrade from HyperWatch 1.1.0 must preserve Failover Cluster monitoring. Choose Cluster or Both, then use Modify for later additive capability changes.'
        }
        foreach($capability in $currentCapabilities){
            if($requestedUpgrade -notcontains $capability){throw 'Upgrade must preserve existing monitoring capabilities.'}
        }
        $effectiveMonitoringProfile=Capabilities-Profile $requestedUpgrade
        Set-StateProperty $state 'monitoringProfile' (Capabilities-Profile $currentCapabilities)
    }elseif($Action -eq 'Install'){
        Set-StateProperty $state 'monitoringProfile' $effectiveMonitoringProfile
    }

    if($Action -in @('Modify','Repair')){
        # Every ownership check above has passed. With a local gateway only the
        # intent is held, so HyperWatch can start now. Otherwise this transaction
        # keeps the application offline and starts it at the end.
        $recoveryEvent=if($managedMaintenance){[long]@(Get-WinEvent -LogName Application -MaxEvents 1 -ErrorAction Stop)[0].RecordId}else{0}
        $failedRestoreServices=Resolve-HyperWatchDisabledServices -InstallPath $InstallPath -DataPath $DataPath -Action $Action -Start:$managedMaintenance
    }
    if(-not $managedMaintenance -and $Action -ceq 'Repair' -and $GatewayMode -cin @('Preserve','LocalManagedWsl')){
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
        $interrupted=Get-HyperWatchInterruptedManagedRepairSelection -PackageRoot $SourcePath -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -PublicOrigin (New-HyperWatchPublicationOrigin -HostName $HostName)
        if($null -ne $interrupted){
            $GatewaySelection=$interrupted
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
            $managedRuntimeBefore=@(Get-HyperWatchRuntimeToRestore (Get-HyperWatchManagedMaintenanceRuntime $InstallPath) -AfterRestore:([bool]$failedRestoreServices))
            $managedInterruptedRepair=$true;$managedFreshProvisioning=$true
        }
    }
    if(-not $managedMaintenance -and $Action -ceq 'Modify'){
        if(Test-HyperWatchLocalGatewaySelected -InstallPath $InstallPath){throw 'GW_MAINTENANCE_GATEWAY_MISSING: The local gateway was removed, and building the new one did not finish. Run Repair first, then Modify.'}
        # The records of an earlier gateway stay where they are, so this
        # publication gets a folder of its own, as in a Repair.
        $freshPublication=$GatewayMode -ceq 'LocalManagedWsl' -and (Test-HyperWatchFormerLocalGateway -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot)
    }
    if($managedMaintenance){
        # All existing ledger/DataPath/certificate/site-path/profile admission
        # above is complete under SetupLock before a service is stopped.
        $managedRuntimeBefore=@(Get-HyperWatchManagedMaintenanceRuntime $InstallPath)
        $requested=Profile-Capabilities $effectiveMonitoringProfile
        if($Action-eq'Modify'-and@($currentCapabilities|Where-Object {$requested-notcontains$_}).Count){throw 'Modify is additive in Step 2 and will not orphan configured targets. Capability removal is refused.'}
        $accessRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode Status -StatePath $AccessGroupStatePath
        if($LASTEXITCODE-ne0){throw "$Action could not verify HyperWatch local access groups."}
        $managedAccess=$accessRaw|Select-Object -Last 1|ConvertFrom-Json
        if(-not$managedAccess.ok-or@($managedAccess.groups).Count-ne3){throw "$Action found incomplete HyperWatch local access-group state."}
        $managedInstalledSelection=Get-HyperWatchManagedMaintenanceSelection -Lease $HyperWatchLifecycleLease -PackageRoot $SourcePath -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -InstalledOnly -ResumeContext $managedResumeContext -ResumeDataPath $DataPath
        if($failedRestoreServices){
            Wait-HyperWatchGatewaySettled -AfterRecordId $recoveryEvent -InstallPath $InstallPath
            $managedRuntimeBefore=@(Get-HyperWatchManagedMaintenanceRuntime $InstallPath)
        }
        $GatewaySelection=Get-HyperWatchManagedMaintenanceSelection -Lease $HyperWatchLifecycleLease -PackageRoot $SourcePath -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -PublicOrigin (New-HyperWatchPublicationOrigin -HostName $HostName) -ResumeContext $managedResumeContext -ResumeDataPath $DataPath
        $managedRestoreRuntime=$managedRuntimeBefore
        if($managedResumeContext -and $state.prerequisites.PSObject.Properties['restartManagedServices']){
            $managedRestoreRuntime=@(Get-HyperWatchCheckpointManagedRuntime $state.prerequisites.restartManagedServices $managedRuntimeBefore)
        }elseif($managedResumeContext -and $Action -ceq 'Modify'){
            throw 'GW_MAINTENANCE_PREREQUISITE_SERVICES_UNPROVEN'
        }
    }
    if($Action -eq 'Install'){$script:CleanInstallRollbackEligible=$true}
    $owned=New-Object 'System.Collections.Generic.List[string]'
    $ownedPackages=New-Object 'System.Collections.Generic.List[object]'
    if($state.prerequisites.addedFeatures){foreach($x in $state.prerequisites.addedFeatures){$owned.Add([string]$x)}}
    if($state.prerequisites.addedPackages){foreach($x in $state.prerequisites.addedPackages){$ownedPackages.Add($x)}}
    Save-State $state
    if($Action -eq 'Install' -and -not (Test-StateProperty $state 'auxiliaryStorage')){
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupCleanup.psm1') -Force
        Set-StateProperty $state 'auxiliaryStorage' @()
        Save-State $state
        New-HyperWatchAuxiliaryOwnership $InstallPath $DataPath | ForEach-Object {
            Set-StateProperty $state 'auxiliaryStorage' @(@($state.auxiliaryStorage)+$_)
            Save-State $state
        }
    }
    try{
        $missingIis=$false
        $missingWsl=$false
        if(-not ($TestLocalSystem -and $env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true')){
            $missingIis=(-not(Test-HyperWatchIisRewritePresent) -or -not(Test-HyperWatchIisArrPresent))
            if($missingIis -and $Action -eq 'Repair'){throw 'Repair requires the selected Microsoft IIS add-ons to be installed first.'}
            if($missingIis){Invoke-AdministratorPrerequisiteStep 'Acquire' 'IIS' $state}
        }
        if($null -ne $GatewaySelection){
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.WslPrerequisites.psm1') -Force -ErrorAction Stop
            $platform=Get-HyperWatchWslPrerequisiteState -SourcePath $SourcePath
            if($platform.otherProviderPresent){throw 'WSL_PROVIDER_NOT_SELECTED: Setup will not replace or downgrade another WSL provider.'}
            $missingWsl=-not $platform.runtimeInstalled
            if($missingWsl -and $Action -eq 'Repair'){throw 'Repair requires the selected Microsoft WSL runtime to be installed first.'}
            if($missingWsl){Invoke-AdministratorPrerequisiteStep 'Acquire' 'WSL' $state}
        }
        Ensure-ManagementPrerequisites $effectiveMonitoringProfile $owned $state
        if($missingIis){Invoke-AdministratorPrerequisiteStep 'Install' 'IIS' $state}
        Ensure-IisProxyModules $ownedPackages $state
        if($null -ne $GatewaySelection){
            if($missingWsl){Invoke-AdministratorPrerequisiteStep 'Install' 'WSL' $state}
            # When the MSI is registered, Virtual Machine Platform can carry
            # its own restart request into the same Setup checkpoint.
            $deferWsl=$missingWsl -and $script:PrerequisiteRestartRequired -and
                -not (Get-HyperWatchWslPrerequisiteState -SourcePath $SourcePath).runtimeInstalled
            if(-not $deferWsl){
                Write-SetupProgress 'prerequisites' 'running' 'Checking Virtual Machine Platform for the local managed gateway.'
                $script:WslPrerequisiteHelperActive=$true
                $wsl=Install-HyperWatchWslPrerequisites -SourcePath $SourcePath -Action $Action -State $state -Persist {param($value) Save-State $value} -ConfirmPrerequisiteChanges:$ConfirmPrerequisiteChanges
                if($wsl.restartRequired){Save-HyperWatchPrerequisiteRestart $state}
                $script:WslPrerequisiteHelperActive=$false
            }
        }
    }finally{
        Remove-HyperWatchPrerequisiteDownloadStaging
    }
    $state.prerequisites.addedFeatures=@($owned | Select-Object -Unique)
    $state.prerequisites.addedPackages=@($ownedPackages | Group-Object productCode | ForEach-Object {$_.Group[0]})
    Set-StateProperty $state.prerequisites 'rebootRequired' ([bool]$script:PrerequisiteRestartRequired)
    if($script:PrerequisiteRestartRequired){
        Stop-HyperWatchForPrerequisiteRestart $state
    }
    if($GatewayMode -ceq 'LocalManagedWsl' -and $Action -cin @('Install','Modify') -and (Get-HyperWatchHypervisorLaunchState) -ceq 'failed'){
        # Refuse before any application or native gateway change (HW-13).
        throw 'GW_WSL2_HYPERVISOR_UNAVAILABLE: Windows reported that its hypervisor failed to start at the last boot, so WSL 2 cannot run the local gateway. In a Hyper-V VM, expose virtualization extensions to it, restart it and run Setup again, or choose no local gateway.'
    }
    if(-not $managedMaintenance -and $null -ne $GatewaySelection){
        Assert-HyperWatchGatewayDiskReserve -Receipt $GatewaySelection
    }
    if($managedMaintenance){
        # Only take the installed Core offline once prerequisite processing can
        # continue into the application transaction, including after a reboot.
        $managedRuntimeBefore=@(Get-HyperWatchManagedMaintenanceRuntime $InstallPath)
        if($managedResumeContext){
            $managedRestoreRuntime=@(Get-HyperWatchCheckpointManagedRuntime $managedRestoreRuntime $managedRuntimeBefore)
        }else{$managedRestoreRuntime=if((Get-HyperWatchStagedGatewayInbox) -or (Test-HyperWatchGatewayRemovalBegun)){@(Get-HyperWatchRuntimeToRestore $managedRuntimeBefore)}else{$managedRuntimeBefore}}
        $null=Suspend-HyperWatchCoreForLifecycle -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -BeforeState ([ref]$managedCoreBefore)
        $managedCaptured=$true
    }
    # Core cannot start without its gateway, so Windows may be restarting it all
    # the time. It must stay stopped while the application is repaired.
    if($managedInterruptedRepair){$null=Suspend-HyperWatchCoreForLifecycle -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -Held}
    Set-StateProperty $state 'pendingAction' ''
    Set-StateProperty $state 'pendingRunId' ''
    Save-State $state
    Write-SetupProgress 'iis-https' 'running' 'Configuring the owned IIS HTTPS publication boundary.'
    if($Action -ceq 'Install'){$freshTransaction.iisPublicationStarted=$true}
    Ensure-IisProxyConfiguration $state
    Ensure-IisSite $state
    $state.iis.sitePath=$IisSitePath
    $state.iis.hostName=$HostName
    $state.iis.certificateThumbprint=$CertificateThumbprint
    Save-State $state

    if($Action -eq 'Install'){
        Write-SetupProgress 'application-install' 'running' 'Installing HyperWatch application and Windows service runtime.'
        $authorizationMode='ad'
        $accessGroups=$null
        if(-not $TestLocalSystem -or $TestNativeService){
            $bootstrap=$bootstrapSid
            $accessRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $SourcePath 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode Ensure -StatePath $AccessGroupStatePath -BootstrapPrincipal $bootstrap
            if($LASTEXITCODE -ne 0){throw 'HyperWatch local access-group provisioning failed.'}
            $accessGroups=$accessRaw | Select-Object -Last 1 | ConvertFrom-Json
            if(-not $accessGroups.ok -or @($accessGroups.groups).Count -ne 3){throw 'HyperWatch local access-group provisioning returned incomplete state.'}
            $script:AccessGroupsCreatedThisRun=[bool]$accessGroups.created
            Set-StateProperty $state 'accessGroups' ([pscustomobject]@{
                statePath=$AccessGroupStatePath
                groups=@($accessGroups.groups)
                bootstrapPrincipal=$accessGroups.bootstrapPrincipal
            })
            Save-State $state
            $authorizationMode='bridge-role'
        }

        $args=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $SourcePath 'scripts\Install-HyperWatch.ps1'),'-SourcePath',$SourcePath,'-InstallPath',$InstallPath,'-DataPath',$DataPath,'-MonitoringProfile',$effectiveMonitoringProfile,'-IisSitePath',$IisSitePath,'-IisAppPoolIdentity',("IIS AppPool\"+$IisAppPoolName),'-AuthorizationMode',$authorizationMode)
        if($HostName){$args+=@('-PublicOrigin',(New-HyperWatchPublicationOrigin -HostName $HostName))}
        if($GatewayMode -ceq 'External'){$args+=@('-ExternalGatewayUrl',$ExternalGatewayUrl)}
        if($authorizationMode -eq 'bridge-role'){
            $admin=@($accessGroups.groups | Where-Object {$_.role -eq 'Admin'})[0]
            $operator=@($accessGroups.groups | Where-Object {$_.role -eq 'Operator'})[0]
            $reader=@($accessGroups.groups | Where-Object {$_.role -eq 'Reader'})[0]
            $args += @('-AdminGroupSid',([string]$admin.sid),'-OperatorGroupSid',([string]$operator.sid),'-ReaderGroupSid',([string]$reader.sid))
        }else{
            $args += @('-AdminGroup',$AdminGroup,'-OperatorGroup',$OperatorGroup,'-ReaderGroup',$ReaderGroup)
        }
        if($TestLocalSystem){
            if(-not $ServiceUser){$ServiceUser='SYSTEM'}
            $args+=@('-ServiceUser',$ServiceUser,'-IdentityType',$IdentityType,'-TestLocalSystem')
            if($TestNativeService){$args+='-TestNativeService'}
            if($ServicePasswordFile){$args+=@('-ServicePasswordFile',$ServicePasswordFile)}
        }
        Invoke-HyperWatchLifecycleChild -Lease $HyperWatchLifecycleLease -Arguments $args -FreshTransaction $freshTransaction
        if($LASTEXITCODE -ne 0){throw 'HyperWatch clean installation failed.'}
        $freshTransaction.committed=$true
        if(-not $TestLocalSystem -or $TestNativeService){
            # Production installs use the Windows service runtime and must prove
            # the Collector vault immediately after installation. TestLocalSystem
            # is an isolated CI surrogate that intentionally exercises the legacy
            # scheduled-task runtime, where no HyperWatchCollector service exists.
            $vaultPath=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-CollectorVault'
            $vaultStatusRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchCollectorVault.ps1') -Mode Status -VaultPath $vaultPath
            if($LASTEXITCODE -ne 0){throw 'HyperWatch Collector vault state could not be verified after installation.'}
            $vaultStatus=$vaultStatusRaw | Select-Object -Last 1 | ConvertFrom-Json
            Set-StateProperty $state 'collectorVault' ([pscustomobject]@{vaultPath=$vaultPath;collectorServiceSid=$vaultStatus.collectorServiceSid})
            Save-State $state
        }
    } elseif($Action -eq 'Upgrade'){
        if(-not(Test-Path (Join-Path $InstallPath 'package.json') -PathType Leaf)){throw 'Upgrade requires an existing HyperWatch installation.'}
        if(-not $IisSitePath){throw 'IisSitePath is required for Upgrade when no prior Setup state is available.'}
        $upgradeArgs=@(
            '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
            '-File',(Join-Path $SourcePath 'scripts\Upgrade-HyperWatch.ps1'),
            '-SourcePath',$SourcePath,
            '-InstallPath',$InstallPath,
            '-MonitoringProfile',$effectiveMonitoringProfile,
            '-IisSitePath',$IisSitePath,
            '-IisAppPoolIdentity',("IIS AppPool\"+$IisAppPoolName),
            '-AccessGroupStatePath',$AccessGroupStatePath
        )
        if($BootstrapAdministrator){$upgradeArgs+=@('-BootstrapAdministrator',$BootstrapAdministrator)}
        & $PowerShellExe @upgradeArgs
        if($LASTEXITCODE -ne 0){throw 'HyperWatch upgrade failed.'}

        $accessStatusRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode Status -StatePath $AccessGroupStatePath
        if($LASTEXITCODE -ne 0){throw 'HyperWatch upgraded access-group state could not be verified.'}
        try{$accessStatus=$accessStatusRaw | Select-Object -Last 1 | ConvertFrom-Json -ErrorAction Stop}
        catch{throw "HyperWatch upgraded access-group state is unreadable: $($_.Exception.Message)"}
        if(-not $accessStatus.ok -or @($accessStatus.groups).Count -ne 3){
            throw 'HyperWatch upgraded access-group state is incomplete.'
        }
        Set-StateProperty $state 'accessGroups' ([pscustomobject]@{
            statePath=$AccessGroupStatePath
            groups=@($accessStatus.groups)
            bootstrapPrincipal=$accessStatus.bootstrapPrincipal
        })
        Save-State $state
    } elseif($Action -in @('Modify','Repair')){
        Write-SetupProgress 'application-maintenance' 'running' ("Applying HyperWatch "+$Action.ToLowerInvariant()+" transaction.")
        if(-not(Test-Path (Join-Path $InstallPath 'package.json'))){throw "$Action requires an existing HyperWatch installation."}
        $serviceNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
        $presentServices=@($serviceNames | Where-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue})
        if($presentServices.Count -gt 0 -and $presentServices.Count -ne $serviceNames.Count){
            throw "$Action found a partially registered HyperWatch service runtime."
        }
        $serviceRuntime=$presentServices.Count -eq $serviceNames.Count
        if(-not $serviceRuntime){
            throw "$Action requires the complete HyperWatch 1.3 Core, Collector, and Host Helper service runtime. Prerelease scheduled-task runtime repair is not supported."
        }
        if(-not $managedMaintenance -and -not $managedInterruptedRepair){
            # Capture trusted stable states before the child transaction changes
            # service state; validation must not adopt whatever it later finds.
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
            $ordinaryMaintenanceRuntimeBefore=@(Get-HyperWatchServiceDefinitions -InstallPath $InstallPath | ForEach-Object {
                $service=Get-HyperWatchOwnedServiceState -Definition $_ -InstallPath $InstallPath
                if($service.State -cnotin @('Running','Stopped')){throw ('Maintenance requires a settled service state: '+$service.Name)}
                $service
            })
        }
        $config=Join-Path $InstallPath 'config\hyperwatch.env.ps1'
        $current=@($currentCapabilities)
        $requested=Profile-Capabilities $effectiveMonitoringProfile
        $backup=$null
        if($managedMaintenance){
            # Recheck access admission immediately before the destructive native
            # handoff. No application/config mutation has occurred in this branch.
            $accessRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode Status -StatePath $AccessGroupStatePath
            if($LASTEXITCODE-ne0){throw "$Action could not verify HyperWatch local access groups."}
            $managedAccess=$accessRaw|Select-Object -Last 1|ConvertFrom-Json
            if(-not$managedAccess.ok-or@($managedAccess.groups).Count-ne3){throw "$Action found incomplete HyperWatch local access-group state."}
            if($Action-eq'Modify'-and@($current|Where-Object {$requested-notcontains$_}).Count){throw 'Modify is additive in Step 2 and will not orphan configured targets. Capability removal is refused.'}
            # A copied package alone is not a gateway that could be preserved, and
            # neither is a gateway whose removal has begun. That removal goes on.
            if($Action -ceq 'Repair' -and $GatewayMode -ceq 'Preserve' -and -not @($managedRuntimeBefore|Where-Object Running).Count -and -not (Get-HyperWatchStagedGatewayInbox) -and -not (Test-HyperWatchGatewayRemovalBegun)){
                $preservedGateway=Get-HyperWatchStoppedManagedRepairEvidence -Lease $HyperWatchLifecycleLease -InstalledSelection $managedInstalledSelection -IncomingSelection $GatewaySelection -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -ServicesBefore $managedRuntimeBefore
            }
            if(-not $preservedGateway){
                Assert-HyperWatchGatewayDiskReserve -Receipt $GatewaySelection
                $managedRemovalAttempted=$true
                $managedRemoval=Invoke-HyperWatchGatewayRemoval -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -CapturedCoreBefore $managedCoreBefore -CapturedRuntimeBefore $managedRuntimeBefore
                if(-not$managedRemoval.gatewayRemoved){throw 'GW_MAINTENANCE_NATIVE_REMOVAL_NOT_PROVEN'}
                Assert-HyperWatchNoGatewayResidue
                $managedFreshProvisioning=$true
            }
        }
        if($Action -eq 'Modify'){
            $removed=@($current | Where-Object {$requested -notcontains $_})
            if($removed.Count){throw ('Modify is additive in Step 2 and will not orphan configured targets. Capability removal is refused: '+($removed-join ', '))}
            $backup=$config+'.setup-backup'
            Copy-Item $config $backup -Force
            Set-Capabilities $requested
        }
        $repairArgs=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $SourcePath 'scripts\Install-HyperWatch.ps1'),'-SourcePath',$SourcePath,'-InstallPath',$InstallPath,'-MonitoringProfile',$effectiveMonitoringProfile,'-IisSitePath',$IisSitePath,'-IisAppPoolIdentity',("IIS AppPool\"+$IisAppPoolName),'-Repair')
        if($HostName){$repairArgs+=@('-PublicOrigin',(New-HyperWatchPublicationOrigin -HostName $HostName))}
        if($GatewayMode -ceq 'External'){$repairArgs+=@('-ExternalGatewayUrl',$ExternalGatewayUrl)}
        if($managedMaintenance){$access=$managedAccess}else{
            $accessRaw=& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode Status -StatePath $AccessGroupStatePath
            if($LASTEXITCODE -ne 0){throw "$Action could not verify HyperWatch local access groups."}
            $access=$accessRaw | Select-Object -Last 1 | ConvertFrom-Json
        }
        if(-not $access.ok -or @($access.groups).Count -ne 3){throw "$Action found incomplete HyperWatch local access-group state."}
        $admin=@($access.groups | Where-Object {$_.role -eq 'Admin'})[0]
        $operator=@($access.groups | Where-Object {$_.role -eq 'Operator'})[0]
        $reader=@($access.groups | Where-Object {$_.role -eq 'Reader'})[0]
        $repairArgs+=@('-AuthorizationMode','bridge-role','-AdminGroupSid',([string]$admin.sid),'-OperatorGroupSid',([string]$operator.sid),'-ReaderGroupSid',([string]$reader.sid))
        if($preservedGateway){$repairArgs+='-PreserveVerifiedManagedGateway'}
        if($TestNativeService){$repairArgs+=@('-TestLocalSystem','-TestNativeService')}
        try{
            Invoke-HyperWatchLifecycleChild -Lease $HyperWatchLifecycleLease -Arguments $repairArgs
            if($LASTEXITCODE -ne 0){throw "$Action repair transaction failed."}
            if($backup){Remove-Item $backup -Force -ErrorAction SilentlyContinue}
        }catch{
            $repairFailure=$_.Exception
            $rollbackErrors=@()
            $managedRollbackExceptions=@()
            if($backup -and (Test-Path $backup)){
                try{Copy-Item $backup $config -Force;Remove-Item $backup -Force}catch{$managedRollbackExceptions+=,$_.Exception;$rollbackErrors+=("Capability rollback: "+$_.Exception.Message)}
            }
            try{Restore-HyperWatchIisCertificateIfChanged $state}catch{$managedRollbackExceptions+=,$_.Exception;$rollbackErrors+=("Certificate rollback: "+$_.Exception.Message)}
            if($rollbackErrors.Count){
                $script:RollbackState='unproven'
                if($managedMaintenance){throw [AggregateException]::new('GW_MAINTENANCE_APP_COMPENSATION_FAILED',[Exception[]](@($repairFailure)+$managedRollbackExceptions))}
                throw ("$Action failed and rollback could not be proven. "+($rollbackErrors -join ' | '))
            }
            $script:RollbackState=if($managedMaintenance){'unproven'}else{'proven'}
            throw
        }
    }
    Set-StateProperty $state 'monitoringProfile' $effectiveMonitoringProfile
    $installedPackage=Join-Path $InstallPath 'package.json'
    if(Test-Path $installedPackage -PathType Leaf){Set-StateProperty $state 'packageVersion' ([string]((Get-Content $installedPackage -Raw | ConvertFrom-Json).version))}
    Save-State $state
    Write-SetupProgress 'validation' 'running' 'Validating resulting HyperWatch ownership and runtime state.'
    if($preservedGateway){
        $confirmed=Get-HyperWatchStoppedManagedRepairEvidence -Lease $HyperWatchLifecycleLease -InstalledSelection $managedInstalledSelection -IncomingSelection $GatewaySelection -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -ServicesBefore $managedRuntimeBefore
        if($null -eq $confirmed -or $confirmed.installationId -cne $preservedGateway.installationId){throw 'GW_MAINTENANCE_STOPPED_REPAIR_CHANGED'}
        Assert-HyperWatchPostActionState $state -AllServicesStopped
    }elseif(-not $managedFreshProvisioning){
        Assert-HyperWatchPostActionState $state -ServicesBefore $ordinaryMaintenanceRuntimeBefore
    }
    Install-HyperWatchDesktopShortcut $state
    if($failedRestoreServices -and -not $managedMaintenance -and $null -eq $GatewaySelection){
        $HyperWatchLifecycleLease.ReleaseForActivation()
        Start-HyperWatchRecoveredServices -States $failedRestoreServices -InstallPath $InstallPath
        Assert-HyperWatchPostActionState $state
    }
    if($preservedGateway){
        $state.gateway.phase='runtime-stopped-preserved-acceptance-required'
        Save-State $state
        Write-SetupProgress 'complete' 'success' 'HyperWatch Repair preserved the managed gateway and the three stopped Windows services. Managed online acceptance is still required.'
    }elseif($null -ne $GatewaySelection){
        Write-SetupProgress 'gateway-install' 'running' 'Preparing verified gateway files and starting the native owner transaction.'
        $selectionView=Get-HyperWatchGatewaySelectionView $GatewaySelection
        # The application has used some of the space since the first check. A
        # refusal here can still undo a clean installation.
        if(-not $managedFreshProvisioning){Assert-HyperWatchGatewayDiskReserve -Receipt $GatewaySelection}
        Stop-Service -Name HyperWatchCore -ErrorAction Stop
        (Get-Service -Name HyperWatchCore).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30))
        # The first gateway preparation write creates separately owned state.
        # Ordinary clean-install rollback must not delete its code or journals.
        $script:CleanInstallRollbackEligible=$false
        Set-StateProperty $state 'gateway' ([pscustomobject]@{mode='LocalManagedWsl';phase='preparing-selection';sourceCommit=$selectionView.sourceCommit;sourceTree=$selectionView.sourceTree;bundleManifestSha256=$selectionView.bundleManifestSha256;gatewayReady=$false;nativeQualified=$false})
        Save-State $state
        $publication=Publish-HyperWatchGatewaySelection -Receipt $GatewaySelection -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -FreshProvisioning:($managedFreshProvisioning -or $freshPublication)
        $state.gateway.phase=$publication.phase;Save-State $state
        $lastGatewayEvent=Get-WinEvent -LogName Application -MaxEvents 1 -ErrorAction Stop
        $HyperWatchLifecycleLease.ReleaseForActivation()
        if($managedFreshProvisioning){$managedActivationReleased=$true}
        $state.gateway.phase='native-starting';Save-State $state
        if($managedMaintenance -or $managedInterruptedRepair -or $failedRestoreServices){
            # The installed child preserves its observed state, which includes
            # our temporary helper. Run validation with the full owned runtime,
            # then restore the pre-transaction states below.
            foreach($before in $managedRuntimeBefore){$null=Assert-HyperWatchServiceLeaseIdentity $before $InstallPath}
            Start-Service -Name HyperWatchHostHelper,HyperWatchCollector -ErrorAction Stop
        }
        Start-Service -Name HyperWatchCore -ErrorAction Stop
        $activation=Wait-HyperWatchGatewayActivation -InstallPath $InstallPath -SelectionView $selectionView -AfterRecordId ([long]$lastGatewayEvent.RecordId) -SetupStateRoot $(if($managedFreshProvisioning -or $freshPublication){Split-Path -Parent $publication.journal}else{$SetupStateRoot})
        if($activation.nativeRuntimeStarted -ne $true){throw 'GW_SELECTION_NATIVE_STARTUP_UNCONFIRMED'}
        if($managedFreshProvisioning){Assert-HyperWatchPostActionState $state}
        if($managedMaintenance -or $managedInterruptedRepair){
            if($managedInterruptedRepair){$managedRestoreRuntime=$managedRuntimeBefore}
            $restored=Complete-HyperWatchManagedMaintenanceRuntime -Lease $HyperWatchLifecycleLease -Before $managedRestoreRuntime -InstallPath $InstallPath -ActivationReleased ([ref]$managedActivationReleased)
            if($restored.runtimeReacquired){$managedActivationReleased=$false}
        }
        if($managedFreshProvisioning){$managedActivated=$true}
        $state.gateway.phase='runtime-started-acceptance-required';Save-State $state
        if(($managedMaintenance -or $managedInterruptedRepair)-and$restored.runtimeStopped){$state.gateway.phase='runtime-stopped-preserved-acceptance-required';Save-State $state}
        Write-SetupProgress 'gateway-install' 'success' 'Native gateway startup completed. Gateway readiness and real guest acceptance remain separately unqualified.'
        Write-SetupProgress 'complete' 'success' ('Monitoring installation completed and native gateway startup was observed. Gateway acceptance is still required.'+(Get-HyperWatchStoppedServicesNote))
    }elseif($GatewayMode -ceq 'External'){
        Set-StateProperty $state 'gateway' ([pscustomobject]@{mode='External';phase='AwaitingAdminPairing';externalGatewayUrl=$ExternalGatewayUrl;gatewayReady=$false})
        Save-State $state
        Write-SetupProgress 'complete' 'success' ('Monitoring installation completed. The external endpoint is recorded; Admin review, protected key pairing, saved gateway check and explicit Enable remain required. No external host or guest session was provisioned or verified.'+(Get-HyperWatchStoppedServicesNote))
    }else{
        Write-SetupProgress 'complete' 'success' ('HyperWatch Setup completed successfully and the installed runtime, IIS boundary, and access ownership were proven.'+(Get-HyperWatchStoppedServicesNote))
    }
    if($Action -in @('Modify','Repair')){Clear-HyperWatchRestoreHold -InstallPath $InstallPath -DataPath $DataPath}
    Write-Host "HyperWatch Setup completed. Action=$Action Profile=$effectiveMonitoringProfile State=$StatePath Log=$LogPath Progress=$ProgressPath RunId=$RunId"
}
catch{
    $failure=$_.Exception
    if($managedInterruptedRepair){
        $script:RollbackState='unproven'
        if($managedActivationReleased){
            try{$null=Suspend-HyperWatchCoreForLifecycle -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -Reacquire}
            catch{$failure=[AggregateException]::new('GW_MAINTENANCE_FAILED_ACTIVATION_QUIESCENCE_UNCONFIRMED',[Exception[]]@($failure,$_.Exception))}
        }
    }
    if($managedMaintenance-and$null-ne$managedCoreBefore-and-not$managedActivated){
        $script:RollbackState='unproven';$failure.Data['HyperWatch.ManagedMaintenanceCoreBefore']=$managedCoreBefore;$failure.Data['HyperWatch.ManagedMaintenanceRecoveryRequired']=$true
        $failure.Data['HyperWatch.ManagedGatewayRemovalAttempted']=$managedRemovalAttempted
        if($null-ne$managedRuntimeBefore){$failure.Data['HyperWatch.ManagedMaintenanceRuntimeBefore']=$managedRuntimeBefore}
        if($managedActivationReleased){
            try{$null=Suspend-HyperWatchCoreForLifecycle -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -Reacquire}
            catch{$failure=[AggregateException]::new('GW_MAINTENANCE_FAILED_ACTIVATION_QUIESCENCE_UNCONFIRMED',[Exception[]]@($failure,$_.Exception))}
        }
        if($managedCaptured-and-not$managedRemovalAttempted-and$failure.Message-notlike'REBOOT_REQUIRED:*'){
            try{
                Restore-HyperWatchIisCertificateIfChanged $state
                $HyperWatchLifecycleLease.ReleaseForActivation()
                if(-not $failedRestoreServices){
                    Resume-HyperWatchCoreAfterLifecycle -Before $managedCoreBefore -InstallPath $InstallPath
                    $failure.Data['HyperWatch.ManagedMaintenanceCoreRestoredBeforeRemoval']=$true
                }
            }catch{$failure=[AggregateException]::new('GW_MAINTENANCE_PRE_REMOVAL_COMPENSATION_FAILED',[Exception[]]@($failure,$_.Exception))}
        }
    }
    if($failedRestoreServices -and $Action -ceq 'Repair' -and -not $managedActivated){
        # Leave the restored data offline, as the failed restore did. The next
        # Repair recognizes that state, and starts all three services again.
        try{Undo-HyperWatchServiceRecovery -States $failedRestoreServices -InstallPath $InstallPath}
        catch{$failure=[AggregateException]::new(('Repair failed, and the services of the failed restore could not be disabled again. '+$failure.Message),[Exception[]]@($failure,$_.Exception))}
    }
    if($managedMaintenance){$managedFailure=$failure}
    # Preserve shared-provider intent, original exit and restart facts when a
    # prerequisite call fails. Ordinary app rollback must not erase that ledger.
    if($script:WslPrerequisiteHelperActive){$script:CleanInstallRollbackEligible=$false}
    $rollbackNote=''
    if($Action -eq 'Install' -and $script:CleanInstallRollbackEligible -and
       $failure.Message -notlike 'REBOOT_REQUIRED:*' -and (Test-Path $StatePath -PathType Leaf)){
        try{
            Assert-HyperWatchRollbackLedgerComplete
            Invoke-HyperWatchLifecycleChild -Lease $HyperWatchLifecycleLease -FreshTransaction $freshTransaction -Arguments @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $SourcePath 'scripts\Uninstall-HyperWatch.ps1'),'-InstallPath',$InstallPath,'-DataPath',$DataPath,'-SetupStateRoot',$SetupStateRoot,'-RemoveData','-RemoveOwnedPrerequisites')
            if($LASTEXITCODE -ne 0){throw 'ownership-aware rollback helper returned a failure'}
            if(Test-Path -LiteralPath $StatePath){Remove-Item -LiteralPath $StatePath -Force -ErrorAction Stop}
            if(Test-Path -LiteralPath $StatePath){throw 'clean-install rollback could not remove the Setup ownership ledger'}
            if($script:AccessGroupsCreatedThisRun -and (Test-Path -LiteralPath $AccessGroupStatePath -PathType Leaf)){
                & $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $SourcePath 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode RemoveOwned -StatePath $AccessGroupStatePath
                if($LASTEXITCODE -ne 0){throw 'clean-install rollback could not remove HyperWatch-owned local access groups'}
            }
            $script:RollbackState='proven'
            $rollbackNote=' Clean-install rollback completed and owned state was removed.'
        }catch{
            $rollbackFailure=$_.Exception.Message
            $script:RollbackState='unproven'
            $failedStage=if($script:CurrentSetupStage){$script:CurrentSetupStage}else{'package-validation'}
            try{Write-SetupProgress $failedStage 'failure' ('Setup failed and rollback could not be proven. Original: '+$failure.Message+' Rollback: '+$rollbackFailure)}catch{}
            throw "HyperWatch Setup failed and clean-install rollback could not be proven: $rollbackFailure. Original setup error: $($failure.Message)"
        }
    }
    if($failure.Message -notlike 'REBOOT_REQUIRED:*'){
        $failedStage=if($script:CurrentSetupStage){$script:CurrentSetupStage}else{'package-validation'}
        $archiveRollback=($script:RollbackState -eq 'proven' -and $script:CleanInstallRollbackEligible -and -not(Test-Path -LiteralPath $StatePath))
        if($archiveRollback){
            $evidenceBase=Join-Path ([IO.Path]::GetPathRoot([Environment]::GetFolderPath('CommonApplicationData'))) 'HyperWatch-Uninstall-Evidence'
            Initialize-HyperWatchStateDirectory $evidenceBase
            $rollbackEvidence=Join-Path $evidenceBase $RunId
            Initialize-HyperWatchStateDirectory $rollbackEvidence
            # The archived terminal progress must point to the surviving log.
            $LogPath=Join-Path $rollbackEvidence ('previous-setup\logs\'+(Split-Path $LogPath -Leaf))
            $script:RollbackEvidenceToArchive=$rollbackEvidence
            $script:RollbackState='unproven'
            $rollbackNote=' Application rollback completed; diagnostic preservation and storage cleanup are pending.'
        }
        try{Write-SetupProgress $failedStage 'failure' ($failure.Message+$rollbackNote)}catch{}
    }
    throw $failure
}
finally{
    try{Stop-Transcript | Out-Null}catch{}
    if($script:SetupLock){
        try{$script:SetupLock.Dispose()}catch{}
        $script:SetupLock=$null
    }
    Remove-Item $SetupLockPath -Force -ErrorAction SilentlyContinue
    if($script:RollbackEvidenceToArchive){
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupCleanup.psm1') -Force
        Complete-HyperWatchSetupStorageRemoval $SetupStateRoot $script:RollbackEvidenceToArchive
        $ProgressPath=Join-Path $script:RollbackEvidenceToArchive ('previous-setup\progress\'+$RunId+'.jsonl')
        $script:RollbackState='proven'
        Write-SetupProgress $failedStage 'failure' ($failure.Message+' Clean-install rollback completed and owned state was removed. Diagnostics were preserved outside ProgramData.')
    }
}

} catch {
    # Early read-only admission/SetupLock failures also retain their primary
    # exception if closing the exact intent lease subsequently fails.
    if($managedMaintenance-and$null-eq$managedFailure){$managedFailure=$_.Exception}
    throw
} finally {
    try{$HyperWatchLifecycleLease.Dispose()}catch{
        if($managedMaintenance-and$null-ne$managedFailure){throw [AggregateException]::new('GW_MAINTENANCE_LEASE_CLOSE_FAILED',[Exception[]]@($managedFailure,$_.Exception))}
        throw
    }
}
