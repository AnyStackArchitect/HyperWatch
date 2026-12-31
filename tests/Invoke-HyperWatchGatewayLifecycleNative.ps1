# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$EvidenceRoot,
    [Parameter(Mandatory)][string]$ExpectedCommit,[Parameter(Mandatory)][string]$ExpectedTree)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'helpers/Read-QualificationAssembly.ps1')
$package=[IO.Path]::GetFullPath($PackageRoot);$evidence=[IO.Path]::GetFullPath($EvidenceRoot)
$programData=[Environment]::GetFolderPath('CommonApplicationData')
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18' -or [Diagnostics.Process]::GetCurrentProcess().SessionId -ne 0){throw 'Actual LocalSystem session zero is required'}
if($ExpectedCommit -cnotmatch '\A[0-9a-f]{40}\z' -or $ExpectedTree -cnotmatch '\A[0-9a-f]{40}\z' -or
    -not $evidence.StartsWith((Join-Path $programData 'HyperWatchQualification')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $evidence)){throw 'Fresh protected exact-source qualification output required'}
Import-Module (Join-Path $package 'scripts/HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $package 'scripts/HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
Import-Module (Join-Path $package 'scripts/HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
Import-Module (Join-Path $package 'scripts/HyperWatch.ChildLaunch.psm1') -ErrorAction Stop
Import-Module WebAdministration -ErrorAction Stop
Assert-HyperWatchInstalledExecutionTrust $package
Assert-HyperWatchNoGatewayResidue
if(@(Get-Service HyperWatchCore,HyperWatchCollector,HyperWatchHostHelper -ErrorAction SilentlyContinue).Count){throw 'BLOCKED: occupied native service namespace'}
foreach($name in @('HyperWatch Administrators','HyperWatch Operators','HyperWatch Readers')){if(Get-LocalGroup -Name $name -ErrorAction SilentlyContinue){throw 'BLOCKED: occupied access role namespace'}}
$manifest=Get-Content -LiteralPath (Join-Path $package 'PACKAGE-MANIFEST.json') -Raw|ConvertFrom-Json
if($manifest.sourceCommit -cne $ExpectedCommit -or $manifest.gatewayOwner.sourceTree -cne $ExpectedTree){throw 'Production package source mismatch'}
$selection=Get-HyperWatchPackagedGatewaySelection -PackageRoot $package -PublicOrigin 'https://gateway-lifecycle.fixture.invalid'
$view=Get-HyperWatchGatewaySelectionView $selection
Initialize-HyperWatchStateDirectory $evidence
& (Join-Path $PSScriptRoot 'Invoke-HyperWatchStateAclNative.ps1') -OutputPath (Join-Path $evidence 'state-acl-native')
$work=Join-Path $programData ('HyperWatchStep2Setup.'+[guid]::NewGuid().ToString('N'));Initialize-HyperWatchStateDirectory $work
$install=Join-Path $work 'gateway-install';$data=Join-Path $work 'gateway-data';$state=Join-Path $work 'gateway-state';$sitePath=Join-Path $work 'gateway-site'
Initialize-HyperWatchStateDirectory $sitePath
$site='HW-GatewayLifecycle-'+[guid]::NewGuid().ToString('N');$pool=$site
$helperRoot=Join-Path $programData 'HyperWatch-HostHelper';$helperBefore=$null
if(Test-Path -LiteralPath $helperRoot){
    Assert-HyperWatchStatePath $helperRoot
    if(@(Get-ChildItem -LiteralPath $helperRoot -Force).Count){throw 'BLOCKED: occupied HostHelper namespace'}
    $helperBefore=Get-Acl -LiteralPath $helperRoot
}
$usersBefore=@(Get-LocalUser|Where-Object Name -like 'HWG*'|ForEach-Object {$_.Name+'|'+$_.SID.Value}|Sort-Object)
$vmBefore=@(Get-VM -ErrorAction Stop|ForEach-Object {$_.Id.ToString()+'|'+$_.State}|Sort-Object)
$oldInstall=$env:HYPERWATCH_INSTALL_TEST_MODE;$oldEnvironment=$env:NODE_ENV
$env:HYPERWATCH_INSTALL_TEST_MODE='true';$env:NODE_ENV='test'
$completed=$false;$failure=$null;$first=$null;$second=$null;$backup=$null
function Invoke-FixtureScript([string]$Script,[string[]]$Arguments,[string]$LogName){
    $argumentsLine=(@(@('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$Script)+$Arguments)|ForEach-Object {ConvertTo-HyperWatchNativeArgument $_}) -join ' '
    $stdout=Join-Path $evidence $LogName;$stderr=Join-Path $evidence ($LogName+'.stderr')
    $process=Start-Process -FilePath (Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell/v1.0/powershell.exe') -ArgumentList $argumentsLine -Wait -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    try{if($process.ExitCode -ne 0){throw ('Native fixture child failed: '+(Split-Path $Script -Leaf)+' exit '+$process.ExitCode+'; original stdout/stderr retained in '+$LogName)}}finally{$process.Dispose()}
    return @(Get-Content -LiteralPath $stdout)
}
function Invoke-FixtureSetup([string]$Action){
    $arguments=@('-Action',$Action,'-SourcePath',$package,'-InstallPath',$install,'-DataPath',$data,'-SetupStateRoot',$state,
        '-MonitoringProfile','Standalone','-ServiceUser','SYSTEM','-IdentityType','service-account',
        '-BootstrapAdministrator',([Security.Principal.WindowsIdentity]::GetCurrent().Name),'-SiteName',$site,'-IisAppPoolName',$pool,
        '-IisSitePath',$sitePath,'-HostName','gateway-lifecycle.fixture.invalid','-ConfirmPrerequisiteChanges','-TestLocalSystem','-TestNativeService')
    if($Action -ceq 'Install'){$arguments+=@('-GatewayMode','LocalManagedWsl')}else{$arguments+='-RemoveData'}
    $null=Invoke-FixtureScript (Join-Path $package 'scripts/Setup-HyperWatch.ps1') $arguments ('setup-'+$Action+'.log')
}
function Read-ActualGateway([string]$Label){
    # Decode redacted expected identity only. No serialized field below grants
    # ownership or native execution; all observations are independently read.
    $assembly=Read-HyperWatchQualificationAssembly (Join-Path $install 'runtime/service/HyperWatch.GatewayOwner.dll')
    $flags=[Reflection.BindingFlags]'NonPublic,Static';$fields=[Reflection.BindingFlags]'NonPublic,Instance'
    $codec=$assembly.GetType('HyperWatch.GatewayOwner.GatewayRecordCodec',$true)
    $bytes=[IO.File]::ReadAllBytes((Join-Path $helperRoot 'gateway/installation.state'))
    $record=$codec.GetMethod('Decode',$flags).Invoke($null,[object[]]@(,$bytes))
    $actual=[ordered]@{}
    foreach($name in @('InstallationId','SourceCommit','SourceTree','BundleSha256','OwnerSid','Profile','Registration','Storage','StorageIdentity','DiskIdentity','Phase','Pending','PossiblyRunning')){$actual[$name]=$record.GetType().GetField($name,$fields).GetValue($record)}
    if($actual.SourceCommit -cne $ExpectedCommit -or $actual.SourceTree -cne $ExpectedTree -or $actual.BundleSha256 -cne $view.bundleManifestSha256 -or
        $actual.Phase -cne 'imported' -or $actual.Pending -cne '' -or $actual.PossiblyRunning -ne $true){throw 'Native running source state mismatch'}
    $account=Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new([string]$actual.OwnerSid)) -ErrorAction Stop
    if($account.Name -cne ('HWG'+([string]$actual.InstallationId).Replace('-','').Substring(0,16)) -or -not $account.Enabled){throw 'Actual native account mismatch'}
    $profileKey='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\'+$actual.OwnerSid
    $profile=[Environment]::ExpandEnvironmentVariables([string](Get-ItemProperty -LiteralPath $profileKey -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath)
    if(-not $profile.Equals([string]$actual.Profile,[StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $profile -PathType Container)){throw 'Actual profile mapping mismatch'}
    $registrations='Registry::HKEY_USERS\'+$actual.OwnerSid+'\Software\Microsoft\Windows\CurrentVersion\Lxss'
    $rows=@(Get-ChildItem -LiteralPath $registrations -ErrorAction Stop)
    if($rows.Count -ne 1){throw 'Actual native registration namespace mismatch'}
    $registration=Get-ItemProperty -LiteralPath $rows[0].PSPath -ErrorAction Stop
    if($registration.DistributionName -cne ('HyperWatch-Gateway-'+$actual.InstallationId) -or $registration.Version -ne 2){throw 'Actual WSL2 registration mismatch'}
    if(-not (Test-Path -LiteralPath (Join-Path $actual.Storage 'ext4.vhdx') -PathType Leaf)){throw 'Actual native VHD missing'}
    $processes=@(foreach($process in @(Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" -ErrorAction Stop)){
        $identity=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid -ErrorAction Stop
        if($identity.ReturnValue -eq 0 -and $identity.Sid -ceq $actual.OwnerSid){[pscustomobject]@{processId=$process.ProcessId;sessionId=$process.SessionId;ownerSid=$identity.Sid}}
    })
    if($processes.Count -lt 1 -or @($processes|Where-Object sessionId -ne 0).Count){throw 'Actual owned native WSL process missing'}
    $actual.observedOwnerProcesses=$processes;$actual.registrationLeaf=$rows[0].PSChildName
    $actual.guestSessionVerified=$false;$actual.nativeQualified=$false
    Write-HyperWatchStateJson (Join-Path $evidence ($Label+'.json')) $actual
    return [pscustomobject]$actual
}
function Assert-OriginalOwnerAbsent($Original){
    if(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new([string]$Original.OwnerSid)) -ErrorAction SilentlyContinue){throw 'Original native account remains'}
    if(Test-Path -LiteralPath $Original.Profile){throw 'Original native profile remains'}
    if(Test-Path -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\'+$Original.OwnerSid)){throw 'Original profile mapping remains'}
    if(Test-Path -LiteralPath $Original.Storage){throw 'Original owned native storage remains'}
    $archiveRoot=Join-Path $programData 'HyperWatch-GatewayArchives'
    $archives=@(Get-ChildItem -LiteralPath $archiveRoot -Directory -Force -ErrorAction Stop|Where-Object Name -like ($Original.InstallationId+'.*'))
    if($archives.Count -ne 1 -or -not (Test-Path -LiteralPath (Join-Path $archives[0].FullName 'ARCHIVE-COMPLETE.bin') -PathType Leaf)){throw 'Original native metadata archive is incomplete'}
    return $archives[0].FullName
}
try{
    if($helperBefore){Protect-HyperWatchStateObject $helperRoot}
    New-WebAppPool -Name $pool|Out-Null
    Set-ItemProperty ('IIS:\AppPools\'+$pool) -Name managedRuntimeVersion -Value 'v4.0'
    Set-ItemProperty ('IIS:\AppPools\'+$pool) -Name managedPipelineMode -Value 'Integrated'
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$listener.Start();$port=([Net.IPEndPoint]$listener.LocalEndpoint).Port;$listener.Stop()
    New-Website -Name $site -PhysicalPath $sitePath -ApplicationPool $pool -IPAddress '127.0.0.1' -Port $port -HostHeader ''|Out-Null
    Invoke-FixtureSetup Install
    $first=Read-ActualGateway 'FIRST-NATIVE-RUNTIME'
    $raw=Invoke-FixtureScript (Join-Path $install 'scripts/Backup-HyperWatch.ps1') @('-InstallPath',$install,'-SetupStateRoot',$state,'-Reason','native-gateway-lifecycle') 'backup.log'
    $candidates=@($raw|ForEach-Object {try{$value=[string]$_|ConvertFrom-Json -ErrorAction Stop;if($value.backupDir){$value}}catch{}})
    if($candidates.Count -ne 1){throw 'Native backup did not return one protected recovery input'}
    $backup=$candidates[0]
    if(-not $backup.validation.ok -or $backup.manifest.gatewayRecovery.strategy -cne 'fresh-native-provisioning' -or $backup.manifest.gatewayRecovery.nativeCredentialsRestorable -ne $false){throw 'Native backup gateway recovery contract mismatch'}
    # Core must actually reopen the same original owner after offline backup.
    $clock=[Diagnostics.Stopwatch]::StartNew();$afterBackup=$null
    while($clock.ElapsedMilliseconds -lt 180000){try{$afterBackup=Read-ActualGateway 'AFTER-BACKUP-NATIVE-RUNTIME';break}catch{Start-Sleep -Milliseconds 250}}
    if($null -eq $afterBackup -or $afterBackup.InstallationId -cne $first.InstallationId -or $afterBackup.OwnerSid -cne $first.OwnerSid){throw 'Backup failed to reopen the original native owner'}
    $null=Invoke-FixtureScript (Join-Path $install 'scripts/Restore-HyperWatchBackup.ps1') @('-InstallPath',$install,'-BackupPath',[string]$backup.backupDir,'-SetupStateRoot',$state,'-ExternalBootstrapReady') 'restore.log'
    $second=Read-ActualGateway 'SECOND-NATIVE-RUNTIME'
    if($first.InstallationId -ceq $second.InstallationId -or $first.OwnerSid -ceq $second.OwnerSid){throw 'Restore replayed an old native owner'}
    $firstArchive=Assert-OriginalOwnerAbsent $first
    Invoke-FixtureSetup Uninstall
    $secondArchive=Assert-OriginalOwnerAbsent $second
    Assert-HyperWatchNoGatewayResidue
    if(@(Get-Service HyperWatchCore,HyperWatchCollector,HyperWatchHostHelper -ErrorAction SilentlyContinue).Count){throw 'Fixture services remain after owned uninstall'}
    $usersAfter=@(Get-LocalUser|Where-Object Name -like 'HWG*'|ForEach-Object {$_.Name+'|'+$_.SID.Value}|Sort-Object)
    $vmAfter=@(Get-VM -ErrorAction Stop|ForEach-Object {$_.Id.ToString()+'|'+$_.State}|Sort-Object)
    if(($usersBefore -join "`n") -cne ($usersAfter -join "`n") -or ($vmBefore -join "`n") -cne ($vmAfter -join "`n")){throw 'Native owner or existing VM inventory changed unexpectedly'}
    $ownedSite=Get-Website -Name $site -ErrorAction Stop
    if(-not ([string]$ownedSite.physicalPath).Equals($sitePath,[StringComparison]::OrdinalIgnoreCase) -or $ownedSite.applicationPool -cne $pool -or
        @($ownedSite.bindings.Collection).Count -ne 1 -or $ownedSite.bindings.Collection[0].bindingInformation -cne ('127.0.0.1:'+$port+':') -or
        @(Get-Website|Where-Object applicationPool -ceq $pool).Count -ne 1 -or @(Get-WebApplication|Where-Object applicationPool -ceq $pool).Count){throw 'Fixture IIS ownership changed; retain it for review'}
    Remove-Website -Name $site -ErrorAction Stop
    Remove-WebAppPool -Name $pool -ErrorAction Stop
    $completed=$true
    Write-HyperWatchStateJson (Join-Path $evidence 'RESULT.json') ([ordered]@{verdict='PASS_NATIVE_INSTALLED_GATEWAY_LIFECYCLE_ONLY';sourceCommit=$ExpectedCommit;sourceTree=$ExpectedTree;
        automaticSetup=$true;actualPrivateInstalledAdmission=$true;actualNativeWslRuntime=$true;offlineBackupOriginalOwnerReopened=$true;restoreFreshNativeOwner=$true;
        nativeOwnedRemoval=$true;privateSetupUninstallChild=$true;firstArchive=$firstArchive;secondArchive=$secondArchive;backupPath=$backup.backupDir;
        nativeQualified=$false;guestSessionVerified=$false;authenticatedGuestDesktop=$false;realHttpsIisAcceptance=$false;
        collectorIdentity='explicit TestLocalSystem surrogate';scope='Installed gateway native lifecycle only; existing guests unchanged; no guest or real IIS HTTPS acceptance claimed';workRoot=$work})
}catch{
    $failure=$_.Exception.ToString()
    Write-HyperWatchStateJson (Join-Path $evidence 'PRIMARY-FAILURE.json') ([ordered]@{verdict='FAILURE_RETAINED_FOR_RECONCILIATION';sourceCommit=$ExpectedCommit;sourceTree=$ExpectedTree;
        failure=$failure;stack=$_.ScriptStackTrace;workRoot=$work;firstOwner=$first;secondOwner=$second;nativeQualified=$false;guestSessionVerified=$false})
    throw
}finally{
    # No generic rollback may erase uncertain native state. Leave every source
    # tree, VHD, journal, account and original child log available on failure.
    $env:HYPERWATCH_INSTALL_TEST_MODE=$oldInstall;$env:NODE_ENV=$oldEnvironment
    if($completed -and $helperBefore -and (Test-Path -LiteralPath $helperRoot) -and @(Get-ChildItem -LiteralPath $helperRoot -Force).Count -eq 0){Set-Acl -LiteralPath $helperRoot -AclObject $helperBefore}
}
Get-Content -LiteralPath (Join-Path $evidence 'RESULT.json') -Raw
