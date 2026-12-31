# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$EvidenceRoot,
    [Parameter(Mandatory)][string]$ExpectedCommit,[Parameter(Mandatory)][string]$ExpectedTree)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$package=[IO.Path]::GetFullPath($PackageRoot);$evidence=[IO.Path]::GetFullPath($EvidenceRoot)
$base=[Environment]::GetFolderPath('CommonApplicationData')
if(-not $evidence.StartsWith((Join-Path $base 'HyperWatchQualification')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $evidence)){throw 'Fresh protected qualification output required'}
if(-not ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Actual elevated native fixture required'}
Import-Module (Join-Path $package 'scripts/HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $package 'scripts/HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
Import-Module (Join-Path $package 'scripts/HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
Import-Module (Join-Path $package 'scripts/HyperWatch.Lifecycle.psm1') -ErrorAction Stop
Import-Module WebAdministration -ErrorAction Stop
Assert-HyperWatchNoGatewayResidue
if(@(Get-Service -Name HyperWatchCore,HyperWatchCollector,HyperWatchHostHelper -ErrorAction SilentlyContinue).Count){throw 'Never replace an occupied installed service namespace'}
foreach($name in @('HyperWatch Administrators','HyperWatch Operators','HyperWatch Readers')){if(Get-LocalGroup -Name $name -ErrorAction SilentlyContinue){throw 'Never replace occupied access groups'}}
$manifest=Get-Content -LiteralPath (Join-Path $package 'PACKAGE-MANIFEST.json') -Raw|ConvertFrom-Json
if($manifest.sourceCommit -cne $ExpectedCommit -or $manifest.gatewayOwner.sourceTree -cne $ExpectedTree){throw 'Exact production package identity required'}
Initialize-HyperWatchStateDirectory $evidence
$work=Join-Path $base ('HyperWatchStep2Setup.'+[guid]::NewGuid().ToString('N'));Initialize-HyperWatchStateDirectory $work
$install=Join-Path $work 'selection-install';$data=Join-Path $work 'selection-data';$state=Join-Path $work 'selection-state';$sitePath=Join-Path $work 'selection-site'
Initialize-HyperWatchStateDirectory $sitePath
$site='HW-Selection-'+[guid]::NewGuid().ToString('N');$pool=$site
$helperRoot=Join-Path $base 'HyperWatch-HostHelper';$helperBefore=$null
if(Test-Path -LiteralPath $helperRoot){
    Assert-HyperWatchStatePath $helperRoot
    if(@(Get-ChildItem -LiteralPath $helperRoot -Force).Count){throw 'Never replace existing HostHelper content'}
    $helperBefore=Get-Acl -LiteralPath $helperRoot
}
$oldInstall=$env:HYPERWATCH_INSTALL_TEST_MODE;$oldEnvironment=$env:NODE_ENV
$env:HYPERWATCH_INSTALL_TEST_MODE='true';$env:NODE_ENV='test'
$lease=$null;$installed=$false;$published=$false;$restored=$false;$original=$null;$target=$null;$inbox=$null;$receipt=$null;$view=$null;$failure=$null
$accountsBefore=@(Get-LocalUser|Where-Object Name -like 'HWG*'|ForEach-Object {$_.Name+'|'+$_.SID.Value}|Sort-Object)
function Invoke-FixtureSetup([string]$Action){
    $arguments=@('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $package 'scripts/Setup-HyperWatch.ps1'),'-Action',$Action,
        '-SourcePath',$package,'-InstallPath',$install,'-DataPath',$data,'-SetupStateRoot',$state,'-MonitoringProfile','Standalone',
        '-ServiceUser','SYSTEM','-IdentityType','service-account','-BootstrapAdministrator',([Security.Principal.WindowsIdentity]::GetCurrent().Name),
        '-SiteName',$site,'-IisAppPoolName',$pool,'-IisSitePath',$sitePath,'-HostName','selection.fixture.invalid','-ConfirmPrerequisiteChanges','-TestLocalSystem','-TestNativeService')
    if($Action -ceq 'Uninstall'){$arguments+='-RemoveData'}
    & powershell.exe @arguments|Out-Host
    $code=$LASTEXITCODE;$global:LASTEXITCODE=0
    if($code -ne 0){throw ('Native fixture Setup '+$Action+' failed')}
}
try{
    if($helperBefore){Protect-HyperWatchStateObject $helperRoot}
    New-WebAppPool -Name $pool|Out-Null
    Set-ItemProperty ('IIS:\AppPools\'+$pool) -Name managedRuntimeVersion -Value 'v4.0'
    Set-ItemProperty ('IIS:\AppPools\'+$pool) -Name managedPipelineMode -Value 'Integrated'
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$listener.Start();$port=([Net.IPEndPoint]$listener.LocalEndpoint).Port;$listener.Stop()
    New-Website -Name $site -PhysicalPath $sitePath -ApplicationPool $pool -IPAddress '127.0.0.1' -Port $port -HostHeader ''|Out-Null
    Invoke-FixtureSetup Install;$installed=$true
    $lease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath -Action SelectionPublicationProof
    Stop-Service HyperWatchCore -ErrorAction Stop
    (Get-Service HyperWatchCore).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30))
    $config=Join-Path $install 'config/hyperwatch.env.ps1';$original=[IO.File]::ReadAllBytes($config)
    $receipt=Get-HyperWatchPackagedGatewaySelection -PackageRoot $package -PublicOrigin 'https://selection.fixture.invalid'
    $view=Get-HyperWatchGatewaySelectionView $receipt
    $inbox=Join-Path $helperRoot 'gateway-inbox';$target=Join-Path $inbox $view.bundleManifestSha256
    if(Test-Path -LiteralPath $inbox){throw 'Fixture must own first creation of the inbox'}
    $publication=Publish-HyperWatchGatewaySelection -Receipt $receipt -Lease $lease -InstallPath $install -SetupStateRoot $state
    $published=$true
    if($publication.phase -cne 'selection-published' -or $publication.nativeQualified -ne $false -or $publication.gatewayReady -ne $false){throw 'Publication did not retain its precise scope'}
    $journal=Get-Content -LiteralPath (Join-Path $state 'gateway-selection.json') -Raw|ConvertFrom-Json
    $selected=[IO.File]::ReadAllBytes($config);$sha=[Security.Cryptography.SHA256]::Create()
    try{$selectedHash=[BitConverter]::ToString($sha.ComputeHash($selected)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
    if($selectedHash -cne $journal.selectedConfigSha256){throw 'Published configuration readback mismatch'}
    $replayed=$false;try{Publish-HyperWatchGatewaySelection -Receipt $receipt -Lease $lease -InstallPath $install -SetupStateRoot $state|Out-Null}catch{if($_.Exception.Message -like '*GW_SELECTION_RECEIPT*'){$replayed=$true}else{throw}}
    if(-not $replayed){throw 'Consumed publication receipt was replayed'}
    if((Get-Service HyperWatchCore).Status -ne [ServiceProcess.ServiceControllerStatus]::Stopped){throw 'Core started during publication-only qualification'}
}catch{
    $failure=$_
    # Preserve the first failure before cleanup can itself refuse uncertain
    # state. Private diagnostics may contain paths; never echo configuration.
    [ordered]@{verdict='FAIL_NATIVE_PUBLICATION';message=$_.Exception.Message;errorId=$_.FullyQualifiedErrorId;stack=$_.ScriptStackTrace;
        sourceCommit=$ExpectedCommit;sourceTree=$ExpectedTree;workRoot=$work;publicationReturned=$published;wslInvoked=$false}|
        ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $evidence 'PRIMARY-FAILURE.json') -Encoding UTF8
    throw
}
finally{
    # This fixture never releases runtime exclusion or starts selected Core.
    # It restores only its own exact configuration and freshly created inbox.
    # Unknown state is retained; there is no broad recovery deletion.
    if($lease){
        try{
            if($published){
                $mutation=$lease.EnterMutation()
                try{
                    if((Get-Service HyperWatchCore).Status -ne [ServiceProcess.ServiceControllerStatus]::Stopped){throw 'Retain publication evidence: Core is not stopped'}
                    $current=[IO.File]::ReadAllBytes($config)
                    if([Convert]::ToBase64String($current) -cne [Convert]::ToBase64String($selected)){throw 'Retain publication evidence: configuration drifted'}
                    [IO.File]::WriteAllBytes($config,$original)
                    if([Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -cne [Convert]::ToBase64String($original)){throw 'Original configuration restoration failed'}
                    $bundle=Get-Content -LiteralPath (Join-Path $package 'gateway-bundle/MANAGED-GATEWAY-BUNDLE.json') -Raw|ConvertFrom-Json
                    $members=@('MANAGED-GATEWAY-BUNDLE.json')+@($bundle.files.path)
                    Assert-HyperWatchStateObject $target
                    $actual=@(Get-ChildItem -LiteralPath $target -Force)
                    if($actual.Count -ne 5 -or @($actual|Where-Object {$_.PSIsContainer -or $_.Name -cnotin $members}).Count){throw 'Retain unexpected inbox content'}
                    foreach($file in $actual){
                        Assert-HyperWatchStateObject $file.FullName
                        $expectedFile=Join-Path (Join-Path $package 'gateway-bundle') $file.Name
                        if((Get-FileHash -LiteralPath $file.FullName).Hash -cne (Get-FileHash -LiteralPath $expectedFile).Hash){throw 'Retain changed inbox content'}
                    }
                    foreach($file in $actual){Remove-Item -LiteralPath $file.FullName -ErrorAction Stop}
                    [IO.Directory]::Delete($target,$false);[IO.Directory]::Delete($inbox,$false)
                    foreach($name in @('gateway-selection.json','gateway-original-config.bin')){Move-Item -LiteralPath (Join-Path $state $name) -Destination (Join-Path $evidence $name) -ErrorAction Stop}
                    $restored=$true
                }finally{$mutation.Dispose()}
            }
        }finally{$lease.Dispose();$lease=$null}
    }
    $partial=Test-Path -LiteralPath (Join-Path $state 'gateway-selection.json')
    if($installed -and ($restored -or (-not $published -and -not $partial))){
        Assert-HyperWatchNoGatewayResidue
        Start-Service HyperWatchCore -ErrorAction Stop
        Invoke-FixtureSetup Uninstall
    }
    $servicesRemain=@(Get-Service -Name HyperWatchCore,HyperWatchCollector,HyperWatchHostHelper -ErrorAction SilentlyContinue).Count -gt 0
    if($servicesRemain){
        'Retained exact owned native recovery environment; no unknown state deleted.'|
            Set-Content -LiteralPath (Join-Path $evidence 'CLEANUP-RETAINED.txt') -Encoding UTF8
        if(-not $failure){throw 'Retain owned native recovery environment: services remain installed'}
    }else{
        if(Test-Path ('IIS:\Sites\'+$site)){Remove-Website -Name $site -ErrorAction Stop}
        if(Test-Path ('IIS:\AppPools\'+$pool)){Remove-WebAppPool -Name $pool -ErrorAction Stop}
        if($helperBefore -and (Test-Path -LiteralPath $helperRoot) -and @(Get-ChildItem -LiteralPath $helperRoot -Force).Count -eq 0){Set-Acl -LiteralPath $helperRoot -AclObject $helperBefore}
    }
    $env:HYPERWATCH_INSTALL_TEST_MODE=$oldInstall;$env:NODE_ENV=$oldEnvironment
}
if(-not $published -or -not $restored){throw 'Actual publication and owned restoration were not proven'}
$accountsAfter=@(Get-LocalUser|Where-Object Name -like 'HWG*'|ForEach-Object {$_.Name+'|'+$_.SID.Value}|Sort-Object)
if(($accountsBefore -join "`n") -cne ($accountsAfter -join "`n")){throw 'Gateway owner account inventory changed'}
[ordered]@{verdict='PASS_NATIVE_SETUP_SELECTION_PUBLICATION_ONLY';sourceCommit=$ExpectedCommit;sourceTree=$ExpectedTree;fixtureSource=(& git -C (Split-Path -Parent $PSScriptRoot) rev-parse HEAD);
    bundleManifestSha256=$view.bundleManifestSha256;actualProtectedPublication=$true;consumedReceiptReplayRejected=$true;originalConfigRestored=$true;ownedInboxRemovedBeforeActivation=$true;
    nativeGatewayInstalled=$false;nativeQualified=$false;wslInvoked=$false;guestSessionVerified=$false;workRoot=$work;privateEvidenceRoot=$evidence}|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $evidence 'RESULT.json') -Encoding UTF8
Get-Content -LiteralPath (Join-Path $evidence 'RESULT.json') -Raw
