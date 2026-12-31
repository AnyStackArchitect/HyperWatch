# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs Setup's own steps, from the recovery of disabled services to the end, and
# its error handling. The services, the gateway and the files are only a model.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.ServiceProcess
$scripts=Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $scripts 'Setup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Setup does not parse.'}
foreach($name in 'Set-StateProperty','Test-StateProperty','Get-HyperWatchRuntimeToRestore','Get-HyperWatchStoppedServicesNote'){
    . ([scriptblock]::Create($ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true).Extent.Text))
}
$root=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.TryStatementAst] -and $n.CatchClauses.Count -eq 1 -and
    $n.CatchClauses[0].Body.Extent.Text.Contains('$script:CleanInstallRollbackEligible')},$true))
$first=@($root[0].Body.Statements|Where-Object {$_.Extent.Text.Contains('$recoveryEvent=')})
if($root.Count -ne 1 -or $first.Count -ne 1){throw 'The recovery step of Setup moved.'}
$from=$first[0].Extent.StartOffset
# The first lines of Setup choose the path and the lock.
$first=@($ast.EndBlock.Statements|Where-Object {$_.Extent.Text -clike '$managedMaintenance=*' -or $_.Extent.Text -clike '$HyperWatchLifecycleLease=*'})
$leftover=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and
    ($n.Extent.Text -clike "if(`$managedMaintenance){*'GW_MAINTENANCE_SELECTION_CHANGE_NOT_ADMITTED'}*" -or $n.Extent.Text -ceq 'if(-not$managedMaintenance){Assert-HyperWatchNoGatewayResidue}')},$true))
$resume=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text -clike 'if($state.pendingAction){*'},$true))
if($first.Count -ne 2 -or $leftover.Count -ne 2 -or $resume.Count -ne 1){throw 'The admission steps of Setup moved.'}
$admission=[scriptblock]::Create(($ast.Extent.Text.Substring($first[0].Extent.StartOffset,$first[1].Extent.EndOffset-$first[0].Extent.StartOffset)+"`n"+
    $leftover[0].Extent.Text+"`n"+$leftover[1].Extent.Text).Replace('$PSScriptRoot','$scripts').Replace('$PSCommandPath','$scripts'))
$resume=[scriptblock]::Create($resume[0].Extent.Text)
$text='try{'+$ast.Extent.Text.Substring($from,$root[0].Body.Extent.EndOffset-$from)+$root[0].CatchClauses[0].Extent.Text
$steps=[scriptblock]::Create($text.Replace('$PSScriptRoot','$scripts'))

$names='HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper'
$log=[Collections.Generic.List[string]]::new();$services=@{};$world=@{}
function Event([string]$Name){$log.Add($Name);if($world.Fault -ceq $Name){throw [InvalidOperationException]::new('fixture: '+$Name)}}
function Set-Services([string]$Core,[string]$Collector,[string]$HostHelper,[string]$StartMode='Auto'){
    $i=0;foreach($state in $Core,$Collector,$HostHelper){$services[$names[$i++]]=@{State=$state;StartMode=$StartMode}}
}
function Get-States {foreach($name in $names){[pscustomobject]@{Name=$name;State=$services[$name].State;Running=($services[$name].State -ceq 'Running');StartMode=$services[$name].StartMode}}}
function Set-States($States){foreach($state in $States){$services[$state.Name]=@{State=$state.State;StartMode=$state.StartMode}}}
function All([string]$State,[string]$StartMode='Auto'){@(Get-States|Where-Object {$_.State -cne $State -or $_.StartMode -cne $StartMode}).Count -eq 0}
# Core cannot start when the configuration selects a gateway that is not there.
# Windows then restarts it all the time, so it counts as running but never works.
function Test-CoreWorks {$services.HyperWatchCore.State -ceq 'Running' -and ($world.Gateway -or -not $world.Selected)}

function Import-Module {[CmdletBinding()]param([Parameter(Position=0)]$Name,[switch]$Force)}
function Write-SetupProgress($Stage,$State,$Message){$world.Stage="$Stage $State";$world.Note=[regex]::Match($Message,'Stopped before and still stopped: (.*)$').Groups[1].Value}
function Write-Host($Text){Event 'finished'}
function Save-State($State){}
function Get-WinEvent {[CmdletBinding()]param($LogName,$MaxEvents)[pscustomobject]@{RecordId=7}}
function Test-Path {[CmdletBinding()]param([Parameter(Position=0)]$Path,$LiteralPath,$PathType)return $true}
function Get-Content {[CmdletBinding()]param([Parameter(Position=0)]$Path,[switch]$Raw)'{"version":"1.3.9"}'}
function Copy-Item {[CmdletBinding()]param([Parameter(Position=0)]$Path,[Parameter(Position=1)]$Destination,[switch]$Force)}
function Remove-Item {[CmdletBinding()]param([Parameter(Position=0)]$Path,$LiteralPath,[switch]$Force)}
function Invoke-AccessGroups {$global:LASTEXITCODE=0;'{"ok":true,"groups":[{"role":"Admin","sid":"1"},{"role":"Operator","sid":"2"},{"role":"Reader","sid":"3"}]}'}
function Profile-Capabilities($Profile){@('cluster')}
function Set-Capabilities($Capabilities){Event 'capabilities'}
function New-HyperWatchPublicationOrigin {param($HostName)'https://portal.example.test'}
function Test-HyperWatchIisRewritePresent {$true}
function Test-HyperWatchIisArrPresent {$true}
function Get-HyperWatchWslPrerequisiteState {param($SourcePath)[pscustomobject]@{otherProviderPresent=$false;runtimeInstalled=$true}}
function Get-HyperWatchHypervisorLaunchState {'ok'}
function Install-HyperWatchWslPrerequisites {param($SourcePath,$Action,$State,$Persist,[switch]$ConfirmPrerequisiteChanges)[pscustomobject]@{restartRequired=$false}}
function Ensure-ManagementPrerequisites {}
function Ensure-IisProxyModules {}
function Remove-HyperWatchPrerequisiteDownloadStaging {}
function Ensure-IisProxyConfiguration($State){Event 'iis'}
function Ensure-IisSite($State){}
function Restore-HyperWatchIisCertificateIfChanged($State){}
function Install-HyperWatchDesktopShortcut($State){}
function Get-Service {[CmdletBinding()]param($Name)
    $value=[pscustomobject]@{Name=$Name;Status=$services[$Name].State};$value|Add-Member ScriptMethod WaitForStatus {param($Expected,$Timeout)};$value
}
function Start-Service {[CmdletBinding()]param([string[]]$Name)
    foreach($one in $Name){if($services[$one].StartMode -ceq 'Disabled'){throw 'A disabled service cannot start.'};$services[$one].State='Running'}
}
function Stop-Service {[CmdletBinding()]param($Name)$services[$Name].State='Stopped'}
function Resolve-HyperWatchDisabledServices {param($InstallPath,$DataPath,$Action,[switch]$Start)
    if(-not (All Stopped Disabled)){return}
    $states=@(Get-States);foreach($name in $names){$services[$name].StartMode='Auto';if($Start){$services[$name].State='Running'}}
    return $states
}
function Start-HyperWatchRecoveredServices {param($States,$InstallPath)Event 'start-recovered';Set-Services Running Running Running}
function Undo-HyperWatchServiceRecovery {param($States,$InstallPath)Event 'undo';Set-States $States}
function Get-HyperWatchManagedMaintenanceRuntime($InstallPath){Get-States}
function Get-HyperWatchServiceDefinitions {param($InstallPath)
    $order=2;foreach($name in $names){[pscustomobject]@{Name=$name;DisplayName=($name -creplace '([a-z])([CH])','$1 $2');StartOrder=$order--}}
}
function Get-HyperWatchOwnedServiceState {param($Definition,$InstallPath)Get-States|Where-Object Name -ceq $Definition.Name}
function Assert-HyperWatchServiceLeaseIdentity($Before,$InstallPath){}
function Test-HyperWatchLocalGatewaySelected {param($InstallPath)$world.Selected}
function Test-HyperWatchFormerLocalGateway {param($InstallPath,$SetupStateRoot)$world.Former}
function Get-HyperWatchInterruptedManagedRepairSelection {param($PackageRoot,$InstallPath,$SetupStateRoot,$PublicOrigin)if($world.Selected -and -not $world.Gateway){'receipt'}}
function Get-HyperWatchManagedMaintenanceSelection {param($Lease,$PackageRoot,$InstallPath,$SetupStateRoot,$PublicOrigin,[switch]$InstalledOnly,$ResumeContext,$ResumeDataPath)'receipt'}
function Get-HyperWatchGatewaySelectionView($Receipt){[pscustomobject]@{sourceCommit='a';sourceTree='b';bundleManifestSha256='c'}}
function Wait-HyperWatchGatewaySettled {param($AfterRecordId,$InstallPath)Event 'settled'}
function Get-HyperWatchStoppedManagedRepairEvidence {
    if(-not $world.Gateway){throw 'GW_MAINTENANCE_STOPPED_REPAIR_STATE'}
    [pscustomobject]@{installationId='1'}
}
function Assert-HyperWatchGatewayDiskReserve {param($Receipt)Event 'disk'}
function Suspend-HyperWatchCoreForLifecycle {param($Lease,$InstallPath,[switch]$Reacquire,[switch]$Held,[ref]$BeforeState)
    if($null -ne $BeforeState){$BeforeState.Value=@(Get-States)[0]}
    $services.HyperWatchCore.State='Stopped'
    if($Held -ne $Lease.Held){throw 'The runtime is captured once, and only released for the activation.'}
    $Lease.Held=$true;Event $(if($Held){'stop-core'}elseif($Reacquire){'recapture'}else{'capture'})
}
function Resume-HyperWatchCoreAfterLifecycle {param($Before,$InstallPath)Event 'resume-core';$services.HyperWatchCore.State=$Before.State}
function Invoke-HyperWatchGatewayRemoval {param($Lease,$InstallPath,$SetupStateRoot,$CapturedCoreBefore,$CapturedRuntimeBefore)
    Event 'removal';$world.Gateway=$false;$world.Copied=$false;$world.Removing=$false;[pscustomobject]@{gatewayRemoved=$true}
}
function Test-HyperWatchGatewayRemovalBegun {$world.Removing}
function Test-HyperWatchGatewayResidue {$world.Gateway -or $world.Copied}
function Get-HyperWatchStagedGatewayInbox {if($world.Copied -and -not $world.Gateway){'C:\Fixture\gateway-inbox'}}
function Assert-HyperWatchNoGatewayResidue {if(Test-HyperWatchGatewayResidue){throw 'fixture: gateway files are left'}}
function Enter-HyperWatchLifecycle {param($ScriptPath,$Action,[switch]$IntentOnly)[pscustomobject]@{Held=(-not $IntentOnly)}}
function Remove-HyperWatchStagedGatewayPackage {param($Lease,$InstallPath)
    if($Lease.Held){throw 'The runtime can be captured only once.'}
    $Lease.Held=$true;$world.Copied=$false;Event 'remove-copy';$true
}
function Get-HyperWatchSetupBootRecord {[pscustomobject]@{Utc='';RecordId=1}}
function Get-FileHash {param($LiteralPath)[pscustomobject]@{Hash='A'}}
function Assert-HyperWatchPrerequisiteResume {Event 'resume'}
# Repairs the application, starts what ran before, and tests it.
function Invoke-HyperWatchLifecycleChild {param($Lease,$Arguments,$FreshTransaction)
    if(-not $Lease.Held){throw 'The runtime is not held.'}
    Event 'child'
    if($services.HyperWatchCore.State -ceq 'Running' -and -not (Test-CoreWorks)){throw 'fixture: Core does not answer'}
    $global:LASTEXITCODE=0
}
function Publish-HyperWatchGatewaySelection {param($Receipt,$Lease,$InstallPath,$SetupStateRoot,[switch]$FreshProvisioning)
    if(-not $Lease.Held -or $services.HyperWatchCore.State -cne 'Stopped'){throw 'Core may run while the gateway is copied.'}
    if($world.Former -and -not $FreshProvisioning){throw 'GW_SELECTION_RECONCILIATION_REQUIRED'}
    $world.Selected=$true;Event 'publish'
    [pscustomobject]@{phase='selection-published';journal=$(if($FreshProvisioning){'C:\Fixture\Setup\gateway-provisioning\1\gateway-selection.json'}else{'C:\Fixture\Setup\gateway-selection.json'})}
}
function Wait-HyperWatchGatewayActivation {param($InstallPath,$SelectionView,$AfterRecordId,$SetupStateRoot)
    if($HyperWatchLifecycleLease.Held -or -not (All Running)){throw 'The gateway cannot start.'}
    $world.Observations=$SetupStateRoot;Event 'activation';$world.Gateway=$true
    [pscustomobject]@{nativeRuntimeStarted=$true}
}
function Assert-HyperWatchPostActionState($State,[switch]$AllServicesStopped,$ServicesBefore){
    Event 'validate'
    if($AllServicesStopped){if(-not (All Stopped)){throw 'A service runs.'}}
    elseif($ServicesBefore){foreach($before in $ServicesBefore){if($services[$before.Name].State -cne $before.State){throw 'A service has another state.'}}}
    elseif(-not (All Running) -or -not (Test-CoreWorks)){throw 'HyperWatch does not run.'}
}
function Complete-HyperWatchManagedMaintenanceRuntime {param($Lease,$Before,$InstallPath,[ref]$ActivationReleased)
    Set-States $Before;$stopped=-not @($Before|Where-Object Name -ceq 'HyperWatchCore')[0].Running
    [pscustomobject]@{runtimeReacquired=$stopped;runtimeStopped=$stopped}
}
function Clear-HyperWatchRestoreHold {param($InstallPath,$DataPath)Event 'clear-hold'}

$InstallPath='C:\Fixture\App';$DataPath='C:\Fixture\Data';$SourcePath='C:\Fixture\Package';$SetupStateRoot='C:\Fixture\Setup';$StatePath='C:\Fixture\Setup\setup-state.json'
$AccessGroupStatePath='C:\Fixture\Setup\groups.json';$PowerShellExe='Invoke-AccessGroups';$HostName='portal.example.test';$ExternalGatewayUrl='';$CertificateThumbprint='A'*40
$IisSitePath='C:\Fixture\Iis';$IisAppPoolName='Fixture';$SiteName='Fixture';$MonitoringProfile='Cluster';$effectiveMonitoringProfile='Cluster';$currentCapabilities=@('cluster')
$TestLocalSystem=$false;$TestNativeService=$false;$ConfirmPrerequisiteChanges=$false;$RunId='0'*32;$LogPath='C:\Fixture\setup.log';$ProgressPath='C:\Fixture\progress.jsonl'
# Runs Setup with the services and the gateway that the case has set up.
function Invoke-Setup([string]$Action,[string]$GatewayMode='Preserve',[string]$Fault=''){
    $log.Clear();$world.Fault=$Fault;$world.Stage='';$world.Observations=''
    $managedMaintenance=Test-HyperWatchGatewayResidue
    $HyperWatchLifecycleLease=[pscustomobject]@{Held=(-not $managedMaintenance)}
    $HyperWatchLifecycleLease|Add-Member ScriptMethod ReleaseForActivation {if(-not $this.Held){throw 'The runtime is not held.'};$this.Held=$false}
    $state=[pscustomobject]@{pendingAction='';gateway=[pscustomobject]@{mode='';phase=''};prerequisites=[pscustomobject]@{addedFeatures=@();addedPackages=@()};iis=[pscustomobject]@{sitePath='';hostName='';certificateThumbprint=''}}
    $GatewaySelection=if($GatewayMode -ceq 'LocalManagedWsl'){'receipt'}else{$null}
    $managedInstalledSelection=$null;$preservedGateway=$null;$managedResumeContext=$null;$managedRestoreRuntime=$null;$managedInterruptedRepair=$false;$freshPublication=$false
    $failedRestoreServices=$null;$ordinaryMaintenanceRuntimeBefore=@();$managedCoreBefore=$null;$managedRuntimeBefore=$null;$managedCaptured=$false;$managedRemovalAttempted=$false
    $managedRemoval=$null;$managedFreshProvisioning=$false;$managedActivationReleased=$false;$managedActivated=$false;$managedFailure=$null;$freshTransaction=@{}
    $script:PrerequisiteRestartRequired=$false;$script:WslPrerequisiteHelperActive=$false;$script:CleanInstallRollbackEligible=$false
    $script:RollbackState='not-required';$script:CurrentSetupStage='application-maintenance';$script:RollbackEvidenceToArchive='';$script:AccessGroupsCreatedThisRun=$false
    $failure='';try{$null=. $steps}catch{$failure=$_.Exception.Message}
    [pscustomobject]@{failure=$failure;events=$log -join ',';phase=$state.gateway.phase;stage=$world.Stage}
}
function Set-World([bool]$Gateway,[bool]$Selected,[bool]$Former=$false,[bool]$Copied=$false){$world.Gateway=$Gateway;$world.Selected=$Selected;$world.Former=$Former;$world.Copied=$Copied;$world.Removing=$false;$world.Fault=''}
$cases=0
function Case([string]$Label,[scriptblock]$Body){try{& $Body}catch{throw ($Label+': '+$_.Exception.Message+' Events: '+($log -join ',')+'. Services: '+((Get-States|ForEach-Object {$_.State+'/'+$_.StartMode}) -join ', '))};$script:cases++}
function Assert($Value,[string]$Message){if(-not $Value){throw $Message}}

Case 'A copied package without a gateway goes the way that the configuration needs' {
    foreach($Action in 'Repair','Modify'){
        $GatewayMode=if($Action -ceq 'Modify'){'External'}else{'Preserve'}
        # Nothing selects the copy of a first gateway: ordinary maintenance.
        Set-World $false $false $false $true;$log.Clear();. $admission
        Assert (-not $managedMaintenance -and $HyperWatchLifecycleLease.Held -and ($log -join ',') -ceq 'remove-copy') 'The copy is not removed.'
        # The gateway is selected, so the removal has to stop Core first.
        $GatewayMode='Preserve'
        Set-World $false $true $false $true;$log.Clear();. $admission
        Assert ($managedMaintenance -and -not $HyperWatchLifecycleLease.Held -and -not $log.Count -and $world.Copied) 'The copy is removed while Core may use it.'
        foreach($gateway in $true,$false){
            Set-World $gateway $gateway;$log.Clear();. $admission
            Assert ($managedMaintenance -eq $gateway -and $HyperWatchLifecycleLease.Held -eq (-not $gateway) -and -not $log.Count) 'Another path.'
        }
    }
    Set-World $true $true;$GatewayMode='External';$failure='';try{. $admission}catch{$failure=$_.Exception.Message}
    Assert ($failure -ceq 'GW_MAINTENANCE_SELECTION_CHANGE_NOT_ADMITTED') 'Maintenance does not replace a gateway by another kind.'
    foreach($Action in 'Install','Upgrade'){
        Set-World $false $false $false $true;$log.Clear();$failure='';try{. $admission}catch{$failure=$_.Exception.Message}
        Assert ($failure -ceq 'fixture: gateway files are left' -and -not $log.Count) 'Only maintenance removes the copy.'
    }
}
Case 'Setup continues after a Windows restart when an earlier gateway is gone' {
    $SourcePackageVersion='1.3.9';$PackageManifestPath='C:\Fixture\package.json';$AllowUntrustedSelfSignedCertificate=$false;$bootstrapSid='';$GatewayMode='LocalManagedWsl';$managedResumeContext=$null
    $state=[pscustomobject]@{pendingAction='Modify';packageVersion='1.3.9';gateway=[pscustomobject]@{mode='LocalManagedWsl'};iis=[pscustomobject]@{hostName=$HostName;siteName=$SiteName;appPoolName=$IisAppPoolName}}
    foreach($request in @{action='Modify';selected=$false;managed=$false;ok=$true},@{action='Modify';selected=$true;managed=$true;ok=$true},@{action='Repair';selected=$true;managed=$true;ok=$true},
      @{action='Modify';selected=$true;managed=$false;ok=$false},@{action='Repair';selected=$false;managed=$false;ok=$false}){
        $Action=$request.action;$managedMaintenance=$request.managed;Set-World $request.managed $request.selected $true;$log.Clear()
        $failure='';try{. $resume}catch{$failure=$_.Exception.Message}
        Assert ($failure -ceq $(if($request.ok){''}else{'GW_MAINTENANCE_INSTALLED_SELECTION_UNPROVEN'}) -and $log.Contains('resume') -eq $request.ok) ('Wrong decision: '+$failure)
    }
}
Case 'A Repair without a local gateway' {
    Set-World $false $false;Set-Services Running Stopped Running
    $run=Invoke-Setup Repair
    Assert ($run.failure -eq '' -and $run.events -ceq 'iis,child,validate,clear-hold,finished') ('Wrong steps: '+$run.failure)
    Assert ($services.HyperWatchCore.State -ceq 'Running' -and $services.HyperWatchCollector.State -ceq 'Stopped') 'Repair changed a service.'
}
Case 'The last page names the services that are still stopped' {
    foreach($request in @{states=@('Running','Running','Running');note=''},
      @{states=@('Stopped','Running','Running');note='HyperWatch Core. Start it in the Windows Services window to use HyperWatch.'},
      @{states=@('Stopped','Stopped','Stopped');note='HyperWatch Host Helper, HyperWatch Collector, HyperWatch Core. Start them in this order in the Windows Services window to use HyperWatch.'}){
        foreach($mode in 'Preserve','External'){
            Set-World $false $false;$states=$request.states;Set-Services @states
            $run=Invoke-Setup $(if($mode -ceq 'External'){'Modify'}else{'Repair'}) $mode
            Assert ($run.failure -eq '' -and $run.stage -ceq 'complete success' -and $world.Note -ceq $request.note) ("Wrong end after $mode`: "+$run.failure+$world.Note)
        }
    }
    # A gateway that Repair builds again stops with the rest of HyperWatch.
    Set-World $false $true;Set-Services Stopped Stopped Stopped
    $run=Invoke-Setup Repair
    Assert ($run.failure -eq '' -and $world.Note -clike 'HyperWatch Host Helper, HyperWatch Collector, HyperWatch Core. *') ('Wrong end after the gateway: '+$run.failure+$world.Note)
}
Case 'A gateway that was removed and not built again is built by Repair, while Windows keeps restarting Core' {
    Set-World $false $true;Set-Services Running Running Running
    $run=Invoke-Setup Repair
    Assert ($run.failure -eq '' -and $run.events -ceq 'disk,stop-core,iis,child,publish,activation,validate,clear-hold,finished') ('Wrong steps: '+$run.failure)
    Assert ((All Running) -and (Test-CoreWorks) -and $run.phase -ceq 'runtime-started-acceptance-required' -and $world.Observations -ceq 'C:\Fixture\Setup\gateway-provisioning\1') 'HyperWatch does not run.'
}
Case 'Too little space is noticed before anything changes' {
    foreach($request in @{action='Repair';mode='Preserve';selected=$true},@{action='Modify';mode='LocalManagedWsl';selected=$false}){
        Set-World $false $request.selected;Set-Services Running Running Running
        $run=Invoke-Setup $request.action $request.mode disk
        Assert ($run.failure -ceq 'fixture: disk' -and $run.events -ceq 'disk' -and (All Running)) ('Setup went on: '+$run.failure)
    }
}
Case 'Core runs again after the run that removed the gateway had stopped it' {
    Set-World $false $true;Set-Services Stopped Running Running
    $run=Invoke-Setup Repair -Fault child
    Assert ($run.failure -ceq 'fixture: child' -and $services.HyperWatchCore.State -ceq 'Stopped') ('Core cannot run without its gateway: '+$run.failure)
    $run=Invoke-Setup Repair
    Assert ($run.failure -eq '' -and (All Running)) ('HyperWatch does not run: '+$run.failure)
}
Case 'A HyperWatch that an administrator stopped stays stopped' {
    Set-World $false $true;Set-Services Stopped Stopped Stopped
    $run=Invoke-Setup Repair
    Assert ($run.failure -eq '' -and (All Stopped) -and $world.Gateway -and $run.phase -ceq 'runtime-stopped-preserved-acceptance-required') ('Wrong result: '+$run.failure)
}
Case 'Repair replaces the package that an interrupted Setup had only copied' {
    foreach($before in 'Running,Running','Stopped,Running','Stopped,Stopped'){
        $core,$others=$before -split ','
        Set-World $false $true $true $true;Set-Services $core $others $others
        $run=Invoke-Setup Repair
        Assert ($run.failure -eq '' -and $run.events -ceq 'capture,iis,disk,removal,child,publish,activation,validate,clear-hold,finished' -and (All $others) -and $world.Gateway) ('Wrong steps: '+$run.failure)
    }
}
Case 'Repair preserves a gateway whose services an administrator stopped' {
    Set-World $true $true;Set-Services Stopped Stopped Stopped
    $run=Invoke-Setup Repair
    Assert ($run.failure -eq '' -and $run.events -ceq 'capture,iis,child,validate,clear-hold,finished' -and (All Stopped) -and $run.phase -ceq 'runtime-stopped-preserved-acceptance-required') ('Wrong steps: '+$run.failure)
}
Case 'Repair finishes a removal that was cut off, also when every service is stopped' {
    foreach($before in 'Running,Running','Stopped,Running','Stopped,Stopped'){
        $core,$others=$before -split ','
        Set-World $true $true;$world.Removing=$true;Set-Services $core $others $others
        $run=Invoke-Setup Repair -Fault removal
        Assert ($run.failure -ceq 'fixture: removal' -and $world.Removing) ('Wrong failure: '+$run.failure)
        Set-Services $core $others $others
        $run=Invoke-Setup Repair
        Assert ($run.failure -eq '' -and $run.events -ceq 'capture,iis,disk,removal,child,publish,activation,validate,clear-hold,finished' -and (All $others) -and $world.Gateway -and -not $world.Removing) ('Wrong steps: '+$run.failure)
    }
}
# A failed restore disables all three services. Repair starts them again. When
# that Repair fails, the next one must recognize the same state.
Case 'Repair after a failed restore, without a gateway' {
    Set-World $false $false;Set-Services Stopped Stopped Stopped Disabled
    foreach($fault in 'child','validate'){
        $run=Invoke-Setup Repair -Fault $fault
        Assert ($run.failure -ceq "fixture: $fault" -and $run.events -clike '*,undo' -and (All Stopped Disabled)) ("After $fault`: "+$run.failure)
    }
    $run=Invoke-Setup Repair
    Assert ($run.failure -eq '' -and $run.events -ceq 'iis,child,validate,start-recovered,validate,clear-hold,finished' -and (All Running)) ('Wrong steps: '+$run.failure)
}
Case 'Repair after a failed restore that had removed the gateway' {
    Set-World $false $true;Set-Services Stopped Stopped Stopped Disabled
    foreach($fault in 'disk','child','publish','activation','validate'){
        Set-World $false $true
        $run=Invoke-Setup Repair -Fault $fault
        Assert ($run.failure -ceq "fixture: $fault" -and $run.events -clike '*,undo' -and (All Stopped Disabled)) ("After $fault`: "+$run.failure)
    }
    Set-World $false $true
    $run=Invoke-Setup Repair
    Assert ($run.failure -eq '' -and (All Running) -and (Test-CoreWorks)) ('HyperWatch does not run: '+$run.failure)
}
Case 'Repair after a failed restore that had kept the gateway' {
    Set-Services Stopped Stopped Stopped Disabled
    foreach($fault in 'settled','capture','iis','disk','removal','child','publish','activation','validate'){
        Set-World $true $true
        $run=Invoke-Setup Repair -Fault $fault
        Assert ($run.failure -ceq "fixture: $fault" -and $run.events -clike '*,undo' -and $run.events -cnotlike '*resume-core*' -and (All Stopped Disabled)) ("After $fault`: "+$run.failure)
    }
    Set-World $true $true
    $run=Invoke-Setup Repair
    Assert ($run.failure -eq '' -and (All Running) -and (Test-CoreWorks)) ('HyperWatch does not run: '+$run.failure)
}
Case 'A failed Repair without an earlier failed restore starts Core again while its gateway is there' {
    Set-World $true $true;Set-Services Running Running Running
    $run=Invoke-Setup Repair -Fault iis
    Assert ($run.failure -ceq 'fixture: iis' -and $run.events -ceq 'capture,iis,resume-core' -and (All Running)) ('Wrong steps: '+$run.failure)
    $run=Invoke-Setup Repair -Fault removal
    Assert ($run.failure -ceq 'fixture: removal' -and $run.events -ceq 'capture,iis,disk,removal') ('Wrong steps: '+$run.failure)
}
Case 'Modify adds a local gateway, also on a server that had one before' {
    foreach($former in $false,$true){
        Set-World $false $false $former;Set-Services Running Running Running
        $run=Invoke-Setup Modify LocalManagedWsl
        Assert ($run.failure -eq '' -and $run.events -ceq 'disk,iis,capabilities,child,validate,disk,publish,activation,clear-hold,finished' -and (All Running) -and (Test-CoreWorks)) ('Wrong steps: '+$run.failure)
        Assert ($world.Observations -ceq $(if($former){'C:\Fixture\Setup\gateway-provisioning\1'}else{'C:\Fixture\Setup'})) 'The records of two gateways are mixed.'
    }
}
Case 'Modify is refused while the selected gateway is missing' {
    foreach($mode in 'Preserve','LocalManagedWsl'){
        Set-World $false $true;Set-Services Running Running Running
        $run=Invoke-Setup Modify $mode
        Assert ($run.failure -clike 'GW_MAINTENANCE_GATEWAY_MISSING: *Run Repair first*' -and $run.events -eq '' -and (All Running)) ('Not refused: '+$run.failure)
    }
}
@{verdict='PASS';cases=$cases}|ConvertTo-Json -Compress
