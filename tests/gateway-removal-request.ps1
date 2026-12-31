# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the shipped gateway removal against files in a disposable folder. Every
# service, lease and native reader is replaced inside this process.
param([Parameter(Mandatory)][string]$Repository,[Parameter(Mandatory)][string]$Fixture)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
Add-Type -WarningAction SilentlyContinue -TypeDefinition @'
using System;
namespace HyperWatch.Lifecycle {
 public sealed class NativeLease {
  public sealed class SetupLease {
   public int Captures;
   public bool Removing;
   public IDisposable EnterMutation() { if (Captures == 0) throw new InvalidOperationException("FIXTURE_RUNTIME_NOT_HELD"); return new Proof(); }
   public void CaptureRuntime() { Captures++; }
   public void ReleaseForActivation() { }
   public void ReacquireAfterMaintenance() { if (Removing) throw new InvalidOperationException("FIXTURE_REMOVAL_STILL_ALLOWED"); }
   public void BeginGatewayRemoval() { if (Removing) throw new InvalidOperationException("FIXTURE_REMOVAL_ALREADY_ALLOWED"); Removing = true; }
   public void EndGatewayRemoval() { Removing = false; }
   sealed class Proof : IDisposable { public void Dispose() { } }
  }
 }
}
'@
Add-Type -AssemblyName System.ServiceProcess
foreach($name in @('Publication','GatewayPackage')){Import-Module (Join-Path $Repository ('scripts\HyperWatch.'+$name+'.psm1'))}
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Repository 'scripts\HyperWatch.GatewaySelection.psm1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Production parser failure'}
foreach($name in @('Invoke-GatewaySelectionReplace','Read-GatewayMaintenanceConfig','Write-GatewayMaintenanceConfig','Test-GatewayConfigLine','Test-GatewayRemovalRequest',
  'Test-HyperWatchLocalGatewaySelected','Assert-GatewayMaintenanceRuntimeStates','Get-HyperWatchManagedMaintenanceRuntime','Remove-GatewayStagedFiles','Remove-HyperWatchStagedGatewayPackage','Invoke-HyperWatchGatewayRemoval')){
 $found=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
 if($found.Count -ne 1){throw 'Production function boundary changed'}
 # A body of its own keeps the script folder that the shipped function reads.
 if($found[0].Parameters){. ([scriptblock]::Create($found[0].Extent.Text.Replace('$PSScriptRoot','$Repository')))}else{Set-Item -LiteralPath ('Function:\'+$name) -Value $found[0].Body.GetScriptBlock()}
}
$commit='a'*40;$tree='b'*40;$digest='c'*64
$install=Join-Path $Fixture 'install';$state=Join-Path $Fixture 'state';$config=Join-Path $install 'config\hyperwatch.env.ps1'
foreach($path in @((Split-Path -Parent $config),$state)){$null=[IO.Directory]::CreateDirectory($path)}
[IO.File]::WriteAllText((Join-Path $state 'setup-state.json'),(@{installPath=$install;packageVersion='1.3.9'}|ConvertTo-Json))
function Import-Module {[CmdletBinding()]param([Parameter(Position=0)]$Name)}
function Test-HyperWatchGatewayResidue {$script:residue}
# The copied package is the only thing there: Setup was cut off while it copied.
$inbox=Join-Path $Fixture 'gateway-inbox'
function Get-HyperWatchStagedGatewayInbox {if($script:residue -and (Test-Path -LiteralPath $inbox)){$inbox}}
function Get-HyperWatchGatewayPackageSelectionData($PackageRoot,$Origin){[pscustomobject]@{digest=$digest;members=@([pscustomobject]@{path='rootfs.tar'})}}
function Assert-HyperWatchNoGatewayResidue {if($script:residue -and -not ($script:copied -and -not (Test-Path -LiteralPath $inbox))){throw 'FIXTURE_RESIDUE'}}
function Assert-HyperWatchInstalledExecutionTrust($Path){}
function Assert-HyperWatchStateObject($Path,$Readers){if(-not(Test-Path -LiteralPath $Path)){throw 'FIXTURE_MISSING_OBJECT'}}
function Protect-HyperWatchStateObject($Path){}
function Initialize-HyperWatchStateDirectory($Path){$null=[IO.Directory]::CreateDirectory($Path)}
function Write-HyperWatchStateJson($Path,$Value){}
function Assert-GatewaySelectionPins($Root,$Data){}
function Get-HyperWatchServiceDefinitions($Path){foreach($n in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){[pscustomobject]@{Name=$n}}}
function Get-HyperWatchOwnedServiceState($Definition,$Path){
 $name=$Definition.Name;$running=if($name -ceq 'HyperWatchCore'){$script:coreRunning}elseif($name -ceq 'HyperWatchHostHelper'){$script:helperRunning}else{$true}
 [pscustomobject]@{Name=$name;StartName='LocalSystem';ServiceSid='S-1-5-80-123';StartMode='Auto';Running=$running;State=$(if($running){'Running'}else{'Stopped'})}
}
# Like Windows, it leaves a Host Helper that crashed stopped until it is asked for.
function Start-HyperWatchFailedHostHelper($Path){if($script:helperRunning -or -not $script:helperFailed){return $false};$script:helperRunning=$true;$true}
$script:helperFailed=$false
function Resolve-HyperWatchCrashedCoreState($State){$State}
function Assert-HyperWatchServiceLeaseIdentity($Before,$Path){Get-HyperWatchOwnedServiceState $Before $Path}
function Suspend-HyperWatchCoreForLifecycle {param($Lease,$InstallPath,[ref]$BeforeState)
 $BeforeState.Value=Get-HyperWatchOwnedServiceState ([pscustomobject]@{Name='HyperWatchCore'}) $InstallPath
 $script:coreRunning=$false;$Lease.CaptureRuntime();$BeforeState.Value
}
function Get-HyperWatchPackagedGatewaySelection($PackageRoot,$PublicOrigin){$script:receipt}
function Resume-HyperWatchCoreAfterLifecycle {param($Before,$InstallPath) if($script:coreRunning){throw 'FIXTURE_CORE_RUNNING'};if($Before.Running){$script:coreRunning=$true}}
$script:pending='';$script:resumable=$false
function Read-GatewayMaintenanceInspection($InstallPath){[pscustomobject]@{InstallationId='fixture';SourceCommit=$commit;SourceTree=$tree;State=$script:inspected;PendingOperation=$script:pending;RemovableUnfinishedBuild=$false;ResumableRemoval=$script:resumable}}
function Get-Service($Name){
 $service=[pscustomobject]@{Name=$Name}
 $service|Add-Member ScriptMethod WaitForStatus {param($Status,$Timeout) if($script:coreRunning){throw 'FIXTURE_STOP_TIMEOUT'}}
 $service
}
function Start-Service {
 [CmdletBinding()]param($Name)
 # Without a running Setup that allows it, the Host Helper removes nothing.
 if(-not $script:lease.Removing){throw 'FIXTURE_REMOVAL_NOT_ALLOWED'}
 $script:coreRunning=$true;$script:requests+=,[IO.File]::ReadAllText($config)
 if($script:holdMilliseconds){
  # The Host Helper keeps the file open until its own removal has stopped.
  $held=[IO.File]::Open($config,'Open','Read','Read')
  $script:holder=[PowerShell]::Create().AddScript('param($file,$wait) Start-Sleep -Milliseconds $wait;$file.Dispose()').AddArgument($held).AddArgument($script:holdMilliseconds)
  $script:holding=$script:holder.BeginInvoke()
 }
}
$script:holdMilliseconds=0;$script:withdrawalLimit=@{}
function Stop-Service {[CmdletBinding()]param($Name)if(-not $script:stopFails){$script:coreRunning=$false}}
function Get-WinEvent {
 [CmdletBinding()]param($LogName,$MaxEvents,$FilterHashtable)
 if($LogName){return [pscustomobject]@{RecordId=10}}
 $record=10
 foreach($stage in $script:stages){
  $record++
  if($stage -ceq 'OwnerRemoved'){$script:residue=$false}
  [pscustomobject]@{RecordId=$record;Properties=@([pscustomobject]@{Value=('HW_GATEWAY_NATIVE|1.3.9|9|'+$commit+'|'+$tree+'|42|00000000-0000-0000-0000-000000000001|'+$stage)})}
 }
}
$script:Selections=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()
$script:receipt=[object]::new();$script:Selections.Add($script:receipt,[pscustomobject]@{digest=$digest;commit=$commit;tree=$tree})
function Get-FixtureConfig([string]$Startup){
 "# kept comment`r`n`$env:HYPERWATCH_PUBLIC_ORIGIN='https://portal.example.test'`r`n`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'`r`n`$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='$digest'`r`n`$env:HYPERWATCH_GATEWAY_STARTUP='$Startup'`r`n"
}
# The request is written after the remaining lines, with a blank line before it.
function Get-FixtureRewrite([string]$Startup){(Get-FixtureConfig $Startup).Replace("`$env:HYPERWATCH_GATEWAY_STARTUP=","`r`n`$env:HYPERWATCH_GATEWAY_STARTUP=")}
function Remove-Gateway([string]$Startup,[string[]]$Stages,[bool]$Residue=$true,[bool]$StopFails=$false){
 [IO.File]::WriteAllText($config,(Get-FixtureConfig $Startup))
 $script:residue=$Residue;$script:coreRunning=$false;$script:stopFails=$StopFails;$script:stages=$Stages;$script:requests=@()
 $before=Get-HyperWatchOwnedServiceState ([pscustomobject]@{Name='HyperWatchCore'}) $install
 $lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new();$lease.CaptureRuntime();$script:lease=$lease
 $outcome=[ordered]@{result=$null;failure='';config='';requests=$null}
 try{$outcome.result=Invoke-HyperWatchGatewayRemoval -Lease $lease -InstallPath $install -SetupStateRoot $state -CapturedCoreBefore $before @withdrawalLimit}
 catch{$outcome.failure=$_.Exception.Message}
 # However the run ended, a request that is still in the file is harmless now.
 if($lease.Removing){throw ('The permission to remove the gateway stayed behind: '+$outcome.failure)}
 $outcome.config=[IO.File]::ReadAllText($config);$outcome.requests=$script:requests
 [pscustomobject]$outcome
}
# Restore and Uninstall stop Core themselves.
function Remove-WithoutCapture([string]$Text,[switch]$ForUninstall,[bool]$Residue=$false,[string[]]$Stages=@()){
 [IO.File]::WriteAllText($config,$Text)
 $script:residue=$Residue;$script:coreRunning=$true;$script:stopFails=$false;$script:stages=$Stages;$script:requests=@()
 $lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new();$result=$null;$failure='';$script:lease=$lease
 try{$result=Invoke-HyperWatchGatewayRemoval -Lease $lease -InstallPath $install -SetupStateRoot $state -ForUninstall:$ForUninstall}catch{$failure=$_.Exception.Message}
 if($lease.Removing){throw ('The permission to remove the gateway stayed behind: '+$failure)}
 [pscustomobject]@{result=$result;failure=$failure;captures=$lease.Captures;config=[IO.File]::ReadAllText($config);coreStopped=-not $script:coreRunning}
}
$removing=Get-FixtureRewrite 'remove';$cases=0;$script:helperRunning=$true;$script:inspected='stopped';$script:copied=$false
foreach($startup in @('install','open')){
 # Core refused the removal. The request must not stay in the configuration.
 $run=Remove-Gateway $startup @('OwnerClosed')
 if($run.failure -cne 'GW_MAINTENANCE_NATIVE_HOLD' -or $run.requests.Count -ne 1 -or $run.requests[0] -cne $removing -or $run.config -cne (Get-FixtureConfig $startup)){throw ('Refused removal left its request behind: '+$run.failure)}
 $run=Remove-Gateway $startup @('OwnerRemoved','OwnerClosed')
 if($run.failure -or -not $run.result.gatewayRemoved -or $run.config -cne (Get-FixtureConfig $startup)){throw ('Removal lost the selection: '+$run.failure)}
 $cases+=2
}
# The request can go only when the Host Helper lets go of the file. That may take
# longer than a virus scanner does. No copy of the file may stay behind.
$script:holdMilliseconds=7000
$run=Remove-Gateway 'install' @('OwnerClosed')
$null=$script:holder.EndInvoke($script:holding);$script:holder.Dispose()
if($run.failure -cne 'GW_MAINTENANCE_NATIVE_HOLD' -or $run.config -cne (Get-FixtureConfig 'install')){throw ('A request in use was not withdrawn: '+$run.failure)}
$script:holdMilliseconds=2500;$script:withdrawalLimit=@{WithdrawalRetryMilliseconds=300}
$run=Remove-Gateway 'install' @('OwnerClosed')
$null=$script:holder.EndInvoke($script:holding);$script:holder.Dispose()
if($run.failure -cnotlike 'GW_MAINTENANCE_REQUEST_NOT_WITHDRAWN: *' -or $run.config -cne $removing){throw ('A request that stayed in use was not reported: '+$run.failure)}
$script:holdMilliseconds=0;$script:withdrawalLimit=@{}
if(@(Get-ChildItem -LiteralPath (Split-Path -Parent $config)).Count -ne 1){throw 'A copy of the configuration stayed behind'}
$cases+=2
# A Setup that was cut off leaves the request. The next run continues it.
$run=Remove-Gateway 'remove' @('OwnerRemoved','OwnerClosed')
if($run.failure -or -not $run.result.gatewayRemoved -or $run.config -cne (Get-FixtureRewrite 'install')){throw ('Continued removal failed: '+$run.failure)}
$run=Remove-Gateway 'remove' @('OwnerClosed')
if($run.failure -cne 'GW_MAINTENANCE_NATIVE_HOLD' -or $run.config -cne (Get-FixtureRewrite 'install')){throw ('Continued removal kept its request: '+$run.failure)}
# Setup may have been cut off after the removal had finished. The request must
# go then as well. Without the request nothing explains a missing gateway.
$run=Remove-Gateway 'remove' @() $false
if($run.failure -or -not $run.result.gatewayRemoved -or $run.requests.Count -or $run.config -cne (Get-FixtureRewrite 'install')){throw ('Finished removal was not accepted: '+$run.failure)}
$run=Remove-Gateway 'install' @() $false
if($run.failure -cne 'GW_MAINTENANCE_EXPECTED_GATEWAY_DISAPPEARED' -or $run.requests.Count){throw 'A missing gateway was accepted without a removal request'}
# A Core that does not stop may still be reading its configuration.
$run=Remove-Gateway 'install' @('OwnerClosed') $true $true
if($run.failure -cnotlike 'GW_MAINTENANCE_REQUEST_NOT_WITHDRAWN: *FIXTURE_STOP_TIMEOUT*' -or $run.config -cne $removing){throw ('Configuration changed under a running Core: '+$run.failure)}
$cases+=5
# A Restore after that removal needs no Host Helper, and starts Core again later.
$script:helperRunning=$false
$run=Remove-WithoutCapture (Get-FixtureConfig 'remove')
if($run.failure -or -not $run.result.gatewayRemoved -or -not $run.result.coreBefore.Running -or -not $run.coreStopped -or $run.captures -ne 1 -or $run.config -cne (Get-FixtureRewrite 'install')){throw ('Restore did not withdraw a finished removal request: '+$run.failure)}
# Every other host without a gateway is left as it is.
foreach($text in @((Get-FixtureConfig 'install'),"`$env:HYPERWATCH_PUBLIC_ORIGIN='https://portal.example.test'`r`n")){
 $run=Remove-WithoutCapture $text
 if($run.failure -or $run.result.gatewayRemoved -or $run.coreStopped -or $run.captures -ne 1 -or $run.config -cne $text){throw 'A host without a removal request was changed'}
}
$run=Remove-WithoutCapture (Get-FixtureConfig 'remove') -ForUninstall
if($run.failure -or $run.result.gatewayRemoved -or $run.coreStopped -or $run.captures -ne 1 -or $run.config -cne (Get-FixtureConfig 'remove')){throw 'Uninstall changed a configuration that it deletes'}
$cases+=4
# A Restore that must not remove the gateway starts Core again. After a removal
# was tried, Core stays stopped.
$script:helperRunning=$true;$script:inspected='unknown'
$run=Remove-WithoutCapture (Get-FixtureConfig 'open') -Residue $true
if($run.failure -cne 'GW_MAINTENANCE_RECONCILIATION_REQUIRED' -or $run.coreStopped -or $run.config -cne (Get-FixtureConfig 'open')){throw ('A refused Restore left Core stopped: '+$run.failure)}
$script:inspected='stopped'
$run=Remove-WithoutCapture (Get-FixtureConfig 'open') -Residue $true -Stages @('OwnerClosed')
if($run.failure -cne 'GW_MAINTENANCE_NATIVE_HOLD' -or -not $run.coreStopped -or $run.config -cne (Get-FixtureConfig 'open')){throw ('A failed removal started Core again: '+$run.failure)}
$cases+=2
# An earlier removal stopped after its first deletion. Setup, Restore and
# Uninstall ask the Host Helper to finish it, in the same way as a new one.
$script:inspected='reconciliation-required';$script:pending='unregister';$script:resumable=$true
foreach($startup in @('open','remove')){
 $run=Remove-Gateway $startup @('OwnerRemoved','OwnerClosed')
 $kept=if($startup -ceq 'remove'){Get-FixtureRewrite 'install'}else{Get-FixtureConfig 'open'}
 if($run.failure -or -not $run.result.gatewayRemoved -or $run.requests.Count -ne 1 -or $run.requests[0] -cne $removing -or $run.config -cne $kept){throw ('An interrupted removal was not continued: '+$run.failure)}
 # A second interruption leaves the same state, so the next run can try again.
 $run=Remove-Gateway $startup @('OwnerClosed')
 if($run.failure -cne 'GW_MAINTENANCE_NATIVE_HOLD' -or $run.config -cne $kept){throw ('A second interruption kept its request: '+$run.failure)}
}
foreach($uninstall in @($false,$true)){
 $run=Remove-WithoutCapture (Get-FixtureConfig 'open') -Residue $true -Stages @('OwnerRemoved','OwnerClosed') -ForUninstall:$uninstall
 if($run.failure -or -not $run.result.gatewayRemoved -or -not $run.coreStopped){throw ('Restore or Uninstall did not continue an interrupted removal: '+$run.failure)}
}
# The Host Helper ended together with that removal while Core still runs. It is
# started first. One that an administrator stopped refuses the maintenance.
foreach($failed in @($true,$false)){
 foreach($uninstall in @($false,$true)){
  $script:helperRunning=$false;$script:helperFailed=$failed
  $run=Remove-WithoutCapture (Get-FixtureConfig 'remove') -Residue $true -Stages @('OwnerRemoved','OwnerClosed') -ForUninstall:$uninstall
  if($failed -and ($run.failure -or -not $run.result.gatewayRemoved -or -not $script:helperRunning)){throw ('The crashed Host Helper was not started for the removal: '+$run.failure)}
  if(-not $failed -and (-not $run.failure -or $run.result -or $script:helperRunning -or $run.coreStopped)){throw 'A Host Helper that was stopped by hand was started'}
 }
 $script:helperRunning=$false;$script:coreRunning=$true;$states=$null;$failure=''
 try{$states=@(Get-HyperWatchManagedMaintenanceRuntime $install)}catch{$failure=$_.Exception.Message}
 if($failed -and ($failure -or @($states|Where-Object Running).Count -ne 3)){throw ('Repair did not start the crashed Host Helper: '+$failure)}
 if(-not $failed -and ($failure -cne 'GW_MAINTENANCE_CORE_HELPER_STATE' -or $script:helperRunning)){throw ('Repair started a Host Helper that was stopped by hand: '+$failure)}
}
$script:helperRunning=$true;$script:helperFailed=$false;$cases+=6
# Without the plan of that removal nothing shows what is left to delete.
$script:resumable=$false
$run=Remove-Gateway 'open' @('OwnerRemoved','OwnerClosed')
if($run.failure -cne 'GW_MAINTENANCE_RECONCILIATION_REQUIRED' -or $run.requests.Count -or $run.config -cne (Get-FixtureConfig 'open')){throw ('A removal without a plan was continued: '+$run.failure)}
$script:inspected='stopped';$script:pending='';$cases+=7
# Setup was cut off while it copied the package. There is no gateway that Core
# could remove. The copy goes, and the next build copies it again.
function New-FixtureCopy([string]$File='rootfs.tar'){
 $null=[IO.Directory]::CreateDirectory((Join-Path $inbox $digest));[IO.File]::WriteAllText((Join-Path (Join-Path $inbox $digest) $File),'partial');$script:copied=$true
}
function Remove-FixtureCopy {[IO.Directory]::Delete($inbox,$true);$script:copied=$false}
$script:inspected='FIXTURE_NO_GATEWAY_TO_INSPECT'
New-FixtureCopy
$run=Remove-Gateway 'install' @()
if($run.failure -or -not $run.result.gatewayRemoved -or $run.requests.Count -or (Test-Path -LiteralPath $inbox) -or $run.config -cne (Get-FixtureConfig 'install')){throw ('Repair did not remove the copied package: '+$run.failure)}
New-FixtureCopy
$run=Remove-Gateway 'remove' @()
if($run.failure -or -not $run.result.gatewayRemoved -or $run.requests.Count -or (Test-Path -LiteralPath $inbox) -or $run.config -cne (Get-FixtureRewrite 'install')){throw ('The copied package kept its removal request: '+$run.failure)}
# Restore and Uninstall stop a Core that may start to install the copy.
foreach($uninstall in @($false,$true)){
 New-FixtureCopy
 $run=Remove-WithoutCapture (Get-FixtureConfig 'install') -Residue $true -ForUninstall:$uninstall
 if($run.failure -or -not $run.result.gatewayRemoved -or -not $run.coreStopped -or $run.captures -ne 1 -or (Test-Path -LiteralPath $inbox)){throw ('The copied package was not removed under a stopped Core: '+$run.failure)}
}
# Nothing selects the copy of a first gateway, so HyperWatch keeps running.
New-FixtureCopy
$text="`$env:HYPERWATCH_PUBLIC_ORIGIN='https://portal.example.test'`r`n"
$run=Remove-WithoutCapture $text -Residue $true
if($run.failure -or $run.result.gatewayRemoved -or $run.coreStopped -or $run.captures -ne 1 -or (Test-Path -LiteralPath $inbox) -or $run.config -cne $text){throw ('The copy of a first gateway was not removed: '+$run.failure)}
New-FixtureCopy 'notes.txt'
$run=Remove-Gateway 'install' @()
if($run.failure -cne 'GW_MAINTENANCE_STAGED_PACKAGE_UNKNOWN' -or -not (Test-Path -LiteralPath (Join-Path (Join-Path $inbox $digest) 'notes.txt'))){throw ('A foreign file was deleted: '+$run.failure)}
Remove-FixtureCopy
$cases+=6
if(@(Get-ChildItem -LiteralPath (Split-Path -Parent $config) -Force).Count -ne 1){throw 'A temporary configuration file was left behind'}
[ordered]@{verdict='PASS_GATEWAY_REMOVAL_REQUEST';cases=$cases}|ConvertTo-Json -Compress
