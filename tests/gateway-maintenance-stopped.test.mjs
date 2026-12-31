// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);
const literal=value=>value.replaceAll("'","''");

test('Managed maintenance admits stable stopped services and restores their real prior modes after native closure', {skip:process.platform!=='win32',timeout:30000}, async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-stopped-maintenance-'));
  try{
    const script=path.join(root,'regression.ps1');
    const selection=literal(path.resolve('scripts/HyperWatch.GatewaySelection.psm1'));
    const lifecycle=literal(path.resolve('scripts/HyperWatch.Lifecycle.psm1'));
    const offline=literal(path.resolve('scripts/HyperWatch.Offline.psm1'));
    await fs.writeFile(script,`$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.ServiceProcess
function ReadFunction($path,$name){
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw 'Production parser failure'}
 $fn=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq$name},$true))
 if($fn.Count-ne1){throw 'Production function boundary changed'}
 return $fn[0].Extent.Text
}
. ([scriptblock]::Create((ReadFunction '${selection}' 'Assert-GatewayMaintenanceRuntimeStates')))
. ([scriptblock]::Create((ReadFunction '${selection}' 'Get-HyperWatchStoppedManagedRepairEvidence')))
$completion=ReadFunction '${lifecycle}' 'Complete-HyperWatchManagedMaintenanceRuntime'
# Extraction loses file-relative context. Substitute only the mocked dependency
# lookup; production native closure, identity fences and restoration run intact.
$dependency="Import-Module (Join-Path $"+"PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop"
if(($completion.Split(@($dependency),[StringSplitOptions]::None)).Count-ne2){throw 'Production dependency boundary changed'}
$completion=$completion.Replace($dependency,"Import-Module 'HyperWatch.Offline.psm1' -ErrorAction Stop")
. ([scriptblock]::Create($completion))
Add-Type -TypeDefinition 'namespace HyperWatch.Lifecycle { public class NativeLease { public bool Fixture { get { return true; } } public sealed class SetupLease { public bool Fixture { get { return true; } } public System.IDisposable EnterMutation() { return new Held(); } private sealed class Held : System.IDisposable { public void Dispose() {} } } } }'
$lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new()
$global:maintenanceCalls=[Collections.Generic.List[string]]::new()
$global:maintenanceCoreClosed=$false;$global:maintenanceDrift=$false;$global:maintenanceClosureFails=$false
function States($running){@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')|ForEach-Object{[pscustomobject]@{Name=$_;Running=$running;State=$(if($running){'Running'}else{'Stopped'});StartMode='Auto'}}}
foreach($running in @($false,$true)){Assert-GatewayMaintenanceRuntimeStates @(States $running)}
foreach($case in @('missing','duplicate','transition','inconsistent','core-disabled','helper-disabled','collector-disabled','core-without-helper')){
 $states=@(States $false)
 switch($case){
  'missing' {$states=$states[0..1]}
  'duplicate' {$states[1].Name='HyperWatchCore'}
  'transition' {$states[1].State='Start Pending'}
  'inconsistent' {$states[0].Running=$true}
  'core-disabled' {$states[0].StartMode='Disabled'}
  'helper-disabled' {$states[2].StartMode='Disabled'}
  'collector-disabled' {$states[1].StartMode='Disabled'}
  'core-without-helper' {$states[0].Running=$true;$states[0].State='Running'}
 }
 $rejected=$false;try{Assert-GatewayMaintenanceRuntimeStates $states}catch{$rejected=$true}
 if(-not$rejected){throw ('Unsafe state admitted: '+$case)}
}
$rejected=$false;try{Assert-GatewayMaintenanceRuntimeStates $null}catch{$rejected=$true};if(-not$rejected){throw 'Missing runtime admitted'}
$restore=ReadFunction '${offline}' 'Restore-HyperWatchOfflineServices'
$script:fakeOffline=New-Module -Name HyperWatch.Offline -ScriptBlock ([scriptblock]::Create(@'
param($restore)
. ([scriptblock]::Create($restore))
function Assert-HyperWatchServiceLeaseIdentity($State,$InstallPath){
 if($global:maintenanceDrift){throw 'FIXTURE_SERVICE_IDENTITY_DRIFT'}
 return [pscustomobject]@{State=$script:live[$State.Name].State;StartMode=$script:live[$State.Name].StartMode}
}
function Set-HyperWatchServiceStartupMode($Name,$Mode){$global:maintenanceCalls.Add('mode:'+ $Name);$script:live[$Name].StartMode=$Mode}
function Get-Service($Name,$ErrorAction){
 $s=[pscustomobject]@{Name=$Name;Status=$script:live[$Name].State}
 $s|Add-Member ScriptMethod WaitForStatus {param($status,$timeout) if($script:live[$this.Name].State-cne[string]$status){throw 'FIXTURE_WAIT_NOT_SATISFIED'}}
 return $s
}
function Start-Service($Name,$ErrorAction){$global:maintenanceCalls.Add('start:'+ $Name);$script:live[$Name].State='Running'}
function Stop-Service($Name,$ErrorAction){
 if($Name-ceq'HyperWatchHostHelper'-and-not$global:maintenanceCoreClosed){throw 'HELPER_STOPPED_BEFORE_NATIVE_CLOSURE'}
 $global:maintenanceCalls.Add('stop:'+ $Name);$script:live[$Name].State='Stopped'
}
function ResetLive {$script:live=@{};foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){$script:live[$name]=[pscustomobject]@{State='Running';StartMode='Auto'}}}
ResetLive
'@)) -ArgumentList $restore
function Import-Module {param($Name,$ErrorAction) if($Name-notmatch'HyperWatch.Offline.psm1$'){throw 'Unexpected dependency'}}
function Get-Module {param($Name) if($Name-cne'HyperWatch.Offline'){throw 'Unexpected module'};return $script:fakeOffline}
function Suspend-HyperWatchCoreForLifecycle {param($Lease,$InstallPath,[switch]$Reacquire)
 if(-not$Reacquire){throw 'Native lease was not reacquired'}
 if($global:maintenanceClosureFails){throw 'FIXTURE_NATIVE_CLOSURE_UNCONFIRMED'}
 $global:maintenanceCalls.Add('native-closure');$global:maintenanceCoreClosed=$true
 & $script:fakeOffline {$script:live['HyperWatchCore'].State='Stopped'}
}
$before=@(States $false);$before[1].StartMode='Manual'
$result=Complete-HyperWatchManagedMaintenanceRuntime -Lease $lease -Before $before -InstallPath 'C:\\fixture'
if(-not$result.runtimeReacquired-or-not$result.runtimeStopped){throw 'Stopped-runtime disposition changed'}
if($global:maintenanceCalls[0]-cne'native-closure'){throw 'Original state substituted for actual closure'}
if(@($global:maintenanceCalls|Where-Object{$_-like'start:*'}).Count){throw 'Stopped service was left running'}
if(@($global:maintenanceCalls|Where-Object{$_-like'stop:*'}).Count-ne2){throw 'Temporary helper/collector were not restored'}
# A failed native reacquisition must not stop the helper or change any SCM mode.
$global:maintenanceCalls.Clear();$global:maintenanceClosureFails=$true
$failed=$false;try{Complete-HyperWatchManagedMaintenanceRuntime -Lease $lease -Before $before -InstallPath 'C:\\fixture'}catch{if($_.Exception.Message-like'*FIXTURE_NATIVE_CLOSURE_UNCONFIRMED*'){$failed=$true}else{throw}}
if(-not$failed-or$global:maintenanceCalls.Count){throw 'Unconfirmed native closure reached SCM restoration'}
$global:maintenanceClosureFails=$false
# Once actual native custody is reacquired, retain that fact even if subsequent
# service identity validation fails; compensation must not reacquire it twice.
$global:maintenanceCalls.Clear();$global:maintenanceDrift=$true;$released=$true
$failed=$false;try{Complete-HyperWatchManagedMaintenanceRuntime -Lease $lease -Before $before -InstallPath 'C:\\fixture' -ActivationReleased ([ref]$released)}catch{if($_.Exception.Message-like'*FIXTURE_SERVICE_IDENTITY_DRIFT*'){$failed=$true}else{throw}}
if(-not$failed-or$released-or($global:maintenanceCalls-join',')-cne'native-closure'){throw 'Native custody lost when later restoration failed'}
$global:maintenanceDrift=$false
# Execute the actual restoration code's identity fence before ANY SCM mutation.
$global:maintenanceCalls.Clear();$global:maintenanceDrift=$true
$failed=$false;try{Complete-HyperWatchManagedMaintenanceRuntime -Lease $lease -Before @(States $true) -InstallPath 'C:\\fixture'}catch{if($_.Exception.Message-like'*FIXTURE_SERVICE_IDENTITY_DRIFT*'){$failed=$true}else{throw}}
if(-not$failed-or$global:maintenanceCalls.Count){throw 'Service identity drift did not stop restoration before mutation'}
$global:maintenanceDrift=$false;$global:maintenanceCalls.Clear();$global:maintenanceCoreClosed=$false
& $script:fakeOffline {ResetLive}
$result=Complete-HyperWatchManagedMaintenanceRuntime -Lease $lease -Before @(States $true) -InstallPath 'C:\\fixture'
if($result.runtimeReacquired-or$result.runtimeStopped-or@($global:maintenanceCalls|Where-Object{$_-like'stop:*'-or$_-like'start:*'-or$_-ceq'native-closure'}).Count){throw 'Running path was restarted unnecessarily'}
& {
 $script:Selections=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()
 $installed=[object]::new();$incoming=[object]::new();$different=[object]::new();$moved=[object]::new()
 $digest='c'*64;$commit='a'*40;$tree='b'*40
 $binding=[pscustomobject]@{packageHash=('d'*64);origin='https://standalone.invalid';digest=$digest;commit=$commit;tree=$tree}
 $script:Selections.Add($installed,$binding)
 $script:Selections.Add($incoming,$binding)
 $script:Selections.Add($different,[pscustomobject]@{packageHash=('e'*64);origin=$binding.origin;digest=$digest})
 $script:Selections.Add($moved,[pscustomobject]@{packageHash=$binding.packageHash;origin='https://moved.invalid';digest=$digest})
 $setup=Split-Path -Parent $PSCommandPath
 $ledger=[ordered]@{pendingAction='';gateway=@{mode='LocalManagedWsl';phase='runtime-started-acceptance-required';sourceCommit=$commit;sourceTree=$tree;bundleManifestSha256=$digest}}
 $ledger|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $setup 'setup-state.json')
 $native=[pscustomobject]@{State='stopped';PendingOperation='';PossiblyRunning=$false;SourceCommit=$commit;SourceTree=$tree;InstallationId='28b8518f-4e06-4dc1-a952-d67e3c50b5ee'}
 $fixture=[pscustomobject]@{modeDrift=$false}
 function Assert-HyperWatchStateObject($Path){}
 function Assert-GatewaySelectionPins($InstallPath,$Data){}
 function Assert-HyperWatchServiceLeaseIdentity($State,$InstallPath){
   $mode=if($fixture.modeDrift){'Manual'}else{$State.StartMode}
   [pscustomobject]@{State=$State.State;StartMode=$mode}
 }
 function Read-GatewayMaintenanceInspection($InstallPath,[string]$StoppedRepairBundle){
   if($StoppedRepairBundle -cne $digest){throw 'The retained gateway was not checked against its exact bundle.'}
   return $native
 }
 $common=@{Lease=$lease;InstalledSelection=$installed;InstallPath='C:\\fixture';SetupStateRoot=$setup}
 $pass=Get-HyperWatchStoppedManagedRepairEvidence @common -IncomingSelection $incoming -ServicesBefore @(States $false)
 if($pass.installationId -cne $native.InstallationId){throw 'Exact stopped repair did not preserve the original install identity.'}
 foreach($other in @($different,$moved)){
   if($null -ne (Get-HyperWatchStoppedManagedRepairEvidence @common -IncomingSelection $other -ServicesBefore @(States $false))){throw 'Different package or origin preserved a gateway.'}
 }
 if($null -ne (Get-HyperWatchStoppedManagedRepairEvidence @common -IncomingSelection $incoming -ServicesBefore @(States $true))){throw 'A running service qualified for stopped repair.'}
 foreach($case in @('pending','changed-mode','held-ledger')){
   switch($case){
     'pending'{$native.PendingOperation='remove-owner'}
     'changed-mode'{$fixture.modeDrift=$true}
     'held-ledger'{$ledger.gateway.phase='native-starting';$ledger|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $setup 'setup-state.json')}
   }
   $rejected=$false
   try{Get-HyperWatchStoppedManagedRepairEvidence @common -IncomingSelection $incoming -ServicesBefore @(States $false)|Out-Null}
   catch{if($_.Exception.Message -like '*GW_MAINTENANCE_STOPPED_REPAIR_STATE*'){$rejected=$true}else{throw}}
   if(-not $rejected){throw ('Unproven gateway or service state qualified: '+$case)}
   $native.PendingOperation='';$fixture.modeDrift=$false
 }
}
'PASS_STOPPED_STATE_AND_STRICT_NATIVE_RESTORATION_REGRESSION_ONLY'
`);
    const result=await execute('powershell.exe',['-NoProfile','-NonInteractive','-File',script],{windowsHide:true,timeout:25000});
    assert.equal(result.stdout.trim(),'PASS_STOPPED_STATE_AND_STRICT_NATIVE_RESTORATION_REGRESSION_ONLY');
  }finally{await fs.rm(root,{recursive:true,force:true,maxRetries:3,retryDelay:100});}
});

test('stopped Repair captures original runtime and journals helper restoration before its temporary start',async()=>{
  const setup=await fs.readFile('scripts/Setup-HyperWatch.ps1','utf8');
  const selection=await fs.readFile('scripts/HyperWatch.GatewaySelection.psm1','utf8');
  assert.doesNotMatch(setup,/GW_MAINTENANCE_RUNNING_PATH_NOT_ADMITTED/);
  assert.doesNotMatch(selection,/GW_MAINTENANCE_RUNNING_PATH_NOT_ADMITTED/);
  const capture=setup.indexOf('$managedRuntimeBefore=@(Get-HyperWatchManagedMaintenanceRuntime $InstallPath)');
  const suspend=setup.indexOf('$null=Suspend-HyperWatchCoreForLifecycle',capture);
  assert.ok(capture>0 && suspend>capture);
  const offlineImport=setup.indexOf("Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop");
  const serviceIdentityCheck=setup.indexOf('Assert-HyperWatchServiceLeaseIdentity $before $InstallPath',suspend);
  assert.ok(offlineImport>0 && offlineImport<capture && serviceIdentityCheck>suspend);
  assert.match(setup,/-CapturedCoreBefore \$managedCoreBefore -CapturedRuntimeBefore \$managedRuntimeBefore/);
  const activation=setup.indexOf('$activation=Wait-HyperWatchGatewayActivation');
  const validation=setup.indexOf('if($managedFreshProvisioning){Assert-HyperWatchPostActionState $state}',activation);
  const restore=setup.indexOf('$restored=Complete-HyperWatchManagedMaintenanceRuntime',validation);
  assert.ok(activation>0 && validation>activation && restore>validation);
  assert.ok(selection.indexOf('originalHelperRestorationObligation=(-not$helper.Running)')<selection.indexOf('Start-Service HyperWatchHostHelper'));
  const inspection=selection.indexOf('$inspection=Read-GatewayMaintenanceInspection');
  const temporaryStart=selection.indexOf('Start-Service HyperWatchHostHelper');
  assert.ok(inspection>0 && temporaryStart>inspection,'native inspection still precedes any temporary helper start');
  assert.match(selection,/GW_MAINTENANCE_RECONCILIATION_REQUIRED/);
});
