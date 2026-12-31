// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const modulePath=fileURLToPath(new URL('../scripts/HyperWatch.GatewaySelection.psm1',import.meta.url));

test('a server without room for the local gateway is refused with the space it needs',{skip:process.platform!=='win32',timeout:60000},()=>{
  const script=`
$ErrorActionPreference='Stop'
$m=Import-Module '${modulePath.replace(/'/g,"''")}' -Force -PassThru -DisableNameChecking
$results=& $m {
  $script:free=[long]0;$script:kept=[long]0
  function script:Get-CimInstance {[pscustomobject]@{FreeSpace=$script:free}}
  function script:Import-Module {}
  function script:Get-HyperWatchGatewayArchiveInventory {if($script:kept -lt 0){throw 'unreadable'};[pscustomobject]@{completedLogicalBytes=$script:kept;completedRootfsBytes=$script:kept;otherArchives=0}}
  $receipt=New-Object object
  $script:Selections.Add($receipt,[pscustomobject]@{members=@([pscustomobject]@{bytes=[long]536870912},[pscustomobject]@{bytes=[long]536870912})})
  function Answer([long]$Free,[long]$Kept){$script:free=$Free;$script:kept=$Kept;try{Assert-HyperWatchGatewayDiskReserve -Receipt $receipt;'accepted'}catch{$_.Exception.Message}}
  [ordered]@{enough=(Answer 6GB 0);short=(Answer (6GB-1) 0);archives=(Answer 4.25GB 2.5GB);unreadable=(Answer 1GB -1)}}
$results|ConvertTo-Json -Compress`;
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr||result.stdout);
  const out=JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1));
  assert.equal(out.enough,'accepted');
  assert.match(out.short,/^GW_SELECTION_DISK_RESERVE: The local gateway needs 6\.0 GB of free space on drive [A-Z]:, but 5\.9 GB are free\./);
  assert.match(out.archives,/but 4\.2 GB are free\. Make room and try again\. Gateways removed earlier are kept in HyperWatch-GatewayArchives and hold 2\.5 GB of files\.$/);
  assert.match(out.unreadable,/but 1\.0 GB are free\. Make room and try again\.$/);
});

test('System Check asks for the space of the local gateway on its drive',{skip:process.platform!=='win32',timeout:60000},()=>{
  const script=`
$ErrorActionPreference='Stop'
$m=Import-Module '${modulePath.replace('GatewaySelection.psm1','SetupPrerequisites.psm1').replace(/'/g,"''")}' -Force -PassThru -DisableNameChecking
$results=& $m {
  $script:free=@{}
  function script:Get-HyperWatchSetupDriveFreeBytes($Path){$script:free[$Path.Substring(0,1)]}
  $targets=@([pscustomobject]@{Name='application';Path='C:\\Apps\\HyperWatch'},[pscustomobject]@{Name='data';Path='E:\\Data'})
  function Answer($C,$E,[long]$Gateway,[switch]$Exists){
    $script:free=@{C=$C;E=$E};$check=Get-HyperWatchSetupDiskCheck -Targets $targets -RequiredBytes 3GB -GatewayPath 'c:\\ProgramData' -GatewayBytes $Gateway -GatewayExists:$Exists
    [ordered]@{state=$check.state;current=$check.current;required=$check.required;remediation=$check.remediation}
  }
  [ordered]@{none=(Answer 3GB 3GB 0);ready=(Answer 6.5GB 3GB 6.5GB);short=(Answer (6.5GB-1) 9GB 6.5GB);kept=(Answer 4GB 9GB 6.5GB -Exists);
    keptFull=(Answer 1GB 9GB 6.5GB -Exists);other=(Answer 9GB 2.75GB 6.5GB);unknown=(Answer 9GB $null 6.5GB);unknownGateway=(Answer $null 9GB 6.5GB)}}
$results|ConvertTo-Json -Compress`;
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr||result.stdout);
  const out=JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1));
  assert.deepEqual(out.none,{state:'ready',current:'C:\\ [application]: 3.0 GB free; E:\\ [data]: 3.0 GB free',required:'At least 3.0 GB free on every volume used by Setup',remediation:''});
  assert.equal(out.ready.state,'ready');assert.match(out.ready.required,/, and 6\.5 GB on C: for the local gateway$/);assert.match(out.ready.current,/^C:\\ \[application, local gateway\]/);
  assert.equal(out.short.state,'blocking');assert.match(out.short.current,/6\.4 GB free/);assert.equal(out.short.remediation,'Make room on C: for the local gateway, or choose no local gateway.');
  // A gateway that is there may be kept, so this only asks to look at it.
  assert.equal(out.kept.state,'external-review');assert.match(out.kept.remediation,/^Make room on C: first\./);
  assert.equal(out.keptFull.state,'blocking');
  assert.equal(out.other.state,'blocking');assert.match(out.other.remediation,/^Free disk space on every volume/);
  assert.equal(out.unknown.state,'external-review');assert.equal(out.unknownGateway.state,'external-review');
});

test('an Install without room for the gateway after its application is undone',{skip:process.platform!=='win32',timeout:60000},()=>{
  const script=fileURLToPath(new URL('./gateway-disk-rollback.ps1',import.meta.url));
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr||result.stdout);
  const out=JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1));
  assert.equal(out.failure,'GW_SELECTION_DISK_RESERVE: no room');
  assert.deepEqual(out.log,['gateway-install running','Uninstall-HyperWatch.ps1 -RemoveData -RemoveOwnedPrerequisites','remove ledger','gateway-install failure']);
  // Setup keeps the diagnostics only after it has proven the rollback.
  assert.match(out.evidence,/HyperWatch-Uninstall-Evidence\\0{32}$/);
});

test('Setup checks the room for the gateway before it changes the application, and again while it can still undo an Install',()=>{
  const setup=readFileSync(new URL('../scripts/Setup-HyperWatch.ps1',import.meta.url),'utf8');
  const check='Assert-HyperWatchGatewayDiskReserve -Receipt $GatewaySelection';
  const first=setup.indexOf(check),last=setup.lastIndexOf(check);
  assert.ok(first>setup.indexOf('Stop-HyperWatchForPrerequisiteRestart $state'),'a pending prerequisite restart is handled first');
  assert.ok(first<setup.indexOf("Write-SetupProgress 'iis-https'"),'the first check precedes the web server changes');
  assert.ok(first<setup.indexOf("Write-SetupProgress 'application-install'"),'the first check precedes the application');
  const gateway=setup.indexOf("Write-SetupProgress 'gateway-install'");
  assert.ok(last>gateway && last<setup.indexOf('Stop-Service -Name HyperWatchCore',gateway) && last<setup.indexOf('$script:CleanInstallRollbackEligible=$false',gateway));
});
