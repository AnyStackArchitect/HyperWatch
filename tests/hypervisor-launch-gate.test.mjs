// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const modulePath=fileURLToPath(new URL('../scripts/HyperWatch.SetupPrerequisites.psm1',import.meta.url));

test('HW-13 hypervisor launch state reads only the current boot and fails closed only on a recorded failure', {skip:process.platform!=='win32'}, () => {
  const script=`
$ErrorActionPreference='Stop'
$m=Import-Module '${modulePath.replace(/'/g,"''")}' -Force -PassThru -DisableNameChecking
$results=& $m {
  function script:Get-CimInstance {[pscustomobject]@{LastBootUpTime=[datetime]'2026-12-18T16:48:00'}}
  $out=[ordered]@{}
  $script:fixture=@()
  $script:boot=@()
  function script:Get-WinEvent {param($FilterHashtable,$MaxEvents,$ErrorAction)
    if($FilterHashtable.ProviderName -ceq 'Microsoft-Windows-Kernel-General'){if($FilterHashtable.Id -ne 12 -or $MaxEvents -ne 1){throw 'wrong boot query'};return $script:boot}
    if($FilterHashtable.ProviderName -cne 'Microsoft-Windows-Hyper-V-Hypervisor' -or $FilterHashtable.StartTime -gt [datetime]'2026-12-18T16:48:00'){throw 'wrong query'}
    $script:fixture}
  $script:fixture=@([pscustomobject]@{Id=1;Level=4},[pscustomobject]@{Id=2;Level=4});$out.started=Get-HyperWatchHypervisorLaunchState
  $script:fixture=@([pscustomobject]@{Id=42;Level=2});$out.failed=Get-HyperWatchHypervisorLaunchState
  $script:fixture=@([pscustomobject]@{Id=41;Level=3});$out.failed41=Get-HyperWatchHypervisorLaunchState
  $script:fixture=@();$out.none=Get-HyperWatchHypervisorLaunchState
  # A resumed VM's clock moves LastBootUpTime later; the boot event time is used instead.
  function script:Get-CimInstance {[pscustomobject]@{LastBootUpTime=[datetime]'2026-12-18T17:30:00'}}
  $script:boot=@([pscustomobject]@{TimeCreated=[datetime]'2026-12-18T16:48:00'})
  $script:fixture=@([pscustomobject]@{Id=42;Level=2});$out.resumed=Get-HyperWatchHypervisorLaunchState
  $script:boot=@()
  function script:Get-CimInstance {throw 'CIM unavailable'};$out.cim=Get-HyperWatchHypervisorLaunchState
  $out}
$results|ConvertTo-Json -Compress`;
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr||result.stdout);
  const out=JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1));
  assert.deepEqual(out,{started:'started',failed:'failed',failed41:'failed',none:'unknown',resumed:'failed',cim:'unknown'});
});

test('HW-13 managed gateway is refused before application or native changes when the hypervisor failed to start', () => {
  const setup=readFileSync(new URL('../scripts/Setup-HyperWatch.ps1',import.meta.url),'utf8');
  const prereq=readFileSync(new URL('../scripts/HyperWatch.SetupPrerequisites.psm1',import.meta.url),'utf8');
  const gate=setup.indexOf('GW_WSL2_HYPERVISOR_UNAVAILABLE');
  assert.ok(gate>0);
  assert.ok(gate<setup.indexOf("Write-SetupProgress 'application-install'"),'gate must precede application install');
  assert.ok(gate<setup.indexOf('Publish-HyperWatchGatewaySelection -Receipt'),'gate must precede gateway publication');
  assert.ok(gate>setup.indexOf('Stop-HyperWatchForPrerequisiteRestart $state'),'a pending prerequisite restart is handled first');
  assert.match(setup,/\$GatewayMode -ceq 'LocalManagedWsl' -and \$Action -cin @\('Install','Modify'\) -and \(Get-HyperWatchHypervisorLaunchState\) -ceq 'failed'/);
  assert.match(prereq,/'wsl-hypervisor' 'WSL 2 virtualization' blocking/);
});
