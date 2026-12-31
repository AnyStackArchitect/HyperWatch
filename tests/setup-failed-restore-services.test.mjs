// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';

const read=file=>readFile(new URL('../'+file,import.meta.url),'utf8').then(text=>text.replace(/\r\n/g,'\n'));

test('Setup recovers only the services a failed restore disabled',{skip:process.platform!=='win32'},()=>{
  const result=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
    fileURLToPath(new URL('./setup-failed-restore-services.ps1',import.meta.url))],{encoding:'utf8',windowsHide:true,timeout:120000});
  assert.equal(result.status,0,result.stdout+result.stderr);
  assert.deepEqual(JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1)),{verdict:'PASS',cases:13});
});

test('Uninstall removes a gateway package that was copied but never installed',{skip:process.platform!=='win32'},()=>{
  const result=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
    fileURLToPath(new URL('./setup-staged-gateway-uninstall.ps1',import.meta.url))],{encoding:'utf8',windowsHide:true,timeout:120000});
  assert.equal(result.status,0,result.stdout+result.stderr);
  assert.deepEqual(JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1)),{verdict:'PASS',cases:8});
});

test('an Uninstall that stops before Setup opens its log still leaves one',async()=>{
  const setup=await read('scripts/Setup-HyperWatch.ps1');
  const start=setup.indexOf('Remove-HyperWatchStagedGatewayPackage'),end=setup.indexOf('$SetupLockPath=Join-Path');
  const early=setup.slice(start,end);
  assert.ok(start>0&&end>start);
  assert.match(early,/Assert-HyperWatchStateObject \$SetupStateRoot\n[^\n]*Assert-HyperWatchStatePath \$earlyLogs\n\s*\[IO\.File\]::WriteAllText\(\(Join-Path \$earlyLogs \('setup-'/);
  // Uninstall archives only log files with this name, so it must match.
  const cleanup=await read('scripts/HyperWatch.SetupCleanup.psm1');
  assert.ok(cleanup.includes("'^setup-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}\\.log$'"));
  assert.ok(early.includes("ToString('yyyyMMddTHHmmssZ')+'-'+$RunId+'.log'"));
});

test('Setup recovers after its ownership checks and before it captures the runtime',async()=>{
  const setup=await read('scripts/Setup-HyperWatch.ps1');
  const repair=setup.indexOf('-Action $Action -Start:$managedMaintenance');
  assert.ok(repair>setup.indexOf('SetupStateRoot belongs to a different HyperWatch installation'));
  assert.ok(repair>setup.indexOf('Assert-HyperWatchSetupHttpsCertificate $state'));
  assert.ok(repair<setup.indexOf('$managedRuntimeBefore=@(Get-HyperWatchManagedMaintenanceRuntime $InstallPath)'));
  // Uninstall enables them only when a local gateway has to be removed first.
  // A gateway that was only copied needs no service; it is removed before that.
  assert.match(setup,/if\(-not \(Remove-HyperWatchStagedGatewayPackage [^\n]*\)\)\{\n            if\(Test-HyperWatchGatewayResidue\)\{\$failedRestoreServices=Resolve-HyperWatchDisabledServices [^\n]*-Action Uninstall\}\n            \$null=Invoke-HyperWatchGatewayRemoval /);
  // Without a local gateway they start only after Repair is finished and validated.
  assert.match(setup,/-ServicesBefore \$ordinaryMaintenanceRuntimeBefore\n    \}\n[^\n]*\n    if\(\$failedRestoreServices -and -not \$managedMaintenance -and \$null -eq \$GatewaySelection\)\{\n        \$HyperWatchLifecycleLease\.ReleaseForActivation\(\)\n        Start-HyperWatchRecoveredServices/);
});

test('an unattended refusal for disabled services tells the operator what to do',async()=>{
  const [runner,installer]=await Promise.all([read('scripts/Invoke-HyperWatchUnattended.ps1'),read('installer/HyperWatch.Setup.cs')]);
  for(const text of ['HyperWatch services are disabled. Nothing was changed.','Set the HyperWatch services to Automatic, then run Setup again. After a failed restore, run Repair instead, or the restore again if Repair is refused.']){
    assert.ok(runner.includes(text));
    assert.ok(installer.includes(text));
  }
  assert.ok(runner.indexOf("HyperWatchServicesDisabled")<runner.indexOf('$blocked=$null'));
});
