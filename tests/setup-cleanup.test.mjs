// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {readFileSync} from 'node:fs';
test('Setup cleanup preserves foreign, changed, shared and unknown resources',{
  skip:process.platform!=='win32'?'Requires Windows PowerShell':false,timeout:60000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./setup-cleanup.ps1',import.meta.url))],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const proof=JSON.parse(result.stdout.trim());
  assert.equal(proof.verdict,'PASS');assert.equal(proof.cases,48);
  assert.equal(proof.liveCertificateStoreTouched,false);
});
test('Shipping cleanup is shared by Uninstall and failed-install rollback',()=>{
  const build=readFileSync('scripts/Build-HyperWatchPackage.ps1','utf8');
  assert.match(build,/'scripts\/HyperWatch.SetupCleanup.psm1'/);
  const uninstall=readFileSync('scripts/Uninstall-HyperWatch.ps1','utf8');
  assert.ok(uninstall.indexOf('Assert-HyperWatchOwnedIisRemovalComplete $state.iis')<uninstall.indexOf('Remove-HyperWatchGeneratedCertificates $SetupStateRoot'));
  assert.match(uninstall,/Assert-HyperWatchAuxiliaryOwnership/);
  assert.match(uninstall,/Remove-HyperWatchAuxiliaryStorage/);
  const setup=readFileSync('scripts/Setup-HyperWatch.ps1','utf8');
  assert.match(setup,/Uninstall-HyperWatch\.ps1'\),'-InstallPath',\$InstallPath,'-DataPath',\$DataPath,'-SetupStateRoot',\$SetupStateRoot,'-RemoveData','-RemoveOwnedPrerequisites'/);
  assert.match(setup,/Invoke-HyperWatchLifecycleChild -Lease \$HyperWatchLifecycleLease -Arguments/);
  assert.match(setup,/finally\{[\s\S]*Stop-Transcript[\s\S]*SetupLock\.Dispose\(\)[\s\S]*Complete-HyperWatchSetupStorageRemoval[\s\S]*RollbackState='proven'/);
});
