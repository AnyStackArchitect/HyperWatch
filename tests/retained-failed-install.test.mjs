// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

test('HW-09 retained failed Install is classified strictly and its data is moved intact', {skip:process.platform!=='win32'}, () => {
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./retained-failed-install.ps1',import.meta.url))],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr||result.stdout);
  const summary=JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1));
  assert.equal(summary.state,'PASS_RETAINED_FAILED_INSTALL');
  assert.ok(summary.cases>=20,`only ${summary.cases} cases ran`);
});

test('HW-09 cleanup delegates owned removal to Uninstall and preserves, never deletes, the data folder', () => {
  const read=path=>readFileSync(new URL(path,import.meta.url),'utf8');
  const setup=read('../scripts/Setup-HyperWatch.ps1');
  const uninstall=read('../scripts/Uninstall-HyperWatch.ps1');
  const cleanup=read('../scripts/HyperWatch.SetupCleanup.psm1');
  const prereq=read('../scripts/HyperWatch.SetupPrerequisites.psm1');
  const unattended=read('../scripts/Invoke-HyperWatchUnattended.ps1');
  // The strict pre-start cleanup is tried first; the retained path is a fallback.
  assert.match(setup,/try\{\$null=Get-HyperWatchFailedInstallCleanupState[\s\S]*?Get-HyperWatchRetainedFailedInstallState/);
  assert.match(setup,/'-RemoveData','-RecoverRetainedData','-RetainedEvidenceRoot',\$UninstallEvidenceRoot/);
  // The delegated child needs the runtime exclusion captured first (HW_LIFECYCLE_TRANSACTION_STATE otherwise).
  assert.match(setup,/failed-install-state\.json'\),\$false\)[\s\S]{0,200}?\$HyperWatchLifecycleLease\.CaptureRuntime\(\)[\s\S]{0,200}?Invoke-HyperWatchLifecycleChild/);
  // In Uninstall the move happens before the retired-runtime proof and before any data deletion.
  const block=uninstall.slice(uninstall.indexOf('$preserveRetainedData='));
  assert.ok(block.indexOf('Move-HyperWatchRetainedFailedInstallData')<block.indexOf('Enter-HyperWatchRetiredRuntime'));
  assert.ok(block.indexOf('Move-HyperWatchRetainedFailedInstallData')<block.indexOf('Remove-Item -LiteralPath $DataPath -Recurse'));
  assert.match(uninstall,/-not \(\$state\.PSObject\.Properties\.Name -contains 'collectorVault' -and \$state\.collectorVault\)/);
  assert.match(uninstall,/\$null -eq \$state\.freshRootCustody\.data/);
  assert.match(uninstall,/if\(\$RetainedEvidenceRoot -and -not \$RecoverRetainedData\)/);
  const move=cleanup.slice(cleanup.indexOf('function Move-HyperWatchRetainedFailedInstallData'),cleanup.indexOf('function Remove-HyperWatchFailedInstallArtifacts'));
  assert.match(move,/\[IO\.Directory\]::Move\(\$DataPath,\$destination\)/);
  assert.doesNotMatch(move,/Remove-Item/);
  assert.match(prereq,/Get-HyperWatchRetainedFailedInstallState[\s\S]*?state='failed-install'/);
  assert.match(unattended,/'CleanupFailedInstall'\)/);
});
