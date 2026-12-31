// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';

test('actual offline staged bytes reject corruption, inventory changes and unsafe filesystem entries',{skip:process.platform!=='win32'},()=>{
  for (const shell of ['powershell.exe','pwsh.exe']) {
    const result=spawnSync(shell,['-NoProfile','-NonInteractive','-File','tests/gateway-payload.ps1'],{encoding:'utf8',timeout:30000});
    assert.equal(result.status,0,result.stdout+result.stderr);
    const report=JSON.parse(result.stdout.trim());
    assert.equal(report.verdict,'PASS_OFFLINE_GATEWAY_PAYLOAD');
    assert.ok(report.cases>=40);
    for (const key of ['publisherProvenanceEstablished','provisioningExecuted','protectedAclWriterCalled','realGatewayQualified']) assert.equal(report[key],false);
  }
});

test('native offline dependency manifests and preparation journals reject tampering, stale context and impossible resumes',{skip:process.platform!=='win32'},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File','tests/gateway-preparation.ps1'],{encoding:'utf8',timeout:30000});
  assert.equal(result.status,0,result.stdout+result.stderr);
  const report=JSON.parse(result.stdout.trim());
  assert.equal(report.verdict,'PASS_OFFLINE_GATEWAY_PREPARATION');
  assert.ok(report.cases>=140);
  for(const key of ['provisioningExecuted','hostRebootObserved','protectedAclWriterCalled','realGatewayQualified']) assert.equal(report[key],false);
});

test('preparation helper is packaged and does not add an executor, persistence writer or admission bypass',()=>{
  for(const path of ['scripts/Build-HyperWatchPackage.ps1','scripts/Test-HyperWatchPackage.ps1']){
    assert.match(readFileSync(path,'utf8'),/'scripts\/HyperWatch.GatewayPreparation.psm1'/);
  }
  const source=readFileSync('scripts/HyperWatch.GatewayPreparation.psm1','utf8');
  assert.doesNotMatch(source,/Write-HyperWatchStateJson|Initialize-HyperWatchStateDirectory|Protect-HyperWatchStateObject|Start-Process|Invoke-Expression|wsl\.exe|Invoke-WebRequest/);
  assert.match(source,/Assert-HyperWatchStateObject \$root/);
  assert.match(source,/Assert-HyperWatchStateObject -Path \$SetupLock.Name -OpenStream \$SetupLock/);
  assert.match(source,/Assert-HyperWatchStateObject \$path/);
  assert.match(source,/'gateway-preparation.json'/);
  assert.doesNotMatch(readFileSync('scripts/Setup-HyperWatch.ps1','utf8'),/New-HyperWatchGatewayPreparationJournal|Read-HyperWatchGatewayPreparationState|Test-HyperWatchGatewayStagedPayload/);
});
