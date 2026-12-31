// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';

test('actual Setup certificate admission enforces GUI hostname, chain and scoped consent before publication',{skip:process.platform!=='win32'},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File','tests/setup-certificate-admission.ps1'],{encoding:'utf8',windowsHide:true});
  assert.equal(result.status,0,result.stdout+result.stderr);
  const proof=JSON.parse(result.stdout.trim());
  assert.equal(proof.verdict,'PASS');
  assert.ok(proof.cases>=16);
  assert.equal(proof.hostStateMutated,false);
});

test('fresh Install System Check handles absent consent state under native StrictMode',{skip:process.platform!=='win32'},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File','tests/setup-certificate-assessment.ps1'],{encoding:'utf8',windowsHide:true,timeout:30000});
  assert.equal(result.status,0,result.stdout+result.stderr);
  const proof=JSON.parse(result.stdout.trim());
  assert.equal(proof.actualSystemCheckExecuted,true);
  assert.equal(proof.missingCertificateBlocked,true);
  assert.equal(proof.hostStateMutated,false);
});
