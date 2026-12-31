// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('Repair and Modify preserve lifetime IIS ownership for later Uninstall',{
  skip:process.platform!=='win32'?'Requires native Windows PowerShell':false,timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./repair-iis-ownership.ps1',import.meta.url))],{encoding:'utf8',timeout:28000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const proof=JSON.parse(result.stdout.trim());
  assert.equal(proof.verdict,'PASS');assert.equal(proof.cases,8);
  assert.equal(proof.productionFunctionExecuted,true);
});
