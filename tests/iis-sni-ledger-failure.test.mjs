// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('SNI ownership write failure retains recovery state and forbids false proven rollback',{
  skip:process.platform!=='win32'?'Requires Windows PowerShell 5.1 failure semantics':false,
  timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./iis-sni-ledger-failure.ps1',import.meta.url))],{encoding:'utf8',timeout:28000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const evidence=JSON.parse(result.stdout.trim());
  assert.equal(evidence.verdict,'PASS');
  assert.equal(evidence.cases,4);
  assert.equal(evidence.productionCatchAndFunctionsExecuted,true);
});
