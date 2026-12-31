// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('Native IIS prerequisite checks retain restart proof and require administrator-installed modules',{
  skip:process.platform!=='win32'?'Requires native Windows PowerShell 5.1':false,
  timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./iis-prerequisite-restart.ps1',import.meta.url))],{encoding:'utf8',timeout:28000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const evidence=JSON.parse(result.stdout.trim());
  assert.equal(evidence.verdict,'PASS');
  assert.equal(evidence.cases,72);
  assert.equal(evidence.checkpointRoundTrips,16);
  assert.equal(evidence.productionFunctionExecuted,true);
});
