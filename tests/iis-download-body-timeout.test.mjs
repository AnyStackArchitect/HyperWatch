// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('MSI body copy rejects stalled, trickling, incomplete and oversized streams',{
  skip:process.platform!=='win32'?'Requires native Windows PowerShell 5.1 and .NET Framework':false,
  timeout:30000
},()=>{
  const fixture=fileURLToPath(new URL('./iis-download-body-timeout.ps1',import.meta.url));
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fixture],{encoding:'utf8',timeout:28000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const evidence=JSON.parse(result.stdout.trim());
  assert.equal(evidence.verdict,'PASS');
  assert.equal(evidence.cases,7);
  assert.equal(evidence.productionFunctionExecuted,true);
});
