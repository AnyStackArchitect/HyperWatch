// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('Native member removal binds the exact LocalPrincipal and preserves ownership safeguards',{
  skip:process.platform!=='win32'?'Requires native Windows LocalAccounts binding types':false,
  timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./access-member-native-binding.ps1',import.meta.url))],{encoding:'utf8',timeout:28000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const evidence=JSON.parse(result.stdout.trim());
  assert.equal(evidence.verdict,'PASS');
  assert.equal(evidence.cases,8);
  assert.equal(evidence.nativeLocalPrincipalBinding,true);
  assert.equal(evidence.productionFunctionExecuted,true);
  assert.equal(evidence.windowsGroupsMutated,false);
});
