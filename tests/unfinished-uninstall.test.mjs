// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('an Uninstall that stopped halfway can be finished from Setup',{
  skip:process.platform!=='win32'?'Requires Windows PowerShell':false,timeout:180000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
    fileURLToPath(new URL('./unfinished-uninstall.ps1',import.meta.url))],{encoding:'utf8',timeout:170000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.deepEqual(JSON.parse(result.stdout.trim()),{verdict:'PASS',cases:12});
});
