// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
test('Windows production source binding preserves compiled installer text and rejects invalid UTF-8',{
  skip:process.platform!=='win32'?'Requires native Windows PowerShell 5.1 and compiler':false,timeout:60000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./setup-encoding.ps1',import.meta.url))],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.equal(JSON.parse(result.stdout.trim()).cases,4);
});
