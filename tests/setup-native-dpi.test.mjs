// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('native PowerShell visual capture retains complete single-DPI and default image inventories',{
  skip:process.platform!=='win32'?'Requires native Windows PowerShell 5.1':false,timeout:15000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./setup-native-dpi.ps1',import.meta.url))],{encoding:'utf8',timeout:12000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.equal(JSON.parse(result.stdout.trim()).cases,4);
});
