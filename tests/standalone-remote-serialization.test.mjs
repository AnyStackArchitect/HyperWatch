// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('Windows PowerShell serializes real standalone checks and empty/populated signal lists',{
  skip:process.platform !== 'win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',[
    '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
    fileURLToPath(new URL('./standalone-remote-serialization.ps1',import.meta.url))
  ],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/Standalone remote report serialization passed: empty host, populated host, denied counters, pass-through disk, same-name VMs\./);
});
