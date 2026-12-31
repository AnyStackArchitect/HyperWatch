// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('a virtual hard disk whose path has square brackets is read through its VM',{
  skip:process.platform !== 'win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',[
    '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
    fileURLToPath(new URL('./cluster-vhd-lookup.ps1',import.meta.url))
  ],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/Cluster VHD lookup passed\./);
});
