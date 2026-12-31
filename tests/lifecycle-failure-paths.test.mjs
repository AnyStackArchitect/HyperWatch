// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';

for(const [name,file,cases] of [
  ['a restored runtime that does not start is recorded as a failed restore','restore-activation-failure.ps1',5],
  ['a restore can replace one that failed before','restore-after-failed-restore.ps1',9],
  ['a restore never leaves HyperWatch looking for a gateway that is gone','restore-gateway-removed.ps1',26]
])test(name,{skip:process.platform!=='win32'?'Requires native Windows PowerShell 5.1':false,timeout:90000},()=>{
  const executable=process.env.SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
  const result=spawnSync(executable,['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./'+file,import.meta.url))],{
    encoding:'utf8',timeout:85000,env:windowsPowerShellEnvironment(process.env,executable)
  });
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.deepEqual(JSON.parse(result.stdout.trim()),{verdict:'PASS',cases});
});
