// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';

test('HostHelper preserves bounded local failure metadata without IPC payload or secret content',{
  skip:process.platform!=='win32'?'Requires native Windows PowerShell 5.1':false,
  timeout:30000
},()=>{
  const executable=process.env.SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
  const result=spawnSync(executable,['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./host-helper-failure-diagnostic.ps1',import.meta.url))],{
    encoding:'utf8',timeout:25000,env:windowsPowerShellEnvironment(process.env,executable)
  });
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const evidence=JSON.parse(result.stdout.trim());
  assert.equal(evidence.verdict,'PASS');
  assert.equal(evidence.cases,16);
  assert.equal(evidence.productionFunctionExecuted,true);
  assert.equal(evidence.noNativePipeOrEventLog,true);
});
