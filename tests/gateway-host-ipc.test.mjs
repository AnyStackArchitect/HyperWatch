// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
test('HostHelper gateway IPC validates finite input and retains exact owners across failed and lost replies',{
  skip:process.platform!=='win32'?'Windows PowerShell 5.1 required':false,timeout:30000,
},async()=>{
  const result=await execute(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),[
    '-NoLogo','-NoProfile','-NonInteractive','-File',path.join(root,'tests/GatewayHost.Ipc.ps1'),'-ModulePath',path.join(root,'scripts/HyperWatch.GatewayHost.psm1'),
  ],{timeout:20000,maxBuffer:1048576});
  assert.equal(result.stderr,'');const report=JSON.parse(result.stdout.trim());
  assert.equal(report.verdict,'PASS_OFFLINE_GATEWAY_HOST_IPC');assert.ok(report.checks>=150);
  for(const key of ['nativeAssemblyLoaded','nativeFactoryInvoked','nativeStateMutationsPerformed'])assert.equal(report[key],false);
});
