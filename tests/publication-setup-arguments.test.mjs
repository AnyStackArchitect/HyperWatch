// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import path from 'node:path';
const execute=promisify(execFile);
test('actual Install and Repair arguments preserve originless monitoring and reject malformed configured origins',{
  skip:process.platform!=='win32',timeout:15000,
},async()=>{
  const result=await execute(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),[
    '-NoProfile','-NonInteractive','-File',path.resolve('tests/Publication.SetupArguments.ps1'),
  ],{timeout:12000,windowsHide:true});
  assert.equal(result.stderr,'');const report=JSON.parse(result.stdout);
  assert.equal(report.verdict,'PASS_ACTUAL_SETUP_ARGUMENT_ASSEMBLY');assert.equal(report.checks,8);
  assert.equal(report.entryPointsInvoked,false);assert.equal(report.platformChanged,false);
});
