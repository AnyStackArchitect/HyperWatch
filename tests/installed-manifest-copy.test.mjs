// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);
test('actual installer loops preserve package metadata and both Repair rollback states',{
  skip:process.platform!=='win32',timeout:15000,
},async()=>{
  const result=await execute(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),[
    '-NoProfile','-NonInteractive','-File',path.resolve('tests/InstalledManifest.Copy.ps1'),
  ],{timeout:12000,windowsHide:true});
  assert.equal(result.stderr,'');const report=JSON.parse(result.stdout);
  assert.equal(report.verdict,'PASS_ACTUAL_MANIFEST_COPY_AND_ROLLBACK');assert.equal(report.checks,3);
  assert.equal(report.installerInvoked,false);assert.equal(report.platformChanged,false);
});
