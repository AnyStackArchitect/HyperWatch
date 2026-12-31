// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import path from 'node:path';
const execute=promisify(execFile);
test('ordinary setup install uninstall and restore reject all retained gateway namespaces before mutation',{
  skip:process.platform!=='win32',timeout:15000,
},async()=>{
  const result=await execute(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),[
    '-NoLogo','-NoProfile','-NonInteractive','-File',path.resolve('tests/GatewaySetup.Safety.ps1'),'-ModulePath',path.resolve('scripts/HyperWatch.GatewaySetupSafety.psm1'),
  ],{timeout:12000,windowsHide:true});
  assert.equal(result.stderr,'');const report=JSON.parse(result.stdout);
  assert.equal(report.verdict,'PASS_OFFLINE_GATEWAY_SETUP_GUARD');assert.equal(report.locations,18);assert.ok(report.checks>=100);
  for(const name of ['realStateRead','entryPointsExecuted','platformChanged'])assert.equal(report[name],false);
});
