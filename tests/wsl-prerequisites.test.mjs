// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);
test('managed WSL runtime remains administrator-owned; feature changes retain consent and reboot guards', {skip:process.platform!=='win32',timeout:30000}, async()=>{
  const {stdout,stderr}=await execute(path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/powershell.exe'),['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','tests/wsl-prerequisites.ps1'],{timeout:20000});
  assert.equal(stderr,'');const result=JSON.parse(stdout.trim());
  assert.equal(result.verdict,'PASS_WSL_PREREQUISITE_UNIT_CONTROLS');assert.ok(result.checks>=30);
  assert.ok(result.resumeChecks>=13);assert.equal(result.optionalUninstallFieldChecks,4);
  assert.equal(result.packagePayloadChecks,3);
  assert.equal(result.localWrapperForwardingChecks,2);
  assert.ok(result.checks>=40);assert.ok(result.resumeChecks>=21);assert.equal(result.prerequisiteRollbackGuardChecks,2);
  assert.equal(result.windowsProvidersMocked,true);assert.equal(result.wslInvoked,false);assert.equal(result.nativeOwnerOpened,false);
});
