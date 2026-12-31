// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';import assert from 'node:assert/strict';import path from 'node:path';
import {execFile} from 'node:child_process';import {promisify} from 'node:util';
test('state hardening skips only an identical owner and protected DACL',{
  skip:process.platform!=='win32',timeout:20000,
},async()=>{
  const {stdout,stderr}=await promisify(execFile)(path.join(process.env.WINDIR,'System32','WindowsPowerShell','v1.0','powershell.exe'),
    ['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','tests/StateAclIdempotence.ps1']);
  assert.equal(stderr,'');const r=JSON.parse(stdout);assert.equal(r.verdict,'PASS_ACL_COMPARISON_POLICY_ONLY');
  assert.equal(r.filesystemAclModified,false);
});
