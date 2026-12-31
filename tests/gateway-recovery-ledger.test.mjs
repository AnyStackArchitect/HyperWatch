// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);
test('recovery binds its selected protected Setup ledger after inherited configuration is cleared',{
  skip:process.platform!=='win32',timeout:30000,
},async()=>{
  const temporary=await fs.mkdtemp(path.join(os.tmpdir(),'hw-recovery-ledger-'));
  try{
    const {stdout,stderr}=await execute(path.join(process.env.WINDIR,'System32','WindowsPowerShell','v1.0','powershell.exe'),
      ['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','tests/GatewayRecoveryLedger.ps1','-Temporary',temporary],{timeout:20000});
    assert.equal(stderr,'');const result=JSON.parse(stdout);assert.equal(result.verdict,'PASS_RECOVERY_LEDGER_POLICY_ONLY');
    assert.equal(result.nativeStateMutationsPerformed,false);assert.equal(result.realAclValidationPerformed,false);
  }finally{await fs.rm(temporary,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
