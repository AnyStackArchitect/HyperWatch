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
test('interrupted Managed Repair reselects verified payload only after absence and trust, before Core validation', {skip:process.platform!=='win32',timeout:30000}, async()=>{
 const fixture=await fs.mkdtemp(path.join(os.tmpdir(),'hw-interrupted-repair-Überwachung-'));
 try{
  const result=await execute(path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/powershell.exe'),
   ['-NoLogo','-NoProfile','-NonInteractive','-File',path.resolve('tests/gateway-interrupted-repair.ps1'),'-Repository',process.cwd(),'-Fixture',fixture],
   {windowsHide:true,timeout:25000,maxBuffer:1024*1024});
  assert.match(result.stdout,/PASS_INTERRUPTED_MANAGED_REPAIR_ADMISSION_AND_ORDERING_ONLY/);
 }finally{await fs.rm(fixture,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('Repair and Modify leave HyperWatch running, or as a failed restore left it, in every interrupted state', {skip:process.platform!=='win32',timeout:60000}, async()=>{
 const result=await execute(path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/powershell.exe'),
  ['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.resolve('tests/setup-maintenance-recovery.ps1')],
  {windowsHide:true,timeout:55000,maxBuffer:1024*1024});
 assert.deepEqual(JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1)),{verdict:'PASS',cases:17});
});

