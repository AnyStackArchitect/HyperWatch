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
test('gateway reply owns partial writes and closes the exact pipe without buffering or replay',{
  skip:process.platform!=='win32',timeout:30000,
},async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-host-reply-offline-'));
  try{
    const compiler=path.join(process.env.SystemRoot,'Microsoft.NET','Framework64','v4.0.30319','csc.exe');
    const sources=(await fs.readdir('services')).filter(name=>/^GatewayOwner\..+\.cs$/.test(name)).sort().map(name=>path.resolve('services',name));
    const executable=path.join(directory,'HostReply.Offline.exe');
    await execute(compiler,['/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/reference:System.dll','/reference:System.Core.dll','/reference:System.Security.dll','/main:GatewayHostReplyOffline',`/out:${executable}`,...sources,path.resolve('tests/GatewayOwner.HostReply.cs')],{timeout:10000});
    const run=await execute(executable,['--offline'],{timeout:10000,windowsHide:true});assert.equal(run.stderr,'');
    const report=JSON.parse(run.stdout);assert.equal(report.verdict,'PASS_OFFLINE_HOST_REPLY_CUSTODY_ONLY');assert.ok(report.checks>=40);
    for(const flag of ['actualPipeOpened','nativeClaimIssued','platformChanged'])assert.equal(report[flag],false);
  }finally{await fs.rm(directory,{recursive:true,force:true});}
});
