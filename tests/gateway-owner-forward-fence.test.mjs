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
test('owner acquisition fences every retained resource boundary and preserves cleanup after forward death',{
  skip:process.platform!=='win32',timeout:30000,
},async()=>{
  const temporaryRoot=path.resolve(os.tmpdir()),directory=await fs.mkdtemp(path.join(temporaryRoot,'hw-owner-forward-offline-'));
  try{
    const compiler=path.join(process.env.SystemRoot,'Microsoft.NET','Framework64','v4.0.30319','csc.exe');
    const sources=(await fs.readdir('services')).filter(name=>/^GatewayOwner\..+\.cs$/.test(name)).sort().map(name=>path.resolve('services',name));
    const fixtures=(await fs.readdir('tests')).filter(name=>/^GatewayOwner\..+\.cs$/.test(name)).sort().map(name=>path.resolve('tests',name));
    const fixture=path.join(directory,'OwnerForward.Offline.exe');
    await execute(compiler,['/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/reference:System.dll','/reference:System.Core.dll','/reference:System.Security.dll','/main:GatewayOwnerOffline',`/out:${fixture}`,...sources,...fixtures],{timeout:10000});
    const run=await execute(fixture,['--owner-forward-offline'],{timeout:20000,windowsHide:true});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.verdict,'PASS_OFFLINE_OWNER_FORWARD_FENCE_ONLY');assert.ok(result.checks>=180);
    for(const flag of ['actualNamedPipeOpened','nativeOwnerOpened','platformChanged'])assert.equal(result[flag],false);
  }finally{assert.equal(path.dirname(directory),temporaryRoot);assert.ok(path.basename(directory).startsWith('hw-owner-forward-offline-'));await fs.rm(directory,{recursive:true,force:true});}
});
