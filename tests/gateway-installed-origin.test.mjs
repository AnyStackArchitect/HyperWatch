// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);
test('native installed origin parser requires protected literal semantics without creating native authority',{
  skip:process.platform!=='win32',timeout:30000,
},async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-installed-origin-'));
  try{
    const sources=(await fs.readdir('services')).filter(name=>/^GatewayOwner\..+\.cs$/.test(name)).sort().map(name=>path.resolve('services',name));
    const executable=path.join(root,'InstalledOrigin.Offline.exe');
    await execute(path.join(process.env.WINDIR,'Microsoft.NET/Framework64/v4.0.30319/csc.exe'),[
      '/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/reference:System.dll','/reference:System.Core.dll','/reference:System.Security.dll',
      '/main:GatewayInstalledOriginOffline',`/out:${executable}`,...sources,path.resolve('tests/GatewayInstalledOrigin.Offline.cs'),
    ],{timeout:20000,windowsHide:true});
    const result=await execute(executable,[],{timeout:5000,windowsHide:true});
    assert.equal(result.stderr,'');const report=JSON.parse(result.stdout);
    assert.equal(report.verdict,'PASS_PURE_INSTALLED_ORIGIN_PARSER');assert.ok(report.checks>=83);
    assert.equal(report.windowsCustodyExecuted,false);assert.equal(report.nativeQualified,false);
  }finally{await fs.rm(root,{recursive:true,force:true});}
});
