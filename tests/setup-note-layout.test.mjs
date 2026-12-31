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
test('actual WinForms note layout fits wrapped text and the visual gate rejects clipped notes',{
  skip:process.platform!=='win32',timeout:30000,
},async()=>{
  const parent=path.resolve(os.tmpdir()),directory=await fs.mkdtemp(path.join(parent,'hw-setup-note-'));
  try{
    const executable=path.join(directory,'SetupNote.Layout.exe');
    await execute(path.join(process.env.WINDIR,'Microsoft.NET/Framework64/v4.0.30319/csc.exe'),[
      '/nologo','/target:exe','/platform:x64','/optimize+','/define:HYPERWATCH_VISUAL_TEST','/main:SetupNoteLayoutOffline',
      '/reference:System.dll','/reference:System.Core.dll','/reference:System.Drawing.dll','/reference:System.Security.dll','/reference:System.Web.Extensions.dll','/reference:System.Windows.Forms.dll',
      // This non-effecting component harness runs as the invoking user. The
      // shipping elevation/DPI manifest is qualified by the actual installer
      // capture, independently of this hidden WinForms measurement fixture.
      `/out:${executable}`,
      path.resolve('installer/HyperWatch.Setup.cs'),path.resolve('services/OwnedProcess.cs'),path.resolve('tests/SetupNote.Layout.cs'),
    ],{timeout:10000,windowsHide:true});
    const result=JSON.parse((await execute(executable,[],{timeout:15000,windowsHide:true})).stdout);
    assert.equal(result.verdict,'PASS_NATIVE_WINFORMS_NOTE_LAYOUT_ONLY');assert.ok(result.checks>=36);
    for(const name of ['physicalDisplayQualified','servicesChanged','gatewayInstalled'])assert.equal(result[name],false);
  }finally{
    assert.equal(path.dirname(directory),parent);assert.ok(path.basename(directory).startsWith('hw-setup-note-'));
    await fs.rm(directory,{recursive:true,force:true});
  }
});
