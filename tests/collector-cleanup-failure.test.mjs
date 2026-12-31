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
for(const fixture of [
  {name:'CollectorCleanupFaults',source:'CollectorProcess.cs',marker:'PASS_COLLECTOR_CLEANUP_FAULTS_9'},
  {name:'OwnedProcessCleanupFaults',source:'OwnedProcess.cs',marker:'PASS_OWNED_PROCESS_CLEANUP_FAULTS_4'},
]){
  test(`${fixture.name}: cleanup exceptions cannot skip later resources`,{skip:process.platform!=='win32',timeout:30000},async()=>{
    const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hw-cleanup-faults-'));
    try{
      const exe=path.join(dir,fixture.name+'.exe');
      const compiler=path.join(process.env.WINDIR,'Microsoft.NET/Framework64/v4.0.30319/csc.exe');
      await execute(compiler,['/nologo','/warnaserror+','/target:exe','/out:'+exe,path.resolve('services',fixture.source),path.resolve('tests',fixture.name+'.cs')],{timeout:15000});
      const result=await execute(exe,[process.execPath,dir],{timeout:10000});
      assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),fixture.marker);
    }finally{
      assert.ok(path.resolve(dir).startsWith(path.resolve(os.tmpdir())+path.sep));
      await fs.rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});
    }
  });
}
