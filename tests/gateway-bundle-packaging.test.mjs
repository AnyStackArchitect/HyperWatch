// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {verifyGatewayBundle} from '../src/gateway-bundle.mjs';
const execute=promisify(execFile),sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const identity={sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40)};

// The limits only stop a hang. They leave room for the whole suite running at once.
test('actual optional package block copies verified bytes and rejects foreign, substituted and escaping bundle inputs',{
  skip:process.platform!=='win32',timeout:240000,
},async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-bundle-packaging-'));
  try{
    const supervisor=await fs.readFile('src/gateway-linux-supervisor.py');
    for(const scenario of ['valid','foreign-commit','foreign-tree','tampered-payload','unexpected-member','escape','oversized-manifest']){
      const item=path.join(root,scenario),bundle=path.join(item,'bundle'),stage=path.join(item,'stage');
      await fs.mkdir(bundle,{recursive:true});await fs.mkdir(path.join(stage,'scripts'),{recursive:true});await fs.mkdir(path.join(stage,'src'));
      for(const name of ['scripts/Test-HyperWatchGatewayBundle.mjs','src/gateway-bundle.mjs','src/gateway-linux-supervisor.py'])await fs.copyFile(name,path.join(stage,name));
      // Synthetic rootfs bytes exercise packaging only; they never import or
      // qualify WSL, a native owner, dependency execution or a guest session.
      const payload={'gateway-rootfs.tar':Buffer.from('synthetic packaging fixture'), 'gateway-supervisor.py':supervisor,
        'dependency-licenses.txt':Buffer.from('fixture notices\n'),'dependency-inventory.json':Buffer.from('{}\n')};
      const versions={distribution:'ubuntu-22.04.5',java:'17.0.16+8',tomcat:'9.0.123',guacamole:'1.6.0',jsonAuth:'1.6.0',guacd:'1.6.0',python:'3.13.12'};
      const roles=['rootfs','supervisor','licenses','inventory'];
      const manifest={formatVersion:1,packageVersion:'1.3.7',schemaVersion:9,...identity,architecture:'linux-x64',
        components:Object.fromEntries(Object.entries(versions).map(([key,version])=>[key,{version,sourceUrl:'https://fixtures.invalid/'+key,sourceSha256:'c'.repeat(64)}])),
        files:Object.entries(payload).map(([name,bytes],index)=>({role:roles[index],path:name,bytes:bytes.length,sha256:sha(bytes)}))};
      if(scenario==='foreign-commit')manifest.sourceCommit='d'.repeat(40);
      if(scenario==='foreign-tree')manifest.sourceTree='d'.repeat(40);
      if(scenario==='escape')manifest.files[0].path='../escaped.tar';
      const raw=Buffer.from(scenario==='oversized-manifest'?' '.repeat(65537):JSON.stringify(manifest,null,2)+'\n');
      await fs.writeFile(path.join(bundle,'MANAGED-GATEWAY-BUNDLE.json'),raw);
      for(const [name,bytes]of Object.entries(payload))await fs.writeFile(path.join(bundle,name),bytes);
      if(scenario==='tampered-payload')await fs.appendFile(path.join(bundle,'gateway-rootfs.tar'),'changed');
      if(scenario==='unexpected-member')await fs.writeFile(path.join(bundle,'extra.txt'),'unexpected');
      const run=()=>execute('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.resolve('tests/GatewayBundle.Packaging.ps1'),
        '-Builder',path.resolve('scripts/Build-HyperWatchPackage.ps1'),'-GatewayBundleDirectory',bundle,'-Stage',stage,'-Node',process.execPath,
        '-Commit',identity.sourceCommit,'-Tree',identity.sourceTree],{windowsHide:true,timeout:60000});
      if(scenario==='valid'){
        const result=await run();assert.match(result.stdout,/PACKAGE_BUNDLE_COPY_OK_BYTES_ONLY/);
        const copied=path.join(stage,'gateway-bundle');assert.deepEqual((await fs.readdir(copied)).sort(),['MANAGED-GATEWAY-BUNDLE.json',...Object.keys(payload)].sort());
        const checked=await verifyGatewayBundle({directory:copied,...identity,expectedManifestSha256:sha(raw),expectedSupervisorSha256:sha(supervisor)});
        assert.equal(checked.filesVerified,4);assert.equal(checked.nativeQualified,false);assert.equal(checked.installed,false);assert.equal(checked.guestSessionVerified,false);
      }else{
        await assert.rejects(run);await assert.rejects(fs.stat(path.join(stage,'gateway-bundle')));await assert.rejects(fs.stat(path.join(item,'escaped.tar')));
      }
    }
  }finally{await fs.rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
