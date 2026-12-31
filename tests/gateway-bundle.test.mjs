// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {validateGatewayBundleManifest,verifyGatewayBundle} from '../src/gateway-bundle.mjs';

const sha = bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const identity = {sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40)};
const canonical = value=>Buffer.from(JSON.stringify(value,null,2)+'\n');
test('Java security-update version segments are preserved without accepting another major or a truncated identity',()=>{
  const {manifest}=example();
  manifest.components.java.version='17.0.20.1';
  assert.equal(validateGatewayBundleManifest(manifest,identity).components.java.version,'17.0.20.1');
  manifest.components.java.version='17.0.20.1+1';
  assert.equal(validateGatewayBundleManifest(manifest,identity).components.java.version,'17.0.20.1+1');
  for (const version of ['17.0.21.0.3','17.0.21.0.3+1']) {
    manifest.components.java.version=version;
    assert.equal(validateGatewayBundleManifest(manifest,identity).components.java.version,version);
  }
  for (const version of ['21.0.20.1','17.0.21.0.3.1','17.0.20.','17.0.20.1 arbitrary']) {
    manifest.components.java.version=version;
    assert.throws(()=>validateGatewayBundleManifest(manifest,identity));
  }
});
function example() {
  const versions = {distribution:'ubuntu-22.04.5',java:'17.0.16+8',tomcat:'9.0.123',guacamole:'1.6.0',jsonAuth:'1.6.0',guacd:'1.6.0',python:'3.13.12'};
  // Synthetic byte fixtures intentionally contain no real distro/dependencies.
  // Successful preflight must continue to report nativeQualified/installed=false.
  const payload = {'gateway-rootfs.tar':Buffer.from('synthetic rootfs fixture'),
    'gateway-supervisor.py':Buffer.from('# synthetic supervisor fixture\n'),
    'dependency-licenses.txt':Buffer.from('synthetic notices fixture\n'),
    'dependency-inventory.json':Buffer.from('{}\n')};
  const roles = ['rootfs','supervisor','licenses','inventory'];
  return {payload,manifest:{formatVersion:1,packageVersion:'1.3.7',schemaVersion:9,...identity,architecture:'linux-x64',
    components:Object.fromEntries(Object.entries(versions).map(([name,version])=>[name,{version,sourceUrl:'https://fixtures.example.test/'+name,sourceSha256:'c'.repeat(64)}])),
    files:Object.entries(payload).map(([name,bytes],i)=>({role:roles[i],path:name,bytes:bytes.length,sha256:sha(bytes)}))}};
}
async function fixture() {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(),'hw-gateway-bundle-'));
  const {payload,manifest} = example();
  const raw = canonical(manifest);
  await fs.writeFile(path.join(directory,'MANAGED-GATEWAY-BUNDLE.json'),raw);
  await Promise.all(Object.entries(payload).map(([name,bytes])=>fs.writeFile(path.join(directory,name),bytes)));
  return {directory,manifest,payload,options:{directory,...identity,expectedManifestSha256:sha(raw),expectedSupervisorSha256:sha(payload['gateway-supervisor.py'])},
    close:()=>fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100})};
}

test('bundle preflight validates actual file bytes but never qualifies or installs a synthetic runtime',async()=>{
  const bundle = await fixture();
  try {
    const result = await verifyGatewayBundle(bundle.options);
    assert.equal(result.filesVerified,4);
    assert.equal(result.manifestSha256,bundle.options.expectedManifestSha256);
    assert.equal(result.nativeQualified,false);
    assert.equal(result.installed,false);
    assert.equal(result.guestSessionVerified,false);
  } finally { await bundle.close(); }
});

test('bundle manifest rejects stale source, missing identities, incompatible components and payload aliases',()=>{
  const {manifest} = example();
  assert.deepEqual(validateGatewayBundleManifest(manifest,identity),manifest);
  for (const change of [
    x=>{x.sourceCommit='d'.repeat(40);}, x=>{x.sourceTree='d'.repeat(40);}, x=>{x.schemaVersion=10;},
    x=>{x.packageVersion='1.3.5';}, x=>{x.components.guacd.version='1.5.5';}, x=>{x.components.tomcat.version='10.1.0';},
    x=>{x.components.java.sourceSha256='not-a-digest';}, x=>{x.components.java.sourceUrl='http://fixtures.example.test';},
    x=>{x.components.java.sourceUrl='https://user:secret@fixtures.example.test';}, x=>{delete x.components.python;},
    x=>{x.files.pop();}, x=>{x.files[0].path='../gateway-rootfs.tar';}, x=>{x.files[0].path='C:\\gateway-rootfs.tar';},
    x=>{x.files[0].path='con.tar';}, x=>{x.files[0].path='gateway-rootfs.tar:stream';}, x=>{x.files[1].role='rootfs';},
    x=>{x.files[0].bytes=0;}, x=>{x.files[0].sha256='a'.repeat(63);}, x=>{x.secret='must-not-be-accepted';}
  ]) {
    const value=structuredClone(manifest);change(value);
    assert.throws(()=>validateGatewayBundleManifest(value,identity));
  }
  assert.throws(()=>validateGatewayBundleManifest(manifest,{}),/full source/);
});

test('bundle preflight rejects absent independent pins and substituted supervisor',async()=>{
  const bundle=await fixture();
  try {
    for (const options of [{expectedManifestSha256:undefined},{expectedSupervisorSha256:undefined},{expectedManifestSha256:'d'.repeat(64)},
      {expectedSupervisorSha256:'d'.repeat(64)},{sourceCommit:'d'.repeat(40)},{directory:'.'}]) {
      await assert.rejects(verifyGatewayBundle({...bundle.options,...options}));
    }
  } finally { await bundle.close(); }
});

test('bundle preflight rejects missing, extra, changed, truncated and hard-linked payloads',async()=>{
  for (const kind of ['missing','extra','changed','truncated','hardlink','directory']) {
    const bundle=await fixture();
    try {
      const target=path.join(bundle.directory,'gateway-rootfs.tar');
      if(kind==='missing')await fs.unlink(target);
      if(kind==='extra')await fs.writeFile(path.join(bundle.directory,'unexpected-secret.txt'),'fixture');
      if(kind==='changed')await fs.writeFile(target,Buffer.alloc(bundle.payload['gateway-rootfs.tar'].length,120));
      if(kind==='truncated')await fs.truncate(target,1);
      if(kind==='hardlink')await fs.link(target,bundle.directory+'-test-link.tar');
      if(kind==='directory'){await fs.unlink(target);await fs.mkdir(target);}
      await assert.rejects(verifyGatewayBundle(bundle.options));
    } finally { await fs.rm(bundle.directory+'-test-link.tar',{force:true});await bundle.close(); }
  }
});

test('packaged verifier CLI is runnable, source-bound and read-only',async()=>{
  const bundle=await fixture();
  const exec=promisify(execFile);
  try {
    const supervisor=await fs.readFile('src/gateway-linux-supervisor.py');
    const entry=bundle.manifest.files.find(item=>item.role==='supervisor');
    entry.bytes=supervisor.length;entry.sha256=sha(supervisor);
    await fs.writeFile(path.join(bundle.directory,entry.path),supervisor);
    const manifest=canonical(bundle.manifest);
    await fs.writeFile(path.join(bundle.directory,'MANAGED-GATEWAY-BUNDLE.json'),manifest);
    const args=['scripts/Test-HyperWatchGatewayBundle.mjs','--bundle',bundle.directory,'--manifest-sha256',sha(manifest),
      '--source-commit',identity.sourceCommit,'--source-tree',identity.sourceTree];
    const result=JSON.parse((await exec(process.execPath,args)).stdout);
    assert.equal(result.verdict,'VERIFIED_BYTES_ONLY');
    assert.equal(result.installed,false);
    assert.equal(result.nativeQualified,false);
    await assert.rejects(exec(process.execPath,[...args.slice(0,-1),'f'.repeat(40)]),error=>{
      assert.equal(error.code,2);
      assert.equal(JSON.parse(error.stderr).verdict,'BLOCKED');
      return true;
    });
    assert.deepEqual((await fs.readdir(bundle.directory)).sort(),['MANAGED-GATEWAY-BUNDLE.json',...Object.keys(bundle.payload)].sort());
  } finally { await bundle.close(); }
});

test('bundle verifier rejects redirected directory ancestry without following a junction',async()=>{
  const bundle=await fixture();
  const parent=await fs.mkdtemp(path.join(os.tmpdir(),'hw-gateway-junction-'));
  try {
    const alias=path.join(parent,'alias');
    await fs.symlink(bundle.directory,alias,process.platform==='win32'?'junction':'dir');
    await assert.rejects(verifyGatewayBundle({...bundle.options,directory:alias}),/traverse a link/);
  } finally { await fs.rm(parent,{recursive:true,force:true,maxRetries:5,retryDelay:100});await bundle.close(); }
});

test('independently hashed but ambiguous JSON cannot be treated as a canonical bundle manifest',async()=>{
  const bundle=await fixture();
  try {
    const text=JSON.stringify(bundle.manifest).replace('{','{"formatVersion":0,');
    await fs.writeFile(path.join(bundle.directory,'MANAGED-GATEWAY-BUNDLE.json'),text);
    await assert.rejects(verifyGatewayBundle({...bundle.options,expectedManifestSha256:sha(text)}),/canonical/);
  } finally { await bundle.close(); }
});
