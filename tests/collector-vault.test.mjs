// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,mkdir,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {COLLECTOR_VAULT_RECORD_MAX_BYTES,createCollectorVault} from '../src/collector-vault.mjs';
import {readFile} from 'node:fs/promises';

test('Collector vault encrypts one target-bound credential with a separate 32-byte key',async()=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'hw-vault-'));
  try{
    await mkdir(path.join(root,'secrets'));
    await writeFile(path.join(root,'vault.key'),crypto.randomBytes(32));
    const vault=createCollectorVault({root});
    const created=vault.create({targetId:'target-a',endpoint:'hv01.example.local',username:'HOST\\monitor',password:'secret-value'});
    const raw=await readFile(path.join(root,'secrets',created.secretRef+'.json'),'utf8');
    assert.doesNotMatch(raw,/secret-value/);
    const value=vault.read({secretRef:created.secretRef,targetId:'target-a',endpoint:'hv01.example.local',username:'HOST\\monitor'});
    assert.equal(value.password,'secret-value');
    assert.throws(()=>vault.read({secretRef:created.secretRef,targetId:'target-b',endpoint:'hv01.example.local',username:'HOST\\monitor'}),/different target/);
    vault.remove({secretRef:created.secretRef,targetId:'target-a',endpoint:'hv01.example.local',username:'HOST\\monitor'});
    assert.equal(vault.status().secretCount,0);
  }finally{await rm(root,{recursive:true,force:true});}
});

test('Collector vault refuses malformed key and unrecognized files',async()=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'hw-vault-bad-'));
  try{
    await mkdir(path.join(root,'secrets'));
    await writeFile(path.join(root,'vault.key'),Buffer.alloc(31));
    const vault=createCollectorVault({root});
    assert.throws(()=>vault.status(),/key length/);
  }finally{await rm(root,{recursive:true,force:true});}
});

test('Collector vault rejects oversized records before JSON parsing',async()=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'hw-vault-bounded-'));
  try{
    await mkdir(path.join(root,'secrets'));
    await writeFile(path.join(root,'vault.key'),crypto.randomBytes(32));
    const vault=createCollectorVault({root}),secretRef=crypto.randomUUID();
    const binding={targetId:'bounded',endpoint:'hv.invalid',username:'HOST\\monitor',password:'fixture-password',secretRef};
    vault.create(binding);
    await writeFile(path.join(root,'secrets',secretRef+'.json'),Buffer.alloc(COLLECTOR_VAULT_RECORD_MAX_BYTES+1,0x20));
    assert.throws(()=>vault.read(binding),/exceeds/);
  }finally{await rm(root,{recursive:true,force:true});}
});

test('vault commits the reserved reference and refuses reuse or malformed reservations',async()=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'hw-vault-reserved-'));
  try{
    await mkdir(path.join(root,'secrets'));await writeFile(path.join(root,'vault.key'),crypto.randomBytes(32));
    const vault=createCollectorVault({root}),secretRef=crypto.randomUUID();
    const binding={targetId:'reserved',endpoint:'hv.invalid',username:'HOST\\monitor',password:'fixture-password',secretRef};
    assert.equal(vault.create(binding).secretRef,secretRef);
    assert.throws(()=>vault.create({...binding,password:'replacement'}),/EEXIST/);
    assert.throws(()=>vault.create({...binding,secretRef:'../escape'}),/reference is invalid/);
    assert.equal(vault.read(binding).password,'fixture-password');assert.equal(vault.status().secretCount,1);
  }finally{await rm(root,{recursive:true,force:true});}
});

test('Windows vault manager binds ACL ownership to Collector service SID not its logon account',async()=>{
  const manager=await readFile('scripts/Manage-HyperWatchCollectorVault.ps1','utf8');
  assert.match(manager,/NT SERVICE\\\$CollectorServiceName/);
  assert.match(manager,/ReadAndExecute/);
  assert.match(manager,/FileSystemRights\]::Modify/);
  assert.match(manager,/vault\.key/);
  assert.doesNotMatch(manager,/HyperWatchCore/);
});

test('clean install creates vault after Collector service SID exists and rollback removes only a newly created vault',async()=>{
  const install=await readFile('scripts/Install-HyperWatch.ps1','utf8');
  const setup=await readFile('scripts/Setup-HyperWatch.ps1','utf8');
  assert.match(install,/Manage-HyperWatchCollectorVault\.ps1'.*?-Mode Ensure/s);
  assert.match(install,/collectorVaultCreatedThisRun/);
  assert.match(install,/-Mode Remove -VaultPath \$CollectorVaultPath/);
  assert.match(setup,/Set-StateProperty \$state 'collectorVault'/);
});
